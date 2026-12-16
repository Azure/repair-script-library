<#
.SYNOPSIS
    Read-only assessment of whether an offline Windows installation is ready for MANA (Microsoft Azure
    Network Adapter) hosts. Shared by win-detect-mana-readiness and win-fix-mana-driver.

.DESCRIPTION
    Reads the attached disk only: hives through the in-memory offreg reader in OfflineRepairCommon.ps1 (no hive is
    loaded into the registry and nothing is mounted under HKLM) and INF files in the offline driver store. MANA service names come
    from the AddService directives of the MANA driver packages, never from a hard-coded list.

    Get-ManaOfflineAssessment returns one finding per installation with verdict READY / NOT_READY / UNKNOWN.
    A fact that could not be established is unknown, never missing. Functions here never log: read problems
    are returned in the finding's readWarnings for the calling script to log.

    The finding's manaDriverVersion reports the MANA driver version installed on each seen device and the versions
    staged in the driver store, and compares them with $ManaDriverVersionPolicy or a minimum the caller passes. The
    version status never changes the verdict, problems or unknowns.

.NOTES
    Name:     ManaReadiness.ps1
    Requires: OfflineRepairCommon.ps1 (for Open-OfflineRegistryReader).

.VERSION
    v1.0: Initial version.
    v1.1: Installed and staged MANA driver versions, and a version status against a policy.
#>

# Approved MANA driver version policy. Empty until a minimum version and the known-bad versions are agreed with the
# MANA and Networking SMEs (ADO 41141289): with no policy every version is reported as not-evaluated. A version
# string here is four dotted numbers, as in the INF DriverVer, for example '2.0.18.52'.
$ManaDriverVersionPolicy = [pscustomobject]@{
    source         = ''
    minimumVersion = ''
    knownBad       = @()
}

function ConvertTo-ManaDriverVersion {
    # The version in a DriverVersion value ('2.0.18.52') or an INF DriverVer ('01/02/2026,2.0.18.52'), or $null.
    # Always four parts, missing parts 0, so '2.1' and '2.1.0.0' compare equal.
    Param([AllowNull()][AllowEmptyString()][string]$Text)
    if ([string]::IsNullOrWhiteSpace($Text)) { return $null }
    $match = [regex]::Match($Text, '(?:^|,)\s*(\d{1,9}(?:\.\d{1,9}){1,3})\s*$')
    if (-not $match.Success) { return $null }
    $parts = @($match.Groups[1].Value -split '\.' | ForEach-Object { [int]$_ })
    while ($parts.Count -lt 4) { $parts += 0 }
    return [version]::new($parts[0], $parts[1], $parts[2], $parts[3])
}

function Test-ManaDriverVersionText {
    # True when $Text is a version this helper can compare: two to four dotted numbers.
    Param([AllowNull()][AllowEmptyString()][string]$Text)
    return ([string]$Text -match '^\d{1,9}(\.\d{1,9}){1,3}$') -and $null -ne (ConvertTo-ManaDriverVersion -Text $Text)
}
function Get-InfLineWithoutComment {
    # A semicolon starts a comment unless it is inside a quoted string.
    Param([string]$Line)

    $inQuotes = $false
    for ($i = 0; $i -lt $Line.Length; $i++) {
        if ($Line[$i] -eq '"') { $inQuotes = -not $inQuotes }
        elseif ($Line[$i] -eq ';' -and -not $inQuotes) { return $Line.Substring(0, $i) }
    }
    return $Line
}

function Get-InfDriverFact {
    # Returns the services a driver package installs, the binaries it copies, and its DriverVer.
    # %token% references are expanded from the [Strings] section; unresolved tokens are kept verbatim.
    Param([AllowEmptyCollection()][string[]]$Lines)

    $strings = @{}
    $entries = @()
    $section = ''
    ForEach ($raw in $Lines) {
        $line = (Get-InfLineWithoutComment -Line $raw).Trim()
        if (-not $line) { continue }
        if ($line -match '^\[(.+)\]$') { $section = $Matches[1].Trim().ToLowerInvariant(); continue }
        if ($line -notmatch '^([^=]+?)\s*=\s*(.*)$') { continue }
        $key = $Matches[1].Trim()
        $value = $Matches[2].Trim()
        if ($section -eq 'strings') { $strings[$key.Trim('"').ToLowerInvariant()] = $value.Trim('"') }
        $entries += [pscustomobject]@{ Section = $section; Key = $key; Value = $value }
    }

    $expand = {
        Param([string]$Text)
        [regex]::Replace($Text, '%([^%]+)%', {
                Param($m)
                $name = $m.Groups[1].Value.ToLowerInvariant()
                if ($strings.ContainsKey($name)) { return $strings[$name] }
                return $m.Value
            })
    }

    $services = @()
    $binaries = @()
    $hardwareIds = @()
    $driverVer = $null
    $class = $null
    ForEach ($entry in $entries) {
        if ($entry.Key -ieq 'AddService') {
            # AddService = name,flags,install-section. An empty name is the null service and installs nothing.
            $name = (& $expand ($entry.Value -split ',')[0]).Trim().Trim('"')
            if ($name -and $services -notcontains $name) { $services += $name }
        }
        elseif ($entry.Key -ieq 'ServiceBinary') {
            $leaf = [regex]::Match((& $expand $entry.Value).Trim('"'), '[^\\]+$').Value
            if ($leaf -and $binaries -notcontains $leaf) { $binaries += $leaf }
        }
        elseif ($entry.Section -eq 'version' -and $entry.Key -ieq 'DriverVer') {
            $driverVer = (& $expand $entry.Value).Trim()
        }
        elseif ($entry.Section -eq 'version' -and $entry.Key -ieq 'Class') {
            $class = (& $expand $entry.Value).Trim().Trim('"')
        }
        elseif ($entry.Section -ne 'strings') {
            # Model lines: <description> = <install-section>, <hardware-id>[, <compatible-id>...]
            ForEach ($part in @($entry.Value -split ',' | Select-Object -Skip 1)) {
                $id = (& $expand $part).Trim().Trim('"').ToUpperInvariant()
                if ($id -match '^[A-Z0-9_]+\\VEN_[^\s,]+$' -and $hardwareIds -notcontains $id) { $hardwareIds += $id }
            }
        }
    }

    return [pscustomobject]@{ services = $services; serviceBinaries = $binaries; hardwareIds = $hardwareIds; driverVer = $driverVer; class = $class }
}

function Get-OfflineDriverPackage {
    # Driver packages staged in the offline driver store whose INF name starts with $InfPrefix.
    # repositoryFound distinguishes "no package" from "could not look". payload says whether the package directory
    # holds every ServiceBinary its INF declares: Plug and Play copies drivers from there when it installs a device,
    # so an incomplete package cannot restore a driver. "unknown" means the INF declares no ServiceBinary to check.
    Param([string]$WindowsRoot, [string]$InfPrefix)

    $repository = "$WindowsRoot\System32\DriverStore\FileRepository"
    $result = [pscustomobject]@{ repositoryFound = $false; packages = @() }
    if (-not (Test-Path -LiteralPath $repository -PathType Container)) { return $result }
    $result.repositoryFound = $true

    ForEach ($dir in @(Get-ChildItem -LiteralPath $repository -Directory -Filter "$InfPrefix*.inf_*" -ErrorAction Stop)) {
        $infName = $dir.Name -replace '\.inf_.*$', '.inf'
        $infPath = Join-Path $dir.FullName $infName
        if (-not (Test-Path -LiteralPath $infPath -PathType Leaf)) { continue }
        $facts = Get-InfDriverFact -Lines @(Get-Content -LiteralPath $infPath -ErrorAction Stop)
        $payload = 'unknown'
        $missing = @()
        if (@($facts.serviceBinaries).Count) {
            $files = @(Get-ChildItem -LiteralPath $dir.FullName -File -Recurse -ErrorAction Stop | ForEach-Object { $_.Name })
            $missing = @($facts.serviceBinaries | Where-Object { $files -notcontains $_ })
            $payload = $(if ($missing.Count) { 'incomplete' } else { 'complete' })
        }
        $result.packages += [pscustomobject]@{
            package         = $dir.Name
            inf             = $infName
            driverVer       = $facts.driverVer
            services        = $facts.services
            serviceBinaries = $facts.serviceBinaries
            hardwareIds     = $facts.hardwareIds
            class           = $facts.class
            payload         = $payload
            missingBinaries = $missing
        }
    }
    return $result
}

function Get-ManaUsablePackage {
    # The packages whose payload is not known to be incomplete or unverifiable: the only ones that can provide a driver.
    Param([AllowEmptyCollection()][object[]]$Packages = @())
    return @($Packages | Where-Object { $_ -and @('incomplete', 'unknown') -notcontains "$($_.payload)" })
}

function Resolve-ManaServiceBinaryPath {
    # Maps a service ImagePath to its location on the attached disk. Returns $null for a form that
    # cannot be mapped safely, so the caller reports unknown instead of checking the repair VM's C:.
    Param([string]$WindowsRoot, [string]$ServiceName, [string]$ImagePath)

    if ([string]::IsNullOrWhiteSpace($ImagePath)) {
        # Kernel drivers without an ImagePath load from System32\drivers\<service>.sys.
        return "$WindowsRoot\System32\drivers\$ServiceName.sys"
    }
    $path = $ImagePath.Trim().Trim('"') -replace '^\\\?\?\\', ''
    if ($path -match '^(?i)(?:\\SystemRoot|%SystemRoot%|[A-Z]:\\Windows)\\(.+)$') { return "$WindowsRoot\$($Matches[1])" }
    if ($path -match '^(?i)(System32\\.+)$') { return "$WindowsRoot\$($Matches[1])" }
    return $null
}

function Get-OfflineServiceState {
    # Reads one service from the offline SYSTEM hive. present is $false only when the key is absent.
    Param($Reader, [string]$ControlSet, [string]$ServiceName, [string]$WindowsRoot)

    $key = "$ControlSet\Services\$ServiceName"
    $state = [ordered]@{ name = $ServiceName; present = $null; start = $null; imagePath = $null; binaryPresent = $null; readError = $null }
    try {
        $state.start = $Reader.ReadDword($key, 'Start')
        $state.imagePath = $Reader.ReadString($key, 'ImagePath')
        $type = $Reader.ReadDword($key, 'Type')
        $state.present = ($null -ne $state.start) -or ($null -ne $type) -or ($null -ne $state.imagePath)
    }
    catch {
        $state.readError = $_.Exception.Message
        return $state
    }
    # An existing service without a valid start type (0-4) is broken in a way this check cannot judge, so the
    # state is unknown rather than healthy.
    if ($state.present -and ($null -eq $state.start -or $state.start -gt 4)) {
        $state.readError = "the Start value is missing or invalid ($($state.start))"
        return $state
    }
    try {
        if ($state.present) {
            $binary = Resolve-ManaServiceBinaryPath -WindowsRoot $WindowsRoot -ServiceName $ServiceName -ImagePath $state.imagePath
            # -ErrorAction Stop: an access error must reach the catch and leave the binary unknown, not missing.
            if ($binary) { $state.binaryPresent = [bool](Test-Path -LiteralPath $binary -PathType Leaf -ErrorAction Stop) }
        }
    }
    catch {
        $state.readError = $_.Exception.Message
    }
    return $state
}

function Test-ManaDeviceDriverStaged {
    # True when one of $Packages lists a hardware ID that matches the device at $DevicePath (BUS\ID\instance).
    # $DeviceIds are the device's own HardwareID and CompatibleIDs values. Plug and Play installs a driver whose INF
    # ID equals one of them, so when they are known an INF ID must equal one exactly: PCI\VEN_1414&DEV_00BA&REV_00
    # matches a device whose instance ID also carries SUBSYS, which no prefix of that instance ID would. Without them
    # (an instance key that has neither value), an INF ID matches the instance's device ID exactly or as a prefix
    # ending at an '&' boundary, the way PCI IDs nest.
    Param(
        [Parameter(Mandatory = $true)][string]$DevicePath,
        [AllowEmptyCollection()][AllowNull()][string[]]$DeviceIds = @(),
        [AllowEmptyCollection()][object[]]$Packages = @()
    )

    $parts = $DevicePath.ToUpperInvariant() -split '\\'
    if ($parts.Count -lt 3) { return $false }
    $deviceId = "$($parts[0])\$($parts[1])"
    $ids = @(@($DeviceIds) | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | ForEach-Object { $_.Trim().ToUpperInvariant() })
    ForEach ($pkg in @($Packages | Where-Object { $_ })) {
        ForEach ($hwid in @($pkg.hardwareIds | Where-Object { $_ } | ForEach-Object { "$_".ToUpperInvariant() })) {
            if ($ids.Count) {
                if ($deviceId -ceq $hwid -or $ids -ccontains $hwid) { return $true }
            }
            elseif ($deviceId -ceq $hwid -or $deviceId.StartsWith("$hwid&", [System.StringComparison]::Ordinal)) { return $true }
        }
    }
    return $false
}

function Get-ManaFunctionId {
    # Hardware IDs of the MANA functions. The VF bus driver (mana_bus_vf.inf) binds the PCI virtual function and
    # creates MANA_BUS children; the Net-class Ethernet driver (manavf.inf) binds the Ethernet child. Other children
    # are optional only when positively identified here as non-Ethernet, such as RDMA (mana_ib_vf.inf).
    return [pscustomobject]@{
        vfBus       = 'PCI\VEN_1414&DEV_00BA'
        ethernet    = 'MANA_BUS\VEN_1414&ROLE_004C'
        nonEthernet = @{ 'MANA_BUS\VEN_1414&ROLE_0003' = 'RDMA' }
    }
}

function Test-ManaIdMatch {
    # True when hardware ID $A and $B name the same device, one possibly more specific at an '&' boundary.
    Param([string]$A, [string]$B)
    $A = $A.ToUpperInvariant(); $B = $B.ToUpperInvariant()
    return ($A -eq $B) -or $A.StartsWith("$B&") -or $B.StartsWith("$A&")
}

function Test-ManaPackageCoverage {
    # True when one of $Packages (of setup class $Class, if given) lists hardware ID $Id.
    Param([AllowEmptyCollection()][object[]]$Packages = @(), [Parameter(Mandatory = $true)][string]$Id, [string]$Class)
    ForEach ($pkg in @($Packages | Where-Object { $_ })) {
        if ($Class -and "$($pkg.class)" -ne $Class) { continue }
        ForEach ($hwid in @($pkg.hardwareIds)) {
            if ($hwid -and (Test-ManaIdMatch -A $Id -B $hwid)) { return $true }
        }
    }
    return $false
}

function Get-ManaDriveAssessment {
    # Turns the facts for one installation into problems, unknowns and a verdict.
    Param($Finding)

    # SERVICE_DISABLED. Any other start type lets Plug and Play load the driver when its device appears.
    $serviceDisabled = 4
    $problems = @()
    $unknowns = @()

    $netvsc = $Finding.netvsc
    if (-not $netvsc -or $netvsc.readError -or $null -eq $netvsc.present) { $unknowns += 'netvsc-state-unknown' }
    elseif (-not $netvsc.present) { $problems += 'synthetic-nic-driver-missing' }
    else {
        if ($netvsc.start -eq $serviceDisabled) { $problems += 'synthetic-nic-driver-disabled' }
        if ($netvsc.binaryPresent -eq $false) { $problems += 'synthetic-nic-driver-binary-missing' }
        elseif ($null -eq $netvsc.binaryPresent) { $unknowns += 'netvsc-binary-unknown' }
    }

    # Networking needs both the VF bus driver and a Net-class Ethernet driver. A store holding only some MANA
    # packages (only the RDMA package, for example) is not ready even before any MANA device has been seen. Only a
    # package whose payload is complete counts: one missing a declared binary cannot install the driver, and one whose
    # payload cannot be checked leaves the function unknown.
    $ids = Get-ManaFunctionId
    $usable = @(Get-ManaUsablePackage -Packages $Finding.manaPackages)
    $unverified = @($Finding.manaPackages | Where-Object { $_ -and "$($_.payload)" -eq 'unknown' })
    $incomplete = @($Finding.manaPackages | Where-Object { $_ -and "$($_.payload)" -eq 'incomplete' } | ForEach-Object { "$($_.package)" })
    if (-not $Finding.driverStoreFound) { $unknowns += 'driver-store-unreadable' }
    elseif (@($Finding.manaPackages).Count -eq 0) { $problems += 'mana-driver-missing' }
    else {
        ForEach ($function in @(@('mana-bus-driver-missing', $ids.vfBus, '', 'bus'), @('mana-ethernet-driver-missing', $ids.ethernet, 'Net', 'ethernet'))) {
            if (Test-ManaPackageCoverage -Packages $usable -Id $function[1] -Class $function[2]) { continue }
            if (Test-ManaPackageCoverage -Packages $unverified -Id $function[1] -Class $function[2]) { $unknowns += "mana-driver-payload-unknown:$($function[3])" }
            else { $problems += $function[0] }
        }
    }
    if ($Finding.Contains('systemHiveRead') -and -not $Finding.systemHiveRead) { $unknowns += 'system-hive-unreadable' }

    # CONFIGFLAG_REINSTALL: Plug and Play installs the device again at the next boot, copying the driver
    # binaries from the staged package and rewriting the service. CONFIGFLAG_DISABLED: the device is disabled and Plug
    # and Play does not start it.
    $reinstallFlag = 0x20
    $disabledFlag = 0x1
    $devices = @($Finding.manaDevices | Where-Object { $_ })
    $stagedServices = @($usable | ForEach-Object { $_.services })
    $optional = @()
    if ($Finding.Contains('manaDevicesRead') -and $Finding.manaDevicesRead -eq $false) { $unknowns += 'mana-devices-unknown' }
    ForEach ($device in $devices) {
        $parts = "$($device.path)" -split '\\'
        $deviceId = "$($parts[0])\$($parts[1])"
        $required = (Test-ManaIdMatch -A $deviceId -B $ids.ethernet) -or (Test-ManaIdMatch -A $deviceId -B $ids.vfBus)
        # A disabled VF or Ethernet function gives no MANA networking whatever its driver state.
        if ($required -and ([int]$device.configFlags -band $disabledFlag)) { $problems += "mana-device-disabled:$($device.path)" }
        if ($device.service) {
            if ("$($device.service)" -notmatch '^[A-Za-z0-9_.-]{1,64}$') { $unknowns += "mana-device-service-invalid:$($device.path)" }
            continue
        }
        if (Test-ManaDeviceDriverStaged -DevicePath $device.path -DeviceIds @($device.hardwareIds) -Packages $usable) {
            # A device Windows has already seen keeps its instance key. Without a driver and without the reinstall
            # flag, Plug and Play treats it as configured and never installs the driver staged for it.
            if (-not ([int]$device.configFlags -band $reinstallFlag)) { $problems += "mana-device-not-bound:$($device.path)" }
        }
        else {
            # A MANA_BUS child left without a driver is optional only when it is a known non-Ethernet function
            # (RDMA, for example). The Ethernet child and the VF itself are required, and a role this check does not
            # know cannot be assumed harmless.
            $nonEthernet = @($ids.nonEthernet.Keys | Where-Object { Test-ManaIdMatch -A $deviceId -B $_ }).Count -gt 0
            if ($nonEthernet) { $optional += $device.path }
            elseif ($required) { $problems += "mana-device-no-driver:$($device.path)" }
            else { $unknowns += "mana-device-role-unknown:$($device.path)" }
        }
    }
    ForEach ($svc in @($Finding.manaServices)) {
        if ($svc.readError) { $unknowns += "mana-service-unknown:$($svc.name)"; continue }
        if (-not $svc.present) {
            # Harmless only while no device has been installed for it: Plug and Play creates the service when the
            # MANA VF first appears. A device still bound to a deleted service has no driver until it is reinstalled.
            $bound = @($devices | Where-Object { $_.service -eq $svc.name })
            $pending = ($stagedServices -contains $svc.name) -and
                (@($bound | Where-Object { -not ([int]$_.configFlags -band $reinstallFlag) }).Count -eq 0)
            if ($bound.Count -and -not $pending) { $problems += "mana-driver-service-missing:$($svc.name)" }
            continue
        }
        if ($svc.start -eq $serviceDisabled) { $problems += "mana-driver-disabled:$($svc.name)" }
        if ($null -eq $svc.binaryPresent) { $unknowns += "mana-driver-binary-unknown:$($svc.name)" }
        elseif ($svc.binaryPresent -eq $false) {
            # Installing a staged package copies the binary back, so a missing binary is only a problem while no
            # staged package with a complete payload provides the service or a device bound to it will not be
            # reinstalled.
            $bound = @($devices | Where-Object { $_.service -eq $svc.name })
            $pending = ($stagedServices -contains $svc.name) -and
                (@($bound | Where-Object { -not ([int]$_.configFlags -band $reinstallFlag) }).Count -eq 0)
            if (-not $pending) { $problems += "mana-driver-binary-missing:$($svc.name)" }
        }
    }

    $verdict = if ($problems.Count) { 'NOT_READY' } elseif ($unknowns.Count) { 'UNKNOWN' } else { 'READY' }
    return [pscustomobject]@{ verdict = $verdict; problems = $problems; unknowns = $unknowns; optionalDevicesWithoutDriver = $optional; incompletePackages = $incomplete }
}

function Get-OverallVerdict {
    # One broken installation makes the disk not ready; otherwise any unknown blocks a READY claim.
    Param([AllowEmptyCollection()][string[]]$Verdicts)

    if (-not $Verdicts -or $Verdicts.Count -eq 0) { return 'UNKNOWN' }
    if ($Verdicts -contains 'NOT_READY') { return 'NOT_READY' }
    if ($Verdicts -contains 'UNKNOWN') { return 'UNKNOWN' }
    return 'READY'
}


function Get-OfflineManaDevice {
    # MANA device instances Windows has already enumerated: the VF (PCI\VEN_1414&DEV_00BA) and the devices its bus
    # driver creates (MANA_BUS\...). Each carries the bound service, if any, its ConfigFlags, and the IDs Plug and
    # Play matches drivers against (HardwareID then CompatibleIDs, upper-cased).
    Param([Parameter(Mandatory = $true)]$Reader, [Parameter(Mandatory = $true)][string]$ControlSet)

    $devices = @()
    ForEach ($bus in 'PCI', 'MANA_BUS') {
        $busKey = "$ControlSet\Enum\$bus"
        $ids = $Reader.GetSubKeyNames($busKey)
        ForEach ($id in @($ids)) {
            if (-not $id) { continue }
            if ($bus -eq 'PCI' -and $id -notmatch '^(?i)VEN_1414&DEV_00BA') { continue }
            ForEach ($instance in @($Reader.GetSubKeyNames("$busKey\$id"))) {
                if (-not $instance) { continue }
                $key = "$busKey\$id\$instance"
                $flags = $Reader.ReadDword($key, 'ConfigFlags')
                $matchIds = @(@($Reader.ReadMultiString($key, 'HardwareID')) + @($Reader.ReadMultiString($key, 'CompatibleIDs')) |
                        Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | ForEach-Object { $_.Trim().ToUpperInvariant() } | Select-Object -Unique)
                # The Driver value only locates version metadata, so a value that cannot be read is kept on the device
                # and never makes the readiness facts unreadable.
                $driverKey = $null
                $driverReadError = $null
                try { $driverKey = $Reader.ReadString($key, 'Driver') }
                catch { $driverReadError = $_.Exception.Message }
                $devices += [pscustomobject]@{
                    path            = "$bus\$id\$instance"
                    service         = $Reader.ReadString($key, 'Service')
                    configFlags     = $(if ($null -eq $flags) { 0 } else { [int]$flags })
                    hardwareIds     = $matchIds
                    driverKey       = $driverKey
                    driverReadError = $driverReadError
                    installedDriver = $null
                }
            }
        }
    }
    return $devices
}

function Get-OfflineInstalledDriver {
    # The driver Plug and Play installed on a device: its Enum key's Driver value names the software key
    # Control\Class\{class GUID}\nnnn, which records the version, date, INF and provider. $null only when the device
    # has no Driver value. A Driver value of another shape is not followed, and a referenced key without a version or
    # INF is a read error, so the device's version is unknown rather than skipped.
    Param([Parameter(Mandatory = $true)]$Reader, [Parameter(Mandatory = $true)][string]$ControlSet, [AllowNull()][AllowEmptyString()][string]$DriverKey)

    if ([string]::IsNullOrWhiteSpace($DriverKey)) { return $null }
    if ($DriverKey -notmatch '^\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}\\\d{4}$') {
        return [pscustomobject]@{ driverVersion = $null; driverDate = $null; infPath = $null; providerName = $null; readError = 'the Driver value is not a Control\Class key' }
    }
    $key = "$ControlSet\Control\Class\$DriverKey"
    $installed = [pscustomobject]@{
        driverVersion = $Reader.ReadString($key, 'DriverVersion')
        driverDate    = $Reader.ReadString($key, 'DriverDate')
        infPath       = $Reader.ReadString($key, 'InfPath')
        providerName  = $Reader.ReadString($key, 'ProviderName')
        readError     = $null
    }
    if (-not $installed.driverVersion -and -not $installed.infPath) { $installed.readError = "Control\Class\$DriverKey has no DriverVersion or InfPath" }
    return $installed
}

function ConvertTo-ManaDriverDate {
    # The date in an INF DriverVer ('01/02/2026,2.0.18.52'), or $null.
    Param([AllowNull()][AllowEmptyString()][string]$Text)
    $match = [regex]::Match("$Text", '^\s*(\d{1,2})[/-](\d{1,2})[/-](\d{4})\s*(?:,|$)')
    if (-not $match.Success) { return $null }
    try { return [datetime]::new([int]$match.Groups[3].Value, [int]$match.Groups[1].Value, [int]$match.Groups[2].Value) }
    catch { return $null }
}

function Select-ManaStagedDriver {
    # The version of the staged package Plug and Play would install from $Candidates, following its selection order:
    # the best-ranked match first (approximated by the position of the matched ID in the device's HardwareID then
    # CompatibleIDs list), then the newest DriverVer date, then the highest version. $DeviceIds are the device's IDs;
    # without them (no device seen yet) the rank cannot be known, so packages listing different IDs for $MatchId
    # resolve only when they carry the same version. Returns version $null with a reason when the package cannot be
    # established.
    # Assumption: the signer and feature-score parts of the Plug and Play rank are not modeled. Every MANA package is
    # Microsoft-signed and declares no feature score, so those parts tie and only the ID match decides the rank; the
    # update action (ADO 41141291) relies on this and must revisit it before accepting any other signer.
    Param([object[]]$Candidates, [AllowEmptyCollection()][string[]]$DeviceIds = @(), [string]$MatchId)

    $ids = @($DeviceIds | Where-Object { $_ } | ForEach-Object { "$_".ToUpperInvariant() })
    $ranked = @($Candidates | ForEach-Object {
            $infIds = @($_.hardwareIds | Where-Object { $_ } | ForEach-Object { "$_".ToUpperInvariant() })
            $rank = $null
            $key = ''
            if ($ids.Count) {
                $rank = @(for ($i = 0; $i -lt $ids.Count; $i++) { if ($infIds -ccontains $ids[$i]) { $i } })[0]
                # Matched only through the device's instance ID, which is not one of its HardwareID/CompatibleIDs:
                # ranked after every listed ID.
                if ($null -eq $rank) { $rank = $ids.Count }
            }
            else { $key = (@($infIds | Where-Object { Test-ManaIdMatch -A $MatchId -B $_ } | Sort-Object -Unique) -join '|') }
            [pscustomobject]@{ package = "$($_.package)"; version = (ConvertTo-ManaDriverVersion -Text "$($_.driverVer)"); date = (ConvertTo-ManaDriverDate -Text "$($_.driverVer)"); rank = $rank; key = $key }
        })
    $unreadable = @($ranked | Where-Object { -not $_.version })
    if ($unreadable.Count) { return [pscustomobject]@{ version = $null; package = $null; reason = "no readable DriverVer in $(@($unreadable | ForEach-Object { $_.package }) -join ', ')" } }

    if ($ids.Count) {
        $bestRank = @($ranked | ForEach-Object { $_.rank } | Sort-Object)[0]
        $best = @($ranked | Where-Object { $_.rank -eq $bestRank })
    }
    elseif (@($ranked | ForEach-Object { $_.key } | Sort-Object -Unique).Count -gt 1) {
        $distinct = @($ranked | ForEach-Object { $_.version } | Sort-Object -Unique)
        if ($distinct.Count -eq 1) { return [pscustomobject]@{ version = $distinct[0]; package = $ranked[0].package; reason = $null } }
        return [pscustomobject]@{ version = $null; package = $null; reason = "packages $(@($ranked | ForEach-Object { $_.package }) -join ', ') list different hardware IDs, so which one ranks first depends on a device not seen yet" }
    }
    else { $best = $ranked }

    if ($best.Count -gt 1) {
        $undated = @($best | Where-Object { -not $_.date })
        if ($undated.Count) { return [pscustomobject]@{ version = $null; package = $null; reason = "no readable DriverVer date in $(@($undated | ForEach-Object { $_.package }) -join ', ')" } }
    }
    $winner = @($best | Sort-Object -Property @{ Expression = { $_.date }; Descending = $true }, @{ Expression = { $_.version }; Descending = $true })[0]
    return [pscustomobject]@{ version = $winner.version; package = $winner.package; reason = $null }
}

function Get-ManaDriverVersionStatus {
    # Compares the MANA driver versions of one finding with the approved policy, or with $MinimumVersion when the
    # caller passes one. Only the drivers networking needs are evaluated, the VF bus and Ethernet drivers: the optional
    # RDMA function (mana_ib) and any unrecognized MANA_BUS child are listed but never counted. When any required device
    # has a driver installed, the lowest installed version counts, together with the staged package for a required
    # function that has no installed driver yet (evidence installed+driver-store). Otherwise the staged packages do:
    # for each required device already seen (matched by its own
    # HardwareID/CompatibleIDs), or else each required function (VF bus, Net-class Ethernet), the package Plug and
    # Play would select (Select-ManaStagedDriver: rank, then DriverVer date, then version), then the lowest across
    # them, so a newer package for one function cannot hide an older one for another. Status:
    #   not-installed  no MANA driver installed or staged for a required function
    #   not-evaluated  no minimum and no known-bad versions to compare with (also when a version cannot be read)
    #   compatible     at or above the minimum, if any, and not a known-bad version
    #   outdated / known-bad
    #   unknown        with a policy or minimum: a version could not be read, parsed or selected; or the facts could
    #                  not be read
    Param([Parameter(Mandatory = $true)]$Finding, [string]$MinimumVersion = '', $Policy = $ManaDriverVersionPolicy)

    $minimum = $(if ($MinimumVersion) { $MinimumVersion } else { "$($Policy.minimumVersion)" })
    $policySource = $(if ($MinimumVersion) { 'operator' } elseif ($Policy.source) { "$($Policy.source)" } else { 'none' })
    $knownBad = @($Policy.knownBad | Where-Object { $_ } | ForEach-Object { ConvertTo-ManaDriverVersion -Text "$_" } | Where-Object { $_ })
    $ids = Get-ManaFunctionId
    $optionalIds = @($ids.nonEthernet.Keys)

    $installed = @($Finding.manaDevices | Where-Object { $_.installedDriver } | ForEach-Object {
            $device = $_
            [pscustomobject]@{
                device       = $device.path
                version      = $device.installedDriver.driverVersion
                driverDate   = $device.installedDriver.driverDate
                infPath      = $device.installedDriver.infPath
                providerName = $device.installedDriver.providerName
                readError    = $device.installedDriver.readError
                optional     = [bool]@($optionalIds | Where-Object { "$($device.path)".ToUpperInvariant().StartsWith("$($_.ToUpperInvariant())\") -or "$($device.path)".ToUpperInvariant().StartsWith("$($_.ToUpperInvariant())&") }).Count
            }
        })
    # Only the VF bus and Ethernet drivers are evaluated, the same devices the staged path looks at: an RDMA or
    # unrecognized MANA_BUS child is listed but never counted.
    $functionOf = {
        Param([string]$Path)
        $parts = $Path -split '\\'
        $deviceId = "$($parts[0])\$($parts[1])"
        if (Test-ManaIdMatch -A $deviceId -B $ids.vfBus) { 'bus' } elseif (Test-ManaIdMatch -A $deviceId -B $ids.ethernet) { 'ethernet' }
    }
    $required = @($installed | Where-Object { & $functionOf "$($_.device)" })
    $installedFunctions = @($required | ForEach-Object { & $functionOf "$($_.device)" } | Sort-Object -Unique)
    $noPolicy = -not $minimum -and -not $knownBad.Count
    $usable = @(Get-ManaUsablePackage -Packages @($Finding.manaPackages))
    $stagedVersions = @($usable | ForEach-Object { ConvertTo-ManaDriverVersion -Text "$($_.driverVer)" } | Where-Object { $_ } | Sort-Object -Descending -Unique)
    # The usable packages Plug and Play could install, matched the way the readiness verdict matches them: for each
    # required device Windows has already seen, against that device's own HardwareID/CompatibleIDs; for a required
    # function with no device yet, against the function's ID.
    $seen = @($Finding.manaDevices | Where-Object { $_ } | ForEach-Object {
            $parts = "$($_.path)" -split '\\'
            $deviceId = "$($parts[0])\$($parts[1])"
            $function = $(if (Test-ManaIdMatch -A $deviceId -B $ids.vfBus) { 'bus' } elseif (Test-ManaIdMatch -A $deviceId -B $ids.ethernet) { 'ethernet' })
            if ($function) { [pscustomobject]@{ device = $_; deviceId = $deviceId; function = $function } }
        })
    $stagedTargets = @(ForEach ($function in @(@('bus', $ids.vfBus, ''), @('ethernet', $ids.ethernet, 'Net'))) {
            $classOk = @($usable | Where-Object { -not $function[2] -or "$($_.class)" -eq $function[2] })
            $devicesOfFunction = @($seen | Where-Object { $_.function -eq $function[0] })
            if ($devicesOfFunction.Count) {
                ForEach ($entry in $devicesOfFunction) {
                    $deviceIds = @($entry.device.hardwareIds | Where-Object { $_ })
                    $candidates = @($classOk | Where-Object { Test-ManaDeviceDriverStaged -DevicePath $entry.device.path -DeviceIds $deviceIds -Packages @($_) })
                    if ($candidates.Count) { [pscustomobject]@{ function = $function[0]; name = "$($entry.device.path)"; candidates = $candidates; deviceIds = $deviceIds; matchId = $entry.deviceId } }
                }
            }
            else {
                $candidates = @($usable | Where-Object { Test-ManaPackageCoverage -Packages @($_) -Id $function[1] -Class $function[2] })
                if ($candidates.Count) { [pscustomobject]@{ function = $function[0]; name = $function[0]; candidates = $candidates; deviceIds = @(); matchId = $function[1] } }
            }
        })

    $result = [ordered]@{
        status           = 'unknown'
        evidenceSource   = 'none'
        evaluatedVersion = $null
        installed        = $installed
        stagedVersions   = @($stagedVersions | ForEach-Object { "$_" })
        minimumVersion   = $(if ($minimum) { $minimum } else { $null })
        policySource     = $policySource
        reason           = $null
    }

    if ($minimum -and -not (Test-ManaDriverVersionText -Text $minimum)) { $result.reason = "the minimum version '$minimum' is not a version"; return $result }
    if (-not $Finding.systemHiveRead) { $result.reason = 'the SYSTEM hive could not be read'; return $result }

    # A version that cannot be read or selected is unknown only when there is something to compare it with; with no
    # minimum and no known-bad versions it is not-evaluated, keeping the reason, so an empty policy raises no noise.
    $cannotEvaluate = {
        Param([string]$Reason)
        $result.reason = $Reason
        if ($noPolicy) { $result.status = 'not-evaluated' }
        return $result
    }
    if ($required.Count) {
        $result.evidenceSource = 'installed'
        $unreadable = @($required | Where-Object { -not (ConvertTo-ManaDriverVersion -Text "$($_.version)") })
        if ($unreadable.Count) { return (& $cannotEvaluate "no readable DriverVersion for $(@($unreadable | ForEach-Object { $_.device }) -join ', ')") }
        $versions = @($required | ForEach-Object { ConvertTo-ManaDriverVersion -Text "$($_.version)" })
        # A required function with no installed driver yet (the bus installed, the Ethernet child not) gets the staged
        # package Plug and Play will install for it at the next boot, so an older staged package is not missed.
        ForEach ($target in @($stagedTargets | Where-Object { $installedFunctions -notcontains $_.function })) {
            $result.evidenceSource = 'installed+driver-store'
            $selected = Select-ManaStagedDriver -Candidates $target.candidates -DeviceIds $target.deviceIds -MatchId $target.matchId
            if (-not $selected.version) { return (& $cannotEvaluate "the staged driver for $($target.name) cannot be established: $($selected.reason)") }
            $versions += $selected.version
        }
    }
    elseif ($stagedTargets.Count) {
        $result.evidenceSource = 'driver-store'
        $versions = @()
        ForEach ($target in $stagedTargets) {
            $selected = Select-ManaStagedDriver -Candidates $target.candidates -DeviceIds $target.deviceIds -MatchId $target.matchId
            if (-not $selected.version) { return (& $cannotEvaluate "the staged driver for $($target.name) cannot be established: $($selected.reason)") }
            $versions += $selected.version
        }
    }
    elseif (-not $Finding.driverStoreFound) { $result.reason = 'the driver store could not be read'; return $result }
    else { $result.status = 'not-installed'; return $result }

    $lowest = @($versions | Sort-Object)[0]
    $result.evaluatedVersion = "$lowest"
    $bad = @($versions | Where-Object { $knownBad -contains $_ })
    if ($bad.Count) { $result.status = 'known-bad'; $result.reason = "$($bad[0]) is a known-bad MANA driver version" }
    elseif ($minimum -and $lowest -lt (ConvertTo-ManaDriverVersion -Text $minimum)) { $result.status = 'outdated'; $result.reason = "$lowest is below the minimum $minimum" }
    elseif ($minimum -or $knownBad.Count) { $result.status = 'compatible' }
    else { $result.status = 'not-evaluated' }
    return $result
}

function Resolve-ManaBootControlSet {
    # The control set the next normal boot uses, and the one Select\Current names. Windows boots Select\Default unless
    # Last Known Good is chosen, so Default is the configuration MANA readiness depends on; a Default that is absent or
    # 0 means Current. A selection that is not a control set number (1-999) present in the hive throws, so the SYSTEM
    # facts are unknown rather than read from a control set Windows will not boot.
    Param([Parameter(Mandatory = $true)]$Reader)

    $resolve = {
        Param([string]$Name, $Number)
        if ([int64]$Number -lt 1 -or [int64]$Number -gt 999) { throw "Select\$Name is $Number, not a control set number (1-999)." }
        $set = 'ControlSet{0:D3}' -f [int64]$Number
        if ($null -eq $Reader.GetSubKeyNames($set)) { throw "Select\$Name names $set, which is not in the SYSTEM hive." }
        return $set
    }
    $current = $Reader.ReadDword('Select', 'Current')
    if ($null -eq $current) { throw 'Select\Current is missing from the SYSTEM hive.' }
    $currentSet = & $resolve 'Current' $current
    $default = $Reader.ReadDword('Select', 'Default')
    $nextBoot = $(if ($null -eq $default -or $default -eq 0) { $currentSet } else { & $resolve 'Default' $default })
    return [pscustomobject]@{ current = $currentSet; nextBoot = $nextBoot }
}

function Get-ManaOfflineAssessment {
    # Gathers every MANA readiness fact for the Windows installation at $WindowsRoot (e.g. F:\Windows).
    # $MinimumManaDriverVersion, when given, replaces the policy minimum for the version status only.
    Param([Parameter(Mandatory = $true)][string]$WindowsRoot, [string]$MinimumManaDriverVersion = '')

    $finding = [ordered]@{
        windowsRoot      = $WindowsRoot
        productName      = $null
        currentBuild     = $null
        displayVersion   = $null
        architecture     = $null
        controlSet       = $null
        currentControlSet = $null
        systemHiveRead   = $false
        netvsc           = $null
        driverStoreFound = $false
        manaPackages     = @()
        manaServices     = @()
        manaDevices      = @()
        manaDevicesRead  = $false
        mellanoxPackages = @()
        verdict          = 'UNKNOWN'
        problems         = @()
        unknowns         = @()
        optionalDevicesWithoutDriver = @()
        incompletePackages = @()
        manaDriverVersion = $null
        readWarnings     = @()
    }

    try {
        $software = Open-OfflineRegistryReader -Path "$WindowsRoot\System32\config\SOFTWARE"
        try {
            $versionKey = 'Microsoft\Windows NT\CurrentVersion'
            $finding.productName = $software.ReadString($versionKey, 'ProductName')
            $finding.currentBuild = $software.ReadString($versionKey, 'CurrentBuild')
            $finding.displayVersion = $software.ReadString($versionKey, 'DisplayVersion')
        }
        finally { $software.Dispose() }
    }
    catch {
        $finding.readWarnings += "could not read the OS version from the SOFTWARE hive: $($_.Exception.Message)"
    }

    try {
        $mana = Get-OfflineDriverPackage -WindowsRoot $WindowsRoot -InfPrefix 'mana'
        $finding.driverStoreFound = $mana.repositoryFound
        $finding.manaPackages = @($mana.packages)
    }
    catch {
        # A package that cannot be read leaves the MANA services unknown, so the store is reported as unreadable.
        $finding.readWarnings += "could not read the MANA driver packages: $($_.Exception.Message)"
    }
    try {
        # Mellanox packages are informational; their long hardware-ID lists would only bloat the evidence line.
        $finding.mellanoxPackages = @((Get-OfflineDriverPackage -WindowsRoot $WindowsRoot -InfPrefix 'mlx').packages |
                Select-Object package, inf, driverVer)
    }
    catch {
        $finding.readWarnings += "could not read the Mellanox driver packages: $($_.Exception.Message)"
    }

    try {
        $system = Open-OfflineRegistryReader -Path "$WindowsRoot\System32\config\SYSTEM"
        try {
            # The SYSTEM facts come from the control set the next normal boot uses (Select\Default), which Repair
            # also changes. A Current that differs is reported, because the running configuration was a different one.
            $selection = Resolve-ManaBootControlSet -Reader $system
            $controlSet = $selection.nextBoot
            $finding.controlSet = $controlSet
            $finding.currentControlSet = $selection.current
            if ($selection.current -ne $controlSet) {
                $finding.readWarnings += "Select\Current names $($selection.current) but the next normal boot uses Select\Default $controlSet; $controlSet was assessed."
            }
            $finding.architecture = $system.ReadString("$controlSet\Control\Session Manager\Environment", 'PROCESSOR_ARCHITECTURE')
            $finding.netvsc = Get-OfflineServiceState -Reader $system -ControlSet $controlSet -ServiceName 'netvsc' -WindowsRoot $WindowsRoot
            $finding.manaDevices = @(Get-OfflineManaDevice -Reader $system -ControlSet $controlSet)
            # The installed driver version is informational: a key that cannot be read is recorded on its device and
            # never makes the readiness facts unknown.
            ForEach ($device in $finding.manaDevices) {
                try {
                    if ($device.driverReadError) { throw "the Driver value could not be read: $($device.driverReadError)" }
                    $device.installedDriver = Get-OfflineInstalledDriver -Reader $system -ControlSet $controlSet -DriverKey $device.driverKey
                }
                catch {
                    $device.installedDriver = [pscustomobject]@{ driverVersion = $null; driverDate = $null; infPath = $null; providerName = $null; readError = $_.Exception.Message }
                    $finding.readWarnings += "could not read the installed driver of $($device.path): $($_.Exception.Message)"
                }
            }
            # Services named by the packages, plus any service a seen MANA device is still bound to: a device bound
            # to a service whose key was deleted has no driver.
            $serviceNames = @(@($finding.manaPackages | ForEach-Object { $_.services }) +
                @($finding.manaDevices | Where-Object { "$($_.service)" -match '^[A-Za-z0-9_.-]{1,64}$' } | ForEach-Object { "$($_.service)" }) |
                    Where-Object { $_ } | Sort-Object -Unique)
            $finding.manaServices = @($serviceNames | ForEach-Object {
                    Get-OfflineServiceState -Reader $system -ControlSet $controlSet -ServiceName $_ -WindowsRoot $WindowsRoot
                })
        }
        finally { $system.Dispose() }
        # Set only after the reader closed cleanly: a failed close means the facts cannot be relied on.
        $finding.manaDevicesRead = $true
        $finding.systemHiveRead = $true
    }
    catch {
        $finding.manaDevicesRead = $false
        $finding.systemHiveRead = $false
        $finding.readWarnings += "could not read the SYSTEM hive: $($_.Exception.Message)"
    }

    $assessment = Get-ManaDriveAssessment -Finding $finding
    $finding.verdict = $assessment.verdict
    $finding.problems = @($assessment.problems)
    $finding.unknowns = @($assessment.unknowns)
    $finding.optionalDevicesWithoutDriver = @($assessment.optionalDevicesWithoutDriver)
    $finding.incompletePackages = @($assessment.incompletePackages)
    $finding.manaDriverVersion = Get-ManaDriverVersionStatus -Finding ([pscustomobject]$finding) -MinimumVersion $MinimumManaDriverVersion
    return $finding
}
