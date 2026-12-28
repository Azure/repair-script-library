# Fixture tests for win-detect-mana-readiness.ps1.
# Run from the repository root (works in Windows PowerShell 5.1 and PowerShell 7):
#   pwsh -NoProfile -File ./tests/test-win-detect-mana-readiness.ps1
#
# The detector's functions are extracted with the PowerShell parser and exercised against a temporary
# driver store and an in-memory stand-in for the offreg reader. Creating real hive files needs
# SeBackupPrivilege, and the reader itself is covered by OfflineRepairCommon's own consumers.

$ErrorActionPreference = 'Stop'
$repositoryRoot = Split-Path $PSScriptRoot -Parent
$sourceScript = Join-Path $repositoryRoot 'src/windows/win-detect-mana-readiness.ps1'
$sourceText = Get-Content -LiteralPath $sourceScript -Raw

function Assert-True {
    Param([bool]$Condition, [string]$Message)
    if (-not $Condition) { throw "ASSERTION FAILED: $Message" }
}

function Assert-Equal {
    Param($Expected, $Actual, [string]$Message)
    if ("$Expected" -ne "$Actual") { throw "ASSERTION FAILED: $Message (expected '$Expected', got '$Actual')" }
}

$helperPath = Join-Path $repositoryRoot 'src/windows/common/helpers/ManaReadiness.ps1'
$helperText = Get-Content -LiteralPath $helperPath -Raw
ForEach ($path in $sourceScript, $helperPath) {
    $parseErrors = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$null, [ref]$parseErrors)
    Assert-True ($parseErrors.Count -eq 0) "$path must parse cleanly: $($parseErrors | Out-String)"
}
. $helperPath
ForEach ($name in 'Get-InfDriverFact', 'Get-OfflineDriverPackage', 'Resolve-ManaServiceBinaryPath', 'Get-OfflineServiceState', 'Get-ManaDriveAssessment', 'Get-OverallVerdict', 'Get-ManaOfflineAssessment', 'ConvertTo-ManaDriverVersion', 'Get-OfflineInstalledDriver', 'Get-ManaDriverVersionStatus') {
    Assert-True ([bool](Get-Command $name -ErrorAction SilentlyContinue)) "ManaReadiness.ps1 must define $name."
}
# The helper is also dot-sourced by win-fix-mana-driver next to Use-OfflineRegistryHive.ps1; a shared name would
# silently replace one of the two definitions.
$registryHelperText = Get-Content -LiteralPath (Join-Path $repositoryRoot 'src/windows/common/helpers/Use-OfflineRegistryHive.ps1') -Raw
ForEach ($fn in [regex]::Matches($helperText, '(?m)^function ([\w-]+)')) {
    Assert-True ($registryHelperText -notmatch "(?m)^function $([regex]::Escape($fn.Groups[1].Value))\b") "ManaReadiness.ps1 must not redefine $($fn.Groups[1].Value)."
}
# --- INF parsing --------------------------------------------------------------------------------
# Synthetic INF: exercises the syntax the parser must survive, not a copy of a real MANA INF.
$inf = @(
    '; a comment line',
    '[Version]',
    'Signature   = "$WINDOWS NT$"',
    'DriverVer   = 01/02/2026,2.0.18.52 ; trailing comment',
    'Class       = Net',
    '[Example.Services]',
    'AddService = %ServiceName%, 0x00000002, Example_Service_Inst',
    '[MSFT.NTamd64]',
    '%Desc% = Example.ndi, PCI\VEN_1414&DEV_00BA',
    '%Desc2%=Other.ndi, mana_bus\VEN_1414&ROLE_004c, %CompatId%',
    'AddService = , 0x00000002   ; null service installs nothing',
    'addservice = "quoted;svc", 2, Other_Inst',
    '[Example_Service_Inst]',
    'ServiceBinary = %13%\example.sys',
    '[Strings]',
    'ServiceName = "examplesvc"',
    'CompatId = "mana_bus\VEN_1414&ROLE_004c_d"'
)
$facts = Get-InfDriverFact -Lines $inf
Assert-Equal '01/02/2026,2.0.18.52' $facts.driverVer 'DriverVer must be read from [Version] with the comment stripped.'
Assert-Equal 'examplesvc,quoted;svc' ($facts.services -join ',') 'AddService names must expand [Strings] tokens, keep quoted semicolons, and skip the null service.'
Assert-Equal 'example.sys' ($facts.serviceBinaries -join ',') 'ServiceBinary must resolve to the binary file name.'
Assert-Equal 'Net' $facts.class 'The setup class is read from [Version].'
Assert-Equal 'PCI\VEN_1414&DEV_00BA,MANA_BUS\VEN_1414&ROLE_004C,MANA_BUS\VEN_1414&ROLE_004C_D' ($facts.hardwareIds -join ',') 'Model lines yield upper-cased hardware and compatible IDs, with [Strings] tokens expanded.'
$hwPkg = @([pscustomobject]@{ hardwareIds = $facts.hardwareIds })
Assert-True (Test-ManaDeviceDriverStaged -DevicePath 'PCI\VEN_1414&DEV_00BA&SUBSYS_00B91414&REV_00\5&a&0&0' -Packages $hwPkg) 'A less specific INF ID matches a more specific device ID at an & boundary.'
Assert-True (-not (Test-ManaDeviceDriverStaged -DevicePath 'PCI\VEN_1414&DEV_00BAX\1' -Packages $hwPkg)) 'An INF ID must not match across an ID boundary.'
Assert-True (-not (Test-ManaDeviceDriverStaged -DevicePath 'MANA_BUS\VEN_1414&ROLE_0003\1' -Packages $hwPkg)) 'A device no package lists has no staged driver.'
# Plug and Play matches an INF ID against the device's HardwareID and CompatibleIDs, not its instance ID: a
# revision-specific INF ID is not a prefix of an instance ID that also carries SUBSYS.
$vfInstance = 'PCI\VEN_1414&DEV_00BA&SUBSYS_00B91414&REV_00\5&a&0&0'
$vfIds = @('PCI\VEN_1414&DEV_00BA&SUBSYS_00B91414&REV_00', 'PCI\VEN_1414&DEV_00BA&SUBSYS_00B91414', 'PCI\VEN_1414&DEV_00BA&CC_020000', 'pci\ven_1414&dev_00ba&rev_00', 'PCI\VEN_1414&DEV_00BA', 'PCI\VEN_1414&CC_020000')
$revPkg = @([pscustomobject]@{ hardwareIds = @('PCI\VEN_1414&DEV_00BA&REV_00') })
Assert-True (-not (Test-ManaDeviceDriverStaged -DevicePath $vfInstance -Packages $revPkg)) 'Without the device''s ID lists a revision-specific INF ID cannot be matched (the reviewed false negative).'
Assert-True (Test-ManaDeviceDriverStaged -DevicePath $vfInstance -DeviceIds $vfIds -Packages $revPkg) 'A revision-specific INF ID matches a device whose IDs list it, in any case.'
Assert-True (Test-ManaDeviceDriverStaged -DevicePath $vfInstance -DeviceIds $vfIds -Packages $hwPkg) 'The VEN/DEV INF ID matches the device''s listed VEN/DEV ID.'
Assert-True (-not (Test-ManaDeviceDriverStaged -DevicePath $vfInstance -DeviceIds @('PCI\VEN_1414&DEV_00BA&SUBSYS_00B91414&REV_00') -Packages $hwPkg)) 'An INF ID the device does not list does not match, even when it is a prefix of the instance ID.'
Assert-True (-not (Test-ManaDeviceDriverStaged -DevicePath 'PCI\VEN_1414&DEV_00BAX\1' -DeviceIds @('PCI\VEN_1414&DEV_00BAX') -Packages $hwPkg)) 'An INF ID must not match across an ID boundary when the device IDs are known.'
Assert-True (-not (Test-ManaDeviceDriverStaged -DevicePath $vfInstance -DeviceIds @('PCI\VEN_1414&DEV_00BA&REV_00&X') -Packages $revPkg)) 'A listed ID matches exactly, never as a prefix.'
Assert-Equal 0 @((Get-InfDriverFact -Lines @()).services).Count 'An empty INF must yield no services.'
Write-Host 'PASS: INF parsing (DriverVer, AddService with [Strings] expansion, null service, quoted semicolons, ServiceBinary).'

# --- Driver store discovery ---------------------------------------------------------------------
$fixtureRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("mana-win-fixture-" + [guid]::NewGuid().ToString('N'))
try {
    $windowsRoot = Join-Path $fixtureRoot 'Windows'
    $store = Join-Path $windowsRoot 'System32\DriverStore\FileRepository'
    $manaPkg = Join-Path $store 'manavf.inf_amd64_0123456789abcdef'
    $mlxPkg = Join-Path $store 'mlx5.inf_amd64_fedcba9876543210'
    $emptyPkg = Join-Path $store 'mana_bus_vf.inf_amd64_00000000'
    $otherPkg = Join-Path $store 'netvsc.inf_amd64_11111111'
    $drivers = Join-Path $windowsRoot 'System32\drivers'
    ForEach ($dir in $manaPkg, $mlxPkg, $emptyPkg, $otherPkg, $drivers) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    Set-Content -LiteralPath (Join-Path $manaPkg 'manavf.inf') -Value $inf
    Set-Content -LiteralPath (Join-Path $mlxPkg 'mlx5.inf') -Value @('[Version]', 'DriverVer = 01/01/2024,1.0.0.0', '[S]', 'AddService = mlxsvc, 2, I')
    Set-Content -LiteralPath (Join-Path $otherPkg 'netvsc.inf') -Value @('[S]', 'AddService = netvsc, 2, I')
    Set-Content -LiteralPath (Join-Path $drivers 'netvsc.sys') -Value 'x'

    $mana = Get-OfflineDriverPackage -WindowsRoot $windowsRoot -InfPrefix 'mana'
    Assert-True $mana.repositoryFound 'The driver store must be found.'
    Assert-Equal 'manavf.inf_amd64_0123456789abcdef' (@($mana.packages).package -join ',') 'Only MANA packages with an INF present are returned; a directory without its INF is skipped.'
    Assert-Equal 'examplesvc,quoted;svc' (@($mana.packages)[0].services -join ',') 'Package services come from the INF.'
    Assert-Equal 'mlx5.inf_amd64_fedcba9876543210' (@((Get-OfflineDriverPackage -WindowsRoot $windowsRoot -InfPrefix 'mlx').packages).package -join ',') 'Mellanox packages are found with their own prefix.'
    Assert-Equal 'incomplete' @($mana.packages)[0].payload 'A package without the binary its INF declares is incomplete.'
    Assert-Equal 'example.sys' (@($mana.packages)[0].missingBinaries -join ',') 'The missing binary is named.'
    New-Item -ItemType Directory -Path (Join-Path $manaPkg 'amd64') -Force | Out-Null
    Set-Content -LiteralPath (Join-Path $manaPkg 'amd64\EXAMPLE.SYS') -Value 'x'
    Assert-Equal 'complete' @((Get-OfflineDriverPackage -WindowsRoot $windowsRoot -InfPrefix 'mana').packages)[0].payload 'A binary in a subdirectory, in any case, completes the payload.'
    Assert-Equal 'unknown' @((Get-OfflineDriverPackage -WindowsRoot $windowsRoot -InfPrefix 'mlx').packages)[0].payload 'An INF without ServiceBinary has a payload that cannot be checked.'

    $missingStore = Get-OfflineDriverPackage -WindowsRoot (Join-Path $fixtureRoot 'NoWindows') -InfPrefix 'mana'
    Assert-True (-not $missingStore.repositoryFound) 'A missing driver store must be reported as not found, not as no packages.'
    Write-Host 'PASS: driver store discovery (MANA, Mellanox, INF-less directory, missing store, payload complete/incomplete/unknown).'

    # --- ImagePath mapping --------------------------------------------------------------------------
    Assert-Equal "$windowsRoot\System32\drivers\netvsc.sys" (Resolve-ManaServiceBinaryPath -WindowsRoot $windowsRoot -ServiceName 'netvsc' -ImagePath '\SystemRoot\System32\drivers\netvsc.sys') '\SystemRoot must map to the attached disk.'
    Assert-Equal "$windowsRoot\System32\drivers\a.sys" (Resolve-ManaServiceBinaryPath -WindowsRoot $windowsRoot -ServiceName 'a' -ImagePath 'System32\drivers\a.sys') 'A System32-relative path must map to the attached disk.'
    Assert-Equal "$windowsRoot\System32\drivers\b.sys" (Resolve-ManaServiceBinaryPath -WindowsRoot $windowsRoot -ServiceName 'b' -ImagePath '\??\C:\Windows\System32\drivers\b.sys') 'An absolute C:\Windows path must map to the attached disk, never the repair VM.'
    Assert-Equal "$windowsRoot\System32\drivers\c.sys" (Resolve-ManaServiceBinaryPath -WindowsRoot $windowsRoot -ServiceName 'c' -ImagePath $null) 'A missing ImagePath defaults to System32\drivers\<service>.sys.'
    Assert-Equal '' "$(Resolve-ManaServiceBinaryPath -WindowsRoot $windowsRoot -ServiceName 'd' -ImagePath 'D:\Vendor\d.sys')" 'An unmappable path must not be guessed.'
    Write-Host 'PASS: ImagePath mapping never resolves to the repair VM.'

    # --- Service state through an offreg stand-in ---------------------------------------------------
    function New-FakeReader {
        Param([hashtable]$Values)
        $reader = [pscustomobject]@{ Values = $Values }
        $read = {
            Param($key, $name)
            $id = "$key|$name"
            if (-not $this.Values.ContainsKey($id)) { return $null }
            $value = $this.Values[$id]
            if ($value -is [System.Exception]) { throw $value }
            return $value
        }
        $reader | Add-Member -MemberType ScriptMethod -Name ReadDword -Value $read
        $reader | Add-Member -MemberType ScriptMethod -Name ReadString -Value $read
        return $reader
    }
    $reader = New-FakeReader @{
        'ControlSet001\Services\netvsc|Start'      = [uint32]3
        'ControlSet001\Services\netvsc|Type'       = [uint32]1
        'ControlSet001\Services\netvsc|ImagePath'  = '\SystemRoot\System32\drivers\netvsc.sys'
        'ControlSet001\Services\gone|Start'        = [uint32]3
        'ControlSet001\Services\gone|ImagePath'    = 'System32\drivers\gone.sys'
        'ControlSet001\Services\corrupt|Start'     = [System.IO.InvalidDataException]::new('not a registry DWORD')
        'ControlSet001\Services\nostart|Type'      = [uint32]1
        'ControlSet001\Services\nostart|ImagePath' = '\SystemRoot\System32\drivers\netvsc.sys'
        'ControlSet001\Services\badstart|Start'    = [uint32]7
    }
    $netvsc = Get-OfflineServiceState -Reader $reader -ControlSet 'ControlSet001' -ServiceName 'netvsc' -WindowsRoot $windowsRoot
    Assert-True ($netvsc.present -and $netvsc.start -eq 3 -and $netvsc.binaryPresent) 'A healthy service must be present with its binary.'
    $gone = Get-OfflineServiceState -Reader $reader -ControlSet 'ControlSet001' -ServiceName 'gone' -WindowsRoot $windowsRoot
    Assert-True ($gone.present -and $gone.binaryPresent -eq $false) 'A service whose binary is missing must say so.'
    $absent = Get-OfflineServiceState -Reader $reader -ControlSet 'ControlSet001' -ServiceName 'absent' -WindowsRoot $windowsRoot
    Assert-True ($absent.present -eq $false -and $null -eq $absent.binaryPresent) 'An absent service key must be reported as not present.'
    $corrupt = Get-OfflineServiceState -Reader $reader -ControlSet 'ControlSet001' -ServiceName 'corrupt' -WindowsRoot $windowsRoot
    Assert-True ($corrupt.readError -and $null -eq $corrupt.present) 'A read failure must be unknown, never absent.'
    $noStart = Get-OfflineServiceState -Reader $reader -ControlSet 'ControlSet001' -ServiceName 'nostart' -WindowsRoot $windowsRoot
    Assert-True ($noStart.readError -match 'Start') 'An existing service without a Start value must be unknown, even with a healthy binary.'
    $badStart = Get-OfflineServiceState -Reader $reader -ControlSet 'ControlSet001' -ServiceName 'badstart' -WindowsRoot $windowsRoot
    Assert-True ($badStart.readError -match 'Start') 'A Start value outside 0..4 must be unknown.'
    Assert-Equal 'UNKNOWN' (Get-ManaDriveAssessment -Finding ([ordered]@{ netvsc = $noStart; driverStoreFound = $true; manaPackages = @([pscustomobject]@{ class = 'System'; hardwareIds = @('PCI\VEN_1414&DEV_00BA') }, [pscustomobject]@{ class = 'Net'; hardwareIds = @('MANA_BUS\VEN_1414&ROLE_004C') }); manaServices = @() })).verdict 'A netvsc service without Start makes the verdict unknown.'
    Write-Host 'PASS: service state (healthy, missing binary, absent key, read failure, missing or invalid Start).'

    # --- An unreadable driver package is unknown, not fatal -----------------------------------------
    function Open-OfflineRegistryReader { Param($Path) throw 'hive not available in this test' }
    function Get-Content { throw [System.UnauthorizedAccessException]::new('Access to the path is denied.') }
    try { $unreadable = Get-ManaOfflineAssessment -WindowsRoot $windowsRoot }
    finally { Remove-Item -Path Function:\Get-Content, Function:\Open-OfflineRegistryReader }
    Assert-True (-not $unreadable.driverStoreFound -and @($unreadable.manaPackages).Count -eq 0) 'A driver package that cannot be read must not be reported as a readable store.'
    Assert-True (@($unreadable.unknowns) -contains 'driver-store-unreadable') 'An unreadable driver store must be an unknown.'
    Assert-True (@($unreadable.readWarnings | Where-Object { $_ -match 'MANA driver packages' }).Count -eq 1) 'The read failure must be returned as a warning for the caller to log.'
    Write-Host 'PASS: an unreadable driver package makes the assessment UNKNOWN instead of stopping the run.'
}
finally {
    Remove-Item -LiteralPath $fixtureRoot -Recurse -Force -ErrorAction SilentlyContinue
}

# --- Verdicts -------------------------------------------------------------------------------------
$busPkg = [pscustomobject]@{ package = 'mana_bus_vf.inf_x'; class = 'System'; services = @('mana_bus'); hardwareIds = @('PCI\VEN_1414&DEV_00BA') }
$netPkg = [pscustomobject]@{ package = 'manavf.inf_x'; class = 'Net'; services = @('Mana'); hardwareIds = @('MANA_BUS\VEN_1414&ROLE_004C') }
$rdmaPkg = [pscustomobject]@{ package = 'mana_ib_vf.inf_x'; class = 'RDMA'; services = @('mana_ib'); hardwareIds = @('MANA_BUS\VEN_1414&ROLE_0003') }
function New-Finding {
    Param($Netvsc, [bool]$StoreFound = $true, [object[]]$Packages = @($busPkg, $netPkg), [object[]]$Services = @())
    [ordered]@{ netvsc = $Netvsc; driverStoreFound = $StoreFound; manaPackages = $Packages; manaServices = $Services }
}
$okNetvsc = @{ present = $true; start = 3; binaryPresent = $true; readError = $null }

$cases = @(
    @{ Name = 'ready'; Finding = (New-Finding $okNetvsc); Verdict = 'READY'; Problems = '' },
    @{ Name = 'MANA service not installed yet'; Finding = (New-Finding $okNetvsc -Services @(@{ name = 'm'; present = $false })); Verdict = 'READY'; Problems = '' },
    @{ Name = 'netvsc disabled'; Finding = (New-Finding @{ present = $true; start = 4; binaryPresent = $true }); Verdict = 'NOT_READY'; Problems = 'synthetic-nic-driver-disabled' },
    @{ Name = 'netvsc missing'; Finding = (New-Finding @{ present = $false }); Verdict = 'NOT_READY'; Problems = 'synthetic-nic-driver-missing' },
    @{ Name = 'netvsc binary missing'; Finding = (New-Finding @{ present = $true; start = 3; binaryPresent = $false }); Verdict = 'NOT_READY'; Problems = 'synthetic-nic-driver-binary-missing' },
    @{ Name = 'MANA package missing'; Finding = (New-Finding $okNetvsc -Packages @()); Verdict = 'NOT_READY'; Problems = 'mana-driver-missing' },
    @{ Name = 'MANA service disabled'; Finding = (New-Finding $okNetvsc -Services @(@{ name = 'm'; present = $true; start = 4; binaryPresent = $true })); Verdict = 'NOT_READY'; Problems = 'mana-driver-disabled:m' },
    @{ Name = 'SYSTEM hive unreadable'; Finding = (New-Finding $null); Verdict = 'UNKNOWN'; Problems = '' },
    @{ Name = 'driver store unreadable'; Finding = (New-Finding $okNetvsc -StoreFound $false -Packages @()); Verdict = 'UNKNOWN'; Problems = '' },
    @{ Name = 'MANA service read failure'; Finding = (New-Finding $okNetvsc -Services @(@{ name = 'm'; readError = 'x' })); Verdict = 'UNKNOWN'; Problems = '' },
    @{ Name = 'MANA service binary not resolvable'; Finding = (New-Finding $okNetvsc -Services @(@{ name = 'm'; present = $true; start = 3; binaryPresent = $null })); Verdict = 'UNKNOWN'; Problems = '' },
    @{ Name = 'only the RDMA package staged'; Finding = (New-Finding $okNetvsc -Packages @($rdmaPkg)); Verdict = 'NOT_READY'; Problems = 'mana-bus-driver-missing;mana-ethernet-driver-missing' },
    @{ Name = 'only the bus package staged'; Finding = (New-Finding $okNetvsc -Packages @($busPkg)); Verdict = 'NOT_READY'; Problems = 'mana-ethernet-driver-missing' },
    @{ Name = 'Ethernet ID listed by a non-Net package'; Finding = (New-Finding $okNetvsc -Packages @($busPkg, [pscustomobject]@{ package = 'x'; class = 'System'; hardwareIds = @('MANA_BUS\VEN_1414&ROLE_004C') })); Verdict = 'NOT_READY'; Problems = 'mana-ethernet-driver-missing' },
    @{ Name = 'bus package with an incomplete payload'; Finding = (New-Finding $okNetvsc -Packages @(([pscustomobject]@{ package = 'b'; class = 'System'; hardwareIds = @('PCI\VEN_1414&DEV_00BA'); payload = 'incomplete' }), $netPkg)); Verdict = 'NOT_READY'; Problems = 'mana-bus-driver-missing' },
    @{ Name = 'Ethernet package payload not checkable'; Finding = (New-Finding $okNetvsc -Packages @($busPkg, [pscustomobject]@{ package = 'n'; class = 'Net'; hardwareIds = @('MANA_BUS\VEN_1414&ROLE_004C'); payload = 'unknown' })); Verdict = 'UNKNOWN'; Problems = '' },
    @{ Name = 'only the Ethernet package staged'; Finding = (New-Finding $okNetvsc -Packages @($netPkg)); Verdict = 'NOT_READY'; Problems = 'mana-bus-driver-missing' }
)
ForEach ($case in $cases) {
    $result = Get-ManaDriveAssessment -Finding $case.Finding
    Assert-Equal $case.Verdict $result.verdict "Verdict for '$($case.Name)'."
    Assert-Equal $case.Problems ($result.problems -join ';') "Problems for '$($case.Name)'."
}
Assert-Equal 'NOT_READY' (Get-OverallVerdict -Verdicts @('READY', 'UNKNOWN', 'NOT_READY')) 'Any NOT_READY installation makes the disk NOT_READY.'
Assert-Equal 'UNKNOWN' (Get-OverallVerdict -Verdicts @('READY', 'UNKNOWN')) 'An unknown installation blocks a READY claim.'
Assert-Equal 'READY' (Get-OverallVerdict -Verdicts @('READY', 'READY')) 'All ready is READY.'
Assert-Equal 'UNKNOWN' (Get-OverallVerdict -Verdicts @()) 'No installations inspected is UNKNOWN.'
Write-Host "PASS: $($cases.Count) verdict cases and the overall verdict precedence."

# --- MANA device instances (live finding: a seen device is never reinstalled for a driver staged later) --------
$pkgs = @($busPkg, [pscustomobject]@{ package = 'manavf.inf_x'; class = 'Net'; services = @('Mana'); hardwareIds = @('MANA_BUS\VEN_1414&ROLE_004C', 'MANA_BUS\R') })
$deviceCases = @(
    @{ Name = 'seen device without driver'; D = @(@{ path = 'PCI\VEN_1414&DEV_00BA\1'; service = $null; configFlags = 0 }); S = @(); Verdict = 'NOT_READY'; Problems = 'mana-device-not-bound:PCI\VEN_1414&DEV_00BA\1' },
    @{ Name = 'seen device flagged for reinstall'; D = @(@{ path = 'PCI\VEN_1414&DEV_00BA\1'; service = $null; configFlags = 0x20 }); S = @(); Verdict = 'READY'; Problems = '' },
    @{ Name = 'bound device'; D = @(@{ path = 'MANA_BUS\R\1'; service = 'Mana'; configFlags = 0 }); S = @(@{ name = 'Mana'; present = $true; start = 3; binaryPresent = $true }); Verdict = 'READY'; Problems = '' },
    @{ Name = 'binary missing, bound device not flagged'; D = @(@{ path = 'MANA_BUS\R\1'; service = 'Mana'; configFlags = 0 }); S = @(@{ name = 'Mana'; present = $true; start = 3; binaryPresent = $false }); Verdict = 'NOT_READY'; Problems = 'mana-driver-binary-missing:Mana' },
    @{ Name = 'binary missing, staged and bound device flagged'; D = @(@{ path = 'MANA_BUS\R\1'; service = 'Mana'; configFlags = 0x20 }); S = @(@{ name = 'Mana'; present = $true; start = 3; binaryPresent = $false }); Verdict = 'READY'; Problems = '' },
    @{ Name = 'child of an unknown role with no driver'; D = @(@{ path = 'MANA_BUS\X\1'; service = $null; configFlags = 0x20 }); S = @(); Verdict = 'UNKNOWN'; Problems = '' },
    @{ Name = 'device bound to a deleted service'; D = @(@{ path = 'MANA_BUS\R\1'; service = 'Mana'; configFlags = 0 }); S = @(@{ name = 'Mana'; present = $false }); Verdict = 'NOT_READY'; Problems = 'mana-driver-service-missing:Mana' },
    @{ Name = 'deleted service, staged, device flagged'; D = @(@{ path = 'MANA_BUS\R\1'; service = 'Mana'; configFlags = 0x20 }); S = @(@{ name = 'Mana'; present = $false }); Verdict = 'READY'; Problems = '' },
    @{ Name = 'deleted service not staged'; D = @(@{ path = 'MANA_BUS\R\1'; service = 'Gone'; configFlags = 0x20 }); S = @(@{ name = 'Gone'; present = $false }); Verdict = 'NOT_READY'; Problems = 'mana-driver-service-missing:Gone' },
    @{ Name = 'binary missing, device flagged, staged package incomplete'; D = @(@{ path = 'MANA_BUS\R\1'; service = 'Mana'; configFlags = 0x20 }); S = @(@{ name = 'Mana'; present = $true; start = 3; binaryPresent = $false }); Incomplete = $true; Verdict = 'NOT_READY'; Problems = 'mana-driver-binary-missing:Mana' },
    @{ Name = 'disabled Ethernet function'; D = @(@{ path = 'MANA_BUS\VEN_1414&ROLE_004C\1'; service = 'Mana'; configFlags = 0x1 }); S = @(@{ name = 'Mana'; present = $true; start = 3; binaryPresent = $true }); Verdict = 'NOT_READY'; Problems = 'mana-device-disabled:MANA_BUS\VEN_1414&ROLE_004C\1' },
    @{ Name = 'disabled VF'; D = @(@{ path = 'PCI\VEN_1414&DEV_00BA\1'; service = 'mana_bus'; configFlags = 0x1 }); S = @(@{ name = 'mana_bus'; present = $true; start = 3; binaryPresent = $true }); Verdict = 'NOT_READY'; Problems = 'mana-device-disabled:PCI\VEN_1414&DEV_00BA\1' },
    @{ Name = 'disabled RDMA function'; D = @(@{ path = 'MANA_BUS\VEN_1414&ROLE_0003\1'; service = 'mana_ib'; configFlags = 0x1 }); S = @(); Verdict = 'READY'; Problems = '' },
    @{ Name = 'binary missing, staged, no device yet'; D = @(); S = @(@{ name = 'Mana'; present = $true; start = 3; binaryPresent = $false }); Verdict = 'READY'; Problems = '' }
)
ForEach ($case in $deviceCases) {
    $casePkgs = $pkgs
    if ($case.Incomplete) { $casePkgs = @($pkgs | ForEach-Object { $c = $_.PSObject.Copy(); if ($c.class -eq 'Net') { $c | Add-Member payload 'incomplete' }; $c }) + @([pscustomobject]@{ package = 'manavf.inf_y'; class = 'Net'; hardwareIds = @('MANA_BUS\VEN_1414&ROLE_004C') }) }
    $finding = New-Finding $okNetvsc -Packages $casePkgs -Services $case.S
    $finding.manaDevices = @($case.D | ForEach-Object { [pscustomobject]$_ })
    $finding.manaDevicesRead = $true
    $result = Get-ManaDriveAssessment -Finding $finding
    Assert-Equal $case.Verdict $result.verdict "Verdict for '$($case.Name)'."
    Assert-Equal $case.Problems ($result.problems -join ';') "Problems for '$($case.Name)'."
}
$netPkgs = @($busPkg, $netPkg)
$finding = New-Finding $okNetvsc -Packages $netPkgs
$finding.manaDevices = @([pscustomobject]@{ path = 'MANA_BUS\VEN_1414&ROLE_004C\1'; service = 'Mana'; configFlags = 0 }, [pscustomobject]@{ path = 'MANA_BUS\VEN_1414&ROLE_0003\1'; service = $null; configFlags = 0x40 })
$finding.manaDevicesRead = $true
$result = Get-ManaDriveAssessment -Finding $finding
Assert-Equal 'READY' $result.verdict 'With the Ethernet function covered, a MANA_BUS child without a driver (RDMA) does not block READY.'
Assert-Equal 'MANA_BUS\VEN_1414&ROLE_0003\1' ($result.optionalDevicesWithoutDriver -join ',') 'The uncovered non-Ethernet child is reported as optional.'
$finding.manaDevices = @([pscustomobject]@{ path = 'PCI\VEN_1414&DEV_00BA\1'; service = $null; configFlags = 0 })
$finding.manaPackages = @($netPkg)
Assert-Equal 'mana-bus-driver-missing;mana-device-no-driver:PCI\VEN_1414&DEV_00BA\1' ((Get-ManaDriveAssessment -Finding $finding).problems -join ';') 'The VF is never optional: without its bus driver there is no MANA networking.'
# A Net package that does not list the Ethernet child's ID does not make that child optional.
$finding = New-Finding $okNetvsc -Packages @($busPkg, [pscustomobject]@{ package = 'old.inf_x'; class = 'Net'; hardwareIds = @('MANA_BUS\VEN_1414&ROLE_0042') })
$finding.manaDevices = @([pscustomobject]@{ path = 'MANA_BUS\VEN_1414&ROLE_004C\1'; service = $null; configFlags = 0 })
$finding.manaDevicesRead = $true
$result = Get-ManaDriveAssessment -Finding $finding
Assert-True (@($result.problems) -contains 'mana-device-no-driver:MANA_BUS\VEN_1414&ROLE_004C\1') 'An uncovered Ethernet child is a problem, never optional.'
Assert-Equal 0 @($result.optionalDevicesWithoutDriver).Count 'The Ethernet child is not reported as optional.'
$finding = New-Finding $okNetvsc -Packages $pkgs; $finding.manaDevicesRead = $false
Assert-Equal 'UNKNOWN' (Get-ManaDriveAssessment -Finding $finding).verdict 'Unreadable device instances block a READY claim.'
# Review finding: a complete bus package with a revision-specific INF ID and a reinstall-flagged VF whose instance ID
# carries SUBSYS. Matched against the device's own IDs, the driver is staged and the device will be installed.
$revBusPkg = [pscustomobject]@{ package = 'mana_bus_vf.inf_r'; class = 'System'; services = @('mana_bus'); hardwareIds = @('PCI\VEN_1414&DEV_00BA&REV_00') }
$finding = New-Finding $okNetvsc -Packages @($revBusPkg, $netPkg)
$finding.manaDevices = @([pscustomobject]@{ path = $vfInstance; service = $null; configFlags = 0x20; hardwareIds = $vfIds })
$finding.manaDevicesRead = $true
$result = Get-ManaDriveAssessment -Finding $finding
Assert-Equal 'READY' $result.verdict 'A reinstall-flagged VF that a revision-specific INF ID covers is READY.'
$finding.manaDevices[0].configFlags = 0
Assert-Equal "mana-device-not-bound:$vfInstance" ((Get-ManaDriveAssessment -Finding $finding).problems -join ';') 'Without the reinstall flag the same VF is staged but not bound, never no-driver.'

function New-FakeHive {
    Param([hashtable]$Values, [string[]]$ControlSets = @('ControlSet001'))
    $r = [pscustomobject]@{ Values = $Values; ControlSets = $ControlSets }
    $r | Add-Member ScriptMethod ReadDword { Param($key, $name) $this.Values["$key|$name"] }
    $r | Add-Member ScriptMethod ReadString { Param($key, $name) $this.Values["$key|$name"] }
    $r | Add-Member ScriptMethod ReadMultiString { Param($key, $name) $this.Values["$key|$name"] }
    $r | Add-Member ScriptMethod GetSubKeyNames { Param($key) if ($this.ControlSets -contains $key) { , @('Services') } else { $null } }
    $r | Add-Member ScriptMethod Dispose { }
    return $r
}
$enumReader = [pscustomobject]@{
    Keys   = @{
        'ControlSet001\Enum\PCI'                                   = @('VEN_1414&DEV_00BA&SUBSYS_1&REV_00', 'VEN_8086&DEV_7111')
        'ControlSet001\Enum\PCI\VEN_1414&DEV_00BA&SUBSYS_1&REV_00'  = @('5&a&0&0')
        'ControlSet001\Enum\MANA_BUS'                              = @('VEN_1414&ROLE_004C')
        'ControlSet001\Enum\MANA_BUS\VEN_1414&ROLE_004C'           = @('6&b&0&1')
    }
    Values = @{
        'ControlSet001\Enum\MANA_BUS\VEN_1414&ROLE_004C\6&b&0&1|Service' = 'Mana'
        'ControlSet001\Enum\MANA_BUS\VEN_1414&ROLE_004C\6&b&0&1|ConfigFlags' = [uint32]0x20
        'ControlSet001\Enum\PCI\VEN_1414&DEV_00BA&SUBSYS_1&REV_00\5&a&0&0|HardwareID' = [string[]]@('PCI\VEN_1414&DEV_00BA&SUBSYS_1&REV_00', 'pci\ven_1414&dev_00ba&rev_00', 'PCI\VEN_1414&DEV_00BA')
        'ControlSet001\Enum\PCI\VEN_1414&DEV_00BA&SUBSYS_1&REV_00\5&a&0&0|CompatibleIDs' = [string[]]@('PCI\VEN_1414&DEV_00BA&REV_00', 'PCI\VEN_1414&CC_020000')
    }
}
$enumReader | Add-Member ScriptMethod GetSubKeyNames { Param($key) if ($this.Keys.ContainsKey($key)) { , $this.Keys[$key] } else { $null } }
$enumReader | Add-Member ScriptMethod ReadString { Param($key, $name) $this.Values["$key|$name"] }
$enumReader | Add-Member ScriptMethod ReadDword { Param($key, $name) $this.Values["$key|$name"] }
$enumReader | Add-Member ScriptMethod ReadMultiString { Param($key, $name) $this.Values["$key|$name"] }
$devices = @(Get-OfflineManaDevice -Reader $enumReader -ControlSet 'ControlSet001')
Assert-Equal 'PCI\VEN_1414&DEV_00BA&SUBSYS_1&REV_00\5&a&0&0|0|,MANA_BUS\VEN_1414&ROLE_004C\6&b&0&1|32|Mana' (@($devices | ForEach-Object { "$($_.path)|$($_.configFlags)|$($_.service)" }) -join ',') 'Only the MANA VF and MANA_BUS children are collected, with a missing ConfigFlags read as 0.'
Assert-Equal 'PCI\VEN_1414&DEV_00BA&SUBSYS_1&REV_00,PCI\VEN_1414&DEV_00BA&REV_00,PCI\VEN_1414&DEV_00BA,PCI\VEN_1414&CC_020000' ($devices[0].hardwareIds -join ',') 'HardwareID then CompatibleIDs are collected upper-cased, without duplicates.'
Assert-Equal 0 @($devices[1].hardwareIds).Count 'A device without ID values has no IDs, so matching falls back to its instance ID.'
Write-Host "PASS: $($deviceCases.Count + 4) MANA device-instance cases and offline device enumeration with HardwareID/CompatibleIDs."

# --- MANA driver version (ADO 41141289) ------------------------------------------------------------
Assert-Equal '2.0.18.52' "$(ConvertTo-ManaDriverVersion -Text '2.0.18.52')" 'A DriverVersion value parses.'
Assert-Equal '2.0.18.52' "$(ConvertTo-ManaDriverVersion -Text '01/02/2026,2.0.18.52')" 'An INF DriverVer parses to its version part.'
Assert-True ($null -eq (ConvertTo-ManaDriverVersion -Text '01/02/2026')) 'A DriverVer without a version is not a version.'
Assert-True ($null -eq (ConvertTo-ManaDriverVersion -Text '2.0.x')) 'Text that is not a version is not parsed.'
Assert-True ((Test-ManaDriverVersionText -Text '2.0.18.52') -and -not (Test-ManaDriverVersionText -Text '2.0.18.52;calc') -and -not (Test-ManaDriverVersionText -Text '')) 'Only dotted numbers are accepted as a minimum.'

$netClass = '{4d36e972-e325-11ce-bfc1-08002be10318}\0001'
$classReader = [pscustomobject]@{ Values = @{
        "ControlSet001\Control\Class\$netClass|DriverVersion" = '2.0.18.52'
        "ControlSet001\Control\Class\$netClass|DriverDate"    = '1-2-2026'
        "ControlSet001\Control\Class\$netClass|InfPath"       = 'oem12.inf'
        "ControlSet001\Control\Class\$netClass|ProviderName"  = 'Microsoft'
    } }
$classReader | Add-Member ScriptMethod ReadString { Param($key, $name) $this.Values["$key|$name"] }
$installedDriver = Get-OfflineInstalledDriver -Reader $classReader -ControlSet 'ControlSet001' -DriverKey $netClass
Assert-Equal '2.0.18.52|oem12.inf|Microsoft' "$($installedDriver.driverVersion)|$($installedDriver.infPath)|$($installedDriver.providerName)" 'The installed driver is read from the device''s Control\Class key.'
Assert-True ((Get-OfflineInstalledDriver -Reader $classReader -ControlSet 'ControlSet001' -DriverKey '{4d36e972-e325-11ce-bfc1-08002be10318}\0002').readError -match 'no DriverVersion or InfPath') 'A Driver value naming a key with no version or INF is a read error, never skipped as not installed.'
Assert-True ($null -eq (Get-OfflineInstalledDriver -Reader $classReader -ControlSet 'ControlSet001' -DriverKey '')) 'A device without a Driver value has no installed driver.'
Assert-True ((Get-OfflineInstalledDriver -Reader $classReader -ControlSet 'ControlSet001' -DriverKey '..\..\Services\x').readError -match 'not a Control\\Class key') 'A Driver value of another shape is not followed.'

function New-VersionFinding {
    Param([object[]]$Installed = @(), [object[]]$Packages = @(), [bool]$StoreFound = $true, [bool]$HiveRead = $true)
    $devices = @(for ($i = 0; $i -lt $Installed.Count; $i++) {
            [pscustomobject]@{ path = "MANA_BUS\VEN_1414&ROLE_004C\$i"; installedDriver = $(if ($null -eq $Installed[$i]) { $null } else { [pscustomobject]@{ driverVersion = $Installed[$i]; driverDate = $null; infPath = 'oem1.inf'; providerName = 'Microsoft'; readError = $null } }) }
        })
    return [pscustomobject]@{ manaDevices = $devices; manaPackages = $Packages; driverStoreFound = $StoreFound; systemHiveRead = $HiveRead }
}
$emptyPolicy = [pscustomobject]@{ source = ''; minimumVersion = ''; knownBad = @() }
function New-StagedPackage {
    # A staged package for one MANA function, with the class and hardware ID its INF declares.
    Param([string]$Function, [string]$DriverVer, [string]$Package, [string]$Payload = 'complete', [string]$Class, [string[]]$HardwareIds)
    $facts = @{ bus = @('System', 'PCI\VEN_1414&DEV_00BA&REV_00'); ethernet = @('Net', 'MANA_BUS\VEN_1414&ROLE_004C'); rdma = @('RDMA', 'MANA_BUS\VEN_1414&ROLE_0003') }[$Function]
    return [pscustomobject]@{ package = $Package; driverVer = $DriverVer; payload = $Payload; class = $(if ($Class) { $Class } else { $facts[0] }); hardwareIds = $(if ($HardwareIds) { $HardwareIds } else { @($facts[1]) }) }
}
$stagedNew = New-StagedPackage ethernet '05/01/2026,2.1.0.10' 'manavf.inf_new'
$stagedOld = New-StagedPackage ethernet '01/02/2025,2.0.10.1' 'manavf.inf_old'
$stagedBroken = New-StagedPackage ethernet '06/01/2026,9.9.9.9' 'manavf.inf_broken' -Payload 'incomplete'
$versionCases = @(
    @{ name = 'shipped policy is empty: installed version not evaluated'; finding = (New-VersionFinding -Installed '2.0.18.52'); min = ''; policy = $ManaDriverVersionPolicy; expect = 'not-evaluated|installed|2.0.18.52' }
    @{ name = 'no driver installed or staged'; finding = (New-VersionFinding); min = ''; policy = $emptyPolicy; expect = 'not-installed|none|' }
    @{ name = 'lowest installed version below the operator minimum'; finding = (New-VersionFinding -Installed '2.0.18.52', '2.1.0.10'); min = '2.1.0.0'; policy = $emptyPolicy; expect = 'outdated|installed|2.0.18.52' }
    @{ name = 'installed version at the minimum'; finding = (New-VersionFinding -Installed '2.1.0.0'); min = '2.1.0.0'; policy = $emptyPolicy; expect = 'compatible|installed|2.1.0.0' }
    @{ name = 'nothing installed: newest usable staged package evaluated, incomplete package ignored'; finding = (New-VersionFinding -Packages $stagedOld, $stagedNew, $stagedBroken); min = '2.1.0.0'; policy = $emptyPolicy; expect = 'compatible|driver-store|2.1.0.10' }
    @{ name = 'a device not yet bound does not count as installed'; finding = (New-VersionFinding -Installed @($null) -Packages $stagedOld); min = '2.1.0.0'; policy = $emptyPolicy; expect = 'outdated|driver-store|2.0.10.1' }
    @{ name = 'known-bad version from the policy'; finding = (New-VersionFinding -Installed '2.0.18.52'); min = ''; policy = [pscustomobject]@{ source = 'test'; minimumVersion = ''; knownBad = @('2.0.18.52') }; expect = 'known-bad|installed|2.0.18.52' }
    @{ name = 'policy minimum, no operator minimum'; finding = (New-VersionFinding -Installed '2.0.18.52'); min = ''; policy = [pscustomobject]@{ source = 'test'; minimumVersion = '2.1.0.0'; knownBad = @() }; expect = 'outdated|installed|2.0.18.52' }
    @{ name = 'unreadable installed version is unknown, never compatible'; finding = (New-VersionFinding -Installed ''); min = '2.0.0.0'; policy = $emptyPolicy; expect = 'unknown|installed|' }
    @{ name = 'unreadable SYSTEM hive is unknown'; finding = (New-VersionFinding -Packages $stagedNew -HiveRead $false); min = '2.0.0.0'; policy = $emptyPolicy; expect = 'unknown|none|' }
    @{ name = 'unreadable driver store with nothing installed is unknown'; finding = (New-VersionFinding -StoreFound $false); min = ''; policy = $emptyPolicy; expect = 'unknown|none|' }
    # Review W1: a newer bus package must not hide an older Ethernet package.
    @{ name = 'staged bus newer than staged Ethernet: Ethernet evaluated'; finding = (New-VersionFinding -Packages (New-StagedPackage bus '01/01/2026,2.1.0.0' 'mana_bus_vf.inf_a'), (New-StagedPackage ethernet '01/01/2025,2.0.0.0' 'manavf.inf_b')); min = '2.1.0.0'; policy = $emptyPolicy; expect = 'outdated|driver-store|2.0.0.0' }
    @{ name = 'staged optional RDMA package is not evaluated'; finding = (New-VersionFinding -Packages (New-StagedPackage ethernet '01/01/2026,2.1.0.0' 'manavf.inf_b'), (New-StagedPackage rdma '01/01/2024,1.0.0.0' 'mana_ib_vf.inf_c')); min = '2.1.0.0'; policy = $emptyPolicy; expect = 'compatible|driver-store|2.1.0.0' }
    @{ name = 'a staged required function with no readable DriverVer is unknown'; finding = (New-VersionFinding -Packages (New-StagedPackage bus '01/01/2026' 'mana_bus_vf.inf_a'), (New-StagedPackage ethernet '01/01/2026,2.1.0.0' 'manavf.inf_b')); min = '2.0.0.0'; policy = $emptyPolicy; expect = 'unknown|driver-store|' }
    # Copilot review: an unreadable candidate cannot be ruled out as the newest package for its function.
    @{ name = 'an unreadable staged package beside a readable one for the same function is unknown'; finding = (New-VersionFinding -Packages (New-StagedPackage ethernet '01/01/2026,2.1.0.10' 'manavf.inf_a'), (New-StagedPackage ethernet '02/01/2026' 'manavf.inf_b')); min = '2.0.0.0'; policy = $emptyPolicy; expect = 'unknown|driver-store|' }
    # Copilot review: a newer Ethernet package must not hide an older bus package.
    @{ name = 'staged Ethernet newer than staged bus: bus evaluated'; finding = (New-VersionFinding -Packages (New-StagedPackage bus '01/02/2025,2.0.10.1' 'mana_bus_vf.inf_a'), (New-StagedPackage ethernet '05/01/2026,2.1.0.10' 'manavf.inf_b')); min = '2.1.0.0'; policy = $emptyPolicy; expect = 'outdated|driver-store|2.0.10.1' }
    @{ name = 'a non-Net package listing the Ethernet ID is not the Ethernet driver'; finding = (New-VersionFinding -Packages (New-StagedPackage ethernet '01/01/2020,1.0.0.0' 'manavf.inf_old' -Class 'System'), (New-StagedPackage ethernet '01/01/2026,2.1.0.0' 'manavf.inf_b')); min = '2.1.0.0'; policy = $emptyPolicy; expect = 'compatible|driver-store|2.1.0.0' }
    @{ name = 'only the optional RDMA package staged'; finding = (New-VersionFinding -Packages (New-StagedPackage rdma '01/01/2026,2.1.0.0' 'mana_ib_vf.inf_c')); min = '2.1.0.0'; policy = $emptyPolicy; expect = 'not-installed|none|' }
    # Copilot review: a known-bad-only policy was checked, so no match is compatible, not not-evaluated.
    @{ name = 'known-bad-only policy without a match is compatible'; finding = (New-VersionFinding -Installed '2.1.0.0'); min = ''; policy = [pscustomobject]@{ source = 'test'; minimumVersion = ''; knownBad = @('2.0.18.52') }; expect = 'compatible|installed|2.1.0.0' }
    # PR review: Plug and Play prefers the newest DriverVer date among equally ranked packages, then the version.
    @{ name = 'newer date wins over higher version for identical IDs'; finding = (New-VersionFinding -Packages (New-StagedPackage ethernet '06/01/2026,2.0.0.0' 'manavf.inf_a'), (New-StagedPackage ethernet '05/01/2026,2.1.0.0' 'manavf.inf_b')); min = '2.1.0.0'; policy = $emptyPolicy; expect = 'outdated|driver-store|2.0.0.0' }
    @{ name = 'same date: higher version wins'; finding = (New-VersionFinding -Packages (New-StagedPackage ethernet '05/01/2026,2.0.0.0' 'manavf.inf_a'), (New-StagedPackage ethernet '05/01/2026,2.1.0.0' 'manavf.inf_b')); min = '2.1.0.0'; policy = $emptyPolicy; expect = 'compatible|driver-store|2.1.0.0' }
    @{ name = 'tied packages with an unreadable date are unknown'; finding = (New-VersionFinding -Packages (New-StagedPackage ethernet '2.0.0.0' 'manavf.inf_a'), (New-StagedPackage ethernet '05/01/2026,2.1.0.0' 'manavf.inf_b')); min = '2.0.0.0'; policy = $emptyPolicy; expect = 'unknown|driver-store|' }
    @{ name = 'no device seen, packages with different IDs and versions are unknown'; finding = (New-VersionFinding -Packages (New-StagedPackage bus '01/01/2025,2.0.0.0' 'mana_bus_vf.inf_a'), (New-StagedPackage bus '01/01/2026,3.0.0.0' 'mana_bus_vf.inf_b' -HardwareIds 'PCI\VEN_1414&DEV_00BA&REV_01')); min = '2.0.0.0'; policy = $emptyPolicy; expect = 'unknown|driver-store|' }
    # Review I2: short and four-part versions are the same version.
    @{ name = 'known-bad written as 2.1 matches installed 2.1.0.0'; finding = (New-VersionFinding -Installed '2.1.0.0'); min = ''; policy = [pscustomobject]@{ source = 'test'; minimumVersion = ''; knownBad = @('2.1') }; expect = 'known-bad|installed|2.1.0.0' }
    @{ name = 'minimum 2.1 against installed 2.1.0.0 is compatible'; finding = (New-VersionFinding -Installed '2.1.0.0'); min = '2.1'; policy = $emptyPolicy; expect = 'compatible|installed|2.1.0.0' }
)
ForEach ($case in $versionCases) {
    $status = Get-ManaDriverVersionStatus -Finding $case.finding -MinimumVersion $case.min -Policy $case.policy
    Assert-Equal $case.expect "$($status.status)|$($status.evidenceSource)|$($status.evaluatedVersion)" "Driver version: $($case.name)."
}
$status = Get-ManaDriverVersionStatus -Finding (New-VersionFinding -Installed '2.0.18.52') -MinimumVersion '2.1.0.0' -Policy $emptyPolicy
Assert-True ($status.policySource -eq 'operator' -and $status.reason -match 'below the minimum 2\.1\.0\.0') 'An operator minimum is named as the source and in the reason.'
Assert-Equal '' "$($ManaDriverVersionPolicy.minimumVersion)$(@($ManaDriverVersionPolicy.knownBad) -join '')" 'No version policy is shipped until the SMEs approve one.'
# Review I1: an optional RDMA driver is listed but never makes the required drivers outdated.
$rdmaFinding = [pscustomobject]@{ manaDevices = @(
        [pscustomobject]@{ path = 'MANA_BUS\VEN_1414&ROLE_004C\6&a&0&1'; installedDriver = [pscustomobject]@{ driverVersion = '2.1.0.0' } },
        [pscustomobject]@{ path = 'MANA_BUS\VEN_1414&ROLE_0003\6&a&0&2'; installedDriver = [pscustomobject]@{ driverVersion = '1.5.0.0' } }
    ); manaPackages = @(); driverStoreFound = $true; systemHiveRead = $true }
$status = Get-ManaDriverVersionStatus -Finding $rdmaFinding -MinimumVersion '2.1.0.0' -Policy $emptyPolicy
Assert-Equal 'compatible|2.1.0.0' "$($status.status)|$($status.evaluatedVersion)" 'An older optional RDMA driver does not make the Ethernet driver outdated.'
Assert-Equal 'False,True' (@($status.installed | ForEach-Object { $_.optional }) -join ',') 'The RDMA driver is still listed, marked optional.'
$rdmaOnly = [pscustomobject]@{ manaDevices = @($rdmaFinding.manaDevices[1]); manaPackages = @(New-StagedPackage ethernet '01/01/2025,2.0.0.0' 'manavf.inf_b'); driverStoreFound = $true; systemHiveRead = $true }
Assert-Equal 'outdated|driver-store' "$((Get-ManaDriverVersionStatus -Finding $rdmaOnly -MinimumVersion '2.1.0.0' -Policy $emptyPolicy).status)|$((Get-ManaDriverVersionStatus -Finding $rdmaOnly -MinimumVersion '2.1.0.0' -Policy $emptyPolicy).evidenceSource)" 'With only the RDMA driver installed, the staged Ethernet package is evaluated.'
Assert-Equal '2.1.0.0' "$(ConvertTo-ManaDriverVersion -Text '2.1')" 'A short version is normalized to four parts.'
# Copilot review: a required device whose driver key cannot be read keeps the status unknown, even when another
# device or a staged package has a compatible version.
$keyError = [pscustomobject]@{ manaDevices = @(
        [pscustomobject]@{ path = 'PCI\VEN_1414&DEV_00BA\5&a&0&0'; installedDriver = [pscustomobject]@{ driverVersion = $null; readError = 'Control\Class\{x}\0007 has no DriverVersion or InfPath' } },
        [pscustomobject]@{ path = 'MANA_BUS\VEN_1414&ROLE_004C\6&a&0&1'; installedDriver = [pscustomobject]@{ driverVersion = '2.1.0.0' } }
    ); manaPackages = @((New-StagedPackage bus '01/01/2026,2.1.0.0' 'mana_bus_vf.inf_a')); driverStoreFound = $true; systemHiveRead = $true }
$status = Get-ManaDriverVersionStatus -Finding $keyError -MinimumVersion '2.1.0.0' -Policy $emptyPolicy
Assert-True ($status.status -eq 'unknown' -and $status.evidenceSource -eq 'installed' -and $status.reason -match 'DEV_00BA') 'A device whose driver key cannot be read makes the version unknown, never compatible.'
# Copilot review: a Driver value that cannot be read is kept on its device instead of failing the enumeration.
$badDriverReader = [pscustomobject]@{ Inner = $enumReader }
$badDriverReader | Add-Member ScriptMethod GetSubKeyNames { Param($key) $this.Inner.GetSubKeyNames($key) }
$badDriverReader | Add-Member ScriptMethod ReadDword { Param($key, $name) $this.Inner.ReadDword($key, $name) }
$badDriverReader | Add-Member ScriptMethod ReadMultiString { Param($key, $name) $this.Inner.ReadMultiString($key, $name) }
$badDriverReader | Add-Member ScriptMethod ReadString { Param($key, $name) if ($name -eq 'Driver') { throw "'$key\Driver' is not a registry string." } $this.Inner.ReadString($key, $name) }
$devices = @(Get-OfflineManaDevice -Reader $badDriverReader -ControlSet 'ControlSet001')
Assert-True ($devices.Count -eq 2 -and @($devices | Where-Object { $_.driverReadError -match 'not a registry string' }).Count -eq 2 -and $devices[1].service -eq 'Mana') 'An unreadable Driver value is recorded on the device and the enumeration continues.'
# PR review: a seen, unbound VF is matched against its own IDs, so a package only another revision can use does not
# count, and a better-ranked match wins over a newer, higher one.
$vfIds = @('PCI\VEN_1414&DEV_00BA&SUBSYS_1&REV_00', 'PCI\VEN_1414&DEV_00BA&REV_00', 'PCI\VEN_1414&DEV_00BA')
$unboundVf = [pscustomobject]@{ path = 'PCI\VEN_1414&DEV_00BA&SUBSYS_1&REV_00\5&a&0&0'; hardwareIds = $vfIds; installedDriver = $null }
$rev00 = New-StagedPackage bus '01/01/2025,2.0.0.0' 'mana_bus_vf.inf_rev00' -HardwareIds 'PCI\VEN_1414&DEV_00BA&REV_00'
$rev01 = New-StagedPackage bus '01/01/2026,3.0.0.0' 'mana_bus_vf.inf_rev01' -HardwareIds 'PCI\VEN_1414&DEV_00BA&REV_01'
$generic = New-StagedPackage bus '01/01/2026,3.0.0.0' 'mana_bus_vf.inf_generic' -HardwareIds 'PCI\VEN_1414&DEV_00BA'
$status = Get-ManaDriverVersionStatus -Finding ([pscustomobject]@{ manaDevices = @($unboundVf); manaPackages = @($rev00, $rev01); driverStoreFound = $true; systemHiveRead = $true }) -MinimumVersion '3.0.0.0' -Policy $emptyPolicy
Assert-Equal 'outdated|driver-store|2.0.0.0' "$($status.status)|$($status.evidenceSource)|$($status.evaluatedVersion)" 'A package for another revision is not a candidate for the seen VF.'
$status = Get-ManaDriverVersionStatus -Finding ([pscustomobject]@{ manaDevices = @($unboundVf); manaPackages = @($rev00, $generic); driverStoreFound = $true; systemHiveRead = $true }) -MinimumVersion '3.0.0.0' -Policy $emptyPolicy
Assert-Equal 'outdated|driver-store|2.0.0.0' "$($status.status)|$($status.evidenceSource)|$($status.evaluatedVersion)" 'A better-ranked ID match wins over a newer package that matches a less specific ID.'
$status = Get-ManaDriverVersionStatus -Finding ([pscustomobject]@{ manaDevices = @($unboundVf); manaPackages = @($rev01); driverStoreFound = $true; systemHiveRead = $true }) -MinimumVersion '3.0.0.0' -Policy $emptyPolicy
Assert-Equal 'not-installed' "$($status.status)" 'With no package the seen VF can use, there is no staged version to evaluate.'
# haagha review #2: a package matched only through the instance ID ranks after every listed ID.
$instanceOnly = New-StagedPackage bus '01/01/2027,3.0.0.0' 'mana_bus_vf.inf_instance' -HardwareIds 'PCI\VEN_1414&DEV_00BA&SUBSYS_9&REV_00'
$selected = Select-ManaStagedDriver -Candidates @($instanceOnly, $rev00) -DeviceIds @('PCI\VEN_1414&DEV_00BA&REV_00') -MatchId 'PCI\VEN_1414&DEV_00BA&SUBSYS_9&REV_00'
Assert-Equal '2.0.0.0|mana_bus_vf.inf_rev00' "$($selected.version)|$($selected.package)" 'A package matched only through the instance ID ranks after a listed-ID match, even when newer.'
# haagha review #3: an unrecognized MANA_BUS child is listed but never counted.
$unknownRole = [pscustomobject]@{ manaDevices = @(
        [pscustomobject]@{ path = 'MANA_BUS\VEN_1414&ROLE_004C\6&a&0&1'; installedDriver = [pscustomobject]@{ driverVersion = '2.1.0.0' } },
        [pscustomobject]@{ path = 'MANA_BUS\VEN_1414&ROLE_0099\6&a&0&3'; installedDriver = [pscustomobject]@{ driverVersion = '1.0.0.0' } }
    ); manaPackages = @(); driverStoreFound = $true; systemHiveRead = $true }
$status = Get-ManaDriverVersionStatus -Finding $unknownRole -MinimumVersion '2.1.0.0' -Policy $emptyPolicy
Assert-Equal 'compatible|installed|2.1.0.0' "$($status.status)|$($status.evidenceSource)|$($status.evaluatedVersion)" 'An older driver on an unrecognized MANA_BUS child does not make the Ethernet driver outdated.'
$status = Get-ManaDriverVersionStatus -Finding ([pscustomobject]@{ manaDevices = @($unknownRole.manaDevices[1]); manaPackages = @((New-StagedPackage ethernet '01/01/2026,2.1.0.0' 'manavf.inf_b')); driverStoreFound = $true; systemHiveRead = $true }) -MinimumVersion '2.1.0.0' -Policy $emptyPolicy
Assert-Equal 'compatible|driver-store|2.1.0.0' "$($status.status)|$($status.evidenceSource)|$($status.evaluatedVersion)" 'With only an unrecognized child installed, the staged Ethernet package is evaluated.'
# haagha review #4: a required function with nothing installed yet is evaluated from the package it will get.
$busOnly = [pscustomobject]@{ manaDevices = @(
        [pscustomobject]@{ path = 'PCI\VEN_1414&DEV_00BA&SUBSYS_1&REV_00\5&a&0&0'; hardwareIds = $vfIds; installedDriver = [pscustomobject]@{ driverVersion = '2.1.0.0' } },
        [pscustomobject]@{ path = 'MANA_BUS\VEN_1414&ROLE_004C\6&a&0&1'; hardwareIds = @('MANA_BUS\VEN_1414&ROLE_004C'); installedDriver = $null }
    ); manaPackages = @((New-StagedPackage ethernet '01/01/2025,2.0.0.0' 'manavf.inf_old')); driverStoreFound = $true; systemHiveRead = $true }
$status = Get-ManaDriverVersionStatus -Finding $busOnly -MinimumVersion '2.1.0.0' -Policy $emptyPolicy
Assert-Equal 'outdated|installed+driver-store|2.0.0.0' "$($status.status)|$($status.evidenceSource)|$($status.evaluatedVersion)" 'An older staged Ethernet package for a device with no driver yet is evaluated next to the installed bus driver.'
$busOnly.manaPackages = @()
$status = Get-ManaDriverVersionStatus -Finding $busOnly -MinimumVersion '2.1.0.0' -Policy $emptyPolicy
Assert-Equal 'compatible|installed|2.1.0.0' "$($status.status)|$($status.evidenceSource)|$($status.evaluatedVersion)" 'With nothing staged for the missing function, only the installed driver is evaluated.'
# haagha review #5: with no minimum and no known-bad versions, a version that cannot be read is not-evaluated.
$status = Get-ManaDriverVersionStatus -Finding (New-VersionFinding -Installed '') -MinimumVersion '' -Policy $emptyPolicy
Assert-True ($status.status -eq 'not-evaluated' -and $status.reason -match 'no readable DriverVersion') 'An unreadable installed version with no policy is not-evaluated, with the reason kept.'
$status = Get-ManaDriverVersionStatus -Finding (New-VersionFinding -Packages (New-StagedPackage ethernet '2.0.0.0' 'manavf.inf_a'), (New-StagedPackage ethernet '05/01/2026,2.1.0.0' 'manavf.inf_b')) -MinimumVersion '' -Policy $emptyPolicy
Assert-True ($status.status -eq 'not-evaluated' -and $status.reason -match 'cannot be established') 'A staged package that cannot be selected with no policy is not-evaluated, with the reason kept.'
Write-Host "PASS: $($versionCases.Count + 28) MANA driver version cases (parsing, installed driver key, status against a policy or an operator minimum, Plug and Play package selection)."

# --- A SYSTEM reader that fails to close invalidates what it read ----------------------------------
$assessRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("mana-win-dispose-" + [guid]::NewGuid().ToString('N'))
try {
    function Get-OfflineDriverPackage { Param($WindowsRoot, $InfPrefix) [pscustomobject]@{ repositoryFound = $true; packages = $(if ($InfPrefix -eq 'mana') { @($busPkg, $netPkg) } else { @() }) } }
    function Open-OfflineRegistryReader {
        Param($Path)
        $r = New-FakeHive @{ 'Select|Current' = [uint32]1; 'ControlSet001\Services\netvsc|Start' = [uint32]3; 'ControlSet001\Services\mana_bus|Start' = [uint32]3; 'ControlSet001\Services\Mana|Start' = [uint32]3 }
        if ($Path -like '*SYSTEM') { $r | Add-Member -Force ScriptMethod Dispose { throw 'ORCloseHive failed' } }
        return $r
    }
    function Resolve-ManaServiceBinaryPath { Param($WindowsRoot, $ServiceName, $ImagePath) $null }
    $result = Get-ManaOfflineAssessment -WindowsRoot $assessRoot
    Assert-True (-not $result.systemHiveRead) 'A reader that failed to close must not count as read.'
    Assert-Equal 'UNKNOWN' $result.verdict 'Facts from a reader that failed to close cannot make the installation READY.'
    Assert-True (@($result.unknowns) -contains 'system-hive-unreadable') 'The close failure is reported as an unknown.'
    Write-Host 'PASS: a SYSTEM reader close failure makes the assessment UNKNOWN.'

    # Select\Current must name a control set that exists: 0 or a missing set is unknown, never missing services.
    ForEach ($current in 0, 2) {
        $script:current = [uint32]$current
        function Open-OfflineRegistryReader {
            Param($Path)
            return New-FakeHive @{ 'Select|Current' = $script:current; 'ControlSet001\Services\netvsc|Start' = [uint32]3 }
        }
        $result = Get-ManaOfflineAssessment -WindowsRoot $assessRoot
        Assert-True (-not $result.systemHiveRead) "Select\Current=$current must not count as a read SYSTEM hive."
        Assert-Equal 'UNKNOWN' $result.verdict "Select\Current=$current makes the assessment UNKNOWN."
        Assert-True (@($result.problems) -notcontains 'synthetic-nic-driver-missing') "Select\Current=$current must not be reported as a missing netvsc."
        Assert-True (@($result.readWarnings | Where-Object { $_ -match 'Select\\Current' }).Count -eq 1) 'The invalid selection is named in the warning.'
    }
    Write-Host 'PASS: Select\Current=0 or a missing control set makes the assessment UNKNOWN.'

    # Review finding: the next normal boot uses Select\Default. Current=1 is healthy, Default=2 has the MANA bus
    # service disabled: the assessment reads ControlSet002, reports the divergence, and is not READY.
    function Resolve-ManaServiceBinaryPath { Param($WindowsRoot, $ServiceName, $ImagePath) "$WindowsRoot\System32\drivers\$ServiceName.sys" }
    $script:deniedBinary = $null
    function Test-Path {
        [CmdletBinding()]
        Param([string]$LiteralPath, [string]$PathType)
        if ($script:deniedBinary -and $LiteralPath -like "*\$script:deniedBinary") { Write-Error "Access to the path '$LiteralPath' is denied."; return $false }
        return $true
    }
    $script:hive = @{
        'Select|Current' = [uint32]1; 'Select|Default' = [uint32]2
        'ControlSet001\Services\netvsc|Start' = [uint32]3; 'ControlSet001\Services\mana_bus|Start' = [uint32]3; 'ControlSet001\Services\Mana|Start' = [uint32]3
        'ControlSet002\Services\netvsc|Start' = [uint32]3; 'ControlSet002\Services\mana_bus|Start' = [uint32]4; 'ControlSet002\Services\Mana|Start' = [uint32]3
    }
    function Open-OfflineRegistryReader { Param($Path) New-FakeHive $script:hive -ControlSets 'ControlSet001', 'ControlSet002' }
    $result = Get-ManaOfflineAssessment -WindowsRoot $assessRoot
    Assert-Equal 'ControlSet002|ControlSet001' "$($result.controlSet)|$($result.currentControlSet)" 'The next-boot control set (Default) is assessed; Current is reported beside it.'
    Assert-Equal 'NOT_READY' $result.verdict 'A broken next-boot control set is not READY, whatever Current holds.'
    Assert-Equal 'mana-driver-disabled:mana_bus' ($result.problems -join ';') 'The problem comes from ControlSet002.'
    Assert-True (@($result.readWarnings | Where-Object { $_ -match 'Select\\Current names ControlSet001 but the next normal boot uses Select\\Default ControlSet002' }).Count -eq 1) 'The divergence is reported.'
    $script:hive['Select|Default'] = [uint32]1
    $result = Get-ManaOfflineAssessment -WindowsRoot $assessRoot
    Assert-True ($result.verdict -eq 'READY' -and $result.controlSet -eq 'ControlSet001' -and @($result.readWarnings).Count -eq 0) 'Default equal to Current is READY without a divergence warning.'
    $script:hive['Select|Default'] = [uint32]0
    Assert-Equal 'ControlSet001' (Get-ManaOfflineAssessment -WindowsRoot $assessRoot).controlSet 'Default=0 means Current.'
    $script:hive['Select|Default'] = [uint32]5
    $result = Get-ManaOfflineAssessment -WindowsRoot $assessRoot
    Assert-True ($result.verdict -eq 'UNKNOWN' -and @($result.readWarnings | Where-Object { $_ -match 'Select\\Default names ControlSet005' }).Count -eq 1) 'A Default naming a missing control set is UNKNOWN, never a fallback to Current.'
    Write-Host 'PASS: the next-boot control set (Select\Default) is assessed, and a divergent Current is reported.'

    # Review finding: a binary probe that fails with a non-terminating error under the default Continue preference is
    # an incomplete read (UNKNOWN), not a missing driver.
    $script:hive['Select|Default'] = [uint32]1
    $script:deniedBinary = 'netvsc.sys'
    $savedPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try { $result = Get-ManaOfflineAssessment -WindowsRoot $assessRoot }
    finally { $ErrorActionPreference = $savedPreference; $script:deniedBinary = $null }
    Assert-Equal 'UNKNOWN' $result.verdict 'An access error on the netvsc binary makes the assessment UNKNOWN.'
    Assert-True ($result.netvsc.readError -match 'denied') 'The access error is kept as the read error.'
    Assert-True (@($result.unknowns) -contains 'netvsc-state-unknown' -and @($result.problems) -notcontains 'synthetic-nic-driver-binary-missing') 'The binary is unknown, never reported missing.'
    Write-Host 'PASS: a binary probe access error under ErrorActionPreference=Continue is UNKNOWN, not missing.'
}
finally {
    Remove-Item Function:\Get-OfflineDriverPackage, Function:\Open-OfflineRegistryReader, Function:\Resolve-ManaServiceBinaryPath, Function:\Test-Path -ErrorAction SilentlyContinue
    . $helperPath
}

# --- A real hive file, read through the offreg reader ------------------------------------------------
# offreg.dll builds and saves a hive without privileges or a mount, so the reader's ReadMultiString, the
# Select\Default selection and HardwareID matching are exercised against the real library and file format.
if (-not (Test-Path -LiteralPath "$env:SystemRoot\System32\offreg.dll" -PathType Leaf)) {
    Write-Host 'SKIP: offreg.dll is not available; the real-hive check needs Windows.'
}
else {
    . (Join-Path $repositoryRoot 'src/windows/common/helpers/OfflineRepairCommon.ps1')
    if (-not ('RslManaTest.HiveWriter' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Text;
namespace RslManaTest
{
    public static class HiveWriter
    {
        [DllImport("offreg.dll")] static extern int ORCreateHive(out IntPtr hive);
        [DllImport("offreg.dll", CharSet = CharSet.Unicode)] static extern int ORCreateKey(IntPtr key, string subKey, string cls, uint options, IntPtr sd, out IntPtr result, out uint disposition);
        [DllImport("offreg.dll", CharSet = CharSet.Unicode)] static extern int ORSetValue(IntPtr key, string name, uint type, byte[] data, uint size);
        [DllImport("offreg.dll")] static extern int ORCloseKey(IntPtr key);
        [DllImport("offreg.dll", CharSet = CharSet.Unicode)] static extern int ORSaveHive(IntPtr hive, string path, uint major, uint minor);
        [DllImport("offreg.dll")] static extern int ORCloseHive(IntPtr hive);
        static void Check(int r, string what) { if (r != 0) throw new System.ComponentModel.Win32Exception(r, what); }
        // values: "key|name" -> uint (REG_DWORD), string (REG_SZ) or string[] (REG_MULTI_SZ).
        public static void Save(string path, System.Collections.IDictionary values)
        {
            IntPtr hive; Check(ORCreateHive(out hive), "ORCreateHive");
            try
            {
                foreach (System.Collections.DictionaryEntry e in values)
                {
                    string[] parts = ((string)e.Key).Split('|');
                    IntPtr key = hive; bool owned = false;
                    foreach (string segment in parts[0].Split('\\'))
                    {
                        IntPtr child; uint disposition;
                        Check(ORCreateKey(key, segment, null, 0, IntPtr.Zero, out child, out disposition), "ORCreateKey " + segment);
                        if (owned) ORCloseKey(key);
                        key = child; owned = true;
                    }
                    byte[] data; uint type;
                    if (e.Value is string[]) { data = Encoding.Unicode.GetBytes(string.Join("\0", (string[])e.Value) + "\0\0"); type = 7; }
                    else if (e.Value is string) { data = Encoding.Unicode.GetBytes((string)e.Value + "\0"); type = 1; }
                    else { data = BitConverter.GetBytes(Convert.ToUInt32(e.Value)); type = 4; }
                    Check(ORSetValue(key, parts[1], type, data, (uint)data.Length), "ORSetValue " + e.Key);
                    ORCloseKey(key);
                }
                Check(ORSaveHive(hive, path, 6, 1), "ORSaveHive");
            }
            finally { ORCloseHive(hive); }
        }
    }
}
'@
    }
    $realRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("mana-win-hive-" + [guid]::NewGuid().ToString('N'))
    try {
        $realWindows = Join-Path $realRoot 'Windows'
        $realStore = Join-Path $realWindows 'System32\DriverStore\FileRepository'
        $busDir = Join-Path $realStore 'mana_bus_vf.inf_amd64_1'
        $netDir = Join-Path $realStore 'manavf.inf_amd64_2'
        ForEach ($dir in $busDir, $netDir, (Join-Path $realWindows 'System32\drivers'), (Join-Path $realWindows 'System32\config')) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
        # The bus INF lists only the revision-specific form, which is not a prefix of the instance ID below.
        Set-Content -LiteralPath (Join-Path $busDir 'mana_bus_vf.inf') -Value @('[Version]', 'Class = System', 'DriverVer = 01/01/2026,2.0.18.52', '[M.NTamd64]', '%D% = Bus, PCI\VEN_1414&DEV_00BA&REV_00', '[Bus.Services]', 'AddService = mana_bus, 2, BusSvc', '[BusSvc]', 'ServiceBinary = %13%\mana_bus.sys')
        Set-Content -LiteralPath (Join-Path $netDir 'manavf.inf') -Value @('[Version]', 'Class = Net', 'DriverVer = 01/01/2026,2.0.18.52', '[M.NTamd64]', '%D% = Net, MANA_BUS\VEN_1414&ROLE_004C', '[Net.Services]', 'AddService = Mana, 2, NetSvc', '[NetSvc]', 'ServiceBinary = %13%\mana.sys')
        Set-Content -LiteralPath (Join-Path $busDir 'mana_bus.sys') -Value 'x'
        Set-Content -LiteralPath (Join-Path $netDir 'mana.sys') -Value 'x'
        Set-Content -LiteralPath (Join-Path $realWindows 'System32\drivers\netvsc.sys') -Value 'x'
        $vfKey = 'ControlSet002\Enum\PCI\VEN_1414&DEV_00BA&SUBSYS_00B91414&REV_00\5&a&0&0'
        $values = [ordered]@{
            'Select|Current'                         = [uint32]1
            'Select|Default'                         = [uint32]2
            # The configuration that last ran has netvsc disabled; the next boot (ControlSet002) is healthy.
            'ControlSet001\Services\netvsc|Start'    = [uint32]4
            'ControlSet002\Services\netvsc|Start'    = [uint32]3
            'ControlSet002\Services\netvsc|ImagePath' = '\SystemRoot\System32\drivers\netvsc.sys'
            "$vfKey|ConfigFlags"                     = [uint32]0x20
            "$vfKey|HardwareID"                      = [string[]]@('PCI\VEN_1414&DEV_00BA&SUBSYS_00B91414&REV_00', 'PCI\VEN_1414&DEV_00BA&SUBSYS_00B91414', 'PCI\VEN_1414&DEV_00BA&CC_020000', 'PCI\VEN_1414&DEV_00BA&CC_0200')
            "$vfKey|CompatibleIDs"                   = [string[]]@('PCI\VEN_1414&DEV_00BA&REV_00', 'PCI\VEN_1414&DEV_00BA', 'PCI\VEN_1414&CC_020000', 'PCI\VEN_1414&CC_0200')
            # The driver Plug and Play installed on the VF: its software key under Control\Class.
            "$vfKey|Driver"                          = '{4d36e97d-e325-11ce-bfc1-08002be10318}\0007'
            'ControlSet002\Control\Class\{4d36e97d-e325-11ce-bfc1-08002be10318}\0007|DriverVersion' = '2.0.18.52'
            'ControlSet002\Control\Class\{4d36e97d-e325-11ce-bfc1-08002be10318}\0007|DriverDate'    = '1-1-2026'
            'ControlSet002\Control\Class\{4d36e97d-e325-11ce-bfc1-08002be10318}\0007|InfPath'       = 'oem7.inf'
        }
        [RslManaTest.HiveWriter]::Save((Join-Path $realWindows 'System32\config\SYSTEM'), $values)

        $reader = Open-OfflineRegistryReader -Path (Join-Path $realWindows 'System32\config\SYSTEM')
        try {
            Assert-Equal 'PCI\VEN_1414&DEV_00BA&REV_00|PCI\VEN_1414&DEV_00BA|PCI\VEN_1414&CC_020000|PCI\VEN_1414&CC_0200' ($reader.ReadMultiString($vfKey, 'CompatibleIDs') -join '|') 'ReadMultiString returns every string of a REG_MULTI_SZ value.'
            Assert-True ($null -eq $reader.ReadMultiString($vfKey, 'LowerFilters')) 'An absent multi-string value is $null.'
            $threw = $false
            try { [void]$reader.ReadMultiString('ControlSet002\Services\netvsc', 'ImagePath') } catch { $threw = $_.Exception.Message -match 'not a registry multi-string' }
            Assert-True $threw 'A value of another type is an error, never read as a multi-string.'
        }
        finally { $reader.Dispose() }

        $result = Get-ManaOfflineAssessment -WindowsRoot $realWindows
        Assert-Equal 'ControlSet002|ControlSet001' "$($result.controlSet)|$($result.currentControlSet)" 'The real hive is assessed in its Select\Default control set.'
        Assert-Equal 'PCI\VEN_1414&DEV_00BA&REV_00' (@($result.manaDevices[0].hardwareIds) | Where-Object { $_ -eq 'PCI\VEN_1414&DEV_00BA&REV_00' }) 'The VF''s CompatibleIDs are read from the hive.'
        Assert-Equal 'READY' $result.verdict "The healthy next-boot control set with a revision-matched, reinstall-flagged VF is READY (problems: $($result.problems -join ';'); unknowns: $($result.unknowns -join ';'))."
        Assert-Equal '2.0.18.52|oem7.inf' "$($result.manaDevices[0].installedDriver.driverVersion)|$($result.manaDevices[0].installedDriver.infPath)" 'The installed driver is read from the real hive through the device''s Driver value.'
        # Only the VF has an installed driver; the Ethernet child is not enumerated yet, so its staged package counts too.
        Assert-Equal 'not-evaluated|installed+driver-store|2.0.18.52' "$($result.manaDriverVersion.status)|$($result.manaDriverVersion.evidenceSource)|$($result.manaDriverVersion.evaluatedVersion)" 'With no policy the installed version is reported but not evaluated.'
        $result = Get-ManaOfflineAssessment -WindowsRoot $realWindows -MinimumManaDriverVersion '2.1.0.0'
        Assert-True ($result.manaDriverVersion.status -eq 'outdated' -and $result.verdict -eq 'READY' -and @($result.problems).Count -eq 0) 'An outdated driver is reported without changing the verdict or the problems.'
        # Copilot review: a Driver value of the wrong type is version-only evidence; the readiness facts stay readable.
        $values["$vfKey|Driver"] = [uint32]7
        Remove-Item -LiteralPath (Join-Path $realWindows 'System32\config\SYSTEM') -Force
        [RslManaTest.HiveWriter]::Save((Join-Path $realWindows 'System32\config\SYSTEM'), $values)
        $result = Get-ManaOfflineAssessment -WindowsRoot $realWindows -MinimumManaDriverVersion '2.0.0.0'
        Assert-True ($result.systemHiveRead -and $result.verdict -eq 'READY' -and $result.manaDriverVersion.status -eq 'unknown' -and $result.manaDevices[0].installedDriver.readError -match 'Driver value could not be read') "A Driver value that is not a string leaves the verdict READY and the version unknown (verdict $($result.verdict); version $($result.manaDriverVersion.status))."
        Assert-True (@($result.readWarnings | Where-Object { $_ -match 'installed driver of PCI' }).Count -eq 1 -and @($result.readWarnings | Where-Object { $_ -match 'SYSTEM hive' }).Count -eq 0) 'The Driver read failure is a per-device warning, never an unreadable SYSTEM hive.'
        Write-Host 'PASS: a real offreg hive: ReadMultiString, Select\Default selection and HardwareID/CompatibleIDs matching.'
    }
    finally { Remove-Item -LiteralPath $realRoot -Recurse -Force -ErrorAction SilentlyContinue }
}

# --- Read-only contract against the script text ---------------------------------------------------
ForEach ($forbidden in 'reg(\.exe)?\s+(load|unload|add|delete|import|restore|save)', 'Set-ItemProperty', 'New-ItemProperty', 'Remove-ItemProperty', 'Set-Disk', 'bcdedit', 'Remove-Item') {
    Assert-True ($sourceText -notmatch $forbidden) "The detector must not contain a write primitive matching '$forbidden'."
    Assert-True ($helperText -notmatch $forbidden) "ManaReadiness.ps1 must not contain a write primitive matching '$forbidden'."
}
Assert-True ($sourceText -match 'Get-Windows-OsDrives-v3 -ReadOnly') 'Discovery must bring an offline disk online read-only.'
Assert-True ($sourceText -match '(?s)finally \{.*Restore-Disk-Partitions-v3') 'Disks must be returned to their attached state in a finally block.'
Assert-True ($helperText -match 'Open-OfflineRegistryReader') 'Hives must be read with the in-memory offreg reader.'
Assert-True ($sourceText -match '\[MANA-EVIDENCE-JSON\]') 'The detector must emit the shared MANA evidence marker.'
Assert-True ($sourceText -match "scenario\s*=\s*'mana-readiness'") 'The scenario must match linux-detect-mana-readiness.'
Assert-True ($sourceText -match '(?m)^\s*unknowns\s*=\s*\(\(\$unknowns') 'The evidence must carry top-level unknowns, as linux-detect-mana-readiness does.'
Assert-True ($sourceText -match "Test-ManaDriverVersionText -Text \`$MinimumManaDriverVersion") 'MinimumManaDriverVersion must be validated before use.'
Assert-True ($sourceText -match "mana-driver-version-below-minimum" -and $sourceText -match "mana-driver-version-known-bad") 'Version findings are reported as risk indicators.'
Assert-True ($helperText -match '(?s)\.Dispose\(\).*\.Dispose\(\)') 'Each reader must be disposed.'
Write-Host 'PASS: read-only contract (no hive mounts, registry writes or disk changes) and the evidence contract.'
