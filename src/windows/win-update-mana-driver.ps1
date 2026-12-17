#########################################################################################################
#
# .SYNOPSIS
#   Plans an opt-in update of an outdated or known-bad MANA driver on an offline Windows OS disk. v0.1.0 (draft)
#
# .DESCRIPTION
#   Runs on a repair VM against the source VM's OS disk attached as a data disk. win-fix-mana-driver adds a MANA
#   driver that is missing; this script is about a MANA driver that IS installed but whose version is outdated or
#   known-bad under an approved version policy (ADO 41141291). Updating a working network driver can cut the VM off,
#   so the update is opt-in and gated:
#
#     1. The installed version must be evaluated by win-detect-mana-readiness's version status (ManaReadiness.ps1)
#        as outdated or known-bad. not-installed is win-fix-mana-driver's job; not-evaluated (no policy), unknown
#        and compatible are never changed.
#     2. The shipped MANA driver version policy ($ManaDriverVersionPolicy in ManaReadiness.ps1: the minimum version
#        and the known-bad versions) must not be empty. It is empty until the inventory owned with the MANA PM is
#        approved, so every update is refused today. An operator MinimumManaDriverVersion alone never authorizes one.
#     3. The repair VM is the only source (decision with the VM Repair PM, 2026-12-17): new MANA driver versions
#        reach the Azure gallery images first, and az vm repair create builds the Windows repair VM from the latest
#        WS2022 gallery image, so the target is the repair VM's own driver version (one version for every Windows
#        release). It must be at or above the minimum, not known-bad, and newer than every installed VF bus and
#        Ethernet driver. TargetVersion only pins which repair VM version to use.
#     4. The repair VM must hold a complete MANA bus and Net-class Ethernet package at exactly the target version,
#        each with a catalog whose Authenticode signature is valid, matching each seen device's own
#        HardwareID/CompatibleIDs.
#
#   Every independent gate is checked, so the report lists all blockers at once. The disk is found the way
#   win-detect-mana-readiness finds it: brought online read-only if offline, and put back exactly as attached.
#
#   This draft only reports. Mode=Report (default) reads the disk and the repair VM, prints the plan and its
#   blockers, and makes no changes. Mode=Update requires ConfirmUpdate=true and is refused in this version: applying
#   the plan (backup, offline package add, device reinstall, rollback manifest, post-boot verification) is designed
#   in ADO 41141291 and will be implemented only after the version policy and the security review are approved.
#
#   Emits one machine-readable JSON line prefixed with [MANA-UPDATE-JSON].
#
# .PARAMETER Mode
#   Report (default) or Update. Update is refused in this version.
#
# .PARAMETER OsDriveLetter
#   Optional drive letter selecting one offline Windows installation, for example F or F:.
#
# .PARAMETER TargetVersion
#   Optional repair VM driver version to plan for, for example 2.1.0.10. Defaults to the highest version for which
#   the repair VM holds both a bus and an Ethernet package.
#
# .PARAMETER MinimumManaDriverVersion
#   Optional minimum for this run, passed to the version status (as in win-detect-mana-readiness).
#
# .PARAMETER ConfirmUpdate
#   true to authorize Mode=Update. Required in addition to Mode=Update.
#
# .NOTES
#   Requires the --run-on-repair option. Read-only: no hive mounts, registry writes, DISM servicing or disk changes.
#
# .EXAMPLE
#   az vm repair run -g sourceRG -n problemVM --run-id win-update-mana-driver --run-on-repair
#
#########################################################################################################

Param(
    [Parameter(Mandatory = $false)][ValidateSet('Report', 'Update')][string]$Mode = 'Report',
    [Parameter(Mandatory = $false)][ValidatePattern('^[A-Za-z]:?$')][string]$OsDriveLetter = '',
    [Parameter(Mandatory = $false)][ValidatePattern('^(\d{1,9}(\.\d{1,9}){1,3})?$')][string]$TargetVersion = '',
    [Parameter(Mandatory = $false)][ValidatePattern('^(\d{1,9}(\.\d{1,9}){1,3})?$')][string]$MinimumManaDriverVersion = '',
    [Parameter(Mandatory = $false)][ValidateSet('', 'true', 'false')][string]$ConfirmUpdate = ''
)

. .\src\windows\common\setup\init.ps1

$scriptName = 'win-update-mana-driver'

function Get-ManaPackageSignature {
    # 'Valid' when every catalog (.cat) in the package directory has a valid Authenticode signature; otherwise the
    # first other status, or 'NoCatalog'. Read-only.
    Param([Parameter(Mandatory = $true)][string]$PackageDirectory)
    $catalogs = @(Get-ChildItem -LiteralPath $PackageDirectory -Filter '*.cat' -File -ErrorAction Stop)
    if (-not $catalogs.Count) { return 'NoCatalog' }
    ForEach ($catalog in $catalogs) {
        $state = "$((Get-AuthenticodeSignature -FilePath $catalog.FullName -ErrorAction Stop).Status)"
        if ($state -ne 'Valid') { return $state }
    }
    return 'Valid'
}

function Get-ManaDriverUpdatePlan {
    # Decides whether the MANA driver on one installation may be updated, and to which repair VM packages. Every
    # reason not to update is a blocker; the plan's actions are only listed, never applied, by this version.
    # Every independent gate is checked so the report lists all blockers at once; actions are listed only when the
    # plan has no blocker.
    Param(
        [Parameter(Mandatory = $true)]$Assessment,
        [Parameter(Mandatory = $true)]$VersionStatus,
        [AllowEmptyCollection()][object[]]$RepairVmPackages = @(),
        $VersionPolicy = $ManaDriverVersionPolicy,
        [string]$TargetVersion = ''
    )

    $plan = [ordered]@{ decision = 'blocked'; targetVersion = $null; actions = @(); blockers = @() }
    if ("$($VersionStatus.status)" -eq 'compatible') { $plan.decision = 'not-needed'; return [pscustomobject]$plan }
    switch ("$($VersionStatus.status)") {
        'outdated' { }
        'known-bad' { }
        'not-installed' { $plan.blockers += 'no MANA driver is installed: use win-fix-mana-driver to add one' }
        'not-evaluated' { $plan.blockers += 'the installed version is not evaluated: there is no version policy or minimum to compare it with (ADO 41141289)' }
        default { $plan.blockers += "the installed MANA driver version is unknown ($($VersionStatus.reason)); it is never changed" }
    }
    if (@('outdated', 'known-bad') -contains "$($VersionStatus.status)" -and "$($VersionStatus.evidenceSource)" -ne 'installed') {
        $plan.blockers += 'the version was evaluated (at least partly) from staged packages, not only from installed drivers: use win-fix-mana-driver'
    }
    if (@($Assessment.problems).Count -or @($Assessment.unknowns).Count) {
        $plan.blockers += "the installation is not READY ($(@(@($Assessment.problems) + @($Assessment.unknowns)) -join '; ')): run win-fix-mana-driver first"
    }

    $knownBad = @($VersionPolicy.knownBad | Where-Object { $_ } | ForEach-Object { ConvertTo-ManaDriverVersion -Text "$_" } | Where-Object { $_ })
    if (-not "$($VersionPolicy.minimumVersion)" -and -not $knownBad.Count) {
        $plan.blockers += 'no approved MANA driver version policy (minimum and known-bad versions) is shipped yet; an operator minimum alone never authorizes an update (ADO 41141291)'
    }

    # The target is the repair VM's own driver: the highest version for which it holds both a complete bus and a
    # complete Net-class Ethernet package, or TargetVersion when the operator pins one.
    $ids = Get-ManaFunctionId
    $sourceVersions = @(ForEach ($function in @(@($ids.vfBus, ''), @($ids.ethernet, 'Net'))) {
            , @($RepairVmPackages | Where-Object { $_.payload -eq 'complete' -and (Test-ManaPackageCoverage -Packages @($_) -Id $function[0] -Class $function[1]) } |
                    ForEach-Object { ConvertTo-ManaDriverVersion -Text "$($_.driverVer)" } | Where-Object { $_ } | Sort-Object -Unique)
        })
    $common = @($sourceVersions[0] | Where-Object { $sourceVersions[1] -contains $_ } | Sort-Object -Descending)
    if ($TargetVersion) { $target = ConvertTo-ManaDriverVersion -Text $TargetVersion }
    elseif ($common.Count) { $target = $common[0] }
    else {
        $plan.blockers += 'the repair VM has no complete MANA bus and Ethernet packages at the same version, so there is no driver to install: create the repair VM from the latest gallery image'
        return [pscustomobject]$plan
    }
    $plan.targetVersion = "$target"
    if ($knownBad -contains $target) { $plan.blockers += "target version $target is a known-bad MANA driver version" }
    $minimum = $(if ($VersionStatus.minimumVersion) { ConvertTo-ManaDriverVersion -Text "$($VersionStatus.minimumVersion)" })
    if ($minimum -and $target -lt $minimum) { $plan.blockers += "target version $target is below the minimum $minimum" }

    # The VF bus and Ethernet devices, installed or seen: every one must move to a newer version, and every one must
    # be covered by the source package through its own HardwareID/CompatibleIDs.
    $functionOf = {
        Param([string]$Path)
        $parts = $Path -split '\\'
        $deviceId = "$($parts[0])\$($parts[1])"
        if (Test-ManaIdMatch -A $deviceId -B $ids.vfBus) { 'bus' } elseif (Test-ManaIdMatch -A $deviceId -B $ids.ethernet) { 'ethernet' }
    }
    $requiredInstalled = @($VersionStatus.installed | Where-Object { & $functionOf "$($_.device)" })
    ForEach ($device in $requiredInstalled) {
        $installedVersion = ConvertTo-ManaDriverVersion -Text "$($device.version)"
        if (-not $installedVersion -or $target -le $installedVersion) {
            $plan.blockers += "target version $target is not newer than $($device.device) at $($device.version)"
        }
    }
    $requiredSeen = @($Assessment.manaDevices | Where-Object { $_ -and (& $functionOf "$($_.path)") })

    $selected = @()
    ForEach ($function in @(@('bus', $ids.vfBus, ''), @('ethernet', $ids.ethernet, 'Net'))) {
        $candidates = @($RepairVmPackages | Where-Object {
                $_.payload -eq 'complete' -and (ConvertTo-ManaDriverVersion -Text "$($_.driverVer)") -eq $target -and
                (Test-ManaPackageCoverage -Packages @($_) -Id $function[1] -Class $function[2])
            })
        $signed = @($candidates | Where-Object { "$($_.signature)" -eq 'Valid' })
        if (-not $candidates.Count) { $plan.blockers += "the repair VM has no complete MANA $($function[0]) package at version $target"; continue }
        if (-not $signed.Count) { $plan.blockers += "the repair VM's MANA $($function[0]) package at version $target is not validly signed ($(@($candidates | ForEach-Object { "$($_.package): $($_.signature)" }) -join ', '))"; continue }
        $devicesOfFunction = @($requiredSeen | Where-Object { (& $functionOf "$($_.path)") -eq $function[0] })
        $usableSigned = $signed
        ForEach ($device in $devicesOfFunction) {
            $covering = @($signed | Where-Object { Test-ManaDeviceDriverStaged -DevicePath "$($device.path)" -DeviceIds @($device.hardwareIds | Where-Object { $_ }) -Packages @($_) })
            if (-not $covering.Count) { $plan.blockers += "no signed $($function[0]) package at version $target matches the hardware IDs of $($device.path)" }
            else { $usableSigned = @($usableSigned | Where-Object { $covering -contains $_ }) }
        }
        if ($usableSigned.Count) { $selected += [pscustomobject]@{ type = 'AddDriverPackage'; function = $function[0]; package = "$($usableSigned[0].package)"; inf = "$($usableSigned[0].inf)"; driverVer = "$($usableSigned[0].driverVer)" } }
        elseif ($devicesOfFunction.Count -gt 1) { $plan.blockers += "no single signed $($function[0]) package at version $target covers every $($function[0]) device" }
    }

    if (-not $plan.blockers.Count) {
        $plan.decision = 'update-planned'
        $plan.actions = @($selected) + @($requiredInstalled | ForEach-Object { [pscustomobject]@{ type = 'ReinstallDevice'; device = "$($_.device)"; from = "$($_.version)"; to = "$target" } })
    }
    return [pscustomobject]$plan
}

$status = $STATUS_ERROR
$report = [ordered]@{ schemaVersion = '1.0'; scenario = 'mana-driver-update'; producedBy = $scriptName; mode = $Mode; outcome = 'Failed' }
try {
    . .\src\windows\common\helpers\Get-Disk-Partitions-v3.ps1
    . .\src\windows\common\helpers\OfflineRepairCommon.ps1
    . .\src\windows\common\helpers\ManaReadiness.ps1

    if ($Mode -eq 'Update' -and $ConfirmUpdate -ne 'true') {
        throw 'Mode=Update requires ConfirmUpdate=true. No changes were made.'
    }

    # Read-only discovery, as win-detect-mana-readiness does: an offline disk is brought online read-only and put
    # back in finally. A disk that cannot be read that way is reported, never prepared for writes.
    if ($OsDriveLetter) { $osDrives = @($OsDriveLetter.TrimEnd(':').ToUpperInvariant()) }
    else { $osDrives = @(Get-Windows-OsDrives-v3 -ReadOnly) }
    if ($osDrives.Count -eq 0) {
        throw 'No Windows installation could be read on any attached data disk without changing it. Confirm the source OS disk is attached and not offline because of a disk ID collision.'
    }
    if ($osDrives.Count -gt 1) {
        throw "Found $($osDrives.Count) Windows installations ($($osDrives -join ', ')). Refusing to guess; re-run with OsDriveLetter=<drive>."
    }
    $windowsRoot = "$($osDrives[0]):\Windows"
    if (-not (Test-Path -LiteralPath "$windowsRoot\System32\config\SYSTEM" -PathType Leaf)) { throw "$windowsRoot is not a Windows installation." }

    $assessment = Get-ManaOfflineAssessment -WindowsRoot $windowsRoot -MinimumManaDriverVersion $MinimumManaDriverVersion
    Log-Output "START: $scriptName Mode=$Mode on $windowsRoot ($($assessment.productName) build $($assessment.currentBuild))"
    ForEach ($warning in $assessment.readWarnings) { Log-Warning $warning }
    $version = $assessment.manaDriverVersion
    Log-Output "Installed MANA driver: status $($version.status), version $($version.evaluatedVersion) ($($version.evidenceSource)); policy $($version.policySource)."

    $repairVmPackages = @()
    $source = Get-OfflineDriverPackage -WindowsRoot $env:SystemRoot -InfPrefix 'mana'
    ForEach ($pkg in @($source.packages)) {
        $signature = 'NotChecked'
        if ($pkg.payload -eq 'complete') {
            try { $signature = Get-ManaPackageSignature -PackageDirectory "$env:SystemRoot\System32\DriverStore\FileRepository\$($pkg.package)" }
            catch { $signature = 'Unreadable'; Log-Warning "Could not check the signature of the repair VM package $($pkg.package): $($_.Exception.Message)" }
        }
        $repairVmPackages += ($pkg | Add-Member -NotePropertyName signature -NotePropertyValue $signature -PassThru)
    }

    $plan = Get-ManaDriverUpdatePlan -Assessment $assessment -VersionStatus $version -RepairVmPackages $repairVmPackages -TargetVersion $TargetVersion
    ForEach ($action in $plan.actions) {
        switch ($action.type) {
            'AddDriverPackage' { Log-Output "PLAN: add the repair VM's signed $($action.function) package $($action.inf) ($($action.driverVer))" }
            'ReinstallDevice' { Log-Output "PLAN: reinstall $($action.device) at next boot ($($action.from) -> $($action.to))" }
        }
    }
    ForEach ($blocker in $plan.blockers) { Log-Warning "BLOCKED: $blocker" }
    $report.versionStatus = [ordered]@{ status = $version.status; evaluatedVersion = $version.evaluatedVersion; evidenceSource = $version.evidenceSource; policySource = $version.policySource }
    $report.repairVmPackages = @($repairVmPackages | ForEach-Object { [ordered]@{ package = $_.package; driverVer = $_.driverVer; payload = $_.payload; signature = $_.signature } })
    $report.plan = $plan

    if ($Mode -eq 'Update') {
        throw "Update is not available in this version: applying the plan waits for an approved version policy and security review (ADO 41141291). Plan decision: $($plan.decision). No changes were made."
    }
    $report.outcome = 'Report'
    Log-Output "Report only: decision $($plan.decision), $(@($plan.actions).Count) planned action(s), $(@($plan.blockers).Count) blocker(s). No changes were made."
    $status = $STATUS_SUCCESS
}
catch {
    $report.error = $_.Exception.Message
    Log-Error "$scriptName failed: $($_.Exception.Message)"
}
finally {
    # Leave every disk exactly as attached, and flush helper logs, before the evidence line.
    if (Get-Command Restore-Disk-Partitions-v3 -ErrorAction SilentlyContinue) {
        $notRestored = @(Restore-Disk-Partitions-v3)
        if ($notRestored.Count) {
            $status = $STATUS_ERROR
            $report.outcome = 'Failed'
            $report.diskNotRestored = $notRestored
            Log-Error "Disk $($notRestored -join ', ') could not be returned to offline and writable. Before running a repair script, run diskpart: select disk <n>, offline disk, attributes disk clear readonly."
        }
    }
    if (Get-Command Write-OfflineRepairLog -ErrorAction SilentlyContinue) { Write-OfflineRepairLog }
    Log-Output "[MANA-UPDATE-JSON] $($report | ConvertTo-Json -Depth 8 -Compress)"
}
return $status
