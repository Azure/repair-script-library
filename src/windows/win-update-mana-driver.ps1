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
#     2. An approved update policy ($ManaDriverUpdatePolicy) must name the versions an update may install. It is
#        empty until the MANA and Networking SMEs approve one, so every update is refused today. "Newest" is never
#        assumed to be safe.
#     3. The target version (TargetVersion, or else the highest approved version) must be approved, at or above the
#        minimum, and not known-bad.
#     4. The repair VM must hold a complete MANA bus and Net-class Ethernet package at exactly the target version,
#        each with a catalog whose Authenticode signature is valid.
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
#   Optional approved version to plan for, for example 2.1.0.10. Defaults to the highest approved version.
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

# Versions an update may install. Empty until approved by the MANA and Networking SMEs (ADO 41141291), so every
# update is refused. Four dotted numbers, as in the INF DriverVer.
$ManaDriverUpdatePolicy = [pscustomobject]@{
    source           = ''
    approvedVersions = @()
}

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
    Param(
        [Parameter(Mandatory = $true)]$Assessment,
        [Parameter(Mandatory = $true)]$VersionStatus,
        [AllowEmptyCollection()][object[]]$RepairVmPackages = @(),
        $UpdatePolicy = $ManaDriverUpdatePolicy,
        [string]$TargetVersion = ''
    )

    $plan = [ordered]@{ decision = 'blocked'; targetVersion = $null; actions = @(); blockers = @() }
    switch ("$($VersionStatus.status)") {
        'outdated' { }
        'known-bad' { }
        'compatible' { $plan.decision = 'not-needed'; return [pscustomobject]$plan }
        'not-installed' { $plan.blockers += 'no MANA driver is installed: use win-fix-mana-driver to add one'; return [pscustomobject]$plan }
        'not-evaluated' { $plan.blockers += 'no approved MANA driver version policy, so the installed version is not evaluated (ADO 41141289)'; return [pscustomobject]$plan }
        default { $plan.blockers += "the installed MANA driver version is unknown ($($VersionStatus.reason)); it is never changed"; return [pscustomobject]$plan }
    }
    if ("$($VersionStatus.evidenceSource)" -ne 'installed') {
        $plan.blockers += 'the version was evaluated from staged packages, not from an installed driver: use win-fix-mana-driver'
        return [pscustomobject]$plan
    }
    if (@($Assessment.problems).Count -or @($Assessment.unknowns).Count) {
        $plan.blockers += "the installation is not READY ($(@(@($Assessment.problems) + @($Assessment.unknowns)) -join '; ')): run win-fix-mana-driver first"
    }

    $approved = @($UpdatePolicy.approvedVersions | Where-Object { $_ } | ForEach-Object { ConvertTo-ManaDriverVersion -Text "$_" } | Where-Object { $_ } | Sort-Object -Descending -Unique)
    if (-not $approved.Count) {
        $plan.blockers += 'no approved update version: the update policy is empty until the MANA and Networking SMEs approve one (ADO 41141291)'
        return [pscustomobject]$plan
    }
    $target = $(if ($TargetVersion) { ConvertTo-ManaDriverVersion -Text $TargetVersion } else { $approved[0] })
    $plan.targetVersion = "$target"
    if ($approved -notcontains $target) { $plan.blockers += "target version $target is not an approved update version" }
    $minimum = $(if ($VersionStatus.minimumVersion) { ConvertTo-ManaDriverVersion -Text "$($VersionStatus.minimumVersion)" })
    if ($minimum -and $target -lt $minimum) { $plan.blockers += "target version $target is below the minimum $minimum" }
    if ($VersionStatus.evaluatedVersion -and $target -le (ConvertTo-ManaDriverVersion -Text "$($VersionStatus.evaluatedVersion)")) {
        $plan.blockers += "target version $target is not newer than the installed $($VersionStatus.evaluatedVersion)"
    }

    $ids = Get-ManaFunctionId
    ForEach ($function in @(@('bus', $ids.vfBus, ''), @('ethernet', $ids.ethernet, 'Net'))) {
        $candidates = @($RepairVmPackages | Where-Object {
                $_.payload -eq 'complete' -and (ConvertTo-ManaDriverVersion -Text "$($_.driverVer)") -eq $target -and
                (Test-ManaPackageCoverage -Packages @($_) -Id $function[1] -Class $function[2])
            })
        $signed = @($candidates | Where-Object { "$($_.signature)" -eq 'Valid' })
        if (-not $candidates.Count) { $plan.blockers += "the repair VM has no complete MANA $($function[0]) package at version $target" }
        elseif (-not $signed.Count) { $plan.blockers += "the repair VM's MANA $($function[0]) package at version $target is not validly signed ($(@($candidates | ForEach-Object { "$($_.package): $($_.signature)" }) -join ', '))" }
        else { $plan.actions += [pscustomobject]@{ type = 'AddDriverPackage'; function = $function[0]; package = "$($signed[0].package)"; inf = "$($signed[0].inf)"; driverVer = "$($signed[0].driverVer)" } }
    }
    ForEach ($device in @($VersionStatus.installed | Where-Object { -not $_.optional })) {
        $plan.actions += [pscustomobject]@{ type = 'ReinstallDevice'; device = "$($device.device)"; from = "$($device.version)"; to = "$target" }
    }
    if (-not $plan.blockers.Count) { $plan.decision = 'update-planned' }
    return [pscustomobject]$plan
}

$status = $STATUS_ERROR
$report = [ordered]@{ schemaVersion = '1.0'; scenario = 'mana-driver-update'; producedBy = $scriptName; mode = $Mode; outcome = 'Failed' }
try {
    . .\src\windows\common\helpers\OfflineRepairCommon.ps1
    . .\src\windows\common\helpers\Get-OfflineWindowsDisk.ps1
    . .\src\windows\common\helpers\ManaReadiness.ps1

    if ($Mode -eq 'Update' -and $ConfirmUpdate -ne 'true') {
        throw 'Mode=Update requires ConfirmUpdate=true. No changes were made.'
    }

    $discoveryParameters = @{}
    if (-not [string]::IsNullOrWhiteSpace($OsDriveLetter)) { $discoveryParameters.WindowsDrive = $OsDriveLetter }
    $offline = Get-OfflineWindowsDisk @discoveryParameters
    Write-OfflineRepairLog
    if ([string]::IsNullOrWhiteSpace($OsDriveLetter) -and @($offline.Candidates).Count -gt 1) {
        $candidateDrives = @($offline.Candidates | ForEach-Object { $_.Drive }) -join ', '
        throw "Found $(@($offline.Candidates).Count) Windows installations ($candidateDrives). Refusing to guess; re-run with OsDriveLetter=<drive>."
    }
    $windowsRoot = $offline.WindowsPath
    Log-Output "START: $scriptName Mode=$Mode on $windowsRoot ($($offline.ProductName) build $($offline.BuildNumber))"

    $assessment = Get-ManaOfflineAssessment -WindowsRoot $windowsRoot -MinimumManaDriverVersion $MinimumManaDriverVersion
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
    Log-Output "[MANA-UPDATE-JSON] $($report | ConvertTo-Json -Depth 8 -Compress)"
}
return $status
