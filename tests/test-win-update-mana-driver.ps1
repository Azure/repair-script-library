# Fixture tests for win-update-mana-driver.ps1 (draft, report only).
# Run from the repository root (Windows PowerShell 5.1 and PowerShell 7; no elevation needed):
#   pwsh -NoProfile -File ./tests/test-win-update-mana-driver.ps1

$ErrorActionPreference = 'Stop'
$repositoryRoot = Split-Path $PSScriptRoot -Parent
$sourceScript = Join-Path $repositoryRoot 'src/windows/win-update-mana-driver.ps1'
$sourceText = Get-Content -LiteralPath $sourceScript -Raw

function Assert-True {
    Param([bool]$Condition, [string]$Message)
    if (-not $Condition) { throw "ASSERTION FAILED: $Message" }
}

function Assert-Equal {
    Param($Expected, $Actual, [string]$Message)
    if ("$Expected" -ne "$Actual") { throw "ASSERTION FAILED: $Message (expected '$Expected', got '$Actual')" }
}

$parseErrors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($sourceScript, [ref]$null, [ref]$parseErrors)
Assert-True ($parseErrors.Count -eq 0) "The script must parse cleanly: $($parseErrors | Out-String)"
. (Join-Path $repositoryRoot 'src/windows/common/helpers/ManaReadiness.ps1')
ForEach ($fn in $ast.FindAll({ Param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $false)) {
    . ([scriptblock]::Create($fn.Extent.Text))
}

# --- Policy gate ------------------------------------------------------------------------------------
Assert-True ($sourceText -notmatch 'approvedVersions') 'There is no separate approved-update list: the repair VM is the source (decision 2026-12-17).'
Assert-Equal '' "$($ManaDriverVersionPolicy.minimumVersion)$(@($ManaDriverVersionPolicy.knownBad) -join '')" 'No version policy is shipped until the inventory is approved.'

$vfDevice = [pscustomobject]@{ path = 'PCI\VEN_1414&DEV_00BA&SUBSYS_1&REV_00\5&a&0&0'; hardwareIds = @('PCI\VEN_1414&DEV_00BA&SUBSYS_1&REV_00', 'PCI\VEN_1414&DEV_00BA&REV_00', 'PCI\VEN_1414&DEV_00BA') }
$ethDevice = [pscustomobject]@{ path = 'MANA_BUS\VEN_1414&ROLE_004C\6&a&0&1'; hardwareIds = @('MANA_BUS\VEN_1414&ROLE_004C') }
$ready = [pscustomobject]@{ problems = @(); unknowns = @(); manaDevices = @($vfDevice, $ethDevice) }
function New-Status {
    Param([string]$Status, [string]$Version = '2.0.18.52', [string]$Source = 'installed', [string]$Minimum = '2.1.0.0', [string]$BusVersion)
    [pscustomobject]@{
        status = $Status; evaluatedVersion = $Version; evidenceSource = $Source; minimumVersion = $Minimum; reason = 'test'
        installed = @(
            [pscustomobject]@{ device = $vfDevice.path; version = $(if ($BusVersion) { $BusVersion } else { $Version }); optional = $false },
            [pscustomobject]@{ device = $ethDevice.path; version = $Version; optional = $false },
            [pscustomobject]@{ device = 'MANA_BUS\VEN_1414&ROLE_0003\6&a&0&2'; version = '1.0.0.0'; optional = $true })
    }
}
function New-RepairPackage {
    Param([string]$Function, [string]$Version, [string]$Signature = 'Valid', [string]$Payload = 'complete', [string]$HardwareId)
    $facts = @{ bus = @('System', 'PCI\VEN_1414&DEV_00BA&REV_00', 'mana_bus_vf'); ethernet = @('Net', 'MANA_BUS\VEN_1414&ROLE_004C', 'manavf') }[$Function]
    [pscustomobject]@{ package = "$($facts[2]).inf_$Version"; inf = "$($facts[2]).inf"; driverVer = "01/01/2026,$Version"; class = $facts[0]; hardwareIds = @($(if ($HardwareId) { $HardwareId } else { $facts[1] })); payload = $Payload; signature = $Signature }
}
$policy = [pscustomobject]@{ source = 'test'; minimumVersion = '2.1.0.0'; knownBad = @('2.0.18.40') }
$shipped = $ManaDriverVersionPolicy
$goodPackages = @((New-RepairPackage bus '2.1.0.10'), (New-RepairPackage ethernet '2.1.0.10'))

$cases = @(
    @{ name = 'shipped empty version policy blocks every update'; status = (New-Status outdated); policy = $shipped; target = ''; packages = $goodPackages; expect = 'blocked'; blocker = 'no approved MANA driver version policy (minimum and known-bad versions)' }
    @{ name = 'an operator minimum alone never authorizes an update'; status = (New-Status outdated -Minimum '99.0.0.0'); policy = $shipped; target = ''; packages = $goodPackages; expect = 'blocked'; blocker = 'an operator minimum alone never authorizes' }
    @{ name = 'compatible needs no update'; status = (New-Status compatible '2.1.0.10'); policy = $policy; target = ''; packages = $goodPackages; expect = 'not-needed'; blocker = '' }
    @{ name = 'not-evaluated is never changed'; status = (New-Status not-evaluated); policy = $policy; target = ''; packages = $goodPackages; expect = 'blocked'; blocker = 'is not evaluated' }
    @{ name = 'unknown is never changed'; status = (New-Status unknown); policy = $policy; target = ''; packages = $goodPackages; expect = 'blocked'; blocker = 'never changed' }
    @{ name = 'not-installed goes to win-fix-mana-driver'; status = (New-Status not-installed); policy = $policy; target = ''; packages = $goodPackages; expect = 'blocked'; blocker = 'win-fix-mana-driver' }
    @{ name = 'a staged-only version goes to win-fix-mana-driver'; status = (New-Status outdated -Source 'driver-store'); policy = $policy; target = ''; packages = $goodPackages; expect = 'blocked'; blocker = 'staged packages' }
    @{ name = 'outdated with the repair VM driver is planned'; status = (New-Status outdated); policy = $policy; target = ''; packages = $goodPackages; expect = 'update-planned'; blocker = '' }
    @{ name = 'known-bad with the repair VM driver is planned'; status = (New-Status known-bad); policy = $policy; target = ''; packages = $goodPackages; expect = 'update-planned'; blocker = '' }
    @{ name = 'a pinned target the repair VM does not hold is blocked'; status = (New-Status outdated); policy = $policy; target = '3.0.0.0'; packages = $goodPackages; expect = 'blocked'; blocker = 'no complete MANA bus package at version 3.0.0.0' }
    @{ name = 'a repair VM driver below the minimum is blocked'; status = (New-Status outdated -Minimum '2.1.0.8'); policy = $policy; target = ''; packages = @((New-RepairPackage bus '2.1.0.5'), (New-RepairPackage ethernet '2.1.0.5')); expect = 'blocked'; blocker = 'below the minimum' }
    @{ name = 'a repair VM driver not newer than the installed one is blocked'; status = (New-Status known-bad '2.1.0.10' -Minimum ''); policy = $policy; target = ''; packages = $goodPackages; expect = 'blocked'; blocker = 'is not newer than' }
    @{ name = 'bus and Ethernet at different versions give no target'; status = (New-Status outdated); policy = $policy; target = ''; packages = @((New-RepairPackage bus '2.1.0.10'), (New-RepairPackage ethernet '2.1.0.5')); expect = 'blocked'; blocker = 'no complete MANA bus and Ethernet packages at the same version' }
    @{ name = 'no repair VM package at a pinned version is blocked'; status = (New-Status outdated); policy = $policy; target = '2.1.0.10'; packages = @((New-RepairPackage bus '2.1.0.10'), (New-RepairPackage ethernet '2.1.0.5')); expect = 'blocked'; blocker = 'no complete MANA ethernet package at version 2.1.0.10' }
    @{ name = 'an unsigned package is blocked'; status = (New-Status outdated); policy = $policy; target = ''; packages = @((New-RepairPackage bus '2.1.0.10' -Signature 'NotSigned'), (New-RepairPackage ethernet '2.1.0.10')); expect = 'blocked'; blocker = 'not validly signed' }
    @{ name = 'an incomplete package is not a source'; status = (New-Status outdated); policy = $policy; target = ''; packages = @((New-RepairPackage bus '2.1.0.10' -Payload 'incomplete'), (New-RepairPackage ethernet '2.1.0.10')); expect = 'blocked'; blocker = 'at the same version' }
    @{ name = 'a repair VM driver on the known-bad list is blocked'; status = (New-Status outdated); policy = ([pscustomobject]@{ source = 'test'; minimumVersion = ''; knownBad = @('2.1.0.10') }); target = ''; packages = $goodPackages; expect = 'blocked'; blocker = 'is a known-bad MANA driver version' }
)
ForEach ($case in $cases) {
    $plan = Get-ManaDriverUpdatePlan -Assessment $ready -VersionStatus $case.status -RepairVmPackages $case.packages -VersionPolicy $case.policy -TargetVersion $case.target
    Assert-Equal $case.expect $plan.decision "Update plan: $($case.name)."
    if ($case.blocker) { Assert-True (@($plan.blockers | Where-Object { $_ -like "*$($case.blocker)*" }).Count -ge 1) "Update plan: $($case.name) names the blocker '$($case.blocker)' (got: $(@($plan.blockers) -join '; '))." }
    else { Assert-Equal 0 @($plan.blockers).Count "Update plan: $($case.name) has no blocker." }
}

$plan = Get-ManaDriverUpdatePlan -Assessment $ready -VersionStatus (New-Status outdated) -RepairVmPackages $goodPackages -VersionPolicy $policy
Assert-Equal '2.1.0.10' $plan.targetVersion 'Without TargetVersion the repair VM driver version is the target.'
Assert-Equal 'AddDriverPackage:bus,AddDriverPackage:ethernet,ReinstallDevice:,ReinstallDevice:' (@($plan.actions | ForEach-Object { "$($_.type):$($_.function)" }) -join ',') 'Both required packages are added and only the required devices are reinstalled.'
Assert-True (@($plan.actions | Where-Object { $_.device -match 'ROLE_0003' }).Count -eq 0) 'The optional RDMA device is not part of the update.'
$plan = Get-ManaDriverUpdatePlan -Assessment $ready -VersionStatus (New-Status outdated) -RepairVmPackages @($goodPackages + @((New-RepairPackage bus '2.2.0.0'), (New-RepairPackage ethernet '2.2.0.0'), (New-RepairPackage bus '2.3.0.0'))) -VersionPolicy $policy
Assert-Equal '2.2.0.0|update-planned' "$($plan.targetVersion)|$($plan.decision)" 'The highest version for which the repair VM holds both a bus and an Ethernet package is the target.'
$notReady = [pscustomobject]@{ problems = @('mana-driver-disabled:Mana'); unknowns = @() }
$plan = Get-ManaDriverUpdatePlan -Assessment $notReady -VersionStatus (New-Status outdated) -RepairVmPackages $goodPackages -VersionPolicy $policy
Assert-True ($plan.decision -eq 'blocked' -and @($plan.blockers | Where-Object { $_ -match 'win-fix-mana-driver first' }).Count -eq 1) 'An installation that is not READY is repaired first, never updated.'
Assert-Equal 0 @($plan.actions).Count 'A blocked plan lists no actions.'
# PR review: every independent blocker is listed, and actions stay empty while anything blocks.
$plan = Get-ManaDriverUpdatePlan -Assessment $notReady -VersionStatus (New-Status not-evaluated) -RepairVmPackages $goodPackages -VersionPolicy $shipped
Assert-True ($plan.decision -eq 'blocked' -and @($plan.actions).Count -eq 0 -and @('is not evaluated', 'not READY', 'no approved MANA driver version policy (minimum' | Where-Object { $p = $_; @($plan.blockers | Where-Object { $_ -like "*$p*" }).Count -eq 1 }).Count -eq 3) "A NOT_READY, not-evaluated guest under the shipped empty policy lists all three blockers (got: $(@($plan.blockers) -join '; '))."
# PR review: the target must be newer than every required installed driver, not only the lowest.
$plan = Get-ManaDriverUpdatePlan -Assessment $ready -VersionStatus (New-Status outdated '2.0.0.0' -BusVersion '3.0.0.0') -RepairVmPackages $goodPackages -VersionPolicy $policy
Assert-True ($plan.decision -eq 'blocked' -and @($plan.blockers | Where-Object { $_ -match "not newer than $([regex]::Escape($vfDevice.path)) at 3\.0\.0\.0" }).Count -eq 1 -and @($plan.actions).Count -eq 0) "A bus driver newer than the target blocks the plan (got: $(@($plan.blockers) -join '; '))."
# PR review: a package must match each seen device's own IDs.
$plan = Get-ManaDriverUpdatePlan -Assessment $ready -VersionStatus (New-Status outdated) -RepairVmPackages @((New-RepairPackage bus '2.1.0.10' -HardwareId 'PCI\VEN_1414&DEV_00BA&REV_01'), (New-RepairPackage ethernet '2.1.0.10')) -VersionPolicy $policy
Assert-True ($plan.decision -eq 'blocked' -and @($plan.blockers | Where-Object { $_ -like '*matches the hardware IDs of PCI*' }).Count -eq 1) "A REV_01-only bus package does not cover a REV_00 VF (got: $(@($plan.blockers) -join '; '))."
Write-Host "PASS: $($cases.Count + 9) update plan cases (version policy gate, status gate, repair VM driver as the target, signed complete source packages)."
# --- Signature check ----------------------------------------------------------------------------------
$sigRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("mana-update-sig-" + [guid]::NewGuid().ToString('N'))
try {
    New-Item -ItemType Directory -Path $sigRoot | Out-Null
    Assert-Equal 'NoCatalog' (Get-ManaPackageSignature -PackageDirectory $sigRoot) 'A package without a catalog is not signed.'
    Set-Content -LiteralPath (Join-Path $sigRoot 'mana.cat') -Value 'not a catalog'
    Assert-True ((Get-ManaPackageSignature -PackageDirectory $sigRoot) -ne 'Valid') 'An unsigned catalog is not Valid.'
    Write-Host 'PASS: package signature check (no catalog, unsigned catalog).'
}
finally { Remove-Item -LiteralPath $sigRoot -Recurse -Force -ErrorAction SilentlyContinue }

# --- Read-only contract and Update refusal against the script text ------------------------------------
ForEach ($forbidden in 'Add-WindowsDriver', 'Remove-WindowsDriver', 'reg(\.exe)?\s+(load|unload|add|delete|import|restore)', 'Set-ItemProperty', 'New-ItemProperty', 'Use-OfflineRegistryHive', 'Set-Disk', 'bcdedit', 'pnputil', 'Get-OfflineWindowsDisk') {
    Assert-True ($sourceText -notmatch $forbidden) "The draft must not contain a write primitive matching '$forbidden'."
}
Assert-True ($sourceText -match "Mode -eq 'Update' -and \`$ConfirmUpdate -ne 'true'") 'Mode=Update requires ConfirmUpdate=true.'
Assert-True ($sourceText -match "if \(\`$Mode -eq 'Update'\) \{\s*throw ""Update is not available in this version") 'Mode=Update is always refused in this version.'
Assert-True ($sourceText -match 'Get-Windows-OsDrives-v3 -ReadOnly') 'Discovery brings disks online read-only only.'
Assert-True ($sourceText -match '(?s)finally \{.*Restore-Disk-Partitions-v3.*Write-OfflineRepairLog.*MANA-UPDATE-JSON') 'finally restores the disks and flushes helper logs before the evidence line.'
Write-Host 'PASS: read-only contract, read-only discovery with restore, and Update refusal.'
