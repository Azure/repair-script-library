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
ForEach ($statement in $ast.EndBlock.Statements) {
    if ($statement -is [System.Management.Automation.Language.AssignmentStatementAst] -and $statement.Left.Extent.Text -eq '$ManaDriverUpdatePolicy') {
        . ([scriptblock]::Create($statement.Extent.Text))
    }
}
ForEach ($fn in $ast.FindAll({ Param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $false)) {
    . ([scriptblock]::Create($fn.Extent.Text))
}

# --- Policy gate ------------------------------------------------------------------------------------
Assert-Equal 0 @($ManaDriverUpdatePolicy.approvedVersions).Count 'No update version is approved until the SMEs approve a policy.'

$ready = [pscustomobject]@{ problems = @(); unknowns = @() }
function New-Status {
    Param([string]$Status, [string]$Version = '2.0.18.52', [string]$Source = 'installed', [string]$Minimum = '2.1.0.0')
    [pscustomobject]@{
        status = $Status; evaluatedVersion = $Version; evidenceSource = $Source; minimumVersion = $Minimum; reason = 'test'
        installed = @(
            [pscustomobject]@{ device = 'PCI\VEN_1414&DEV_00BA\5&a&0&0'; version = $Version; optional = $false },
            [pscustomobject]@{ device = 'MANA_BUS\VEN_1414&ROLE_004C\6&a&0&1'; version = $Version; optional = $false },
            [pscustomobject]@{ device = 'MANA_BUS\VEN_1414&ROLE_0003\6&a&0&2'; version = '1.0.0.0'; optional = $true })
    }
}
function New-RepairPackage {
    Param([string]$Function, [string]$Version, [string]$Signature = 'Valid', [string]$Payload = 'complete')
    $facts = @{ bus = @('System', 'PCI\VEN_1414&DEV_00BA&REV_00', 'mana_bus_vf'); ethernet = @('Net', 'MANA_BUS\VEN_1414&ROLE_004C', 'manavf') }[$Function]
    [pscustomobject]@{ package = "$($facts[2]).inf_$Version"; inf = "$($facts[2]).inf"; driverVer = "01/01/2026,$Version"; class = $facts[0]; hardwareIds = @($facts[1]); payload = $Payload; signature = $Signature }
}
$approved = [pscustomobject]@{ source = 'test'; approvedVersions = @('2.1.0.10', '2.1.0.5') }
$goodPackages = @((New-RepairPackage bus '2.1.0.10'), (New-RepairPackage ethernet '2.1.0.10'))

$cases = @(
    @{ name = 'shipped empty policy blocks every update'; status = (New-Status outdated); policy = $ManaDriverUpdatePolicy; target = ''; packages = $goodPackages; expect = 'blocked'; blocker = 'update policy is empty' }
    @{ name = 'compatible needs no update'; status = (New-Status compatible '2.1.0.10'); policy = $approved; target = ''; packages = $goodPackages; expect = 'not-needed'; blocker = '' }
    @{ name = 'not-evaluated is never changed'; status = (New-Status not-evaluated); policy = $approved; target = ''; packages = $goodPackages; expect = 'blocked'; blocker = 'no approved MANA driver version policy' }
    @{ name = 'unknown is never changed'; status = (New-Status unknown); policy = $approved; target = ''; packages = $goodPackages; expect = 'blocked'; blocker = 'never changed' }
    @{ name = 'not-installed goes to win-fix-mana-driver'; status = (New-Status not-installed); policy = $approved; target = ''; packages = $goodPackages; expect = 'blocked'; blocker = 'win-fix-mana-driver' }
    @{ name = 'a staged-only version goes to win-fix-mana-driver'; status = (New-Status outdated -Source 'driver-store'); policy = $approved; target = ''; packages = $goodPackages; expect = 'blocked'; blocker = 'staged packages' }
    @{ name = 'outdated with an approved, signed target is planned'; status = (New-Status outdated); policy = $approved; target = ''; packages = $goodPackages; expect = 'update-planned'; blocker = '' }
    @{ name = 'known-bad with an approved, signed target is planned'; status = (New-Status known-bad); policy = $approved; target = ''; packages = $goodPackages; expect = 'update-planned'; blocker = '' }
    @{ name = 'a target that is not approved is blocked'; status = (New-Status outdated); policy = $approved; target = '3.0.0.0'; packages = $goodPackages; expect = 'blocked'; blocker = 'not an approved update version' }
    @{ name = 'an approved target below the minimum is blocked'; status = (New-Status outdated -Minimum '2.1.0.8'); policy = $approved; target = '2.1.0.5'; packages = @((New-RepairPackage bus '2.1.0.5'), (New-RepairPackage ethernet '2.1.0.5')); expect = 'blocked'; blocker = 'below the minimum' }
    @{ name = 'a target not newer than the installed version is blocked'; status = (New-Status known-bad '2.1.0.10' -Minimum ''); policy = $approved; target = '2.1.0.10'; packages = $goodPackages; expect = 'blocked'; blocker = 'not newer than the installed' }
    @{ name = 'no repair VM package at the target version is blocked'; status = (New-Status outdated); policy = $approved; target = ''; packages = @((New-RepairPackage bus '2.1.0.10'), (New-RepairPackage ethernet '2.1.0.5')); expect = 'blocked'; blocker = 'no complete MANA ethernet package at version 2.1.0.10' }
    @{ name = 'an unsigned package is blocked'; status = (New-Status outdated); policy = $approved; target = ''; packages = @((New-RepairPackage bus '2.1.0.10' -Signature 'NotSigned'), (New-RepairPackage ethernet '2.1.0.10')); expect = 'blocked'; blocker = 'not validly signed' }
    @{ name = 'an incomplete package is not a source'; status = (New-Status outdated); policy = $approved; target = ''; packages = @((New-RepairPackage bus '2.1.0.10' -Payload 'incomplete'), (New-RepairPackage ethernet '2.1.0.10')); expect = 'blocked'; blocker = 'no complete MANA bus package' }
)
ForEach ($case in $cases) {
    $plan = Get-ManaDriverUpdatePlan -Assessment $ready -VersionStatus $case.status -RepairVmPackages $case.packages -UpdatePolicy $case.policy -TargetVersion $case.target
    Assert-Equal $case.expect $plan.decision "Update plan: $($case.name)."
    if ($case.blocker) { Assert-True (@($plan.blockers | Where-Object { $_ -like "*$($case.blocker)*" }).Count -eq 1) "Update plan: $($case.name) names the blocker '$($case.blocker)' (got: $(@($plan.blockers) -join '; '))." }
    else { Assert-Equal 0 @($plan.blockers).Count "Update plan: $($case.name) has no blocker." }
}

$plan = Get-ManaDriverUpdatePlan -Assessment $ready -VersionStatus (New-Status outdated) -RepairVmPackages $goodPackages -UpdatePolicy $approved
Assert-Equal '2.1.0.10' $plan.targetVersion 'Without TargetVersion the highest approved version is planned.'
Assert-Equal 'AddDriverPackage:bus,AddDriverPackage:ethernet,ReinstallDevice:,ReinstallDevice:' (@($plan.actions | ForEach-Object { "$($_.type):$($_.function)" }) -join ',') 'Both required packages are added and only the required devices are reinstalled.'
Assert-True (@($plan.actions | Where-Object { $_.device -match 'ROLE_0003' }).Count -eq 0) 'The optional RDMA device is not part of the update.'
$notReady = [pscustomobject]@{ problems = @('mana-driver-disabled:Mana'); unknowns = @() }
$plan = Get-ManaDriverUpdatePlan -Assessment $notReady -VersionStatus (New-Status outdated) -RepairVmPackages $goodPackages -UpdatePolicy $approved
Assert-True ($plan.decision -eq 'blocked' -and @($plan.blockers | Where-Object { $_ -match 'win-fix-mana-driver first' }).Count -eq 1) 'An installation that is not READY is repaired first, never updated.'
Write-Host "PASS: $($cases.Count + 4) update plan cases (policy gate, status gate, target version, signed complete source packages)."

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
ForEach ($forbidden in 'Add-WindowsDriver', 'Remove-WindowsDriver', 'reg(\.exe)?\s+(load|unload|add|delete|import|restore)', 'Set-ItemProperty', 'New-ItemProperty', 'Use-OfflineRegistryHive', 'Set-Disk', 'bcdedit', 'pnputil') {
    Assert-True ($sourceText -notmatch $forbidden) "The draft must not contain a write primitive matching '$forbidden'."
}
Assert-True ($sourceText -match "Mode -eq 'Update' -and \`$ConfirmUpdate -ne 'true'") 'Mode=Update requires ConfirmUpdate=true.'
Assert-True ($sourceText -match "if \(\`$Mode -eq 'Update'\) \{\s*throw ""Update is not available in this version") 'Mode=Update is always refused in this version.'
Write-Host 'PASS: read-only contract and Update refusal.'
