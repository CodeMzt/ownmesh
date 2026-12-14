<#
.SYNOPSIS
    Read-only verification of OwnMesh Guard persistent WFP objects (15-guards.md 3.1/7).

.DESCRIPTION
    STATUS: NOT EXECUTED in the development environment. Requires an elevated Windows
    host with the native WFP persistent install backend (not shipped unverified in this
    package build). This is a verification script/checklist artifact for the self-hosted
    M5 Windows WFP kernel runner; its output is NOT evidence until that job runs it.

    The script never modifies WFP. It exports the current WFP state with
    `netsh wfp show state` to a temporary file, then checks that the provider key,
    sublayer key and every persistent filter key from the generated plan JSON appear in
    the export. Run it:
      * after `apply --apply` exits (installer process gone),
      * after stopping/killing any guard supervisor process,
      * after rebooting Windows without re-running the installer,
      * after tunnel/proxy loss.

.PARAMETER PlanJson
    Path to a plan JSON produced by:
      python -m ownmesh_guards plan policy.json --out plan.json

.EXAMPLE
    .\verify_wfp_persistence.ps1 -PlanJson .\plan.json
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$PlanJson
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path -LiteralPath $PlanJson)) {
    throw "plan JSON not found: $PlanJson"
}
$plan = Get-Content -LiteralPath $PlanJson -Raw | ConvertFrom-Json
if ($plan.kind -ne "windows-wfp-persistent-install") {
    throw "plan kind '$($plan.kind)' is not windows-wfp-persistent-install"
}
if (-not $plan.wfp -or -not $plan.wfp.objects) {
    throw "plan JSON does not contain wfp.objects; regenerate it with `plan`"
}

$providerKey = [string]$plan.wfp.objects.provider.key
$sublayerKey = [string]$plan.wfp.objects.sublayer.key
$filterKeys = @($plan.wfp.objects.filters | ForEach-Object { [string]$_.filter_key })

$stateFile = Join-Path $env:TEMP ("ownmesh-wfp-state-{0}.xml" -f [guid]::NewGuid().ToString("N"))
try {
    # Read-only export of current WFP state; requires elevation.
    & netsh wfp show state file="$stateFile" | Out-Null
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $stateFile)) {
        throw "netsh wfp show state failed (exit $LASTEXITCODE); run from an elevated prompt"
    }
    $raw = Get-Content -LiteralPath $stateFile -Raw
    $missing = @()
    if ($raw -notmatch [regex]::Escape($providerKey)) { $missing += "provider $providerKey" }
    if ($raw -notmatch [regex]::Escape($sublayerKey)) { $missing += "sublayer $sublayerKey" }
    foreach ($key in $filterKeys) {
        if ($raw -notmatch [regex]::Escape($key)) { $missing += "filter $key" }
    }
    if ($missing.Count -gt 0) {
        Write-Error ("OwnMesh Guard persistent WFP objects missing: " + ($missing -join "; "))
        exit 1
    }
    Write-Output ("OK: provider {0}, sublayer {1}, and {2} persistent filter(s) are present in the current WFP state." -f $providerKey, $sublayerKey, $filterKeys.Count)
    Write-Output "Record this run (with timestamp, host and reboot/stage context) as M5 Windows WFP kernel evidence."
    exit 0
}
finally {
    if (Test-Path -LiteralPath $stateFile) {
        Remove-Item -LiteralPath $stateFile -Force -ErrorAction SilentlyContinue
    }
}
