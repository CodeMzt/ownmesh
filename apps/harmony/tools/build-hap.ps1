# SPDX-License-Identifier: GPL-3.0-or-later
# Builds the unsigned debug HAP with the DevEco Studio bundled toolchain.
# No absolute tool paths, user names, or signing material live in this script:
#   -StudioHome / DEVECO_STUDIO_HOME : DevEco Studio installation directory
#   -SdkHome    / DEVECO_SDK_HOME    : SDK directory (defaults to <StudioHome>\sdk)
#   -OhosGo     / OWNMESH_OHOS_GO    : pinned OpenHarmony Go checkout (or <Tools>\ohos-go)
#   -Tools      / OWNMESH_HARMONY_TOOLS : optional tools directory containing ohos-go
#   -Python                          : Python interpreter for standard HAP staging
#   -OutDir     / OWNMESH_HAP_OUT    : optional directory to copy the unsigned HAP into
#   -Staged                          : internal mode for pre-staged isolated projects
# Signing is intentionally absent: official HAPs are signed only offline under the
# release-signing custody rule (ADR-0010, docs/design/13 §6, docs/design/09 §3.6).
param(
  [string]$StudioHome = $env:DEVECO_STUDIO_HOME,
  [string]$SdkHome = $env:DEVECO_SDK_HOME,
  [string]$OhosGo = $env:OWNMESH_OHOS_GO,
  [string]$Tools = $env:OWNMESH_HARMONY_TOOLS,
  [string]$Python = '',
  [string]$OutDir = $env:OWNMESH_HAP_OUT,
  [switch]$Staged
)

$ErrorActionPreference = 'Stop'
if ([string]::IsNullOrWhiteSpace($StudioHome) -or -not (Test-Path -LiteralPath $StudioHome)) {
  throw 'Set DEVECO_STUDIO_HOME or pass -StudioHome pointing to the DevEco Studio installation.'
}
if ([string]::IsNullOrWhiteSpace($SdkHome)) { $SdkHome = Join-Path $StudioHome 'sdk' }
if (-not (Test-Path -LiteralPath (Join-Path $SdkHome 'default'))) {
  throw "SDK not found under $SdkHome. Install the HarmonyOS SDK in DevEco Studio or pass -SdkHome."
}

$appRoot = Split-Path -Parent $PSScriptRoot
$env:DEVECO_SDK_HOME = $SdkHome
$env:DEVECO_STUDIO_HOME = $StudioHome
$env:JAVA_HOME = Join-Path $StudioHome 'jbr'
$nodeBin = Join-Path $StudioHome 'tools\node'
$ohpmBin = Join-Path $StudioHome 'tools\ohpm\bin'
$hvigorBin = Join-Path $StudioHome 'tools\hvigor\bin'
$toolchains = Join-Path $SdkHome 'default\openharmony\toolchains'
$env:PATH = "$nodeBin;$ohpmBin;$hvigorBin;$toolchains;$env:PATH"

Push-Location -LiteralPath $appRoot
try {
  $artifact = Join-Path $appRoot 'entry\build\default\outputs\default\entry-default-unsigned.hap'
  if ($Staged) {
    # Native tools write progress/warnings to stderr; Windows PowerShell 5 would turn
    # those records into terminating errors under 'Stop', so rely on exit codes here.
    $ErrorActionPreference = 'Continue'
    & (Join-Path $ohpmBin 'ohpm.bat') install --all
    $ohpmExit = $LASTEXITCODE
    if ($ohpmExit -ne 0) { throw "ohpm install failed with exit code $ohpmExit" }
    & (Join-Path $hvigorBin 'hvigorw.bat') --mode module -p product=default -p module=entry@default --no-daemon assembleHap
    $hvigorExit = $LASTEXITCODE
    if ($hvigorExit -ne 0) { throw "hvigor assembleHap failed with exit code $hvigorExit" }
    $ErrorActionPreference = 'Stop'
  } else {
    if ([string]::IsNullOrWhiteSpace($OhosGo) -and -not [string]::IsNullOrWhiteSpace($Tools)) {
      $OhosGo = Join-Path $Tools 'ohos-go'
    }
    if ([string]::IsNullOrWhiteSpace($OhosGo) -or -not (Test-Path -LiteralPath $OhosGo)) {
      throw 'Set OWNMESH_OHOS_GO (or OWNMESH_HARMONY_TOOLS containing ohos-go) or pass -OhosGo to build the standard HAP with the native bootstrap verifier.'
    }
    if ([string]::IsNullOrWhiteSpace($Python)) {
      $repoRoot = Split-Path -Parent (Split-Path -Parent $appRoot)
      $venvPython = Join-Path $repoRoot '.venv\Scripts\python.exe'
      if (Test-Path -LiteralPath $venvPython) {
        $Python = $venvPython
      } else {
        $pyCmd = Get-Command python -ErrorAction SilentlyContinue
        if ($null -eq $pyCmd) { throw 'Python 3 is required to build and verify the standard HAP.' }
        $Python = $pyCmd.Source
      }
    }
    $builder = Join-Path $PSScriptRoot 'build-standard-hap.py'
    $ErrorActionPreference = 'Continue'
    & $Python -I -B $builder --ohos-go $OhosGo --sdk $SdkHome --out $artifact
    $buildExit = $LASTEXITCODE
    $ErrorActionPreference = 'Stop'
    if ($buildExit -ne 0) { throw "Standard HAP build/verification failed with exit code $buildExit" }
  }
  if (-not (Test-Path -LiteralPath $artifact)) { throw "Expected unsigned HAP not found: $artifact" }
  $hash = (Get-FileHash -LiteralPath $artifact -Algorithm SHA256).Hash.ToLowerInvariant()
  $size = (Get-Item -LiteralPath $artifact).Length
  Write-Output "Unsigned HAP: $artifact"
  Write-Output "Size: $size bytes"
  Write-Output "SHA-256: $hash"
  if (-not [string]::IsNullOrWhiteSpace($OutDir)) {
    New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
    $dest = Join-Path $OutDir 'OwnMesh-unsigned.hap'
    Copy-Item -LiteralPath $artifact -Destination $dest -Force
    $destHash = (Get-FileHash -LiteralPath $dest -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($destHash -ne $hash) {
      throw "Copied HAP checksum mismatch: expected $hash, got $destHash"
    }
    Write-Output "Copied to: $dest"

    $gitCommit = 'unknown'
    $gitDirty = $null
    $gitCmd = Get-Command git -ErrorAction SilentlyContinue
    if ($null -ne $gitCmd) {
      $ErrorActionPreference = 'Continue'
      $rawCommit = & $gitCmd.Source -C $appRoot rev-parse HEAD 2>$null
      $commitExit = $LASTEXITCODE
      if ($commitExit -eq 0 -and -not [string]::IsNullOrWhiteSpace(($rawCommit | Out-String))) {
        $gitCommit = ($rawCommit | Out-String).Trim()
      }
      $rawStatus = & $gitCmd.Source -C $appRoot status --porcelain 2>$null
      $statusExit = $LASTEXITCODE
      $ErrorActionPreference = 'Stop'
      if ($statusExit -eq 0) {
        $gitDirty = [bool]($rawStatus | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
      }
    }

    $studioVersion = $null
    $studioBuild = $null
    $productInfoPath = Join-Path $StudioHome 'product-info.json'
    $buildTxtPath = Join-Path $StudioHome 'build.txt'
    if (Test-Path -LiteralPath $productInfoPath) {
      try {
        $productInfo = Get-Content -LiteralPath $productInfoPath -Raw -Encoding UTF8 | ConvertFrom-Json
        if (-not [string]::IsNullOrWhiteSpace($productInfo.version)) { $studioVersion = [string]$productInfo.version }
        if (-not [string]::IsNullOrWhiteSpace($productInfo.buildNumber)) { $studioBuild = [string]$productInfo.buildNumber }
      } catch {
        # Fall back to build.txt if product-info.json cannot be parsed.
      }
    }
    if ([string]::IsNullOrWhiteSpace($studioBuild) -and (Test-Path -LiteralPath $buildTxtPath)) {
      $buildLine = (Get-Content -LiteralPath $buildTxtPath -Raw -Encoding UTF8).Trim()
      if (-not [string]::IsNullOrWhiteSpace($buildLine)) {
        $studioBuild = $buildLine
        if ([string]::IsNullOrWhiteSpace($studioVersion)) { $studioVersion = $buildLine }
      }
    }
    if ([string]::IsNullOrWhiteSpace($studioVersion)) { $studioVersion = 'unknown' }

    $meta = [ordered]@{
      artifact = 'OwnMesh-unsigned.hap'
      signed = $false
      size_bytes = [int64]$size
      sha256 = $hash
      built_at_utc = [DateTimeOffset]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
      git_commit = $gitCommit
      git_dirty = $gitDirty
      deveco_studio_version = $studioVersion
      deveco_studio_build = $studioBuild
    }
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    $metaPath = Join-Path $OutDir 'OwnMesh-unsigned.hap.meta.json'
    $metaJson = (($meta | ConvertTo-Json -Depth 4).Replace("`r`n", "`n")) + "`n"
    [System.IO.File]::WriteAllText($metaPath, $metaJson, $utf8NoBom)
    $metaHash = (Get-FileHash -LiteralPath $metaPath -Algorithm SHA256).Hash.ToLowerInvariant()
    $sumsPath = Join-Path $OutDir 'SHA256SUMS'
    $sumsContent = "$hash  OwnMesh-unsigned.hap`n$metaHash  OwnMesh-unsigned.hap.meta.json`n"
    [System.IO.File]::WriteAllText($sumsPath, $sumsContent, $utf8NoBom)
    Write-Output "Metadata: $metaPath"
    Write-Output "Checksums: $sumsPath"
  }
} finally {
  Pop-Location
}
