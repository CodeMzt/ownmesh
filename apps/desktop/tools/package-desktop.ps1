# SPDX-License-Identifier: GPL-3.0-or-later
# Builds unsigned OwnMesh desktop installers (Windows NSIS/MSI by default).
# No signing keys, credentials, or personal paths live in this script:
#   -OutDir / OWNMESH_DESKTOP_OUT : output directory for copied installers,
#                                   ownmesh-desktop.meta.json, and SHA256SUMS
#   -Bundles                      : comma-separated Tauri bundle targets
#   -SkipFrontendBuild            : skip `npm run build` when dist/ is prebuilt
param(
  [string]$OutDir = $env:OWNMESH_DESKTOP_OUT,
  [string]$Bundles = 'nsis,msi',
  [switch]$SkipFrontendBuild
)

$ErrorActionPreference = 'Stop'

$desktopRoot = Split-Path -Parent $PSScriptRoot
$repoRoot = Split-Path -Parent (Split-Path -Parent $desktopRoot)
$tauriConfPath = Join-Path $desktopRoot 'src-tauri\tauri.conf.json'
$versionPath = Join-Path $repoRoot 'VERSION'

if (-not (Test-Path -LiteralPath $tauriConfPath)) {
  throw "Missing tauri.conf.json at $tauriConfPath"
}
$tauriConf = Get-Content -LiteralPath $tauriConfPath -Raw -Encoding UTF8 | ConvertFrom-Json
$version = [string]$tauriConf.version
if ([string]::IsNullOrWhiteSpace($version)) {
  throw 'tauri.conf.json is missing version'
}
if (Test-Path -LiteralPath $versionPath) {
  $repoVersion = (Get-Content -LiteralPath $versionPath -Raw -Encoding UTF8).Trim()
  if ($repoVersion -ne $version) {
    throw "Version mismatch: tauri.conf.json=$version, VERSION=$repoVersion"
  }
}

if ([string]::IsNullOrWhiteSpace($OutDir)) {
  $OutDir = Join-Path $desktopRoot 'dist-packages'
}

$requestedBundles = @($Bundles -split ',' | ForEach-Object { $_.Trim() } | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
if ($requestedBundles.Count -eq 0) {
  throw 'At least one bundle target must be supplied via -Bundles.'
}

Push-Location -LiteralPath $desktopRoot
try {
  if (-not $SkipFrontendBuild) {
    $ErrorActionPreference = 'Continue'
    & npm run build
    $buildExit = $LASTEXITCODE
    $ErrorActionPreference = 'Stop'
    if ($buildExit -ne 0) { throw "npm run build failed with exit code $buildExit" }
  }

  $bundleArg = $requestedBundles -join ','
  $ErrorActionPreference = 'Continue'
  $tauriExit = 1
  if (Get-Command cargo-tauri -ErrorAction SilentlyContinue) {
    & cargo tauri build --no-sign --bundles $bundleArg
    $tauriExit = $LASTEXITCODE
  } else {
    & npx --no-install tauri build --no-sign --bundles $bundleArg
    $tauriExit = $LASTEXITCODE
  }
  $ErrorActionPreference = 'Stop'
  if ($tauriExit -ne 0) {
    throw "Tauri build failed with exit code $tauriExit. Ensure @tauri-apps/cli or cargo-tauri is installed."
  }

  $bundleRoot = Join-Path $desktopRoot 'target\release\bundle'
  if (-not (Test-Path -LiteralPath $bundleRoot)) {
    throw "Expected bundle directory not found: $bundleRoot"
  }

  $candidates = @()
  foreach ($kind in $requestedBundles) {
    $dir = Join-Path $bundleRoot $kind
    if (-not (Test-Path -LiteralPath $dir)) { continue }
    $items = Get-ChildItem -LiteralPath $dir -File | Where-Object {
      $_.Extension -in @('.exe', '.msi', '.deb', '.AppImage') -or $_.Name.EndsWith('.AppImage')
    }
    $candidates += $items
  }
  if ($candidates.Count -eq 0) {
    throw "No installer artifacts produced under $bundleRoot for bundles: $bundleArg"
  }

  New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
  $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
  $artifactsMeta = @()
  $sumLines = @()

  foreach ($item in ($candidates | Sort-Object Name)) {
    $srcHash = (Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    $dest = Join-Path $OutDir $item.Name
    Copy-Item -LiteralPath $item.FullName -Destination $dest -Force
    $destHash = (Get-FileHash -LiteralPath $dest -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($destHash -ne $srcHash) {
      throw "Copied artifact checksum mismatch for $($item.Name)"
    }
    $artifactsMeta += [ordered]@{
      name = $item.Name
      size_bytes = [int64]$item.Length
      sha256 = $srcHash
    }
    $sumLines += "$srcHash  $($item.Name)"
  }

  $gitCommit = 'unknown'
  $gitDirty = $null
  $gitCmd = Get-Command git -ErrorAction SilentlyContinue
  if ($null -ne $gitCmd) {
    $ErrorActionPreference = 'Continue'
    $rawCommit = & $gitCmd.Source -C $repoRoot rev-parse HEAD 2>$null
    $commitExit = $LASTEXITCODE
    if ($commitExit -eq 0 -and -not [string]::IsNullOrWhiteSpace(($rawCommit | Out-String))) {
      $gitCommit = ($rawCommit | Out-String).Trim()
    }
    $rawStatus = & $gitCmd.Source -C $repoRoot status --porcelain 2>$null
    $statusExit = $LASTEXITCODE
    $ErrorActionPreference = 'Stop'
    if ($statusExit -eq 0) {
      $gitDirty = [bool]($rawStatus | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    }
  }

  $meta = [ordered]@{
    product = 'ownmesh-desktop'
    version = $version
    git_commit = $gitCommit
    git_dirty = $gitDirty
    signed = $false
    bundles = $requestedBundles
    built_at_utc = [DateTimeOffset]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
    artifacts = $artifactsMeta
  }
  $metaPath = Join-Path $OutDir 'ownmesh-desktop.meta.json'
  $metaJson = (($meta | ConvertTo-Json -Depth 5).Replace("`r`n", "`n")) + "`n"
  [System.IO.File]::WriteAllText($metaPath, $metaJson, $utf8NoBom)
  $metaHash = (Get-FileHash -LiteralPath $metaPath -Algorithm SHA256).Hash.ToLowerInvariant()
  $sumLines += "$metaHash  ownmesh-desktop.meta.json"

  $sumsPath = Join-Path $OutDir 'SHA256SUMS'
  $sumsContent = (($sumLines -join "`n") + "`n")
  [System.IO.File]::WriteAllText($sumsPath, $sumsContent, $utf8NoBom)

  Write-Output "Packaged $($artifactsMeta.Count) unsigned installer(s) into $OutDir"
  Write-Output "Metadata: $metaPath"
  Write-Output "Checksums: $sumsPath"
} finally {
  Pop-Location
}
