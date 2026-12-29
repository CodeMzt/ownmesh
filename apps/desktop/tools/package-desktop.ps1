# SPDX-License-Identifier: GPL-3.0-or-later
# Builds unsigned OwnMesh desktop installers (Windows NSIS/MSI by default).
# No signing keys, credentials, or personal paths live in this script:
#   -OutDir / OWNMESH_DESKTOP_OUT : output directory for copied installers,
#                                   ownmesh-desktop.meta.json, and SHA256SUMS
#   -Bundles                      : comma-separated Tauri bundle targets
#   -SkipFrontendBuild            : skip `npm run build` when dist/ is prebuilt
#   -OverlayPrebuiltDir           : trusted helper and matching notices, instead of local Go
param(
  [string]$OutDir = $env:OWNMESH_DESKTOP_OUT,
  [string]$Bundles = 'nsis,msi',
  [string]$OverlayPrebuiltDir,
  [switch]$SkipFrontendBuild
)

$ErrorActionPreference = 'Stop'

$desktopRoot = Split-Path -Parent $PSScriptRoot
$repoRoot = Split-Path -Parent (Split-Path -Parent $desktopRoot)
$tauriConfPath = Join-Path $desktopRoot 'src-tauri\tauri.conf.json'

if (-not (Test-Path -LiteralPath $tauriConfPath)) {
  throw "Missing tauri.conf.json at $tauriConfPath"
}
$tauriConf = Get-Content -LiteralPath $tauriConfPath -Raw -Encoding UTF8 | ConvertFrom-Json
$version = [string]$tauriConf.version
if ([string]::IsNullOrWhiteSpace($version)) {
  throw 'tauri.conf.json is missing version'
}
if ([string]::IsNullOrWhiteSpace($OutDir)) {
  $OutDir = Join-Path $desktopRoot 'dist-packages'
}

$requestedBundles = @($Bundles -split ',' | ForEach-Object { $_.Trim() } | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
if ($requestedBundles.Count -eq 0) {
  throw 'At least one bundle target must be supplied via -Bundles.'
}

$prepareArgs = @('tools/prepare-overlay.mjs')
if ($OverlayPrebuiltDir) {
  $prepareArgs += @('--prebuilt', (Resolve-Path -LiteralPath $OverlayPrebuiltDir).Path)
}
if ($SkipFrontendBuild) { $prepareArgs += '--skip-frontend-build' }

Push-Location -LiteralPath $desktopRoot
try {
  # Tauri's beforeBuildCommand runs the frontend build once unless explicitly skipped.
  # Cargo can report cache lock waits on stderr. Check native exit codes and output paths.
  $ErrorActionPreference = 'Continue'
  $overlayConfig = & node @prepareArgs
  if ($LASTEXITCODE -ne 0 -or -not $overlayConfig -or -not (Test-Path -LiteralPath $overlayConfig -PathType Leaf)) {
    throw 'Overlay preparation failed. See apps/desktop/overlay/README.md.'
  }

  $bundleArg = $requestedBundles -join ','
  $buildStarted = [DateTime]::UtcNow
  $tauriArgs = @('build', '--config', $overlayConfig, '--no-sign', '--bundles', $bundleArg)
  if (Test-Path -LiteralPath '.\node_modules\.bin\tauri.cmd') {
    & .\node_modules\.bin\tauri.cmd @tauriArgs
  } elseif (Get-Command cargo-tauri -ErrorAction SilentlyContinue) {
    & cargo tauri @tauriArgs
  } elseif (Get-Command tauri.cmd -CommandType Application -ErrorAction SilentlyContinue) {
    & tauri.cmd @tauriArgs
  } else {
    throw 'Install cargo-tauri or add the @tauri-apps/cli bin directory to PATH.'
  }
  $tauriExit = $LASTEXITCODE
  $ErrorActionPreference = 'Stop'
  if ($tauriExit -ne 0) {
    throw "Tauri build failed with exit code $tauriExit. Ensure @tauri-apps/cli or cargo-tauri is installed."
  }

  $targetDir = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { Join-Path $desktopRoot 'target' }
  $bundleRoot = Join-Path $targetDir 'release\bundle'
  if (-not (Test-Path -LiteralPath $bundleRoot)) {
    throw "Expected bundle directory not found: $bundleRoot"
  }

  $candidates = @()
  foreach ($kind in $requestedBundles) {
    $dir = Join-Path $bundleRoot $kind
    if (-not (Test-Path -LiteralPath $dir)) { throw "Missing bundle directory: $dir" }
    # A shared Cargo target can retain installers for older products and builds.
    $items = Get-ChildItem -LiteralPath $dir -File | Where-Object {
      $_.LastWriteTimeUtc -ge $buildStarted -and
      $_.Extension -in @('.exe', '.msi', '.deb', '.AppImage') -and
      $_.Name.StartsWith("$($tauriConf.productName)_${version}_", [StringComparison]::Ordinal)
    }
    if (-not $items) { throw "No new $version installer produced under $dir" }
    $candidates += $items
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
