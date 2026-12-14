# SPDX-License-Identifier: GPL-3.0-or-later
# Builds the unsigned debug HAP with the DevEco Studio bundled toolchain.
# No absolute tool paths, user names, or signing material live in this script:
#   -StudioHome / DEVECO_STUDIO_HOME : DevEco Studio installation directory
#   -SdkHome    / DEVECO_SDK_HOME    : SDK directory (defaults to <StudioHome>\sdk)
#   -OutDir     / OWNMESH_HAP_OUT    : optional directory to copy the unsigned HAP into
# Signing is intentionally absent: official HAPs are signed only offline under the
# release-signing custody rule (ADR-0010, docs/design/13 §6, docs/design/09 §3.6).
param(
  [string]$StudioHome = $env:DEVECO_STUDIO_HOME,
  [string]$SdkHome = $env:DEVECO_SDK_HOME,
  [string]$OutDir = $env:OWNMESH_HAP_OUT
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
  $artifact = Join-Path $appRoot 'entry\build\default\outputs\default\entry-default-unsigned.hap'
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
    Write-Output "Copied to: $dest"
  }
} finally {
  Pop-Location
}
