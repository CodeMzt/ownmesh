# SPDX-License-Identifier: GPL-3.0-or-later
# Builds the OpenHarmony remote engine C ABI (libmeshremote.so) and its NAPI
# presenter adapter (libownmeshremote.so) into an output directory outside the
# application source tree. The default HAP stays native-free; fixture builds
# pass -Tags rfbfixture and are checked for the fixture marker before use.
param(
  [ValidateSet('x86_64', 'arm64-v8a', 'both')]
  [string]$Abi = 'x86_64',
  [string]$Out = '',
  [string]$Tags = '',
  [string]$Tools = $env:OWNMESH_HARMONY_TOOLS,
  [string]$OhosGo = '',
  [string]$Ndk = ''
)

$ErrorActionPreference = 'Stop'
if ([string]::IsNullOrWhiteSpace($Tools)) {
  $Tools = 'D:\MeshTools\harmony'
}
if ([string]::IsNullOrWhiteSpace($OhosGo)) { $OhosGo = Join-Path $Tools 'ohos-go' }
if ([string]::IsNullOrWhiteSpace($Ndk)) { $Ndk = Join-Path $Tools 'ndk' }
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..')).Path
$remoteGo = Join-Path $repo 'packages\remote-go'
$cppDir = Join-Path $PSScriptRoot '..\entry\src\main\cpp'
if ([string]::IsNullOrWhiteSpace($Out)) { $Out = Join-Path $PSScriptRoot '..\build\native' }
$outRoot = [IO.Path]::GetFullPath($Out)

$go = Join-Path $OhosGo 'bin\go.exe'
$clang = Join-Path $Ndk 'llvm\bin\clang.exe'
$clangxx = Join-Path $Ndk 'llvm\bin\clang++.exe'
$readelf = Join-Path $Ndk 'llvm\bin\llvm-readelf.exe'
foreach ($required in @($go, $clang, $clangxx, $readelf, (Join-Path $Ndk 'sysroot'), (Join-Path $remoteGo 'cabi'))) {
  if (-not (Test-Path -LiteralPath $required)) {
    throw "Missing native build input: $required (pass -Tools/-OhosGo/-Ndk)"
  }
}

$lock = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'native-lock.json') -Raw | ConvertFrom-Json
$head = (& git -C $OhosGo rev-parse HEAD 2>$null)
if ($LASTEXITCODE -ne 0 -or $head.Trim() -ne $lock.ohos_go.commit) {
  throw "ohos-go revision mismatch: expected $($lock.ohos_go.commit), got $head"
}
$tree = (& git -C $OhosGo rev-parse 'HEAD^{tree}' 2>$null)
if ($LASTEXITCODE -ne 0 -or $tree.Trim() -ne $lock.ohos_go.tree) {
  throw "ohos-go tree mismatch: expected $($lock.ohos_go.tree), got $tree"
}
$dirty = (& git -C $OhosGo status --porcelain 2>$null)
if ($LASTEXITCODE -ne 0 -or -not [string]::IsNullOrWhiteSpace(($dirty -join ''))) {
  throw 'ohos-go checkout is dirty'
}
$ndkInfo = Get-Content -LiteralPath (Join-Path $Ndk 'oh-uni-package.json') -Raw | ConvertFrom-Json
if ($ndkInfo.version -ne $lock.windows_amd64_ndk.version) {
  throw "NDK version mismatch: expected $($lock.windows_amd64_ndk.version), got $($ndkInfo.version)"
}
foreach ($tool in @('clang.exe', 'clang++.exe', 'llvm-readelf.exe')) {
  $actual = (Get-FileHash -LiteralPath (Join-Path $Ndk "llvm\bin\$tool") -Algorithm SHA256).Hash.ToLowerInvariant()
  if ($actual -ne $lock.windows_amd64_ndk.sha256.$tool) {
    throw "NDK tool hash mismatch: $tool"
  }
}

$scratch = $env:OM_SCRATCH
if ([string]::IsNullOrWhiteSpace($scratch)) { $scratch = 'D:\Project\.cache\mobile-design-scratch' }
$tmpRoot = $env:OWNMESH_TMP
if ([string]::IsNullOrWhiteSpace($tmpRoot)) { $tmpRoot = 'D:\Project\.cache\tmp' }
$goWork = Join-Path $scratch 'harmony'
$goTmp = Join-Path $goWork 'gotmp'
foreach ($dir in @($scratch, $tmpRoot, $goWork, $goTmp,
                   (Join-Path $scratch 'gocache'), (Join-Path $scratch 'gomod'), (Join-Path $scratch 'gopath'))) {
  New-Item -ItemType Directory -Force -Path $dir | Out-Null
}
$env:GOTOOLCHAIN = 'local'
$env:GOENV = 'off'
$env:GOEXPERIMENT = ''
$env:GOFLAGS = ''
$env:GOWORK = 'off'
$env:GOTELEMETRY = 'off'
$env:GOROOT = $OhosGo
$env:GOOS = 'openharmony'
$env:CGO_ENABLED = '1'
$env:GOCACHE = Join-Path $scratch 'gocache'
$env:GOMODCACHE = Join-Path $scratch 'gomod'
$env:GOPATH = Join-Path $scratch 'gopath'
$env:GOTMPDIR = $goTmp
$env:TEMP = $tmpRoot
$env:TMP = $tmpRoot
$env:GOMAXPROCS = '2'
$env:PATH = (Join-Path $Ndk 'llvm\bin') + ';' + $env:PATH

$versionMap = Join-Path $goWork 'meshremote.map'
[IO.File]::WriteAllText($versionMap, '{ global: mesh_*; local: *; };', [Text.Encoding]::ASCII)
$versionMapUnix = $versionMap.Replace('\', '/')
$ndkUnix = $Ndk.Replace('\', '/')
$sysrootUnix = "$ndkUnix/sysroot"
$cppUnix = $cppDir.Replace('\', '/')
$remoteGoUnix = $remoteGo.Replace('\', '/')

$abis = @()
if ($Abi -eq 'both') { $abis = @('x86_64', 'arm64-v8a') } else { $abis = @($Abi) }
$marker = 'ownmesh-rfbfixture-transport-tcp-v1'
$expectFixture = -not [string]::IsNullOrWhiteSpace($Tags)

foreach ($name in $abis) {
  $goarch = if ($name -eq 'arm64-v8a') { 'arm64' } else { 'amd64' }
  $tripleArch = if ($name -eq 'arm64-v8a') { 'aarch64' } else { 'x86_64' }
  $triple = "$tripleArch-linux-ohos"
  $outDir = Join-Path $outRoot $name
  New-Item -ItemType Directory -Force -Path $outDir | Out-Null
  $core = Join-Path $outDir 'libmeshremote.so'
  $shim = Join-Path $outDir 'libownmeshremote.so'
  $env:GOARCH = $goarch
  $env:CC = "$clang -target $triple --sysroot=$sysrootUnix -D__MUSL__"
  $env:CGO_CFLAGS = '-O2 -ftls-model=global-dynamic'
  $env:CGO_CPPFLAGS = ''
  $env:CGO_CXXFLAGS = ''
  $env:CGO_LDFLAGS = ''
  $ext = "-Wl,--version-script=$versionMapUnix -Wl,-soname,libmeshremote.so -Wl,-z,relro,-z,now,-z,noexecstack -Wl,-z,max-page-size=16384"
  $ldflags = "-s -w -linkmode external -extldflags '$ext'"
  $goArgs = @('build', '-mod=readonly', '-trimpath', '-buildmode=c-shared')
  if (-not [string]::IsNullOrWhiteSpace($Tags)) { $goArgs += @('-tags', $Tags) }
  $goArgs += @('-ldflags', $ldflags, '-o', $core, './cabi')
  Push-Location -LiteralPath $remoteGo
  try {
    & $go @goArgs
    if ($LASTEXITCODE -ne 0) { throw "Go build failed for $name" }
  } finally {
    Pop-Location
  }
  $header = Join-Path $outDir 'libmeshremote.h'
  if (Test-Path -LiteralPath $header) { Remove-Item -LiteralPath $header -Force }

  $bytes = [IO.File]::ReadAllBytes($core)
  $ascii = [Text.Encoding]::ASCII.GetString($bytes)
  $hasMarker = $ascii.Contains($marker)
  $hasTag = $ascii.Contains('rfbfixture')
  if ($expectFixture) {
    if (-not $hasMarker -or -not $hasTag) { throw "Fixture marker missing from tagged build $name" }
  } else {
    if ($hasMarker -or $hasTag) { throw "Fixture marker leaked into production build $name" }
  }

  $cxxArgs = @(
    "--target=$triple", "--sysroot=$sysrootUnix",
    '-std=c++17', '-O2', '-fPIC', '-shared', '-fvisibility=hidden',
    '-fno-exceptions', '-fno-rtti', '-Wall', '-Wextra', '-Werror',
    '-I', "$remoteGoUnix/include", '-I', $cppUnix,
    (Join-Path $cppDir 'ownmesh_napi.cpp'), (Join-Path $cppDir 'presenter.cpp'),
    '-L', $outDir.Replace('\', '/'), '-lmeshremote',
    '-lace_napi.z', '-lnative_window', '-lnative_buffer',
    '-Wl,--no-undefined', '-Wl,-z,relro,-z,now,-z,noexecstack',
    '-Wl,-z,max-page-size=16384', '-Wl,-soname,libownmeshremote.so',
    '-o', $shim
  )
  & $clangxx @cxxArgs
  if ($LASTEXITCODE -ne 0) { throw "NAPI adapter build failed for $name" }
  $cxxShared = Join-Path $Ndk "llvm\lib\$triple\libc++_shared.so"
  if (-not (Test-Path -LiteralPath $cxxShared)) { throw "Missing NDK libc++_shared.so for $name" }
  $cxxDest = Join-Path $outDir 'libc++_shared.so'
  Copy-Item -LiteralPath $cxxShared -Destination $cxxDest -Force

  $exports = (& $readelf --dyn-syms $core | Select-String -Pattern 'FUNC\s+GLOBAL\s+DEFAULT\s+\d+\s+(mesh_\w+)\s*$' | ForEach-Object { $_.Matches[0].Groups[1].Value }) -join ','
  $needed = (& $readelf -d $core | Select-String -Pattern 'NEEDED' | ForEach-Object { $_.Line.Trim() }) -join '; '
  $shimNeeded = (& $readelf -d $shim | Select-String -Pattern 'NEEDED' | ForEach-Object { $_.Line.Trim() }) -join '; '
  $coreHash = (Get-FileHash -LiteralPath $core -Algorithm SHA256).Hash.ToLowerInvariant()
  $shimHash = (Get-FileHash -LiteralPath $shim -Algorithm SHA256).Hash.ToLowerInvariant()
  $cxxHash = (Get-FileHash -LiteralPath $cxxDest -Algorithm SHA256).Hash.ToLowerInvariant()
  Write-Output "built ${name}: libmeshremote.so sha256=$coreHash exports=$exports needed=[$needed]"
  Write-Output "built ${name}: libownmeshremote.so sha256=$shimHash needed=[$shimNeeded] libc++_shared.so sha256=$cxxHash"
  if (-not [string]::IsNullOrWhiteSpace($Tags)) {
    Write-Output "fixture marker present in $name libmeshremote.so (tags=$Tags)"
  } else {
    Write-Output "production marker check passed for $name libmeshremote.so"
  }
}
