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
  [string]$OhosGo = $env:OWNMESH_OHOS_GO,
  [string]$Ndk = $env:OWNMESH_NDK
)

$ErrorActionPreference = 'Stop'

function Get-Sha256Hex {
  param([Parameter(Mandatory)][string]$Path)
  $sha = [System.Security.Cryptography.SHA256]::Create()
  try {
    $stream = [System.IO.File]::OpenRead($Path)
    try {
      $hash = $sha.ComputeHash($stream)
    } finally {
      $stream.Dispose()
    }
  } finally {
    $sha.Dispose()
  }
  return ([BitConverter]::ToString($hash).Replace('-', '').ToLowerInvariant())
}

if ([string]::IsNullOrWhiteSpace($Tools) -and
    ([string]::IsNullOrWhiteSpace($OhosGo) -or [string]::IsNullOrWhiteSpace($Ndk))) {
  throw 'Set OWNMESH_HARMONY_TOOLS (containing ohos-go and ndk) or pass -Tools/-OhosGo/-Ndk.'
}
if ([string]::IsNullOrWhiteSpace($OhosGo)) { $OhosGo = Join-Path $Tools 'ohos-go' }
if ([string]::IsNullOrWhiteSpace($Ndk)) { $Ndk = Join-Path $Tools 'ndk' }
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..')).Path
$remoteGo = Join-Path $repo 'packages\remote-go'
$cppDir = Join-Path $PSScriptRoot '..\entry\src\main\cpp'
$defaultOut = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\build\native'))
$outProvided = -not [string]::IsNullOrWhiteSpace($Out)
if (-not $outProvided) { $Out = $defaultOut }
$outRoot = [IO.Path]::GetFullPath($Out)
$tagList = @()
if (-not [string]::IsNullOrWhiteSpace($Tags)) {
  $tagList = @($Tags -split '[\s,]+' | Where-Object { $_ -ne '' })
}
$expectFixture = $tagList -contains 'rfbfixture'
$expectHuks = $tagList -contains 'ownmesh_huks'
if ($expectFixture -and $expectHuks) {
  throw 'HUKS builds (ownmesh_huks) must not be mixed with rfbfixture.'
}
if ($expectFixture) {
  if (-not $outProvided) {
    throw 'Fixture builds (-Tags rfbfixture) require an explicit separate -Out directory.'
  }
  if ($outRoot -eq $defaultOut -or $outRoot.StartsWith($defaultOut + [IO.Path]::DirectorySeparatorChar)) {
    throw 'Fixture builds must use a separate output directory outside build/native.'
  }
  $entryLibs = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\entry\libs'))
  if ($outRoot -eq $entryLibs -or $outRoot.StartsWith($entryLibs + [IO.Path]::DirectorySeparatorChar)) {
    throw 'Fixture builds must not write into entry/libs.'
  }
}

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
  $actual = Get-Sha256Hex (Join-Path $Ndk "llvm\bin\$tool")
  if ($actual -ne $lock.windows_amd64_ndk.sha256.$tool) {
    throw "NDK tool hash mismatch: $tool"
  }
}

$scratch = $env:OM_SCRATCH
if ([string]::IsNullOrWhiteSpace($scratch)) {
  $scratch = Join-Path ([IO.Path]::GetTempPath()) 'ownmesh-mobile-scratch'
}
$tmpRoot = $env:OWNMESH_TMP
if ([string]::IsNullOrWhiteSpace($tmpRoot)) {
  $tmpRoot = Join-Path ([IO.Path]::GetTempPath()) 'ownmesh-tmp'
}
$goWork = Join-Path $scratch 'harmony'
$goTmp = Join-Path $goWork 'gotmp'
foreach ($dir in @($scratch, $tmpRoot, $goWork, $goTmp,
                   (Join-Path $scratch 'gocache'), (Join-Path $scratch 'gomod'), (Join-Path $scratch 'gopath'))) {
  New-Item -ItemType Directory -Force -Path $dir | Out-Null
}
$env:GOTOOLCHAIN = 'local'
$env:GOENV = 'off'
$env:GOEXPERIMENT = ''
$env:GOFLAGS = '-p=1'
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

foreach ($name in $abis) {
  $goarch = if ($name -eq 'arm64-v8a') { 'arm64' } else { 'amd64' }
  $tripleArch = if ($name -eq 'arm64-v8a') { 'aarch64' } else { 'x86_64' }
  $triple = "$tripleArch-linux-ohos"
  $outDir = Join-Path $outRoot $name
  New-Item -ItemType Directory -Force -Path $outDir | Out-Null
  $core = Join-Path $outDir 'libmeshremote.so'
  $shim = Join-Path $outDir 'libownmeshremote.so'
  if ($expectFixture -and (Test-Path -LiteralPath $core)) {
    $existing = [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes($core))
    if (-not $existing.Contains($marker)) {
      throw "Fixture output directory already contains a non-fixture library: $core"
    }
  }
  if ($expectHuks -and (Test-Path -LiteralPath $core)) {
    $existing = [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes($core))
    if ($existing.Contains($marker) -or $existing.Contains('rfbfixture')) {
      throw "HUKS output directory already contains a fixture library: $core"
    }
  }
  $env:GOARCH = $goarch
  $env:CC = "$clang -target $triple --sysroot=$sysrootUnix -D__MUSL__"
  $env:CGO_CFLAGS = '-O2 -ftls-model=global-dynamic'
  $env:CGO_CPPFLAGS = ''
  $env:CGO_CXXFLAGS = ''
  $env:CGO_LDFLAGS = ''
  $ext = "-Wl,--version-script=$versionMapUnix -Wl,-soname,libmeshremote.so -Wl,-z,relro,-z,now,-z,noexecstack -Wl,-z,max-page-size=16384"
  $ldflags = "-s -w -linkmode external -extldflags '$ext'"
  $goArgs = @('build', '-mod=readonly', '-trimpath', '-buildmode=c-shared')
  if ($tagList.Count -gt 0) { $goArgs += @('-tags', ($tagList -join ',')) }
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

  $cxxArgs = @(
    "--target=$triple", "--sysroot=$sysrootUnix",
    '-std=c++17', '-O2', '-fPIC', '-shared', '-fvisibility=hidden',
    '-fno-exceptions', '-fno-rtti', '-Wall', '-Wextra', '-Werror'
  )
  if ($expectHuks) { $cxxArgs += '-DOWNMESH_HUKS' }
  if ($expectFixture) { $cxxArgs += '-DOWNMESH_RFB_FIXTURE' }
  $cxxArgs += @(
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
  $coreHash = Get-Sha256Hex $core
  $shimHash = Get-Sha256Hex $shim
  $cxxHash = Get-Sha256Hex $cxxDest
  Write-Output "built ${name}: libmeshremote.so sha256=$coreHash exports=$exports needed=[$needed]"
  Write-Output "built ${name}: libownmeshremote.so sha256=$shimHash needed=[$shimNeeded] libc++_shared.so sha256=$cxxHash"
  foreach ($lib in @($core, $shim, $cxxDest)) {
    $ascii = [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes($lib))
    $markerCount = ([regex]::Matches($ascii, [regex]::Escape($marker))).Count
    $tagCount = ([regex]::Matches($ascii, 'rfbfixture')).Count
    Write-Output "marker scan ${name} $([IO.Path]::GetFileName($lib)): rfbfixture=$tagCount marker=$markerCount"
    if ($expectFixture) {
      if ([IO.Path]::GetFileName($lib) -eq 'libmeshremote.so' -and ($markerCount -lt 1 -or $tagCount -lt 1)) {
        throw "Fixture marker missing from tagged build $core"
      }
    } elseif ($markerCount -ne 0 -or $tagCount -ne 0) {
      throw "Fixture marker leaked into production build $lib"
    }
  }
  if ($expectHuks) {
    if ($exports -notmatch '(^|,)mesh_verify_inventory(,|$)') {
      throw "HUKS build missing mesh_verify_inventory export: $core"
    }
    if ($needed -notmatch 'libhuks_ndk\.z\.so') {
      throw "HUKS build missing libhuks_ndk.z.so dependency: $core"
    }
  }
  if ($expectFixture) {
    Write-Output "fixture marker present in $name libmeshremote.so (tags=$Tags)"
  } else {
    Write-Output "production marker check passed for all $name output libraries"
  }
}
