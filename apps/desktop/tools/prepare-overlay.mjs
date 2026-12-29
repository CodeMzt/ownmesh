// SPDX-License-Identifier: GPL-3.0-or-later
// Print only the path for `cargo tauri build --config`, relative to apps/desktop.
import { execFileSync } from 'node:child_process';
import { chmodSync, copyFileSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { parseArgs } from 'node:util';

const { values } = parseArgs({ options: {
  prebuilt: { type: 'string' },
  target: { type: 'string' },
  'skip-frontend-build': { type: 'boolean' },
} });
const desktop = resolve(import.meta.dirname, '..');
const overlay = join(desktop, 'overlay');
const read = path => readFileSync(path, 'utf8');
const version = read(join(desktop, '../../VERSION')).trim();
for (const path of ['package.json', 'src-tauri/tauri.conf.json']) {
  if (JSON.parse(read(join(desktop, path))).version !== version) {
    throw new Error(`${path} version must match VERSION`);
  }
}
const target = values.target ?? execFileSync('rustc', ['-vV'], { encoding: 'utf8' })
  .match(/^host: (\S+)/m)?.[1];
const match = /^(x86_64|aarch64)-(pc-windows-(?:msvc|gnu)|unknown-linux-gnu)$/.exec(target);
if (!match) throw new Error(`Unsupported desktop target: ${target}`);
const GOOS = match[2].includes('windows') ? 'windows' : 'linux';
const GOARCH = match[1] === 'x86_64' ? 'amd64' : 'arm64';
const suffix = GOOS === 'windows' ? '.exe' : '';
const name = 'ownmesh-overlay';
const stem = `binaries/${name}-${target}`;
const base = join(desktop, 'src-tauri', stem);
const exe = base + suffix;
const notices = '-NOTICES.txt';
// The private Windows client dials the control URL directly, as the parent
// does. System proxy auto-discovery can block before the first request.
const tags = 'ts_omit_logtail,ts_omit_netlog,ts_omit_oauthkey,ts_omit_portmapper,ts_omit_webclient'
  + (GOOS === 'windows' ? ',ts_omit_useproxy' : '');
const goVersion = 'go1.27.5';
mkdirSync(join(desktop, 'src-tauri/binaries'), { recursive: true });

if (values.prebuilt) {
  // Trusted local input only. Catch accidental platform/notice mixups without executing it.
  const binary = readFileSync(join(values.prebuilt, name + suffix));
  const licenses = read(join(values.prebuilt, name + notices));
  const pin = read(join(overlay, 'go.mod')).match(/^\s*tailscale\.com (\S+)/m)[1];
  const deps = binary.toString('latin1').matchAll(/\ndep\t(\S+)\t(\S+)\t/g);
  if (!binary.includes('path\townmesh/desktop-overlay\n') || !binary.includes(goVersion) ||
      !binary.includes(`dep\ttailscale.com\t${pin}\t`) || !licenses.includes(`----- ${goVersion} -----`) ||
      ![`GOOS=${GOOS}`, `GOARCH=${GOARCH}`, `-tags=${tags}`].every(s => binary.includes(`build\t${s}\n`)) ||
      !Array.from(deps).every(([, mod, v]) => licenses.includes(`----- ${mod} ${v} -----`))) {
    throw new Error(`Expected a matching OwnMesh overlay and notices for ${target}`);
  }
  writeFileSync(exe, binary);
  writeFileSync(base + notices, licenses);
} else {
  // Fetch modules separately so a release build cannot silently download a different toolchain.
  const env = { ...process.env, GOTOOLCHAIN: 'local', GOWORK: 'off', GOPROXY: 'off', CGO_ENABLED: '0' };
  const go = (args, extra) => execFileSync('go', args, {
    cwd: overlay, env: { ...env, ...extra }, encoding: 'utf8', stdio: ['ignore', 'pipe', 'inherit'],
  }).trim();
  if (go(['env', 'GOVERSION']) !== goVersion) throw new Error(`Expected ${goVersion} on PATH`);
  env.GOMODCACHE = go(['env', 'GOMODCACHE']);
  go(['mod', 'verify']);
  const flags = ['-mod=readonly', '-trimpath', '-buildvcs=false'];
  go(['build', ...flags, '-tags', tags, '-ldflags', '-s -w', '-o', exe, '.'], { GOOS, GOARCH });
  // -trimpath removes the compiled-in toolchain root needed to find Go's LICENSE.
  go(['run', ...flags, 'notices.go', exe], { GOROOT: go(['env', 'GOROOT']) });
}
if (GOOS === 'linux') chmodSync(exe, 0o755);

const config = {
  bundle: {
    useLocalToolsDir: true,
    externalBin: [`binaries/${name}`],
    resources: { [stem + notices]: name + notices },
  },
};
if (target.endsWith('-windows-gnu')) {
  // MinGW imports this DLL at startup. Stage the same architecture and locked
  // crate version as the linker, even on the first build with an empty target/.
  const metadata = JSON.parse(execFileSync('cargo', [
    'metadata', '--locked', '--format-version', '1', '--filter-platform', target,
  ], { cwd: desktop, encoding: 'utf8', maxBuffer: 16 * 1024 * 1024 }));
  const loaders = metadata.packages.filter(pkg => pkg.name === 'webview2-com-sys');
  if (loaders.length !== 1) throw new Error('Expected one locked webview2-com-sys package');
  const dll = 'WebView2Loader.dll';
  const staged = `binaries/WebView2Loader-${target}.dll`;
  copyFileSync(join(dirname(loaders[0].manifest_path), GOARCH === 'amd64' ? 'x64' : 'arm64', dll),
    join(desktop, 'src-tauri', staged));
  config.bundle.resources[staged] = dll;
}
if (values['skip-frontend-build']) config.build = { beforeBuildCommand: null };
writeFileSync(base + '.json', JSON.stringify(config, null, 2) + '\n');
console.log(`src-tauri/${stem}.json`);
