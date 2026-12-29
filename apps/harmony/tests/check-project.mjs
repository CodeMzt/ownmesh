#!/usr/bin/env node
// SPDX-License-Identifier: GPL-3.0-or-later
// Static consistency checks for the OwnMesh HarmonyOS project (no SDK required).
// Verifies version/bundle identity, manifest wiring, resource references, i18n key
// usage and parity, design-token coverage, brand asset provenance, absence of
// linked native binaries, SPDX headers, and absence of obvious secret material.
import { readFileSync, existsSync, readdirSync, statSync } from 'node:fs';
import { dirname, join, resolve, relative, extname } from 'node:path';
import { fileURLToPath } from 'node:url';
import assert from 'node:assert/strict';

const here = dirname(fileURLToPath(import.meta.url));
const appRoot = resolve(here, '..');
const repoRoot = resolve(appRoot, '..', '..');
const failures = [];
let checks = 0;

function check(name, fn) {
  checks++;
  try {
    fn();
  } catch (error) {
    failures.push(`${name}: ${error.message}`);
  }
}

function stripJson5(text) {
  // Minimal JSON5 reader for our own config files: strip // and /* */ comments and trailing commas.
  let out = '';
  let inString = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    const next = text[i + 1];
    if (inString) {
      out += ch;
      if (ch === '\\') {
        out += next ?? '';
        i++;
      } else if (ch === '"') {
        inString = false;
      }
      continue;
    }
    if (ch === '"') {
      inString = true;
      out += ch;
    } else if (ch === '/' && next === '/') {
      while (i < text.length && text[i] !== '\n') i++;
      out += '\n';
    } else if (ch === '/' && next === '*') {
      i += 2;
      while (i < text.length && !(text[i] === '*' && text[i + 1] === '/')) i++;
      i++;
    } else {
      out += ch;
    }
  }
  return JSON.parse(out.replace(/,(\s*[}\]])/g, '$1'));
}

function json5(path) {
  return stripJson5(readFileSync(path, 'utf8'));
}

function walk(dir, predicate, out = []) {
  if (!existsSync(dir)) return out;
  for (const name of readdirSync(dir)) {
    const full = join(dir, name);
    const st = statSync(full);
    if (st.isDirectory()) {
      if (name === 'build' || name === 'oh_modules' || name === '.hvigor' || name === 'node_modules') continue;
      walk(full, predicate, out);
    } else if (predicate(full)) {
      out.push(full);
    }
  }
  return out;
}

const rel = (p) => relative(appRoot, p).replace(/\\/g, '/');
const version = readFileSync(join(repoRoot, 'VERSION'), 'utf8').trim();
const appJson = json5(join(appRoot, 'AppScope/app.json5'));
const moduleJson = json5(join(appRoot, 'entry/src/main/module.json5'));
const buildProfile = json5(join(appRoot, 'build-profile.json5'));
const entryProfile = json5(join(appRoot, 'entry/build-profile.json5'));
const entryPkg = json5(join(appRoot, 'entry/oh-package.json5'));

const baseStrings = json5(join(appRoot, 'entry/src/main/resources/base/element/string.json'));
const enStrings = json5(join(appRoot, 'entry/src/main/resources/en_US/element/string.json'));
const zhStrings = json5(join(appRoot, 'entry/src/main/resources/zh_CN/element/string.json'));
const basePlural = json5(join(appRoot, 'entry/src/main/resources/base/element/plural.json'));
const enPlural = json5(join(appRoot, 'entry/src/main/resources/en_US/element/plural.json'));
const zhPlural = json5(join(appRoot, 'entry/src/main/resources/zh_CN/element/plural.json'));
const baseColors = json5(join(appRoot, 'entry/src/main/resources/base/element/color.json'));
const darkColors = json5(join(appRoot, 'entry/src/main/resources/dark/element/color.json'));
const appScopeStrings = json5(join(appRoot, 'AppScope/resources/base/element/string.json'));

const stringNames = new Set(baseStrings.string.map((s) => s.name));
const appScopeStringNames = new Set(appScopeStrings.string.map((s) => s.name));
const colorNames = new Set(baseColors.color.map((c) => c.name));
const darkColorNames = new Set(darkColors.color.map((c) => c.name));
const mediaDirBase = join(appRoot, 'entry/src/main/resources/base/media');
const mediaDirDark = join(appRoot, 'entry/src/main/resources/dark/media');
const appScopeMedia = join(appRoot, 'AppScope/resources/base/media');
const mediaFiles = new Set(readdirSync(mediaDirBase).map((f) => f.replace(/\.[^.]+$/, '')));
const etsFiles = walk(join(appRoot, 'entry/src/main/ets'), (p) => /\.(ets|ts)$/.test(p));
const etsSources = new Map(etsFiles.map((p) => [p, readFileSync(p, 'utf8')]));

check('version consistency (VERSION, app.json5, BuildInfo)', () => {
  assert.equal(appJson.app.versionName, version);
  const buildInfo = [...etsSources.entries()].find(([p]) => p.endsWith('BuildInfo.ets'));
  assert.ok(buildInfo, 'BuildInfo.ets exists');
  assert.match(buildInfo[1], new RegExp(`APP_VERSION: string = '${version.replace(/\./g, '\\.')}'`));
  const [maj, min, pat] = version.split('.').map(Number);
  assert.equal(appJson.app.versionCode, maj * 1000000 + min * 10000 + pat * 100);
  assert.match(buildInfo[1], new RegExp(`APP_VERSION_CODE: number = ${appJson.app.versionCode};`));
});

check('bundle identity and branding', () => {
  assert.equal(appJson.app.bundleName, 'test.ownmesh.app');
  assert.equal(appJson.app.vendor, 'OwnMesh');
  assert.equal(appJson.app.label, '$string:app_name');
  const appName = appScopeStrings.string.find((s) => s.name === 'app_name');
  assert.equal(appName.value, 'OwnMesh');
  const label = baseStrings.string.find((s) => s.name === 'EntryAbility_label');
  assert.equal(label.value, 'OwnMesh');
  const zhLabel = zhStrings.string.find((s) => s.name === 'EntryAbility_label');
  assert.equal(zhLabel.value, 'OwnMesh');
  const catalog = etsSources.get(join(appRoot, 'entry/src/main/ets/i18n/catalog.ts'));
  assert.match(catalog, /brand\.tagline', 'Own your mesh\.'/);
  assert.match(catalog, /brand\.tagline', '自己的网络，自己掌握。'/);
});

check('brand assets are copied verbatim from design/brand', () => {
  const pairs = [
    ['entry/src/main/resources/base/media/ownmesh_mark.svg', 'design/brand/ownmesh-mark.svg'],
    ['entry/src/main/resources/base/media/ownmesh_wordmark.svg', 'design/brand/ownmesh-wordmark.svg'],
    ['entry/src/main/resources/dark/media/ownmesh_mark.svg', 'design/brand/ownmesh-mark-dark.svg'],
    ['entry/src/main/resources/dark/media/ownmesh_wordmark.svg', 'design/brand/ownmesh-wordmark-dark.svg'],
    ['AppScope/resources/base/media/app_icon.png', 'design/brand/shots/app-icon-light-1024.png'],
    ['AppScope/resources/base/media/foreground.png', 'design/brand/shots/adaptive-foreground.png'],
    ['AppScope/resources/base/media/background.png', 'design/brand/shots/adaptive-background.png'],
    ['AppScope/resources/dark/media/foreground.png', 'design/brand/shots/adaptive-foreground-dark.png'],
    ['AppScope/resources/dark/media/background.png', 'design/brand/shots/adaptive-background-dark.png'],
    ['entry/src/main/resources/rawfile/licenses/LICENSE', 'LICENSE'],
  ];
  for (const [appPath, repoPath] of pairs) {
    const a = readFileSync(join(appRoot, appPath));
    const b = readFileSync(join(repoRoot, repoPath));
    assert.ok(a.equals(b), `${appPath} must equal ${repoPath}`);
  }
  assert.ok(existsSync(join(mediaDirDark, 'ic_overview.svg')), 'dark icon variants exist');
});

check('Stage model manifest wiring', () => {
  const mod = moduleJson.module;
  assert.equal(mod.name, 'entry');
  assert.equal(mod.type, 'entry');
  assert.deepEqual(mod.deviceTypes, ['phone', 'tablet']);
  assert.equal(mod.pages, '$profile:main_pages');
  const pages = json5(join(appRoot, 'entry/src/main/resources/base/profile/main_pages.json'));
  assert.deepEqual(pages.src, ['pages/Index']);
  assert.ok(existsSync(join(appRoot, 'entry/src/main/ets/pages/Index.ets')));
  const abilities = mod.abilities;
  assert.equal(abilities.length, 1);
  assert.equal(abilities[0].name, 'EntryAbility');
  assert.ok(existsSync(join(appRoot, 'entry/src/main/ets/entryability/EntryAbility.ets')));
  const skillUris = abilities[0].skills.flatMap((s) => s.uris ?? []);
  assert.ok(skillUris.some((u) => u.scheme === 'ownmesh' && u.host === 'join' && u.path === 'v1'), 'deep link skill ownmesh://join/v1');
  const vpn = mod.extensionAbilities.find((e) => e.type === 'vpn');
  assert.ok(vpn, 'vpn extension declared');
  assert.equal(vpn.exported, false);
  assert.equal(vpn.name, 'OwnMeshVpnAbility');
  assert.ok(existsSync(join(appRoot, 'entry/src/main/ets/vpn/OwnMeshVpnAbility.ets')));
  const perms = mod.requestPermissions.map((p) => p.name).sort();
  assert.deepEqual(perms, ['ohos.permission.CAMERA', 'ohos.permission.GET_NETWORK_INFO', 'ohos.permission.INTERNET']);
  const camera = mod.requestPermissions.find((p) => p.name === 'ohos.permission.CAMERA');
  assert.equal(camera.reason, '$string:permission_camera_reason');
});

check('manifest resource references resolve', () => {
  const raw = readFileSync(join(appRoot, 'entry/src/main/module.json5'), 'utf8') + readFileSync(join(appRoot, 'AppScope/app.json5'), 'utf8');
  for (const m of raw.matchAll(/\$(string|color|media):([A-Za-z0-9_]+)/g)) {
    const kind = m[1];
    const name = m[2];
    if (kind === 'string') assert.ok(stringNames.has(name) || appScopeStringNames.has(name), `string ${name}`);
    if (kind === 'color') {
      assert.ok(colorNames.has(name), `base color ${name}`);
      assert.ok(darkColorNames.has(name), `dark color ${name}`);
    }
    if (kind === 'media') {
      assert.ok(mediaFiles.has(name) || existsSync(join(appScopeMedia, `${name}.png`)) || existsSync(join(appScopeMedia, `${name}.json`)), `media ${name}`);
    }
  }
});

check('all $r("app.*") references in ArkTS exist as resources', () => {
  const missing = [];
  for (const [file, text] of etsSources) {
    for (const m of text.matchAll(/\$r\('app\.(media|color|string)\.([A-Za-z0-9_]+)'\)/g)) {
      const kind = m[1];
      const name = m[2];
      if (kind === 'media' && !mediaFiles.has(name)) missing.push(`${rel(file)}: media ${name}`);
      if (kind === 'color' && (!colorNames.has(name) || !darkColorNames.has(name))) missing.push(`${rel(file)}: color ${name}`);
      if (kind === 'string' && !stringNames.has(name)) missing.push(`${rel(file)}: string ${name}`);
    }
  }
  assert.deepEqual(missing, []);
});

check('string and plural resources have base/en_US/zh_CN parity', () => {
  const names = (j) => j.string.map((s) => s.name).sort();
  assert.deepEqual(names(baseStrings), names(enStrings));
  assert.deepEqual(names(baseStrings), names(zhStrings));
  assert.equal(JSON.stringify(baseStrings), JSON.stringify(enStrings));
  for (const item of zhStrings.string) {
    assert.ok(typeof item.value === 'string' && item.value.length > 0, `zh value for ${item.name}`);
  }
  const pluralNames = (j) => j.plural.map((p) => p.name).sort();
  assert.deepEqual(pluralNames(basePlural), pluralNames(enPlural));
  assert.deepEqual(pluralNames(basePlural), pluralNames(zhPlural));
  for (const p of zhPlural.plural) {
    assert.ok(p.value.every((v) => v.quantity === 'other'), `zh plural ${p.name} uses other only`);
  }
  for (const p of enPlural.plural) {
    assert.deepEqual(p.value.map((v) => v.quantity), ['one', 'other'], `en plural ${p.name}`);
  }
  assert.ok(pluralNames(basePlural).includes('devices_count'));
  assert.ok(pluralNames(basePlural).includes('bundle_expiresInMinutes'));
  // Base English strings must not contain raw CJK characters.
  for (const item of baseStrings.string) {
    assert.ok(!/[\u4e00-\u9fff]/.test(item.value), `base string ${item.name} should be English`);
  }
});

check('every i18n key literal used in ArkTS exists in the generated catalog', () => {
  const catalog = etsSources.get(join(appRoot, 'entry/src/main/ets/i18n/catalog.ts'));
  const keys = new Set([...catalog.matchAll(/m\.set\('([^']+)'/g)].map((m) => m[1]));
  const missing = [];
  for (const [file, text] of etsSources) {
    if (file.endsWith('catalog.ts')) continue;
    const lines = text.split(/\r?\n/);
    lines.forEach((line, idx) => {
      for (const m of line.matchAll(/'([a-z][a-zA-Z0-9]*\.[a-zA-Z0-9_.]+)'/g)) {
        const key = m[1];
        if (!/^(auth|bundle|common|devices|errors|files|nav|onboarding|overview|permissions|quarantine|remote|security|settings|shell|stepUp|traffic|transfer|brand)\./.test(key)) continue;
        if (!keys.has(key) && !keys.has(`${key}_one`) && !keys.has(`${key}_other`)) {
          missing.push(`${rel(file)}:${idx + 1} ${key}`);
        }
      }
    });
  }
  assert.deepEqual(missing, []);
});

check('design tokens: every semantic color role is generated in light and dark', () => {
  const tokens = JSON.parse(readFileSync(join(repoRoot, 'contracts/design/tokens.json'), 'utf8'));
  const expected = Object.keys(tokens.color.semantic).map((k) => 'om_' + k.replace(/\./g, '_').replace(/[^a-zA-Z0-9_]/g, '_').toLowerCase());
  for (const name of expected) {
    assert.ok(colorNames.has(name), `base color ${name}`);
    assert.ok(darkColorNames.has(name), `dark color ${name}`);
  }
  assert.deepEqual([...colorNames].sort(), [...darkColorNames].sort());
  const byName = new Map(baseColors.color.map((c) => [c.name, c.value]));
  const darkByName = new Map(darkColors.color.map((c) => [c.name, c.value]));
  assert.equal(byName.get('om_surface_canvas'), '#FAFBF9');
  assert.equal(darkByName.get('om_surface_canvas'), '#141515');
  assert.equal(byName.get('om_accent'), '#193FB7');
  assert.equal(darkByName.get('om_accent'), '#FF7955');
  assert.equal(byName.get('om_ink_onaccent'), '#FFFFFF');
  assert.equal(darkByName.get('om_ink_onaccent'), '#1F140E');
  assert.equal(byName.get('om_ink_primary'), '#1B222C');
  assert.equal(darkByName.get('om_ink_primary'), '#F8F5EB');
  assert.equal(byName.get('start_window_bg'), '#FAFBF9');
  assert.equal(darkByName.get('start_window_bg'), '#141515');
  for (const value of [...byName.values(), ...darkByName.values()]) {
    assert.match(value, /^#([0-9A-F]{6}|[0-9A-F]{8})$/, `color value ${value}`);
  }
});

check('only the narrow offline bootstrap verifier is wired in the standard HAP', () => {
  assert.equal(entryProfile.buildOption.externalNativeOptions, undefined);
  assert.equal(entryProfile.buildOption.nativeLib?.debugSymbol?.strip, false, 'preserve audited .so digests');
  assert.deepEqual(entryPkg.dependencies ?? {}, {
    'libownmeshremote.so': 'file:./src/main/cpp/types/libownmeshremote-verifier',
  });
  const verifierPkg = json5(join(appRoot, 'entry/src/main/cpp/types/libownmeshremote-verifier/oh-package.json5'));
  assert.equal(verifierPkg.name, 'libownmeshremote.so');
  assert.equal(verifierPkg.types, './Index.d.ts');
  const verifierTypes = readFileSync(join(appRoot, 'entry/src/main/cpp/types/libownmeshremote-verifier/Index.d.ts'), 'utf8').replace(/\r\n/g, '\n');
  const smokeTypes = readFileSync(join(appRoot, 'tools/native-smoke/Index.d.ts'), 'utf8').replace(/\r\n/g, '\n');
  assert.equal(verifierTypes, smokeTypes, 'verifier types must match tools/native-smoke/Index.d.ts');
  assert.doesNotMatch(verifierTypes, /remoteOpen|filesBeginUpload|attachSurface|trustSignPairingChallenge/);
  assert.ok(!existsSync(join(appRoot, 'entry/libs')), 'entry/libs must not be committed; tools/build-hap.ps1 stages audited .so files');
  assert.equal(buildProfile.app.signingConfigs.length, 0, 'no signing material in repository');
  const pkgRoot = json5(join(appRoot, 'oh-package.json5'));
  assert.deepEqual(Object.keys(pkgRoot.dependencies ?? {}), []);
  const bridge = etsSources.get(join(appRoot, 'entry/src/main/ets/services/NativeBridge.ets'));
  assert.match(bridge, /class NotLinkedNativeBridge/);
  const importers = [...etsSources.entries()]
    .filter(([, text]) => /^\s*import\s+[^\n]*from\s+'libownmeshremote\.so'/m.test(text))
    .map(([file]) => rel(file));
  assert.deepEqual(importers, ['entry/src/main/ets/services/BootstrapVerifier.ets']);
  const buildInfo = etsSources.get(join(appRoot, 'entry/src/main/ets/services/BuildInfo.ets'));
  assert.match(buildInfo, /ENGINE_STATUS: string = 'bootstrap_verifier_only'/);
  assert.ok(existsSync(join(appRoot, 'entry/src/main/cpp/types/libownmeshremote/Index.d.ts')));
  assert.ok(existsSync(join(appRoot, 'entry/src/main/cpp/README.md')));
});

check('SPDX GPL-3.0-or-later headers on source and script files', () => {
  const files = walk(appRoot, (p) => /\.(ets|ts|mjs|ps1)$/.test(p) && !p.includes(`${join('entry', 'src', 'main', 'cpp', 'types')}`));
  // Also include the cpp type contract file.
  files.push(join(appRoot, 'entry/src/main/cpp/types/libownmeshremote/Index.d.ts'));
  const missing = [];
  for (const file of files) {
    const head = readFileSync(file, 'utf8').split(/\r?\n/).slice(0, 3).join('\n');
    if (!head.includes('SPDX-License-Identifier: GPL-3.0-or-later')) missing.push(rel(file));
  }
  assert.deepEqual(missing, []);
});

check('no secret material, legacy brand, or node imports leaked into ArkTS sources', () => {
  const forbidden = [
    [/-----BEGIN [A-Z ]*PRIVATE KEY-----/, 'private key block'],
    [/maziteng/i, 'old personal domain'],
    [/personal-network/i, 'old repository reference'],
    [/from 'node:/, 'Node import in ArkTS'],
    [/require\(/, 'CommonJS require in ArkTS'],
    [/console\.log\(/, 'console.log in app code'],
  ];
  for (const [file, text] of etsSources) {
    for (const [pattern, label] of forbidden) {
      assert.ok(!pattern.test(text), `${rel(file)} contains forbidden ${label}`);
    }
  }
});

check('onboarding trust gate is fail-closed (no trust-anyway path)', () => {
  const store = etsSources.get(join(appRoot, 'entry/src/main/ets/services/AppStore.ets'));
  const trust = etsSources.get(join(appRoot, 'entry/src/main/ets/services/TrustService.ets'));
  assert.match(trust, /verifyLocatorTrust\(getBootstrapVerifier\(\)/);
  const provider = etsSources.get(join(appRoot, 'entry/src/main/ets/services/BootstrapVerifier.ets'));
  assert.match(provider, /return new NativeBootstrap\(\);/);
  assert.match(provider, /native\.engineVersion\(\)/);
  assert.match(provider, /native\.trustVerifyBundle\(raw, locatorFingerprint, nowMs\)/);
  assert.doesNotMatch(provider, /return null;/);
  const onboardingView = etsSources.get(join(appRoot, 'entry/src/main/ets/features/OnboardingView.ets'));
  assert.match(onboardingView, /pendingTrust\.code === 'native_not_linked'/);
  assert.match(store, /verdict\.code === 'native_not_linked'/);
  assert.match(store, /onboardingPickFile\(\)[\s\S]*?Platform\.pickTextFile\(this\.appContext, 8192, \['\.json', '\.txt', '\.ownmesh'\]\)[\s\S]*?this\.onboardingSubmitManual\(\)/);
  assert.match(store, /onboardingSubmitManual\(\)[\s\S]*?normalizeManualFingerprint\(rawFingerprint\)[\s\S]*?mode: 'locator', locator: binding[\s\S]*?trustService\.verifyBundleForMode\(validation, false, binding, this\.trust !== null\)/);
  assert.doesNotMatch(store, /onboardingSubmitManual\(\)[\s\S]*?verifyBundleForMode\(validation, this\.previewMode, null/);
  assert.doesNotMatch(store, /f:\s*(validation|parsed)\.fingerprint/);
  assert.match(store, /confirmApplyBundle\(\)[\s\S]*?trustService\.verifyBundleForMode\(validation, false, this\.pendingLocatorBinding, this\.trust !== null\)/);
  assert.match(onboardingView, /onboardingManualFingerprint/);
  assert.match(store, /f: review\.f/);
  assert.match(store, /if \(!this\.vpn\.kernelLinked\)/);
  assert.match(store, /startJoin\(profile\.kernelJson\)/);
  assert.match(store, /startFinal\(profile\.kernelJson, egressAvailable\)/);
  assert.ok(!/vpnController\.start(Join|Final)\([^)]*rawJson/.test(store));
  assert.ok(store.indexOf('await this.vpnController.startFinal') < store.indexOf('await trustService.saveTrustState'));
  assert.match(store, /setRestoreEnabled\(false\)/);
  const manifest = readFileSync(join(appRoot, 'entry/src/main/module.json5'), 'utf8');
  assert.doesNotMatch(manifest, /"type"\s*:\s*"backup"/);
  assert.ok(!/trust anyway/i.test([...etsSources.values()].join('\n').replace(/Kept intentionally empty: there is no "trust anyway" path/g, '')));
});

check('RFB canonical vectors match core/remote.ts constants', () => {
  const remoteTs = readFileSync(join(appRoot, 'entry/src/main/ets/core/remote.ts'), 'utf8');
  const vectorsDir = join(repoRoot, 'packages/remote-go/internal/rfb/testdata/vectors');
  const expected = JSON.parse(readFileSync(join(vectorsDir, 'expected.json'), 'utf8'));
  const encMatch = /export const RFB_ALLOWED_ENCODINGS:\s*number\[\]\s*=\s*\[([^\]]*)\];/.exec(remoteTs);
  assert.ok(encMatch, 'RFB_ALLOWED_ENCODINGS declaration exists');
  const encodings = encMatch[1].split(',').map((v) => v.trim()).filter((v) => v.length > 0).map((v) => Number(v));
  assert.deepEqual(encodings, expected.encodings);
  assert.deepEqual(encodings, [0, 1, 5, 7, -223, -308, -312]);
  const pfMatch = /export const RFB_SET_PIXEL_FORMAT:\s*number\[\]\s*=\s*\[([\s\S]*?)\];/.exec(remoteTs);
  assert.ok(pfMatch, 'RFB_SET_PIXEL_FORMAT declaration exists');
  const pfBytes = pfMatch[1].split(',').map((v) => v.trim()).filter((v) => v.length > 0).map((v) => Number(v));
  const pfHex = pfBytes.map((v) => (v & 0xff).toString(16).padStart(2, '0')).join('');
  const vectorPf = readFileSync(join(vectorsDir, 'set_pixel_format.hex'), 'utf8').trim().toLowerCase();
  assert.equal(pfHex, vectorPf, 'SetPixelFormat bytes match shared vector');
  const message = [2, 0, (encodings.length >> 8) & 0xff, encodings.length & 0xff];
  for (const enc of encodings) {
    message.push((enc >>> 24) & 0xff, (enc >>> 16) & 0xff, (enc >>> 8) & 0xff, enc & 0xff);
  }
  const encHex = message.map((v) => v.toString(16).padStart(2, '0')).join('');
  const vectorEnc = readFileSync(join(vectorsDir, 'set_encodings.hex'), 'utf8').trim().toLowerCase();
  assert.equal(encHex, vectorEnc, 'SetEncodings message matches shared vector');
});

if (failures.length > 0) {
  console.error(`project check FAILED (${failures.length} of ${checks} checks):`);
  for (const failure of failures) console.error('  - ' + failure);
  process.exit(1);
}
console.log(`project check ok: ${checks} checks passed`);
