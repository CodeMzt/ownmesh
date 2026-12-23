// SPDX-License-Identifier: GPL-3.0-or-later
// Hygiene regression checks for HarmonyOS platform adapters, FilesPage honesty,
// and build-hap.ps1 G3-09 release metadata output.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { sha256Hex } from '../entry/src/main/ets/core/sha256.ts';

const here = dirname(fileURLToPath(import.meta.url));
const appRoot = resolve(here, '..');
const read = (relPath) => readFileSync(join(appRoot, relPath), 'utf8');

test('HttpTransport avoids API 26 PATCH enum and fails closed for unsupported methods', () => {
  const src = read('entry/src/main/ets/services/HttpTransport.ets');
  assert.doesNotMatch(src, /RequestMethod\.PATCH/);
  assert.match(src, /errorCode:\s*'unsupported_method'/);
  assert.match(src, /function methodOf\(method: string\): http\.RequestMethod \| null/);
});

test('Platform.readText documents READ_PASTEBOARD and reports BusinessError 201 honestly', () => {
  const src = read('entry/src/main/ets/services/Platform.ets');
  const manifest = read('entry/src/main/module.json5');
  assert.doesNotMatch(manifest, /READ_PASTEBOARD/);
  assert.match(src, /ohos\.permission\.READ_PASTEBOARD/);
  assert.match(src, /err\.code === 201/);
  assert.match(src, /reason:\s*'clipboard_permission_required'/);
});

test('Platform.pickFolder derives non-colliding SHA-256 root tokens and marks them ephemeral', () => {
  const src = read('entry/src/main/ets/services/Platform.ets');
  assert.doesNotMatch(src, /uris\[0\]\.length\s*%\s*997/);
  assert.match(src, /import\s*\{\s*sha256Hex\s*\}\s*from\s*'\.\.\/core\/sha256'/);
  assert.match(src, /const FOLDER_ROOT_DOMAIN: string = 'ownmesh-folder-root-v1\\u0000';/);
  assert.match(src, /const FOLDER_ROOT_TOKEN_HEX_LENGTH: number = 16;/);
  assert.match(src, /persisted:\s*false/);
  assert.match(src, /export function getPickedFolderUri\(rootToken: string\): string \| null/);
  assert.match(src, /export function clearPickedFolderRoots\(\): void/);

  const derive = (uri) => 'root_' + sha256Hex('ownmesh-folder-root-v1\u0000' + uri).substring(0, 16);
  const a = derive('content://example.provider/folder/AAA');
  const b = derive('content://example.provider/folder/BBB');
  assert.match(a, /^root_[0-9a-f]{16}$/);
  assert.equal(a, derive('content://example.provider/folder/AAA'));
  assert.notEqual(a, b, 'same-length folder URIs must not collide');
});

test('FilesPage gates mock local folder entries behind previewMode', () => {
  const src = read('entry/src/main/ets/features/FilesPage.ets');
  const localStart = src.indexOf('localPane()');
  const remoteStart = src.indexOf('remotePane()');
  assert.ok(localStart >= 0 && remoteStart > localStart);
  const localPane = src.slice(localStart, remoteStart);
  assert.match(localPane, /if \(!this\.store\.previewMode\)/);
  assert.match(localPane, /files\.engineNotLinkedBody/);
  assert.ok(localPane.indexOf('if (!this.store.previewMode)') < localPane.indexOf('design-notes.pdf'));
});

test('build-hap.ps1 emits G3-09 metadata JSON and SHA256SUMS with unsigned flag', () => {
  const src = read('tools/build-hap.ps1');
  assert.match(src, /OwnMesh-unsigned\.hap\.meta\.json/);
  assert.match(src, /SHA256SUMS/);
  assert.match(src, /signed\s*=\s*\$false/);
  assert.match(src, /product-info\.json/);
  assert.match(src, /build\.txt/);
  assert.match(src, /UTF8Encoding\(\$false\)/);
  assert.match(src, /Write-Output "Copied to: \$dest"/);
});

test('manual bundle import requires normalized 64-hex independent fingerprint and binds it through confirm', () => {
  const store = read('entry/src/main/ets/services/AppStore.ets');
  const fnMatch = /function normalizeManualFingerprint\(input: string\): string \| null \{[\s\S]*?\n\}/.exec(store);
  assert.ok(fnMatch, 'normalizeManualFingerprint exists in AppStore.ets');
  const jsBody = fnMatch[0]
    .replace('function normalizeManualFingerprint(input: string): string | null', 'return function(input)')
    .replace(/:\s*string/g, '');
  const normalize = new Function(jsBody)();
  const hex = 'a00af0b821b17540f97ca7bbc49096e499e276a1c50b8386f9385ca3fdcbd703';
  const groupedDash = hex.toUpperCase().match(/.{4}/g).join('-');
  const groupedSpace = hex.toUpperCase().match(/.{4}/g).join(' ');
  const groupedColon = hex.match(/.{2}/g).join(':');
  assert.equal(normalize(hex), hex);
  assert.equal(normalize(groupedDash), hex);
  assert.equal(normalize(`  ${groupedSpace}\n`), hex);
  assert.equal(normalize(groupedColon), hex);
  for (const bad of ['', '   ', hex.slice(0, 63), hex + '0', 'g'.repeat(64), `ownmesh://join/v1?f=${hex}`, `${hex}_`]) {
    assert.equal(normalize(bad), null, `must reject ${bad}`);
  }
  const queueStart = store.indexOf('private queueBundleForConfirm(');
  const queueBody = store.slice(queueStart, store.indexOf('\n  }', queueStart));
  assert.match(queueBody, /this\.pendingLocatorBinding = binding === null \? null : \{ s: binding\.s, b: binding\.b, f: binding\.f \};/);
  assert.match(queueBody, /this\.onboardingManualFingerprint = '';/);
  const submitStart = store.indexOf('onboardingSubmitManual(): void {');
  const submitBody = store.slice(submitStart, store.indexOf('\n  }', submitStart));
  assert.match(submitBody, /this\.pendingLocatorBinding = null;/);
  assert.match(submitBody, /this\.locatorReview = null;/);
  assert.match(submitBody, /s: parsed\.bundle\.portalOrigin,\s*b: parsed\.bundle\.bootstrapId,\s*f: manualFingerprint,/);
});
