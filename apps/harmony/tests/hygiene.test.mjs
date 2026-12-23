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
