// SPDX-License-Identifier: GPL-3.0-or-later
// Focused tests verifying AppStore.remotePasteToRemote() surfaces
// clipboard_permission_required, empty, and unavailable distinctly without
// adding READ_PASTEBOARD to module.json5.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { stripTypeScriptTypes } from 'node:module';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { validateClipboardText } from '../entry/src/main/ets/core/grants.ts';
import { CATALOG_EN, CATALOG_ZH } from '../entry/src/main/ets/i18n/catalog.ts';

const here = dirname(fileURLToPath(import.meta.url));
const appRoot = resolve(here, '..');
const read = (relPath) => readFileSync(join(appRoot, relPath), 'utf8');

function loadRemotePasteToRemote(deps) {
  const src = read('entry/src/main/ets/services/AppStore.ets');
  const signature = '  async remotePasteToRemote(): Promise<void> {';
  const start = src.indexOf(signature);
  assert.ok(start >= 0, 'remotePasteToRemote method exists in AppStore.ets');
  let depth = 0;
  let end = -1;
  for (let i = src.indexOf('{', start); i < src.length; i++) {
    if (src[i] === '{') depth++;
    else if (src[i] === '}') {
      depth--;
      if (depth === 0) {
        end = i + 1;
        break;
      }
    }
  }
  assert.ok(end > start, 'remotePasteToRemote closing brace found');
  const methodTs = src.slice(start, end).replace(/^\s*async remotePasteToRemote/, 'async function remotePasteToRemote');
  const methodJs = stripTypeScriptTypes(methodTs, { mode: 'strip' });
  const factory = new Function(
    'Platform',
    'validateClipboardText',
    'getNativeBridge',
    `${methodJs}\nreturn remotePasteToRemote;`
  );
  return factory(deps.Platform, deps.validateClipboardText, deps.getNativeBridge);
}

function makeHarness(readResult, options = {}) {
  const sent = [];
  let readCalls = 0;
  const store = {
    remote: { noticeKey: '' },
    remoteInputGate: () => ({ clipboardSend: options.clipboardSend ?? true }),
    remoteEngineId: () => 'session-1',
  };
  const fn = loadRemotePasteToRemote({
    Platform: {
      readText: async () => {
        readCalls++;
        return readResult;
      },
    },
    validateClipboardText,
    getNativeBridge: () => ({
      remote: () => ({
        clipboardSend: async (sessionId, text) => {
          sent.push({ sessionId, text });
          return { ok: options.sendOk ?? true };
        },
      }),
    }),
  });
  return { store, sent, getReadCalls: () => readCalls, run: () => fn.call(store) };
}

test('remotePasteToRemote branches distinctly for permission_required, empty, and unavailable', async () => {
  const perm = makeHarness({ ok: false, text: '', reason: 'clipboard_permission_required' });
  await perm.run();
  assert.equal(perm.store.remote.noticeKey, 'remote.clipboardPermissionRequired');
  assert.equal(perm.getReadCalls(), 1);
  assert.deepEqual(perm.sent, []);

  const empty = makeHarness({ ok: false, text: '', reason: 'empty' });
  await empty.run();
  assert.equal(empty.store.remote.noticeKey, 'remote.clipboardEmpty');
  assert.equal(empty.getReadCalls(), 1);
  assert.deepEqual(empty.sent, []);

  const unavailable = makeHarness({ ok: false, text: '', reason: 'unavailable' });
  await unavailable.run();
  assert.equal(unavailable.store.remote.noticeKey, 'errors.generic');
  assert.equal(unavailable.getReadCalls(), 1);
  assert.deepEqual(unavailable.sent, []);

  const other = makeHarness({ ok: false, text: '', reason: 'unexpected_error' });
  await other.run();
  assert.equal(other.store.remote.noticeKey, 'errors.generic');
  assert.equal(other.getReadCalls(), 1);
  assert.deepEqual(other.sent, []);
});

test('remotePasteToRemote still enforces input gate and sends valid clipboard text', async () => {
  const denied = makeHarness({ ok: true, text: 'hello', reason: '' }, { clipboardSend: false });
  await denied.run();
  assert.equal(denied.store.remote.noticeKey, 'remote.clipboardUnavailable');
  assert.equal(denied.getReadCalls(), 0);
  assert.deepEqual(denied.sent, []);

  const valid = makeHarness({ ok: true, text: 'hello', reason: '' });
  await valid.run();
  assert.equal(valid.store.remote.noticeKey, 'remote.clipboardSent');
  assert.equal(valid.getReadCalls(), 1);
  assert.deepEqual(valid.sent, [{ sessionId: 'session-1', text: 'hello' }]);
});

test('delayed clipboard permission cannot send into a replacement or released session', async () => {
  for (const replaced of [true, false]) {
    const pending = Promise.withResolvers();
    const harness = makeHarness(pending.promise);
    const paste = harness.run();
    if (replaced) harness.store.remoteEngineId = () => 'session-2';
    else harness.store.remoteInputGate = () => ({ clipboardSend: false });
    pending.resolve({ ok: true, text: 'local text' });
    await paste;
    assert.deepEqual(harness.sent, []);
    assert.equal(harness.store.remote.noticeKey, '');
  }
});

test('remote.clipboardPermissionRequired is defined bilingually and module.json5 omits READ_PASTEBOARD', () => {
  const en = CATALOG_EN.get('remote.clipboardPermissionRequired');
  const zh = CATALOG_ZH.get('remote.clipboardPermissionRequired');
  assert.ok(typeof en === 'string' && en.length > 0);
  assert.ok(typeof zh === 'string' && zh.length > 0);
  assert.match(en, /READ_PASTEBOARD/);
  assert.match(zh, /READ_PASTEBOARD/);
  assert.notEqual(en, CATALOG_EN.get('remote.clipboardEmpty'));
  assert.notEqual(zh, CATALOG_ZH.get('remote.clipboardEmpty'));

  const manifest = read('entry/src/main/module.json5');
  assert.doesNotMatch(manifest, /READ_PASTEBOARD/);
});
