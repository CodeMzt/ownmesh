// SPDX-License-Identifier: GPL-3.0-or-later
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  DeviceActionGate, DeviceWriteIntents, createDeviceWriteBody, deviceActionWriteBody, intentSignature,
  isIdempotencyKey, isOneTimeBundleAction, replayFlags, replayOmissionNoticeKey, shouldRetainWriteIntent,
} from '../entry/src/main/ets/core/deviceIntents.ts';
import { adminSessionCookie, headerValueIgnoreCase, isReplayedHeader } from '../entry/src/main/ets/core/httpHeaders.ts';
import { CATALOG_EN, CATALOG_ZH } from '../entry/src/main/ets/i18n/catalog.ts';

const here = dirname(fileURLToPath(import.meta.url));
const appRoot = resolve(here, '..');
const repoRoot = resolve(here, '..', '..', '..');
const actions = JSON.parse(readFileSync(join(repoRoot, 'contracts/protocol/actions.json'), 'utf8'));

function stringResource(path) {
  return JSON.parse(readFileSync(join(appRoot, path), 'utf8')).string;
}

function resourceValue(items, name) {
  const item = items.find((entry) => entry.name === name);
  assert.ok(item, `missing resource ${name}`);
  return item.value;
}

function keyFactory() {
  let serial = 0;
  return () => {
    serial++;
    return `idem-key-${String(serial).padStart(4, '0')}`;
  };
}

test('device intent keys match the frozen contract format and one-time action list', () => {
  const contract = actions.idempotency;
  assert.equal(contract.header, 'Idempotency-Key');
  assert.deepEqual(contract.required_for, [
    'POST /api/v1/devices', 'device actions', 'DELETE /api/v1/devices/{device}',
  ]);
  const format = new RegExp(contract.format);
  for (const key of [
    '', 'short', 'a'.repeat(7), 'a'.repeat(8), 'a'.repeat(128), 'a'.repeat(129),
    'AB_de-34', '1234567é', '1234567中', 'abcdefgh\n', 'abcdefgh.', 'unsafe/key', 'has space',
  ]) {
    assert.equal(isIdempotencyKey(key), format.test(key), JSON.stringify(key));
  }
  assert.equal(isIdempotencyKey('a'.repeat(8)), true);
  assert.equal(isIdempotencyKey('Z'.repeat(128)), true);
  assert.equal(isIdempotencyKey('1234567?'), false);
  assert.deepEqual(
    Object.keys(actions.actions).filter((action) => isOneTimeBundleAction(action)),
    actions.one_time_bundle_actions.slice().sort(),
  );
});

test('device write bodies preserve the server payload and stable intent signatures', () => {
  assert.deepEqual(createDeviceWriteBody('lab-phone', 'client', 'harmonyos'), {
    name: 'lab-phone', kind: 'client', platform: 'harmonyos',
  });
  assert.deepEqual(deviceActionWriteBody('rename', 'Studio', '', '', '', ''), {
    action: 'rename', display_title: 'Studio',
  });
  assert.deepEqual(deviceActionWriteBody('revoke', '', 'lab-phone', '', '', ''), {
    action: 'revoke', confirmation: 'lab-phone',
  });
  assert.deepEqual(deviceActionWriteBody('set-egress', '', '', 'hy2', '', ''), {
    action: 'set-egress', egress_pref: 'hy2',
  });
  assert.deepEqual(deviceActionWriteBody('enroll-target', '', '', '', 'linux-ssh', 'SHA256:abc'), {
    action: 'enroll-target', transport: 'linux-ssh', ssh_host_fingerprint: 'SHA256:abc',
  });
  const forward = { action: 'rename', display_title: 'Studio' };
  const reversed = { display_title: 'Studio', action: 'rename' };
  assert.equal(intentSignature('scope-a', 'dev_a', 'action/rename', forward),
    intentSignature('scope-a', 'dev_a', 'action/rename', reversed));
  assert.notEqual(intentSignature('scope-a', 'dev_a', 'action/rename', forward),
    intentSignature('scope-a', 'dev_b', 'action/rename', forward));
});

test('unresolved intents keep one key; settlement and session switches rotate it', () => {
  const intents = new DeviceWriteIntents();
  const makeKey = keyFactory();
  const body = deviceActionWriteBody('disable', '', '', '', '', '');
  const first = intents.keyFor('session-a', 'dev_a', 'action/disable', body, makeKey);
  assert.match(first, /^[A-Za-z0-9_-]{8,128}$/);
  assert.equal(intents.keyFor('session-a', 'dev_a', 'action/disable', body, makeKey), first);
  assert.equal(intents.count(), 1);
  assert.notEqual(intents.keyFor('session-a', 'dev_b', 'action/disable', body, makeKey), first);
  assert.notEqual(intents.keyFor('session-a', 'dev_a', 'action/enroll', body, makeKey), first);
  assert.notEqual(intents.keyFor('session-a', 'dev_a', 'action/disable',
    deviceActionWriteBody('disable', 'Other', '', '', '', ''), makeKey), first);
  assert.equal(intents.count(), 4);

  intents.resolve('session-a', 'dev_a', 'action/disable', body, first);
  const replacement = intents.keyFor('session-a', 'dev_a', 'action/disable', body, makeKey);
  assert.notEqual(replacement, first);
  assert.equal(intents.count(), 4);
  // A late response for the old key must not discard the replacement intent.
  intents.resolve('session-a', 'dev_a', 'action/disable', body, first);
  assert.equal(intents.keyFor('session-a', 'dev_a', 'action/disable', body, makeKey), replacement);

  intents.enterScope('session-b');
  assert.equal(intents.count(), 0);
  const secondSession = intents.keyFor('session-b', 'dev_a', 'action/disable', body, makeKey);
  assert.notEqual(secondSession, replacement);
  // A stale settlement from the previous session cannot touch the new scope.
  intents.resolve('session-a', 'dev_a', 'action/disable', body, replacement);
  assert.equal(intents.keyFor('session-b', 'dev_a', 'action/disable', body, makeKey), secondSession);
  intents.reset();
  assert.equal(intents.count(), 0);
  assert.notEqual(intents.keyFor('session-b', 'dev_a', 'action/disable', body, makeKey), secondSession);
});

test('device intents reject malformed generated keys instead of sending them', () => {
  const intents = new DeviceWriteIntents();
  const body = createDeviceWriteBody('phone-one', 'client', 'harmonyos');
  for (const bad of ['short', 'unsafe/key', 'a'.repeat(129)]) {
    assert.throws(() => intents.keyFor('session-a', '', 'create', body, () => bad), /invalid_idempotency_key/);
  }
  assert.equal(intents.count(), 0);
});

test('retry retention matches idempotency, step-up, conflict and transport states', () => {
  for (const [status, code] of [
    [0, 'network_unreachable'], [408, 'timeout'], [429, 'rate_limited'], [500, 'internal_error'],
    [503, 'unavailable'], [403, 'fresh_login_required'], [409, 'idempotency_in_progress'],
  ]) {
    assert.equal(shouldRetainWriteIntent(status, code), true, `${status} ${code}`);
  }
  for (const [status, code] of [
    [400, 'invalid_request'], [401, 'session_invalid'], [403, 'forbidden'], [404, 'not_found'],
    [409, 'idempotency_conflict'], [409, 'device_state_invalid'], [412, 'precondition_failed'],
    [422, 'validation_failed'],
  ]) {
    assert.equal(shouldRetainWriteIntent(status, code), false, `${status} ${code}`);
  }
});

test('replay signals suppress one-time bundles without hiding ordinary metadata', () => {
  for (const marker of [false, true]) {
    for (const header of [false, true]) {
      for (const oneTime of [false, true]) {
        const flags = replayFlags(marker, header, oneTime);
        assert.equal(flags.replayed, marker || header);
        assert.equal(flags.replaySecretOmitted, marker || (header && oneTime));
        assert.equal(flags.omitBundle, marker || header);
      }
    }
  }
  const headerReplay = replayFlags(false, true, true);
  assert.equal(headerReplay.replaySecretOmitted, true);
  assert.equal(headerReplay.omitBundle, true);
  const metadataReplay = replayFlags(false, true, false);
  assert.equal(metadataReplay.replayed, true);
  assert.equal(metadataReplay.replaySecretOmitted, false);
  assert.equal(metadataReplay.omitBundle, true);
  const bodyMarker = replayFlags(true, false, false);
  assert.equal(bodyMarker.replaySecretOmitted, true);
  assert.equal(bodyMarker.omitBundle, true);
});

test('replay omission notices state success, non-replay and explicit replacement for enroll and rotate-token', () => {
  assert.equal(replayOmissionNoticeKey('enroll', true, false), 'devices.replaySecretOmittedEnroll');
  assert.equal(replayOmissionNoticeKey('enroll', false, false), 'devices.replaySecretOmittedEnroll');
  assert.equal(replayOmissionNoticeKey('enroll', false, true), '');
  assert.equal(replayOmissionNoticeKey('rotate-token', true, false), 'devices.replaySecretOmittedRotateToken');
  assert.equal(replayOmissionNoticeKey('rotate-token', false, false), 'devices.replaySecretOmittedRotateToken');
  assert.equal(replayOmissionNoticeKey('rotate-token', false, true), '');
  for (const action of Object.keys(actions.actions)) {
    if (action === 'enroll' || action === 'rotate-token') {
      continue;
    }
    assert.equal(replayOmissionNoticeKey(action, false, false), '', action);
    assert.equal(replayOmissionNoticeKey(action, true, false), 'devices.replaySecretOmitted', action);
  }
  assert.equal(replayOmissionNoticeKey('rename', false, true), '');

  const keys = [
    'devices.replaySecretOmitted',
    'devices.replaySecretOmittedEnroll',
    'devices.replaySecretOmittedRotateToken',
  ];
  for (const key of keys) {
    const en = CATALOG_EN.get(key);
    const zh = CATALOG_ZH.get(key);
    assert.ok(en && zh, key);
    assert.match(en, /succeeded/i, key);
    assert.match(en, /did not return the one-time/i, key);
    assert.match(en, /verify the device (status|state|is still pending)/i, key);
    assert.match(en, /explicitly/i, key);
    assert.match(zh, /成功/, key);
    assert.match(zh, /未再次返回一次性/, key);
    assert.match(zh, /核实设备/, key);
    assert.match(zh, /显式重新/, key);
  }
  const base = stringResource('entry/src/main/resources/base/element/string.json');
  const en = stringResource('entry/src/main/resources/en_US/element/string.json');
  const zh = stringResource('entry/src/main/resources/zh_CN/element/string.json');
  for (const key of keys) {
    const name = key.replace(/\./g, '_');
    assert.equal(resourceValue(base, name), CATALOG_EN.get(key), name);
    assert.equal(resourceValue(en, name), CATALOG_EN.get(key), name);
    assert.equal(resourceValue(zh, name), CATALOG_ZH.get(key), name);
  }
});

test('response header lookup is case-insensitive and replay detection requires true', () => {
  const headerNames = [
    'Idempotent-Replayed', 'idempotent-replayed', 'IDEMPOTENT-REPLAYED',
    'Idempotent-REPLAYED', 'iDeMpOtEnT-rEpLaYeD',
  ];
  for (const headerName of headerNames) {
    for (const value of ['true', 'TRUE', 'True', ' true ']) {
      const header = {};
      header[headerName] = value;
      assert.equal(headerValueIgnoreCase(header, 'idempotent-replayed'), value, headerName);
      assert.equal(headerValueIgnoreCase(header, 'Idempotent-Replayed'), value, headerName);
      assert.equal(isReplayedHeader(header), true, `${headerName}: ${JSON.stringify(value)}`);
    }
    for (const value of ['false', '1', '', 'not-true']) {
      const header = {};
      header[headerName] = value;
      assert.equal(isReplayedHeader(header), false, `${headerName}: ${JSON.stringify(value)}`);
    }
  }
  assert.equal(isReplayedHeader({}), false);
  assert.equal(isReplayedHeader({ 'Idempotent-Replayed': ['true'] }), true);
  assert.equal(isReplayedHeader({ 'Idempotent-Replayed': ['false', 'true'] }), false);
  assert.equal(isReplayedHeader({ 'Idempotent-Replayed': null }), false);
  assert.equal(isReplayedHeader(null), false);
  const headers = { 'Content-Type': 'application/problem+json', 'Retry-After': '7', 'X-Other': 'x' };
  assert.equal(headerValueIgnoreCase(headers, 'content-type'), 'application/problem+json');
  assert.equal(headerValueIgnoreCase(headers, 'RETRY-AFTER'), '7');
  assert.equal(headerValueIgnoreCase(headers, 'missing'), '');
});

test('uncertain enrollment retries keep the key until replay, then require a new intent', () => {
  const intents = new DeviceWriteIntents();
  const makeKey = keyFactory();
  const scope = 'real|https://admin.example.test|dev_admin|dev_admin|ses_one';
  const body = deviceActionWriteBody('enroll', '', '', '', '', '');
  const keys = [];
  const submit = (forScope, status, code) => {
    const key = intents.keyFor(forScope, 'dev_tablet', 'action/enroll', body, makeKey);
    keys.push(key);
    if (status >= 200 && status < 300) {
      const flags = replayFlags(code === 'marker', code === 'header', true);
      assert.equal(flags.replaySecretOmitted, true);
      assert.equal(flags.omitBundle, true);
      intents.resolve(forScope, 'dev_tablet', 'action/enroll', body, key);
    } else if (!shouldRetainWriteIntent(status, code)) {
      intents.resolve(forScope, 'dev_tablet', 'action/enroll', body, key);
    }
    return key;
  };
  submit(scope, 0, 'network_unreachable');
  submit(scope, 409, 'idempotency_in_progress');
  submit(scope, 200, 'header');
  assert.equal(new Set(keys).size, 1, 'transport, in-progress and replay retries share one key');
  assert.match(keys[0], /^[A-Za-z0-9_-]{8,128}$/);
  const conflictKey = submit(scope, 409, 'idempotency_conflict');
  assert.notEqual(conflictKey, keys[0]);
  const newIntent = submit(scope, 0, 'network_unreachable');
  assert.notEqual(newIntent, conflictKey);
  assert.equal(submit(scope, 429, 'rate_limited'), newIntent);
  const newSession = submit(scope + ':other', 0, 'network_unreachable');
  assert.notEqual(newSession, newIntent);
});

test('closing or reopening a device sheet never allows a concurrent request for the same intent', () => {
  const gate = new DeviceActionGate();
  const intents = new DeviceWriteIntents();
  const makeKey = keyFactory();
  const scope = 'real|https://admin.example.test|dev_admin|dev_admin|ses_one';
  const body = deviceActionWriteBody('enroll', '', '', '', '', '');
  const firstAttempt = gate.begin();
  assert.ok(firstAttempt > 0);
  const firstKey = intents.keyFor(scope, 'dev_tablet', 'action/enroll', body, makeKey);
  assert.match(firstKey, /^[A-Za-z0-9_-]{8,128}$/);
  // Mask tap, Close button, reopen, and switching devices all invalidate the
  // in-flight attempt token without releasing its slot.
  gate.invalidate();
  gate.invalidate();
  assert.equal(gate.isActive(), true);
  assert.equal(gate.begin(), 0, 'a same-intent retry cannot run concurrently');
  assert.equal(gate.finish(firstAttempt), false, 'the late original response is stale');
  assert.equal(gate.isActive(), false);

  const retryAttempt = gate.begin();
  assert.ok(retryAttempt > 0 && retryAttempt !== firstAttempt);
  assert.equal(intents.keyFor(scope, 'dev_tablet', 'action/enroll', body, makeKey), firstKey,
    'the unresolved intent reuses its key after the stale response is ignored');
  assert.equal(gate.finish(retryAttempt), true, 'the only in-flight response is applied');
  intents.resolve(scope, 'dev_tablet', 'action/enroll', body, firstKey);
  assert.notEqual(intents.keyFor(scope, 'dev_tablet', 'action/enroll', body, makeKey), firstKey);
});

test('logout reset invalidates an old action response without releasing a new session action', () => {
  const gate = new DeviceActionGate();
  const first = gate.begin();
  assert.ok(first > 0);
  gate.reset();
  assert.equal(gate.isActive(), false);
  assert.equal(gate.finish(first), false);

  const next = gate.begin();
  assert.ok(next > 0 && next !== first);
  assert.equal(gate.finish(first), false, 'late old-session response cannot release the new action');
  assert.equal(gate.isActive(), true);
  assert.equal(gate.isCurrent(next), true);
  assert.equal(gate.finish(next), true);
});

test('only the session pair survives NetworkKit cookie representations', () => {
  const value = 'b'.repeat(43);
  const pair = 'mesh_admin_session=' + value;
  const raw = pair + '; Max-Age=120; Path=/; HttpOnly; Secure; SameSite=Strict';
  const jar = '#HttpOnly_admin.example.test\tFALSE\t/\tTRUE\t12345\tmesh_admin_session\t' + value;
  assert.equal(adminSessionCookie({ 'set-cookie': [raw] }, 'unrelated=1'), pair);
  assert.equal(adminSessionCookie({}, raw), pair);
  assert.equal(adminSessionCookie({}, jar), pair);
  assert.equal(adminSessionCookie({ 'Set-Cookie': 'mesh_admin_session=; Max-Age=0' }, jar), '');
  assert.equal(adminSessionCookie({}, 'other=' + value), '');
  assert.equal(adminSessionCookie({}, pair + 'x'), '');
  assert.equal(adminSessionCookie({}, pair + '\rInjected: x'), '');
});
