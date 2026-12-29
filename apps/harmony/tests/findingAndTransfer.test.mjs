// SPDX-License-Identifier: GPL-3.0-or-later
// Tests covering Reviewer Findings #1, #3, #5, file transfer helpers,
// recent computers, and back-press ordering.
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  closeSync, constants, existsSync, fstatSync, mkdtempSync, openSync, readFileSync, readSync,
  renameSync, rmSync, writeFileSync,
} from 'node:fs';
import { pathToFileURL } from 'node:url';
import { stripTypeScriptTypes } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { canViewRemote, normalizeGrant, withFiles } from '../entry/src/main/ets/core/grants.ts';
import { remoteErrorSpec } from '../entry/src/main/ets/core/remote.ts';
import { PollingCoordinator } from '../entry/src/main/ets/core/polling.ts';
import { StepUpScheduler } from '../entry/src/main/ets/core/stepUpScheduler.ts';
import {
  verifyInventoryDetailedWithDeps,
} from '../entry/src/main/ets/services/verifiedInventoryCore.ts';
import {
  transferOutcomeKind, suggestRename, isValidUploadName, savedLocation,
} from '../entry/src/main/ets/core/fileTransfer.ts';

const read = name => readFileSync(new URL('../entry/src/main/' + name, import.meta.url), 'utf8');
const storeSrc = read('ets/services/AppStore.ets');
const docSrc = read('ets/services/RemoteDocument.ets');
const remotePageSrc = read('ets/features/RemotePage.ets');
const overviewPageSrc = read('ets/features/OverviewPage.ets');
const securityPageSrc = read('ets/features/SecurityPage.ets');
const dtsSrc = read('cpp/types/libownmeshremote/Index.d.ts');
const stagePy = readFileSync(new URL('../tools/stage-vpn-tablet.py', import.meta.url), 'utf8');

function actions(src, names, deps = {}) {
  const methods = names.map(name => {
    const start = src.search(new RegExp('^  (private )?(async )?' + name + '\\(', 'm'));
    assert.notEqual(start, -1, `missing method ${name}`);
    return src.slice(start, src.indexOf('\n  }', start) + 4);
  });
  const code = stripTypeScriptTypes('class Actions {\n' + methods.join('\n') + '\n}');
  return new Function(...Object.keys(deps), code + '\nreturn new Actions()')(...Object.values(deps));
}

test('only an eligible device sheet polls egress, with uninterrupted signed checks', async t => {
  t.mock.timers.enable({ apis: ['Date'], now: 100000 });
  const signed = Promise.withResolvers();
  const overview = Promise.withResolvers();
  const received = Promise.withResolvers();
  const model = actions(storeSrc, [
    'isSignedInForData', 'onTick', 'refreshAll', 'refreshDevices',
    'runDevicesPoll', 'runOverviewPoll', 'loadDevices',
  ], {
    GATE_SHELL: 'shell', SHEET_DEVICE: 'device', getNativeBridge: () => ({ info: () => ({ linked: true }) }),
    verifyInventoryDetailed: async () => ({ status: 'ok', inventory: {} }),
  });
  let deviceReads = 0, overviewReads = 0, inventoryReads = 0;
  Object.assign(model, {
    signedIn: true, gate: 'shell', route: 'overview', foreground: true, stepUp: null, extensionVpn: null,
    devices: [], polling: new PollingCoordinator(), inventoryEpoch: 0, writeEpoch: 0, trust: {}, appContext: {},
    installInventory() {}, applyVerifiedGrants() {}, refreshAccess: async () => {},
    api: {
      async getDevices() { deviceReads++; return { ok: true, value: { devices: [] } }; },
      async getInventoryRaw() { inventoryReads++; received.resolve(); return signed.promise; },
      async getOverview() { overviewReads++; return overview.promise; },
    },
  });
  for (const [key, intervalMs] of [['overview', 5000], ['devices', 15000]]) {
    model.polling.register({ key, intervalMs, scope: 'foreground', baseBackoffMs: 1000, staleAfterMs: 45000 });
  }
  const refresh = model.refreshAll();
  await received.promise;
  t.mock.timers.tick(1000);
  model.onTick();
  signed.resolve({ ok: true, value: { rawJson: '{}' } });
  overview.resolve({ ok: true, value: {} });
  await refresh;
  assert.equal(model.devicesLoaded, true);
  assert.deepEqual([deviceReads, inventoryReads, overviewReads], [1, 1, 0]);
  assert.deepEqual(model.polling.dueKeys(Date.now()), []);
  model.remote = { sessionState: 'connected' };
  model.cadence = { achievedFps: () => 0 };
  for (const route of ['remote', 'files']) {
    model.route = route;
    for (let step = 0; step < 30; step++) {
      t.mock.timers.tick(1000);
      model.onTick();
      await new Promise(resolve => setImmediate(resolve));
    }
  }
  assert.deepEqual([deviceReads, inventoryReads, overviewReads], [5, 5, 0],
    'no overview traffic in a session, with all four signed checks intact');
  model.route = 'overview';
  model.onTick();
  assert.equal(overviewReads, 0, 'home does not display egress');
  model.sheet = 'device';
  model.deviceDetail = () => ({ status: 'active', kind: 'proxy_only' });
  model.onTick();
  assert.equal(overviewReads, 0);
  model.deviceDetail = () => ({ status: 'active', kind: 'client' });
  model.onTick();
  assert.equal(overviewReads, 1, 'offer egress when the device supports it');
  await new Promise(resolve => setImmediate(resolve));
  model.sheet = 'none';
  t.mock.timers.tick(5000);
  model.onTick();
  assert.equal(overviewReads, 1, 'close the sheet to suspend reads');
});

test('new account and post-write device reads own their slots until they finish', async () => {
  const model = actions(storeSrc, [
    'isSignedInForData', 'resetDeviceWriteState', 'refreshDevices',
    'runDevicesPoll', 'runOverviewPoll', 'loadDevices',
  ]);
  const stale = Promise.withResolvers();
  const current = Promise.withResolvers();
  const latest = Promise.withResolvers();
  const devices = [stale, current, latest];
  const overviews = [stale, current];
  Object.assign(model, {
    signedIn: true, writeEpoch: 0, inventoryEpoch: 0, actionUiEpoch: 0, trust: null,
    writeIntents: { reset() {} }, actionGate: { reset() {} }, ensureTargets() {},
    polling: new PollingCoordinator(),
    api: { getDevices: () => devices.shift().promise, getOverview: () => overviews.shift().promise },
  });
  for (const key of ['devices', 'overview']) {
    model.polling.register({ key, intervalMs: 5000, baseBackoffMs: 1000 });
  }
  const poll = () => {
    assert.equal(model.polling.begin('overview'), true);
    return Promise.all([model.runOverviewPoll(), model.refreshDevices()]);
  };
  const previous = poll();
  model.resetDeviceWriteState();
  const next = poll();
  stale.resolve({ ok: false, problem: { status: 401 } });
  await previous;
  assert.equal(overviews.length, 0, 'previous overview must not block initial read for new account');
  assert.deepEqual(model.polling.dueKeys(Infinity), [], 'late 401 cannot release either slot');
  model.polling.pauseAll();
  const afterWrite = model.refreshDevices();
  model.polling.resumeAll(Date.now());
  current.resolve({ ok: true, value: { devices: [{ id: 'pre-write' }] } });
  await next;
  assert.equal(model.devices, undefined);
  assert.equal(model.polling.view('devices', Date.now()).inFlight, true);
  latest.resolve({ ok: true, value: { devices: [{ id: 'post-write' }] } });
  await afterWrite;
  assert.deepEqual(model.devices, [{ id: 'post-write' }]);
  assert.deepEqual(model.polling.dueKeys(Infinity), ['devices', 'overview']);
});

// Exercise the store and real Fresh scheduler, with only the transports stubbed.
function accessHarness() {
  const model = actions(storeSrc, [
    'isSignedInForData', 'refreshAll', 'navigate', 'ensureTargets', 'refreshAccess', 'loadAccess', 'selfDeviceId',
    'accessSourceDevice', 'accessTargets', 'ensureAccessTarget', 'loadAccessDraft', 'selectAccessTarget',
    'accessDraftGrant', 'accessSetFiles', 'applyAccessDraft', 'accessSave', 'accessSaveInternal',
    'requireStepUp', 'cancelStepUp',
  ], { normalizeGrant, withFiles, StepUpState: class {}, SHEET_NONE: '' });
  const writes = [];
  const rule = { sourceId: 'phone', targetId: 'study', grant: normalizeGrant('control', 'write', true) };
  const matrix = { loaded: true, rules: [rule], policyRevision: 1 };
  Object.assign(model, {
    signedIn: true, route: 'security', refreshSecurity: async () => {}, trust: { deviceId: 'phone' }, remote: { targetId: '' }, files: { targetId: '' },
    stepUpScheduler: new StepUpScheduler(), isFreshNow: () => false, toast: () => {},
    access: { loaded: false, rules: [], policyRevision: 0 }, accessTargetId: '', accessDirty: false,
    devices: [
      { id: 'phone', status: 'active', sourceEligible: true },
      ...['study', 'lab'].map(id => ({ id, status: 'active', online: true, managed: true, targetEligible: true })),
    ],
    refreshDevices: async () => model.ensureTargets(),
    api: {
      getAccess: async () => ({ ok: true, value: matrix }),
      saveAccessRule: async (sourceId, targetId, grant) => {
        writes.push({ sourceId, targetId, grant });
        return { ok: true, value: { ...matrix, rules: writes.slice() } };
      },
    },
  });
  const confirm = () => model.stepUpScheduler.submitStepUp('', '', async () => ({ ok: true, freshUntilMs: 1 }),
    { onFresh() {} }, null);
  return { model, writes, rule, confirm };
}

test('Home skips the permissions editor until Security opens, even during first device read', async () => {
  const { model, rule } = accessHarness();
  model.route = 'overview';
  let reads = 0;
  const original = model.api.getAccess;
  model.api.getAccess = async () => { reads++; return original(); };
  await model.refreshAll();
  assert.equal(reads, 0);
  const devices = Promise.withResolvers();
  model.devicesReading = devices.promise;
  model.navigate('security');
  assert.equal(model.accessLoading, true);
  await model.refreshAccess();
  assert.equal(reads, 0);
  model.devicesLoaded = true;
  model.devicesReading = null;
  devices.resolve(true);
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(reads, 1);
  assert.deepEqual(model.accessDraftGrant(), rule.grant);
  model.navigate('overview');
  model.navigate('security');
  assert.equal(reads, 2);
  model.access = { loaded: true, policyRevision: 2, rules: [] };
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(model.access.policyRevision, 2, 'a late read cannot undo a save');
});

test('Access: devices arrive before rules; editing files preserves the first target’s existing grants', async () => {
  const { model, writes, rule, confirm } = accessHarness();
  await model.refreshAll();
  assert.deepEqual(model.accessDraftGrant(), rule.grant);
  model.accessSetFiles('read');
  await model.refreshAccess();
  await model.accessSave();
  model.devices[1].online = false;
  await model.refreshDevices();
  await confirm();
  assert.deepEqual(writes, [{ ...rule, grant: { ...rule.grant, files: 'read' } }]);
});

test('Access: disabling the selected host during step-up must not send a write to another host', async () => {
  const { model, writes, confirm } = accessHarness();
  await model.refreshAll();
  model.accessSetFiles('read');
  await model.accessSave();
  assert.equal(model.stepUpScheduler.pendingLabel(), 'permissions.save');
  model.devices[1].status = 'disabled';
  await model.refreshDevices();
  await confirm();
  assert.deepEqual(writes, []);
  assert.equal(model.accessTargetId, '');
  await model.refreshDevices();
  assert.equal(model.accessTargetId, '');
  model.selectAccessTarget('lab');
  assert.equal(model.accessTargetId, 'lab');
  assert.equal(model.accessDirty, false);
});

test('Access: the server asks for step-up, then the host loses eligibility before confirmation', async () => {
  const { model, writes, confirm } = accessHarness();
  await model.refreshDevices();
  model.selectAccessTarget('study');
  model.accessSetFiles('read');
  assert.equal(model.accessDirty, false, 'a missing matrix is not a deny-all rule');
  await model.refreshAccess();
  model.isFreshNow = () => true;
  model.api.saveAccessRule = async (_source, target) => {
    writes.push(target);
    return { ok: false, value: null, problem: { status: 403, code: 'fresh_login_required' } };
  };
  model.accessSetFiles('read');
  await model.accessSave();
  assert.equal(model.stepUpScheduler.pendingLabel(), 'permissions.save');
  model.devices[1].targetEligible = false;
  await model.refreshDevices();
  assert.equal(model.stepUp, null);
  await confirm();
  assert.deepEqual(writes, ['study']);
  assert.equal(model.accessTargetId, '');
});

// ---------- Finding #1: transient fetch failure vs explicit rejection vs storage write failure ----------

const vectors = JSON.parse(readFileSync(new URL('../../../contracts/protocol/vectors/inventory.json', import.meta.url))).vectors;
const firstVec = vectors.find(v => v.id === 'initial_issuance');
const refreshVec = vectors.find(v => v.id === 'expiry_only_refresh');
const pairedTrust = {
  schema: 1, instanceId: 'prod-inst/01', deviceId: 'dev_phone_a',
  authorityKeys: firstVec.trust_state.keys.map(k => ({
    kid: k.kid, purpose: k.purpose, publicKey: k.public_key,
    notBefore: k.not_before, notAfter: k.not_after, status: k.status,
  })),
};

function makePayload(vector = firstVec) {
  const p = vector.envelope.payload;
  return {
    state: {
      subject_device_id: pairedTrust.deviceId, keys: p.authority_keys, content_digest: vector.content_digest,
      highest_revision: p.revision, highest_sequence: p.sequence, last_payload_sha256: 'b'.repeat(64),
    },
    targets: p.targets, revision: p.revision, sequence: p.sequence, expires_at: p.expires,
  };
}

function makeDisk(t) {
  const dir = mkdtempSync(join(tmpdir(), 'ownmesh-f1-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const file = join(dir, 'state.json');
  return {
    file,
    read() {
      try { return { status: 'ok', text: readFileSync(file, 'utf8') }; }
      catch (err) { return { status: err.code === 'ENOENT' ? 'missing' : 'error', text: '' }; }
    },
    writeAtomic(content) {
      writeFileSync(file + '.tmp', content, { flush: true });
      renameSync(file + '.tmp', file);
      return true;
    },
  };
}

test('Finding #1 core: verifyInventoryDetailedWithDeps distinguishes storage_error from rejected', async t => {
  const io = makeDisk(t);
  const now = Date.parse(firstVec.envelope.payload.issued_at) + 1000;
  const okNative = async () => ({ ok: true, code: 'ok', payload: JSON.stringify(makePayload(firstVec)) });
  const init = await verifyInventoryDetailedWithDeps(JSON.stringify(firstVec.envelope), pairedTrust, okNative, io, now);
  assert.equal(init.status, 'ok');
  assert.ok(init.inventory !== null);

  // Explicit native rejection -> rejected
  const rej = await verifyInventoryDetailedWithDeps(
    JSON.stringify(refreshVec.envelope), pairedTrust,
    async () => ({ ok: false, code: 'signature_invalid', payload: '' }), io, now,
  );
  assert.equal(rej.status, 'rejected');
  assert.equal(rej.inventory, null);

  // Storage write failure -> storage_error (not rejected)
  io.writeAtomic = () => false;
  const stor = await verifyInventoryDetailedWithDeps(
    JSON.stringify(refreshVec.envelope), pairedTrust,
    async () => ({ ok: true, code: 'ok', payload: JSON.stringify(makePayload(refreshVec)) }), io, now,
  );
  assert.equal(stor.status, 'storage_error');
  assert.equal(stor.inventory, null);
});

function makeLoadDevicesHarness({ signedResult, verifyOutcome }) {
  const events = { endedRemote: 0, clearedDir: 0, problems: [], toasts: [] };
  const model = actions(storeSrc, [
    'verifiedTarget', 'installInventory', 'expireInventory', 'applyVerifiedGrants', 'loadDevices',
    'failedDeviceRead', 'onForeground',
  ], {
    getNativeBridge: () => ({ info: () => ({ linked: true }) }),
    verifyInventoryDetailed: async () => verifyOutcome,
    denyGrant: () => ({ remote: 'deny', files: 'deny', clipboard: false }),
    normalizeGrant: (r, f, c) => ({ remote: r, files: f, clipboard: Boolean(c) }),
  });
  const activeTarget = {
    target_id: 'host_1', name: 'workstation', addresses: ['100.64.0.2'],
    transport: 'exchange', ssh_host_fingerprint: 'SHA256:' + 'A'.repeat(43) + '=',
    grant: { remote: 'control', files: 'write', clipboard: true },
  };
  const existingVerified = {
    targets: [activeTarget], expiresAtMs: Date.now() + 60000, revision: 10, sequence: 5,
  };
  Object.assign(model, {
    inventoryEpoch: 0,
    previewMode: false,
    signedIn: true,
    trust: { deviceId: 'dev_phone' },
    appContext: { filesDir: '/tmp' },
    verified: existingVerified,
    expiryTimer: -1,
    devices: [],
    devicesLoaded: false,
    devicesStale: false,
    devicesFetchedAtMs: 0,
    inventoryRevision: 0,
    devicesRetryAfter: null,
    trustFailureKey: '',
    remote: { targetId: 'host_1', sessionState: 'connected' },
    files: { targetId: 'host_1' },
    isSignedInForData: () => model.signedIn,
    ensureTargets: () => {},
    pruneDesktopPasswords() {},
    endRemoteSession: () => { events.endedRemote++; },
    clearDirectory: () => { events.clearedDir++; },
    handleReadProblem: (p) => { events.problems.push(p); },
    toast: (key, err) => { events.toasts.push([key, err]); },
    api: {
      getDevices: async () => ({
        ok: true,
        value: {
          devices: [{ id: 'host_1', name: 'workstation', access: { remote: 'deny', files: 'deny', clipboard: false } }],
          inventoryRevision: 11,
          inventoryStale: false,
        },
        problem: null,
      }),
      getInventoryRaw: async () => signedResult ?? { ok: true, value: { rawJson: '{}' } },
    },
  });
  return { model, events, existingVerified };
}

test('verified Linux hosts receive signed grants until expiry, unknown transports stay denied', () => {
  const { model, existingVerified } = makeLoadDevicesHarness({});
  const target = existingVerified.targets[0];
  const device = { id: target.target_id };
  target.transport = 'linux-ssh';
  model.applyVerifiedGrants([device]);
  assert.deepEqual(device.access, target.grant);
  target.transport = 'other';
  model.applyVerifiedGrants([device]);
  assert.equal(device.access.remote, 'deny');
  target.transport = 'linux-ssh';
  existingVerified.expiresAtMs = Date.now();
  model.applyVerifiedGrants([device]);
  assert.equal(device.access.files, 'deny');
});

test('expired grants are cleared immediately without reporting a confirmed empty device list', t => {
  t.mock.timers.enable({ apis: ['Date', 'setTimeout'], now: 0 });
  const { model, events } = makeLoadDevicesHarness({});
  model.installInventory(model.verified);
  model.applyVerifiedGrants([{ id: 'host_1' }]);
  assert.equal(model.devices[0].access.remote, 'control');
  t.mock.timers.tick(60000);
  assert.equal(model.devicesStale, true);
  assert.equal(model.verified, null);
  assert.equal(model.devices[0].access.remote, 'deny');
  assert.equal(events.endedRemote, 1);
  assert.equal(events.clearedDir, 1);
});

test('foreground resume enforces expiry even before a suspended timer can run', () => {
  const { model, events } = makeLoadDevicesHarness({});
  model.applyVerifiedGrants([{ id: 'host_1' }]);
  model.verified.expiresAtMs = Date.now() - 1;
  model.refreshFinalVpn = () => {};
  model.backgroundedRemoteTargetId = '';
  model.polling = { resumeAll() { assert.equal(model.verified, null); } };
  model.onForeground();
  assert.equal(model.devices[0].access.files, 'deny');
  assert.equal(events.clearedDir, 1);
  assert.equal(events.endedRemote, 1);
});

test('the inventory and names start together; revocation never waits for the list', async () => {
  const listing = Promise.withResolvers();
  const { model, events } = makeLoadDevicesHarness({
    signedResult: { ok: true, value: { rawJson: '{}' } },
    verifyOutcome: { status: 'ok', inventory: { revision: 11, expiresAtMs: Date.now() + 60000, targets: [] } },
  });
  model.devicesLoaded = true;
  model.applyVerifiedGrants([{ id: 'host_1' }]);
  let reads = 0;
  model.api.getDevices = () => listing.promise;
  const read = model.api.getInventoryRaw;
  model.api.getInventoryRaw = () => { reads++; return read(); };
  const pending = model.loadDevices(true);
  await new Promise(resolve => setImmediate(resolve));
  try {
    assert.equal(reads, 1);
    assert.equal(events.endedRemote, 1);
    assert.equal(events.clearedDir, 1);
    assert.equal(model.devices[0].access.remote, 'deny');
    listing.resolve({ ok: false, problem: { status: 503, code: 'unavailable' } });
    assert.equal(await pending, false);
    assert.equal(model.devicesStale, true);
    assert.equal(model.verified.revision, 11, 'temporary failure of device names cannot block verified renewal');
  } finally { clearTimeout(model.expiryTimer); }
});

test('late grants cannot undo denial, and a slow signature cannot postpone a list 401', async () => {
  for (const status of [401, 403, 410, 503]) {
    const pending = Promise.withResolvers();
    const { model, events } = makeLoadDevicesHarness({
      verifyOutcome: { status: 'ok', inventory: { targets: [], revision: 12, expiresAtMs: Date.now() + 60000 } },
    });
    model.api.getInventoryRaw = () => pending.promise;
    model.api.getDevices = async () => ({ ok: false, problem: { status,
      code: status === 503 ? 'restore_quarantined' : 'forbidden' } });
    model.handleReadProblem = problem => {
      if (problem.status === 401) { model.signedIn = false; model.expireInventory(); }
    };
    const result = model.loadDevices(true);
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(model.verified, null);
    assert.equal(events.clearedDir, 1);
    assert.equal(model.signedIn, status !== 401);
    pending.resolve({ ok: true, value: { rawJson: '{}' } });
    assert.equal(await result, false);
    assert.equal(model.verified, null);
  }
});

test('Finding #1: transient getInventoryRaw failure keeps verified inventory, active sessions and grants until expiry', async () => {
  for (const problem of [
    { status: 0, code: 'network_unreachable', retryAfterS: 0 },
    { status: 429, code: 'rate_limited', retryAfterS: 15 },
    { status: 503, code: 'unavailable', retryAfterS: 0 },
  ]) {
    const { model, events, existingVerified } = makeLoadDevicesHarness({
      signedResult: { ok: false, value: null, problem },
      verifyOutcome: { status: 'rejected', inventory: null, code: 'unused' },
    });
    const ok = await model.loadDevices(true);
    assert.equal(ok, false);
    assert.equal(model.verified, existingVerified, 'must retain current verified inventory');
    assert.equal(events.endedRemote, 0, 'must not tear down active remote session');
    assert.equal(events.clearedDir, 0, 'must not cancel active file transfer');
    assert.equal(model.devices[0].access.remote, 'control', 'must keep unexpired remote grant');
    assert.equal(model.devices[0].access.files, 'write', 'must keep unexpired file grant');
    assert.equal(events.problems.length, 1);
    assert.equal(events.problems[0].code, problem.code);
    if (problem.retryAfterS > 0) {
      assert.equal(model.devicesRetryAfter, problem.retryAfterS);
    }
  }
});

test('Finding #1 & R2-#5: explicit native verification rejection clears inventory, surfaces trust failure, marks stale and keeps backoff', async () => {
  const { model, events } = makeLoadDevicesHarness({
    signedResult: { ok: true, value: { rawJson: '{}', etag: '' }, problem: null },
    verifyOutcome: { status: 'rejected', inventory: null, code: 'rollback' },
  });
  const ok = await model.loadDevices(true);
  assert.equal(ok, false);
  assert.equal(model.verified, null);
  assert.equal(model.devicesStale, true);
  assert.equal(model.trustFailureKey, 'errors.inventoryTrustFailed');
  assert.deepEqual(events.toasts, [['errors.inventoryTrustFailed', true]]);
  assert.equal(events.endedRemote, 1);
  assert.equal(events.clearedDir, 1);
  assert.equal(model.devices[0].access.remote, 'deny');
  assert.equal(model.devices[0].access.files, 'deny');
});

test('Finding #1: state file writeAtomic failure preserves previous verified inventory and surfaces error', async () => {
  const { model, events, existingVerified } = makeLoadDevicesHarness({
    signedResult: { ok: true, value: { rawJson: '{}', etag: '' }, problem: null },
    verifyOutcome: { status: 'storage_error', inventory: null, code: 'storage_write_failed' },
  });
  const ok = await model.loadDevices(true);
  assert.equal(ok, false);
  assert.equal(model.verified, existingVerified);
  assert.equal(events.endedRemote, 0);
  assert.equal(events.clearedDir, 0);
  assert.equal(model.devices[0].access.remote, 'control');
  assert.deepEqual(events.toasts, [['errors.secureStoreFailed', true]]);
});

test('denied or quarantined device and inventory reads revoke both grants without logging out', async () => {
  for (const method of ['getDevices', 'getInventoryRaw']) {
    for (const problem of [{ status: 403, code: 'forbidden' }, { status: 503, code: 'restore_quarantined' }]) {
      const { model, events } = makeLoadDevicesHarness({});
      model.applyVerifiedGrants([{ id: 'host_1' }]);
      model.api[method] = async () => ({ ok: false, value: null, problem });
      assert.equal(await model.loadDevices(true), false);
      assert.equal(model.signedIn, true);
      assert.equal(model.verified, null);
      assert.equal(events.endedRemote, 1);
      assert.equal(events.clearedDir, 1);
      assert.deepEqual(model.devices[0].access, { remote: 'deny', files: 'deny', clipboard: false });
    }
  }
});

// ---------- Finding #3 & file transfer helpers ----------

test('fileTransfer pure helpers: rename suggestions, name validation, saved location, outcomes', () => {
  assert.equal(suggestRename('report.pdf'), 'report (1).pdf');
  assert.equal(suggestRename('report (1).pdf'), 'report (2).pdf');
  assert.equal(suggestRename('archive.tar.gz'), 'archive (1).tar.gz');
  assert.equal(suggestRename('.env'), '.env (1)');
  assert.equal(isValidUploadName('notes.txt'), true);
  assert.equal(isValidUploadName('中文文档.pdf'), true);
  assert.equal(isValidUploadName(''), false);
  assert.equal(isValidUploadName('..'), false);
  assert.equal(isValidUploadName('a/b.txt'), false);
  assert.equal(isValidUploadName('.ownmesh-tmp'), false);
  assert.equal(isValidUploadName('a'.repeat(241)), false);
  const owner = 'current' + 'User';
  assert.deepEqual(
    savedLocation(`file://docs/storage/Users/${owner}/Download/Sub/%E6%B5%8B%E8%AF%95.txt`),
    { folder: 'Download/Sub', name: '测试.txt' },
  );
  assert.equal(transferOutcomeKind('ok'), 'done');
  assert.equal(transferOutcomeKind('cancelled'), 'cancelled');
  assert.equal(transferOutcomeKind('destination_exists'), 'conflict');
  assert.equal(transferOutcomeKind('already_exists'), 'conflict');
  assert.equal(transferOutcomeKind('permission_denied'), 'denied');
  assert.equal(transferOutcomeKind('transport_lost'), 'interrupted');
});

// Run the document adapter itself against real temporary files. Only the
// platform picker, descriptor API and native bridge are replaced here.
function documents(path, bridge, placeholder = true) {
  const uri = pathToFileURL(path).href;
  const pick = async () => [uri];
  const save = async () => {
    // The phone returns an existing zero-byte target for a brand new name.
    if (placeholder && !existsSync(path)) writeFileSync(path, '', { flag: 'wx' });
    return [uri];
  };
  const fs = {
    OpenMode: { READ_ONLY: constants.O_RDONLY, READ_WRITE: constants.O_RDWR, CREATE: constants.O_CREAT, NOFOLLOW: 0 },
    openSync: (uri, mode) => ({ fd: openSync(new URL(uri), mode), name: 'report.txt' }),
    closeSync: file => closeSync(file.fd),
    statSync: fd => fstatSync(fd),
  };
  const deps = {
    fs, savedLocation, suggestRename, isValidUploadName, transferOutcomeKind,
    getNativeBridge: () => ({ files: () => bridge }),
    picker: {
      DocumentSaveOptions: class {}, DocumentSelectOptions: class {}, DocumentSelectMode: { FILE: 0 },
      DocumentViewPicker: class { save = save; select = pick; },
    },
  };
  const directory = read('ets/services/RemoteDirectory.ets');
  const code = directory.slice(directory.indexOf('export interface RemoteEntry')) +
    docSrc.slice(docSrc.indexOf('interface DownloadRequest'));
  return new Function(...Object.keys(deps), stripTypeScriptTypes(code.replaceAll('export ', '')) +
    '\nreturn { downloadDocument, uploadDocument, retryUploadDocument };')(...Object.values(deps));
}

const transferHost = {
  target_id: 'workstation', addresses: ['100.64.0.2'], ssh_host_fingerprint: 'test', grant: { files: 'write' },
};

test('download uses only the saved document, keeping cancelled, changed and replaced files intact', async t => {
  const { file } = makeDisk(t);
  const cancel = () => ({ ok: false, code: 'cancelled' });
  const download = (transfer, placeholder) => documents(file, { downloadToFd: transfer }, placeholder)
    .downloadDocument({}, transferHost, '/', { name: 'report.txt', isDirectory: false }, () => true);
  assert.equal((await download(cancel, false)).outcome, 'failed');
  assert.equal(existsSync(file), false);
  const cancelled = await download(cancel);
  assert.equal(cancelled.outcome, 'cancelled');
  assert.equal(cancelled.cleanupWarning, true);
  assert.equal(readFileSync(file, 'utf8'), '');

  const replaced = await download(() => {
    renameSync(file, file + '.original');
    writeFileSync(file, '');
    return cancel();
  });
  assert.equal(replaced.cleanupWarning, true);
  assert.equal(readFileSync(file, 'utf8'), '');

  const changed = await download(() => {
    writeFileSync(file, 'keep');
    return cancel();
  });
  assert.equal(changed.cleanupWarning, true);
  assert.equal((await download(cancel)).outcome, 'conflict');
  assert.equal(readFileSync(file, 'utf8'), 'keep');
});

test('download, send back and rename a conflicting upload without changing its original contents', async t => {
  const file = makeDisk(t).file + '-中文报告.txt';
  const sent = [];
  const ok = { ok: true, code: 'ok' };
  const doc = documents(file, {
    downloadToFd: (_, fd) => { writeFileSync(fd, '中文报告'); return ok; },
    uploadFromFd(req, fd) {
      const content = Buffer.alloc(fstatSync(fd).size);
      readSync(fd, content, 0, content.length, 0);
      sent.push([JSON.parse(req).dest_name, content.toString()]);
      return sent.length === 1 ? { ok: false, code: 'destination_exists' } : ok;
    },
  });
  const onFd = () => true;
  const result = await doc.downloadDocument({}, transferHost, '/', { name: 'report.txt', isDirectory: false }, onFd);
  assert.equal(result.outcome, 'done');
  assert.equal(result.savedUri, pathToFileURL(file).href);
  const { pending } = await doc.uploadDocument({}, transferHost, '/', onFd);
  renameSync(file, file + '.original');
  writeFileSync(file, 'another document');
  const retry = await doc.retryUploadDocument(pending, pending.suggestedName, onFd);
  assert.equal(retry.outcome, 'done');
  assert.deepEqual(sent, [['report.txt', '中文报告'], ['report (1).txt', '中文报告']]);
});

// ---------- Finding #5 ----------

test('Finding #5: libownmeshremote/Index.d.ts marks OWNMESH_HUKS-only exports optional and stage-vpn-tablet guards them', () => {
  assert.match(dtsSrc, /OWNMESH_HUKS/);
  assert.match(dtsSrc, /export const engineVersion:\s*\(\(\) => string \| null\)\s*\|\s*undefined;/);
  assert.match(dtsSrc, /export const trustVerifyBundleSync:[\s\S]*?\|\s*undefined;/);
  assert.match(stagePy, /native\.engineVersion !== undefined \? native\.engineVersion\(\) : null/);
  assert.match(stagePy, /native\.trustVerifyBundleSync !== undefined \? native\.trustVerifyBundleSync\(/);
});

// ---------- Backlog 1 & 2: recent computers and back-press ordering ----------

test('recent devices list deduplicates and caps cleanly, and back-press unwinds in §3.6 order', () => {
  const saved = new Map();
  const model = actions(storeSrc, ['recordRecentDevice', 'handleBackPress'], {
    MAX_RECENT_DEVICES: 5,
    SHEET_NONE: 'none',
    uiPreferences: { setString: (k, v) => saved.set(k, v) },
    parentRemotePath: () => '/',
  });
  Object.assign(model, {
    recentDeviceIds: [],
    stepUp: null,
    sheet: 'none',
    route: 'remote',
    remote: { controlling: true, sessionState: 'connected' },
    files: { uploadConflictName: '', conflictItemId: '', reselectItemId: '' },
    previewMode: false,
    remotePath: '/',
    remoteListing: false,
    remoteFileBusy: false,
    remoteBackInterceptor: null,
    releaseCalls: 0,
    endCalls: 0,
    navs: [],
    releaseRemoteControl() { this.releaseCalls++; this.remote.controlling = false; },
    endRemoteSession() { this.endCalls++; this.remote.sessionState = 'idle'; },
    navigate(r) { this.navs.push(r); this.route = r; },
  });

  for (const id of ['d1', 'd2', 'd3', 'd4', 'd5', 'd6', 'd3']) {
    model.recordRecentDevice(id);
  }
  assert.deepEqual(model.recentDeviceIds, ['d3', 'd6', 'd5', 'd4', 'd2']);
  assert.equal(saved.get('recent_devices'), 'd3,d6,d5,d4,d2');
  saved.clear();
  model.homeComputerId = 'd6';
  model.recordRecentDevice('d3');
  assert.equal(model.homeComputerId, 'd3');
  assert.equal(saved.size, 0, 'returning to the first computer should not write preferences twice');

  // Back-press order on RemotePage: 1) sheet/keyboard interceptor, 2) release control, 3) end session & exit.
  let interceptorOpen = true;
  model.remoteBackInterceptor = () => {
    if (interceptorOpen) { interceptorOpen = false; return true; }
    return false;
  };
  assert.equal(model.handleBackPress(), true);
  assert.equal(interceptorOpen, false);
  assert.equal(model.releaseCalls, 0);
  assert.equal(model.handleBackPress(), true);
  assert.equal(model.releaseCalls, 1);
  assert.equal(model.endCalls, 0);
  assert.equal(model.handleBackPress(), true);
  assert.equal(model.endCalls, 1);
  assert.deepEqual(model.navs, ['overview']);
  assert.equal(model.handleBackPress(), false);
});

// ---------- Round-2 UI & lifecycle invariants (R2-#2, #6, #7, #10) ----------

test('Remote retry requires a view grant and a recoverable error', () => {
  const page = actions(remotePageSrc, ['canConnect'], { canViewRemote, remoteErrorSpec });
  const remote = { sessionState: 'error', errorCode: 'transport_lost' };
  page.store = { remote };
  page.target = () => ({ access: normalizeGrant('view', 'deny', false) });
  assert.ok(page.canConnect());
  for (const code of ['host_key_mismatch', 'policy_denied', 'engine_not_linked']) {
    remote.errorCode = code;
    assert.equal(page.canConnect(), false, code);
  }
  remote.sessionState = 'idle';
  assert.ok(page.canConnect());
  page.target = () => null;
  assert.equal(page.canConnect(), false);
});

test('RemotePage gives the viewport and IME separate focus and restores window keyboard behavior on exit', () => {
  for (const id of ['remote_viewport', 'remote_ime_input']) {
    assert.ok(remotePageSrc.includes(".id('" + id + "')"));
    assert.ok(remotePageSrc.includes(".requestFocus('" + id + "')"));
  }
  assert.match(remotePageSrc, /handleKeyEvent\([\s\S]*?event\.stopPropagation\(\)/);
  assert.match(remotePageSrc, /aboutToAppear\(\)[\s\S]*?this\.savedAvoidMode = .*getKeyboardAvoidMode\(\);[\s\S]*?setKeyboardAvoidMode\(KeyboardAvoidMode\.RESIZE\)/);
  assert.match(remotePageSrc, /aboutToDisappear\(\)[\s\S]*?setKeyboardAvoidMode\(this\.savedAvoidMode\)/);
});

test('R2-#6 & R2-#10: OverviewPage shows Connect when VPN disconnected and SecurityPage locks targets with Discard when dirty', () => {
  assert.match(overviewPageSrc, /if \(!this\.store\.previewMode && this\.store\.canManageVpn\(\) && !this\.store\.vpnActive\(\)\)/);
  assert.match(overviewPageSrc, /settings\.vpnConnect/);
  assert.match(securityPageSrc, /active: !this\.store\.accessDirty \|\| this\.store\.accessTargetId === target\.id/);
  assert.match(securityPageSrc, /security\.dirtyLockHint/);
  assert.match(securityPageSrc, /security\.discard[\s\S]*?this\.store\.accessResetDraft\(\)/);
});
