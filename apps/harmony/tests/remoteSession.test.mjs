// SPDX-License-Identifier: GPL-3.0-or-later
// Node-hosted tests for the pure RFB session-handle and event-isolation logic
// plus the AppStore/native-bridge guard invariants.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { RemoteSessionTracker, applyRemoteEngineEvent } from '../entry/src/main/ets/core/remoteSession.ts';
import { remoteOpenBlocker, remoteErrorSpec, normalizeRemoteError } from '../entry/src/main/ets/core/remote.ts';

const here = dirname(fileURLToPath(import.meta.url));
const appRoot = join(here, '..');

test('session tracker keeps at most one active handle across five target switches', () => {
  const active = new Set();
  const closed = [];
  const tracker = new RemoteSessionTracker((sessionId) => {
    active.delete(sessionId);
    closed.push(sessionId);
  });
  for (let i = 1; i <= 5; i++) {
    const epoch = tracker.beginAttempt();
    const handle = `h${i}`;
    active.add(handle);
    assert.equal(tracker.adopt(epoch, handle), true);
    assert.equal(tracker.current(), handle);
    assert.ok(active.size <= 1, `active handles after switch ${i}: ${[...active]}`);
  }
  assert.deepEqual([...active], ['h5']);
  assert.deepEqual(closed, ['h1', 'h2', 'h3', 'h4']);
  tracker.invalidate();
  assert.equal(active.size, 0);
  assert.deepEqual(closed, ['h1', 'h2', 'h3', 'h4', 'h5']);
});

test('stale in-flight opens are closed immediately and never exceed one active handle', () => {
  const active = new Set();
  const closed = [];
  const tracker = new RemoteSessionTracker((sessionId) => {
    active.delete(sessionId);
    closed.push(sessionId);
  });
  const attempts = [];
  for (let i = 1; i <= 5; i++) {
    attempts.push({ epoch: tracker.beginAttempt(), handle: `stale-${i}` });
  }
  // Resolve in reverse order; only the latest epoch is adoptable.
  for (const attempt of attempts.reverse()) {
    active.add(attempt.handle);
    const adopted = tracker.adopt(attempt.epoch, attempt.handle);
    assert.ok(active.size <= 1, `active handles during stale resolve: ${[...active]}`);
    if (attempt === attempts[0]) {
      assert.equal(adopted, true);
      assert.equal(tracker.current(), attempt.handle);
    } else {
      assert.equal(adopted, false);
      assert.equal(active.has(attempt.handle), false);
    }
  }
  assert.equal(active.size, 1);
  assert.equal(closed.length, 4);
  assert.equal(tracker.closeIfActive(tracker.current()), true);
  assert.equal(active.size, 0);
});

test('old-session closed/frame/error events never affect the new session', () => {
  const current = { sessionId: 'new-session', sessionState: 'connected', errorCode: '', frameSequence: 7 };
  for (const event of [
    { sessionId: 'old-session', state: 'closed', code: '', sequence: 0, width: 0, height: 0 },
    { sessionId: 'old-session', state: 'frame', code: '', sequence: 99, width: 64, height: 48 },
    { sessionId: 'old-session', state: 'error', code: 'unsupported_encoding', sequence: 0, width: 0, height: 0 },
  ]) {
    const outcome = applyRemoteEngineEvent(current, event);
    assert.equal(outcome.accepted, false);
    assert.equal(outcome.closeHandle, false);
    assert.deepEqual(outcome.state, current);
  }
  const newFrame = applyRemoteEngineEvent(current, {
    sessionId: 'new-session', state: 'frame', code: '', sequence: 8, width: 64, height: 48,
  });
  assert.equal(newFrame.accepted, true);
  assert.equal(newFrame.closeHandle, false);
  assert.equal(newFrame.state.sessionId, 'new-session');
  assert.equal(newFrame.state.frameSequence, 8);
  assert.equal(newFrame.state.sessionState, 'connected');
  const newError = applyRemoteEngineEvent(current, {
    sessionId: 'new-session', state: 'error', code: 'protocol_error', sequence: 0, width: 0, height: 0,
  });
  assert.equal(newError.accepted, true);
  assert.equal(newError.closeHandle, true);
  assert.equal(newError.state.sessionId, '');
  assert.equal(newError.state.sessionState, 'error');
  const lateClosed = applyRemoteEngineEvent(newError.state, {
    sessionId: 'new-session', state: 'closed', code: '', sequence: 0, width: 0, height: 0,
  });
  assert.equal(lateClosed.accepted, false);
  assert.equal(lateClosed.closeHandle, false);
});

test('real-target SSH requires the complete signed host fingerprint', () => {
  const pin = 'SHA256:' + 'A'.repeat(43) + '=';
  assert.equal(remoteOpenBlocker({ transport: 'ssh', ssh_host_fingerprint: pin }), '');
  assert.equal(remoteOpenBlocker({ transport: 'http', ssh_host_fingerprint: pin }), 'not_configured');
  assert.equal(remoteOpenBlocker({ transport: 'ssh', ssh_host_fingerprint: '' }), 'not_configured');
  assert.equal(remoteOpenBlocker({ transport: 'ssh', ssh_host_fingerprint: 'SHA256:abc' }), 'not_configured');
  assert.equal(remoteOpenBlocker({ transport: 'tcp', ssh_host_fingerprint: '' }), 'not_configured');
  assert.equal(remoteOpenBlocker({ transport: 'tcp', ssh_host_fingerprint: 'SHA256:fixture' }), '');
  assert.equal(remoteErrorSpec('not_configured').i18nKey, 'remote.notConfigured');
  assert.equal(normalizeRemoteError('not_configured'), 'not_configured');
});

test('AppStore wires session release, epoch checks, event filtering and not_configured guard', () => {
  const store = readFileSync(join(appRoot, 'entry/src/main/ets/services/AppStore.ets'), 'utf8');
  const bridge = readFileSync(join(appRoot, 'entry/src/main/ets/services/NativeBridge.ets'), 'utf8');
  const page = readFileSync(join(appRoot, 'entry/src/main/ets/features/RemotePage.ets'), 'utf8');
  assert.match(store, /selectRemoteTarget\([\s\S]*?this\.endRemoteSession\(\);/);
  assert.match(store, /this\.remoteSessions\.beginAttempt\(\)/);
  assert.match(store, /this\.remoteSessions\.isCurrent\(epoch\)/);
  assert.match(store, /this\.remoteSessions\.adopt\(epoch, staleSession\)/);
  assert.match(store, /onRemoteEngineState\([\s\S]*?applyRemoteEngineEvent\(/);
  assert.match(store, /outcome\.closeHandle[\s\S]*?this\.remoteSessions\.closeIfActive\(sessionId\)/);
  assert.match(store, /const blocker = remoteOpenBlocker\(request\)/);
  assert.ok(store.indexOf('const blocker = remoteOpenBlocker(request)') <
    store.indexOf('bridge.remote().open(JSON.stringify(request))'));
  assert.match(bridge, /this\.sink\.onState\(sessionId, state, detailJson\)/);
  assert.match(bridge, /onState\(sessionId: string, state: string, detail: string\)/);
  assert.match(page, /XComponent\(\{ type: XComponentType\.SURFACE, controller: this\.surface \}\)/);
});
