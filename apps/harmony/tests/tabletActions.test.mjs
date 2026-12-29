// SPDX-License-Identifier: GPL-3.0-or-later
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { stripTypeScriptTypes } from 'node:module';
import test from 'node:test';
import { InputQueue, BUTTON_LEFT, BUTTON_RIGHT } from '../entry/src/main/ets/core/remoteInput.ts';
import { GestureRecognizer, SCROLL_STEP_VP, MAX_SCROLL_STEPS } from '../entry/src/main/ets/core/remoteGestures.ts';
import { emptyViewport, fitToScreen, fillZoom, viewLayout, followPointer, hasGeometry, resizeViewport, remoteToView, viewToRemote, zoomAt, panBy, touchpadDelta } from '../entry/src/main/ets/core/remoteViewport.ts';
import { remoteOpenBlocker, normalizeRemoteError, remoteErrorSpec } from '../entry/src/main/ets/core/remote.ts';
import { RemoteSessionTracker, applyRemoteEngineEvent } from '../entry/src/main/ets/core/remoteSession.ts';
import { parseProblem, problemMessageKey } from '../entry/src/main/ets/core/problem.ts';
import { nextBackoffDelay } from '../entry/src/main/ets/core/polling.ts';
import { VpnAttempt } from '../entry/src/main/ets/core/vpnAttempt.ts';
import { canRetryFirstProfile, emptyOnboarding, reduceOnboarding } from '../entry/src/main/ets/core/onboardingMachine.ts';
import { StepUpScheduler } from '../entry/src/main/ets/core/stepUpScheduler.ts';
import { buildPairingMessage, verifyPairingChallenge, sanitizePairingLabel } from '../entry/src/main/ets/core/pairing.ts';
import { sha256Hex } from '../entry/src/main/ets/core/sha256.ts';

const read = name => readFileSync(new URL('../entry/src/main/' + name, import.meta.url), 'utf8');
const store = read('ets/services/AppStore.ets');
const remote = read('ets/features/RemotePage.ets');
const files = read('ets/features/FilesPage.ets');
const vpnSource = read('ets/services/VpnController.ets');
const statusHelpers = vpnSource.slice(vpnSource.indexOf('function isFreshRunning('), vpnSource.indexOf('export class ExtensionVpnController'));
const vpnStatus = new Function('VPN_STATUS_STALE_MS', stripTypeScriptTypes(statusHelpers) +
  ';return {isFreshRunning, vpnFailure}')(10000);

// Run the actual methods with in-memory adapters, without importing system kits.
function actions(src, names, deps = {}) {
  const methods = names.map(name => {
    const start = src.search(new RegExp('^  (private )?(async )?' + name + '\\(', 'm'));
    assert.notEqual(start, -1, name);
    return src.slice(start, src.indexOf('\n  }', start) + 4);
  });
  const code = stripTypeScriptTypes('class Actions {\n' + methods.join('\n') + '\n}');
  return new Function(...Object.keys(deps), code + '\nreturn new Actions()')(...Object.values(deps));
}

test('a zoomed desktop only moves at the edge of the visible area', () => {
  const page = actions(remote, ['onPointerMoved'], { followPointer });
  const fit = resizeViewport(emptyViewport(), 800, 450, 1920, 1080);
  const zoomed = zoomAt(fit, 2, 400, 225);
  const pointer = { pointerX: 960, pointerY: 540 };
  page.store = { remote: pointer };
  page.viewport = zoomed;
  page.onPointerMoved();
  assert.equal(page.viewport, zoomed, 'ordinary cursor motion does not invalidate the viewport');
  pointer.pointerX = 1830;
  page.onPointerMoved();
  assert.ok(page.viewport.offsetX < zoomed.offsetX);
  assert.ok(remoteToView(page.viewport, 1830, 540).x < 800);
});

test('Fit and Fill keep the active pointer anchored and reduced motion skips the animation', () => {
  const page = actions(remote, ['isZoomed', 'snapScale', 'toggleScale'], {
    zoomAt, fillZoom, fitToScreen, remoteToView, settle: () => ({}),
  });
  let transitions = 0;
  page.getUIContext = () => ({ animateTo(_settings, apply) { transitions++; apply(); } });
  for (const [w, h] of [[390, 700], [780, 360]]) {
    page.store = { remote: { controlling: true, pointerX: 1200, pointerY: 270 }, reduceMotion: false };
    const fit = resizeViewport(emptyViewport(), w, h, 1920, 1080);
    const anchor = remoteToView(fit, 1200, 270);
    page.viewport = fit;
    page.toggleScale();
    assert.equal(page.viewport.zoom, fillZoom(fit));
    const hit = remoteToView(page.viewport, 1200, 270);
    // Only the cropped axis can pan. The other axis must cover the viewport exactly.
    assert.ok(Math.abs(h > w ? hit.x - anchor.x : hit.y - anchor.y) < 0.001);
    page.store.reduceMotion = true;
    page.toggleScale();
    assert.deepEqual(page.viewport, fit);
  }
  assert.equal(transitions, 2);
});

test('a hardware mouse cannot click the blank touchpad, but can release a drag there', () => {
  const MouseButton = { Left: 1 }, MouseAction = { Press: 1, Release: 2 };
  const page = actions(remote, ['handleMouse', 'mouseBit', 'insideDesktop'], { MouseButton, MouseAction, BUTTON_LEFT, viewToRemote });
  page.mouseButtons = 0;
  page.viewport = resizeViewport(emptyViewport(), 390, 700, 1920, 1080);
  page.frameLayout = viewLayout(page.viewport);
  page.gate = () => ({ pointer: true });
  const out = [];
  page.store = { remotePointerTo: (x, y) => out.push([x, y]), remoteButtons: mask => out.push(mask) };
  const mouse = (action, y) => page.handleMouse({ action, button: MouseButton.Left, x: 195, y });
  mouse(MouseAction.Press, 500);
  mouse(MouseAction.Release, 500);
  assert.deepEqual(out, []);
  mouse(MouseAction.Press, 109.6875);
  mouse(MouseAction.Release, 500);
  assert.deepEqual(out, [[960, 540], BUTTON_LEFT, [960, 1079], 0]);
});

test('local double tap ignores the portrait touchpad and landscape side margins', () => {
  for (const [width, height, outsideX, outsideY] of [[390, 700, 195, 500], [820, 360, 45, 180]]) {
    const page = actions(remote, ['applyGestureActions', 'insideDesktop'], { zoomAt, fitToScreen });
    const v = resizeViewport(emptyViewport(), width, height, 1920, 1080);
    const l = viewLayout(v);
    const scales = [];
    Object.assign(page, { viewport: v, frameLayout: l, isZoomed: () => false, snapScale: z => scales.push(z) });
    const tap = (cx, cy) => page.applyGestureActions([{ kind: 'toggle_zoom', cx, cy }]);
    tap(outsideX, outsideY);
    tap(l.offsetX + l.contentW, l.offsetY);
    assert.equal(scales.length, 0);
    const x = l.offsetX + l.contentW * 0.6, y = l.offsetY + l.contentH / 2;
    tap(x, y);
    assert.equal(scales.length, 1);
    assert.ok(scales[0].zoom > 1);
    assert.ok(Math.abs(viewToRemote(scales[0], x, y).x - viewToRemote(v, x, y).x) < 0.5);
  }
});

function pointerActions(pointer) {
  const model = actions(store, [
    'enqueueSentReleases', 'pumpInput', 'releaseSessionId', 'queueInput', 'trackExpected',
    'remotePointerMove', 'remotePointerTo', 'remoteButtons', 'remoteReleaseButtons', 'remoteClick', 'remoteWheel', 'releaseRemoteControl',
  ], {
    getNativeBridge: () => ({ remote: () => ({ pointer, key: async () => ({ ok: true, payload: '' }) }) }),
    parseJsonObject: raw => raw ? JSON.parse(raw) : null,
    jsonNum: (obj, key, fallback) => obj?.[key] ?? fallback,
  });
  model.remote = {
    sessionId: 'first', controlling: true, noticeKey: '', frameWidth: 1920, frameHeight: 1080,
    modCtrl: false, modAlt: false, modShift: false, pointerX: -1, pointerY: -1,
  };
  model.remoteInputGate = () => ({ pointer: model.remote.controlling, key: model.remote.controlling, reason: model.remote.controlling ? '' : 'not_controlling' });
  model.inputQueue = new InputQueue();
  model.releaseOps = [];
  model.inputPumping = false;
  model.lastInputSessionId = 'first';
  model.sentSessionId = '';
  model.sentButtons = 0;
  model.sentKeys = [];
  model.expectX = -1;
  model.expectY = -1;
  model.pointerEpoch = 0;
  return model;
}

test('tablet uses relative deltas and pairs each click and wheel step with a release', async () => {
  const sent = [];
  const model = pointerActions(async (...args) => { sent.push(args); return { ok: true, payload: '' }; });
  model.remotePointerMove(-4, 7);
  model.remoteClick(BUTTON_LEFT);
  model.remoteWheel(-2);
  await new Promise(r => setTimeout(r, 10));
  assert.deepEqual(sent.map(args => args.slice(1)), [
    [0, -4, 7], [1, 0, 0], [0, 0, 0], [8, 0, 0], [0, 0, 0], [8, 0, 0], [0, 0, 0],
  ]);
  const napi = read('cpp/ownmesh_napi.cpp').split('napi_value RemoteInputOp')[1].replaceAll('\\', '');
  const params = napi.slice(napi.indexOf('std::string paramsJson'), napi.indexOf('int32_t keysym'));
  assert.match(params, /"relative":true.*"dx":[\s\S]*"dy":/);
  assert.doesNotMatch(params, /"x":|"y":/, 'emulator and HUKS must use the same relative input protocol');
});

test('a drag reuses its active sender, preserves fractional travel, and flushes before release', async () => {
  const write = Promise.withResolvers(), sent = [];
  const model = pointerActions(async (_id, mask, dx, dy) => {
    sent.push([mask, dx, dy]);
    await write.promise;
    return { ok: true, payload: '' };
  });
  const pump = model.pumpInput.bind(model);
  let active, starts = 0;
  model.pumpInput = () => { starts++; active = pump(); return active; };
  model.remotePointerMove(0.25, 0.25);
  assert.equal(starts, 0);
  model.remoteButtons(BUTTON_LEFT);
  for (let i = 0; i < 15; i++) model.remotePointerMove(0.25, 0.25);
  assert.equal(starts, 1);
  const inflight = active;
  model.remoteReleaseButtons();
  write.resolve();
  await inflight;
  assert.deepEqual(sent, [[1, 0, 0], [1, 4, 4], [0, 0, 0]]);
});

test('a pending click releases its original handle and drops movements after control changes', async () => {
  const sent = [];
  const pressed = Promise.withResolvers();
  const model = pointerActions(async (...args) => {
    sent.push(args);
    return args[1] ? pressed.promise : { ok: true, payload: '' };
  });
  model.remoteClick(BUTTON_LEFT);
  model.remotePointerMove(1, 1);
  await Promise.resolve();
  model.releaseRemoteControl();
  model.remote.sessionId = 'second';
  pressed.resolve({ ok: true, payload: '' });
  await new Promise(r => setTimeout(r, 10));
  assert.deepEqual(sent, [['first', 1, 0, 0], ['first', 0, 0, 0]]);
});

test('a continuous landscape pinch recovers its original anchor after crossing the letterbox', () => {
  const TouchType = { Down: 0, Move: 1, Up: 2, Cancel: 3 };
  const page = actions(remote, ['handleTouch', 'applyGestureActions'], { TouchType, zoomAt, panBy });
  page.recognizer = new GestureRecognizer();
  page.store = { remote: { sessionState: 'connected', controlling: true } };
  page.clearLongPress = () => {};
  const fit = resizeViewport(emptyViewport(), 2400, 1080, 1920, 1080);
  const target = remoteToView(fit, 1632, 540);
  const touch = (type, span, dx = 0, dy = 0) => {
    const touches = [-1, 1].map(id => ({ id, x: target.x + dx + id * span / 2, y: target.y + dy }));
    page.handleTouch({ type, touches, changedTouches: touches });
  };
  page.viewport = fit;
  touch(TouchType.Down, 200);
  for (let span = 210; span <= 400; span += 10) touch(TouchType.Move, span);
  const point = remoteToView(page.viewport, 1632, 540);
  assert.ok(Math.abs(point.x - target.x) < 0.01, `drift at 2x: ${point.x - target.x}px`);
  assert.deepEqual(page.viewport, zoomAt(fit, 2, target.x, target.y));
  touch(TouchType.Up, 400);

  // Reverse, then move the fingers together at the same distance until
  // the detail can sit under the centroid again without exposing a blank edge.
  touch(TouchType.Down, 400);
  for (let span = 390; span >= 320; span -= 10) touch(TouchType.Move, span);
  touch(TouchType.Move, 320, 100, 25);
  const moved = remoteToView(page.viewport, 1632, 540);
  assert.ok(Math.abs(moved.x - target.x - 100) < 0.01 && Math.abs(moved.y - target.y - 25) < 0.01);
  touch(TouchType.Move, 200);
  assert.deepEqual(page.viewport, fit);
});

test('after a pinch hides the cursor, the first touchpad gesture only restores it inside the visible desktop', async () => {
  const TouchType = { Down: 0, Move: 1 };
  const page = actions(remote, ['applyGestureActions', 'handleScrollHandleTouch', 'relativePointerReady'], {
    BUTTON_LEFT, BUTTON_RIGHT, hasGeometry, zoomAt, remoteToView, viewToRemote, touchpadDelta,
    TouchType, SCROLL_STEP_VP, MAX_SCROLL_STEPS,
  });
  page.recognizer = new GestureRecognizer();
  page.mouseButtons = 0;
  for (const kind of ['click', 'right_click', 'drag_start', 'scroll', 'handle']) {
    const sent = [];
    let x = 1728, y = 540;
    page.store = pointerActions(async (_id, mask, dx, dy) => {
      sent.push([mask, dx, dy]);
      x += dx;
      y += dy;
      return { ok: true, payload: JSON.stringify({ x, y }) };
    });
    page.gate = () => page.store.remoteInputGate();
    page.store.expectX = page.store.remote.pointerX = x;
    page.store.expectY = page.store.remote.pointerY = y;
    page.recognizer.setMode('touchpad');
    page.viewport = resizeViewport(emptyViewport(), 480, 720, 1920, 1080);
    page.applyGestureActions([{ kind: 'zoom', factor: 2, cx: 96, cy: 120 }]);
    assert.equal(remoteToView(page.viewport, 1728, 540).x, 768);
    assert.deepEqual(sent, []);
    const handle = (type, y) => page.handleScrollHandleTouch({ type, touches: [{ y }] });
    const pair = y => [{ id: 1, x: 100, y }, { id: 2, x: 180, y }];
    if (kind === 'handle') {
      handle(TouchType.Down, 10);
      handle(TouchType.Move, 50);
    } else if (kind === 'scroll') {
      page.recognizer.down(pair(10), 0);
      page.applyGestureActions(page.recognizer.move(pair(50), 60));
    } else {
      page.applyGestureActions(kind === 'drag_start' ? [{ kind }, { kind: 'drag_move', dx: 20, dy: 0 }] : [{ kind }]);
    }
    await Promise.resolve();
    if (kind === 'handle') handle(TouchType.Move, 90);
    if (kind === 'scroll') page.applyGestureActions(page.recognizer.move(pair(90), 100));
    assert.deepEqual(sent, [[0, -1056, 0]], kind);
    if (kind === 'drag_start') {
      page.applyGestureActions([{ kind: 'drag_start' }]);
      await Promise.resolve();
      page.applyGestureActions([{ kind: 'zoom', factor: 4, cx: 30, cy: 40 }]);
      page.applyGestureActions([{ kind: 'drag_end' }]); // A release is unconditional.
    } else {
      page.applyGestureActions([{ kind: 'click' }]);
    }
    await Promise.resolve();
    assert.deepEqual(sent.slice(1), [[BUTTON_LEFT, 0, 0], [0, 0, 0]], kind);
  }
});

test('view-only, canceled and two-finger gestures cannot synthesize a primary click', () => {
  const TouchType = { Down: 0, Move: 1, Up: 2, Cancel: 3 };
  const page = actions(remote, ['handleTouch'], { TouchType });
  let clicks = 0;
  page.store = { remote: { sessionState: 'connected', controlling: false } };
  page.recognizer = new GestureRecognizer();
  page.clearLongPress = () => {};
  page.armLongPress = () => {};
  page.applyGestureActions = (list) => {
    for (const a of list) {
      if (a.kind === 'click') clicks++;
    }
  };
  const fire = (type, count, changed = 1) => page.handleTouch({
    type,
    touches: Array.from({ length: count }, (_, i) => ({ id: i, x: 2 + i * 20, y: 3 })),
    changedTouches: Array(changed).fill({ id: 0 }),
  });
  // View-only tap never clicks.
  fire(0, 1); fire(2, 1, 1);
  // Controlling cancel and two-finger tap never synthesize primary left click.
  page.store.remote.controlling = true;
  fire(0, 1); fire(3, 1); fire(2, 1, 1);
  fire(0, 1); fire(0, 2); fire(2, 2, 1); fire(2, 1, 1);
  assert.equal(clicks, 0);
  // Plain single-finger tap while controlling produces one left click.
  fire(0, 1); fire(2, 1, 1);
  assert.equal(clicks, 1);
});

test('stale pairing results cannot start a login for the next network', async () => {
  const key = Promise.withResolvers();
  const model = actions(store, ['signInWithDeviceKey'], { getExistingLoginKey: () => key.promise });
  model.trust = {};
  model.writeEpoch = 1;
  const pending = model.signInWithDeviceKey();
  model.writeEpoch++;
  model.trust = {};
  model.signInError = 'new attempt';
  key.resolve({ ok: true });
  await pending;
  assert.equal(model.signInError, 'new attempt');
  assert.equal(model.signInBusy, true);
});

test('cold start adopts a live VPN without blocking login on an anonymous session read', async () => {
  const noOp = () => {};
  const live = { state: 'overlay_only', generation: 2 };
  const trust = { origin: 'https://admin.example.test', deviceId: 'self' };
  let reads = 0;
  const model = actions(store, ['enterRealMode', 'refreshGate', 'vpnActive', 'retrySessionCheck', 'signInWithDeviceKey'], {
    VPN_RUNTIME_LINKED: true, SHEET_NONE: '', GATE_SIGNIN: 'signin', GATE_SHELL: 'shell',
    getExistingLoginKey: async () => ({ ok: true }), problemMessageKey: code => code,
    emptyOnboarding: noOp, trustService: { loadTrustState: async () => trust },
    RemoteUiState: class {}, FilesUiState: class {}, TransferQueue: class {},
    uiPreferences: { getString: () => 'show' },
  });
  Object.assign(model, {
    appContext: {}, extensionVpn: { snapshot: () => live }, polling: { pauseAll: noOp },
    httpApi: { requestPairingChallenge: async () => ({ ok: false, problem: { code: 'restore_quarantined' } }) },
    sessionMemory: { clear: noOp }, stepUpScheduler: { invalidate: noOp },
    stopOnboardingTimer: noOp, clearCachedProfile: noOp, stopFilesTimer: noOp,
    resetDeviceWriteState: noOp, resetProtectedUi: noOp, clearPendingUpload: noOp,
    cancelRemoteReconnect: noOp, refreshFinalVpn: noOp, tryRestoreSession: async () => { reads++; },
  });
  await model.enterRealMode(false);
  assert.ok(model.vpnActive());
  assert.equal(model.gate, 'signin');
  assert.equal(reads, 0);
  await model.signInWithDeviceKey();
  assert.equal(model.quarantined, true, 'the first paired login still surfaces the quarantine gate');
  assert.equal(model.gate, 'signin');
  await model.retrySessionCheck();
  assert.equal(reads, 1, 'the explicit connectivity check is still available');
});

test('foreground resume and session expiry reuse the verified mesh without fetching or restarting it', async () => {
  const events = [];
  const controller = {
    snapshot: () => ({ state: 'overlay_only', generation: 3 }),
    refreshFinal() { events.push('check heartbeat'); },
    async stop() { assert.fail('session expiry cannot stop the mesh'); },
    async startFinal() { assert.fail('a live tunnel cannot be replaced'); },
  };
  const model = actions(store, [
    'onBackground', 'onForeground', 'canManageVpn', 'vpnActive', 'refreshFinalVpn', 'sessionExpired',
    'refreshGate', 'signInWithDeviceKey',
  ], {
    fetchPortalProfile: () => assert.fail('profile fetch is unnecessary'),
    getExistingLoginKey: async () => ({ ok: true }), signWithLoginKey: async () => ({ ok: true }),
    verifyPairingChallenge: () => ({ ok: true }), SHEET_NONE: 'none', GATE_SHELL: 'shell', GATE_SIGNIN: 'signin',
  });
  Object.assign(model, {
    signedIn: true, trust: {}, route: 'overview', backgroundedRemoteTargetId: '', remote: { sessionState: 'idle' }, vpn: controller.snapshot(),
    vpnController: controller, extensionVpn: controller, sessionMemory: { clear: () => events.push('clear cookie') },
    resetProtectedUi() { this.signedIn = false; }, stepUpScheduler: { invalidate() {} }, toast() {},
    queue: { pauseForBackground: () => 0 }, cancelRemoteReconnect() {}, releaseRemoteControl() {},
    polling: { pauseAll() {}, resumeAll() {} }, resetDeviceWriteState() {}, refreshAll() {},
    api: {
      requestPairingChallenge: async () => { events.push('challenge'); return { ok: true, value: {} }; },
      loginWithPairingKey: async () => { events.push('login'); return { ok: true, value: { authenticated: true } }; },
    },
  });
  model.onBackground();
  model.onForeground();
  assert.equal(model.signedIn, true);
  model.sessionExpired();
  assert.ok(model.vpnActive() && !model.signedIn);
  assert.deepEqual(events, ['check heartbeat', 'clear cookie']);
  await model.signInWithDeviceKey();
  assert.deepEqual(events, ['check heartbeat', 'clear cookie', 'challenge', 'login']);
  assert.ok(model.signedIn && model.vpn.generation === 3);
});

test('paired sign-in reports the step that timed out and never repeats either POST', async () => {
  for (const challengeFailed of [true, false]) {
    const model = actions(store, ['signInWithDeviceKey'], {
      getExistingLoginKey: async () => ({ ok: true }), verifyPairingChallenge: () => ({ ok: true }),
      signWithLoginKey: async () => ({ ok: true }),
    });
    const calls = [];
    const timeout = { ok: false, problem: { detail: 'timeout', code: 'network_unreachable' } };
    Object.assign(model, { trust: {}, api: {
      requestPairingChallenge: async () => { calls.push('challenge'); return challengeFailed ? timeout : { ok: true, value: {} }; },
      loginWithPairingKey: async () => { calls.push('login'); return timeout; },
    } });
    await model.signInWithDeviceKey();
    assert.equal(model.signInError, challengeFailed ? 'auth.challengeTimeout' : 'auth.loginTimeout');
    assert.deepEqual(calls, challengeFailed ? ['challenge'] : ['challenge', 'login']);
    assert.ok(!model.pairingBusy && !model.signedIn && !model.signInBusy);
  }
});

test('restore serializes password and paired login, stale results never enter the shell', async () => {
  const pending = Promise.withResolvers();
  const model = actions(store, ['tryRestoreSession', 'signIn', 'signInWithDeviceKey', 'requestForgetNetwork']);
  model.writeEpoch = 0;
  model.trust = {};
  model.api = { getSession: () => pending.promise };
  model.signInPassword = 'draft';
  const attempt = model.tryRestoreSession();
  await model.signIn();
  await model.signInWithDeviceKey();
  model.requestForgetNetwork();
  model.writeEpoch++;
  pending.resolve({ ok: true, value: { authenticated: true } });
  assert.equal(await attempt, false);
  assert.ok(!model.signedIn);
});

test('canceling an open picker invalidates its late FD and leaves the next transfer untouched', async () => {
  const picker = Promise.withResolvers();
  const model = actions(store, ['transferDocument', 'cancelRemoteFile'], {
    uploadDocument: async (_ctx, _target, _path, onFd) => {
      await picker.promise;
      assert.equal(onFd(9), false);
      return { outcome: 'cancelled', messageKey: 'files.transferCancelled', conflictName: '', pending: null };
    },
    closePendingUpload: () => {},
  });
  Object.assign(model, {
    files: { activeFileName: '', activeDirection: '', noticeKey: '', cleanupWarning: false },
    appContext: {}, verifiedTarget: () => ({ target_id: 't1' }), clearPendingUpload: () => {},
    transferFd: -1, transferEpoch: 0, directoryEpoch: 0, remotePath: '/',
  });
  const transfer = model.transferDocument(null);
  model.cancelRemoteFile();
  assert.equal(model.remoteFileBusy, false);
  model.files.noticeKey = 'next';
  picker.resolve();
  await transfer;
  assert.equal(model.files.noticeKey, 'next');
  assert.equal(model.transferFd, -1);
  assert.ok(files.indexOf('this.store.cancelRemoteFile()') > files.lastIndexOf('.edgeEffect('));
  assert.match(files, /if \(!this\.store\.previewMode && this\.store\.fileTargets\(\)\.length > 0\) [\s\S]*?this\.remotePane\(\)/);
});

test('cancelling a pending directory opens no picker and late data cannot replace the current folder', async () => {
  const pending = Promise.withResolvers(), closed = [];
  const model = actions(store, [
    'cancelRemoteListing', 'listRemoteDirectory', 'closeDirectorySession', 'navigate', 'handleBackPress',
  ], {
    SHEET_NONE: 'none', getNativeBridge: () => ({ files: () => ({ closeDirectory: id => closed.push(id) }) }),
    readRemoteDirectory: () => pending.promise,
  });
  Object.assign(model, {
    route: 'files', sheet: 'none', stepUp: null, signedIn: true, foreground: true,
    files: { targetId: 'study', uploadConflictName: '', conflictItemId: '', reselectItemId: '' },
    remotePath: '/', remoteDirectory: [{ name: 'Album' }], directoryEpoch: 1, directorySessionId: 'a',
    verifiedTarget: () => ({ target_id: 'study' }), fileReadAllowed: () => true,
    cancelRemoteFile: () => assert.fail('a directory must not cancel a transfer'),
  });
  const load = model.listRemoteDirectory('/Album');
  assert.equal(model.remoteListing, true);
  model.cancelRemoteListing();
  assert.deepEqual(closed, ['a']);
  assert.equal(model.route, 'files');
  pending.resolve([{ name: 'late' }]);
  await load;
  assert.deepEqual(model.remoteDirectory, [{ name: 'Album' }]);
  assert.equal(model.remotePath, '/');
  assert.equal(model.remoteListing, false);
  Object.assign(model, { remoteDirectory: [], remoteListing: true, directorySessionId: 'b' });
  assert.ok(model.handleBackPress());
  assert.equal(model.route, 'overview');
  assert.deepEqual(closed, ['a', 'b']);
  assert.equal(model.listingPath, null);
});


test('after cancelling or failing to read the parent, Back exits instead of starting the same read', () => {
  for (const reason of ['cancelled', 'failed']) {
    const model = actions(store, ['handleBackPress', 'cancelRemoteListing', 'closeDirectorySession'], {
      SHEET_NONE: 'none', parentRemotePath: () => '/',
    });
    Object.assign(model, {
      route: 'files', sheet: 'none', stepUp: null, remotePath: '/Album', directorySessionId: '',
      files: { uploadConflictName: '', conflictItemId: '', reselectItemId: '' },
      navigate: route => { model.route = route; },
      listRemoteDirectory: () => assert.fail('Back must not force the failed read again'),
    });
    if (reason === 'failed') model.directoryFailure = { path: '/', key: 'errors.generic' };
    else {
      Object.assign(model, { remoteListing: true, listingPath: '/' });
      model.handleBackPress();
      assert.equal(model.route, 'files');
    }
    assert.equal(model.handleBackPress(), true);
    assert.equal(model.route, 'overview');
  }
});

test('failed subfolder retains its own retry target and never relabels an earlier listing', async () => {
  const paths = [];
  const result = ['handshake_timeout', 'permission_denied', 'ok', 'ssh_dial_failed', 'io_error', 'not_found'];
  const bridge = {
    async openDirectory() { return '9'; }, closeDirectory() {},
    async listRemote(_id, body) {
      const path = JSON.parse(body).path;
      paths.push(path);
      const code = result.shift();
      return { ok: code === 'ok', code, payload: JSON.stringify({ path, entries: [] }) };
    },
  };
  const getNativeBridge = () => ({ files: () => bridge });
  const source = read('ets/services/RemoteDirectory.ets').replace(/^import .*$/gm, '').replaceAll('export ', '');
  const readRemoteDirectory = new Function('getNativeBridge', 'parseJsonObject', 'normalizeRemoteError', 'remoteErrorSpec',
    stripTypeScriptTypes(source) + ';return readRemoteDirectory')(getNativeBridge, JSON.parse, normalizeRemoteError, remoteErrorSpec);
  const model = actions(store, ['listRemoteDirectory', 'closeDirectorySession', 'clearDirectory'], {
    getNativeBridge, readRemoteDirectory,
  });
  Object.assign(model, {
    route: 'files', signedIn: true, foreground: true, directoryEpoch: 0, directorySessionId: '',
    files: { targetId: 'a' }, remotePath: '/docs', remoteDirectory: [{ name: 'Album' }],
    verifiedTarget: () => ({ target_id: 'a', addresses: ['a'], ssh_host_fingerprint: 'key', grant: {files: 'read'} }),
    fileReadAllowed: () => true, cancelRemoteFile() {}, clearPendingUpload() {},
  });
  await model.listRemoteDirectory('/docs/Album');
  assert.equal(model.remotePath, '/docs');
  assert.equal(model.remoteDirectory[0].name, 'Album');
  assert.deepEqual(model.directoryFailure, { path: '/docs/Album', key: 'remote.errConnectTimeout' });
  await model.listRemoteDirectory(model.directoryFailure.path);
  assert.equal(model.directoryFailure.key, 'errors.forbidden');
  await model.listRemoteDirectory(model.directoryFailure.path);
  assert.equal(model.directoryFailure, null);
  assert.equal(model.remotePath, '/docs/Album');
  assert.deepEqual(paths, ['docs/Album', 'docs/Album', 'docs/Album']);
  await model.listRemoteDirectory('/docs');
  assert.equal(model.directoryFailure.key, 'remote.errConnectFailed');
  await model.listRemoteDirectory(model.directoryFailure.path);
  assert.equal(model.directoryFailure.key, 'files.directoryInterrupted');
  await model.listRemoteDirectory(model.directoryFailure.path);
  assert.deepEqual(model.directoryFailure, { path: '/docs', key: 'files.directoryNotFound' });
  assert.equal(model.remotePath, '/docs/Album');
  model.clearDirectory();
  assert.equal(model.directoryFailure, null);
});

test('only the visible, authorized folder keeps a directory handle, never stale opens or listings', async () => {
  const opened = [], closed = [], reads = [];
  const pendingOpen = Promise.withResolvers(), pendingList = Promise.withResolvers();
  const filesBridge = {
    async openDirectory() {
      const id = String(opened.push('open'));
      if (id === '2') await pendingOpen.promise;
      return id;
    },
    closeDirectory: id => closed.push(id),
  };
  const model = actions(store, [
    'listRemoteDirectory', 'closeDirectorySession', 'clearDirectory', 'onBackground', 'onForeground',
    'navigate', 'installInventory', 'verifiedTarget', 'cancelRemoteFile', 'selectFilesTarget',
  ], {
    SHEET_NONE: 'none', getNativeBridge: () => ({ files: () => filesBridge }),
    async readRemoteDirectory(target, path, id) {
      reads.push([target.target_id, path, id]);
      if (id === '3') await pendingList.promise;
      return [{ name: path + id }];
    },
    setTimeout: () => 1, clearTimeout() {},
  });
  const target = id => ({ target_id: id, addresses: [id], ssh_host_fingerprint: id,
    transport: 'linux-ssh', grant: { files: 'read' } });
  const signed = { expiresAtMs: Date.now() + 60000, targets: [target('a'), target('b')] };
  Object.assign(model, {
    route: 'files', signedIn: true, foreground: true, directoryEpoch: 0, directorySessionId: '',
    remote: { sessionState: 'idle' }, files: { targetId: 'a' }, verified: signed,
    fileReadAllowed: () => true, clearPendingUpload() {}, recordRecentDevice() {},
    polling: { pauseAll() {}, resumeAll() {} }, queue: { pauseForBackground: () => 0 },
    backgroundedRemoteTargetId: '', cancelRemoteReconnect() {}, releaseRemoteControl() {},
    refreshFinalVpn() {}, endRemoteSession() {}, pruneDesktopPasswords() {},
  });
  await model.listRemoteDirectory('/');
  await model.listRemoteDirectory('/sub');
  assert.deepEqual(reads, [['a', '/', '1'], ['a', '/sub', '1']]);
  model.onBackground();
  await model.listRemoteDirectory('/hidden');
  assert.deepEqual(closed, ['1']);
  assert.equal(opened.length, 1);
  model.onForeground();
  const old = model.listRemoteDirectory('/next');
  model.onBackground();
  model.onForeground();
  await new Promise(resolve => setImmediate(resolve));
  pendingOpen.resolve();
  await old;
  assert.deepEqual(closed, ['1', '2']);
  assert.deepEqual(reads[2], ['a', '/next', '3']);
  model.selectFilesTarget('b');
  await new Promise(resolve => setImmediate(resolve));
  pendingList.resolve();
  await new Promise(resolve => setImmediate(resolve));
  assert.deepEqual(model.remoteDirectory, [{ name: '/4' }]);
  model.navigate('overview');
  await model.listRemoteDirectory('/hidden');
  assert.deepEqual(closed, ['1', '2', '3', '4']);
  assert.equal(opened.length, 4);
  model.route = 'files';
  await model.listRemoteDirectory('/');
  model.installInventory({ ...signed, targets: [{ ...target('b'), addresses: ['changed'] }] });
  assert.deepEqual(closed, ['1', '2', '3', '4', '5']);
  await model.listRemoteDirectory('/');
  model.installInventory(null);
  assert.deepEqual(closed, ['1', '2', '3', '4', '5', '6']);
  assert.deepEqual(model.remoteDirectory, []);
});

test('a cancel during commit cannot replace completion or a lost confirmation', async () => {
  for (const key of ['files.uploadDone', 'files.transferInterrupted', 'files.transferCancelled']) {
    const commit = Promise.withResolvers(), notices = [];
    const model = actions(store, ['transferDocument', 'cancelRemoteFile'], {
      getNativeBridge: () => ({ files: () => ({ cancelTransfer: () => key === 'files.transferCancelled' }) }),
      uploadDocument: async (_ctx, _target, _path, onFd) => { assert.ok(onFd(7)); return commit.promise; },
      closePendingUpload() {},
    });
    Object.assign(model, {
      files: { targetId: 'current' }, verifiedTarget: id => ({ target_id: id }), appContext: {}, remotePath: '/',
      transferFd: -1, transferEpoch: 0, directoryEpoch: 0, clearPendingUpload() {}, toast: msg => notices.push(msg),
      async listRemoteDirectory() { this.directoryEpoch++; },
    });
    const result = model.transferDocument(null);
    model.cancelRemoteFile();
    assert.equal(model.remoteFileBusy, true);
    assert.deepEqual(notices, key === 'files.transferCancelled' ? [] : ['files.confirmingResult']);
    commit.resolve({ messageKey: key, pending: null });
    await result;
    assert.equal(model.files.noticeKey, key);
    assert.equal(model.remoteFileBusy, false);
  }
});

test('switching cannot discard a transfer result, but explicit revocation detaches it without waiting', async () => {
  const oldTransfer = Promise.withResolvers();
  const cancelled = [];
  const model = actions(store, [
    'transferDocument', 'cancelRemoteFile', 'openFilesForDevice', 'selectFilesTarget', 'clearDirectory', 'closeDirectorySession',
    'listRemoteDirectory',
  ], {
    SHEET_NONE: 'none',
    getNativeBridge: () => ({ files: () => ({ cancelTransfer: fd => cancelled.push(fd), openDirectory: async () => '1' }) }),
    readRemoteDirectory: async target => [{ name: target.target_id + '.txt' }],
    downloadDocument: async (_ctx, _target, _path, _file, onFd) => {
      assert.ok(onFd(9));
      await oldTransfer.promise;
      assert.equal(onFd(-1), false);
      return { outcome: 'cancelled', messageKey: 'files.transferCancelled' };
    },
  });
  Object.assign(model, {
    foreground: true, signedIn: true, directorySessionId: '',
    files: { targetId: 'old' }, appContext: {}, verifiedTarget: id => ({ target_id: id }),
    clearPendingUpload() {}, recordRecentDevice() {}, fileReadAllowed: () => true,
    transferFd: -1, transferEpoch: 0, directoryEpoch: 0, remotePath: '/',
  });
  const notices = [];
  model.toast = key => notices.push(key);
  const download = model.transferDocument({ name: 'old.txt' });
  model.openFilesForDevice('new');
  assert.deepEqual(notices, ['files.transferInProgress']);
  assert.equal(model.files.targetId, 'old');
  assert.equal(model.remoteFileBusy, true);
  assert.deepEqual(cancelled, []);
  model.selectFilesTarget(''); // The grant was revoked. Detach immediately.
  model.openFilesForDevice('new');
  await new Promise(resolve => setImmediate(resolve));
  assert.deepEqual(cancelled, [9]);
  assert.equal(model.remoteFileBusy, false);
  assert.deepEqual(model.remoteDirectory, [{ name: 'new.txt' }]);
  oldTransfer.resolve();
  await download;
  assert.equal(model.files.noticeKey, '');
  assert.deepEqual(model.remoteDirectory, [{ name: 'new.txt' }]);
});

test('cancelling during a reconnect refresh does not reopen the same desktop', async () => {
  const refresh = Promise.withResolvers();
  const opened = [];
  const model = actions(store, [
    'runRemoteAutoReconnect', 'endRemoteSession', 'cancelRemoteReconnect', 'resetPointerTracking',
  ], { canViewRemote: () => true });
  Object.assign(model, {
    route: 'remote', foreground: true, isSignedInForData: () => true,
    remote: { targetId: 'study', reconnecting: true, sessionState: 'error' },
    remoteSessions: new RemoteSessionTracker(() => {}), remoteReconnectTimer: -1,
    remoteTarget: () => ({ id: 'study', access: {} }), releaseRemoteControl() {},
    devicesReading: refresh.promise, refreshDevices: () => assert.fail('must join existing poll'),
    connectRemote: async auto => opened.push(auto),
  });
  const pending = model.runRemoteAutoReconnect('study');
  model.endRemoteSession(); // Cancel leaves the same computer selected on the remote page.
  refresh.resolve();
  await pending;
  assert.deepEqual(opened, []);
  assert.equal(model.remote.resumeControlNotice, false);
  model.remote.reconnecting = true;
  const poll = Promise.withResolvers();
  const afterWrite = Promise.withResolvers();
  model.devicesReading = poll.promise;
  const retry = model.runRemoteAutoReconnect('study');
  model.devicesReading = afterWrite.promise;
  poll.resolve(false);
  await new Promise(resolve => setImmediate(resolve));
  assert.deepEqual(opened, [], 'a superseded poll cannot authorize reconnect');
  model.devicesReading = null;
  afterWrite.resolve(true);
  await retry;
  assert.deepEqual(opened, [true]);
});

test('revocation stops the current task without silently opening another authorized computer', () => {
  for (const route of ['files', 'remote']) {
    const selected = [], listed = [], closed = [], notices = [];
    const model = actions(store, [
      'ensureTargets', 'ensureFilesTarget', 'ensureRemoteTarget', 'filesTarget', 'remoteTarget',
      'fileTargets', 'remoteTargets', 'selectRemoteTarget', 'selectFilesTarget', 'navigate',
      'clearDirectory', 'closeDirectorySession', 'clearPendingUpload', 'cancelRemoteFile', 'openFilesForDevice',
      'endRemoteSession', 'cancelRemoteReconnect', 'resetPointerTracking',
    ], {
      SHEET_NONE: 'none', canViewRemote: a => a.remote !== 'deny', canReadFiles: a => a.files !== 'deny',
      closePendingUpload: item => { if (item) closed.push(item.handle); },
    });
    const sessions = new RemoteSessionTracker(id => closed.push(id));
    sessions.adopt(sessions.beginAttempt(), 'old-session');
    const available = { id: 'other', status: 'active', access: { remote: 'view', files: 'write' } };
    Object.assign(model, {
      route, directorySessionId: '', previewMode: false, devices: [available], recentDeviceIds: ['study'],
      remote: { targetId: 'study' }, remoteSessions: sessions, remoteReconnectTimer: -1,
      files: { targetId: 'study', uploadConflictName: 'report.pdf' },
      pendingUpload: { handle: 'old-fd' }, remoteDirectory: [{ name: 'old.txt' }], directoryEpoch: 0,
      recordRecentDevice: id => selected.push(id), ensureAccessTarget() {}, releaseRemoteControl() {},
      toast: key => notices.push(key),
      listRemoteDirectory() { this.remoteListing = true; listed.push(this.files.targetId); },
    });
    model.ensureTargets();
    model.ensureTargets(); // A later poll cannot implicitly resume work on the remaining computer.
    assert.deepEqual(listed, []);
    assert.deepEqual(selected, []);
    assert.equal(model.route, 'overview');
    assert.deepEqual(notices, [route === 'files' ? 'files.permissionDenied' : 'remote.grantDenied']);
    assert.deepEqual(closed.sort(), ['old-fd', 'old-session']);
    assert.deepEqual(model.remoteDirectory, []);
    assert.equal(model.files.uploadConflictName, '');
    if (route === 'files') model.openFilesForDevice('other');
    else model.navigate('files'); // First entry still selects an available target.
    assert.deepEqual(listed, ['other']);
  }
});

test('a confirmed change interrupts the active task once and keeps the enrolled identity for manual retry', () => {
  const stopped = [], identity = {};
  const vpn = { state: 'connected', generation: 4, updatedAtMs: 0 };
  const source = read('ets/services/VpnController.ets').split('export class ExtensionVpnController')[1];
  const controller = actions(source, ['refreshFinal', 'updateSnap', 'snapshot'], {
    ...vpnStatus,
    readVpnStatus: () => ({ generation: 4, state: 'failed', phase: 'final', addresses: [], failure: 'vpn_network_changed', updatedAtMs: Date.now() }),
    isVpnLeaseHeld: () => false,
  });
  Object.assign(controller, { ownedGeneration: 4, snap: vpn });
  const model = actions(store, [
    'onTick', 'vpnActive', 'canManageVpn', 'refreshFinalVpn', 'resetProtectedUi', 'installInventory', 'refreshGate',
  ], {
    VPN_HEARTBEAT_INTERVAL_MS: 3000, GATE_SHELL: 'shell', GATE_SIGNIN: 'signin', SHEET_NONE: 'none',
    emptySession: () => ({}), RemoteUiState: class {}, FilesUiState: class {}, uiPreferences: { getString() {} },
  });
  Object.assign(model, {
    trust: identity, vpn, vpnController: controller, extensionVpn: controller, vpnCheckedAtMs: 0,
    foreground: true, signedIn: true, stepUp: null, gate: 'shell', route: 'remote',
    stepUpScheduler: { invalidate() {} }, remote: {}, files: {}, expiryTimer: -1,
    polling: { dueKeys: () => [], pauseAll() {} }, verifiedTarget: () => null,
    resetDeviceWriteState() {}, cancelRemoteReconnect() {}, clearPendingUpload() {},
    endRemoteSession: () => stopped.push('remote'), clearDirectory: () => stopped.push('files'),
  });
  model.onTick();
  model.onTick();
  assert.deepEqual(stopped, ['remote', 'files']);
  assert.equal(model.trust, identity);
  assert.equal(model.gate, 'signin');
  assert.equal(model.vpnActive(), false);
  assert.equal(model.canManageVpn(), true);
  assert.equal(model.signInError, 'settings.vpnNetworkChanged');
  // One more status check can recover the UI after a missed heartbeat. A
  // fresh extension alone must never restore access or bring back the task.
  controller.refreshFinal = () => { controller.snap = vpn; };
  model.vpnCheckedAtMs -= 3000;
  model.onTick();
  assert.ok(model.vpnActive());
  assert.equal(model.signInError, '');
  assert.equal(model.signedIn, false);
  assert.equal(model.gate, 'signin');
  assert.deepEqual(stopped, ['remote', 'files']);
});

test('an occupied lease cannot extend an old heartbeat, and replacement never restores the current task', () => {
  let now = 1000;
  let status = { phase: 'final', state: 'running', generation: 4, updatedAtMs: now, addresses: ['100.64.0.3'] };
  const src = read('ets/services/VpnController.ets').split('export class ExtensionVpnController')[1];
  const controller = actions(src, ['refreshFinal', 'updateSnap', 'snapshot'], {
    ...vpnStatus,
    readVpnStatus: () => status, isVpnLeaseHeld: () => true, Date: { now: () => now },
    VPN_STATUS_STALE_MS: 10000, isFreshRunning: s => now - s.updatedAtMs <= 10000,
  });
  controller.refreshFinal();
  let cleared = 0;
  const model = actions(store, ['vpnActive', 'refreshFinalVpn'], { SHEET_NONE: '' });
  Object.assign(model, { extensionVpn: controller, vpn: controller.snapshot(), canManageVpn: () => true,
    resetProtectedUi() { cleared++; this.signedIn = false; }, refreshGate() {}, signedIn: true, route: 'remote' });
  status = null;
  now += 3000;
  model.refreshFinalVpn();
  assert.equal(cleared, 0);
  now += 8000;
  model.refreshFinalVpn();
  assert.equal(model.vpnActive(), false);
  assert.equal(model.signInError, 'settings.vpnStatusUnknown');
  assert.equal(cleared, 1);
  status = { phase: 'final', state: 'running', generation: 4, updatedAtMs: now, addresses: ['100.64.0.3'] };
  model.refreshFinalVpn();
  assert.ok(model.vpnActive() && !model.signedIn && !model.signInError);
  model.signedIn = true;
  status.generation++;
  model.refreshFinalVpn();
  assert.ok(model.vpnActive() && !model.signedIn);
  assert.equal(cleared, 2, 'new tunnel, old grants and entries must be dropped');
});

test('reconnecting reports the failing stage and rolls back only the started tunnel', async () => {
  const controller = {
    snapshot: () => ({ state: 'stopped' }), setPendingSource() {},
    startFinal: async () => ({ ok: false, code: 'vpn_kernel_failed' }),
    stop: async () => { stops++; return { ok: true }; },
  };
  let stops = 0, reachable = false;
  const model = actions(store, ['toggleVpn', 'tryRestoreSession', 'vpnActive', 'canManageVpn', 'vpnSessionPending'], {
    VpnAttempt,
    trustService: { loadSubscriptionToken: async () => 'fixture', loadConfirmedProfile: async () => null, saveConfirmedProfile: async () => true }, finalProfileBinding: () => 'fixture',
    fetchPortalProfile: async () => ({ ok: reachable, code: 'network_unreachable', status: 0 }),
    prepareMobileProfile: () => ({ ok: true, phase: 'final' }), sha256Hex: () => '', problemMessageKey,
  });
  Object.assign(model, {
    trust: { portalOrigin: 'test', subscriptionUrl: 'test/sub/fixture' },
    extensionVpn: controller, vpnController: controller, vpn: controller.snapshot(), appContext: {}, writeEpoch: 1,
    api: { getSession: async () => ({ ok: false, problem: { status: 0, code: 'network_unreachable' } }) },
  });
  await model.toggleVpn();
  assert.equal(model.signInError, 'settings.vpnProfileFetchFailed');
  reachable = true;
  await model.toggleVpn();
  assert.equal(model.signInError, 'onboarding.vpnFailedBody');
  assert.equal(stops, 0);
  controller.startFinal = async () => ({ ok: true });
  await model.toggleVpn();
  assert.equal(model.signInError, 'settings.vpnSessionFailed');
  model.api.getSession = async () => ({ ok: false, problem: { status: 429, code: 'rate_limited' } });
  await model.toggleVpn();
  assert.equal(model.signInError, 'errors.rateLimited');
  model.api.getSession = async () => ({ ok: true, value: { authenticated: false } });
  await model.toggleVpn();
  assert.equal(model.signInError, '');
  assert.equal(stops, 2);
});

// Exercise the real confirmation, challenge, request serialization and fixed-alias
// update. Only the HUKS driver and the responses from the service are simulated.
const models = read('ets/services/Models.ets');
const bindingSource = models.slice(models.indexOf('function pairingBinding'), models.indexOf('export function parseSessions'));
const {pairingBinding, parseTrustedKeys} = new Function('parseTimeMs',
  stripTypeScriptTypes((read('ets/services/Json.ets') + '\n' + bindingSource).replaceAll('export ','')) +
  ';return {pairingBinding,parseTrustedKeys}')(Date.parse);

function pairingTrial(remaining, recovery) {
  const keys = { login: 'L'.repeat(87), ssh: 'S'.repeat(87) };
  const calls = [], generated = [];
  const driver = {
    hasKeyItem: async name => !!keys[name],
    exportKeyItem: async name => ({ outData: keys[name] }),
    generateKeyItem: async (name, overwrite) => {
      if (keys[name] && !overwrite) throw Error('key in use');
      generated.push(name);
      keys[name] = name.toLowerCase().slice(0,1).repeat(87);
    },
  };
  const source = read('ets/services/HuksPairing.ets');
  const methods = source.slice(source.indexOf('async function keyExists'), source.indexOf('export async function getExistingLoginKey'));
  const huks = new Function('huks', 'pairingPointDigest', `const PAIRING_KEY_ALIAS='login', SSH_KEY_ALIAS='ssh';
    const storageProps=()=>[], keyGenOptions=v=>v, parseP256PublicKeyPointB64Url=v=>v;
    ${stripTypeScriptTypes(methods.replaceAll('export async','async'))}
    return { ensurePairingKeys, readPairingDigests, renewRevokedKey }`)(driver, sha256Hex);
  const api = actions(read('ets/services/ApiClient.ets').split('export class HttpControlApi')[1], ['registerPairingKey'], {newBody: () => ({})});
  const model = actions(store, ['registerDeviceKeyRequest', 'confirmProceed', 'registerDeviceKeyInternal',
    'readTrustedKeys', 'deviceWriteScope', 'isFreshNow', 'requireStepUp', 'cancelStepUp'], {
    ...huks, pairingBinding, verifyPairingChallenge, sanitizePairingLabel, problemMessageKey, sha256Hex,
    signWithLoginKey: async () => ({ok:true, signature:'fixture'}), SHEET_NONE: '', StepUpState: class {},
  });
  const rows = remaining ? [{id:'k1', deviceId:'self', kind:remaining}] : [];
  const origin = 'https://test.invalid', nonce = 'A'.repeat(43);
  Object.assign(model, {
    trustedKeys:rows, trust:{ origin, deviceId:'self', deviceName:'demo' }, signedIn:true, api,
    trustedRead:0, keyBinding:pairingBinding(rows,'self',null),
    sessionMemory:{origin,deviceId:'self'}, session:{deviceId:'self', fresh:true, freshUntilMs:Date.now()+30000},
    stepUpScheduler:new StepUpScheduler(), pendingLoginRenewal:'', writeEpoch:1, actionUiEpoch:1,
    openConfirm(actionId, title, body, button, targetId) { this.confirm={actionId,targetId}; },
    async refreshSecurity() {}, toast() {}, async forgetRemotePassword(all) { assert.equal(all, true); },
  });
  Object.assign(api, {
    getTrustedDevices: async () => ({ok:true,value:{keys:rows,limit:5}}),
    requestPairingChallenge: async (purpose, ssh) =>
      ({ok:true,value:{nonce,message:buildPairingMessage(origin,purpose,'self',nonce,ssh),expiresAt:''}}),
    async call(_method,_path,body) {
      calls.push(body);
      if (calls.length===1) return {ok:true,status:409,problem:parseProblem(409,JSON.stringify({status:409,code:'duplicate_key',recovery}))};
      return {ok:true,status:201,problem:null};
    },
    handle: r => r.problem ? {ok:false,problem:r.problem,value:null} : {ok:true,value:{id:'k1'},problem:null},
  });
  const confirm = async () => {model.registerDeviceKeyRequest();await model.confirmProceed();};
  return {model,api,keys,calls,generated,confirm,driver};
}

const browser = {id:'browser', device_id:'self', device:'demo', kind:'admin_login', public_point_sha256:sha256Hex('browser')};
const appLogin = {...browser, id:'app', public_point_sha256:sha256Hex('L'.repeat(87))};
const appSsh = {...browser, id:'ssh', kind:'ssh_access', public_point_sha256:sha256Hex('S'.repeat(87))};
function trustedRows(t, ...keys) {
  t.api.getTrustedDevices = async () => ({ok:true, value:parseTrustedKeys({keys,limit:5})});
}

test('browser login on the same device does not consume the first HUKS pairing', async () => {
  const t = pairingTrial('', '');
  delete t.keys.login;
  delete t.keys.ssh;
  trustedRows(t, browser);
  await t.model.readTrustedKeys();
  assert.deepEqual(t.model.keyBinding, {missing:'both', loginId:'', sshId:''});
  assert.deepEqual(t.generated, []);
  t.api.call = async (_method, _path, body) => { t.calls.push(body); return {ok:true,status:201,problem:null}; };
  await t.confirm();
  assert.deepEqual(t.generated, ['login','ssh']);
  assert.equal(t.calls.length, 1);
  assert.equal(t.calls[0].public, t.keys.login);
  assert.equal(t.calls[0].sshPublic, t.keys.ssh);
});

test('binding finds the exact app login and renews only that login after external revocation', async () => {
  const t = pairingTrial('', 'renew-login-key');
  trustedRows(t, browser, appLogin, appSsh);
  await t.model.readTrustedKeys();
  assert.deepEqual(t.model.keyBinding, {missing:'',loginId:'app',sshId:'ssh'});
  trustedRows(t, browser, appSsh);
  await t.model.readTrustedKeys();
  assert.deepEqual(t.model.keyBinding, {missing:'admin_login',loginId:'',sshId:'ssh'});
  assert.deepEqual(t.generated, []);
  await t.confirm();
  assert.deepEqual(t.generated, ['login']);
  assert.equal(t.calls.length, 2);
  assert.equal(t.calls[0].sshPublic, t.keys.ssh);
  assert.equal('sshPublic' in t.calls[1], false);
});

test('binding fails closed for conflicting rows and rechecks after confirmation without touching aliases', async () => {
  for (const rows of [[appLogin, {...appSsh,public_point_sha256:sha256Hex('other')}],
    [appLogin, {...appSsh,device_id:'other'}], [appLogin, {...browser,id:'app'}],
    [appLogin, {...appLogin,id:'duplicate'}], [appLogin, {...appSsh,public_point_sha256:undefined}],
    [{...browser,public_point_sha256:null}], [{...browser,public_point_sha256:'A'.repeat(64)}]]) {
    const t = pairingTrial('', 'renew-login-key');
    trustedRows(t, browser, appSsh);
    await t.model.readTrustedKeys();
    trustedRows(t,...rows);
    await t.confirm();
    assert.equal(t.model.keyBinding, null);
    assert.equal(t.calls.length, 0);
    assert.deepEqual(t.generated, []);
  }
  const t = pairingTrial('', '');
  trustedRows(t, browser);
  t.driver.hasKeyItem = async () => { throw Error('unavailable'); };
  await t.model.readTrustedKeys();
  t.model.registerDeviceKeyRequest();
  assert.equal(t.model.keyBinding, null);
  assert.equal(t.model.confirm, undefined);
  assert.deepEqual(t.generated, []);
});

test('partial pairing submits just the missing key with a fresh proof and keeps the other alias', async () => {
  for (const [left,hint,changed] of [['admin_login','renew-ssh-key','ssh'], ['ssh_access','renew-login-key','login'],
    ['ssh_access','register-login-only','']]) {
    const {confirm,calls,generated,keys,model} = pairingTrial(left,hint);
    await confirm();
    assert.equal(model.pairingNotice,'devices.actionDone');
    assert.equal(calls.length,2);
    assert.deepEqual(generated,changed ? [changed] : []);
    assert.equal(calls[1].public,keys.login);
    if (left==='admin_login') assert.equal(calls[1].sshPublic,keys.ssh);
    else assert.equal('sshPublic' in calls[1],false);
  }
});

test('pairing repair skips cancellation, stale responses, missing rows and unproven conflicts', async () => {
  const cancelled = pairingTrial('admin_login','renew-ssh-key');
  cancelled.model.session.fresh=false;
  await cancelled.confirm();
  cancelled.model.cancelStepUp();
  assert.equal(cancelled.model.stepUpScheduler.hasPending(),false);
  assert.equal(cancelled.calls.length,0);
  for (const condition of ['failed-read','empty','other-device','old-server','other-kind','stale','expired','unrelated-http','changed-alias','missing-login']) {
    const t=pairingTrial('admin_login', condition==='old-server'?'':condition==='other-kind'?'renew-login-key':'renew-ssh-key');
    if (condition==='failed-read') t.api.getTrustedDevices=async()=>({ok:false,value:null,problem:null});
    if (condition==='missing-login') delete t.keys.login;
    if (condition==='empty') t.api.getTrustedDevices=async()=>({ok:true,value:{keys:[]}});
    if (condition==='other-device') t.api.getTrustedDevices=async()=>({ok:true,value:{keys:[{id:'k2',kind:'admin_login',deviceId:'other'}]}});
    const call=t.api.call;
    t.api.call=async (...args)=>{
      const reply=await call(...args);
      if (condition==='stale') t.model.writeEpoch++;
      if (condition==='expired') t.model.session.freshUntilMs=Date.now()-1;
      if (condition==='unrelated-http') reply.status=500;
      if (condition==='changed-alias') t.keys.ssh='Q'.repeat(87);
      return reply;
    };
    await t.confirm();
    assert.deepEqual(t.generated,[],condition);
    assert.ok(t.calls.length<=1,condition);
    if (condition==='old-server') assert.equal(t.model.pairingError,'security.checkPairingService');
  }
});

test('a lost reply after SSH repair never regenerates the now-active key', async () => {
  const t=pairingTrial('admin_login','renew-ssh-key');
  const call=t.api.call;
  t.api.call=async (...args)=>{
    const reply=await call(...args);
    if (t.calls.length===1) return reply;
    const keys=[...t.model.trustedKeys,{id:'new-ssh',kind:'ssh_access',deviceId:'self'}];
    t.api.getTrustedDevices=async()=>({ok:true,value:{keys,limit:5}});
    return {ok:false,status:0,problem:parseProblem(0,'')};
  };
  await t.confirm();
  assert.deepEqual(t.generated,['ssh']);
  await t.confirm();
  assert.equal(t.model.trustedKeys.length,2);
  assert.equal(t.calls.length,2);
  assert.deepEqual(t.generated,['ssh']);
});

test('pairing repair after both revocations resumes only the remaining alias on explicit retry', async () => {
  const t=pairingTrial('','renew-both-keys');
  const generate=t.driver.generateKeyItem;
  t.driver.generateKeyItem=async (key,replace)=>{
    if (key==='login') throw Error('interrupted');
    await generate(key,replace);
  };
  await t.confirm();
  assert.deepEqual(t.generated,['ssh']);
  assert.equal(t.calls.length,1);
  t.driver.generateKeyItem=generate;
  await t.confirm();
  assert.deepEqual(t.generated,['ssh','login']);
  assert.equal(t.calls.length,2);
  assert.equal(t.calls[1].sshPublic,t.keys.ssh);
  assert.equal(t.calls[1].public,t.keys.login);
});

function pendingVpn(storage = {}, portal = async () => ({ ok: true, rawJson: 'online', etag: '' })) {
  const controller = {
    state: { state: 'stopped', generation: 3 }, snapshot() { return this.state; }, setPendingSource() {},
    async startFinal() { this.state = { state: 'overlay_only', generation: 4 }; return { ok: true }; },
    isFinalRunning: generation => generation === 4,
  };
  const model = actions(store, ['toggleVpn', 'checkRunningProfile', 'cancelVpnStart', 'retrySessionCheck', 'tryRestoreSession', 'vpnActive', 'canManageVpn', 'vpnSessionPending'], {
    VpnAttempt, nextBackoffDelay,
    trustService: { loadSubscriptionToken: async () => 'fixture', loadConfirmedProfile: async () => null, saveConfirmedProfile: async () => true, ...storage }, finalProfileBinding: () => 'fixture',
    fetchPortalProfile: portal, prepareMobileProfile: raw => ({ ok: raw !== 'invalid', phase: 'final', egressAvailable: raw !== 'mesh', refreshIntervalMs: 3600000, kernelJson: raw }),
    sha256Hex: () => '',
  });
  Object.assign(model, {
    trust: { portalOrigin: 'test', subscriptionUrl: 'test/sub/fixture' },
    extensionVpn: controller, vpnController: controller, vpn: controller.snapshot(), appContext: {}, writeEpoch: 1,
    foreground: true, profileFailures: 0, toast() {}, sessionMemory: { clear() {}, hasCookie: () => true }, resetProtectedUi() {}, refreshGate() {}, refreshFinalVpn() {},
  });
  return { model, controller };
}

test('confirmed final starts mesh and exit locally, even if the portal cannot reply', async () => {
  for (const exit of [false, true]) {
    const record = { rawJson: 'both', etag: 'tag', checkedAtMs: Date.now() };
    let requests = 0, saved = 0;
    const { model, controller } = pendingVpn({
      loadConfirmedProfile: async () => record,
      saveConfirmedProfile: async () => { saved++; },
    }, async () => { requests++; return { ok: false, code: 'timeout' }; });
    model.sessionMemory.hasCookie = () => false;
    model.api = { getSession: async () => ({ ok: true, value: { authenticated: false } }) };
    const start = controller.startFinal.bind(controller);
    controller.startFinal = (kernel, useExit) => {
      assert.equal(kernel, 'both');
      assert.equal(useExit, exit);
      return start();
    };
    await model.toggleVpn(exit);
    assert.equal(requests, 0);
    assert.equal(saved, 0, 'a local start cannot renew its own server check');
    assert.ok(model.vpnActive());
  }
});

test('a network profile is confirmed only after the owner starts, never on failed start or denial', async () => {
  for (const scenario of ['success', 'failed', 'disabled', 'missing-exit']) {
    const events = [];
    const { model, controller } = pendingVpn({
      loadConfirmedProfile: async () => scenario === 'missing-exit' ? { rawJson: 'mesh', etag: 'mesh-tag', checkedAtMs: Date.now() } : null,
      saveConfirmedProfile: async (_, value) => { events.push('save:' + value.rawJson); return true; },
      clearConfirmedProfile: async () => { events.push('purge'); return true; },
    }, async (_, bootstrap) => {
      assert.equal(bootstrap, '');
      events.push('fetch');
      if (scenario === 'disabled') return { ok: false, code: 'device_disabled', status: 404 };
      return { ok: true, rawJson: 'both', etag: 'new' };
    });
    model.sessionMemory.hasCookie = () => false;
    model.api = { getSession: async () => ({ ok: true, value: { authenticated: false } }) };
    const start = controller.startFinal.bind(controller);
    controller.startFinal = async () => {
      events.push('start');
      return scenario === 'failed' ? { ok: false, code: 'vpn_start_failed' } : start();
    };
    await model.toggleVpn(scenario === 'missing-exit');
    assert.deepEqual(events, scenario === 'disabled' ? ['fetch', 'purge'] :
      scenario === 'failed' ? ['fetch', 'start'] : ['fetch', 'start', 'save:both'], scenario);
  }
});

test('overdue checks run once after startup and distinguish downtime, no change, replacement and revocation', async () => {
  for (const scenario of ['offline', 'unchanged', 'update', 'disabled', 'stale']) {
    const record = { rawJson: 'both', etag: 'current', checkedAtMs: Date.now() - 7200000 };
    const events = [];
    let resolve;
    const pending = new Promise(done => { resolve = done; });
    const { model, controller } = pendingVpn({
      loadConfirmedProfile: async () => record,
      saveConfirmedProfile: async (_, profile) => { events.push('save:' + profile.rawJson); return true; },
      clearConfirmedProfile: async () => { events.push('purge'); return true; },
    }, async (_, bootstrap, tag) => {
      assert.equal(bootstrap, '');
      events.push('check:' + tag);
      return pending;
    });
    controller.clearState = async () => (await controller.stop()).ok;
    controller.stop = async () => {
      events.push('stop');
      controller.state = { state: 'stopped', generation: 5 };
      return { ok: true };
    };
    model.sessionMemory.hasCookie = () => false;
    await model.toggleVpn();
    assert.deepEqual(events, []);
    assert.ok(model.vpnActive());
    const flight = model.checkRunningProfile();
    await model.checkRunningProfile();
    if (scenario === 'stale') controller.state = { state: 'overlay_only', generation: 6 };
    resolve(scenario === 'offline' ? { ok: false, code: 'network_unreachable' } :
      scenario === 'unchanged' ? { ok: true, notModified: true, etag: 'current' } :
      scenario === 'update' ? { ok: true, rawJson: 'replacement', etag: 'new' } :
      { ok: false, status: 404, code: 'device_disabled' });
    await flight;
    await model.checkRunningProfile();
    assert.deepEqual(events, ['check:current', ...(
      scenario === 'disabled' ? ['stop', 'purge'] : scenario === 'unchanged' ? ['save:both'] : [])]);
    assert.equal(model.vpnActive(), scenario !== 'disabled');
    if (scenario === 'disabled') assert.equal(model.signInError, 'onboarding.disabledBody');
    if (scenario === 'offline') assert.ok(model.profileCheckAtMs > Date.now());
    if (scenario === 'update') {
      await model.toggleVpn();
      await model.toggleVpn();
      assert.deepEqual(events, ['check:current', 'stop', 'save:replacement']);
    }
  }
});

test('an enrolled mesh without a cookie shows sign-in directly; only a live same-generation mesh may skip recovery', async () => {
  for (const mode of ['empty', 'cookie', 'exit', 'quarantine', 'lease-lost']) {
    const { model, controller } = pendingVpn();
    model.sessionMemory.hasCookie = () => mode === 'cookie';
    model.quarantined = mode === 'quarantine';
    let probes = 0, stops = 0;
    controller.isFinalRunning = generation => generation === 4 && mode !== 'lease-lost';
    controller.stop = async () => { stops++; controller.state = { state: 'stopped' }; return { ok: true }; };
    model.api = { getSession: async current => {
      probes++;
      return current() ? { ok: true, value: { authenticated: false } } :
        { ok: false, problem: { status: 0, code: 'network_unreachable' } };
    } };
    await model.toggleVpn(mode === 'exit');
    assert.equal(probes, mode === 'empty' ? 0 : 1, mode);
    assert.equal(stops, mode === 'lease-lost' ? 1 : 0, mode);
    assert.equal(model.vpnActive(), mode !== 'lease-lost');
    assert.ok(!model.vpnBusy && !model.signInBusy && !model.signedIn);
  }
});

test('mesh-only confirmation is bounded, can recover on read four and retries without redialling', async t => {
  t.mock.timers.enable({ apis: ['Date', 'setTimeout'], now: 0 });
  const flush = () => new Promise(resolve => setImmediate(resolve));
  for (const recover of [true, false]) {
    const { model, controller } = pendingVpn();
    let reads = 0, closes = 0, starts = 0;
    controller.stop = async () => assert.fail('a service timeout on a verified mesh cannot stop its tunnel');
    const start = controller.startFinal.bind(controller);
    controller.startFinal = async (...args) => { starts++; return start(...args); };
    model.api = sessionApi(() => ({
      request: () => ++reads === (recover ? 4 : 6)
        ? Promise.resolve({ responseCode: 200, result: '{"authenticated":false}' }) : new Promise(() => {}),
      destroy: () => { closes++; },
    }));
    model.api.handle = result => ({ ok: false, problem: { status: 0, detail: result.errorCode } });
    const connection = model.toggleVpn();
    await flush();
    for (const ms of [7500, 400, 7500, 900, 7500, 1800, 7500]) {
      t.mock.timers.tick(ms);
      await flush();
    }
    assert.equal(model.vpnBusy, false);
    await connection;
    assert.equal(closes, 4);
    assert.equal(model.vpnActive(), true);
    assert.ok(!model.signedIn);
    if (!recover) {
      assert.equal(model.signInError, 'settings.vpnServicePending');
      t.mock.timers.tick(60000);
      await flush();
      assert.equal(reads, 4);
      const retry = model.retrySessionCheck();
      await flush();
      model.cancelVpnStart();
      await retry;
      assert.ok(model.vpnActive() && !model.signedIn && !model.vpnBusy);
      assert.equal(closes, 5);
      await model.retrySessionCheck();
    }
    assert.equal(starts, 1);
    assert.equal(model.signInError, '');
  }
});

test('a failed session keeps connection first, with direct sign-in available and no automatic retry', async () => {
  const { model, controller } = pendingVpn();
  const page = actions(read('ets/features/SignInView.ets'), ['deviceLogin', 'available', 'offerConnection', 'feedbackKey']);
  page.store = model;
  let checks = 0, stops = 0;
  const checking = Promise.withResolvers(), reply = Promise.withResolvers();
  model.api = { getSession: async () => {
    if (++checks === 1) return { ok: false, problem: { status: 0, code: 'network_unreachable' } };
    checking.resolve();
    return reply.promise;
  } };
  controller.stop = async () => {
    stops++;
    controller.state = { state: 'stopped', generation: 4 };
    return { ok: true };
  };

  await model.toggleVpn();
  assert.deepEqual([checks, stops], [1, 1]);
  assert.equal(page.feedbackKey(), 'settings.vpnSessionFailed');
  assert.ok(page.offerConnection() && page.deviceLogin() && page.available());

  const retry = model.toggleVpn();
  assert.equal(page.feedbackKey(), 'common.loadingNetwork');
  await checking.promise;
  assert.equal(page.feedbackKey(), 'settings.vpnCheckingService');
  assert.ok(page.offerConnection() && !page.available());
  reply.resolve({ ok: true, value: { authenticated: false } });
  await retry;
  assert.equal(page.feedbackKey(), '');
  assert.ok(!page.offerConnection() && page.deviceLogin() && page.available());
  assert.deepEqual([checks, stops], [2, 1]);
});

test('a tunnel that is still checking the session is not advertised as connected', async () => {
  const { model, controller } = pendingVpn();
  const checking = Promise.withResolvers(), reply = Promise.withResolvers(), stopping = Promise.withResolvers();
  model.api = { getSession: current => { checking.resolve(current); return reply.promise; } };
  const connect = model.toggleVpn();
  const current = await checking.promise;
  assert.equal(current(), true, 'the internal lease is checked against the new generation');
  assert.equal(model.vpnActive(), false, 'the sign-in page must keep the connect actions in place');
  assert.equal(model.vpnSessionPending(), true);
  reply.resolve({ ok: true, value: { authenticated: false } });
  await connect;
  assert.equal(model.vpnActive(), true);
  controller.stop = () => stopping.promise;
  const disconnect = model.toggleVpn();
  assert.equal(model.vpnActive(), true, 'disconnect must not look like a new connection attempt');
  assert.equal(model.vpnSessionPending(), false);
  controller.state = { state: 'stopped', generation: 4 };
  stopping.resolve({ ok: true });
  await disconnect;
  assert.equal(model.vpnActive(), false);
});

function sessionApi(createHttp, info = () => {}) {
  const transport = read('ets/services/HttpTransport.ets');
  const code = stripTypeScriptTypes(transport.slice(transport.indexOf('function methodOf(')).replace('export async', 'async'));
  const client = read('ets/services/ApiClient.ets').split('export class HttpControlApi')[1];
  const httpRequest = new Function('http', 'adminSessionCookie', 'headerValueIgnoreCase', 'isReplayedHeader',
    code + '\nreturn httpRequest')({
      RequestMethod: { GET: 'GET' }, HttpDataType: { STRING: 1 }, createHttp: () => ({ on() {}, ...createHttp() }),
    }, () => '', () => '', () => false);
  const api = actions(client, ['getSession', 'call'], {
    httpRequest, hilog: { info }, apiOk: value => ({ ok: true, value }), parseJsonObject: JSON.parse,
    apiErr: problem => ({ ok: false, problem }), problemFromCode: code => ({ code }),
  });
  api.session = { cookie: '', origin: 'fixture:' };
  api.timeoutMs = 15000;
  api.handle = result => result;
  api.applySession = json => json;
  return api;
}

test('an authenticated tunnel is usable while the directory is still loading', async () => {
  const { model } = pendingVpn();
  const directory = Promise.withResolvers();
  model.api = { getSession: async () => ({ ok: true, value: { authenticated: true } }) };
  model.resetDeviceWriteState = () => {};
  model.refreshGate = () => { if (model.signedIn) assert.ok(model.vpnActive()); };
  model.refreshAll = () => directory.promise;
  const connect = model.toggleVpn();
  await new Promise(resolve => setImmediate(resolve));
  assert.ok(model.signedIn && model.vpnActive() && !model.vpnBusy);
  directory.resolve();
  await connect;
});

test('device polls reuse only matching response bytes in the active login, including signed inventory', async () => {
  const source = read('ets/services/ApiClient.ets');
  const session = new Function(stripTypeScriptTypes(source.slice(source.indexOf('export class SessionMemory'),
    source.indexOf('export interface ControlApi')).replace('export class', 'class')) + '\nreturn new SessionMemory()')();
  session.origin = 'https://fixture.test';
  session.deviceId = 'fixture';
  session.captureCookie('first');
  const seen = [];
  const reply = response => ({ ok: true, status: 200, ...response });
  const api = actions(source.split('export class HttpControlApi')[1], ['call', 'getInventoryRaw'], {
    httpRequest: async spec => {
      seen.push(spec.headers['If-None-Match']);
      return replies.shift();
    },
    apiOk: value => ({ ok: true, value }), apiErr: () => ({ ok: false }), parseProblem: () => ({}),
  });
  Object.assign(api, { session, maxBytes: 1024, timeoutMs: 15000 });
  const list = () => api.call('GET', '/api/v1/devices', null, '');
  const doc = () => api.getInventoryRaw();
  const tag = '"rev-4-seq-7"';
  const replies = [
    reply({ body: 'names', etag: '"4-abcd"' }), reply({ body: 'signed', etag: tag }),
    reply({ status: 304, etag: '"4-abcd"' }), reply({ status: 304, etag: tag }),
    reply({ status: 304, etag: '"wrong"' }), reply({ body: 'revoked', etag: '"rev-5-seq-8"' }),
    reply({ status: 304, etag: tag }), reply({ status: 401 }),
  ];
  assert.equal((await list()).body, 'names');
  assert.equal((await doc()).value.rawJson, 'signed');
  assert.equal((await list()).body, 'names');
  assert.equal((await doc()).value.rawJson, 'signed', 'the verifier still receives the original bytes');
  assert.equal((await doc()).ok, false);
  assert.equal((await doc()).value.rawJson, 'revoked');
  session.captureCookie('second');
  assert.equal((await doc()).ok, false);
  await list();
  assert.equal(session.hasCookie(), false);
  assert.deepEqual(seen, [undefined, undefined, '"4-abcd"', tag, tag, undefined, undefined, undefined]);
});

test('a late 401 cannot clear a replacement login, while a current 401 invalidates it', async () => {
  const late = Promise.withResolvers();
  const api = sessionApi(() => ({ request: () => late.promise, destroy() {} }));
  api.session = { origin: 'fixture:', cookie: 'previous', clear() { this.cookie = ''; } };
  const previous = api.getSession();
  api.session.cookie = 'current';
  late.resolve({ responseCode: 401, result: '{}' });
  assert.equal((await previous).errorCode, 'cancelled');
  assert.equal(api.session.cookie, 'current');
  assert.equal((await api.getSession()).status, 401);
  assert.equal(api.session.cookie, '');
});

test('step-up uses only the confirmed POST deadline and never treats a denial as a fresh session', async () => {
  const src = read('ets/services/ApiClient.ets').split('export class HttpControlApi')[1];
  const api = actions(src.replace('handle<T>(', 'handle('), ['stepUp', 'handle'], {
    newBody: () => ({}), parseProblem, parseJsonObject: JSON.parse, utf8ByteLength: text => text.length,
    apiOk: value => ({ ok: true, value }), apiErr: problem => ({ ok: false, problem }),
    problemFromCode: (code, status) => ({ code, status }),
    parseSession: obj => ({ fresh: obj.fresh, freshUntilMs: Date.parse(obj.fresh_until) }),
  });
  const expires = Date.now() + 42000;
  const accepted = { fresh: true, fresh_until: new Date(expires).toISOString() };
  async function submit(body, status = 200) {
    api.call = async (method, path) => {
      assert.deepEqual([method, path], ['POST', '/api/v1/session/step-up']);
      return { ok: true, status, body: JSON.stringify(body) };
    };
    return api.stepUp('fixture', '');
  }
  assert.equal((await submit(accepted)).value, expires);
  assert.equal((await submit({ fresh: true })).ok, false);
  assert.equal((await submit({ ...accepted, fresh: false })).ok, false);
  assert.equal((await submit({ fresh: true, fresh_until: '2000-01-01T00:00:00Z' })).ok, false);
  assert.equal((await submit({ code: 'step_up_failed', status: 401 }, 403)).problem.status, 403);
});

test('cancelling VPN destroys the pending GET and rolls back only the same tunnel', async () => {
  for (const switched of [false, true]) {
    const { model, controller } = pendingVpn();
    const inFlight = Promise.withResolvers(), late = Promise.withResolvers();
    let destroys = 0, stops = 0;
    model.api = sessionApi(() => ({ request: () => { inFlight.resolve(); return late.promise; }, destroy: () => { destroys++; } }));
    controller.stop = async () => { stops++; return { ok: true }; };
    const connect = model.toggleVpn();
    await inFlight.promise;
    if (switched) controller.state.generation++;
    model.cancelVpnStart();
    await connect;
    assert.equal(destroys, 1);
    assert.equal(stops, switched ? 0 : 1);
    assert.equal(model.vpnBusy, false);
    assert.equal(model.signInError, '');
    late.resolve({ responseCode: 200, result: '{"authenticated":true}' });
    await new Promise(resolve => setImmediate(resolve));
    assert.ok(!model.signedIn);
  }
});

test('a stalled GET is destroyed before reconnect and cannot apply its late response', async t => {
  t.mock.timers.enable({ apis: ['Date', 'setTimeout'], now: 0 });
  const late = Promise.withResolvers(), events = [];
  const api = sessionApi(() => ({
    request() {
      events.push('open');
      if (events.length === 1) return late.promise;
      return Promise.resolve({ responseCode: 200, result: '{"authenticated":true}' });
    },
    destroy() { events.push('destroy'); },
  }));
  api.applySession = json => { events.push(json.authenticated); return json; };
  const pending = api.getSession(() => true, new VpnAttempt());
  t.mock.timers.tick(7500);
  await new Promise(resolve => setImmediate(resolve));
  assert.deepEqual(events, ['open', 'destroy']);
  t.mock.timers.tick(400);
  assert.equal((await pending).ok, true);
  late.resolve({ responseCode: 200, result: '{"authenticated":false}' });
  await new Promise(resolve => setImmediate(resolve));
  assert.deepEqual(events, ['open', 'destroy', 'open', 'destroy', true]);
});

test('only a foreground mesh keeps its tunnel after two timeouts, and the wait stays cancellable', async t => {
  t.mock.timers.enable({ apis: ['Date', 'setTimeout'], now: 0 });
  const flush = () => new Promise(resolve => setImmediate(resolve));
  for (const mode of ['mesh', 'cancel', 'background', 'exit']) {
    const { model, controller } = pendingVpn();
    let starts = 0, stops = 0, reads = 0, closed = 0;
    const start = controller.startFinal.bind(controller);
    controller.startFinal = async (...args) => { starts++; return start(...args); };
    controller.stop = async () => { stops++; controller.state = { state: 'stopped' }; return { ok: true }; };
    model.api = sessionApi(() => ({
      request: () => ++reads <= 2 ? new Promise(() => {}) :
        Promise.resolve({ responseCode: 200, result: '{"authenticated":false}' }),
      destroy: () => { closed++; },
    }));
    model.api.handle = result => ({ ok: false, problem: { status: 0, detail: result.errorCode } });
    const connect = model.toggleVpn(mode === 'exit');
    await flush();
    for (const ms of [7500, 400, 7500]) {
      t.mock.timers.tick(ms);
      await flush();
      if (mode === 'background' && ms === 400) model.foreground = false;
    }
    assert.equal(model.vpnSessionPending(), mode === 'mesh' || mode === 'cancel');
    if (mode === 'cancel') model.cancelVpnStart();
    t.mock.timers.tick(900);
    await flush();
    await connect;
    assert.deepEqual([starts, stops, reads, closed], mode === 'mesh' ? [1, 0, 3, 3] : [1, 1, 2, 2]);
    assert.equal(model.vpnActive(), mode === 'mesh');
  }
});

test('first-profile retry rechecks the same bundle, suppresses double taps and stops at expiry or consumption', async () => {
  for (const reason of ['expired', 'consumed', 'disabled', 'changed', 'timeout', 'join']) {
    let reads = 0;
    let checks = 0;
    let joins = 0;
    const validation = { ok: true, rawJson: '{}', bundle: {
      deviceKind: 'client', expires: new Date(Date.now() + 60000).toISOString(),
    } };
    const verdict = { ok: true, signerKid: 'first', preview: false };
    const model = actions(store, ['canRetryProfile', 'confirmApplyBundle', 'applyOnboardingReal',
      'handleApplyFailure', 'handleBundleReject', 'clearCachedProfile'], {
      reduceOnboarding, canRetryFirstProfile,
      trustService: { verifyBundleForMode(v) {
        assert.equal(v, validation);
        checks++;
        return checks === 2 && reason === 'changed' ? { ...verdict, signerKid: 'other' } : verdict;
      } },
      fetchPortalProfile: async () => {
        reads++;
        if (reads === 1) return { ok: false, code: 'network_unreachable', failedBeforeConnect: true };
        if (reason === 'join') return { ok: true, rawJson: '{}' };
        return { ok: false, code: reason === 'disabled' ? 'device_disabled' :
          reason === 'consumed' ? 'bootstrap_consumed' : 'network_unreachable' };
      },
      prepareMobileProfile: () => ({ ok: true, kernelJson: '{}' }),
    });
    Object.assign(model, {
      onboardingMode: 'confirm', pendingBundle: validation, pendingTrust: verdict, trust: null,
      onboarding: reduceOnboarding(emptyOnboarding(), {
        type: 'bundle_confirm', purpose: 'enroll', kind: 'client', signatureOk: true,
      }),
      previewMode: false, vpn: { kernelLinked: true }, appContext: { setRestoreEnabled() {} },
      startJoinProfile: async () => { joins++; },
    });
    await Promise.all([model.confirmApplyBundle(), model.confirmApplyBundle()]);
    assert.equal(reads, 1);
    assert.equal(model.canRetryProfile(), true);
    if (reason === 'expired') validation.bundle.expires = new Date(0).toISOString();
    await model.confirmApplyBundle();
    assert.equal(model.canRetryProfile(), false);
    await model.confirmApplyBundle();
    assert.equal(checks, reason === 'expired' ? 1 : 2);
    assert.equal(reads, ['expired', 'changed'].includes(reason) ? 1 : 2);
    assert.equal(joins, reason === 'join' ? 1 : 0);
    if (['consumed', 'disabled'].includes(reason)) assert.equal(model.onboarding.stage, 'stopped');
  }
});

test('setup back leaves an unpaired entry alone and never silently cancels activation', () => {
  const page = actions(read('ets/pages/Index.ets'), ['onBackPress'], { GATE_ONBOARDING: 'setup' });
  const calls = [];
  page.store = { gate: 'setup', trust: null, onboardingMode: 'entry',
    onboardingCancel: () => calls.push('cancel'), onboardingBackToEntry: () => calls.push('entry') };
  assert.equal(page.onBackPress(), false);
  page.store.onboardingMode = 'applying';
  assert.equal(page.onBackPress(), true);
  assert.deepEqual(calls, []);
  for (const mode of ['manual', 'review', 'fetching', 'confirm', 'result']) {
    page.store.onboardingMode = mode;
    assert.equal(page.onBackPress(), true);
    assert.equal(calls.pop(), 'entry');
  }
  page.store.trust = {};
  page.store.onboardingMode = 'entry';
  assert.equal(page.onBackPress(), true);
  assert.deepEqual(calls, ['cancel']);
});

test('only an unanswered paired mesh profile GET can reopen once within the original budget', async t => {
  t.mock.timers.enable({ apis: ['Date', 'setTimeout'], now: 1000 });
  const flush = () => new Promise(resolve => setImmediate(resolve));
  const transport = read('ets/services/HttpTransport.ets');
  const source = read('ets/services/BootstrapService.ets');
  const code = stripTypeScriptTypes(transport.slice(transport.indexOf('function methodOf(')).replace('export async', 'async') +
    source.slice(source.indexOf('export async function fetchPortalProfile')).replace('export async', 'async'));
  const tag = '"' + 'A'.repeat(43) + '"';
  const other = '"' + 'B'.repeat(42) + 'A"';
  const withHttp = new Function('http', 'deviceInfo', 'TIMEOUT_MS', 'PROFILE_MAX_BYTES', 'adminSessionCookie',
    'headerValueIgnoreCase', 'isReplayedHeader', 'utf8ByteLength', 'parseProblem',
    code + '\nreturn fetchPortalProfile');
  const profile = (http, sdkApiVersion = 24) => withHttp(http, { sdkApiVersion }, 15000, 4096, () => '',
    (_headers, key) => key === 'content-type' ? 'application/json' : '', () => false,
    text => text.length, () => ({ code: 'denied' }));
  for (const code of [2300006, 2300007, 2300028, 2300052, 2300060]) {
    let sends = 0;
    const fetchProfile = profile({ RequestMethod: { GET: 'GET' }, HttpDataType: { STRING: 1 }, createHttp: () => ({
      async request() { sends++; throw { code }; },
      destroy() {},
    }) });
    const failure = await fetchProfile('fixture', 'bootstrap', '');
    assert.equal(sends, 1, 'never automatically retry bootstrap');
    assert.equal(failure.failedBeforeConnect, code === 2300006 || code === 2300007);
  }
  async function readProfile(status, header, cached = '', bootstrap = '') {
    const fetchProfile = profile({ RequestMethod: { GET: 'GET' }, HttpDataType: { STRING: 1 }, createHttp: () => ({
      async request(_url, options) {
        assert.equal(options.header['If-None-Match'], cached === tag && !bootstrap ? tag : undefined);
        return { responseCode: status, result: status === 200 ? '{}' : '', header };
      },
      destroy() {},
    }) });
    return fetchProfile('fixture', bootstrap, cached);
  }
  assert.equal((await readProfile(200, { eTaG: [tag] })).etag, tag);
  for (const header of [{}, { etag: 'W/' + tag }, { etag: [tag, other] }, { ETag: tag, etag: other }]) {
    const result = await readProfile(200, header);
    assert.equal(result.ok, true);
    assert.equal(result.etag, '');
  }
  assert.equal((await readProfile(200, { ETag: other }, tag)).etag, other);
  assert.equal((await readProfile(404, { ETag: tag }, tag)).code, 'device_disabled');
  for (const args of [[{ ETag: tag }], [{ ETag: tag }, '*'], [{ ETag: other }, tag], [{}, tag],
    [{ ETag: tag }, tag, 'bootstrap']]) {
    const result = await readProfile(304, ...args);
    assert.equal(result.ok, false);
    assert.equal(result.code, 'profile_invalid');
  }
  const cases = ['recover', 'api24', 'dns', 'connect', 'both_stall', 'headers', 'exit', 'bootstrap', 'background', 'cancel', 'tls', 401, 403, 404, 429];
  for (const scenario of cases) {
    const calls = [], start = Date.now();
    const cached = scenario === 'api24' ? tag : '';
    const success = cached ? { responseCode: 304, result: '', header: { ETag: tag } } : { responseCode: 200, result: '{}' };
    const first = Promise.withResolvers();
    let headers = () => {};
    const http = { RequestMethod: { GET: 'GET' }, HttpDataType: { STRING: 1 }, createHttp() {
      return {
        on(_event, fn) { headers = fn; },
        request: async (url, options) => {
          assert.equal(options.header['If-None-Match'], cached || undefined);
          calls.push(['open', options.method, Date.now() - start, options.reuseConnections]);
          if (typeof scenario === 'number') return { responseCode: scenario, result: '{}' };
          if (scenario === 'tls') throw { code: 2300060 };
          if (calls.length === 1 && scenario === 'dns') throw { code: 2300006 };
          if (calls.length === 1 && scenario === 'connect') throw { code: 2300007 };
          if (calls.length === 1) return first.promise;
          return scenario === 'both_stall' ? new Promise(() => {}) : success;
        },
        destroy: () => calls.push(['close']),
      };
    } };
    const fetchProfile = profile(http, scenario === 'api24' ? 24 : 26);
    const attempt = new VpnAttempt(() => scenario !== 'exit' && !(scenario === 'background' && Date.now() > start));
    const pending = fetchProfile('fixture', scenario === 'bootstrap' ? 'fixture' : '', cached, attempt);
    if (scenario === 'headers') headers();
    if (scenario === 'cancel') attempt.cancel();
    await flush();
    t.mock.timers.tick(7500);
    await flush();
    const preconnect = scenario === 'dns' || scenario === 'connect';
    const retried = preconnect || ['recover', 'api24', 'both_stall'].includes(scenario);
    const opens = calls.filter(x => x[0] === 'open');
    assert.deepEqual(opens.map(x => x[2]), retried ? [0, preconnect ? 0 : 7500] : [0], String(scenario));
    assert.deepEqual(opens.map(x => x[3]), retried ? [undefined, scenario === 'api24' ? undefined : false] : [undefined], String(scenario));
    if (retried) assert.equal(calls[1][0], 'close');
    if (['headers', 'exit', 'bootstrap'].includes(scenario)) first.resolve(success);
    await flush();
    t.mock.timers.tick(7500);
    await flush();
    const result = await pending;
    if (cached) assert.deepEqual(result, { ok: true, notModified: true, status: 304, rawJson: '', etag: tag, code: 'not_modified' });
    assert.equal(result.ok, ['recover', 'api24', 'dns', 'connect', 'headers', 'exit', 'bootstrap'].includes(scenario), String(scenario));
    if (typeof scenario === 'number') assert.equal(result.status, scenario);
    assert.equal(calls.filter(x => x[0] === 'close').length, retried ? 2 : 1);
  }
});

test('a cold VPN bounds transient reads and only a mesh retries one gateway response', async () => {
  const source = read('ets/services/ApiClient.ets').split('export class HttpControlApi')[1];
  let now = 0;
  const api = actions(source, ['getSession'], {
    Date: { now: () => now }, hilog: { info() {} },
    apiOk: value => ({ ok: true, value }), parseJsonObject: JSON.parse,
    apiErr: problem => ({ ok: false, problem }), problemFromCode: code => ({ code }),
  });
  const attempt = { delay: async ms => { now += ms; } };
  api.applySession = json => json;
  api.handle = result => result;
  const refused = { ok: false, status: 0, errorCode: 'network_unreachable', networkCode: 2300007 };
  const success = { ok: true, status: 200, body: '{"authenticated":false}' };
  async function probe(failure, readyAt, current = () => true) {
    now = 0;
    const calls = [];
    api.call = async (method, path, body, key, timeout) => {
      assert.deepEqual([method, path, body, key], ['GET', '/api/v1/session', null, '']);
      assert.ok(now + timeout <= 16000);
      calls.push(now);
      return now < readyAt ? failure : success;
    };
    const result = await api.getSession(current, attempt);
    return [result.ok, calls];
  }
  assert.deepEqual(await probe(refused, 7000), [true, [0, 400, 1300, 3100, 5800, 8800]]);
  assert.deepEqual(await probe(refused, Infinity), [false, [0, 400, 1300, 3100, 5800, 8800, 11800]]);
  assert.deepEqual(await probe(refused, Infinity, () => now < 300), [false, [0]]);
  let calls = 0;
  now = 0;
  api.call = async (method, path, body, key, timeout) => {
    if (++calls < 3) return refused;
    now += Math.min(6000, timeout);
    return timeout < 6000 ? { ok: false, errorCode: 'timeout' } : success;
  };
  assert.equal((await api.getSession(() => true, attempt)).ok, true);
  assert.deepEqual([calls, now], [3, 7300]);
  // A cold relay can take seven seconds before the first HTTP response.
  // Interrupting that first handshake only to redial loses the whole budget.
  now = calls = 0;
  api.call = async (_method, _path, _body, _key, timeout) => {
    calls++;
    now += Math.min(timeout, 7000);
    return timeout < 7000 ? { ok: false, errorCode: 'timeout' } : success;
  };
  assert.equal((await api.getSession(() => true, attempt)).ok, true);
  assert.deepEqual([calls, now], [1, 7000]);
  for (const networkCode of [2300006, 2300028, 2300052, 2300055, 2300056]) {
    assert.deepEqual(await probe({ ...refused, networkCode }, 300), [true, [0, 400]]);
  }
  for (const failure of [{ errorCode: 'network_unreachable' }, { errorCode: 'tls_verification_failed', networkCode: 2300060 },
    { status: 401 }, { status: 403 }, { status: 429 }, { status: 503 }]) {
    const [, calls] = await probe({ ok: !!failure.status, ...failure }, Infinity);
    assert.deepEqual(calls, [0]);
  }
  attempt.keepWaiting = () => true;
  for (const status of [502, 503, 504]) {
    assert.deepEqual(await probe({ ok: true, status }, 300), [true, [0, 400]]);
    assert.deepEqual((await probe({ ok: true, status }, Infinity))[1], [0, 400]);
    assert.deepEqual((await probe({ ok: true, status, retryAfter: '5' }, Infinity))[1], [0]);
  }
  for (const status of [401, 403, 429]) {
    assert.deepEqual((await probe({ ok: true, status }, Infinity))[1], [0]);
  }
  assert.deepEqual((await probe({ ...refused, errorCode: 'tls_verification_failed', networkCode: 2300060 }, Infinity))[1], [0]);
  assert.deepEqual(await probe(refused, 7000, () => now < 300), [false, [0]]);
  attempt.keepWaiting = () => false;
  now = 0;
  api.call = async (_method, _path, _body, _key, timeout) => {
    now += timeout;
    return { ok: false, errorCode: 'timeout' };
  };
  assert.equal((await api.getSession(() => true, attempt)).errorCode, 'timeout');
  assert.ok(now <= 16000);
});

function rotationPage() {
  const calls = [], notices = [];
  let preferred = 'user_choice';
  const win = {
    getWindowStatus: () => 'full',
    getPreferredOrientation: () => preferred,
    setPreferredOrientation: async value => { calls.push(value); preferred = value; },
    getWindowProperties: () => ({ windowRect: { width: 1316, height: 2832 } }),
  };
  const page = actions(remote, [
    'toggleOrientation', 'restoreOrientation', 'landscapeVisible', 'onOrientationSessionChanged', 'aboutToDisappear',
  ], { window: { Orientation: { LANDSCAPE: 'wide' }, WindowStatusType: { FULL_SCREEN: 'full' } } });
  Object.assign(page, {
    store: { remote: { sessionId: 'first', sessionState: 'connected' }, toast: k => notices.push(k), setRemoteBackInterceptor() {} },
    getUIContext: () => ({ getHostContext: () => ({ windowStage: { getMainWindowSync: () => win } }), setKeyboardAvoidMode() {} }),
    surface: { stop() {} }, clearLongPress() {}, focusViewport() {},
    landscape: false, orientationWindow: null, rotating: false,
  });
  return { win, page, calls, notices };
}

test('remote rotation waits for visible landscape, rejects split mode, and restores the original window policy', async () => {
  const { win, page, calls, notices } = rotationPage();
  win.getWindowStatus = () => 'split';
  await page.toggleOrientation();
  assert.deepEqual(calls, []);
  assert.deepEqual(notices, ['remote.orientationUnavailable']);
  win.getWindowStatus = () => 'full';
  const attempt = page.toggleOrientation();
  await page.toggleOrientation(); // duplicate tap before the layout event
  assert.equal(page.landscape, false);
  page.confirmLandscape(true);
  await attempt;
  assert.equal(page.landscape, true);
  page.store.remote.sessionState = 'idle';
  page.onOrientationSessionChanged();
  await Promise.resolve();
  assert.equal(page.landscape, false);
  assert.deepEqual(calls, ['wide', 'user_choice']);
});

test('a failed follow-system action retains the original policy for cleanup on exit', async () => {
  const { win, page, calls, notices } = rotationPage();
  win.getWindowProperties = () => ({ windowRect: { width: 2832, height: 1316 } });
  const set = win.setPreferredOrientation;
  await page.toggleOrientation();
  win.setPreferredOrientation = async () => { throw Error('window busy'); };
  await page.toggleOrientation();
  assert.equal(page.landscape, true);
  assert.deepEqual(notices, ['remote.orientationUnavailable']);
  win.setPreferredOrientation = set;
  page.aboutToDisappear();
  await Promise.resolve();
  assert.deepEqual(calls, ['wide', 'user_choice']);
});

test('closing remote during a pending rotation restores once after the late system result', async () => {
  const { win, page, calls, notices } = rotationPage();
  const pending = Promise.withResolvers();
  const set = win.setPreferredOrientation;
  win.setPreferredOrientation = value => {
    if (value === 'wide') return pending.promise.then(() => set(value));
    return set(value);
  };
  const attempt = page.toggleOrientation();
  page.aboutToDisappear();
  pending.resolve();
  await attempt;
  assert.deepEqual(calls, ['wide', 'user_choice']);
  assert.equal(page.landscape, false);
  assert.deepEqual(notices, []);
});

test('physical network handover closes only the affected VPN after two confirmed heartbeats', async () => {
  const readVpn = file => readFileSync(new URL('../tools/vpn-napi/' + file, import.meta.url), 'utf8');
  const wifi = { netId: 100 }, cell = { netId: 101 }, tun = { netId: 110 };
  for (const change of ['lost', 'new-default', 'late']) {
    let active = [wifi, cell, tun], current = tun, queryFailed = false, enumerations = 0;
    const events = [], delayed = Promise.withResolvers();
    const connection = {
      NetBearType: { BEARER_VPN: 'vpn' }, NetCap: { NET_CAPABILITY_INTERNET: 'internet' },
      async getNetCapabilities(net) {
        if (!active.includes(net)) throw new Error();
        return { bearerTypes: [net === tun ? 'vpn' : 'physical'], networkCap: ['internet'] };
      },
      getDefaultNet: async () => current,
      async getAllNets() { enumerations++; if (queryFailed) throw new Error(); return active; },
    };
    const src = readVpn('VpnPlatform.ets').split('export class VpnPlatform')[1];
    const platform = actions(src, ['physicalNetworkChanged', 'stop', 'cleanup'], { connection });
    Object.assign(platform, {
      boundNetwork: wifi, coreStarted: true,
      bridge: { stop: async () => events.push('core') }, conn: { destroy: async () => events.push('tun') },
    });
    const ability = actions(readVpn('OwnMeshVpnAbility.ets'), ['checkNetwork', 'shutdown'], {
      hilog: { info() {} }, clearInterval: () => events.push('heartbeat'),
    });
    const lease = { publish: (...args) => events.push(args), release: () => events.push('lease') };
    Object.assign(ability, { lease, platform, generation: 4, heartbeat: 1, readyPoll: -1 });
    const beat = () => ability.checkNetwork(platform, lease);
    await beat(); // The VPN becoming default is normal.
    assert.equal(enumerations, 0);
    active = [];
    await beat();
    queryFailed = true;
    await beat(); // An unreadable network table cannot confirm an empty one.
    queryFailed = false;
    active = [wifi, cell, tun];
    await beat();
    if (change === 'lost') active = [cell, tun];
    else current = cell;
    await beat();
    assert.deepEqual(events, []);
    if (change === 'late') {
      connection.getDefaultNet = () => delayed.promise;
      const inFlight = beat();
      ability.lease = { ...lease };
      ability.generation++;
      delayed.resolve(cell);
      await inFlight;
      assert.deepEqual(events, []);
    } else {
      await beat();
      assert.deepEqual(events, ['heartbeat', 'core', 'tun', [4, 'failed', 'final', false, [], 'vpn_network_changed'], 'lease']);
    }
  }
});

// Run the real extension heartbeat and UI handshake against one in-memory
// lease. The only network signal is the native synchronous readiness result.
function startup(t, readyAt, resume = false, stallAt = Infinity) {
  const origin = 100_000;
  t.mock.timers.enable({ apis: ['Date', 'setInterval'], now: origin });
  const elapsed = () => Date.now() - origin;
  const source = read('ets/services/VpnController.ets');
  const src = name => readFileSync(new URL('../tools/vpn-napi/' + name + '.ets', import.meta.url), 'utf8');
  const platform = actions(src('VpnPlatform').split('export class VpnPlatform')[1], ['ready']);
  let record = null, polls = 0, stops = 0, releases = 0;
  platform.coreStarted = true;
  platform.bridge = { ready() { polls++; return elapsed() >= readyAt; } };
  platform.stop = async () => { stops++; };
  const lease = {
    publish(generation, state, phase, egressAvailable, addresses, failure) {
      if (state === 'starting' && elapsed() >= stallAt) return;
      record = { generation, state, phase, egressAvailable, addresses, failure, updatedAtMs: Date.now() };
    },
    release() { releases++; },
  };
  const ability = actions(src('OwnMeshVpnAbility'), ['startHeartbeat', 'shutdown'], { VPN_HEARTBEAT_INTERVAL_MS: 3000 });
  Object.assign(ability, { heartbeat: -1, readyPoll: -1, checkNetwork() {}, platform });
  const bridge = {
    ...vpnStatus, readVpnStatus: () => record, isVpnLeaseHeld: () => ability.lease === lease,
    clearVpnStatusIfGeneration() {}, clearVpnRequest: async () => {}, isValidFingerprint: () => true,
    stageVpnRequest: async (_dir, request) => { bridge.request = request; return true; },
    vpnExtension: {
      startVpnExtensionAbility(generation) {
        Object.assign(ability, { lease, generation });
        const { phase, useExit } = bridge.request;
        ability.startHeartbeat(platform, lease, phase, useExit, phase === 'join' ? [] : ['100.64.0.2'],
          origin + (resume && phase === 'final' && !useExit ? 60000 : 30000));
      },
      stopVpnExtensionAbility: () => ability.shutdown('stopped', ''),
    },
    VPN_START_TIMEOUT_MS: 30000, VPN_RESUME_TIMEOUT_MS: 60000, VPN_STOP_TIMEOUT_MS: 8000, VPN_POLL_INTERVAL_MS: 250,
    delayMs: async ms => {
      t.mock.timers.tick(ms);
      if (record.state !== 'starting') return;
      observer.refreshFinal();
      assert.equal(observer.snap.state, 'stopped');
      assert.equal(observer.isFinalRunning(record.generation), false);
    },
  };
  const instance = () => Object.assign(actions(source.split('export class ExtensionVpnController')[1],
    ['startPhase', 'refreshFinal', 'nextGeneration', 'updateSnap', 'isFinalRunning', 'stop'], bridge), {
    ownedGeneration: 0, snap: { generation: 0 }, wantFor: id => id,
    consumePendingSource: () => ['fixture', 'binding', 'test'],
  });
  const controller = instance(), observer = instance();
  return { controller, observer, platform, elapsed, stats: () => ({ polls, stops, releases, record }) };
}

for (const [phase, readyAt, expected] of [['join', Infinity, 0], ['final', 100, 500], ['final', 4100, 4500]]) {
  test('VPN ' + phase + ' accepts the first owned running status at ' + readyAt, async t => {
    const { controller, observer, platform, stats, elapsed } = startup(t, readyAt);
    assert.ok((await controller.startPhase(phase, true)).ok);
    assert.equal(elapsed(), expected);
    assert.equal(stats().record.state, 'running');
    const count = stats().polls;
    assert.equal(count > 0, phase === 'final');
    platform.ready = () => assert.fail('no further probes');
    t.mock.timers.tick(6000);
    assert.equal(stats().polls, count);
    assert.equal(stats().record.state, 'running');
    observer.refreshFinal();
    assert.equal(observer.isFinalRunning(controller.snap.generation), phase === 'final');
    assert.ok((await controller.stop()).ok);
  });
}

test('an unready final VPN can be cancelled and late readiness cannot restore it', async t => {
  const { controller, elapsed, stats } = startup(t, 9000);
  const attempt = { get cancelled() { return elapsed() >= 4000; } };
  assert.equal((await controller.startPhase('final', false, attempt)).code, 'vpn_cancelled');
  const end = stats();
  assert.equal(end.record.state, 'stopped');
  assert.equal(end.releases, 1);
  t.mock.timers.tick(30_000);
  assert.deepEqual(stats(), end);
});

test('a paired mesh-only resume can finish after the initial deadline while heartbeats advance', async t => {
  const { controller, elapsed, stats } = startup(t, 34000, true);
  assert.ok((await controller.startPhase('final', false, new VpnAttempt(() => true))).ok);
  assert.equal(elapsed(), 34000);
  assert.equal(stats().record.state, 'running');
  assert.ok((await controller.stop()).ok);
});

for (const [reason, expected] of [['exit', 30000], ['background', 32000], ['cancel', 32000],
  ['stale', 37250], ['unready', 60000]]) {
  test('VPN resume remains bounded on ' + reason, async t => {
    const { controller, elapsed, stats } = startup(t, Infinity, true, reason === 'stale' ? 30000 : Infinity);
    const attempt = {
      keepWaiting: () => reason !== 'background' || elapsed() < 32000,
      get cancelled() { return reason === 'cancel' && elapsed() >= 32000; },
    };
    const result = await controller.startPhase('final', reason === 'exit', attempt);
    assert.equal(result.code, reason === 'cancel' ? 'vpn_cancelled' : 'vpn_start_timeout');
    assert.equal(elapsed(), expected);
    assert.equal(stats().releases, 1);
  });
}

test('a never-ready extension shuts down at the shared startup deadline', async t => {
  const { controller, stats } = startup(t, Infinity);
  const result = await controller.startPhase('final', false);
  assert.equal(result.code, 'vpn_start_timeout');
  assert.equal(stats().record.failure, 'vpn_start_timeout');
  assert.equal(stats().stops, 1);
  assert.equal(stats().releases, 1);
  assert.equal(controller.snap.state, 'failed');
});

test('cancelling startup does not stop a replacement that acquired the lease during handoff cleanup', async () => {
  const source = read('ets/services/VpnController.ets').split('export class ExtensionVpnController')[1];
  let generation = 4;
  const controller = actions(source, ['stop'], {
    readVpnStatus: () => ({ generation, phase: 'final', state: 'starting' }),
    isVpnLeaseHeld: () => true,
    clearVpnRequest: async () => { generation++; },
    vpnExtension: { stopVpnExtensionAbility: () => assert.fail('cannot stop a different owner') },
  });
  controller.ownedGeneration = generation;
  assert.equal((await controller.stop()).code, 'vpn_generation_mismatch');
});

test('only a foreground mesh start can reuse its confirmed final once after a clean handover', async () => {
  for (const scenario of ['recover', 'twice', 'exit', 'background', 'cancel', 'new pairing', 'held', 'uncertain',
    'startup failure', 'expired', 'stopped', 'cancel while staging']) {
    let record = null, loaded = 0, starts = 0;
    const staged = [];
    const model = actions(store, ['toggleVpn', 'vpnActive', 'canManageVpn', 'cancelVpnStart'], {
      VpnAttempt, sha256Hex, finalProfileBinding: () => 'binding',
      trustService: { async loadConfirmedProfile() { loaded++; return { rawJson: 'final', checkedAtMs: Date.now() }; } },
      prepareMobileProfile: () => ({ ok: true, phase: 'final', egressAvailable: true, refreshIntervalMs: 1000 }),
    });
    const controller = actions(vpnSource.split('export class ExtensionVpnController')[1], [
      'startFinal', 'startPhase', 'setPendingSource', 'consumePendingSource', 'nextGeneration', 'stopIdleExtension',
      'updateSnap', 'snapshot', 'isFinalRunning',
    ], {
      ...vpnStatus, VPN_START_TIMEOUT_MS: 30000, VPN_RESUME_TIMEOUT_MS: 60000,
      isVpnLeaseHeld: () => record?.state === 'running' || (scenario === 'held' && record !== null),
      readVpnStatus: () => record, isValidFingerprint: () => true, clearVpnRequest: async () => {},
      clearVpnStatusIfGeneration(_dir, generation) { if (record?.generation === generation) record = null; },
      async stageVpnRequest(_dir, request) {
        staged.push(request);
        if (scenario === 'cancel while staging' && staged.length === 2) model.cancelVpnStart();
        return true;
      },
      vpnExtension: {
        async startVpnExtensionAbility(generation) {
          starts++;
          record = { generation, phase: 'final', state: scenario === 'stopped' ? 'stopped' : 'failed', addresses: [],
            updatedAtMs: Date.now() - (scenario === 'expired' ? 12000 : 0),
            failure: scenario === 'startup failure' ? 'vpn_network_failed' : 'vpn_network_changed' };
          if (scenario === 'recover' && starts === 2) Object.assign(record, { state: 'running', addresses: ['100.64.0.2'], failure: '' });
        },
        async stopVpnExtensionAbility() {
          if (scenario === 'cancel') model.cancelVpnStart();
          if (scenario === 'background') model.foreground = false;
          if (scenario === 'new pairing') model.trust = {};
          if (scenario === 'uncertain') throw Error('stop unconfirmed');
        },
      },
    });
    Object.assign(controller, { ownedGeneration: 0, snap: { generation: 0, state: 'stopped' }, wantFor: g => g });
    Object.assign(model, { foreground: true, trust: {}, appContext: {}, vpn: controller.snapshot(), extensionVpn: controller,
      vpnController: controller, sessionMemory: { hasCookie: () => false } });
    await model.toggleVpn(scenario === 'exit');
    assert.equal(loaded, 1);
    assert.equal(starts, ['recover', 'twice'].includes(scenario) ? 2 : 1, scenario);
    assert.equal(staged[0].useExit, scenario === 'exit');
    if (staged.length === 2) {
      assert.ok(staged[1].generation > staged[0].generation);
      assert.deepEqual(staged[1], { ...staged[0], generation: staged[1].generation, useExit: false });
    }
    if (scenario === 'recover') assert.equal(model.vpn.state, 'overlay_only');
    if (scenario === 'twice') assert.equal(model.signInError, 'settings.vpnNetworkChanged');
    if (scenario === 'startup failure') assert.equal(model.signInError, 'settings.vpnNetworkUnavailable');
    if (['expired', 'stopped'].includes(scenario)) assert.equal(model.signInError, 'onboarding.vpnFailedBody');
  }
});

test('stale VPN failure cleanup cannot stop a replacement or carry the old exit into a mesh retry', async () => {
  const source = read('ets/services/VpnController.ets').split('export class ExtensionVpnController')[1];
  const events = [];
  let record = { generation: 4, state: 'failed', phase: 'final', failure: 'vpn_network_failed' };
  const controller = actions(source, ['startPhase', 'nextGeneration', 'stopIdleExtension', 'updateSnap'], {
    ...vpnStatus,
    isVpnLeaseHeld: () => record?.state === 'running', readVpnStatus: () => record, isValidFingerprint: () => true,
    clearVpnStatusIfGeneration(_dir, generation) { if (record.generation === generation) record = null; },
    vpnExtension: {
      stopVpnExtensionAbility: async () => events.push('stop'),
      startVpnExtensionAbility: async generation => { record = { generation, state: 'running', updatedAtMs: 1, addresses: [] }; },
    },
    stageVpnRequest: async (_dir, request) => events.push([request.phase, request.useExit]),
    VPN_START_TIMEOUT_MS: 1000, VPN_POLL_INTERVAL_MS: 250, isFreshRunning: () => true,
    delayMs: async () => record.updatedAtMs++,
  });
  Object.assign(controller, {
    ownedGeneration: 0, snap: { generation: 4 }, wantFor: generation => generation,
    consumePendingSource: () => ['fixture', 'binding', 'test'],
  });
  assert.equal((await controller.startPhase('final', false)).ok, true);
  assert.equal(controller.snap.state, 'overlay_only');
  await controller.stopIdleExtension(4);
  assert.deepEqual(events, ['stop', ['final', false]]);
});

// Exercise the actual Asset Store queue and connection handlers with only
// device APIs stubbed. A password is not part of the public UI state on reuse.
function passwordTrial() {
  const calls = [];
  const saved = new Map();
  const secureStore = {
    async desktopAliases() { return [...saved.keys()]; },
    async getSecret(key) { calls.push('read'); return saved.get(key); },
    async putSecret(key, value) { calls.push('save'); saved.set(key, value); return true; },
    async removeSecret(key) { saved.delete(key); return true; },
  };
  const source = read('ets/services/RemotePasswords.ets').replace(/^import .*;/gm, '').replace(/^export /gm, '');
  const { desktopAlias, remotePasswords } = new Function('secureStore', 'sha256Hex', 'DESKTOP_PREFIX',
    stripTypeScriptTypes(source) + '\nreturn { desktopAlias, remotePasswords: new RemotePasswords() }')(secureStore, sha256Hex, 'desktop.v1.');
  const success = { ok: true, payload: '{"sessionId":"pending","width":100,"height":80}' };
  const bridge = {
    info: () => ({ linked: true }), remote: () => bridge,
    async open(request) {
      assert.ok(!('desktop_password' in JSON.parse(request)));
      return { ok: false, code: 'password_required', payload: success.payload };
    },
    frameStats: () => ({ ok: false }),
    async preparePassword(id) { assert.equal(id, 'pending'); calls.push('pin'); return success; },
    async submitPassword(id, value, remember) {
      assert.equal(id, 'pending');
      assert.ok((value === 'fixture' || value === 'new-entry') && !remember);
      calls.push('send');
      return bridge.result || success;
    },
    setPixelFormatCanonical: async () => success, offerEncodings: async () => success, setRequestedCadence: async () => success,
  };
  const target = { target_id: 'study', addresses: ['100.64.0.2'], transport: 'exchange',
    ssh_host_fingerprint: 'SHA256:' + 'A'.repeat(43) + '=', grant: { remote: 'view', files: 'deny' } };
  const trust = { origin: 'https://test.invalid', instanceId: 'one', deviceId: 'phone' };
  const trial = { digest: sha256Hex('ssh'), target, trust, saved, bridge, calls, secureStore, desktopAlias };
  const model = actions(store, [
    'isSignedInForData', 'connectRemote', 'openRemoteSlot', 'buildRemoteOpenRequest', 'handlePasswordChallenge', 'showRemotePassword',
    'remotePasswordAllowed', 'currentDesktopAlias', 'prepareRemotePassword', 'submitRemotePassword', 'sendRemotePassword', 'passwordOpenFailed',
    'activateRemoteSession', 'saveDesktopPassword', 'onRemoteEngineState', 'endRemoteSession', 'resetPointerTracking',
    'verifiedTarget', 'forgetRemotePassword', 'pruneDesktopPasswords',
    'checkRemoteFirstFrame', 'scheduleRemoteReconnect', 'runRemoteAutoReconnect', 'cancelRemoteReconnect', 'onBackground',
  ], {
    REMOTE_FIRST_FRAME_TIMEOUT_MS: 35000, REMOTE_RECONNECT_DELAY_MS: 1500,
    setTimeout: cb => { trial.timer = cb; return 1; }, clearTimeout: () => { trial.timer = null; },
    secureStore, desktopAlias, readSshPointDigest: async () => trial.digest, getNativeBridge: () => bridge,
    applyRemoteEngineEvent, canViewRemote: () => true, effectiveClipboard: () => false, RFB_ALLOWED_ENCODINGS: [],
    normalizeRemoteError, remoteErrorSpec, remoteOpenBlocker, parseJsonObject: JSON.parse,
    jsonStr: (obj, key, fallback) => obj[key] ?? fallback, jsonNum: (obj, key, fallback) => obj[key] ?? fallback,
    jsonBool: (obj, key, fallback) => obj[key] ?? fallback,
  });
  Object.assign(model, {
    route:'remote', foreground:true, signedIn:true, trust, remotePasswords,
    session: { authenticated:true, deviceId:trust.deviceId, expiresAtMs: Date.now() + 60000 },
    verified:{ targets:[target], expiresAtMs:Date.now() + 60000 },
    remote:{ targetId:target.target_id }, remoteSessions:new RemoteSessionTracker(() => calls.push('close')),
    remoteTarget: () => ({ id:target.target_id, access:target.grant, online:true }),
    releaseRemoteControl(){}, ensureRemoteSink(){}, toast(){}, recordRecentDevice(){},
    remoteReconnectTimer: -1, polling: { pauseAll(){} }, queue: { pauseForBackground: () => 0 },
    cadence: { resetFrames(){}, recordFrame(){} },
  });
  return Object.assign(trial, { model, alias:desktopAlias(trust,target,trial.digest) });
}

test('desktop opt-in waits for a real first frame, reuses once after SSH pinning and supports forget', async () => {
  const t = passwordTrial(), m = t.model;
  for (const remember of [false,true]) {
    await m.connectRemote();
    assert.ok(m.remote.passwordPrompt && !m.remote.rememberPassword);
    t.calls.length = 0;
    m.remote.passwordDraft = 'fixture';
    m.remote.rememberPassword = remember;
    await m.submitRemotePassword();
    assert.deepEqual(t.calls, ['pin', 'send']);
    assert.equal(t.saved.size, 0);
    m.onRemoteEngineState('pending','first_frame','{"sequence":1}');
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(t.saved.has(t.alias), remember);
    m.endRemoteSession();
  }
  t.calls.length = 0;
  await m.connectRemote();
  assert.deepEqual(t.calls, ['pin','read','send']);
  assert.equal(m.remote.passwordDraft, '');
  await m.forgetRemotePassword();
  assert.equal(t.saved.size,0);
});

test('only explicit desktop rejection drops a saved value and goes straight to manual retry', async () => {
  for (const code of ['auth_failed','transport_lost','ssh_auth_failed','auth_failed_unknown',
    'handshake_timeout','channel_open_failed','subsystem_not_allowed','handle_stale']) {
    const t = passwordTrial(), m = t.model;
    t.saved.set(t.alias,'fixture');
    t.bridge.result = {ok:false, code, payload:'{}'};
    await m.connectRemote();
    assert.deepEqual(t.calls,['pin','read','send','close']);
    assert.equal(t.saved.has(t.alias), code !== 'auth_failed');
    assert.equal(remoteErrorSpec(normalizeRemoteError(code)).clearsPassword, code === 'auth_failed');
    if (code === 'ssh_auth_failed') assert.equal(m.remote.errorKey, 'remote.errDeviceAuthFailed');
    if (code === 'auth_failed_unknown') assert.equal(m.remote.errorKey, 'errors.unknown');
    if (code === 'auth_failed') {
      assert.ok(m.remote.passwordPrompt && !m.remote.rememberPassword);
      m.remote.passwordDraft = 'new-entry';
      t.bridge.result = null;
      await m.submitRemotePassword();
      assert.deepEqual(t.calls,['pin','read','send','close','pin','send']);
      assert.equal(m.remote.sessionState,'authenticating');
    } else {
      assert.equal(m.remote.passwordPrompt, false);
    }
  }
});

test('wait for real pixels is bounded and terminal callbacks cannot replay or save the draft', async () => {
  for (const outcome of ['timeout', 'closed', 'background']) {
    const t = passwordTrial(), m = t.model;
    await Promise.all([m.connectRemote(), m.connectRemote()]);
    m.remote.passwordDraft = 'fixture';
    m.remote.rememberPassword = true;
    await m.submitRemotePassword();
    await m.connectRemote();
    assert.equal(m.remote.sessionState, 'authenticating');
    assert.deepEqual(t.calls, ['pin','send']);
    const deadline = m.remoteFirstFrameDeadline;
    assert.ok(deadline > Date.now());
    t.bridge.frameStats = () => ({ ok:true, payload:'{"presented":false,"sequence":1,"status":0}' });
    m.checkRemoteFirstFrame(deadline - 1);
    assert.equal(m.remote.sessionState, 'authenticating');
    if (outcome === 'timeout') {
      m.checkRemoteFirstFrame(deadline);
      assert.equal(m.remote.errorKey, 'remote.errConnectTimeout');
    } else if (outcome === 'closed') {
      m.onRemoteEngineState('pending', 'closed', '{"code":"transport_lost"}');
      assert.equal(m.remote.errorKey, 'remote.errTransportLost');
    } else {
      m.onBackground();
      assert.equal(m.remote.sessionState, 'idle');
    }
    m.onRemoteEngineState('pending', 'first_frame', '{"sequence":1}');
    m.checkRemoteFirstFrame(deadline + 1);
    assert.deepEqual(t.calls, ['pin','send','close']);
    assert.ok(!t.timer && !m.pendingPassword && !m.remote.sessionId && !m.remoteFirstFrameDeadline);
    assert.equal(t.saved.size, 0);
    assert.notEqual(m.remote.sessionState, 'connected');
  }
});

test('missed first-frame callback recovers from the presenter or a later native frame', async () => {
  for (const source of ['presenter', 'event']) {
    const t = passwordTrial(), m = t.model;
    t.saved.set(t.alias, 'fixture');
    await m.connectRemote();
    const payload = '{"sequence":2,"status":2,"presented":true,"width":1440,"height":900}';
    if (source === 'presenter') {
      t.bridge.frameStats = () => ({ ok:true, payload });
      m.checkRemoteFirstFrame(Date.now());
    } else {
      m.onRemoteEngineState('pending', 'frame', payload);
    }
    assert.equal(m.remote.sessionState, 'connected');
    assert.equal(m.remote.frameWidth, 1440);
    assert.equal(m.remote.frameSequence, 2);
    assert.equal(m.remoteFirstFrameDeadline, 0);
    m.onRemoteEngineState('pending', 'error', '{"code":"transport_lost"}');
    m.onRemoteEngineState('pending', 'closed', '{"code":"transport_lost"}');
    assert.ok(t.timer && m.remote.reconnecting);
    m.refreshDevices = async () => {};
    t.timer();
    t.timer = null;
    await new Promise(resolve => setImmediate(resolve));
    m.onRemoteEngineState('pending', 'first_frame', '{"sequence":1}');
    assert.equal(m.remote.sessionState, 'connected');
    assert.equal(m.remote.resumeControlNotice, true);
    m.onRemoteEngineState('pending', 'closed', '{"code":"transport_lost"}');
    assert.equal(m.remote.errorKey, 'remote.errTransportLost');
    assert.ok(!t.timer && !m.remote.reconnecting, 'a repeated immediate drop cannot start a retry loop');
    assert.deepEqual(t.calls, ['pin','read','send','close','pin','read','send','close']);
  }
});

test('a timeout after manual password submission ends the attempt without saving or replaying', async () => {
  const t = passwordTrial(), m = t.model;
  await m.connectRemote();
  m.remote.passwordDraft = 'fixture';
  m.remote.rememberPassword = true;
  t.bridge.result = { ok: false, code: 'handshake_timeout', payload: '{}' };
  await m.submitRemotePassword();
  assert.deepEqual(t.calls, ['pin', 'send', 'close']);
  assert.equal(m.remote.errorKey, 'remote.errConnectTimeout');
  assert.equal(m.remote.passwordDraft, '');
  assert.equal(m.remote.passwordPrompt, false);
  assert.equal(t.saved.size, 0);
});

test('manual desktop entry pins once and rechecks the live binding before sending', async () => {
  for (const outcome of ['ready', 'timeout', 'key', 'revoked', 'replaced', 'cancel']) {
    const t = passwordTrial(), m = t.model;
    await m.connectRemote();
    assert.deepEqual(t.calls, []);
    let finish;
    t.bridge.preparePassword = id => {
      assert.equal(id, 'pending');
      t.calls.push('pin');
      return new Promise(resolve => { finish = resolve; });
    };
    m.remote.passwordDraft = 'fixture';
    m.remote.rememberPassword = true;
    const attempt = m.submitRemotePassword();
    await m.submitRemotePassword();
    assert.equal(m.remote.passwordDraft, '');
    assert.equal(m.remote.passwordPrompt, false);
    assert.deepEqual(t.calls, ['pin']);
    if (outcome === 'key') t.digest = sha256Hex('another key');
    if (outcome === 'revoked') t.target.grant.remote = 'deny';
    if (outcome === 'cancel') m.endRemoteSession();
    if (outcome === 'replaced') {
      m.remoteSessions.adopt(m.remoteSessions.beginAttempt(), 'new');
      m.remote.sessionId = 'new';
    }
    finish(outcome === 'timeout' ? {ok:false, code:'handshake_timeout'} : {ok:true});
    await attempt;
    assert.deepEqual(t.calls, outcome === 'ready' ? ['pin','send'] : ['pin','close'], outcome);
    assert.equal(t.saved.size, 0);
    if (outcome === 'timeout') assert.equal(m.remote.errorKey, 'remote.errConnectTimeout');
    if (outcome === 'replaced') assert.equal(m.remoteSessions.current(), 'new');
  }
});

test('saved value stays sealed on failed SSH or changed pairing, and is never sent after cancellation', async () => {
  for (const failure of ['host','key','expiry','cancel']) {
    const t = passwordTrial(), m = t.model;
    t.saved.set(t.alias,'fixture');
    t.bridge.preparePassword = async () => {
      if (failure === 'host') return {ok:false, code:'host_key_mismatch'};
      if (failure === 'key') t.digest = sha256Hex('another key');
      if (failure === 'expiry') m.verified.expiresAtMs = Date.now() - 1;
      return {ok:true};
    };
    t.secureStore.getSecret = async () => {
      assert.equal(failure,'cancel');
      m.endRemoteSession();
      return 'fixture';
    };
    await m.connectRemote();
    assert.deepEqual(t.calls,['close']);
    assert.equal(t.saved.size,1);
  }
});

test('signed revocation forgets only the revoked computer, clearing local credentials removes the rest', async () => {
  const t = passwordTrial(), m = t.model;
  t.saved.set(t.alias,'fixture');
  const other = {...t.target,target_id:'other'};
  t.saved.set(t.desktopAlias(t.trust,other,t.digest),'fixture');
  m.verified.targets = [other];
  await m.pruneDesktopPasswords(m.verified);
  assert.equal(t.saved.size,1);
  assert.equal(t.saved.has(t.alias),false);
  await m.forgetRemotePassword(true);
  assert.equal(t.saved.size,0);
});
