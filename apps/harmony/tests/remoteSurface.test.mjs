// SPDX-License-Identifier: GPL-3.0-or-later
// Node tests for the fixed mobile remote surface: viewport math, touch gesture
// classification and ordered input with guaranteed release (07 §3.6).
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  emptyViewport, resizeViewport, viewLayout, zoomAt, panBy, fitToScreen, followPointer, remoteToView, viewToRemote,
  touchpadDelta, maxZoom, fillZoom,
} from '../entry/src/main/ets/core/remoteViewport.ts';
import { GestureRecognizer, LONG_PRESS_MS } from '../entry/src/main/ets/core/remoteGestures.ts';
import {
  InputQueue, MAX_QUEUED_OPS, textKeysyms, physicalKeysym, KEYSYM_CONTROL_L, KEYSYM_RETURN, KEYSYM_BACKSPACE,
  BUTTON_LEFT, BUTTON_RIGHT,
} from '../entry/src/main/ets/core/remoteInput.ts';

const kinds = (actions) => actions.map((a) => a.kind);
const pt = (x, y, id = 0) => ({ id, x, y });

test('portrait phone keeps the whole frame inside one fixed viewport', () => {
  const v = resizeViewport(emptyViewport(), 390, 700, 1920, 1080);
  const l = viewLayout(v);
  assert.ok(l.contentW <= 390.0001 && l.contentH <= 700.0001);
  assert.equal(l.offsetY, 0, 'the free space below the desktop stays usable as a touchpad');
  // Panning a fitted frame never moves it.
  const p = panBy(v, 0, -500);
  assert.equal(viewLayout(p).offsetY, l.offsetY);
});

test('pinch zoom keeps the focal point and clamps to the frame edges', () => {
  const v = resizeViewport(emptyViewport(), 390, 700, 1920, 1080);
  const before = viewToRemote(v, 200, 45);
  const z = zoomAt(v, 4, 200, 45);
  const after = viewToRemote(z, 200, 45);
  assert.ok(Math.abs(before.x - after.x) < 0.5 && Math.abs(before.y - after.y) < 0.5);
  const far = panBy(z, 100000, 100000);
  const l = viewLayout(far);
  assert.ok(l.offsetX <= 0 && l.offsetX >= 390 - l.contentW - 1e-6);
  assert.ok(zoomAt(v, 1000, 0, 0).zoom <= maxZoom(v));
  assert.equal(fitToScreen(z).zoom, 1);
});

test('rotation keeps the same remote point centered', () => {
  let v = resizeViewport(emptyViewport(), 390, 700, 1920, 1080);
  v = zoomAt(v, 4, 300, 350);
  const center = viewToRemote(v, 195, 350);
  const rotated = resizeViewport(v, 700, 390, 1920, 1080);
  const c2 = viewToRemote(rotated, 350, 195);
  assert.ok(Math.abs(center.x - c2.x) < 2 && Math.abs(center.y - c2.y) < 2);
});

test('Fill covers the wide phone and recalculates after rotation without stretching', () => {
  const v = resizeViewport(emptyViewport(), 820, 360, 1920, 1080);
  const wide = resizeViewport(v, 820, 360, 1920, 1080, 'fill');
  assert.equal(wide.zoom, fillZoom(v));
  assert.equal(viewLayout(wide).contentW, 820);
  assert.ok(viewLayout(wide).contentH > 360);
  const tall = resizeViewport(wide, 360, 730, 1920, 1080, 'fill');
  assert.equal(viewLayout(tall).contentH, 730);
  assert.ok(viewLayout(tall).contentW > 360);
  assert.equal(viewLayout(fitToScreen(tall)).contentW, 360);
});

test('keyboard leaves text at the same scale and brings the active pointer into view', () => {
  const wide = resizeViewport(emptyViewport(), 792, 374, 1920, 1080);
  const typing = resizeViewport(wide, 862, 116, 1920, 1080, 'keyboard');
  const moved = followPointer(typing, 1400, 960);
  assert.ok(Math.abs(viewLayout(moved).scale - viewLayout(wide).scale) < 1e-6);
  const p = remoteToView(moved, 1400, 960);
  assert.ok(p.y >= 0 && p.y <= moved.viewH && p.x >= 0 && p.x <= moved.viewW);
});

test('a slow pinch with a moving center keeps the desktop detail between both fingers', () => {
  const g = new GestureRecognizer();
  let v = resizeViewport(emptyViewport(), 640, 360, 1920, 1080);
  const original = viewToRemote(v, 300, 180);
  g.down([pt(250, 180, 1), pt(350, 180, 2)], 0);
  assert.deepEqual(g.move([pt(240, 180, 1), pt(360, 180, 2)], 10), []);
  for (const a of g.move([pt(240, 185, 1), pt(400, 185, 2)], 20)) {
    if (a.kind === 'zoom') v = zoomAt(v, a.factor, a.cx, a.cy, a.dx, a.dy);
  }
  assert.equal(v.zoom, 1.6);
  const center = remoteToView(v, original.x, original.y);
  assert.ok(Math.abs(center.x - 320) < 0.01 && Math.abs(center.y - 185) < 0.01);
});

test('zoomed view follows the pointer to the edge', () => {
  let v = resizeViewport(emptyViewport(), 390, 700, 1920, 1080);
  v = zoomAt(v, 4, 0, 350);
  const moved = followPointer(v, 1900, 540);
  const p = remoteToView(moved, 1900, 540);
  assert.ok(p.x <= 390 && p.x >= 0, `pointer visible at ${p.x}`);
});

test('touchpad speed does not depend on zoom level', () => {
  const v = resizeViewport(emptyViewport(), 390, 700, 1920, 1080);
  const z = zoomAt(v, 4, 195, 350);
  const a = touchpadDelta(v, 10, 0);
  const b = touchpadDelta(z, 10, 0);
  // At 4x the pointer covers a quarter of the remote pixels: same on-screen speed.
  assert.ok(Math.abs(a.x / b.x - 4) < 0.01);
});

test('tap clicks, a second quick tap double clicks, tap-hold-move drags', () => {
  const g = new GestureRecognizer();
  g.setMode('touchpad');
  assert.deepEqual(kinds(g.down([pt(100, 100)], 0)), []);
  assert.deepEqual(kinds(g.up(0, 80)), ['click']);
  g.down([pt(102, 101)], 200);
  assert.deepEqual(kinds(g.up(0, 260)), ['click']);
  // A third tap right after the double tap is a plain click again.
  g.down([pt(100, 100)], 1000);
  g.up(0, 1050);
  g.down([pt(101, 100)], 1150);
  const start = g.move([pt(140, 100)], 1200);
  assert.deepEqual(kinds(start), ['drag_start', 'drag_move']);
  assert.ok(g.isDragging());
  assert.deepEqual(kinds(g.move([pt(150, 110)], 1220)), ['drag_move']);
  assert.deepEqual(kinds(g.up(0, 1300)), ['drag_end']);
});

test('one finger moves the pointer and never clicks', () => {
  const g = new GestureRecognizer();
  g.setMode('touchpad');
  g.down([pt(10, 10)], 0);
  const out = g.move([pt(40, 10)], 30);
  assert.deepEqual(kinds(out), ['move']);
  assert.equal(out[0].dx, 30);
  assert.deepEqual(kinds(g.up(0, 60)), []);
});

test('long press and two-finger tap right click once', () => {
  const g = new GestureRecognizer();
  g.setMode('touchpad');
  g.down([pt(50, 50)], 0);
  assert.deepEqual(kinds(g.tick(LONG_PRESS_MS - 1)), []);
  assert.deepEqual(kinds(g.tick(LONG_PRESS_MS)), ['right_click']);
  assert.deepEqual(kinds(g.tick(LONG_PRESS_MS + 100)), []);
  assert.deepEqual(kinds(g.up(0, LONG_PRESS_MS + 200)), []);

  g.down([pt(50, 50, 1)], 2000);
  g.down([pt(50, 50, 1), pt(90, 50, 2)], 2020);
  g.up(1, 2100);
  // The remaining finger lifting does not add another action.
  assert.deepEqual(kinds(g.up(0, 2110)), []);
  g.down([pt(50, 50, 1), pt(90, 50, 2)], 3000);
  assert.deepEqual(kinds(g.up(0, 3100)), ['right_click']);
});

test('two fingers either scroll or zoom, never both', () => {
  const g = new GestureRecognizer();
  g.setMode('touchpad');
  g.down([pt(100, 300, 1), pt(160, 300, 2)], 0);
  const scroll = [...g.move([pt(100, 260, 1), pt(160, 260, 2)], 20), ...g.move([pt(100, 220, 1), pt(160, 220, 2)], 40)];
  assert.ok(scroll.length > 0 && scroll.every((a) => a.kind === 'scroll'));
  assert.ok(scroll.every((a) => a.steps > 0), 'fingers up scroll the content down');
  // Spreading the fingers now keeps scrolling only.
  const later = g.move([pt(60, 220, 1), pt(200, 220, 2)], 60);
  assert.ok(later.every((a) => a.kind === 'scroll'));
  g.up(0, 100);

  g.down([pt(100, 300, 1), pt(160, 300, 2)], 1000);
  const pinch = g.move([pt(60, 300, 1), pt(200, 300, 2)], 1020);
  assert.ok(pinch.some((a) => a.kind === 'zoom') && pinch.every((a) => a.kind === 'zoom' || a.kind === 'pan'));
});

test('a finger joining an active drag releases the button', () => {
  const g = new GestureRecognizer();
  g.setMode('touchpad');
  g.down([pt(10, 10)], 0);
  g.up(0, 50);
  g.down([pt(10, 10)], 120);
  g.move([pt(40, 10)], 140);
  assert.ok(g.isDragging());
  assert.deepEqual(kinds(g.down([pt(40, 10, 0), pt(80, 10, 1)], 160)), ['drag_end']);
  assert.ok(!g.isDragging());
  assert.deepEqual(kinds(g.cancel()), []);
});

test('view-only gestures pan and zoom but never click', () => {
  const g = new GestureRecognizer();
  g.setMode('view');
  g.down([pt(10, 10)], 0);
  assert.deepEqual(kinds(g.up(0, 50)), []);
  g.down([pt(12, 10)], 150);
  assert.deepEqual(kinds(g.up(0, 200)), ['toggle_zoom']);
  g.down([pt(10, 10)], 1000);
  assert.deepEqual(kinds(g.move([pt(60, 10)], 1020)), ['pan']);
  g.down([pt(10, 10, 0), pt(30, 10, 1)], 1040);
  g.up(0, 1100);
  g.down([pt(10, 10, 0), pt(30, 10, 1)], 3000);
  assert.deepEqual(kinds(g.up(0, 3100)), []);
  assert.deepEqual(kinds(g.tick(10000)), []);
});

test('switching to view-only mid-drag releases the button', () => {
  const g = new GestureRecognizer();
  g.setMode('touchpad');
  g.down([pt(10, 10)], 0);
  g.up(0, 50);
  g.down([pt(10, 10)], 120);
  g.move([pt(40, 10)], 140);
  assert.deepEqual(kinds(g.setMode('view')), ['drag_end']);
});

test('input queue coalesces moves but keeps button and key order', () => {
  const q = new InputQueue();
  q.move(0.4, 0);
  q.move(0.4, 0);
  q.move(0.4, 0);
  q.move(5, 2);
  q.setButtons(BUTTON_LEFT);
  q.move(3, 0);
  q.move(4, 0);
  q.setButtons(0);
  const ops = [];
  for (let op = q.take(); op !== null; op = q.take()) ops.push(op);
  assert.deepEqual(ops.map((o) => [o.buttons, o.dx, o.dy]), [[0, 6, 2], [1, 0, 0], [1, 7, 0], [0, 0, 0]]);
});

test('release returns held buttons and keys even after queued work is dropped', () => {
  const q = new InputQueue();
  q.setButtons(BUTTON_LEFT);
  q.key(KEYSYM_CONTROL_L, true);
  q.move(10, 10);
  const release = q.releaseAll();
  assert.equal(q.size(), 0);
  assert.deepEqual(release.map((o) => [o.kind, o.buttons, o.keysym, o.down]),
    [['pointer', 0, 0, false], ['key', 0, KEYSYM_CONTROL_L, false]]);
  assert.deepEqual(q.releaseAll(), []);
});

test('clicks and shortcut taps press and release in order', () => {
  const q = new InputQueue();
  q.click(BUTTON_RIGHT);
  q.tap(0x63, [KEYSYM_CONTROL_L]);
  const ops = [];
  for (let op = q.take(); op !== null; op = q.take()) ops.push(op);
  assert.deepEqual(ops.map((o) => (o.kind === 'pointer' ? 'p' + o.buttons : (o.down ? '+' : '-') + o.keysym.toString(16))),
    ['p4', 'p0', '+ffe3', '+63', '-63', '-ffe3']);
  assert.deepEqual(q.heldKeys(), []);
});

test('committed IME text maps to keysyms; preview text is never passed in', () => {
  assert.deepEqual(textKeysyms('a中\n'), [0x61, 0x01004e2d, KEYSYM_RETURN]);
  assert.deepEqual(textKeysyms('é😀'), [0xe9, 0x0101f600]);
  assert.deepEqual(textKeysyms('\u0000\u0007'), []);
});

test('physical keyboard keys map to X11 keysyms', () => {
  assert.equal(physicalKeysym(2017, 0x41), 0x41);
  assert.equal(physicalKeysym(2017, 0), 0x61);
  assert.equal(physicalKeysym(2055, 0), KEYSYM_BACKSPACE);
  assert.equal(physicalKeysym(2072, 0), KEYSYM_CONTROL_L);
  assert.equal(physicalKeysym(2101, 0), 0xffbe + 11);
  assert.equal(physicalKeysym(2064, 0), 0x2f);
  assert.equal(physicalKeysym(9999, 0), 0);
});

test('R2-#1: full 256-slot queue never drops button or key releases and keeps held state consistent', () => {
  // 1) Queue filled entirely with barrier ops while holding left button and Ctrl:
  //    releases must still be enqueued, while new presses are dropped without corrupting held state.
  const q = new InputQueue();
  q.setButtons(BUTTON_LEFT);
  q.key(KEYSYM_CONTROL_L, true);
  while (q.size() < MAX_QUEUED_OPS) {
    q.moveExact(1, 0);
  }
  assert.equal(q.size(), MAX_QUEUED_OPS);

  // Attempting a new press on a full barrier queue drops it without mutating held state.
  q.key(0x61, true);
  q.setButtons(BUTTON_LEFT | BUTTON_RIGHT);
  assert.equal(q.overflowed(), true);
  assert.equal(q.heldButtons(), BUTTON_LEFT);
  assert.deepEqual(q.heldKeys(), [KEYSYM_CONTROL_L]);

  // Releasing held button and held key must NEVER be dropped even past MAX_QUEUED_OPS.
  q.setButtons(0);
  q.key(KEYSYM_CONTROL_L, false);
  assert.equal(q.heldButtons(), 0);
  assert.deepEqual(q.heldKeys(), []);

  const drained = [];
  for (let op = q.take(); op !== null; op = q.take()) drained.push(op);
  const tail = drained.slice(-2);
  assert.equal(tail[0].kind, 'pointer');
  assert.equal(tail[0].buttons, 0);
  assert.equal(tail[1].kind, 'key');
  assert.equal(tail[1].keysym, KEYSYM_CONTROL_L);
  assert.equal(tail[1].down, false);

  // 2) Queue containing non-barrier pure moves evicts a move to fit new events within MAX_QUEUED_OPS.
  const q2 = new InputQueue();
  q2.setButtons(BUTTON_LEFT);
  while (q2.size() + 2 <= MAX_QUEUED_OPS) {
    q2.move(1, 0);
    q2.moveExact(0, 1);
  }
  while (q2.size() < MAX_QUEUED_OPS) {
    q2.move(1, 0);
  }
  assert.equal(q2.size(), MAX_QUEUED_OPS);
  q2.setButtons(0);
  assert.equal(q2.heldButtons(), 0);
  assert.ok(q2.size() <= MAX_QUEUED_OPS);
  const drained2 = [];
  for (let op = q2.take(); op !== null; op = q2.take()) drained2.push(op);
  const lastOp = drained2[drained2.length - 1];
  assert.equal(lastOp.kind, 'pointer');
  assert.equal(lastOp.buttons, 0);
});
