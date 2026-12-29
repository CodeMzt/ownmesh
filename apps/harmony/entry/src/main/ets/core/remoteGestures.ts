// SPDX-License-Identifier: GPL-3.0-or-later
// Touch gesture recognizer for the mobile remote surface (07 §3.6). One gesture
// produces one kind of action: pointer move, click, drag, scroll or local
// zoom/pan. Time is injected so the rules run in Node tests.
//
// Touchpad (controlling): one finger moves the pointer, tap = left click, two
// quick taps = double click, tap then hold-and-move = drag, long press or a
// two-finger tap = right click, two-finger slide = wheel, pinch = local zoom.
// View (view only): one finger pans, pinch zooms, double tap toggles fit/zoom.

export type GestureMode = 'touchpad' | 'view';

export interface TouchPoint {
  id: number;
  x: number;
  y: number;
}

export type GestureActionKind =
  'move' | 'click' | 'right_click' | 'drag_start' | 'drag_move' | 'drag_end' | 'scroll' | 'zoom' | 'pan' |
  'toggle_zoom';

export interface GestureAction {
  kind: GestureActionKind;
  dx: number;
  dy: number;
  factor: number;
  cx: number;
  cy: number;
  steps: number;
}

export const TAP_MAX_MS: number = 260;
export const TAP_SLOP_VP: number = 10;
export const DOUBLE_TAP_MS: number = 320;
export const DOUBLE_TAP_SLOP_VP: number = 36;
export const LONG_PRESS_MS: number = 560;
export const PINCH_SLOP_VP: number = 26;
export const SCROLL_SLOP_VP: number = 10;
export const SCROLL_STEP_VP: number = 18;
export const MAX_SCROLL_STEPS: number = 6;

type Phase = 'idle' | 'one' | 'two' | 'done';
type OneKind = 'pending' | 'move' | 'drag' | 'long_pressed';
type TwoKind = 'pending' | 'pinch' | 'scroll';

function action(kind: GestureActionKind): GestureAction {
  return { kind: kind, dx: 0, dy: 0, factor: 1, cx: 0, cy: 0, steps: 0 };
}

function distance(a: TouchPoint, b: TouchPoint): number {
  const dx = a.x - b.x;
  const dy = a.y - b.y;
  return Math.sqrt(dx * dx + dy * dy);
}

export class GestureRecognizer {
  private mode: GestureMode = 'view';
  private phase: Phase = 'idle';
  private oneKind: OneKind = 'pending';
  private twoKind: TwoKind = 'pending';
  private startMs: number = 0;
  private startX: number = 0;
  private startY: number = 0;
  private lastX: number = 0;
  private lastY: number = 0;
  private maxTravel: number = 0;
  private armedDrag: boolean = false;
  private lastTapEndMs: number = -100000;
  private lastTapX: number = 0;
  private lastTapY: number = 0;
  private twoStartDist: number = 0;
  private twoLastDist: number = 0;
  private twoStartCx: number = 0;
  private twoStartCy: number = 0;
  private twoLastCx: number = 0;
  private twoLastCy: number = 0;
  private scrollAccum: number = 0;
  private twoTravel: number = 0;

  setMode(mode: GestureMode): GestureAction[] {
    const out = this.cancel();
    this.mode = mode;
    this.lastTapEndMs = -100000;
    return out;
  }

  currentMode(): GestureMode {
    return this.mode;
  }

  isDragging(): boolean {
    return this.phase === 'one' && this.oneKind === 'drag';
  }

  // Ends any gesture; a held drag button is always released.
  cancel(): GestureAction[] {
    const out: GestureAction[] = [];
    if (this.isDragging()) {
      out.push(action('drag_end'));
    }
    this.phase = 'idle';
    this.oneKind = 'pending';
    this.twoKind = 'pending';
    this.armedDrag = false;
    return out;
  }

  down(touches: TouchPoint[], nowMs: number): GestureAction[] {
    const out: GestureAction[] = [];
    if (touches.length === 0) {
      return out;
    }
    if (touches.length === 1 && this.phase === 'idle') {
      this.phase = 'one';
      this.oneKind = 'pending';
      this.startMs = nowMs;
      this.startX = touches[0].x;
      this.startY = touches[0].y;
      this.lastX = touches[0].x;
      this.lastY = touches[0].y;
      this.maxTravel = 0;
      const sinceTap = nowMs - this.lastTapEndMs;
      const near = Math.abs(touches[0].x - this.lastTapX) + Math.abs(touches[0].y - this.lastTapY) <= DOUBLE_TAP_SLOP_VP;
      this.armedDrag = sinceTap <= DOUBLE_TAP_MS && near;
      return out;
    }
    if (touches.length >= 2 && (this.phase === 'one' || this.phase === 'idle')) {
      if (this.isDragging()) {
        out.push(action('drag_end'));
      }
      if (this.phase === 'one' && this.oneKind !== 'pending') {
        // A finger joined a gesture that already acted: ignore the rest of it.
        this.phase = 'done';
        return out;
      }
      if (this.phase === 'idle') {
        this.startMs = nowMs;
      }
      this.phase = 'two';
      this.twoKind = 'pending';
      this.twoStartDist = distance(touches[0], touches[1]);
      this.twoLastDist = this.twoStartDist;
      this.twoStartCx = (touches[0].x + touches[1].x) / 2;
      this.twoStartCy = (touches[0].y + touches[1].y) / 2;
      this.twoLastCx = this.twoStartCx;
      this.twoLastCy = this.twoStartCy;
      this.scrollAccum = 0;
      this.twoTravel = 0;
      return out;
    }
    if (touches.length >= 3 && this.phase === 'two') {
      this.phase = 'done';
    }
    return out;
  }

  move(touches: TouchPoint[], _nowMs: number): GestureAction[] {
    const out: GestureAction[] = [];
    if (this.phase === 'one' && touches.length >= 1) {
      const x = touches[0].x;
      const y = touches[0].y;
      const dx = x - this.lastX;
      const dy = y - this.lastY;
      this.maxTravel = Math.max(this.maxTravel, Math.abs(x - this.startX) + Math.abs(y - this.startY));
      if (this.oneKind === 'pending' && this.maxTravel > TAP_SLOP_VP) {
        if (this.mode === 'touchpad' && this.armedDrag) {
          this.oneKind = 'drag';
          out.push(action('drag_start'));
        } else {
          this.oneKind = 'move';
        }
        // Include the distance travelled while the gesture was undecided.
        const first = action(this.oneKind === 'drag' ? 'drag_move' : (this.mode === 'touchpad' ? 'move' : 'pan'));
        first.dx = x - this.startX;
        first.dy = y - this.startY;
        out.push(first);
      } else if (this.oneKind === 'move' || this.oneKind === 'drag') {
        if (dx !== 0 || dy !== 0) {
          const a = action(this.oneKind === 'drag' ? 'drag_move' : (this.mode === 'touchpad' ? 'move' : 'pan'));
          a.dx = dx;
          a.dy = dy;
          out.push(a);
        }
      }
      this.lastX = x;
      this.lastY = y;
      return out;
    }
    if (this.phase === 'two' && touches.length >= 2) {
      const dist = distance(touches[0], touches[1]);
      const cx = (touches[0].x + touches[1].x) / 2;
      const cy = (touches[0].y + touches[1].y) / 2;
      this.twoTravel = Math.max(this.twoTravel,
        Math.abs(cx - this.twoStartCx) + Math.abs(cy - this.twoStartCy) + Math.abs(dist - this.twoStartDist));
      if (this.twoKind === 'pending') {
        if (Math.abs(dist - this.twoStartDist) > PINCH_SLOP_VP) {
          this.twoKind = 'pinch';
        } else if (this.mode === 'touchpad' && Math.abs(cy - this.twoStartCy) > SCROLL_SLOP_VP) {
          this.twoKind = 'scroll';
          this.scrollAccum = cy - this.twoStartCy;
          this.twoLastCy = cy;
        } else if (this.mode === 'view' &&
          Math.abs(cx - this.twoStartCx) + Math.abs(cy - this.twoStartCy) > SCROLL_SLOP_VP) {
          this.twoKind = 'pinch';
        }
      } else if (this.twoKind === 'scroll') {
        this.scrollAccum += cy - this.twoLastCy;
      }
      if (this.twoKind === 'pinch') {
        if (dist !== this.twoLastDist || cx !== this.twoLastCx || cy !== this.twoLastCy) {
          // Measure the whole gesture from touch-down. A clamped frame must
          // never become the anchor for the next zoom or centroid movement.
          const z = action('zoom');
          z.factor = this.twoStartDist > 0 ? dist / this.twoStartDist : 1;
          z.cx = this.twoStartCx;
          z.cy = this.twoStartCy;
          z.dx = cx - this.twoStartCx;
          z.dy = cy - this.twoStartCy;
          out.push(z);
        }
      } else if (this.twoKind === 'scroll') {
        const steps = Math.trunc(this.scrollAccum / SCROLL_STEP_VP);
        if (steps !== 0) {
          this.scrollAccum -= steps * SCROLL_STEP_VP;
          const s = action('scroll');
          // Natural scrolling: fingers moving up scroll the content down.
          s.steps = Math.max(-MAX_SCROLL_STEPS, Math.min(MAX_SCROLL_STEPS, -steps));
          out.push(s);
        }
      }
      if (this.twoKind !== 'pending') {
        this.twoLastDist = dist;
        this.twoLastCx = cx;
        this.twoLastCy = cy;
      }
    }
    return out;
  }

  // remaining: touches still down after this event.
  up(remaining: number, nowMs: number): GestureAction[] {
    const out: GestureAction[] = [];
    if (this.phase === 'one' && remaining === 0) {
      const duration = nowMs - this.startMs;
      if (this.oneKind === 'drag') {
        out.push(action('drag_end'));
      } else if (this.oneKind === 'pending' && duration <= TAP_MAX_MS && this.maxTravel <= TAP_SLOP_VP) {
        if (this.mode === 'touchpad') {
          out.push(action('click'));
        } else if (this.armedDrag) {
          const t = action('toggle_zoom');
          t.cx = this.startX;
          t.cy = this.startY;
          out.push(t);
        }
        // A completed double tap does not arm a third tap.
        this.lastTapEndMs = this.armedDrag ? -100000 : nowMs;
        this.lastTapX = this.startX;
        this.lastTapY = this.startY;
      }
      this.phase = 'idle';
      this.oneKind = 'pending';
      this.armedDrag = false;
      return out;
    }
    if (this.phase === 'two' && remaining <= 1) {
      if (remaining === 0 && this.twoKind === 'pending' && this.mode === 'touchpad' &&
        nowMs - this.startMs <= TAP_MAX_MS * 1.5 && this.twoTravel <= TAP_SLOP_VP * 2) {
        out.push(action('right_click'));
      }
      // Lifting one finger ends the two-finger gesture without starting another.
      this.phase = remaining === 0 ? 'idle' : 'done';
      this.twoKind = 'pending';
      return out;
    }
    if (this.phase === 'done' && remaining === 0) {
      this.phase = 'idle';
    }
    return out;
  }

  // Called by a timer after LONG_PRESS_MS: fires one right click for a still finger.
  tick(nowMs: number): GestureAction[] {
    const out: GestureAction[] = [];
    if (this.mode === 'touchpad' && this.phase === 'one' && this.oneKind === 'pending' && !this.armedDrag &&
      nowMs - this.startMs >= LONG_PRESS_MS && this.maxTravel <= TAP_SLOP_VP) {
      this.oneKind = 'long_pressed';
      out.push(action('right_click'));
    }
    return out;
  }
}
