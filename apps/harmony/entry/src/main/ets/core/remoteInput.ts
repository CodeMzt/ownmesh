// SPDX-License-Identifier: GPL-3.0-or-later
// Ordered remote input for the mobile surface (07 §3.6, 09 §3.5). Pointer moves
// are coalesced while the native call is in flight; button changes and keys keep
// their order. The queue tracks held buttons and keys so focus loss, release of
// control or a cancelled gesture can always send the matching release.

export interface InputOp {
  kind: 'pointer' | 'key';
  buttons: number;
  dx: number;
  dy: number;
  keysym: number;
  down: boolean;
  barrier: boolean;
}

export const BUTTON_LEFT: number = 1;
export const BUTTON_MIDDLE: number = 2;
export const BUTTON_RIGHT: number = 4;
export const WHEEL_UP: number = 8;
export const WHEEL_DOWN: number = 16;
export const MAX_QUEUED_OPS: number = 256;

export const KEYSYM_BACKSPACE: number = 0xff08;
export const KEYSYM_TAB: number = 0xff09;
export const KEYSYM_RETURN: number = 0xff0d;
export const KEYSYM_ESCAPE: number = 0xff1b;
export const KEYSYM_HOME: number = 0xff50;
export const KEYSYM_LEFT: number = 0xff51;
export const KEYSYM_UP: number = 0xff52;
export const KEYSYM_RIGHT: number = 0xff53;
export const KEYSYM_DOWN: number = 0xff54;
export const KEYSYM_PAGE_UP: number = 0xff55;
export const KEYSYM_PAGE_DOWN: number = 0xff56;
export const KEYSYM_END: number = 0xff57;
export const KEYSYM_INSERT: number = 0xff63;
export const KEYSYM_DELETE: number = 0xffff;
export const KEYSYM_SHIFT_L: number = 0xffe1;
export const KEYSYM_SHIFT_R: number = 0xffe2;
export const KEYSYM_CONTROL_L: number = 0xffe3;
export const KEYSYM_CONTROL_R: number = 0xffe4;
export const KEYSYM_CAPS_LOCK: number = 0xffe5;
export const KEYSYM_META_L: number = 0xffe7;
export const KEYSYM_ALT_L: number = 0xffe9;
export const KEYSYM_ALT_R: number = 0xffea;
export const KEYSYM_SUPER_L: number = 0xffeb;
export const KEYSYM_SUPER_R: number = 0xffec;
export const KEYSYM_F1: number = 0xffbe;

function pointerOp(buttons: number, dx: number, dy: number, barrier: boolean): InputOp {
  return { kind: 'pointer', buttons: buttons, dx: dx, dy: dy, keysym: 0, down: false, barrier: barrier };
}

function keyOp(keysym: number, down: boolean): InputOp {
  return { kind: 'key', buttons: 0, dx: 0, dy: 0, keysym: keysym, down: down, barrier: true };
}

export class InputQueue {
  private ops: InputOp[] = [];
  private buttons: number = 0;
  private held: number[] = [];
  private remX: number = 0;
  private remY: number = 0;
  private dropped: boolean = false;

  size(): number {
    return this.ops.length;
  }

  heldButtons(): number {
    return this.buttons;
  }

  heldKeys(): number[] {
    return this.held.slice();
  }

  overflowed(): boolean {
    return this.dropped;
  }

  private push(op: InputOp, criticalRelease: boolean = false): boolean {
    if (this.ops.length >= MAX_QUEUED_OPS) {
      // First evict the latest non-barrier pure move so order of barriers stays intact.
      let evicted = false;
      for (let i = this.ops.length - 1; i >= 0; i--) {
        if (this.ops[i].kind === 'pointer' && !this.ops[i].barrier) {
          this.ops.splice(i, 1);
          evicted = true;
          this.dropped = true;
          break;
        }
      }
      if (!evicted && !criticalRelease) {
        // Never grow without bound for non-release events: keep order, report the drop.
        this.dropped = true;
        return false;
      }
    }
    this.ops.push(op);
    return true;
  }

  // Fractional remote-pixel deltas accumulate so slow finger movement is not lost.
  move(dx: number, dy: number): void {
    if (!Number.isFinite(dx) || !Number.isFinite(dy)) {
      return;
    }
    const tx = this.remX + dx;
    const ty = this.remY + dy;
    const ix = Math.trunc(tx);
    const iy = Math.trunc(ty);
    this.remX = tx - ix;
    this.remY = ty - iy;
    if (ix === 0 && iy === 0) {
      return;
    }
    const last = this.ops.length > 0 ? this.ops[this.ops.length - 1] : null;
    if (last !== null && last.kind === 'pointer' && !last.barrier && last.buttons === this.buttons) {
      last.dx += ix;
      last.dy += iy;
      return;
    }
    this.push(pointerOp(this.buttons, ix, iy, false));
  }

  // Integer relative move that never merges (used to place the pointer).
  moveExact(dx: number, dy: number): void {
    this.push(pointerOp(this.buttons, Math.round(dx), Math.round(dy), true));
  }

  setButtons(mask: number): void {
    const next = mask & 0xff;
    if (next === this.buttons) {
      return;
    }
    // Releasing one or more buttons without pressing a new button must never be dropped.
    const isRelease = (this.buttons & ~next) !== 0 && (next & ~this.buttons) === 0;
    if (!this.push(pointerOp(next, 0, 0, true), isRelease)) {
      return;
    }
    this.buttons = next;
  }

  click(button: number): void {
    const base = this.buttons & ~button;
    this.setButtons(base | button);
    this.setButtons(base);
  }

  wheel(steps: number): void {
    const n = Math.min(12, Math.abs(Math.trunc(steps)));
    const bit = steps > 0 ? WHEEL_DOWN : WHEEL_UP;
    for (let i = 0; i < n; i++) {
      this.click(bit);
    }
  }

  key(keysym: number, down: boolean): void {
    if (!Number.isInteger(keysym) || keysym <= 0 || keysym > 0xffffffff) {
      return;
    }
    const index = this.held.indexOf(keysym);
    if (!down) {
      if (index < 0) {
        return;
      }
      // Key release is always critical and must never be dropped on a full queue.
      this.push(keyOp(keysym, false), true);
      this.held.splice(index, 1);
      return;
    }
    if (!this.push(keyOp(keysym, true), false)) {
      return;
    }
    if (index < 0) {
      this.held.push(keysym);
    }
  }

  // Press and release keysym with the given modifiers held around it.
  tap(keysym: number, modifiers: number[]): void {
    for (let i = 0; i < modifiers.length; i++) {
      this.key(modifiers[i], true);
    }
    this.key(keysym, true);
    this.key(keysym, false);
    for (let i = modifiers.length - 1; i >= 0; i--) {
      this.key(modifiers[i], false);
    }
  }

  take(): InputOp | null {
    if (this.ops.length === 0) {
      return null;
    }
    const op = this.ops[0];
    this.ops.splice(0, 1);
    return op;
  }

  // Drops queued work and returns the ops that release every held button and key.
  releaseAll(): InputOp[] {
    this.ops = [];
    this.remX = 0;
    this.remY = 0;
    this.dropped = false;
    const out: InputOp[] = [];
    if (this.buttons !== 0) {
      this.buttons = 0;
      out.push(pointerOp(0, 0, 0, true));
    }
    for (let i = this.held.length - 1; i >= 0; i--) {
      out.push(keyOp(this.held[i], false));
    }
    this.held = [];
    return out;
  }
}

// Text committed by the input method becomes keysyms. Latin-1 maps directly and
// other code points use the X11 Unicode keysym range, as noVNC does.
export function textKeysyms(text: string): number[] {
  const out: number[] = [];
  for (const ch of text) {
    const cp = ch.codePointAt(0);
    if (cp === undefined) {
      continue;
    }
    if (cp === 0x0a || cp === 0x0d) {
      out.push(KEYSYM_RETURN);
    } else if (cp === 0x09) {
      out.push(KEYSYM_TAB);
    } else if (cp < 0x20 || (cp >= 0x7f && cp < 0xa0) || (cp >= 0xd800 && cp <= 0xdfff)) {
      continue;
    } else if (cp <= 0xff) {
      out.push(cp);
    } else if (cp <= 0x10ffff) {
      out.push(0x01000000 + cp);
    }
  }
  return out;
}

// HarmonyOS KeyCode values (@ohos.multimodalInput.keyCode) for a physical keyboard.
const KEYCODE_KEYSYM: Map<number, number> = new Map<number, number>([
  [2012, KEYSYM_UP], [2013, KEYSYM_DOWN], [2014, KEYSYM_LEFT], [2015, KEYSYM_RIGHT],
  [2045, KEYSYM_ALT_L], [2046, KEYSYM_ALT_R], [2047, KEYSYM_SHIFT_L], [2048, KEYSYM_SHIFT_R],
  [2049, KEYSYM_TAB], [2050, 0x20], [2054, KEYSYM_RETURN], [2055, KEYSYM_BACKSPACE],
  [2068, KEYSYM_PAGE_UP], [2069, KEYSYM_PAGE_DOWN], [2070, KEYSYM_ESCAPE], [2071, KEYSYM_DELETE],
  [2072, KEYSYM_CONTROL_L], [2073, KEYSYM_CONTROL_R], [2074, KEYSYM_CAPS_LOCK],
  [2076, KEYSYM_SUPER_L], [2077, KEYSYM_SUPER_R], [2081, KEYSYM_HOME], [2082, KEYSYM_END],
  [2083, KEYSYM_INSERT], [2119, KEYSYM_RETURN],
]);

const KEYCODE_PUNCT: Map<number, string> = new Map<number, string>([
  [2010, '*'], [2011, '#'], [2043, ','], [2044, '.'], [2056, '`'], [2057, '-'], [2058, '='],
  [2059, '['], [2060, ']'], [2061, '\\'], [2062, ';'], [2063, '\''], [2064, '/'], [2065, '@'], [2066, '+'],
  [2113, '/'], [2114, '*'], [2115, '-'], [2116, '+'], [2117, '.'],
]);

export function isModifierKeysym(keysym: number): boolean {
  return keysym >= KEYSYM_SHIFT_L && keysym <= KEYSYM_SUPER_R;
}

// Maps a physical key to a keysym. `unicode` is the character reported by the
// system for printable keys (0 when absent). Returns 0 for unmapped keys.
export function physicalKeysym(keyCode: number, unicode: number): number {
  const special = KEYCODE_KEYSYM.get(keyCode);
  if (special !== undefined) {
    return special;
  }
  if (keyCode >= 2090 && keyCode <= 2101) {
    return KEYSYM_F1 + (keyCode - 2090);
  }
  if (unicode > 0x1f && unicode !== 0x7f) {
    const mapped = textKeysyms(String.fromCodePoint(unicode));
    if (mapped.length === 1) {
      return mapped[0];
    }
  }
  if (keyCode >= 2017 && keyCode <= 2042) {
    return 0x61 + (keyCode - 2017);
  }
  if (keyCode >= 2000 && keyCode <= 2009) {
    return 0x30 + (keyCode - 2000);
  }
  if (keyCode >= 2103 && keyCode <= 2112) {
    return 0x30 + (keyCode - 2103);
  }
  const punct = KEYCODE_PUNCT.get(keyCode);
  if (punct !== undefined) {
    return punct.charCodeAt(0);
  }
  return 0;
}
