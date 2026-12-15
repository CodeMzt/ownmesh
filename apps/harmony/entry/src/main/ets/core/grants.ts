// SPDX-License-Identifier: GPL-3.0-or-later
// Directional grant logic, clipboard validation, and remote input gating
// (docs/design/02 §7.3, 09 §1.3, 09 §3.5).

import { utf8Encode } from './sha256';

export type RemoteGrant = 'deny' | 'view' | 'control';
export type FilesGrant = 'deny' | 'read' | 'write';

export const MAX_CLIPBOARD_BYTES: number = 65536;

export interface Grant {
  remote: RemoteGrant;
  files: FilesGrant;
  clipboard: boolean;
}

export interface InputContext {
  foreground: boolean;
  visible: boolean;
  unlocked: boolean;
  ownsControl: boolean;
  connected: boolean;
  grant: Grant;
}

export interface InputPermissions {
  pointer: boolean;
  key: boolean;
  clipboardSend: boolean;
  clipboardReceive: boolean;
  view: boolean;
  reason: string;
}

export function remoteGrantOf(value: string): RemoteGrant {
  if (value === 'view' || value === 'control') {
    return value;
  }
  return 'deny';
}

export function filesGrantOf(value: string): FilesGrant {
  if (value === 'read' || value === 'write') {
    return value;
  }
  return 'deny';
}

// Clipboard is effective only when remote === 'control'; incoming inconsistent
// server/display payloads are normalized instead of trusted.
export function normalizeGrant(remote: string, files: string, clipboard: boolean): Grant {
  const r = remoteGrantOf(remote);
  return { remote: r, files: filesGrantOf(files), clipboard: clipboard && r === 'control' };
}

export function denyGrant(): Grant {
  return { remote: 'deny', files: 'deny', clipboard: false };
}

// Changing remote away from control drops the clipboard grant.
export function withRemote(grant: Grant, remote: RemoteGrant): Grant {
  return { remote: remote, files: grant.files, clipboard: remote === 'control' ? grant.clipboard : false };
}

export function withFiles(grant: Grant, files: FilesGrant): Grant {
  return { remote: grant.remote, files: files, clipboard: grant.clipboard };
}

export function withClipboard(grant: Grant, clipboard: boolean): Grant {
  return { remote: grant.remote, files: grant.files, clipboard: clipboard && grant.remote === 'control' };
}

export function canViewRemote(grant: Grant): boolean {
  return grant.remote === 'view' || grant.remote === 'control';
}

export function canControlRemote(grant: Grant): boolean {
  return grant.remote === 'control';
}

export function canReadFiles(grant: Grant): boolean {
  return grant.files === 'read' || grant.files === 'write';
}

export function canWriteFiles(grant: Grant): boolean {
  return grant.files === 'write';
}

export function effectiveClipboard(grant: Grant): boolean {
  return grant.remote === 'control' && grant.clipboard;
}

export function grantsEqual(a: Grant, b: Grant): boolean {
  return a.remote === b.remote && a.files === b.files && effectiveClipboard(a) === effectiveClipboard(b);
}

// Input is accepted only while remote=control, the session is foreground and
// visible, the device is unlocked, and the user explicitly owns control.
export function inputGate(ctx: InputContext): InputPermissions {
  const view = ctx.connected && canViewRemote(ctx.grant);
  const base = ctx.connected && canControlRemote(ctx.grant) && ctx.foreground && ctx.visible && ctx.unlocked && ctx.ownsControl;
  const clipboard = base && effectiveClipboard(ctx.grant);
  let reason = '';
  if (!ctx.connected) {
    reason = 'not_connected';
  } else if (!canViewRemote(ctx.grant)) {
    reason = 'grant_denied';
  } else if (!canControlRemote(ctx.grant)) {
    reason = 'view_only';
  } else if (!ctx.foreground || !ctx.visible) {
    reason = 'background';
  } else if (!ctx.unlocked) {
    reason = 'locked';
  } else if (!ctx.ownsControl) {
    reason = 'not_controlling';
  }
  // View-only sessions MUST NOT send pointer buttons, keys, or clipboard content.
  return { pointer: base, key: base, clipboardSend: clipboard, clipboardReceive: clipboard, view: view, reason: reason };
}

export interface ClipboardCheck {
  ok: boolean;
  reason: string;
  bytes: number;
}

// Explicit clipboard text validation: UTF-8, no NUL, at most 64 KiB.
export function validateClipboardText(text: string): ClipboardCheck {
  if (typeof text !== 'string' || text.length === 0) {
    return { ok: false, reason: 'empty', bytes: 0 };
  }
  const bytes = utf8Encode(text);
  for (let i = 0; i < text.length; i++) {
    if (text.charCodeAt(i) === 0) {
      return { ok: false, reason: 'nul_byte', bytes: bytes.length };
    }
  }
  if (bytes.length > MAX_CLIPBOARD_BYTES) {
    return { ok: false, reason: 'too_large', bytes: bytes.length };
  }
  return { ok: true, reason: '', bytes: bytes.length };
}

// Copy is allowed only with remote=control and clipboard=true, as an explicit action.
export function clipboardTransferAllowed(grant: Grant, _direction: 'send' | 'receive', explicitAction: boolean): boolean {
  return explicitAction && canControlRemote(grant) && effectiveClipboard(grant);
}

export function filesPermissionAllowsRead(grant: Grant): boolean {
  return canReadFiles(grant);
}

export function filesPermissionAllowsWrite(grant: Grant): boolean {
  return canWriteFiles(grant);
}

// Grant chosen for the target selector; deny when absent.
export function mergeGrants(primary: Grant | null, fallback: Grant | null): Grant {
  if (primary !== null) {
    return primary;
  }
  if (fallback !== null) {
    return fallback;
  }
  return denyGrant();
}
