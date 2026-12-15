// SPDX-License-Identifier: GPL-3.0-or-later
// Device-write idempotency intent rules (docs/design/02 §4.1/§7.2,
// contracts/protocol/actions.json, services/control-plane/app/services/idempotency.py).
// One confirmed UI intent keeps one Idempotency-Key across step-up, transport and
// in-progress retries. Terminal outcomes and session switches discard it, and a
// replayed one-time credential response never exposes a bundle or locator.

import type { DeviceAction } from './devices';
import { canonicalJson } from './canonicalJson';

export type DeviceWriteBody = Record<string, string | boolean | number>;

export function isIdempotencyKey(value: string): boolean {
  return /^[A-Za-z0-9_-]{8,128}$/.test(value);
}

export function isOneTimeBundleAction(action: DeviceAction): boolean {
  return action === 'enroll' || action === 'rotate-token';
}

export function createDeviceWriteBody(name: string, kind: string, platform: string): DeviceWriteBody {
  const body: DeviceWriteBody = {};
  body['name'] = name;
  body['kind'] = kind;
  body['platform'] = platform;
  return body;
}

export function deviceActionWriteBody(action: DeviceAction, displayTitle: string, confirmation: string,
  egressPref: string, transport: string, sshHostFingerprint: string): DeviceWriteBody {
  const body: DeviceWriteBody = {};
  body['action'] = action;
  if (displayTitle.length > 0) {
    body['display_title'] = displayTitle;
  }
  if (confirmation.length > 0) {
    body['confirmation'] = confirmation;
  }
  if (egressPref.length > 0) {
    body['egress_pref'] = egressPref;
  }
  if (transport.length > 0) {
    body['transport'] = transport;
  }
  if (sshHostFingerprint.length > 0) {
    body['ssh_host_fingerprint'] = sshHostFingerprint;
  }
  return body;
}

// Same intent (session scope + target + operation + request body) hashes to the same
// signature regardless of object key insertion order.
export function intentSignature(scope: string, target: string, writeId: string, body: DeviceWriteBody): string {
  const result = canonicalJson([scope, target, writeId, body]);
  return result.ok ? result.value : JSON.stringify([scope, target, writeId, body]);
}

// Only 4xx validation/conflict/auth failures settle an intent. Transport errors,
// 408/429, Fresh re-auth, in-progress reservations and 5xx keep the key for retry.
export function shouldRetainWriteIntent(status: number, code: string): boolean {
  if (status >= 400 && status < 500) {
    if (status === 408 || status === 429) {
      return true;
    }
    if (code === 'fresh_login_required' || code === 'idempotency_in_progress') {
      return true;
    }
    return false;
  }
  return true;
}

export interface ReplayFlags {
  replayed: boolean;
  replaySecretOmitted: boolean;
  omitBundle: boolean;
}

// Fail closed on either replay signal: a header replay of a one-time action or the
// body replay_secret_omitted marker suppresses any bundle/locator material.
export function replayFlags(omittedMarker: boolean, replayedHeader: boolean, oneTimeAction: boolean): ReplayFlags {
  return {
    replayed: omittedMarker || replayedHeader,
    replaySecretOmitted: omittedMarker || (replayedHeader && oneTimeAction),
    omitBundle: omittedMarker || replayedHeader,
  };
}

// User-visible notice for a replayed one-time response: never reuse the generic
// "no bundle" hint here because the original mutation already succeeded. Enroll and
// rotate-token get action-specific copy; other actions use the generic notice.
export function replayOmissionNoticeKey(action: DeviceAction, replaySecretOmitted: boolean, hasBundle: boolean): string {
  const omitted = replaySecretOmitted || (isOneTimeBundleAction(action) && !hasBundle);
  if (!omitted) {
    return '';
  }
  if (action === 'enroll') {
    return 'devices.replaySecretOmittedEnroll';
  }
  if (action === 'rotate-token') {
    return 'devices.replaySecretOmittedRotateToken';
  }
  return 'devices.replaySecretOmitted';
}

// Unresolved intents live in memory only, scoped to the current authenticated session.
export class DeviceWriteIntents {
  private keys: Map<string, string> = new Map<string, string>();
  private scope: string = '';

  enterScope(scope: string): void {
    if (scope !== this.scope) {
      this.keys.clear();
      this.scope = scope;
    }
  }

  reset(): void {
    this.keys.clear();
    this.scope = '';
  }

  count(): number {
    return this.keys.size;
  }

  keyFor(scope: string, target: string, writeId: string, body: DeviceWriteBody, makeKey: () => string): string {
    this.enterScope(scope);
    const signature = intentSignature(scope, target, writeId, body);
    const existing = this.keys.get(signature);
    if (existing !== undefined) {
      return existing;
    }
    const key = makeKey();
    if (!isIdempotencyKey(key)) {
      throw new Error('invalid_idempotency_key');
    }
    this.keys.set(signature, key);
    return key;
  }

  resolve(scope: string, target: string, writeId: string, body: DeviceWriteBody, key: string): void {
    if (scope !== this.scope) {
      return;
    }
    const signature = intentSignature(scope, target, writeId, body);
    if (this.keys.get(signature) === key) {
      this.keys.delete(signature);
    }
  }
}

// Owns the single in-flight device action attempt. Closing/reopening a sheet or
// switching devices invalidates the attempt token without releasing the in-flight
// slot, so the same intent cannot send two concurrent requests with one key.
export class DeviceActionGate {
  private serial: number = 0;
  private activeToken: number = 0;
  private currentToken: number = 0;

  begin(): number {
    if (this.activeToken !== 0) {
      return 0;
    }
    this.serial = this.serial + 1;
    this.activeToken = this.serial;
    this.currentToken = this.serial;
    return this.serial;
  }

  invalidate(): void {
    this.currentToken = 0;
  }

  isCurrent(token: number): boolean {
    return token !== 0 && this.currentToken === token;
  }

  finish(token: number): boolean {
    const wasCurrent = this.isCurrent(token);
    if (this.activeToken === token) {
      this.activeToken = 0;
    }
    if (this.currentToken === token) {
      this.currentToken = 0;
    }
    return wasCurrent;
  }

  isActive(): boolean {
    return this.activeToken !== 0;
  }

  reset(): void {
    this.serial = this.serial + 1;
    this.activeToken = 0;
    this.currentToken = 0;
  }
}
