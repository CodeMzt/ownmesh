// SPDX-License-Identifier: GPL-3.0-or-later
// Only an already running final profile can be promoted by the UI. This
// storage check also runs on cold reads, before any VPN request is staged.
import { prepareMobileProfile } from '../core/mobileProfile';
import { jsonNum, jsonStr, parseJsonObject } from './Json';

export interface ConfirmedProfile {
  rawJson: string;
  etag: string;
  checkedAtMs: number;
}

export interface ProfilePointer {
  slot: string;
  count: number;
  owner: string;
  digest: string;
  etag: string;
  checkedAtMs: number;
}

export function profilePointer(raw: string | null, limit: number): ProfilePointer | null {
  if (!raw) return null;
  const obj = parseJsonObject(raw);
  const slot = jsonStr(obj, 'slot', '');
  const count = jsonNum(obj, 'count', 0);
  if ((slot !== 'a' && slot !== 'b') || !Number.isSafeInteger(count) || count < 1 || count > limit) {
    return null;
  }
  return {
    slot: slot, count: count, owner: jsonStr(obj, 'owner', ''), digest: jsonStr(obj, 'digest', ''),
    etag: jsonStr(obj, 'etag', ''), checkedAtMs: jsonNum(obj, 'checkedAtMs', 0),
  };
}

export function validConfirmedProfile(profile: ConfirmedProfile, binding: string): boolean {
  if (!binding || !Number.isSafeInteger(profile.checkedAtMs) ||
    profile.checkedAtMs <= 0 || profile.checkedAtMs > Date.now() ||
    (profile.etag !== '' && !/^"[A-Za-z0-9_-]{43}"$/.test(profile.etag))) return false;
  // Pure validation only. No kernel state or path is persisted. The VPN
  // extension derives its real private directory when it consumes the request.
  return prepareMobileProfile(profile.rawJson, binding, 'final', '/mesh').ok;
}
