// SPDX-License-Identifier: GPL-3.0-or-later
// Device lifecycle rules, Fresh/Write classification, and list-state derivation
// (docs/design/02 §7.1-§7.2, 07 §3.2/§3.5).

export type DeviceStatus = 'pending' | 'active' | 'disabled' | 'revoked';
export type DeviceKind = 'client' | 'target' | 'infrastructure' | 'proxy_only';
export type DeviceAction =
  'enroll' | 'disable' | 'enable' | 'revoke' | 'reset-enrollment' | 'rotate-token' | 'rotate-credential' |
  'recheck' | 'rename' | 'set-egress' | 'enroll-target' | 'rotate-host-key' | 'issue-certificate';

export type AuthClass = 'fresh' | 'write';
export type Presence = 'online' | 'stale' | 'offline' | 'pending' | 'disabled' | 'revoked';

export interface DeviceFacts {
  id: string;
  name: string;
  kind: string;
  status: string;
  managed: boolean;
  online: boolean;
  stale: boolean;
  lastSeenSec: number | null;
  ipv4: string;
  ipv6: string;
  addressConflict: boolean;
  isSelf: boolean;
}

export interface ActionContext {
  canManage: boolean;
  resetRecoveryOffered: boolean;
  egressActive: boolean;
}

export function kindOf(value: string): DeviceKind {
  if (value === 'target' || value === 'infrastructure' || value === 'proxy_only') {
    return value;
  }
  return 'client';
}

export function statusOf(value: string): DeviceStatus {
  if (value === 'active' || value === 'disabled' || value === 'revoked') {
    return value;
  }
  return 'pending';
}

export function isOverlayKind(kind: string): boolean {
  return kind === 'client' || kind === 'target' || kind === 'infrastructure';
}

// 02 §4.1 / §7.2: recheck, set-egress and rename are Write; every other lifecycle
// action is Fresh and therefore guarded by the step-up dialog.
export function actionAuthClass(action: DeviceAction): AuthClass {
  if (action === 'recheck' || action === 'set-egress' || action === 'rename') {
    return 'write';
  }
  return 'fresh';
}

export function availableActions(device: DeviceFacts, ctx: ActionContext): DeviceAction[] {
  if (!ctx.canManage) {
    return [];
  }
  const status = statusOf(device.status);
  const kind = kindOf(device.kind);
  const list: DeviceAction[] = [];
  if (status === 'pending') {
    list.push('enroll', 'recheck', 'rename', 'revoke');
  } else if (status === 'active') {
    if (device.managed) {
      list.push('issue-certificate');
      if (kind === 'client' || kind === 'target') {
        list.push('enroll-target', 'rotate-host-key');
      }
    }
    if (kind !== 'proxy_only' && ctx.egressActive) {
      list.push('set-egress');
    }
    list.push('rotate-token', 'rotate-credential', 'disable', 'recheck', 'rename', 'revoke');
  } else if (status === 'disabled') {
    list.push('enable', 'rotate-token', 'recheck', 'rename', 'revoke');
    // Reset enrollment is only offered for a disabled overlay device whose Headscale
    // node/address is missing or invalid (enable returned 409 with recovery).
    if (isOverlayKind(kind) && ctx.resetRecoveryOffered) {
      list.unshift('reset-enrollment');
    }
  }
  // revoked is terminal: no actions.
  return list;
}

export function needsTypedRevoke(deviceName: string): boolean {
  return deviceName.length > 0 && deviceName !== 'pending';
}

export function revokeConfirmationMatches(deviceName: string, typed: string): boolean {
  return deviceName.length > 0 && typed === deviceName;
}

export function isVisibleInList(device: DeviceFacts): boolean {
  return device.status !== 'revoked';
}

export function presenceOf(device: DeviceFacts): Presence {
  const status = statusOf(device.status);
  if (status === 'pending') {
    return 'pending';
  }
  if (status === 'disabled') {
    return 'disabled';
  }
  if (status === 'revoked') {
    return 'revoked';
  }
  if (device.online && !device.stale) {
    return 'online';
  }
  if (device.stale) {
    return 'stale';
  }
  return 'offline';
}

export function presenceLabelKey(presence: Presence): string {
  switch (presence) {
    case 'online':
      return 'devices.statusOnline';
    case 'stale':
      return 'devices.statusStale';
    case 'offline':
      return 'devices.statusOffline';
    case 'pending':
      return 'devices.statusPending';
    case 'disabled':
      return 'devices.statusDisabled';
    default:
      return 'devices.statusRevoked';
  }
}

export function kindLabelKey(kind: string): string {
  switch (kind) {
    case 'target':
      return 'devices.kindTarget';
    case 'infrastructure':
      return 'devices.kindInfrastructure';
    case 'proxy_only':
      return 'devices.kindProxyOnly';
    default:
      return 'devices.kindClient';
  }
}

export function groupOf(device: DeviceFacts): string {
  if (device.isSelf) {
    return 'self';
  }
  if (device.managed) {
    return 'managed';
  }
  if (device.kind === 'infrastructure' || device.kind === 'proxy_only') {
    return 'other';
  }
  return 'sources';
}

export function formatAddresses(device: DeviceFacts): string[] {
  const out: string[] = [];
  if (device.ipv4.length > 0) {
    out.push(device.ipv4);
  }
  if (device.ipv6.length > 0) {
    out.push(device.ipv6);
  }
  return out;
}

// Counts for the overview summary and device page header.
export interface DeviceCounts {
  total: number;
  online: number;
  stale: number;
  offline: number;
  pending: number;
  disabled: number;
}

export function countDevices(devices: DeviceFacts[]): DeviceCounts {
  const counts: DeviceCounts = { total: 0, online: 0, stale: 0, offline: 0, pending: 0, disabled: 0 };
  for (let i = 0; i < devices.length; i++) {
    const d = devices[i];
    if (statusOf(d.status) === 'revoked') {
      continue;
    }
    counts.total++;
    const p = presenceOf(d);
    if (p === 'online') {
      counts.online++;
    } else if (p === 'stale') {
      counts.stale++;
    } else if (p === 'offline') {
      counts.offline++;
    } else if (p === 'pending') {
      counts.pending++;
    } else if (p === 'disabled') {
      counts.disabled++;
    }
  }
  return counts;
}

// After an `enable` on a disabled overlay device: 409 device_state_invalid with
// recovery="reset-enrollment" switches the offered recovery to Reset enrollment.
// The UI never offers an impossible `enroll` for a disabled device.
export function enableOutcome(status: number, code: string, recovery: string): string {
  if (status === 409 && code === 'device_state_invalid' && recovery === 'reset-enrollment') {
    return 'reset_enrollment_required';
  }
  if (status >= 200 && status < 300) {
    return 'enabled';
  }
  return 'error';
}

// After reset-enrollment succeeds the device is pending again; the operator then
// calls enroll to obtain a one-time bundle.
export function afterActionNextHint(action: DeviceAction): string {
  if (action === 'reset-enrollment') {
    return 'devices.enrollResetHint';
  }
  if (action === 'enroll' || action === 'rotate-token') {
    return 'devices.bundleOnce';
  }
  return '';
}

// Manual device creation input validation shared by the form and tests.
export interface CreateDeviceInput {
  name: string;
  kind: string;
  platform: string;
}

export function validateCreateDevice(input: CreateDeviceInput): string {
  if (!/^[a-z0-9][a-z0-9-]{1,31}$/.test(input.name)) {
    return 'invalid_name';
  }
  if (input.kind !== 'client' && input.kind !== 'target' && input.kind !== 'proxy_only') {
    return 'invalid_kind';
  }
  if (input.platform.length === 0 || input.platform.length > 32) {
    return 'invalid_platform';
  }
  return '';
}

// Rename sets display_title only (1-48 printable characters after trimming).
export function validateDisplayTitle(title: string): boolean {
  const trimmed = title.trim();
  return trimmed.length >= 1 && trimmed.length <= 48;
}
