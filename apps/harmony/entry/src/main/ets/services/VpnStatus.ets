// SPDX-License-Identifier: GPL-3.0-or-later
// Cross-process VPN status snapshot and exclusive lease lock (SDK 24+).
// Only a lease holder publishes. The controller also observes an advancing
// heartbeat for its own generation before declaring startup complete.

import { fileIo as fs } from '@kit.CoreFileKit';
import { util } from '@kit.ArkTS';
import { parseJsonObject, jsonBool, jsonNum, jsonStr, jsonStrArr } from './Json';
import { isValidGeneration, isValidPhase } from '../core/vpnHandoff';

export const VPN_HEARTBEAT_INTERVAL_MS: number = 3000;
export const VPN_START_TIMEOUT_MS: number = 30000;
export const VPN_RESUME_TIMEOUT_MS: number = VPN_START_TIMEOUT_MS * 2;
export const VPN_STATUS_STALE_MS: number = 10000;

const MAX_STATUS_BYTES: number = 4096;
const MAX_ADDRESSES: number = 4;

export interface VpnStatusRecord {
  v: number;
  generation: number;
  // starting + empty phase identifies the lease owner. starting + final
  // means the kernel is up but its first online heartbeat is still pending.
  state: string;
  failure: string;
  phase: string;
  egressAvailable: boolean;
  addresses: string[];
  updatedAtMs: number;
}

function statusDir(filesDir: string): string {
  return (filesDir.endsWith('/') ? filesDir.substring(0, filesDir.length - 1) : filesDir) + '/vpn-status';
}

function closeQuiet(file: fs.File | null): void {
  if (file === null) {
    return;
  }
  try {
    fs.closeSync(file);
  } catch (e) {
    // Best-effort close.
  }
}

function isValidState(state: string): boolean {
  return state === 'starting' || state === 'running' || state === 'failed' || state === 'stopped';
}

function isBareIp(value: string): boolean {
  if (value.length === 0 || value.length > 45 || value.indexOf('/') >= 0) {
    return false;
  }
  for (let i = 0; i < value.length; i++) {
    const ch: string = value.charAt(i);
    if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') ||
      (ch >= 'A' && ch <= 'F') || ch === '.' || ch === ':')) {
      return false;
    }
  }
  return value.indexOf('.') >= 0 || value.indexOf(':') >= 0;
}

function sanitizeAddresses(phase: string, addresses: string[]): string[] | null {
  if (phase.length === 0 || phase === 'join') {
    return addresses.length === 0 ? [] : null;
  }
  if (addresses.length > MAX_ADDRESSES) {
    return null;
  }
  for (let i = 0; i < addresses.length; i++) {
    if (!isBareIp(addresses[i])) {
      return null;
    }
  }
  return addresses.slice();
}

export class VpnLease {
  private dir: string;
  private lockFile: fs.File | null = null;

  constructor(filesDir: string) {
    this.dir = filesDir.length > 0 ? statusDir(filesDir) : '';
  }

  acquire(): boolean {
    if (this.lockFile !== null) {
      return true;
    }
    if (this.dir.length === 0) {
      return false;
    }
    let file: fs.File | null = null;
    try {
      if (!fs.accessSync(this.dir)) {
        fs.mkdirSync(this.dir, true);
      }
      file = fs.openSync(this.dir + '/lease.lock', fs.OpenMode.CREATE | fs.OpenMode.READ_WRITE);
      file.tryLock(true);
      this.lockFile = file;
      return true;
    } catch (e) {
      closeQuiet(file);
      return false;
    }
  }

  publish(generation: number, state: string, phase: string, egressAvailable: boolean, addresses: string[], failure: string = ''): void {
    if (this.lockFile === null || !isValidGeneration(generation) || !isValidState(state) ||
      (phase.length > 0 && !isValidPhase(phase))) {
      return;
    }
    const clean: string[] | null = sanitizeAddresses(phase, addresses);
    if (clean === null) {
      return;
    }
    const record: VpnStatusRecord = {
      v: 1,
      generation: generation,
      state: state,
      failure: state === 'failed' ? failure : '',
      phase: phase,
      egressAvailable: phase === 'final' && egressAvailable,
      addresses: clean,
      updatedAtMs: Date.now(),
    };
    const tmpPath: string = this.dir + '/status.tmp';
    let tmp: fs.File | null = null;
    try {
      const bytes: Uint8Array = new util.TextEncoder().encodeInto(JSON.stringify(record));
      if (bytes.length > MAX_STATUS_BYTES) {
        return;
      }
      tmp = fs.openSync(tmpPath, fs.OpenMode.CREATE | fs.OpenMode.TRUNC | fs.OpenMode.WRITE_ONLY);
      fs.writeSync(tmp.fd, bytes.slice().buffer);
      fs.closeSync(tmp);
      tmp = null;
      fs.renameSync(tmpPath, this.dir + '/status.json');
    } catch (e) {
      closeQuiet(tmp);
    }
  }

  release(): void {
    const file: fs.File | null = this.lockFile;
    this.lockFile = null;
    if (file === null) {
      return;
    }
    try {
      file.unlock();
    } catch (e) {
      // Ignore unlock error on release.
    }
    closeQuiet(file);
  }
}

export function readVpnStatus(filesDir: string): VpnStatusRecord | null {
  if (filesDir.length === 0) {
    return null;
  }
  const path: string = statusDir(filesDir) + '/status.json';
  let file: fs.File | null = null;
  try {
    if (!fs.accessSync(path)) {
      return null;
    }
    file = fs.openSync(path, fs.OpenMode.READ_ONLY);
    const size: number = fs.statSync(file.fd).size;
    if (size <= 0 || size > MAX_STATUS_BYTES) {
      return null;
    }
    const buffer: ArrayBuffer = new ArrayBuffer(size);
    if (fs.readSync(file.fd, buffer) !== size) {
      return null;
    }
    const obj = parseJsonObject(util.TextDecoder.create('utf-8', { ignoreBOM: true }).decodeToString(new Uint8Array(buffer, 0, size)));
    if (obj === null) {
      return null;
    }
    const v: number = jsonNum(obj, 'v', 0);
    const generation: number = jsonNum(obj, 'generation', 0);
    const state: string = jsonStr(obj, 'state', '');
    const phase: string = jsonStr(obj, 'phase', '');
    const updatedAtMs: number = jsonNum(obj, 'updatedAtMs', 0);
    const addresses: string[] | null = sanitizeAddresses(phase, jsonStrArr(obj, 'addresses'));
    if (v !== 1 || !isValidGeneration(generation) || !isValidState(state) ||
      (phase.length > 0 && !isValidPhase(phase)) ||
      !Number.isSafeInteger(updatedAtMs) || updatedAtMs <= 0 || addresses === null) {
      return null;
    }
    return {
      v: 1,
      generation: generation,
      state: state,
      failure: jsonStr(obj, 'failure', ''),
      phase: phase,
      egressAvailable: phase === 'final' && jsonBool(obj, 'egressAvailable', false),
      addresses: addresses,
      updatedAtMs: updatedAtMs,
    };
  } catch (e) {
    return null;
  } finally {
    closeQuiet(file);
  }
}

export function isVpnLeaseHeld(filesDir: string): boolean {
  if (filesDir.length === 0) {
    return false;
  }
  const lockPath: string = statusDir(filesDir) + '/lease.lock';
  let file: fs.File | null = null;
  try {
    if (!fs.accessSync(lockPath)) {
      return false;
    }
    file = fs.openSync(lockPath, fs.OpenMode.READ_WRITE);
    file.tryLock(true);
    file.unlock();
    return false;
  } catch (_) {
    // On device tryLock can fail without the documented contention code.
    // An indeterminate lock must block replacement, never authorize it.
    return true;
  } finally {
    closeQuiet(file);
  }
}

export function clearVpnStatusIfGeneration(filesDir: string, generation: number): void {
  if (filesDir.length === 0 || !isValidGeneration(generation) || isVpnLeaseHeld(filesDir)) {
    return;
  }
  const current: VpnStatusRecord | null = readVpnStatus(filesDir);
  if (current === null || current.generation !== generation) {
    return;
  }
  try {
    fs.unlinkSync(statusDir(filesDir) + '/status.json');
  } catch (e) {
    // Missing or already removed.
  }
}
