// SPDX-License-Identifier: GPL-3.0-or-later
// Private, single-file anti-rollback state for mesh_verify_inventory.
import { fileIo as fs } from '@kit.CoreFileKit';
import { BusinessError } from '@kit.BasicServicesKit';
import { util } from '@kit.ArkTS';
import { BridgeResult, getNativeBridge } from './NativeBridge';
import { TrustState, TrustedAuthorityKey } from './StoredTrust';
import {
  INV_STATE_FILE_MAX_BYTES, InventoryBridgeResult, InventoryStateFileIO, InventoryTrustAuthorityKey,
  InventoryTrustInput, InventoryVerifyOutcome, InventoryVerifyStatus, StateFileReadResult, VerifiedInventory,
  VerifiedTarget, VerifiedTargetGrant, invalidateInventoryChecks, verifyInventoryDetailedWithDeps,
  verifyInventoryWithDeps,
} from './verifiedInventoryCore';

export type { InventoryVerifyOutcome, InventoryVerifyStatus, VerifiedInventory, VerifiedTarget, VerifiedTargetGrant };

const OHOS_ENOENT: number = 13900002;

function stateDir(filesDir: string): string {
  const base = filesDir.endsWith('/') ? filesDir.slice(0, -1) : filesDir;
  return base.length === 0 || base.indexOf('\0') >= 0 ? '' : base + '/ownmesh-inventory';
}

function unlinkQuiet(path: string): void {
  try {
    fs.unlinkSync(path);
  } catch (_) {
    // Already absent or unavailable.
  }
}

class FilesDirStateIO implements InventoryStateFileIO {
  private dir: string;
  private file: string;

  constructor(dir: string) {
    this.dir = dir;
    this.file = dir + '/state.json';
  }

  read(): StateFileReadResult {
    let file: fs.File;
    try {
      file = fs.openSync(this.file, fs.OpenMode.READ_ONLY);
    } catch (err) {
      // Only ENOENT at open permits bootstrapping from the paired trust keys.
      const status: string = (err as BusinessError).code === OHOS_ENOENT ? 'missing' : 'error';
      return { status: status, text: '' };
    }
    try {
      const size: number = fs.statSync(file.fd).size;
      if (size <= 0 || size > INV_STATE_FILE_MAX_BYTES) return { status: 'error', text: '' };
      const buffer = new ArrayBuffer(size);
      if (fs.readSync(file.fd, buffer) !== size) return { status: 'error', text: '' };
      const decoder = util.TextDecoder.create('utf-8', { fatal: true, ignoreBOM: true });
      return { status: 'ok', text: decoder.decodeToString(new Uint8Array(buffer)) };
    } finally {
      fs.closeSync(file);
    }
  }

  writeAtomic(content: string): boolean {
    const tmp: string = this.file + '.tmp';
    try {
      if (!fs.accessSync(this.dir)) fs.mkdirSync(this.dir, true);
      const data = new util.TextEncoder().encodeInto(content);
      if (data.byteLength === 0 || data.byteLength > INV_STATE_FILE_MAX_BYTES) return false;
      const file = fs.openSync(tmp, fs.OpenMode.CREATE | fs.OpenMode.TRUNC | fs.OpenMode.WRITE_ONLY);
      try {
        if (fs.writeSync(file.fd, data.slice().buffer) !== data.byteLength) throw new Error('short write');
        fs.fsyncSync(file.fd);
      } finally {
        fs.closeSync(file);
      }
      fs.renameSync(tmp, this.file);
      return true;
    } catch (_) {
      unlinkQuiet(tmp);
      return false;
    }
  }

  clear(): void {
    unlinkQuiet(this.file);
    unlinkQuiet(this.file + '.tmp');
  }
}

function authorityKey(k: TrustedAuthorityKey): InventoryTrustAuthorityKey {
  return {
    kid: k.kid, purpose: k.purpose, publicKey: k.publicKey,
    notBefore: k.notBefore, notAfter: k.notAfter, status: k.status,
  };
}

async function verifyNative(raw: string, state: string, now: number): Promise<InventoryBridgeResult> {
  const res: BridgeResult = await getNativeBridge().trust().verifyInventory(raw, state, now);
  return { ok: res.ok, code: res.code, payload: res.payload };
}

export async function verifyInventoryDetailed(raw: string, trust: TrustState,
  filesDir: string): Promise<InventoryVerifyOutcome> {
  const dir: string = stateDir(filesDir);
  if (dir.length === 0) {
    return { status: 'rejected', inventory: null, code: 'invalid_state_dir' };
  }
  const input: InventoryTrustInput = {
    schema: trust.schema, instanceId: trust.instanceId, deviceId: trust.deviceId,
    authorityKeys: trust.authorityKeys.map(authorityKey),
  };
  return verifyInventoryDetailedWithDeps(raw, input, verifyNative, new FilesDirStateIO(dir));
}

export async function verifyInventory(raw: string, trust: TrustState, filesDir: string): Promise<VerifiedInventory | null> {
  const outcome: InventoryVerifyOutcome = await verifyInventoryDetailed(raw, trust, filesDir);
  return outcome.status === 'ok' ? outcome.inventory : null;
}

export function clearVerifiedInventory(filesDir: string): void {
  invalidateInventoryChecks();
  const dir: string = stateDir(filesDir);
  if (dir.length > 0) new FilesDirStateIO(dir).clear();
}
