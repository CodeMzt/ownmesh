// SPDX-License-Identifier: GPL-3.0-or-later
// Go verifies signatures, certificates, counter transitions and grants. ArkTS
// binds the saved state to this network and publishes only a persisted result.
import { utf8ByteLength } from '../core/sha256';

export const INV_RAW_MAX_BYTES: number = 1048576;
export const INV_STATE_MAX_BYTES: number = 262144;
export const INV_STATE_FILE_MAX_BYTES: number = INV_STATE_MAX_BYTES + 4096;

export interface InventoryTrustAuthorityKey {
  kid: string;
  purpose: string;
  publicKey: string;
  notBefore: string;
  notAfter: string;
  status: string;
}

export interface InventoryTrustInput {
  schema: number;
  instanceId: string;
  deviceId: string;
  authorityKeys: InventoryTrustAuthorityKey[];
}

export interface VerifiedTargetGrant {
  remote: string;
  files: string;
  clipboard: boolean;
}

export interface VerifiedTarget {
  target_id: string;
  name: string;
  addresses: string[];
  transport: string;
  ssh_host_fingerprint: string;
  grant: VerifiedTargetGrant;
}

export interface VerifiedInventory {
  targets: VerifiedTarget[];
  expiresAtMs: number;
  revision: number;
  sequence: number;
}

export type InventoryVerifyStatus = 'ok' | 'rejected' | 'storage_error' | 'superseded';

export interface InventoryVerifyOutcome {
  status: InventoryVerifyStatus;
  inventory: VerifiedInventory | null;
  code: string;
}

export interface InventoryBridgeResult {
  ok: boolean;
  code: string;
  payload: string;
}

export type InventoryVerifierFn = (raw: string, state: string, nowMs: number) => Promise<InventoryBridgeResult>;

export interface StateFileReadResult {
  status: string;
  text: string;
}

export interface InventoryStateFileIO {
  read(): StateFileReadResult;
  writeAtomic(content: string): boolean;
}

interface GoAuthorityKey {
  kid: string;
  not_after: string;
  not_before: string;
  public_key: string;
  purpose: string;
  status: string;
}

// Keep the entire native object, including optional target_certs, on disk.
interface GoState {
  subject_device_id: string;
  content_digest: string | null;
  highest_revision: number;
  highest_sequence: number;
  last_payload_sha256?: string;
  keys: GoAuthorityKey[];
}

interface StoredInventory {
  instanceId: string;
  deviceId: string;
  state: GoState;
}

interface NativeInventory {
  state: GoState;
  targets: VerifiedTarget[];
  revision: number;
  sequence: number;
  expires_at: string;
}

function fits(text: string, limit: number): boolean {
  return typeof text === 'string' && text.length > 0 && text.length <= limit && utf8ByteLength(text) <= limit;
}

export function parseUtcTimestampMs(value: string): number {
  if (typeof value !== 'string' || value.length !== 20) return -1;
  const ms: number = Date.parse(value);
  // Date.parse accepts normalized dates such as 31 April. Require Go's exact UTC format.
  return ms > 0 && new Date(ms).toISOString().replace('.000Z', 'Z') === value ? ms : -1;
}

export function buildSeedGoTrustStateJson(trust: InventoryTrustInput): string | null {
  if (trust.schema !== 1 || typeof trust.instanceId !== 'string' || trust.instanceId.length === 0 ||
    typeof trust.deviceId !== 'string' || trust.deviceId.length === 0 || !Array.isArray(trust.authorityKeys)) {
    return null;
  }
  const keys: GoAuthorityKey[] = [];
  for (const k of trust.authorityKeys) {
    if (k.status === 'active' || k.status === 'retiring' || k.status === 'next') {
      keys.push({
        kid: k.kid, purpose: k.purpose, public_key: k.publicKey,
        not_before: k.notBefore, not_after: k.notAfter, status: k.status,
      });
    }
  }
  const seed: GoState = {
    subject_device_id: trust.deviceId, content_digest: null, highest_revision: 0, highest_sequence: 0, keys: keys,
  };
  const json: string = JSON.stringify(seed);
  return keys.length > 0 && fits(json, INV_STATE_MAX_BYTES) ? json : null;
}

function validState(state: GoState, deviceId: string): boolean {
  return state.subject_device_id === deviceId && Array.isArray(state.keys) && state.keys.length > 0 &&
    Number.isSafeInteger(state.highest_revision) && state.highest_revision >= 0 &&
    Number.isSafeInteger(state.highest_sequence) && state.highest_sequence > 0 &&
    typeof state.content_digest === 'string' && /^[0-9a-f]{64}$/.test(state.content_digest) &&
    typeof state.last_payload_sha256 === 'string' && /^[0-9a-f]{64}$/.test(state.last_payload_sha256);
}

function validTarget(t: VerifiedTarget): boolean {
  return typeof t.target_id === 'string' && t.target_id.length > 0 && typeof t.name === 'string' &&
    Array.isArray(t.addresses) && t.addresses.every((address: string) => typeof address === 'string') &&
    typeof t.transport === 'string' && typeof t.ssh_host_fingerprint === 'string' &&
    typeof t.grant.remote === 'string' && typeof t.grant.files === 'string' && typeof t.grant.clipboard === 'boolean';
}

let epoch: number = 0;
let queue: Promise<void> = Promise.resolve();

// Forgetting a network invalidates both the active verifier and queued reads.
// A newly enrolled network need not wait for the old native call to finish.
export function invalidateInventoryChecks(): void {
  epoch++;
  queue = Promise.resolve();
}

function verifyFailure(status: InventoryVerifyStatus, code: string): InventoryVerifyOutcome {
  return { status: status, inventory: null, code: code };
}

export function verifyInventoryDetailedWithDeps(raw: string, trust: InventoryTrustInput, verifier: InventoryVerifierFn,
  io: InventoryStateFileIO, nowMs?: number): Promise<InventoryVerifyOutcome> {
  const generation: number = epoch;
  const result = queue.then(async (): Promise<InventoryVerifyOutcome> => {
    try {
      const now: number = nowMs ?? Date.now();
      if (generation !== epoch) return verifyFailure('superseded', 'superseded');
      if (!fits(raw, INV_RAW_MAX_BYTES) || !Number.isSafeInteger(now) || now <= 0 || now > 253402300799999) {
        return verifyFailure('rejected', 'invalid_input');
      }

      let stateJson: string | null = buildSeedGoTrustStateJson(trust);
      if (stateJson === null) return verifyFailure('rejected', 'invalid_trust_seed');
      let previous: GoState | null = null;
      const file: StateFileReadResult = io.read();
      if (file.status !== 'missing') {
        if (file.status !== 'ok' || !fits(file.text, INV_STATE_FILE_MAX_BYTES)) {
          return verifyFailure('rejected', 'state_read_failed');
        }
        const saved = JSON.parse(file.text) as StoredInventory;
        if (Object.keys(saved).length !== 3 || saved.instanceId !== trust.instanceId || saved.deviceId !== trust.deviceId ||
          !validState(saved.state, trust.deviceId)) {
          return verifyFailure('rejected', 'state_corrupt');
        }
        previous = saved.state;
        stateJson = JSON.stringify(previous);
        if (!fits(stateJson, INV_STATE_MAX_BYTES)) return verifyFailure('rejected', 'state_oversize');
      }
      const response: InventoryBridgeResult = await verifier(raw, stateJson, now);
      if (generation !== epoch) return verifyFailure('superseded', 'superseded');
      if (response.ok !== true || response.code !== 'ok') {
        return verifyFailure('rejected', response.code.length > 0 ? response.code : 'verify_rejected');
      }

      const next = JSON.parse(response.payload) as NativeInventory;
      const state: GoState = next.state;
      const expiresAtMs: number = parseUtcTimestampMs(next.expires_at);
      if (expiresAtMs <= (nowMs ?? Date.now()) || !validState(state, trust.deviceId) ||
        !fits(JSON.stringify(state), INV_STATE_MAX_BYTES) ||
        state.highest_revision !== next.revision || state.highest_sequence !== next.sequence ||
        !Array.isArray(next.targets) || !next.targets.every(validTarget)) {
        return verifyFailure('rejected', 'invalid_payload');
      }
      const inventory: VerifiedInventory = {
        targets: next.targets, expiresAtMs: expiresAtMs, revision: next.revision, sequence: next.sequence,
      };
      if (previous !== null) {
        if (next.revision < previous.highest_revision || next.sequence < previous.highest_sequence ||
          (next.revision === previous.highest_revision && state.content_digest !== previous.content_digest)) {
          return verifyFailure('rejected', 'rollback');
        }
        if (next.sequence === previous.highest_sequence) {
          return next.revision === previous.highest_revision && state.last_payload_sha256 === previous.last_payload_sha256
            ? { status: 'ok', inventory: inventory, code: 'ok' }
            : verifyFailure('rejected', 'rollback');
        }
      }

      const saved: StoredInventory = { instanceId: trust.instanceId, deviceId: trust.deviceId, state: state };
      const content: string = JSON.stringify(saved);
      if (!fits(content, INV_STATE_FILE_MAX_BYTES)) {
        return verifyFailure('rejected', 'state_oversize');
      }
      if (!io.writeAtomic(content)) {
        return verifyFailure('storage_error', 'storage_write_failed');
      }
      return { status: 'ok', inventory: inventory, code: 'ok' };
    } catch (_) {
      return verifyFailure('rejected', 'verify_exception');
    }
  });
  queue = result.then((): void => {});
  return result;
}

export async function verifyInventoryWithDeps(raw: string, trust: InventoryTrustInput, verifier: InventoryVerifierFn,
  io: InventoryStateFileIO, nowMs?: number): Promise<VerifiedInventory | null> {
  const outcome: InventoryVerifyOutcome = await verifyInventoryDetailedWithDeps(raw, trust, verifier, io, nowMs);
  return outcome.status === 'ok' ? outcome.inventory : null;
}
