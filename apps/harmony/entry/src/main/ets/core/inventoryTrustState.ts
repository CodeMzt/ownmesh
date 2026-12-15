// SPDX-License-Identifier: GPL-3.0-or-later
// Signed-inventory trust-state parsing and forward-only authority key updates.

import type {
  InventoryCertificateState, InventoryKeyTransition, InventoryLearnedKey, InventoryTrustKey,
} from './inventoryTypes';
import {
  AUTHORITY_STATUSES, CERTIFICATE_STATE_FIELDS, TOMBSTONE_STATUSES, TRUST_STATE_FIELDS,
} from './inventoryTypes';
import {
  HEX32_RE, HEX64_RE, KID_RE, UID_RE, bindingDiffers, canTransition, checkExactKeys,
  cloneTrustKey, hasField, isSafeInt, parseTimestamp, reject, requireB64Url, requireRecord,
} from './inventorySupport';

export interface ParsedTrustState {
  contentDigest: string | null;
  highestRevision: number;
  highestSequence: number;
  keys: InventoryTrustKey[];
  byKid: Map<string, InventoryTrustKey>;
  subjectDeviceId: string | null;
  certificates: Record<string, InventoryCertificateState>;
  lastPayloadCanonical: string | null;
  lastPayloadSha256: string | null;
}

export interface KeyStateUpdate {
  keys: InventoryTrustKey[];
  transitions: InventoryKeyTransition[];
  learned: InventoryLearnedKey[];
}

function parseStateKey(value: unknown): InventoryTrustKey {
  const rawKey = requireRecord(value, 'invalid_trust_state', 'trust_state key is malformed');
  const kid = rawKey['kid'];
  if (typeof kid !== 'string' || !KID_RE.test(kid)) {
    throw reject('invalid_trust_state', 'trust_state key is malformed');
  }
  const purpose = rawKey['purpose'];
  const publicKey = rawKey['public_key'];
  const notBefore = rawKey['not_before'];
  const notAfter = rawKey['not_after'];
  const status = rawKey['status'];
  if (purpose !== 'target-authority' || typeof publicKey !== 'string' ||
      typeof notBefore !== 'string' || typeof notAfter !== 'string' ||
      typeof status !== 'string' || AUTHORITY_STATUSES.indexOf(status) < 0) {
    throw reject('invalid_trust_state', `pre-existing key ${kid} is malformed`);
  }
  try {
    requireB64Url(publicKey, 32, 'public_key', 'invalid_trust_state');
    const nb = parseTimestamp(notBefore, 'not_before');
    const na = parseTimestamp(notAfter, 'not_after');
    if (na <= nb) {
      throw reject('invalid_trust_state', `pre-existing key ${kid} has invalid validity`);
    }
  } catch (e) {
    throw reject('invalid_trust_state', `pre-existing key ${kid} is malformed`);
  }
  return {
    kid: kid,
    purpose: 'target-authority',
    public_key: publicKey,
    not_before: notBefore,
    not_after: notAfter,
    status: status,
  };
}

function parseCertificateState(value: unknown, targetId: string): InventoryCertificateState {
  if (!UID_RE.test(targetId)) {
    throw reject('invalid_trust_state', 'trust_state.certificates target_id is malformed');
  }
  const entry = requireRecord(value, 'invalid_trust_state',
    'trust_state.certificates entry must be an object');
  try {
    checkExactKeys(entry, CERTIFICATE_STATE_FIELDS, 'trust_state certificates entry');
  } catch (e) {
    throw reject('invalid_trust_state', `trust_state certificate state for ${targetId} is malformed`);
  }
  const revision = entry['revision'];
  const certificateId = entry['certificate_id'];
  const documentSha = entry['document_sha256'];
  const kid = entry['kid'];
  if (!isSafeInt(revision) || revision < 1 ||
      typeof certificateId !== 'string' || !HEX32_RE.test(certificateId) ||
      typeof documentSha !== 'string' || !HEX64_RE.test(documentSha) ||
      typeof kid !== 'string' || !KID_RE.test(kid)) {
    throw reject('invalid_trust_state',
      `trust_state certificate state for ${targetId} is malformed or has no document digest`);
  }
  return {
    revision: revision,
    certificate_id: certificateId,
    document_sha256: documentSha,
    kid: kid,
  };
}

export function parseTrustState(value: unknown): ParsedTrustState {
  const obj = requireRecord(value, 'invalid_trust_state', 'trust_state must be an object');
  const stateKeys = Object.keys(obj);
  for (let i = 0; i < stateKeys.length; i++) {
    if (TRUST_STATE_FIELDS.indexOf(stateKeys[i]) < 0) {
      throw reject('invalid_trust_state', `unknown trust_state field ${stateKeys[i]}`);
    }
  }
  const seq = obj['highest_sequence'];
  const rev = obj['highest_revision'];
  if (!isSafeInt(seq) || seq < 0 || !isSafeInt(rev) || rev < 0) {
    throw reject('invalid_trust_state', 'highest_sequence/highest_revision must be integers');
  }
  let contentDigest: string | null = null;
  if (hasField(obj, 'content_digest') && obj['content_digest'] !== null) {
    if (obj['content_digest'] === '') {
      contentDigest = null;
    } else if (typeof obj['content_digest'] !== 'string' || !HEX64_RE.test(obj['content_digest'])) {
      throw reject('invalid_trust_state', 'trust_state.content_digest is malformed');
    } else {
      contentDigest = obj['content_digest'];
    }
  }
  const keys: InventoryTrustKey[] = [];
  const byKid = new Map<string, InventoryTrustKey>();
  if (hasField(obj, 'keys')) {
    if (!Array.isArray(obj['keys'])) {
      throw reject('invalid_trust_state', 'trust_state.keys must be an array');
    }
    const rawKeys = obj['keys'] as unknown[];
    for (let i = 0; i < rawKeys.length; i++) {
      const key = parseStateKey(rawKeys[i]);
      if (byKid.has(key.kid)) {
        throw reject('invalid_trust_state', `duplicate trust_state key ${key.kid}`);
      }
      keys.push(key);
      byKid.set(key.kid, key);
    }
  }
  let subjectDeviceId: string | null = null;
  if (hasField(obj, 'subject_device_id') && obj['subject_device_id'] !== null) {
    if (typeof obj['subject_device_id'] !== 'string' || !UID_RE.test(obj['subject_device_id'])) {
      throw reject('invalid_trust_state', 'trust_state.subject_device_id is malformed');
    }
    subjectDeviceId = obj['subject_device_id'];
  }
  const certificates: Record<string, InventoryCertificateState> = {};
  if (hasField(obj, 'certificates') && obj['certificates'] !== null) {
    const rawCerts = requireRecord(obj['certificates'], 'invalid_trust_state',
      'trust_state.certificates must be an object');
    const targetIds = Object.keys(rawCerts);
    for (let i = 0; i < targetIds.length; i++) {
      certificates[targetIds[i]] = parseCertificateState(rawCerts[targetIds[i]], targetIds[i]);
    }
  }
  let lastCanonical: string | null = null;
  if (hasField(obj, 'last_payload_canonical') && obj['last_payload_canonical'] !== null) {
    if (typeof obj['last_payload_canonical'] !== 'string') {
      throw reject('invalid_trust_state', 'trust_state.last_payload_canonical is malformed');
    }
    lastCanonical = obj['last_payload_canonical'];
  }
  let lastSha: string | null = null;
  if (hasField(obj, 'last_payload_sha256') && obj['last_payload_sha256'] !== null) {
    if (typeof obj['last_payload_sha256'] !== 'string' || !HEX64_RE.test(obj['last_payload_sha256'])) {
      throw reject('invalid_trust_state', 'trust_state.last_payload_sha256 is malformed');
    }
    lastSha = obj['last_payload_sha256'];
  }
  return {
    contentDigest: contentDigest,
    highestRevision: rev,
    highestSequence: seq,
    keys: keys,
    byKid: byKid,
    subjectDeviceId: subjectDeviceId,
    certificates: certificates,
    lastPayloadCanonical: lastCanonical,
    lastPayloadSha256: lastSha,
  };
}

export function checkPayloadBindings(state: ParsedTrustState, payloadKeys: InventoryTrustKey[]): void {
  for (let i = 0; i < payloadKeys.length; i++) {
    const pk = payloadKeys[i];
    const existing = state.byKid.get(pk.kid);
    if (existing !== undefined && bindingDiffers(existing, pk)) {
      throw reject('key_binding_changed',
        `pre-existing kid ${pk.kid} changed key material, purpose, or validity`, 'authority_keys',
        pk.kid);
    }
  }
}

export function applyKeyTransitions(
  state: ParsedTrustState,
  payloadKeys: InventoryTrustKey[],
  payloadKeyMap: Map<string, InventoryTrustKey>,
  authenticated: string[],
): KeyStateUpdate {
  const newKeys = new Map<string, InventoryTrustKey>();
  const keyOrder: string[] = [];
  for (let i = 0; i < state.keys.length; i++) {
    const key = cloneTrustKey(state.keys[i]);
    newKeys.set(key.kid, key);
    keyOrder.push(key.kid);
  }
  const transitions: InventoryKeyTransition[] = [];
  const learned: InventoryLearnedKey[] = [];
  const catchUpSigner = authenticated[0];
  for (let i = 0; i < payloadKeys.length; i++) {
    const pk = payloadKeys[i];
    const existing = newKeys.get(pk.kid);
    if (existing === undefined) {
      learned.push({
        kid: pk.kid,
        status: pk.status,
        via: `authenticated catch-up from pre-existing eligible signer ${catchUpSigner}`,
      });
      newKeys.set(pk.kid, cloneTrustKey(pk));
      keyOrder.push(pk.kid);
      continue;
    }
    const oldStatus = existing.status;
    const newStatus = pk.status;
    if (oldStatus === newStatus) {
      continue;
    }
    if (TOMBSTONE_STATUSES.indexOf(oldStatus) >= 0 &&
        (newStatus === 'active' || newStatus === 'next' || newStatus === 'retiring')) {
      const detail = oldStatus === 'retired'
        ? 'retired -> active is forbidden; verify_only/retired are permanent tombstones and their ' +
          'kid/public-key bindings cannot be reused.'
        : 'verify_only -> active/next/retiring is forbidden; verify_only keys verify only unexpired ' +
          'certificates and are never inventory signers again.';
      throw reject('key_status_resurrection', detail, 'authority_keys', pk.kid);
    }
    if (!canTransition(oldStatus, newStatus)) {
      throw reject('invalid_key_transition',
        `${oldStatus} -> ${newStatus} is not a forward transition`, 'authority_keys', pk.kid);
    }
    transitions.push({ kid: pk.kid, from: oldStatus, to: newStatus });
    existing.status = newStatus;
  }
  for (let i = 0; i < state.keys.length; i++) {
    const stateKey = state.keys[i];
    if ((stateKey.status === 'active' || stateKey.status === 'retiring') &&
        !payloadKeyMap.has(stateKey.kid)) {
      throw reject('active_signer_removed',
        `active/retiring signer ${stateKey.kid} is missing from authority_keys`, 'authority_keys',
        stateKey.kid);
    }
  }
  const keys: InventoryTrustKey[] = [];
  for (let i = 0; i < keyOrder.length; i++) {
    const key = newKeys.get(keyOrder[i]);
    if (key !== undefined) {
      keys.push(cloneTrustKey(key));
    }
  }
  return { keys: keys, transitions: transitions, learned: learned };
}
