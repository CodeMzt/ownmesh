// SPDX-License-Identifier: GPL-3.0-or-later
// Shared pure-TS primitives for signed-inventory verification: canonical JSON,
// timestamps, strict base64url, key objects, and injected crypto adapters.

import { canonicalJson } from './canonicalJson';
import { sha256Hex } from './sha256';
import type {
  InventoryAnnouncedKey, InventoryCrypto, InventoryTrustKey, InventoryVerification,
} from './inventoryTypes';
import { ANNOUNCED_KEY_FIELDS, AUTHORITY_KEY_FIELDS, AUTHORITY_STATUSES } from './inventoryTypes';

export const UID_RE = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/;
export const KID_RE = /^[a-z0-9_-]{1,32}$/;
export const DEVICE_NAME_RE = /^[a-z0-9][a-z0-9-]{1,31}$/;
export const SSH_FP_RE = /^SHA256:[A-Za-z0-9+/]{43}=$/;
export const HEX32_RE = /^[0-9a-f]{32}$/;
export const HEX64_RE = /^[0-9a-f]{64}$/;
const TIMESTAMP_RE = /^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})Z$/;
const B64URL = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

// ArkTS callers can inject the platform Ed25519 verify and reuse the pure SHA-256 helper.
export function withPureSha256(
  verifyEd25519: (publicKeyB64u: string, messageUtf8: string, signatureB64u: string) => boolean,
): InventoryCrypto {
  return {
    verifyEd25519: verifyEd25519,
    sha256HexUtf8: (text: string): string => sha256Hex(text),
  };
}

export class InventoryReject extends Error {
  reason: string;
  detail: string;
  field: string;
  offendingKid: string;
  introducedKid: string;

  constructor(reason: string, detail: string, field: string, offendingKid: string, introducedKid: string) {
    super(reason);
    this.reason = reason;
    this.detail = detail;
    this.field = field;
    this.offendingKid = offendingKid;
    this.introducedKid = introducedKid;
  }
}

export function reject(reason: string, detail: string, field: string = '', offendingKid: string = '',
  introducedKid: string = ''): InventoryReject {
  return new InventoryReject(reason, detail, field, offendingKid, introducedKid);
}

export function emptyVerification(): InventoryVerification {
  return {
    accepted: false,
    reason: '',
    detail: '',
    field: '',
    offending_kid: '',
    introduced_kid: '',
    replayed: false,
    subject_device_id: '',
    revision: 0,
    sequence: 0,
    content_digest: '',
    authenticated_kids: [],
    ignored_witness_kids: [],
    witness_details: [],
    required_server_signers: [],
    missing_required_signatures: [],
    key_transitions: [],
    learned_keys: [],
    certificates: [],
    targets: [],
    revoked_targets: [],
    revoked_target_ids: [],
    authority_keys: [],
    host_policy_keys: [],
    password_ticket_keys: [],
    next_state: null,
  };
}

export function rejectedResult(error: InventoryReject): InventoryVerification {
  const result = emptyVerification();
  result.accepted = false;
  result.reason = error.reason;
  result.detail = error.detail;
  result.field = error.field;
  result.offending_kid = error.offendingKid;
  result.introduced_kid = error.introducedKid;
  return result;
}

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

export function hasField(obj: Record<string, unknown>, key: string): boolean {
  return Object.keys(obj).indexOf(key) >= 0;
}

export function requireRecord(value: unknown, reason: string, detail: string): Record<string, unknown> {
  if (!isRecord(value)) {
    throw reject(reason, detail);
  }
  return value;
}

export function checkExactKeys(obj: Record<string, unknown>, keys: string[], context: string): void {
  const ownKeys = Object.keys(obj);
  for (let i = 0; i < ownKeys.length; i++) {
    if (keys.indexOf(ownKeys[i]) < 0) {
      throw reject('unknown_field', `unknown field '${ownKeys[i]}' in ${context}`, ownKeys[i]);
    }
  }
  for (let i = 0; i < keys.length; i++) {
    if (!hasField(obj, keys[i])) {
      throw reject('missing_field', `missing field '${keys[i]}' in ${context}`, keys[i]);
    }
  }
}

export function isSafeInt(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value);
}

export function parseTimestamp(value: unknown, label: string): number {
  if (typeof value !== 'string') {
    throw reject('invalid_timestamp', `${label} must be a UTC timestamp`, label);
  }
  const match = TIMESTAMP_RE.exec(value);
  if (match === null) {
    throw reject('invalid_timestamp', `${label} is not a canonical UTC timestamp`, label);
  }
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const hour = Number(match[4]);
  const minute = Number(match[5]);
  const second = Number(match[6]);
  if (year < 1970 || month < 1 || month > 12 || day < 1 || day > 31 ||
      hour > 23 || minute > 59 || second > 59) {
    throw reject('invalid_timestamp', `${label} is not a canonical UTC timestamp`, label);
  }
  const millis = Date.UTC(year, month - 1, day, hour, minute, second);
  const date = new Date(millis);
  if (date.getUTCFullYear() !== year || date.getUTCMonth() !== month - 1 ||
      date.getUTCDate() !== day || date.getUTCHours() !== hour ||
      date.getUTCMinutes() !== minute || date.getUTCSeconds() !== second) {
    throw reject('invalid_timestamp', `${label} is not a canonical UTC timestamp`, label);
  }
  return Math.floor(millis / 1000);
}

function decodeB64UrlStrict(value: string): number[] | null {
  if (value.length === 0) {
    return null;
  }
  const out: number[] = [];
  let buffer = 0;
  let bits = 0;
  for (let i = 0; i < value.length; i++) {
    const index = B64URL.indexOf(value.charAt(i));
    if (index < 0) {
      return null;
    }
    buffer = (buffer << 6) | index;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out.push((buffer >>> bits) & 0xff);
      buffer = buffer & ((1 << bits) - 1);
    }
  }
  if (bits > 0 && buffer !== 0) {
    return null;
  }
  return out;
}

export function requireB64Url(value: unknown, expectedLength: number, label: string,
  reason: string): string {
  if (typeof value !== 'string') {
    throw reject(reason, `${label} must be a base64url string`);
  }
  const decoded = decodeB64UrlStrict(value);
  if (decoded === null || decoded.length !== expectedLength) {
    throw reject(reason, `${label} must be canonical base64url`);
  }
  return value;
}

export function canonicalText(value: unknown, reason: string): string {
  const result = canonicalJson(value);
  if (!result.ok) {
    throw reject(reason, `document is not canonical JSON: ${result.error}`);
  }
  return result.value;
}

export function cloneTrustKey(key: InventoryTrustKey): InventoryTrustKey {
  return {
    kid: key.kid,
    purpose: key.purpose,
    public_key: key.public_key,
    not_before: key.not_before,
    not_after: key.not_after,
    status: key.status,
  };
}

function parseAuthorityKey(value: unknown): InventoryTrustKey {
  const obj = requireRecord(value, 'invalid_key_object', 'key must be an object');
  checkExactKeys(obj, AUTHORITY_KEY_FIELDS, 'key object');
  const kid = obj['kid'];
  if (typeof kid !== 'string' || !KID_RE.test(kid)) {
    throw reject('invalid_key_object', 'kid must match [a-z0-9_-]{1,32}', 'kid',
      typeof kid === 'string' ? kid : '');
  }
  if (obj['purpose'] !== 'target-authority') {
    throw reject('invalid_key_object', 'authority key purpose must be target-authority', 'purpose', kid);
  }
  requireB64Url(obj['public_key'], 32, 'public_key', 'invalid_key_object');
  const nb = parseTimestamp(obj['not_before'], 'not_before');
  const na = parseTimestamp(obj['not_after'], 'not_after');
  if (na <= nb) {
    throw reject('invalid_key_object', 'not_after must be after not_before', 'not_after', kid);
  }
  const status = obj['status'];
  if (typeof status !== 'string' || AUTHORITY_STATUSES.indexOf(status) < 0) {
    throw reject('invalid_key_object', 'invalid authority key status', 'status', kid);
  }
  return {
    kid: kid,
    purpose: 'target-authority',
    public_key: obj['public_key'] as string,
    not_before: obj['not_before'] as string,
    not_after: obj['not_after'] as string,
    status: status,
  };
}

function parseAnnouncedKey(value: unknown, purpose: string): InventoryAnnouncedKey {
  const obj = requireRecord(value, 'invalid_key_object', 'key must be an object');
  checkExactKeys(obj, ANNOUNCED_KEY_FIELDS, 'announced key object');
  const kid = obj['kid'];
  if (typeof kid !== 'string' || !KID_RE.test(kid)) {
    throw reject('invalid_key_object', 'invalid kid', 'kid', typeof kid === 'string' ? kid : '');
  }
  if (obj['purpose'] !== purpose) {
    throw reject('invalid_key_object', `key purpose must be ${purpose}`, 'purpose', kid);
  }
  requireB64Url(obj['public_key'], 32, 'public_key', 'invalid_key_object');
  const nb = parseTimestamp(obj['not_before'], 'not_before');
  const na = parseTimestamp(obj['not_after'], 'not_after');
  if (na <= nb) {
    throw reject('invalid_key_object', 'not_after must be after not_before', 'not_after', kid);
  }
  return {
    kid: kid,
    purpose: purpose,
    public_key: obj['public_key'] as string,
    not_before: obj['not_before'] as string,
    not_after: obj['not_after'] as string,
  };
}

export function parseAuthorityKeys(value: unknown): InventoryTrustKey[] {
  if (!Array.isArray(value)) {
    throw reject('invalid_payload', 'authority_keys must be an array', 'authority_keys');
  }
  if (value.length === 0 || value.length > 16) {
    throw reject('invalid_payload', 'authority_keys has invalid length', 'authority_keys');
  }
  const out: InventoryTrustKey[] = [];
  const seen = new Set<string>();
  for (let i = 0; i < value.length; i++) {
    const key = parseAuthorityKey(value[i]);
    if (seen.has(key.kid)) {
      throw reject('duplicate_kid', `duplicate kid ${key.kid} in authority_keys`, 'authority_keys', key.kid);
    }
    seen.add(key.kid);
    out.push(key);
  }
  return out;
}

export function parseAnnouncedKeys(value: unknown, purpose: string, field: string): InventoryAnnouncedKey[] {
  if (!Array.isArray(value)) {
    throw reject('invalid_payload', `${field} must be an array`, field);
  }
  if (value.length === 0 || value.length > 16) {
    throw reject('invalid_payload', `${field} has invalid length`, field);
  }
  const out: InventoryAnnouncedKey[] = [];
  const seen = new Set<string>();
  for (let i = 0; i < value.length; i++) {
    const key = parseAnnouncedKey(value[i], purpose);
    if (seen.has(key.kid)) {
      throw reject('duplicate_kid', `duplicate kid ${key.kid} in ${field}`, field, key.kid);
    }
    seen.add(key.kid);
    out.push(key);
  }
  return out;
}

export function verifyEd25519(crypto: InventoryCrypto, publicKey: string, message: string,
  signature: string): boolean {
  try {
    return crypto.verifyEd25519(publicKey, message, signature) === true;
  } catch (e) {
    return false;
  }
}

export function bindingDiffers(a: InventoryTrustKey, b: InventoryTrustKey): boolean {
  return a.public_key !== b.public_key || a.purpose !== b.purpose ||
    a.not_before !== b.not_before || a.not_after !== b.not_after;
}

export function canTransition(from: string, to: string): boolean {
  if (from === to) {
    return true;
  }
  if (from === 'next') {
    return to === 'active' || to === 'retired';
  }
  if (from === 'active') {
    return to === 'retiring' || to === 'verify_only' || to === 'retired';
  }
  if (from === 'retiring') {
    return to === 'verify_only' || to === 'retired';
  }
  if (from === 'verify_only') {
    return to === 'retired';
  }
  return false;
}
