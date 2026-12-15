// SPDX-License-Identifier: GPL-3.0-or-later
// TypeScript exact-byte vector entry for M0.5 #2 / M1 E5 (G2-01, G2-03, G3-02).
// It verifies the signed bytes with Node Ed25519/SHA-256, exercises the production
// TypeScript inventory verifier, and independently verifies the host-policy,
// desktop-password ticket, target-certificate, bootstrap bundle and locator vectors.

import { strict as assert } from 'node:assert';
import { createHash, createPrivateKey, createPublicKey, sign as cryptoSign, verify as cryptoVerify } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { isIP } from 'node:net';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

import { canonicalJson } from '../../apps/harmony/entry/src/main/ets/core/canonicalJson.ts';
import {
  buildLocator,
  formatFingerprintSummary,
  isCanonicalPortalOrigin,
  parseLocator,
} from '../../apps/harmony/entry/src/main/ets/core/bootstrapLocator.ts';
import {
  MAX_BUNDLE_BYTES,
  computeBundleFingerprint,
  parseUtcSeconds,
  validateBundle,
} from '../../apps/harmony/entry/src/main/ets/core/bundleRules.ts';
import {
  INVENTORY_PREFIX,
  TARGET_CERTIFICATE_PREFIX,
  inventoryContentDigestHex,
  inventorySigningInput,
  verifyInventory,
} from '../../apps/harmony/entry/src/main/ets/core/inventoryTrust.ts';
import { sha256Hex } from '../../apps/harmony/entry/src/main/ets/core/sha256.ts';

const HERE = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(HERE, '..', '..');
const VECTORS_DIR = join(REPO_ROOT, 'contracts', 'protocol', 'vectors');
const LOCAL_SUBJECT = 'dev_phone_a';
const HOST_POLICY_PREFIX = 'OwnMesh host policy v1\n';
const DESKTOP_PASSWORD_PREFIX = 'OwnMesh desktop password v1\n';
const BOOTSTRAP_PREFIX = 'OwnMesh bootstrap v1\n';
const SPKI_ED25519_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');
const SPKI_P256_PREFIX = Buffer.from('3059301306072a8648ce3d020106082a8648ce3d030107034200', 'hex');
const PKCS8_ED25519_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');
const KID_RE = /^[a-z0-9_-]{1,32}$/;
const DEVICE_ID_RE = /^[a-z0-9][a-z0-9_-]{1,63}$/;
const HEX32_RE = /^[0-9a-f]{32}$/;
const HEX64_RE = /^[0-9a-f]{64}$/;
const UTC_RE = /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$/;
const B64URL_RE = /^[A-Za-z0-9_-]*$/;

let checks = 0;

function ok(value: unknown, message: string): void {
  checks++;
  assert.ok(value, message);
}

function eq(actual: unknown, expected: unknown, message: string): void {
  checks++;
  assert.deepEqual(actual, expected, message);
}

function same(actual: unknown, expected: unknown, message: string): void {
  checks++;
  assert.strictEqual(actual, expected, message);
}

function clone<T>(value: T): T {
  return JSON.parse(JSON.stringify(value)) as T;
}

function readJson(name: string): any {
  return JSON.parse(readFileSync(join(VECTORS_DIR, name), 'utf8'));
}

function canonicalText(value: unknown, label: string): string {
  const result = canonicalJson(value);
  ok(result.ok, `${label}: canonical JSON failed: ${result.error}`);
  return result.value;
}

function sha256HexUtf8(text: string): string {
  return createHash('sha256').update(text, 'utf8').digest('hex');
}

function base64UrlBytes(text: unknown, label: string, expectedLength?: number): Buffer {
  ok(typeof text === 'string' && B64URL_RE.test(text), `${label}: malformed base64url`);
  const textValue = text as string;
  const bytes = Buffer.from(textValue, 'base64url');
  ok(bytes.toString('base64url') === textValue, `${label}: non-canonical base64url`);
  if (expectedLength !== undefined) {
    same(bytes.length, expectedLength, `${label}: decoded length`);
  }
  return bytes;
}

function verifyEd25519(publicKeyB64u: string, messageUtf8: string, signatureB64u: string): boolean {
  try {
    const publicKey = base64UrlBytes(publicKeyB64u, 'public key', 32);
    const signature = base64UrlBytes(signatureB64u, 'signature', 64);
    const key = createPublicKey({
      key: Buffer.concat([SPKI_ED25519_PREFIX, publicKey]),
      format: 'der',
      type: 'spki',
    });
    return cryptoVerify(null, Buffer.from(messageUtf8, 'utf8'), key, signature);
  } catch {
    return false;
  }
}

function publicKeyFromSeed(seedHex: string): string {
  const seed = Buffer.from(seedHex, 'hex');
  ok(seed.length === 32, 'test-only seed length');
  const privateKey = createPrivateKey({
    key: Buffer.concat([PKCS8_ED25519_PREFIX, seed]),
    format: 'der',
    type: 'pkcs8',
  });
  const der = createPublicKey(privateKey).export({ format: 'der', type: 'spki' }) as Buffer;
  return der.subarray(der.length - 32).toString('base64url');
}

function signEd25519WithSeed(seedHex: string, messageUtf8: string): string {
  const seed = Buffer.from(seedHex, 'hex');
  ok(seed.length === 32, 'test-only signing seed length');
  const privateKey = createPrivateKey({
    key: Buffer.concat([PKCS8_ED25519_PREFIX, seed]),
    format: 'der',
    type: 'pkcs8',
  });
  return cryptoSign(null, Buffer.from(messageUtf8, 'utf8'), privateKey).toString('base64url');
}

function parseTimestamp(text: unknown, label: string): number {
  ok(typeof text === 'string' && UTC_RE.test(text as string), `${label}: UTC timestamp format`);
  const value = text as string;
  const ms = Date.parse(value);
  ok(Number.isFinite(ms), `${label}: parsable UTC timestamp`);
  same(new Date(ms).toISOString(), value.replace('Z', '.000Z'), `${label}: canonical timestamp`);
  return Math.floor(ms / 1000);
}

function exactKeys(obj: any, allowed: string[], label: string): void {
  ok(obj !== null && typeof obj === 'object' && !Array.isArray(obj), `${label}: object`);
  for (const key of Object.keys(obj)) {
    ok(allowed.includes(key), `${label}: unknown field ${key}`);
  }
  for (const key of allowed) {
    ok(Object.prototype.hasOwnProperty.call(obj, key), `${label}: missing field ${key}`);
  }
}

function deviceIdOk(value: unknown): boolean {
  return typeof value === 'string' && DEVICE_ID_RE.test(value);
}

function loadTestKeys(): { file: any; byKid: Map<string, any> } {
  const file = readJson('test-keys.json');
  same(file.algorithm, 'Ed25519', 'test-keys algorithm');
  ok(Array.isArray(file.keys) && file.keys.length >= 11, 'test-keys list');
  const byKid = new Map<string, any>();
  for (const key of file.keys) {
    ok(KID_RE.test(key.kid), `test key kid ${key.kid}`);
    ok(!byKid.has(key.kid), `test key duplicate ${key.kid}`);
    ok(typeof key.seed_hex === 'string' && /^[0-9a-f]{64}$/.test(key.seed_hex), `test key seed ${key.kid}`);
    ok(typeof key.public_key === 'string' && B64URL_RE.test(key.public_key), `test key public ${key.kid}`);
    same(publicKeyFromSeed(key.seed_hex), key.public_key, `test key public derives from seed ${key.kid}`);
    const notBefore = parseTimestamp(key.not_before, `test key ${key.kid} not_before`);
    const notAfter = parseTimestamp(key.not_after, `test key ${key.kid} not_after`);
    ok(notAfter > notBefore, `test key ${key.kid} validity window`);
    byKid.set(key.kid, key);
  }
  return { file, byKid };
}

function exportInventoryVectors() {
  return readJson('inventory.json');
}

export function verifyInventoryVectors(): { vectors: number; checks: number; accepted: number; rejected: number } {
  const beforeChecks = checks;
  const testKeys = loadTestKeys();
  const file = exportInventoryVectors();
  same(file.protocol, 'ownmesh-inventory-v1', 'inventory protocol');
  same(file.schema, 1, 'inventory schema');
  same(file.signing_prefix, INVENTORY_PREFIX, 'inventory prefix');
  ok(Array.isArray(file.vectors) && file.vectors.length >= 13, 'inventory vectors present');

  let nodeVerifyCalls = 0;
  let nodeShaCalls = 0;
  const nodeCrypto = {
    verifyEd25519(publicKeyB64u: string, messageUtf8: string, signatureB64u: string): boolean {
      nodeVerifyCalls++;
      return verifyEd25519(publicKeyB64u, messageUtf8, signatureB64u);
    },
    sha256HexUtf8(text: string): string {
      nodeShaCalls++;
      return sha256HexUtf8(text);
    },
  };
  const resultsById = new Map<string, any>();
  const vectorsById = new Map<string, any>();
  let acceptedCount = 0;
  let rejectedCount = 0;

  for (const vector of file.vectors) {
    const id = vector.id;
    vectorsById.set(id, vector);
    const envelope = vector.envelope;
    const payload = envelope.payload;
    eq(payload.subject_device_id, LOCAL_SUBJECT, `${id} fixed local subject fixture`);
    for (const key of payload.authority_keys || []) {
      ok(testKeys.byKid.has(key.kid), `${id} key ${key.kid} known test key`);
      same(testKeys.byKid.get(key.kid).public_key, key.public_key, `${id} key ${key.kid} public binding`);
      same(testKeys.byKid.get(key.kid).purpose, key.purpose, `${id} key ${key.kid} purpose`);
    }
    for (const key of vector.trust_state.keys || []) {
      ok(testKeys.byKid.has(key.kid), `${id} state key ${key.kid} known test key`);
      same(testKeys.byKid.get(key.kid).public_key, key.public_key, `${id} state key ${key.kid} public binding`);
    }

    const canonical = canonicalText(payload, `${id} inventory payload`);
    same(canonical, vector.canonical_payload, `${id} canonical payload exact bytes`);
    const signingInput = INVENTORY_PREFIX + canonical;
    same(signingInput, vector.signing_input_utf8, `${id} signing input exact bytes`);
    same(sha256HexUtf8(signingInput), vector.signing_input_sha256_hex, `${id} node signing-input SHA-256`);
    same(sha256Hex(signingInput), vector.signing_input_sha256_hex, `${id} pure TS SHA-256 agrees`);
    same(inventorySigningInput(payload), signingInput, `${id} production signing-input builder`);

    const reduced: any = clone(payload);
    delete reduced.sequence;
    delete reduced.issued_at;
    delete reduced.expires;
    const digestCanonical = canonicalText(reduced, `${id} content digest canonical`);
    same(digestCanonical, vector.content_digest_canonical_utf8, `${id} content digest bytes`);
    same(sha256HexUtf8(digestCanonical), vector.content_digest, `${id} node content digest`);
    same(inventoryContentDigestHex(payload, nodeCrypto), vector.content_digest, `${id} production content digest`);

    const keyMap = new Map<string, any>();
    for (const key of payload.authority_keys || []) keyMap.set(key.kid, key);
    for (const key of vector.trust_state.keys || []) {
      if (!keyMap.has(key.kid)) keyMap.set(key.kid, key);
    }
    const signatureByKid = new Map<string, string>();
    for (const signature of envelope.signatures || []) {
      if (!signatureByKid.has(signature.kid)) signatureByKid.set(signature.kid, signature.signature);
      if ((vector.expect.authenticated_kids || []).includes(signature.kid)) {
        ok(keyMap.has(signature.kid), `${id} authenticated signer key present ${signature.kid}`);
        same(verifyEd25519(keyMap.get(signature.kid).public_key, signingInput, signature.signature), true,
          `${id} real Ed25519 verification for ${signature.kid}`);
      }
    }
    if (Array.isArray(vector.expect.witness_details)) {
      for (const detail of vector.expect.witness_details) {
        ok(keyMap.has(detail.kid), `${id} witness key ${detail.kid} present`);
        same(verifyEd25519(keyMap.get(detail.kid).public_key, signingInput, signatureByKid.get(detail.kid) || ''),
          detail.signature === 'valid', `${id} witness ${detail.kid} crypto detail`);
      }
    }

    const state = clone(vector.trust_state);
    const candidate = clone(envelope);
    const stateBefore = JSON.stringify(state);
    const envelopeBefore = JSON.stringify(candidate);
    const nowSec = Math.floor(Date.parse(payload.issued_at) / 1000) + 60;
    nodeVerifyCalls = 0;
    nodeShaCalls = 0;
    const result = verifyInventory(candidate, state, {
      nowSec,
      subjectDeviceId: LOCAL_SUBJECT,
      crypto: nodeCrypto,
    });
    same(JSON.stringify(state), stateBefore, `${id} trusted state not mutated`);
    same(JSON.stringify(candidate), envelopeBefore, `${id} envelope not mutated`);
    same(result.accepted, vector.expect.accepted, `${id} inventory verdict`);
    eq(result.accepted, vector.expect.accepted, `${id} inventory verdict equality`);
    if (vector.expect.accepted) {
      acceptedCount++;
      ok(result.next_state !== null, `${id} accepted state`);
      ok(nodeVerifyCalls > 0, `${id} injected Ed25519 called`);
      ok(nodeShaCalls > 0, `${id} injected SHA-256 called`);
      eq(result.authenticated_kids, vector.expect.authenticated_kids, `${id} authenticated kids`);
      eq(result.missing_required_signatures, [], `${id} missing required signatures`);
      if ('ignored_witness_kids' in vector.expect) {
        eq(result.ignored_witness_kids, vector.expect.ignored_witness_kids, `${id} ignored witness kids`);
      }
      if ('required_server_signers' in vector.expect) {
        eq(result.required_server_signers, vector.expect.required_server_signers, `${id} required server signers`);
      }
      if ('key_transitions' in vector.expect) {
        eq(result.key_transitions, vector.expect.key_transitions, `${id} key transitions`);
      }
      if ('learned_keys' in vector.expect) {
        eq(result.learned_keys.map((key: any) => ({ kid: key.kid, status: key.status, via: key.via })),
          vector.expect.learned_keys, `${id} authenticated catch-up learned keys`);
      }
      if ('certificate_verified' in vector.expect) {
        const target = vector.expect.certificate_verified;
        const match = result.certificates.find((cert: any) =>
          cert.verified && cert.target_id === target.target_id &&
          cert.kid === target.kid && cert.revision === target.revision);
        ok(Boolean(match), `${id} verified certificate ${JSON.stringify(target)}`);
      }
      if ('witness_details' in vector.expect) {
        eq(result.witness_details, vector.expect.witness_details, `${id} witness details`);
      }
    } else {
      rejectedCount++;
      eq(result.next_state, null, `${id} rejection leaves state unchanged`);
      same(result.reason, vector.expect.reason, `${id} inventory rejection reason`);
      if ('offending_kid' in vector.expect) {
        same(result.offending_kid, vector.expect.offending_kid, `${id} offending kid`);
      }
      if ('introduced_kid' in vector.expect) {
        same(result.introduced_kid, vector.expect.introduced_kid, `${id} introduced kid`);
      }
      ok(typeof result.detail === 'string' && result.detail.length > 0, `${id} rejection detail present`);
    }
    resultsById.set(id, result);
  }

  for (const vector of file.vectors) {
    if (!vector.expect.accepted) continue;
    const result = resultsById.get(vector.id);
    if ('content_digest_same_as' in vector.expect) {
      same(result.next_state.content_digest,
        resultsById.get(vector.expect.content_digest_same_as).next_state.content_digest,
        `${vector.id} content digest preserved across expiry refresh`);
    }
    if ('changed_fields' in vector.expect) {
      const base = vectorsById.get('initial_issuance').envelope.payload;
      const changed = [...new Set([...Object.keys(vector.envelope.payload), ...Object.keys(base)])]
        .filter((key) => JSON.stringify(vector.envelope.payload[key]) !== JSON.stringify(base[key])).sort();
      eq(changed, [...vector.expect.changed_fields].sort(), `${vector.id} precisely changed fields`);
    }
    if ('signature_bytes_changed_vs' in vector.expect) {
      const other = vectorsById.get(vector.expect.signature_bytes_changed_vs);
      ok(vector.envelope.signatures[0].signature !== other.envelope.signatures[0].signature,
        `${vector.id} fresh signature bytes`);
    }
  }

  // Independent negative: tampering a signed payload without re-signing must fail real Ed25519.
  const initial = vectorsById.get('initial_issuance');
  const tampered = clone(initial.envelope.payload);
  tampered.revision += 1;
  const tamperedInput = INVENTORY_PREFIX + canonicalText(tampered, 'tampered inventory payload');
  same(verifyEd25519(testKeys.byKid.get('ta_k0').public_key, tamperedInput,
    initial.envelope.signatures[0].signature), false, 'tampered inventory signature fails closed');

  // Dual-sign requirement: stripping a legitimate retiring signature must fail closed.
  const overlap = vectorsById.get('overlap_dual_signed');
  const overlapOptions = {
    nowSec: Math.floor(Date.parse(overlap.envelope.payload.issued_at) / 1000) + 60,
    subjectDeviceId: LOCAL_SUBJECT,
    crypto: nodeCrypto,
  };
  const overlapAccepted = verifyInventory(clone(overlap.envelope), clone(overlap.trust_state), overlapOptions);
  same(overlapAccepted.accepted, true, 'overlap accepted for synthetic transition chain');
  eq(overlapAccepted.key_transitions, overlap.expect.key_transitions, 'overlap next->active / active->retiring transitions');
  const stripped = clone(overlap.envelope);
  stripped.signatures = stripped.signatures.filter((signature: any) => signature.kid === 'ta_k0');
  const strippedResult = verifyInventory(stripped, clone(overlap.trust_state), overlapOptions);
  same(strippedResult.accepted, false, 'stripped required retiring signature rejected');
  same(strippedResult.reason, 'missing_required_signature', 'stripped signature rejection reason');

  const signInventory = (payload: any, kids: string[]) => {
    const input = INVENTORY_PREFIX + canonicalText(payload, 'synthetic inventory payload');
    return {
      payload,
      signatures: [...kids].sort().map((kid) => ({
        kid,
        signature: signEd25519WithSeed(testKeys.byKid.get(kid).seed_hex, input),
      })),
    };
  };
  // Full forward chain: next -> active -> retiring -> verify_only -> retired.
  const verifyOnlyPayload = clone(overlap.envelope.payload);
  verifyOnlyPayload.sequence = 45;
  verifyOnlyPayload.revision = 130;
  verifyOnlyPayload.issued_at = '2026-01-01T00:45:00Z';
  verifyOnlyPayload.expires = '2026-01-01T01:00:00Z';
  verifyOnlyPayload.authority_keys[0].status = 'verify_only';
  const verifyOnlyResult = verifyInventory(signInventory(verifyOnlyPayload, ['ta_k0', 'ta_k1']),
    clone(overlapAccepted.next_state), {
      nowSec: Math.floor(Date.parse('2026-01-01T00:46:00Z') / 1000),
      subjectDeviceId: LOCAL_SUBJECT,
      crypto: nodeCrypto,
    });
  same(verifyOnlyResult.accepted, true, 'retiring -> verify_only accepted');
  eq(verifyOnlyResult.key_transitions, [{ kid: 'ta_k0', from: 'retiring', to: 'verify_only' }],
    'retiring -> verify_only transition');
  const retiredPayload = clone(verifyOnlyPayload);
  retiredPayload.sequence = 46;
  retiredPayload.revision = 131;
  retiredPayload.issued_at = '2026-01-01T01:00:00Z';
  retiredPayload.expires = '2026-01-01T01:15:00Z';
  retiredPayload.authority_keys[0].status = 'retired';
  const retiredResult = verifyInventory(signInventory(retiredPayload, ['ta_k1']),
    clone(verifyOnlyResult.next_state), {
      nowSec: Math.floor(Date.parse('2026-01-01T01:01:00Z') / 1000),
      subjectDeviceId: LOCAL_SUBJECT,
      crypto: nodeCrypto,
    });
  same(retiredResult.accepted, true, 'verify_only -> retired accepted');
  eq(retiredResult.key_transitions, [{ kid: 'ta_k0', from: 'verify_only', to: 'retired' }],
    'verify_only -> retired transition');
  const resurrectPayload = clone(retiredPayload);
  resurrectPayload.sequence = 47;
  resurrectPayload.revision = 132;
  resurrectPayload.issued_at = '2026-01-01T01:15:00Z';
  resurrectPayload.expires = '2026-01-01T01:30:00Z';
  resurrectPayload.authority_keys[0].status = 'active';
  const resurrectResult = verifyInventory(signInventory(resurrectPayload, ['ta_k0', 'ta_k1']),
    clone(retiredResult.next_state), {
      nowSec: Math.floor(Date.parse('2026-01-01T01:16:00Z') / 1000),
      subjectDeviceId: LOCAL_SUBJECT,
      crypto: nodeCrypto,
    });
  same(resurrectResult.accepted, false, 'retired -> active resurrection rejected');
  same(resurrectResult.reason, 'key_status_resurrection', 'tombstone resurrection rejection reason');
  same(resurrectResult.offending_kid, 'ta_k0', 'tombstone resurrection offending kid');

  return { vectors: file.vectors.length, checks: checks - beforeChecks, accepted: acceptedCount, rejected: rejectedCount };
}

function localHistoryReason(result: any): string | null {
  if (result.accepted) return null;
  if (result.reason === 'subject_mismatch') return 'subject_mismatch';
  if (result.reason === 'certificate_invalid' &&
      (result.detail === 'certificate revision went backwards' ||
       result.detail === 'same certificate revision and id has a different canonical document' ||
       result.detail === 'same certificate version cannot be trusted without a stored document digest')) {
    return 'certificate_revision_replay';
  }
  throw new Error(`unmapped inventory history rejection: ${result.reason}: ${result.detail}`);
}

export function verifyInventoryHistory(): { steps: number; checks: number } {
  const beforeChecks = checks;
  loadTestKeys();
  const inventory = exportInventoryVectors();
  const history = readJson('inventory-history.json');
  same(history.protocol, 'ownmesh-inventory-history-v1', 'inventory history protocol');
  same(history.schema, 1, 'inventory history schema');
  same(history.signing_prefix, INVENTORY_PREFIX, 'inventory history prefix');
  same(history.subject_device_id, LOCAL_SUBJECT, 'inventory history local subject');
  same(history.target_id, 'dev_work_pc', 'inventory history target');
  ok(Array.isArray(history.steps) && history.steps.length >= 9, 'inventory history steps');

  const seed = inventory.vectors.find((vector: any) => vector.id === history.seed_vector_id);
  ok(Boolean(seed), 'inventory history seed vector exists');
  const nodeCrypto = {
    verifyEd25519: (publicKey: string, message: string, signature: string) =>
      verifyEd25519(publicKey, message, signature),
    sha256HexUtf8,
  };
  const seedStateBefore = JSON.stringify(seed.trust_state);
  const seedResult = verifyInventory(clone(seed.envelope), clone(seed.trust_state), {
    nowSec: Math.floor(Date.parse(seed.envelope.payload.issued_at) / 1000),
    subjectDeviceId: LOCAL_SUBJECT,
    crypto: nodeCrypto,
  });
  same(seedResult.accepted, true, 'inventory history seed accepted');
  ok(seedResult.next_state !== null, 'inventory history seed advances state');
  same(JSON.stringify(seed.trust_state), seedStateBefore, 'inventory history seed state immutable');
  let trustedState = seedResult.next_state;
  let lastAccepted = seedResult;

  for (const step of history.steps) {
    const message = inventorySigningInput(step.envelope.payload);
    ok(message !== null, `${step.id} history payload canonical`);
    const keys = new Map<string, any>();
    for (const key of step.envelope.payload.authority_keys || []) keys.set(key.kid, key);
    for (const key of trustedState.keys || []) {
      if (!keys.has(key.kid)) keys.set(key.kid, key);
    }
    ok(Array.isArray(step.envelope.signatures) && step.envelope.signatures.length > 0,
      `${step.id} history signatures`);
    for (const signature of step.envelope.signatures) {
      ok(keys.has(signature.kid), `${step.id} history signer key ${signature.kid}`);
      same(verifyEd25519(keys.get(signature.kid).public_key, message, signature.signature), true,
        `${step.id} history Ed25519 crypto ${signature.kid}`);
    }
    const stateBefore = JSON.stringify(trustedState);
    const envelopeBefore = JSON.stringify(step.envelope);
    const result = verifyInventory(clone(step.envelope), trustedState, {
      nowSec: Math.floor(Date.parse(step.envelope.payload.issued_at) / 1000),
      subjectDeviceId: LOCAL_SUBJECT,
      crypto: nodeCrypto,
    });
    same(JSON.stringify(trustedState), stateBefore, `${step.id} history state immutable`);
    same(JSON.stringify(step.envelope), envelopeBefore, `${step.id} history envelope immutable`);
    same(result.accepted, step.expect.accepted, `${step.id} history verdict`);
    eq(result.accepted, step.expect.accepted, `${step.id} history verdict equality`);
    same(localHistoryReason(result), step.expect.reason, `${step.id} history rejection reason`);
    if (result.accepted) {
      ok(result.next_state !== null, `${step.id} history accepted state`);
      trustedState = result.next_state;
      lastAccepted = result;
    } else {
      eq(result.next_state, null, `${step.id} history rejection state null`);
    }
    same(trustedState.highest_sequence, step.expect.highest_sequence, `${step.id} highest_sequence`);
    same(trustedState.highest_revision, step.expect.highest_revision, `${step.id} highest_revision`);
    same(lastAccepted.targets.some((target: any) => target.target_id === history.target_id),
      step.expect.target_present, `${step.id} target visibility`);
    const certState = trustedState.certificates === undefined ? undefined : trustedState.certificates[history.target_id];
    ok(Boolean(certState), `${step.id} certificate high-water retained`);
    same(certState.revision, step.expect.certificate_revision, `${step.id} certificate revision`);
    same(certState.document_sha256, step.expect.document_sha256, `${step.id} certificate document digest`);
  }
  return { steps: history.steps.length, checks: checks - beforeChecks };
}

export function verifyTargetCertificateVectors(): { vectors: number; checks: number } {
  const beforeChecks = checks;
  const testKeys = loadTestKeys();
  const file = readJson('target-certificate.json');
  same(file.protocol, 'ownmesh-target-certificate-v1', 'target certificate protocol');
  same(file.schema, 1, 'target certificate schema');
  same(file.signing_prefix, TARGET_CERTIFICATE_PREFIX, 'target certificate prefix');
  ok(Array.isArray(file.vectors) && file.vectors.length === 2, 'target certificate vectors');
  for (const vector of file.vectors) {
    const canonical = canonicalText(vector.document, `${vector.id} certificate document`);
    same(canonical, vector.canonical_document, `${vector.id} canonical document exact bytes`);
    const signingInput = TARGET_CERTIFICATE_PREFIX + canonical;
    same(signingInput, vector.signing_input_utf8, `${vector.id} certificate signing input bytes`);
    same(sha256HexUtf8(signingInput), vector.signing_input_sha256_hex, `${vector.id} certificate signing-input SHA-256`);
    same(verifyEd25519(vector.public_key, signingInput, vector.signature), true,
      `${vector.id} certificate real Ed25519 verification`);
    const testKey = testKeys.byKid.get(vector.kid);
    ok(Boolean(testKey), `${vector.id} known target-authority key`);
    same(testKey.purpose, 'target-authority', `${vector.id} signer purpose`);
    same(vector.public_key, testKey.public_key, `${vector.id} signer public key binding`);
    const document = vector.document;
    same(document.v, 1, `${vector.id} document v`);
    ok(deviceIdOk(document.target_id), `${vector.id} document target_id`);
    ok(Array.isArray(document.addresses) && document.addresses.length > 0, `${vector.id} document addresses`);
    for (const address of document.addresses) ok(isIP(address) !== 0, `${vector.id} document address IP`);
    ok(document.transport === 'exchange' || document.transport === 'linux-ssh', `${vector.id} document transport`);
    ok(typeof document.ssh_host_fingerprint === 'string' &&
      /^SHA256:[A-Za-z0-9+/]{43}=?$/.test(document.ssh_host_fingerprint), `${vector.id} ssh fingerprint`);
    ok(typeof document.certificate_id === 'string' && HEX32_RE.test(document.certificate_id),
      `${vector.id} certificate_id`);
    ok(Number.isSafeInteger(document.revision) && document.revision >= 0, `${vector.id} revision`);
    const notBefore = parseTimestamp(document.not_before, `${vector.id} not_before`);
    const notAfter = parseTimestamp(document.not_after, `${vector.id} not_after`);
    ok(notBefore < notAfter, `${vector.id} certificate validity window`);
    const expect = vector.expect;
    same(expect.valid, true, `${vector.id} expected valid`);
    same(expect.certificate_id, document.certificate_id, `${vector.id} expected certificate_id`);
    same(expect.revision, document.revision, `${vector.id} expected revision`);
    same(expect.target_id, document.target_id, `${vector.id} expected target_id`);
    same(expect.not_before_lt_not_after, notBefore < notAfter, `${vector.id} expected validity ordering`);
    same(expect.signer_purpose, testKey.purpose, `${vector.id} expected signer purpose`);
  }
  return { vectors: file.vectors.length, checks: checks - beforeChecks };
}

interface PinnedKey {
  kid: string;
  purpose: string;
  public_key: string;
  not_before: string;
  not_after: string;
  not_before_sec: number;
  not_after_sec: number;
}

function parsePinnedKeys(pins: any, field: string, purpose: string, label: string): PinnedKey[] {
  ok(pins && typeof pins === 'object' && !Array.isArray(pins), `${label}: pins object`);
  const raw = pins[field];
  ok(Array.isArray(raw), `${label}: ${field} array`);
  const out: PinnedKey[] = [];
  const seen = new Set<string>();
  for (const entry of raw) {
    exactKeys(entry, ['kid', 'purpose', 'public_key', 'not_before', 'not_after'], `${label} pinned ${field} key`);
    ok(KID_RE.test(entry.kid), `${label}: pinned kid ${entry.kid}`);
    ok(!seen.has(entry.kid), `${label}: duplicate pinned kid ${entry.kid}`);
    seen.add(entry.kid);
    same(entry.purpose, purpose, `${label}: pinned key purpose ${entry.kid}`);
    base64UrlBytes(entry.public_key, `${label}: pinned public key ${entry.kid}`, 32);
    const notBefore = parseTimestamp(entry.not_before, `${label}: pinned not_before`);
    const notAfter = parseTimestamp(entry.not_after, `${label}: pinned not_after`);
    ok(notBefore < notAfter, `${label}: pinned window ${entry.kid}`);
    out.push({
      kid: entry.kid, purpose: entry.purpose, public_key: entry.public_key,
      not_before: entry.not_before, not_after: entry.not_after,
      not_before_sec: notBefore, not_after_sec: notAfter,
    });
  }
  return out;
}

interface Failure {
  accepted: false;
  reason: string;
  offending_kid?: string;
  signer_kid?: string;
  field?: string;
  detail: string;
}

interface SignatureResult {
  accepted: true;
  authenticated_kids: string[];
  ignored_witness_kids: string[];
  signing_input: string;
}

function parseSignaturesAndVerify(
  envelope: any,
  prefix: string,
  pinned: PinnedKey[],
  nowSec: number,
  label: string,
): SignatureResult | Failure {
  if (!envelope || typeof envelope !== 'object' || Array.isArray(envelope)) {
    return { accepted: false, reason: 'invalid_envelope', detail: 'envelope must be an object' };
  }
  for (const key of Object.keys(envelope)) {
    if (key !== 'payload' && key !== 'signatures') {
      return { accepted: false, reason: 'unknown_field', field: key, detail: `unknown envelope field ${key}` };
    }
  }
  if (!('payload' in envelope) || !('signatures' in envelope)) {
    return { accepted: false, reason: 'missing_field', detail: 'envelope requires payload and signatures' };
  }
  if (!Array.isArray(envelope.signatures) || envelope.signatures.length === 0 || envelope.signatures.length > 32) {
    return { accepted: false, reason: 'invalid_envelope', detail: 'signatures must contain 1..32 entries' };
  }
  const seen = new Set<string>();
  for (const sig of envelope.signatures) {
    if (!sig || typeof sig !== 'object' || Array.isArray(sig)) {
      return { accepted: false, reason: 'invalid_envelope', detail: 'signature entry must be object' };
    }
    if (Object.keys(sig).length !== 2 || !('kid' in sig) || !('signature' in sig)) {
      return { accepted: false, reason: 'invalid_envelope', detail: 'signature entry fields' };
    }
    if (typeof sig.kid !== 'string' || !KID_RE.test(sig.kid)) {
      return { accepted: false, reason: 'invalid_signature_encoding', detail: 'invalid signature kid' };
    }
    if (seen.has(sig.kid)) {
      return {
        accepted: false, reason: 'duplicate_kid', offending_kid: sig.kid,
        detail: `duplicate signature kid ${sig.kid}`,
      };
    }
    seen.add(sig.kid);
    try {
      base64UrlBytes(sig.signature, `${label}: signature ${sig.kid}`, 64);
    } catch {
      return {
        accepted: false, reason: 'invalid_signature_encoding', offending_kid: sig.kid,
        detail: `invalid signature encoding for ${sig.kid}`,
      };
    }
  }
  const payload = envelope.payload;
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    return { accepted: false, reason: 'invalid_payload', detail: 'payload must be an object' };
  }
  const canonicalResult = canonicalJson(payload);
  if (!canonicalResult.ok) {
    return { accepted: false, reason: 'invalid_payload', detail: canonicalResult.error };
  }
  const signingInput = prefix + canonicalResult.value;
  const pinnedMap = new Map<string, PinnedKey>();
  for (const key of pinned) pinnedMap.set(key.kid, key);
  const authenticated = new Set<string>();
  const ignored = new Set<string>();
  for (const sig of envelope.signatures) {
    const pin = pinnedMap.get(sig.kid);
    if (!pin || nowSec < pin.not_before_sec || nowSec >= pin.not_after_sec) {
      ignored.add(sig.kid);
      continue;
    }
    if (!verifyEd25519(pin.public_key, signingInput, sig.signature)) {
      return {
        accepted: false, reason: 'signature_verification_failed', offending_kid: sig.kid,
        detail: `pinned key ${sig.kid} signature verification failed`,
      };
    }
    authenticated.add(sig.kid);
  }
  if (authenticated.size === 0) {
    return {
      accepted: false, reason: 'no_pinned_signature', signer_kid: envelope.signatures[0].kid,
      detail: 'no valid signature under a persisted pre-existing pinned key',
    };
  }
  return {
    accepted: true,
    authenticated_kids: [...authenticated].sort(),
    ignored_witness_kids: [...ignored].sort(),
    signing_input: signingInput,
  };
}

function parsePlainKeyList(value: any, purpose: string, label: string): any[] {
  if (!Array.isArray(value)) throw new Error(`${label}: must be an array`);
  const out: any[] = [];
  const seen = new Set<string>();
  for (const key of value) {
    exactKeys(key, ['kid', 'purpose', 'public_key', 'not_before', 'not_after'], label);
    ok(KID_RE.test(key.kid), `${label}: kid ${key.kid}`);
    ok(!seen.has(key.kid), `${label}: duplicate kid ${key.kid}`);
    seen.add(key.kid);
    same(key.purpose, purpose, `${label}: purpose ${key.kid}`);
    base64UrlBytes(key.public_key, `${label}: public_key ${key.kid}`, 32);
    const notBefore = parseTimestamp(key.not_before, `${label}: not_before ${key.kid}`);
    const notAfter = parseTimestamp(key.not_after, `${label}: not_after ${key.kid}`);
    ok(notBefore < notAfter, `${label}: validity window ${key.kid}`);
    out.push(key);
  }
  return out;
}

function validateGrantPublicKey(publicKey: unknown, label: string): void {
  const bytes = base64UrlBytes(publicKey, label);
  if (bytes.length === 32) return;
  ok(bytes.length === 65 && bytes[0] === 0x04, `${label}: uncompressed P-256 point`);
  try {
    createPublicKey({
      key: Buffer.concat([SPKI_P256_PREFIX, bytes]),
      format: 'der',
      type: 'spki',
    });
  } catch {
    throw new Error(`${label}: invalid P-256 point`);
  }
}

function parseHostPolicyPayload(payload: any): any {
  const allowed = ['v', 'target_id', 'target', 'nonce', 'issued_at', 'expires_at', 'policy_revision',
    'peers', 'grants', 'host_policy_keys', 'password_ticket_keys'];
  for (const key of Object.keys(payload)) {
    if (!allowed.includes(key)) {
      return { accepted: false, reason: 'unknown_field', field: key, detail: `unknown host-policy field ${key}` };
    }
  }
  for (const key of allowed) {
    if (!(key in payload)) {
      return { accepted: false, reason: 'missing_field', field: key, detail: `missing host-policy field ${key}` };
    }
  }
  if (payload.v !== 1) return { accepted: false, reason: 'invalid_payload', detail: 'host policy v must be 1' };
  if (!deviceIdOk(payload.target_id)) {
    return { accepted: false, reason: 'invalid_payload', detail: 'invalid target_id' };
  }
  if (typeof payload.target !== 'string' || payload.target.length === 0 || payload.target.length > 128) {
    return { accepted: false, reason: 'invalid_payload', detail: 'invalid target' };
  }
  if (typeof payload.nonce !== 'string' || !HEX32_RE.test(payload.nonce)) {
    return { accepted: false, reason: 'invalid_payload', detail: 'invalid nonce' };
  }
  let issuedAt: number;
  let expiresAt: number;
  try {
    issuedAt = parseTimestamp(payload.issued_at, 'host policy issued_at');
    expiresAt = parseTimestamp(payload.expires_at, 'host policy expires_at');
  } catch (error) {
    return { accepted: false, reason: 'invalid_payload', detail: String(error) };
  }
  if (expiresAt <= issuedAt) {
    return { accepted: false, reason: 'invalid_payload', detail: 'expires_at must be after issued_at' };
  }
  if (!Number.isSafeInteger(payload.policy_revision) || payload.policy_revision < 0) {
    return { accepted: false, reason: 'invalid_payload', detail: 'invalid policy_revision' };
  }
  if (!Array.isArray(payload.peers) || !Array.isArray(payload.grants)) {
    return { accepted: false, reason: 'invalid_payload', detail: 'peers and grants must be arrays' };
  }
  const peerNames = new Map<string, string>();
  for (const peer of payload.peers) {
    try {
      exactKeys(peer, ['id', 'name', 'addresses'], 'host policy peer');
    } catch (error) {
      return { accepted: false, reason: 'invalid_payload', detail: String(error) };
    }
    if (!deviceIdOk(peer.id) || peerNames.has(peer.id) ||
        typeof peer.name !== 'string' || peer.name.length === 0 || peer.name.length > 128 ||
        !Array.isArray(peer.addresses)) {
      return { accepted: false, reason: 'invalid_payload', detail: 'invalid peer' };
    }
    for (const address of peer.addresses) {
      if (typeof address !== 'string' || isIP(address) === 0) {
        return { accepted: false, reason: 'invalid_payload', detail: 'invalid peer address' };
      }
    }
    peerNames.set(peer.id, peer.name);
  }
  const grantKeys = new Set<string>();
  for (const grant of payload.grants) {
    try {
      exactKeys(grant, ['source_id', 'name', 'public_key', 'remote', 'files', 'clipboard'], 'host policy grant');
      validateGrantPublicKey(grant.public_key, 'host policy grant public_key');
    } catch (error) {
      return { accepted: false, reason: 'invalid_payload', detail: String(error) };
    }
    if (!deviceIdOk(grant.source_id) || peerNames.get(grant.source_id) !== grant.name ||
        grantKeys.has(grant.public_key) ||
        !['deny', 'view', 'control'].includes(grant.remote) ||
        !['deny', 'read', 'write'].includes(grant.files) ||
        typeof grant.clipboard !== 'boolean' ||
        (grant.clipboard && grant.remote !== 'control') ||
        (grant.remote === 'deny' && grant.files === 'deny')) {
      return { accepted: false, reason: 'invalid_payload', detail: 'invalid grant' };
    }
    grantKeys.add(grant.public_key);
  }
  let hostPolicyKeys: any[];
  let passwordTicketKeys: any[];
  try {
    hostPolicyKeys = parsePlainKeyList(payload.host_policy_keys, 'host-policy', 'host_policy_keys');
    passwordTicketKeys = parsePlainKeyList(payload.password_ticket_keys, 'password-ticket', 'password_ticket_keys');
  } catch (error) {
    return { accepted: false, reason: 'invalid_payload', detail: String(error) };
  }
  return {
    accepted: true,
    policy: {
      target_id: payload.target_id, target: payload.target, nonce: payload.nonce,
      issued_at: payload.issued_at, expires_at: payload.expires_at, issued_sec: issuedAt, expires_sec: expiresAt,
      policy_revision: payload.policy_revision, host_policy_keys: hostPolicyKeys,
      password_ticket_keys: passwordTicketKeys,
    },
  };
}

function keyBindingSame(a: any, b: any): boolean {
  return a.kid === b.kid && a.purpose === b.purpose && a.public_key === b.public_key &&
    a.not_before === b.not_before && a.not_after === b.not_after;
}

function applyAnnouncements(pinned: PinnedKey[], announced: any[], label: string): { learned: string[] } | Failure {
  const byKid = new Map<string, any>();
  for (const key of announced) byKid.set(key.kid, key);
  for (const pin of pinned) {
    const announcedKey = byKid.get(pin.kid);
    if (announcedKey && !keyBindingSame(pin, announcedKey)) {
      return {
        accepted: false, reason: 'key_binding_mismatch', offending_kid: pin.kid,
        detail: `${label}: announced key ${pin.kid} changes immutable binding`,
      };
    }
  }
  const learned = announced.map((key) => key.kid)
    .filter((kid) => !pinned.some((pin) => pin.kid === kid)).sort();
  return { learned };
}

function verifyHostPolicyVector(vector: any): { accepted: true; details: any } | Failure {
  const envelope = vector.envelope;
  const payload = envelope.payload;
  const canonical = canonicalJson(payload);
  if (!canonical.ok) return { accepted: false, reason: 'invalid_payload', detail: canonical.error };
  same(canonical.value, vector.canonical_payload, `${vector.id} host-policy canonical bytes`);
  const signingInput = HOST_POLICY_PREFIX + canonical.value;
  same(signingInput, vector.signing_input_utf8, `${vector.id} host-policy signing input bytes`);
  same(sha256HexUtf8(signingInput), vector.signing_input_sha256_hex,
    `${vector.id} host-policy signing-input SHA-256`);

  const pins = parsePinnedKeys(vector.pins, 'host_policy_keys', 'host-policy', vector.id);
  const pinsBefore = JSON.stringify(vector.pins);
  const issuedSec = parseTimestamp(payload.issued_at, `${vector.id} issued_at`);
  const nowSec = issuedSec + 10;
  const sigResult = parseSignaturesAndVerify(envelope, HOST_POLICY_PREFIX, pins, nowSec, vector.id);
  if (!sigResult.accepted) return sigResult;

  const parsed = parseHostPolicyPayload(payload);
  if (!parsed.accepted) return parsed;
  const policy = parsed.policy;
  same(policy.target_id, 'dev_work_pc', `${vector.id} expected target_id`);
  same(policy.target, 'work-pc', `${vector.id} expected target name`);
  if (issuedSec > nowSec + 300) {
    return { accepted: false, reason: 'policy_not_yet_valid', detail: 'issued_at in future' };
  }
  if (policy.expires_sec <= nowSec) {
    return { accepted: false, reason: 'policy_expired', detail: 'policy expired' };
  }
  const duration = policy.expires_sec - policy.issued_sec;
  if (duration <= 0 || duration > 300) {
    return { accepted: false, reason: 'policy_ttl_invalid', detail: 'host policy duration out of range' };
  }

  const eligiblePinned = pins.filter((pin) => nowSec >= pin.not_before_sec && nowSec < pin.not_after_sec)
    .map((pin) => pin.kid).sort();
  for (const kid of eligiblePinned) {
    if (!sigResult.authenticated_kids.includes(kid)) {
      return {
        accepted: false, reason: 'missing_required_signature', offending_kid: kid,
        detail: `pinned host-policy key ${kid} did not authenticate`,
      };
    }
  }
  const learnedHost = applyAnnouncements(pins, policy.host_policy_keys, `${vector.id} host-policy`);
  if ('accepted' in learnedHost && learnedHost.accepted === false) return learnedHost;
  const learnedTicket = applyAnnouncements(
    parsePinnedKeys(vector.pins, 'password_ticket_keys', 'password-ticket', vector.id),
    policy.password_ticket_keys,
    `${vector.id} password-ticket`,
  );
  if ('accepted' in learnedTicket && learnedTicket.accepted === false) return learnedTicket;
  same(JSON.stringify(vector.pins), pinsBefore, `${vector.id} pins unchanged`);

  const announcedHostKids = policy.host_policy_keys.map((key: any) => key.kid).sort();
  const announcedTicketKids = policy.password_ticket_keys.map((key: any) => key.kid).sort();
  const leaseRule = `fetch_start + ${duration} s on a suspend-inclusive monotonic clock`;
  return {
    accepted: true,
    details: {
      policy_revision: policy.policy_revision,
      signed_duration_s: duration,
      lease_deadline_rule: leaseRule,
      authenticated_kids: sigResult.authenticated_kids,
      ignored_witness_kids: sigResult.ignored_witness_kids,
      announced_host_policy_keys: announcedHostKids,
      announced_password_ticket_keys: announcedTicketKids,
      learned_announced_host_policy_keys: (learnedHost as any).learned,
      learned_announced_password_ticket_keys: (learnedTicket as any).learned,
      required_server_signers: eligiblePinned,
    },
  };
}

export function verifyHostPolicyVectors(): { vectors: number; checks: number } {
  const beforeChecks = checks;
  loadTestKeys();
  const file = readJson('host-policy.json');
  same(file.protocol, 'ownmesh-host-policy-v1', 'host-policy protocol');
  same(file.schema, 1, 'host-policy schema');
  same(file.signing_prefix, HOST_POLICY_PREFIX, 'host-policy prefix');
  ok(Array.isArray(file.vectors) && file.vectors.length >= 8, 'host-policy vectors');
  for (const vector of file.vectors) {
    const actual: any = verifyHostPolicyVector(vector);
    const expect = vector.expect;
    same(actual.accepted, expect.accepted, `${vector.id} host-policy verdict`);
    if (!actual.accepted) {
      same(actual.reason, expect.reason, `${vector.id} host-policy rejection reason`);
      if ('offending_kid' in expect) same(actual.offending_kid, expect.offending_kid, `${vector.id} offending kid`);
      if ('signer_kid' in expect) same(actual.signer_kid, expect.signer_kid, `${vector.id} signer kid`);
      if ('field' in expect) same(actual.field, expect.field, `${vector.id} offending field`);
      continue;
    }
    eq(actual.details.authenticated_kids, expect.authenticated_kids, `${vector.id} authenticated kids`);
    const expectedIgnored = 'ignored_witness_kids' in expect ? expect.ignored_witness_kids
      : 'ignored_unpinned_witness_kids' in expect ? expect.ignored_unpinned_witness_kids : null;
    if (expectedIgnored !== null) {
      eq(actual.details.ignored_witness_kids, expectedIgnored, `${vector.id} ignored witness kids`);
    }
    if ('required_server_signers' in expect) {
      eq(actual.details.required_server_signers, expect.required_server_signers, `${vector.id} required server signers`);
    }
    if ('announced_host_policy_keys' in expect) {
      eq(actual.details.announced_host_policy_keys, expect.announced_host_policy_keys,
        `${vector.id} announced host-policy keys`);
    }
    if ('announced_password_ticket_keys' in expect) {
      eq(actual.details.announced_password_ticket_keys, expect.announced_password_ticket_keys,
        `${vector.id} announced password-ticket keys`);
    }
    if ('learned_announced_host_policy_keys' in expect) {
      eq(actual.details.learned_announced_host_policy_keys, expect.learned_announced_host_policy_keys,
        `${vector.id} learned host-policy keys`);
    }
    if ('learned_announced_password_ticket_keys' in expect) {
      eq(actual.details.learned_announced_password_ticket_keys, expect.learned_announced_password_ticket_keys,
        `${vector.id} learned password-ticket keys`);
    }
    if ('policy_revision' in expect) {
      same(actual.details.policy_revision, expect.policy_revision, `${vector.id} policy_revision`);
    }
    if ('signed_duration_s' in expect) {
      same(actual.details.signed_duration_s, expect.signed_duration_s, `${vector.id} signed duration`);
    }
    if ('lease_deadline_rule' in expect) {
      same(actual.details.lease_deadline_rule, expect.lease_deadline_rule, `${vector.id} lease deadline rule`);
    }
  }
  return { vectors: file.vectors.length, checks: checks - beforeChecks };
}

function parseTicketPayload(payload: any): any {
  const allowed = ['v', 'source_id', 'target_id', 'challenge', 'expires', 'issued_at'];
  for (const key of Object.keys(payload)) {
    if (!allowed.includes(key)) {
      return { accepted: false, reason: 'unknown_field', field: key, detail: `unknown ticket payload field ${key}` };
    }
  }
  for (const key of allowed) {
    if (!(key in payload)) {
      return { accepted: false, reason: 'missing_field', field: key, detail: `missing ticket payload field ${key}` };
    }
  }
  if (payload.v !== 1) return { accepted: false, reason: 'invalid_payload', detail: 'ticket payload v must be 1' };
  if (!deviceIdOk(payload.source_id)) return { accepted: false, reason: 'invalid_payload', detail: 'invalid source_id' };
  if (!deviceIdOk(payload.target_id)) return { accepted: false, reason: 'invalid_payload', detail: 'invalid target_id' };
  if (typeof payload.challenge !== 'string' || !HEX64_RE.test(payload.challenge)) {
    return { accepted: false, reason: 'invalid_payload', detail: 'challenge must be 64 lowercase hex' };
  }
  let issuedSec: number;
  let expiresSec: number;
  try {
    issuedSec = parseTimestamp(payload.issued_at, 'ticket issued_at');
    expiresSec = parseTimestamp(payload.expires, 'ticket expires');
  } catch (error) {
    return { accepted: false, reason: 'invalid_payload', detail: String(error) };
  }
  if (expiresSec <= issuedSec) {
    return { accepted: false, reason: 'invalid_payload', detail: 'expires must be after issued_at' };
  }
  const duration = expiresSec - issuedSec;
  if (duration > 120) {
    return { accepted: false, reason: 'policy_ttl_invalid', detail: 'password ticket lifetime exceeds 120 seconds' };
  }
  return {
    accepted: true,
    payload: {
      source_id: payload.source_id, target_id: payload.target_id, challenge: payload.challenge,
      issued_sec: issuedSec, expires_sec: expiresSec, issued_at: payload.issued_at, expires: payload.expires,
      duration,
    },
  };
}

function verifyTicketVector(vector: any): any {
  const response = vector.response;
  if (!response || typeof response !== 'object' || Array.isArray(response)) {
    return { accepted: false, reason: 'invalid_envelope', detail: 'response must be object' };
  }
  for (const key of Object.keys(response)) {
    if (key !== 'ticket' && key !== 'expires_at') {
      return { accepted: false, reason: 'invalid_envelope', detail: `unknown ticket response field ${key}` };
    }
  }
  if (!('ticket' in response) || !('expires_at' in response)) {
    return { accepted: false, reason: 'invalid_envelope', detail: 'response requires ticket and expires_at' };
  }
  const ticket = response.ticket;
  if (!ticket || typeof ticket !== 'object' || Array.isArray(ticket)) {
    return { accepted: false, reason: 'invalid_envelope', detail: 'ticket must be object' };
  }
  for (const key of Object.keys(ticket)) {
    if (key !== 'payload' && key !== 'signatures') {
      return { accepted: false, reason: 'invalid_envelope', detail: `unknown ticket field ${key}` };
    }
  }
  if (!('payload' in ticket) || !('signatures' in ticket)) {
    return { accepted: false, reason: 'invalid_envelope', detail: 'ticket requires payload and signatures' };
  }
  const payload = ticket.payload;
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    return { accepted: false, reason: 'invalid_payload', detail: 'ticket payload must be object' };
  }
  const canonical = canonicalJson(payload);
  if (!canonical.ok) return { accepted: false, reason: 'invalid_payload', detail: canonical.error };
  same(canonical.value, vector.canonical_payload, `${vector.id} ticket canonical bytes`);
  const signingInput = DESKTOP_PASSWORD_PREFIX + canonical.value;
  same(signingInput, vector.signing_input_utf8, `${vector.id} ticket signing input bytes`);
  same(sha256HexUtf8(signingInput), vector.signing_input_sha256_hex, `${vector.id} ticket signing-input SHA-256`);

  const pins = parsePinnedKeys(vector.pins, 'password_ticket_keys', 'password-ticket', vector.id);
  const pinsBefore = JSON.stringify(vector.pins);
  const issuedSec = parseTimestamp(payload.issued_at, `${vector.id} ticket issued_at`);
  const nowSec = issuedSec + 5;
  const sigResult = parseSignaturesAndVerify(ticket, DESKTOP_PASSWORD_PREFIX, pins, nowSec, vector.id);
  if (!sigResult.accepted) return sigResult;
  const parsed = parseTicketPayload(payload);
  if (!parsed.accepted) return parsed;
  const ticketPayload = parsed.payload;
  if (ticketPayload.issued_sec > nowSec + 300) {
    return { accepted: false, reason: 'policy_not_yet_valid', detail: 'ticket issued_at in future' };
  }
  if (ticketPayload.expires_sec <= nowSec) {
    return { accepted: false, reason: 'policy_expired', detail: 'password ticket expired' };
  }
  if (response.expires_at !== ticketPayload.expires) {
    return { accepted: false, reason: 'invalid_payload', detail: 'top-level expires_at must equal payload.expires' };
  }
  if (ticketPayload.target_id !== 'dev_work_pc') {
    return { accepted: false, reason: 'target_mismatch', detail: 'ticket target_id mismatch' };
  }
  if (ticketPayload.source_id !== 'dev_phone_a') {
    return { accepted: false, reason: 'subject_mismatch', detail: 'ticket source_id mismatch' };
  }
  const eligiblePinned = pins.filter((pin) => nowSec >= pin.not_before_sec && nowSec < pin.not_after_sec)
    .map((pin) => pin.kid).sort();
  for (const kid of eligiblePinned) {
    if (!sigResult.authenticated_kids.includes(kid)) {
      return {
        accepted: false, reason: 'missing_required_signature', offending_kid: kid,
        detail: `pinned password-ticket key ${kid} did not authenticate`,
      };
    }
  }
  same(JSON.stringify(vector.pins), pinsBefore, `${vector.id} ticket pins unchanged`);
  return {
    accepted: true,
    details: {
      authenticated_kids: sigResult.authenticated_kids,
      ignored_witness_kids: sigResult.ignored_witness_kids,
      required_server_signers: eligiblePinned,
      challenge_hex_chars: ticketPayload.challenge.length,
      ticket_lifetime_s: ticketPayload.duration,
      pins_unchanged: true,
    },
  };
}

export function verifyDesktopPasswordVectors(): { vectors: number; checks: number } {
  const beforeChecks = checks;
  loadTestKeys();
  const file = readJson('desktop-password.json');
  same(file.protocol, 'ownmesh-desktop-password-v1', 'desktop-password protocol');
  same(file.schema, 1, 'desktop-password schema');
  same(file.signing_prefix, DESKTOP_PASSWORD_PREFIX, 'desktop-password prefix');
  ok(Array.isArray(file.vectors) && file.vectors.length === 5, 'desktop-password vectors');
  for (const vector of file.vectors) {
    const actual: any = verifyTicketVector(vector);
    const expect = vector.expect;
    same(actual.accepted, expect.accepted, `${vector.id} ticket verdict`);
    if (!actual.accepted) {
      same(actual.reason, expect.reason, `${vector.id} ticket rejection reason`);
      if ('offending_kid' in expect) same(actual.offending_kid, expect.offending_kid, `${vector.id} offending kid`);
      if ('signer_kid' in expect) same(actual.signer_kid, expect.signer_kid, `${vector.id} signer kid`);
      continue;
    }
    eq(actual.details.authenticated_kids, expect.authenticated_kids, `${vector.id} authenticated kids`);
    const expectedIgnored = 'ignored_witness_kids' in expect ? expect.ignored_witness_kids
      : 'ignored_unpinned_witness_kids' in expect ? expect.ignored_unpinned_witness_kids : null;
    if (expectedIgnored !== null) {
      eq(actual.details.ignored_witness_kids, expectedIgnored, `${vector.id} ignored witness kids`);
    }
    if ('required_server_signers' in expect) {
      eq(actual.details.required_server_signers, expect.required_server_signers, `${vector.id} required server signers`);
    }
    if ('challenge_hex_chars' in expect) {
      same(actual.details.challenge_hex_chars, expect.challenge_hex_chars, `${vector.id} challenge length`);
    }
    if ('ticket_lifetime_s' in expect) {
      same(actual.details.ticket_lifetime_s, expect.ticket_lifetime_s, `${vector.id} ticket lifetime`);
    }
    if ('pins_unchanged' in expect) {
      same(actual.details.pins_unchanged, expect.pins_unchanged, `${vector.id} pins unchanged`);
    }
  }
  // Independent negative: mutating the ticket payload invalidates a pinned signature.
  const dual = file.vectors.find((vector: any) => vector.id === 'dual_overlap_signed');
  const payload = clone(dual.response.ticket.payload);
  payload.challenge = (payload.challenge.charAt(0) === '0' ? '1' : '0') + payload.challenge.slice(1);
  const mutatedInput = DESKTOP_PASSWORD_PREFIX + canonicalText(payload, 'tampered ticket payload');
  const pins = parsePinnedKeys(dual.pins, 'password_ticket_keys', 'password-ticket', dual.id);
  same(verifyEd25519(pins[0].public_key, mutatedInput, dual.response.ticket.signatures[0].signature), false,
    'tampered ticket signature fails closed');
  return { vectors: file.vectors.length, checks: checks - beforeChecks };
}

export function verifyBootstrapVectors(): { bundles: number; locators: number; checks: number } {
  const beforeChecks = checks;
  loadTestKeys();
  const file = readJson('bootstrap.json');
  same(file.protocol, 'ownmesh-bootstrap-v1', 'bootstrap protocol');
  same(file.schema, 1, 'bootstrap schema');
  same(file.signing_prefix, null, 'bootstrap has no signature prefix');
  same(file.fingerprint_prefix, BOOTSTRAP_PREFIX, 'bootstrap fingerprint prefix');
  ok(Array.isArray(file.vectors) && file.vectors.length === 2, 'bootstrap bundle vectors');

  for (const vector of file.vectors) {
    const bundle = vector.bundle;
    const canonicalSigned = canonicalText(bundle, `${vector.id} bundle`);
    same(canonicalSigned, vector.canonical_signed_bundle, `${vector.id} canonical signed bundle bytes`);
    same(Buffer.byteLength(canonicalSigned, 'utf8'), vector.canonical_signed_bundle_bytes,
      `${vector.id} canonical bundle byte length`);
    same(sha256HexUtf8(canonicalSigned), vector.canonical_signed_bundle_sha256,
      `${vector.id} canonical bundle SHA-256`);
    const unsigned = clone(bundle);
    delete unsigned.signature;
    const signingInput = canonicalText(unsigned, `${vector.id} unsigned bundle`);
    same(signingInput, vector.signing_input_without_signature, `${vector.id} unsigned signing input bytes`);
    same(sha256HexUtf8(signingInput), vector.signing_input_sha256_hex, `${vector.id} unsigned SHA-256`);
    const authority = bundle.authority_keys.find((key: any) => key.kid === vector.signer_kid);
    ok(Boolean(authority), `${vector.id} signer key present`);
    same(authority.purpose, 'target-authority', `${vector.id} signer purpose`);
    same(authority.status, vector.signer_status, `${vector.id} signer status`);
    same(verifyEd25519(authority.public_key, signingInput, bundle.signature), true,
      `${vector.id} bundle Ed25519 signature valid`);
    const fingerprint = sha256HexUtf8(BOOTSTRAP_PREFIX + canonicalSigned);
    same(fingerprint, vector.fingerprint, `${vector.id} fingerprint exact bytes`);
    ok(HEX64_RE.test(fingerprint), `${vector.id} fingerprint lowercase hex`);
    same(formatFingerprintSummary(fingerprint), vector.fingerprint_display, `${vector.id} fingerprint display`);
    const locator = buildLocator(bundle.portal_origin, bundle.bootstrap_id, fingerprint);
    same(locator, vector.locator, `${vector.id} canonical locator`);
    same(Buffer.byteLength(locator, 'utf8'), vector.locator_bytes, `${vector.id} locator bytes`);
    const parsedLocator = parseLocator(locator);
    same(parsedLocator.valid, true, `${vector.id} locator parses`);
    ok(parsedLocator.locator !== null, `${vector.id} locator result`);
    same(parsedLocator.locator.s, bundle.portal_origin, `${vector.id} locator portal`);
    same(parsedLocator.locator.b, bundle.bootstrap_id, `${vector.id} locator bootstrap id`);
    same(parsedLocator.locator.f, fingerprint, `${vector.id} locator fingerprint`);
    same(parsedLocator.locator.bytes, vector.locator_bytes, `${vector.id} locator parsed bytes`);
    same(parsedLocator.locator.fingerprintSummary, vector.fingerprint_display,
      `${vector.id} locator fingerprint summary`);

    const nowSec = parseUtcSeconds(bundle.issued_at) + 60;
    const validation = validateBundle(canonicalSigned, {
      mode: 'locator',
      locator: { s: bundle.portal_origin, b: bundle.bootstrap_id, f: fingerprint },
      nowSec,
    });
    same(validation.ok, true, `${vector.id} production bundle validation: ${validation.reason}`);
    same(validation.fingerprint, fingerprint, `${vector.id} validated fingerprint`);
    same(validation.signingInput, signingInput, `${vector.id} validated signing input`);
    same(validation.fingerprintSummary, vector.fingerprint_display, `${vector.id} validated display`);
    same(computeBundleFingerprint(bundle), fingerprint, `${vector.id} fingerprint helper`);
    ok(Buffer.byteLength(canonicalSigned, 'utf8') <= MAX_BUNDLE_BYTES, `${vector.id} bundle 8 KiB bound`);
    ok(Buffer.byteLength(locator, 'utf8') <= 512, `${vector.id} locator 512 byte bound`);
    same(vector.expect.schema_valid, true, `${vector.id} expected schema valid`);
    same(vector.expect.bundle_fits_8192, Buffer.byteLength(canonicalSigned, 'utf8') <= 8192,
      `${vector.id} expected bundle size`);
    same(vector.expect.locator_fits_512, Buffer.byteLength(locator, 'utf8') <= 512,
      `${vector.id} expected locator size`);
    same(vector.expect.fingerprint_sha256_hex_chars, fingerprint.length, `${vector.id} expected fingerprint length`);
    same(vector.expect.signature_valid, verifyEd25519(authority.public_key, signingInput, bundle.signature),
      `${vector.id} expected signature valid`);
    same(vector.expect.signer_status, authority.status, `${vector.id} expected signer status`);
  }

  ok(Array.isArray(file.locators.valid) && file.locators.valid.length === 3, 'valid locator vectors');
  ok(Array.isArray(file.locators.invalid) && file.locators.invalid.length >= 20, 'invalid locator vectors');
  for (const item of file.locators.valid) {
    const parsed = parseLocator(item.locator);
    same(parsed.valid, true, `${item.id} valid locator parses`);
    ok(parsed.locator !== null, `${item.id} valid locator object`);
    same(parsed.locator.s, item.expect.s, `${item.id} portal origin`);
    same(parsed.locator.b, item.expect.b, `${item.id} bootstrap id`);
    same(parsed.locator.f, item.expect.f, `${item.id} fingerprint`);
    same(parsed.locator.bytes, item.expect.bytes, `${item.id} byte length`);
    same(parsed.locator.bytes, Buffer.byteLength(item.locator, 'utf8'), `${item.id} node byte length`);
    same(buildLocator(item.expect.s, item.expect.b, item.expect.f), item.locator, `${item.id} locator rebuild`);
    ok(isCanonicalPortalOrigin(item.expect.s), `${item.id} canonical origin`);
    if (item.expect.development_only === true) {
      ok(item.expect.s.startsWith('http://'), `${item.id} development loopback origin`);
    }
  }
  for (const item of file.locators.invalid) {
    const parsed = parseLocator(item.locator);
    same(parsed.valid, false, `${item.id} invalid locator rejected`);
    eq(parsed.locator, null, `${item.id} invalid locator has no binding`);
    ok(typeof parsed.error === 'string' && parsed.error.length > 0, `${item.id} invalid locator reason`);
  }
  return {
    bundles: file.vectors.length,
    locators: file.locators.valid.length + file.locators.invalid.length,
    checks: checks - beforeChecks,
  };
}

export function verifyAllTrustVectors(): {
  checks: number;
  families: Record<string, { vectors?: number; steps?: number; bundles?: number; locators?: number; checks: number }>;
} {
  checks = 0;
  loadTestKeys();
  const families: Record<string, any> = {};
  families.inventory = verifyInventoryVectors();
  families.inventory_history = verifyInventoryHistory();
  families.host_policy = verifyHostPolicyVectors();
  families.desktop_password = verifyDesktopPasswordVectors();
  families.target_certificate = verifyTargetCertificateVectors();
  families.bootstrap = verifyBootstrapVectors();
  return { checks, families };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const summary = verifyAllTrustVectors();
  process.stdout.write(JSON.stringify(summary, null, 2) + '\n');
}
