// SPDX-License-Identifier: GPL-3.0-or-later
// Client-side M1/E5 wire consumption for frozen host-policy and desktop-password
// vectors. HarmonyOS is a client, not a host: this test checks exact canonical
// bytes/hashes and independent Ed25519 primitive results with fixed test-only
// public keys. It deliberately does not implement or claim the host policy/pin
// state machine, witness selection, lease deadlines, or runtime trust roles.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createPublicKey, verify as cryptoVerify } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { canonicalJson } from '../entry/src/main/ets/core/canonicalJson.ts';
import { sha256Hex, utf8Encode } from '../entry/src/main/ets/core/sha256.ts';
import { requireB64Url, verifyEd25519 } from '../entry/src/main/ets/core/inventorySupport.ts';

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(here, '..', '..', '..');
const SPKI_ED25519_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');
const HOST_POLICY_PREFIX = 'OwnMesh host policy v1\n';
const DESKTOP_PASSWORD_PREFIX = 'OwnMesh desktop password v1\n';
const INVENTORY_PREFIX = 'OwnMesh inventory v1\n';

const nodeCrypto = {
  verifyEd25519(publicKeyB64u, messageUtf8, signatureB64u) {
    try {
      const publicKey = Buffer.from(publicKeyB64u, 'base64url');
      const signature = Buffer.from(signatureB64u, 'base64url');
      if (publicKey.length !== 32 || signature.length !== 64) return false;
      return cryptoVerify(null, Buffer.from(messageUtf8, 'utf8'),
        createPublicKey({
          key: Buffer.concat([SPKI_ED25519_PREFIX, publicKey]),
          format: 'der',
          type: 'spki',
        }), signature);
    } catch {
      return false;
    }
  },
  sha256HexUtf8(text) {
    return sha256Hex(text);
  },
};

function parseJson(name) {
  return JSON.parse(readFileSync(join(repoRoot, 'contracts/protocol/vectors', name), 'utf8'));
}

const testKeysDoc = parseJson('test-keys.json');
const fixedPublicKeys = new Map(testKeysDoc.keys.map((entry) => [entry.kid, entry.public_key]));
for (const [kid, publicKey] of fixedPublicKeys) {
  assert.equal(requireB64Url(publicKey, 32, `fixed key ${kid}`, 'invalid_key'), publicKey);
}

function str(obj, key) {
  const value = obj[key];
  assert.equal(typeof value, 'string', `string field ${key}`);
  return value;
}

function canonicalPayload(payload, id) {
  const canonical = canonicalJson(payload);
  assert.equal(canonical.ok, true, `${id} canonicalJson`);
  return canonical.value;
}

function decodeSignature(signature, id) {
  return requireB64Url(signature, 64, `${id} signature`, 'invalid_signature_encoding');
}

function verifyEnvelopeSignatures(envelope, signingInput, id) {
  assert.ok(Array.isArray(envelope.signatures) && envelope.signatures.length > 0,
    `${id} signatures nonempty`);
  return envelope.signatures.map((entry) => {
    assert.deepEqual(Object.keys(entry).sort(), ['kid', 'signature'], `${id} signature fields`);
    const kid = str(entry, 'kid');
    const publicKey = fixedPublicKeys.get(kid);
    assert.ok(publicKey, `${id} fixed public key for ${kid}`);
    requireB64Url(publicKey, 32, `${id} public key`, 'invalid_key');
    const signature = decodeSignature(str(entry, 'signature'), id);
    return { kid, valid: verifyEd25519(nodeCrypto, publicKey, signingInput, signature) };
  });
}

function assertFixedPins(vector, id) {
  const pins = vector.pins;
  assert.ok(pins && typeof pins === 'object', `${id} pins`);
  for (const field of ['host_policy_keys', 'password_ticket_keys']) {
    const array = pins[field];
    if (!Array.isArray(array)) continue;
    for (const key of array) {
      assert.equal(fixedPublicKeys.get(str(key, 'kid')), str(key, 'public_key'),
        `${id} fixed test public key for ${str(key, 'kid')}`);
    }
  }
}

function assertAuthenticatedAndWitnesses(id, expect, results) {
  for (const field of ['authenticated_kids', 'ignored_witness_kids', 'ignored_unpinned_witness_kids']) {
    const array = expect[field];
    if (!Array.isArray(array)) continue;
    for (const kid of array) {
      assert.ok(results.some((entry) => entry.kid === kid && entry.valid),
        `${id} ${field} ${kid} verifies`);
    }
  }
}

function assertSignatureFacts(id, expect, results) {
  const reason = expect.reason ?? null;
  if (reason === 'signature_verification_failed') {
    const offending = expect.offending_kid;
    assert.ok(results.some((entry) => entry.kid === offending && !entry.valid),
      `${id} offending signature fails`);
    assert.ok(results.filter((entry) => entry.kid !== offending).every((entry) => entry.valid),
      `${id} other signatures verify`);
    return;
  }
  if (reason === 'duplicate_kid') {
    const offending = expect.offending_kid;
    assert.ok(results.filter((entry) => entry.kid === offending).length >= 2,
      `${id} duplicate signature entry`);
    assert.ok(results.every((entry) => entry.valid), `${id} duplicate signatures verify`);
    return;
  }
  if (reason === 'unknown_field') {
    assert.ok(results.every((entry) => entry.valid), `${id} signed signatures verify`);
    return;
  }
  if (reason === 'no_pinned_signature') {
    assert.equal(results.length, 1, `${id} single independent signer`);
    assert.equal(results[0].kid, expect.signer_kid, `${id} signer kid`);
    assert.equal(results[0].valid, true, `${id} independent signature verifies`);
    return;
  }
  assert.ok(results.every((entry) => entry.valid), `${id} all fixture signatures verify`);
  assertAuthenticatedAndWitnesses(id, expect, results);
}

test('host-policy frozen vectors match exact canonical bytes, sha256 and fixed-key Ed25519 results', () => {
  const doc = parseJson('host-policy.json');
  assert.equal(doc.protocol, 'ownmesh-host-policy-v1');
  assert.equal(doc.schema, 1);
  assert.equal(doc.signing_prefix, HOST_POLICY_PREFIX);
  assert.ok(Array.isArray(doc.vectors) && doc.vectors.length > 0);
  const requiredPayloadFields = [
    'v', 'target_id', 'target', 'nonce', 'issued_at', 'expires_at', 'policy_revision',
    'peers', 'grants', 'host_policy_keys', 'password_ticket_keys',
  ].sort();
  for (const vector of doc.vectors) {
    const id = vector.id;
    assert.equal(vector.signing_prefix, HOST_POLICY_PREFIX, `${id} domain prefix`);
    assertFixedPins(vector, id);
    assert.deepEqual(Object.keys(vector.envelope).sort(), ['payload', 'signatures'],
      `${id} envelope fields`);
    const payload = vector.envelope.payload;
    assert.ok(requiredPayloadFields.every((field) => Object.hasOwn(payload, field)),
      `${id} required payload fields`);
    if (vector.expect.reason === 'unknown_field') {
      assert.deepEqual(Object.keys(payload).filter((field) => !requiredPayloadFields.includes(field)),
        [vector.expect.field], `${id} unknown field`);
    } else {
      assert.deepEqual(Object.keys(payload).sort(), requiredPayloadFields, `${id} payload fields`);
    }
    const issuedMs = Date.parse(str(payload, 'issued_at'));
    const expiresMs = Date.parse(str(payload, 'expires_at'));
    assert.ok(Number.isFinite(issuedMs) && Number.isFinite(expiresMs) && expiresMs > issuedMs,
      `${id} expiry range`);
    if (vector.expect.signed_duration_s !== undefined) {
      assert.equal((expiresMs - issuedMs) / 1000, vector.expect.signed_duration_s,
        `${id} signed duration`);
    }
    if (vector.expect.policy_revision !== undefined) {
      assert.equal(payload.policy_revision, vector.expect.policy_revision, `${id} policy revision`);
    }

    const canonical = canonicalPayload(payload, id);
    assert.equal(canonical, vector.canonical_payload, `${id} canonical_payload`);
    const signingInput = HOST_POLICY_PREFIX + canonical;
    assert.equal(signingInput, vector.signing_input_utf8, `${id} signing_input_utf8`);
    assert.deepEqual(utf8Encode(signingInput), Array.from(Buffer.from(vector.signing_input_utf8, 'utf8')),
      `${id} exact UTF-8 signing bytes`);
    assert.equal(sha256Hex(signingInput), vector.signing_input_sha256_hex,
      `${id} production sha256Hex`);

    const results = verifyEnvelopeSignatures(vector.envelope, signingInput, id);
    assertSignatureFacts(id, vector.expect, results);
  }
});

test('desktop-password frozen vectors match exact canonical bytes, sha256 and fixed-key Ed25519 results', () => {
  const doc = parseJson('desktop-password.json');
  assert.equal(doc.protocol, 'ownmesh-desktop-password-v1');
  assert.equal(doc.schema, 1);
  assert.equal(doc.signing_prefix, DESKTOP_PASSWORD_PREFIX);
  assert.ok(Array.isArray(doc.vectors) && doc.vectors.length > 0);
  const requiredPayloadFields = ['v', 'source_id', 'target_id', 'challenge', 'issued_at', 'expires'].sort();
  for (const vector of doc.vectors) {
    const id = vector.id;
    assert.equal(vector.signing_prefix, DESKTOP_PASSWORD_PREFIX, `${id} domain prefix`);
    assertFixedPins(vector, id);
    const response = vector.response;
    assert.deepEqual(Object.keys(response).sort(), ['expires_at', 'ticket'], `${id} response fields`);
    const ticket = response.ticket;
    assert.deepEqual(Object.keys(ticket).sort(), ['payload', 'signatures'], `${id} ticket fields`);
    const payload = ticket.payload;
    assert.deepEqual(Object.keys(payload).sort(), requiredPayloadFields, `${id} ticket payload fields`);
    assert.equal(response.expires_at, str(payload, 'expires'), `${id} response expires_at == payload.expires`);
    const issuedMs = Date.parse(str(payload, 'issued_at'));
    const expiresMs = Date.parse(str(payload, 'expires'));
    assert.ok(Number.isFinite(issuedMs) && Number.isFinite(expiresMs) && expiresMs > issuedMs,
      `${id} expiry range`);
    if (vector.expect.ticket_lifetime_s !== undefined) {
      assert.equal((expiresMs - issuedMs) / 1000, vector.expect.ticket_lifetime_s,
        `${id} ticket lifetime`);
    }
    if (vector.expect.challenge_hex_chars !== undefined) {
      const challenge = str(payload, 'challenge');
      assert.equal(challenge.length, vector.expect.challenge_hex_chars, `${id} challenge length`);
      assert.match(challenge, /^[0-9a-f]+$/, `${id} challenge lowercase hex`);
    }

    const canonical = canonicalPayload(payload, id);
    assert.equal(canonical, vector.canonical_payload, `${id} canonical_payload`);
    const signingInput = DESKTOP_PASSWORD_PREFIX + canonical;
    assert.equal(signingInput, vector.signing_input_utf8, `${id} signing_input_utf8`);
    assert.deepEqual(utf8Encode(signingInput), Array.from(Buffer.from(vector.signing_input_utf8, 'utf8')),
      `${id} exact UTF-8 signing bytes`);
    assert.equal(sha256Hex(signingInput), vector.signing_input_sha256_hex,
      `${id} production sha256Hex`);

    const results = verifyEnvelopeSignatures(ticket, signingInput, id);
    assertSignatureFacts(id, vector.expect, results);
  }
});

test('client wire tampering and cross-domain prefixes fail independent verification', () => {
  const hostDoc = parseJson('host-policy.json');
  const ticketDoc = parseJson('desktop-password.json');
  const host = hostDoc.vectors.find((vector) => vector.id === 'single_signer_active');
  const ticket = ticketDoc.vectors.find((vector) => vector.id === 'dual_overlap_signed');

  const hostPayload = host.envelope.payload;
  const hostSig = host.envelope.signatures[0];
  const hostKid = hostSig.kid;
  const hostPublicKey = fixedPublicKeys.get(hostKid);
  const hostInput = HOST_POLICY_PREFIX + canonicalPayload(hostPayload, 'host tamper fixture');
  assert.equal(verifyEd25519(nodeCrypto, hostPublicKey, hostInput, decodeSignature(hostSig.signature, 'host')), true);

  // Same signature/input moved to another domain prefix must not verify.
  const crossTicketInput = DESKTOP_PASSWORD_PREFIX + canonicalPayload(hostPayload, 'cross-domain');
  const crossInventoryInput = INVENTORY_PREFIX + canonicalPayload(hostPayload, 'cross-domain');
  assert.equal(verifyEd25519(nodeCrypto, hostPublicKey, crossTicketInput, hostSig.signature), false);
  assert.equal(verifyEd25519(nodeCrypto, hostPublicKey, crossInventoryInput, hostSig.signature), false);

  // Tampered payload and expiry fields change the exact canonical bytes and fail.
  const tamperedPayload = { ...hostPayload, policy_revision: 999 };
  assert.equal(verifyEd25519(nodeCrypto, hostPublicKey,
    HOST_POLICY_PREFIX + canonicalPayload(tamperedPayload, 'tampered payload'), hostSig.signature), false);
  const changedExpiry = { ...hostPayload, expires_at: '2026-01-01T00:03:00Z' };
  assert.equal(verifyEd25519(nodeCrypto, hostPublicKey,
    HOST_POLICY_PREFIX + canonicalPayload(changedExpiry, 'tampered expiry'), hostSig.signature), false);

  // Tampered signature bytes, wrong fixed public key and non-strict base64url fail.
  const rawSig = hostSig.signature;
  const flipped = rawSig.slice(0, 10) + (rawSig[10] === 'A' ? 'B' : 'A') + rawSig.slice(11);
  assert.equal(verifyEd25519(nodeCrypto, hostPublicKey, hostInput, decodeSignature(rawSig, 'host')), true);
  assert.equal(verifyEd25519(nodeCrypto, hostPublicKey, hostInput, decodeSignature(flipped, 'tampered')), false);
  assert.equal(verifyEd25519(nodeCrypto, fixedPublicKeys.get('hp_k1'), hostInput, hostSig.signature), false);
  assert.throws(() => requireB64Url(rawSig + '=', 64, 'signature', 'invalid_signature_encoding'));
  assert.throws(() => requireB64Url(rawSig.slice(0, 10) + '!' + rawSig.slice(11), 64, 'signature', 'invalid_signature_encoding'));

  const ticketPayload = ticket.response.ticket.payload;
  const ticketSig = ticket.response.ticket.signatures[0];
  const ticketKid = ticketSig.kid;
  const ticketPublicKey = fixedPublicKeys.get(ticketKid);
  const ticketInput = DESKTOP_PASSWORD_PREFIX + canonicalPayload(ticketPayload, 'ticket fixture');
  assert.equal(verifyEd25519(nodeCrypto, ticketPublicKey, ticketInput, decodeSignature(ticketSig.signature, 'ticket')), true);
  assert.equal(verifyEd25519(nodeCrypto, ticketPublicKey,
    HOST_POLICY_PREFIX + canonicalPayload(ticketPayload, 'cross-domain ticket'), ticketSig.signature), false);
  const changedTicketPayload = { ...ticketPayload, challenge: 'ff'.repeat(32) };
  assert.equal(verifyEd25519(nodeCrypto, ticketPublicKey,
    DESKTOP_PASSWORD_PREFIX + canonicalPayload(changedTicketPayload, 'tampered ticket'),
    ticketSig.signature), false);
  const changedTicketExpiry = { ...ticketPayload, expires: '2026-01-01T00:01:00Z' };
  assert.equal(verifyEd25519(nodeCrypto, ticketPublicKey,
    DESKTOP_PASSWORD_PREFIX + canonicalPayload(changedTicketExpiry, 'tampered ticket expiry'),
    ticketSig.signature), false);
});
