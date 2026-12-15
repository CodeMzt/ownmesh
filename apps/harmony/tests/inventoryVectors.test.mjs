// SPDX-License-Identifier: GPL-3.0-or-later
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createPrivateKey, createPublicKey, sign as cryptoSign, verify as cryptoVerify } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  INVENTORY_PREFIX, TARGET_CERTIFICATE_PREFIX, inventoryContentDigestHex, inventorySigningInput,
  verifyInventory, withPureSha256,
} from '../entry/src/main/ets/core/inventoryTrust.ts';
import { canonicalJson } from '../entry/src/main/ets/core/canonicalJson.ts';
import { sha256Hex } from '../entry/src/main/ets/core/sha256.ts';

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(here, '..', '..', '..');
const inventoryFile = JSON.parse(readFileSync(join(repoRoot, 'contracts/protocol/vectors/inventory.json'), 'utf8'));
const testKeysFile = JSON.parse(readFileSync(join(repoRoot, 'contracts/protocol/vectors/test-keys.json'), 'utf8'));
const vectors = inventoryFile.vectors;
const vectorsById = new Map(vectors.map((vector) => [vector.id, vector]));
const seeds = new Map(testKeysFile.keys.map((entry) => [entry.kid, entry.seed_hex]));
const LOCAL_SUBJECT_DEVICE_ID = 'dev_phone_a';

const SPKI_ED25519_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');
const PKCS8_ED25519_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');

let nodeVerifyCalls = 0;
let nodeShaCalls = 0;

const nodeCrypto = {
  verifyEd25519(publicKeyB64u, messageUtf8, signatureB64u) {
    nodeVerifyCalls++;
    try {
      const publicKey = Buffer.from(publicKeyB64u, 'base64url');
      const signature = Buffer.from(signatureB64u, 'base64url');
      if (publicKey.length !== 32 || signature.length !== 64) {
        return false;
      }
      const key = createPublicKey({
        key: Buffer.concat([SPKI_ED25519_PREFIX, publicKey]),
        format: 'der',
        type: 'spki',
      });
      return cryptoVerify(null, Buffer.from(messageUtf8, 'utf8'), key, signature);
    } catch {
      return false;
    }
  },
  sha256HexUtf8(text) {
    nodeShaCalls++;
    return createHash('sha256').update(text, 'utf8').digest('hex');
  },
};

function clone(value) {
  return JSON.parse(JSON.stringify(value));
}

function privateKeyFor(kid) {
  const seedHex = seeds.get(kid);
  assert.ok(seedHex, `missing test-only seed for ${kid}`);
  const seed = Buffer.from(seedHex, 'hex');
  assert.equal(seed.length, 32);
  return createPrivateKey({
    key: Buffer.concat([PKCS8_ED25519_PREFIX, seed]),
    format: 'der',
    type: 'pkcs8',
  });
}

function signUtf8(kid, messageUtf8) {
  return cryptoSign(null, Buffer.from(messageUtf8, 'utf8'), privateKeyFor(kid)).toString('base64url');
}

function signPayload(payload, signerKids) {
  const signingInput = inventorySigningInput(payload);
  assert.ok(signingInput !== null, 'payload must be canonical');
  return {
    payload,
    signatures: signerKids.map((kid) => ({ kid, signature: signUtf8(kid, signingInput) })),
  };
}

function resignTargetCertificate(payload, targetIndex, kid) {
  const certificate = payload.targets[targetIndex].certificate;
  const canonicalDoc = canonicalJson(certificate.document);
  assert.equal(canonicalDoc.ok, true);
  certificate.signature = signUtf8(kid, TARGET_CERTIFICATE_PREFIX + canonicalDoc.value);
}

function defaultNow(payload) {
  const issued = Date.parse(payload.issued_at) / 1000;
  assert.ok(Number.isFinite(issued));
  return issued + 60;
}

function makeOptions(nowSec, extra = {}) {
  return {
    nowSec,
    subjectDeviceId: LOCAL_SUBJECT_DEVICE_ID,
    crypto: nodeCrypto,
    ...extra,
  };
}

function verify(envelope, state, options) {
  return verifyInventory(envelope, state, options);
}

function assertRejected(envelope, state, options, expectedReason) {
  const stateBefore = JSON.stringify(state);
  const envelopeBefore = JSON.stringify(envelope);
  const result = verify(envelope, state, options);
  assert.equal(result.accepted, false, `expected rejection ${JSON.stringify(expectedReason)}`);
  assert.equal(result.next_state, null, 'rejection must not expose an advanced state');
  assert.ok(result.reason.length > 0, 'rejection must include a reason');
  if (Array.isArray(expectedReason)) {
    assert.ok(expectedReason.includes(result.reason),
      `expected one of ${expectedReason.join(',')}, got ${result.reason}: ${result.detail}`);
  } else if (expectedReason) {
    assert.equal(result.reason, expectedReason, `detail=${result.detail}`);
  }
  assert.equal(JSON.stringify(state), stateBefore, 'rejection must not mutate trust_state');
  assert.equal(JSON.stringify(envelope), envelopeBefore, 'rejection must not mutate envelope');
  return result;
}

function assertAccepted(envelope, state, options) {
  const stateBefore = JSON.stringify(state);
  const envelopeBefore = JSON.stringify(envelope);
  const result = verify(envelope, state, options);
  assert.equal(result.accepted, true, `expected acceptance, got ${result.reason}: ${result.detail}`);
  assert.ok(result.next_state !== null, 'acceptance must produce next_state');
  assert.equal(JSON.stringify(state), stateBefore, 'acceptance must not mutate input trust_state');
  assert.equal(JSON.stringify(envelope), envelopeBefore, 'acceptance must not mutate envelope');
  return result;
}

function checkExpectation(vector, result) {
  const expect = vector.expect;
  assert.equal(result.accepted, expect.accepted, `${vector.id} verdict`);
  if (!expect.accepted) {
    assert.equal(result.next_state, null, `${vector.id} rejection must not advance state`);
    assert.equal(result.reason, expect.reason, `${vector.id} rejection reason`);
    if ('offending_kid' in expect) {
      assert.equal(result.offending_kid, expect.offending_kid, `${vector.id} offending kid`);
    }
    if ('introduced_kid' in expect) {
      assert.equal(result.introduced_kid, expect.introduced_kid, `${vector.id} introduced kid`);
    }
    return;
  }
  assert.deepEqual(result.authenticated_kids, expect.authenticated_kids, `${vector.id} authenticated kids`);
  assert.deepEqual(result.missing_required_signatures, [], `${vector.id} missing required signatures`);
  if ('ignored_witness_kids' in expect) {
    assert.deepEqual(result.ignored_witness_kids, expect.ignored_witness_kids, `${vector.id} ignored witnesses`);
  }
  if ('required_server_signers' in expect) {
    assert.deepEqual(result.required_server_signers, expect.required_server_signers,
      `${vector.id} required signers`);
  }
  if ('key_transitions' in expect) {
    assert.deepEqual(result.key_transitions, expect.key_transitions, `${vector.id} key transitions`);
  }
  if ('learned_keys' in expect) {
    const actual = result.learned_keys.map((key) => ({ kid: key.kid, status: key.status, via: key.via }));
    assert.deepEqual(actual, expect.learned_keys, `${vector.id} learned keys`);
  }
  if ('certificate_verified' in expect) {
    const target = expect.certificate_verified;
    const match = result.certificates.find((cert) => cert.verified &&
      cert.target_id === target.target_id && cert.kid === target.kid &&
      cert.revision === target.revision);
    assert.ok(match, `${vector.id} certificate ${JSON.stringify(target)}`);
  }
  if ('witness_details' in expect) {
    assert.deepEqual(result.witness_details, expect.witness_details, `${vector.id} witness details`);
  }
}

test('inventory golden vectors are verified in Node/TS with injected Node crypto Ed25519/SHA-256', () => {
  assert.ok(vectors.length >= 13);
  const resultsById = new Map();
  let acceptedCount = 0;
  let rejectedCount = 0;
  for (const vector of vectors) {
    const state = clone(vector.trust_state);
    const envelope = clone(vector.envelope);
    const stateBefore = JSON.stringify(state);
    const envelopeBefore = JSON.stringify(envelope);
    assert.equal(envelope.payload.subject_device_id, LOCAL_SUBJECT_DEVICE_ID,
      `${vector.id} fixed local subject fixture`);
    const canonical = canonicalJson(envelope.payload);
    assert.equal(canonical.ok, true, `${vector.id} canonical payload`);
    assert.equal(canonical.value, vector.canonical_payload, `${vector.id} canonical bytes`);
    assert.equal(inventorySigningInput(envelope.payload), vector.signing_input_utf8,
      `${vector.id} signing input`);
    assert.ok(vector.signing_input_utf8.startsWith(INVENTORY_PREFIX), `${vector.id} prefix`);
    assert.equal(nodeCrypto.sha256HexUtf8(vector.signing_input_utf8), vector.signing_input_sha256_hex,
      `${vector.id} Node SHA-256 signing input`);
    assert.equal(sha256Hex(vector.signing_input_utf8), nodeCrypto.sha256HexUtf8(vector.signing_input_utf8),
      `${vector.id} pure and Node SHA-256 agree`);
    assert.equal(nodeCrypto.sha256HexUtf8(vector.content_digest_canonical_utf8), vector.content_digest,
      `${vector.id} Node SHA-256 content digest`);
    assert.equal(inventoryContentDigestHex(envelope.payload, nodeCrypto), vector.content_digest,
      `${vector.id} verifier content digest`);

    nodeVerifyCalls = 0;
    nodeShaCalls = 0;
    const result = verifyInventory(envelope, state, makeOptions(defaultNow(envelope.payload)));
    assert.equal(JSON.stringify(state), stateBefore, `${vector.id} must not mutate trust_state`);
    assert.equal(JSON.stringify(envelope), envelopeBefore, `${vector.id} must not mutate envelope`);
    if (vector.expect.accepted) {
      acceptedCount++;
      assert.ok(nodeVerifyCalls > 0, `${vector.id} must perform Ed25519 verification`);
      assert.ok(nodeShaCalls > 0, `${vector.id} must perform SHA-256 via injected crypto`);
    } else {
      rejectedCount++;
      assert.equal(result.next_state, null, `${vector.id} rejection must not advance state`);
    }
    checkExpectation(vector, result);
    resultsById.set(vector.id, result);
  }
  assert.ok(acceptedCount >= 6);
  assert.ok(rejectedCount >= 7);

  for (const vector of vectors) {
    const expect = vector.expect;
    if (!expect.accepted) {
      continue;
    }
    const result = resultsById.get(vector.id);
    if ('content_digest_same_as' in expect) {
      assert.equal(result.next_state.content_digest,
        resultsById.get(expect.content_digest_same_as).next_state.content_digest,
        `${vector.id} content digest preserved`);
    }
    if ('changed_fields' in expect) {
      const baseVector = vectorsById.get('initial_issuance');
      const changed = [...new Set([...Object.keys(vector.envelope.payload), ...Object.keys(baseVector.envelope.payload)])]
        .filter((key) => JSON.stringify(vector.envelope.payload[key]) !==
          JSON.stringify(baseVector.envelope.payload[key])).sort();
      assert.deepEqual(changed, expect.changed_fields.slice().sort(), `${vector.id} changed fields`);
    }
    if ('signature_bytes_changed_vs' in expect) {
      const other = vectorsById.get(expect.signature_bytes_changed_vs);
      assert.notEqual(vector.envelope.signatures[0].signature, other.envelope.signatures[0].signature,
        `${vector.id} signature bytes changed`);
    }
  }
});

test('pure SHA-256 helper adapter produces the same golden outcomes', () => {
  const pureCrypto = withPureSha256(nodeCrypto.verifyEd25519);
  for (const vector of vectors) {
    const result = verifyInventory(clone(vector.envelope), clone(vector.trust_state),
      makeOptions(defaultNow(vector.envelope.payload), { crypto: pureCrypto }));
    assert.equal(result.accepted, vector.expect.accepted, `${vector.id} pure sha adapter verdict`);
    if (!result.accepted) {
      assert.equal(result.reason, vector.expect.reason);
    }
  }
});

test('signature, prefix and payload tampering fail closed without advancing trust state', () => {
  const initial = vectorsById.get('initial_issuance');
  const state = clone(initial.trust_state);
  const envelope = clone(initial.envelope);
  const nowSec = defaultNow(envelope.payload);

  const tampered = clone(envelope);
  const originalSig = tampered.signatures[0].signature;
  const changedChar = originalSig.charAt(10) === 'A' ? 'B' : 'A';
  tampered.signatures[0].signature = originalSig.slice(0, 10) + changedChar + originalSig.slice(11);
  nodeVerifyCalls = 0;
  assertRejected(tampered, clone(state), makeOptions(nowSec), 'signature_verification_failed');
  assert.ok(nodeVerifyCalls > 0, 'tampered signature must actually reach Node crypto verify');

  const payloadForWrongPrefix = clone(envelope.payload);
  const canonical = canonicalJson(payloadForWrongPrefix);
  assert.equal(canonical.ok, true);
  const wrongPrefixEnvelope = {
    payload: payloadForWrongPrefix,
    signatures: [{
      kid: 'ta_k0',
      signature: signUtf8('ta_k0', 'OwnMesh inventory v1' + canonical.value),
    }],
  };
  assertRejected(wrongPrefixEnvelope, clone(state), makeOptions(nowSec), 'signature_verification_failed');

  const changedPayload = clone(envelope.payload);
  changedPayload.targets[0].grant.clipboard = false;
  changedPayload.targets[0].grant.remote = 'view';
  assertRejected({ payload: changedPayload, signatures: clone(envelope.signatures) }, clone(state),
    makeOptions(nowSec), 'signature_verification_failed');

  const wrongKeyEnvelope = clone(envelope);
  const wrongMessage = inventorySigningInput(wrongKeyEnvelope.payload);
  wrongKeyEnvelope.signatures[0].signature = signUtf8('ta_k1', wrongMessage);
  assertRejected(wrongKeyEnvelope, clone(state), makeOptions(nowSec), 'signature_verification_failed');
});

test('digest, sequence and revision rules reject rollback and equal-revision drift', () => {
  const initial = vectorsById.get('initial_issuance');
  const expiry = vectorsById.get('expiry_only_refresh');
  const initialState = clone(initial.trust_state);
  const initialEnvelope = clone(initial.envelope);
  const initialNow = defaultNow(initialEnvelope.payload);

  const initialDigest = inventoryContentDigestHex(initialEnvelope.payload, nodeCrypto);
  assert.equal(initialDigest, vectorsById.get('initial_issuance').content_digest);

  const rollbackSequenceState = clone(initialState);
  rollbackSequenceState.highest_sequence = 43;
  assertRejected(clone(initialEnvelope), rollbackSequenceState, makeOptions(initialNow), 'sequence_rollback');

  const rollbackRevisionState = clone(initialState);
  rollbackRevisionState.highest_revision = 129;
  rollbackRevisionState.highest_sequence = 41;
  assertRejected(clone(initialEnvelope), rollbackRevisionState, makeOptions(initialNow), 'revision_rollback');

  const equalSequenceState = clone(initialState);
  equalSequenceState.highest_sequence = 42;
  equalSequenceState.highest_revision = 128;
  equalSequenceState.content_digest = initialDigest;
  assertRejected(clone(initialEnvelope), equalSequenceState, makeOptions(initialNow), 'sequence_not_advanced');

  const sameRevisionNoDigestState = clone(initialState);
  sameRevisionNoDigestState.highest_sequence = 41;
  sameRevisionNoDigestState.highest_revision = 128;
  sameRevisionNoDigestState.content_digest = null;
  assertRejected(clone(initialEnvelope), sameRevisionNoDigestState, makeOptions(initialNow),
    'content_digest_mismatch');

  const first = assertAccepted(clone(initialEnvelope), clone(initialState), makeOptions(initialNow));
  const replay = assertAccepted(clone(initialEnvelope), clone(first.next_state), makeOptions(initialNow));
  assert.equal(replay.replayed, true);
  assert.equal(replay.next_state.highest_sequence, 42);
  assert.equal(replay.next_state.highest_revision, 128);
  assert.equal(replay.next_state.content_digest, initialDigest);

  const expiryPayload = clone(expiry.envelope.payload);
  expiryPayload.targets[0].grant.remote = 'view';
  expiryPayload.targets[0].grant.files = 'read';
  expiryPayload.targets[0].grant.clipboard = false;
  const changedDigest = inventoryContentDigestHex(expiryPayload, nodeCrypto);
  assert.notEqual(changedDigest, expiry.trust_state.content_digest);
  const driftEnvelope = signPayload(expiryPayload, ['ta_k0']);
  assertRejected(driftEnvelope, clone(expiry.trust_state),
    makeOptions(defaultNow(expiryPayload)), 'content_digest_mismatch');
});

test('inventory timestamps, lifetime, key window and certificate time are enforced', () => {
  const initial = vectorsById.get('initial_issuance');
  const state = clone(initial.trust_state);
  const envelope = clone(initial.envelope);
  const issued = Date.parse(envelope.payload.issued_at) / 1000;
  const expires = Date.parse(envelope.payload.expires) / 1000;

  assertRejected(clone(envelope), clone(state), makeOptions(expires), 'inventory_expired');
  assertRejected(clone(envelope), clone(state), makeOptions(issued - 301), 'inventory_issued_in_future');

  const tooLong = clone(envelope.payload);
  tooLong.expires = '2026-01-01T00:15:01Z';
  assertRejected(signPayload(tooLong, ['ta_k0']), clone(state), makeOptions(issued + 60),
    'invalid_payload');

  const reversed = clone(envelope.payload);
  reversed.expires = reversed.issued_at;
  assertRejected(signPayload(reversed, ['ta_k0']), clone(state), makeOptions(issued + 60),
    'invalid_payload');

  const outsideKeyWindow = clone(state);
  outsideKeyWindow.keys[0].not_after = '2025-12-31T23:59:59Z';
  const outsideKeyWindowPayload = clone(envelope.payload);
  outsideKeyWindowPayload.authority_keys[0].not_after = '2025-12-31T23:59:59Z';
  const outsideKeyWindowEnvelope = signPayload(outsideKeyWindowPayload, ['ta_k0']);
  assertRejected(outsideKeyWindowEnvelope, outsideKeyWindow, makeOptions(issued + 60),
    'no_pre_existing_eligible_signer');

  const certExpiredPayload = clone(envelope.payload);
  certExpiredPayload.targets[0].certificate.document.not_before = '2026-01-01T00:00:00Z';
  certExpiredPayload.targets[0].certificate.document.not_after = '2026-01-01T00:00:30Z';
  resignTargetCertificate(certExpiredPayload, 0, 'ta_k0');
  const certExpiredEnvelope = signPayload(certExpiredPayload, ['ta_k0']);
  assertRejected(certExpiredEnvelope, clone(state), makeOptions(issued + 60),
    'certificate_invalid');

  const certTamperedPayload = clone(envelope.payload);
  const certSig = certTamperedPayload.targets[0].certificate.signature;
  certTamperedPayload.targets[0].certificate.signature =
    certSig.slice(0, 8) + (certSig.charAt(8) === 'A' ? 'B' : 'A') + certSig.slice(9);
  const certTamperedEnvelope = signPayload(certTamperedPayload, ['ta_k0']);
  assertRejected(certTamperedEnvelope, clone(state), makeOptions(issued + 60),
    'certificate_invalid');

  const staleCertRevisionState = clone(state);
  staleCertRevisionState.certificates = {
    dev_work_pc: {
      revision: 8,
      certificate_id: 'b1c2d3e4f5a60718293a4b5c6d7e8f90',
      document_sha256: 'a'.repeat(64),
      kid: 'ta_k0',
    },
  };
  assertRejected(clone(envelope), staleCertRevisionState, makeOptions(issued + 60),
    'certificate_invalid');
});

test('strict shape checks reject unknown, missing, malformed and duplicate fields', () => {
  const initial = vectorsById.get('initial_issuance');
  const state = clone(initial.trust_state);
  const envelope = clone(initial.envelope);
  const nowSec = defaultNow(envelope.payload);

  const unknownPayload = clone(envelope.payload);
  unknownPayload.unexpected = true;
  assertRejected(signPayload(unknownPayload, ['ta_k0']), clone(state), makeOptions(nowSec),
    'unknown_field');

  const unknownEnvelope = clone(envelope);
  unknownEnvelope.unexpected = true;
  assertRejected(unknownEnvelope, clone(state), makeOptions(nowSec), 'unknown_field');

  const missingPayload = clone(envelope.payload);
  delete missingPayload.revoked_targets;
  assertRejected(signPayload(missingPayload, ['ta_k0']), clone(state), makeOptions(nowSec),
    'missing_field');

  const unknownGrant = clone(envelope.payload);
  unknownGrant.targets[0].grant.extra = true;
  assertRejected(signPayload(unknownGrant, ['ta_k0']), clone(state), makeOptions(nowSec),
    'unknown_field');

  const invalidClipboard = clone(envelope.payload);
  invalidClipboard.targets[0].grant.remote = 'view';
  invalidClipboard.targets[0].grant.clipboard = true;
  assertRejected(signPayload(invalidClipboard, ['ta_k0']), clone(state), makeOptions(nowSec),
    'invalid_payload');

  const unknownCertificateField = clone(envelope.payload);
  unknownCertificateField.targets[0].certificate.extra = true;
  assertRejected(signPayload(unknownCertificateField, ['ta_k0']), clone(state), makeOptions(nowSec),
    'unknown_field');

  const duplicateTarget = clone(envelope.payload);
  duplicateTarget.targets.push(clone(duplicateTarget.targets[0]));
  assertRejected(signPayload(duplicateTarget, ['ta_k0']), clone(state), makeOptions(nowSec),
    'invalid_payload');

  const duplicateAuthority = clone(envelope.payload);
  duplicateAuthority.authority_keys.push(clone(duplicateAuthority.authority_keys[0]));
  assertRejected(signPayload(duplicateAuthority, ['ta_k0']), clone(state), makeOptions(nowSec),
    'duplicate_kid');

  const duplicateSignature = clone(envelope);
  duplicateSignature.signatures.push(clone(duplicateSignature.signatures[0]));
  assertRejected(duplicateSignature, clone(state), makeOptions(nowSec), 'duplicate_kid');

  const unknownSignature = clone(envelope);
  unknownSignature.signatures.push({
    kid: 'ta_unknown',
    signature: signUtf8('ta_k0', inventorySigningInput(unknownSignature.payload)),
  });
  assertRejected(unknownSignature, clone(state), makeOptions(nowSec), 'unknown_kid');

  const malformedSignature = clone(envelope);
  malformedSignature.signatures[0].signature = '=' + malformedSignature.signatures[0].signature.slice(1);
  assertRejected(malformedSignature, clone(state), makeOptions(nowSec), 'invalid_signature_encoding');

  const badPublicKey = clone(envelope.payload);
  badPublicKey.authority_keys[1].public_key = 'short';
  assertRejected(signPayload(badPublicKey, ['ta_k0']), clone(state), makeOptions(nowSec),
    'invalid_key_object');

  const badState = clone(state);
  delete badState.highest_sequence;
  assertRejected(clone(envelope), badState, makeOptions(nowSec), 'invalid_trust_state');

  const duplicateStateKey = clone(state);
  duplicateStateKey.keys.push(clone(duplicateStateKey.keys[0]));
  assertRejected(clone(envelope), duplicateStateKey, makeOptions(nowSec), 'invalid_trust_state');
});

test('non-empty revoked_targets object rules accept valid entries and reject malformed ones', () => {
  const acceptedVector = vectorsById.get('revoked_targets_objects_accepted');
  const state = clone(acceptedVector.trust_state);
  const envelope = clone(acceptedVector.envelope);
  const nowSec = defaultNow(envelope.payload);
  const accepted = assertAccepted(envelope, clone(state), makeOptions(nowSec));
  assert.deepEqual(accepted.revoked_target_ids, ['dev_old_tablet']);
  assert.deepEqual(accepted.revoked_targets, [
    { target_id: 'dev_old_tablet', revoked_at: '2026-01-01T00:29:00Z' },
  ]);
  assert.equal(accepted.next_state.highest_sequence, 44);
  assert.equal(accepted.next_state.highest_revision, 129);

  const basePayload = clone(envelope.payload);
  const cases = [
    ['duplicate revoked', (p) => p.revoked_targets.push(clone(p.revoked_targets[0])), 'invalid_payload'],
    ['active target also revoked', (p) => { p.revoked_targets[0].target_id = p.targets[0].target_id; }, 'invalid_payload'],
    ['unknown revoked field', (p) => { p.revoked_targets[0].extra = true; }, 'unknown_field'],
    ['malformed revoked target_id', (p) => { p.revoked_targets[0].target_id = 'bad id'; }, 'invalid_payload'],
    ['non-canonical revoked_at', (p) => { p.revoked_targets[0].revoked_at = '2026-01-01T00:29:00+00:00'; }, 'invalid_timestamp'],
    ['numeric revoked_at', (p) => { p.revoked_targets[0].revoked_at = 1767227340; }, 'invalid_timestamp'],
    ['string revoked entry', (p) => { p.revoked_targets[0] = 'dev_old_tablet'; }, 'invalid_payload'],
    ['missing revoked_at', (p) => { delete p.revoked_targets[0].revoked_at; }, 'missing_field', 'revoked_at'],
    ['missing revoked target_id', (p) => { delete p.revoked_targets[0].target_id; }, 'missing_field', 'target_id'],
  ];
  for (const [label, mutate, reason, expectedField] of cases) {
    const payload = clone(basePayload);
    mutate(payload);
    const mutated = signPayload(payload, ['ta_k0']);
    const result = assertRejected(mutated, clone(state), makeOptions(nowSec), reason);
    if (expectedField) {
      assert.equal(result.field, expectedField, `${label} missing field`);
    }
  }
});

test('witnesses, key transitions, binding changes and signer removal fail closed', () => {
  const initial = vectorsById.get('initial_issuance');
  const appended = vectorsById.get('appended_retired_witness_signatures_ignored');
  const witnessOnly = vectorsById.get('witness_only_new_active_rejected');
  const initialNow = defaultNow(initial.envelope.payload);

  const witnessResult = assertAccepted(clone(appended.envelope), clone(appended.trust_state),
    makeOptions(defaultNow(appended.envelope.payload)));
  assert.deepEqual(witnessResult.authenticated_kids, ['ta_k0', 'ta_k1']);
  assert.deepEqual(witnessResult.ignored_witness_kids, ['ta_k2', 'ta_k3']);
  assert.deepEqual(witnessResult.witness_details, appended.expect.witness_details);

  const onlyRetiredWitness = clone(appended.envelope);
  onlyRetiredWitness.signatures = onlyRetiredWitness.signatures.filter((sig) => sig.kid === 'ta_k2');
  assertRejected(onlyRetiredWitness, clone(appended.trust_state),
    makeOptions(defaultNow(appended.envelope.payload)), 'no_pre_existing_eligible_signer');

  const witnessOnlyResult = assertRejected(clone(witnessOnly.envelope), clone(witnessOnly.trust_state),
    makeOptions(defaultNow(witnessOnly.envelope.payload)), 'no_pre_existing_eligible_signer');
  assert.equal(witnessOnlyResult.introduced_kid, 'ta_k4');

  const overlap = vectorsById.get('overlap_dual_signed');
  const badPreExistingSig = clone(overlap.envelope);
  const sig0 = badPreExistingSig.signatures[0].signature;
  badPreExistingSig.signatures[0].signature =
    sig0.slice(0, 12) + (sig0.charAt(12) === 'A' ? 'B' : 'A') + sig0.slice(13);
  assertRejected(badPreExistingSig, clone(overlap.trust_state),
    makeOptions(defaultNow(overlap.envelope.payload)), 'signature_verification_failed');

  const removedSignerPayload = clone(initial.envelope.payload);
  removedSignerPayload.authority_keys = removedSignerPayload.authority_keys.filter((key) => key.kid !== 'ta_k0');
  const removedSignerEnvelope = signPayload(removedSignerPayload, ['ta_k0']);
  assertRejected(removedSignerEnvelope, clone(initial.trust_state), makeOptions(initialNow),
    'active_signer_removed');

  const changedBindingPayload = clone(initial.envelope.payload);
  changedBindingPayload.authority_keys[0].public_key = changedBindingPayload.authority_keys[1].public_key;
  assertRejected(signPayload(changedBindingPayload, ['ta_k0']), clone(initial.trust_state),
    makeOptions(initialNow), 'key_binding_changed');

  const invalidTransitionPayload = clone(initial.envelope.payload);
  invalidTransitionPayload.sequence = 43;
  invalidTransitionPayload.revision = 129;
  invalidTransitionPayload.issued_at = '2026-01-01T00:15:00Z';
  invalidTransitionPayload.expires = '2026-01-01T00:30:00Z';
  invalidTransitionPayload.authority_keys[1].status = 'verify_only';
  assertRejected(signPayload(invalidTransitionPayload, ['ta_k0']), clone(initial.trust_state),
    makeOptions(Date.parse('2026-01-01T00:16:00Z') / 1000), 'invalid_key_transition');
});

test('retiring -> verify_only -> retired is allowed and tombstones never resurrect', () => {
  const overlap = vectorsById.get('overlap_dual_signed');
  const overlapAccepted = assertAccepted(clone(overlap.envelope), clone(overlap.trust_state),
    makeOptions(defaultNow(overlap.envelope.payload)));
  assert.ok(overlapAccepted.next_state !== null);

  const verifyOnlyPayload = clone(overlap.envelope.payload);
  verifyOnlyPayload.sequence = 45;
  verifyOnlyPayload.revision = 130;
  verifyOnlyPayload.issued_at = '2026-01-01T00:45:00Z';
  verifyOnlyPayload.expires = '2026-01-01T01:00:00Z';
  verifyOnlyPayload.authority_keys[0].status = 'verify_only';
  const verifyOnlyEnvelope = signPayload(verifyOnlyPayload, ['ta_k0', 'ta_k1']);
  const verifyOnlyNow = Date.parse('2026-01-01T00:46:00Z') / 1000;
  const verifyOnlyResult = assertAccepted(verifyOnlyEnvelope, clone(overlapAccepted.next_state),
    makeOptions(verifyOnlyNow));
  assert.deepEqual(verifyOnlyResult.key_transitions, [
    { kid: 'ta_k0', from: 'retiring', to: 'verify_only' },
  ]);

  const retiredPayload = clone(verifyOnlyPayload);
  retiredPayload.sequence = 46;
  retiredPayload.revision = 131;
  retiredPayload.issued_at = '2026-01-01T01:00:00Z';
  retiredPayload.expires = '2026-01-01T01:15:00Z';
  retiredPayload.authority_keys[0].status = 'retired';
  const retiredEnvelope = signPayload(retiredPayload, ['ta_k1']);
  const retiredNow = Date.parse('2026-01-01T01:01:00Z') / 1000;
  const retiredResult = assertAccepted(retiredEnvelope, clone(verifyOnlyResult.next_state),
    makeOptions(retiredNow));
  assert.deepEqual(retiredResult.key_transitions, [
    { kid: 'ta_k0', from: 'verify_only', to: 'retired' },
  ]);

  const resurrectPayload = clone(retiredPayload);
  resurrectPayload.sequence = 47;
  resurrectPayload.revision = 132;
  resurrectPayload.issued_at = '2026-01-01T01:15:00Z';
  resurrectPayload.expires = '2026-01-01T01:30:00Z';
  resurrectPayload.authority_keys[0].status = 'active';
  assertRejected(signPayload(resurrectPayload, ['ta_k0', 'ta_k1']), clone(retiredResult.next_state),
    makeOptions(Date.parse('2026-01-01T01:16:00Z') / 1000), 'key_status_resurrection');
});

test('signed grant changes are parsed while stale or malformed authorization is rejected', () => {
  const initial = vectorsById.get('initial_issuance');
  const initialAccepted = assertAccepted(clone(initial.envelope), clone(initial.trust_state),
    makeOptions(defaultNow(initial.envelope.payload)));
  const payload = clone(initial.envelope.payload);
  payload.sequence = 43;
  payload.revision = 129;
  payload.issued_at = '2026-01-01T00:15:00Z';
  payload.expires = '2026-01-01T00:30:00Z';
  payload.targets[0].grant = { remote: 'view', files: 'read', clipboard: false };
  const updatedEnvelope = signPayload(payload, ['ta_k0']);
  const updatedNow = Date.parse('2026-01-01T00:16:01Z') / 1000;
  const updated = assertAccepted(updatedEnvelope, clone(initialAccepted.next_state),
    makeOptions(updatedNow));
  assert.deepEqual(updated.targets[0].grant, { remote: 'view', files: 'read', clipboard: false });
  assert.equal(updated.next_state.highest_sequence, 43);
  assert.equal(updated.next_state.highest_revision, 129);
  assert.notEqual(updated.next_state.content_digest, initialAccepted.next_state.content_digest);

  const invalidGrantPayload = clone(payload);
  invalidGrantPayload.targets[0].grant = { remote: 'view', files: 'read', clipboard: true };
  assertRejected(signPayload(invalidGrantPayload, ['ta_k0']), clone(initialAccepted.next_state),
    makeOptions(updatedNow), 'invalid_payload');

  const staleCertificatePayload = clone(payload);
  staleCertificatePayload.targets[0].certificate.document.addresses = ['100.64.0.99'];
  resignTargetCertificate(staleCertificatePayload, 0, 'ta_k0');
  assertRejected(signPayload(staleCertificatePayload, ['ta_k0']), clone(initialAccepted.next_state),
    makeOptions(updatedNow), 'certificate_invalid');
});

test('local subjectDeviceId is required, fixed by the runner, and bound to payload and trust state', () => {
  const initial = vectorsById.get('initial_issuance');
  const state = clone(initial.trust_state);
  const envelope = clone(initial.envelope);
  const nowSec = defaultNow(envelope.payload);

  assert.equal(LOCAL_SUBJECT_DEVICE_ID, 'dev_phone_a');
  const accepted = assertAccepted(envelope, clone(state), makeOptions(nowSec));
  assert.equal(accepted.subject_device_id, LOCAL_SUBJECT_DEVICE_ID);
  assert.equal(accepted.next_state.subject_device_id, LOCAL_SUBJECT_DEVICE_ID);

  assertRejected(clone(envelope), clone(state), { nowSec, crypto: nodeCrypto }, 'invalid_input');
  for (const badSubject of [null, '', 'bad id', '-leading']) {
    assertRejected(clone(envelope), clone(state),
      makeOptions(nowSec, { subjectDeviceId: badSubject }), 'invalid_input');
  }
  assertRejected(clone(envelope), clone(state),
    makeOptions(nowSec, { subjectDeviceId: 'dev_other' }), 'subject_mismatch');

  const wrongPayloadSubject = clone(envelope.payload);
  wrongPayloadSubject.subject_device_id = 'dev_other';
  assertRejected(signPayload(wrongPayloadSubject, ['ta_k0']), clone(state),
    makeOptions(nowSec), 'subject_mismatch');

  const wrongStateSubject = clone(state);
  wrongStateSubject.subject_device_id = 'dev_other';
  assertRejected(clone(envelope), wrongStateSubject, makeOptions(nowSec), 'subject_mismatch');
});

test('independently signed negatives reject missing active keys, stripped signatures and bad IDs', () => {
  const initial = vectorsById.get('initial_issuance');
  const state = clone(initial.trust_state);
  const envelope = clone(initial.envelope);
  const nowSec = defaultNow(envelope.payload);

  const noActivePayload = clone(envelope.payload);
  noActivePayload.authority_keys[0].status = 'retiring';
  assertRejected(signPayload(noActivePayload, ['ta_k0']), clone(state), makeOptions(nowSec),
    'no_active_authority_key');

  const overlap = vectorsById.get('overlap_dual_signed');
  const stripped = clone(overlap.envelope);
  stripped.signatures = stripped.signatures.filter((sig) => sig.kid === 'ta_k0');
  assertRejected(stripped, clone(overlap.trust_state),
    makeOptions(defaultNow(overlap.envelope.payload)), 'missing_required_signature');

  const revokedBase = vectorsById.get('revoked_targets_objects_accepted');
  const revokedState = clone(revokedBase.trust_state);
  const revokedNow = defaultNow(revokedBase.envelope.payload);
  const missingTargetId = clone(revokedBase.envelope.payload);
  delete missingTargetId.revoked_targets[0].target_id;
  const missingTargetResult = assertRejected(signPayload(missingTargetId, ['ta_k0']),
    clone(revokedState), makeOptions(revokedNow), 'missing_field');
  assert.equal(missingTargetResult.field, 'target_id');
  const missingRevokedAt = clone(revokedBase.envelope.payload);
  delete missingRevokedAt.revoked_targets[0].revoked_at;
  const missingRevokedResult = assertRejected(signPayload(missingRevokedAt, ['ta_k0']),
    clone(revokedState), makeOptions(revokedNow), 'missing_field');
  assert.equal(missingRevokedResult.field, 'revoked_at');

  const badTarget = clone(envelope.payload);
  badTarget.targets[0].target_id = 'bad id';
  const badTargetResult = assertRejected(signPayload(badTarget, ['ta_k0']), clone(state),
    makeOptions(nowSec), 'invalid_payload');
  assert.equal(badTargetResult.field, 'target_id');

  const badSubject = clone(envelope.payload);
  badSubject.subject_device_id = 'bad id';
  const badSubjectResult = assertRejected(signPayload(badSubject, ['ta_k0']), clone(state),
    makeOptions(nowSec), 'invalid_payload');
  assert.equal(badSubjectResult.field, 'subject_device_id');

  const badCertTarget = clone(envelope.payload);
  badCertTarget.targets[0].certificate.document.target_id = 'bad id';
  resignTargetCertificate(badCertTarget, 0, 'ta_k0');
  assertRejected(signPayload(badCertTarget, ['ta_k0']), clone(state), makeOptions(nowSec),
    'certificate_invalid');

  const badCertId = clone(envelope.payload);
  badCertId.targets[0].certificate.document.certificate_id = 'A'.repeat(32);
  resignTargetCertificate(badCertId, 0, 'ta_k0');
  assertRejected(signPayload(badCertId, ['ta_k0']), clone(state), makeOptions(nowSec),
    'certificate_invalid');

  const badRevoked = clone(revokedBase.envelope.payload);
  badRevoked.revoked_targets[0].target_id = 'bad/id';
  assertRejected(signPayload(badRevoked, ['ta_k0']), clone(revokedState),
    makeOptions(revokedNow), 'invalid_payload');
});

test('certificate high-water state hashes canonical documents and rejects same-version drift', () => {
  const initial = vectorsById.get('initial_issuance');
  const expiry = vectorsById.get('expiry_only_refresh');
  const initialAccepted = assertAccepted(clone(initial.envelope), clone(initial.trust_state),
    makeOptions(defaultNow(initial.envelope.payload)));
  const initialCertDoc = initial.envelope.payload.targets[0].certificate.document;
  const initialDocSha = nodeCrypto.sha256HexUtf8(canonicalJson(initialCertDoc).value);
  const initialCertState = initialAccepted.next_state.certificates.dev_work_pc;
  assert.deepEqual(initialCertState, {
    revision: 7,
    certificate_id: initialCertDoc.certificate_id,
    document_sha256: initialDocSha,
    kid: 'ta_k0',
  });
  assert.equal(initialAccepted.certificates[0].document_sha256, initialDocSha);
  assert.equal(initialAccepted.targets[0].certificate_document_sha256, initialDocSha);

  const identicalCert = assertAccepted(clone(expiry.envelope),
    clone(initialAccepted.next_state), makeOptions(defaultNow(expiry.envelope.payload)));
  assert.deepEqual(identicalCert.next_state.certificates, initialAccepted.next_state.certificates);

  const modifiedValidity = clone(initial.envelope.payload);
  modifiedValidity.sequence = 43;
  modifiedValidity.revision = 129;
  modifiedValidity.issued_at = '2026-01-01T00:15:00Z';
  modifiedValidity.expires = '2026-01-01T00:30:00Z';
  modifiedValidity.targets[0].certificate.document.not_after = '2026-07-15T00:00:00Z';
  resignTargetCertificate(modifiedValidity, 0, 'ta_k0');
  const modifiedNow = Date.parse('2026-01-01T00:16:01Z') / 1000;
  assertRejected(signPayload(modifiedValidity, ['ta_k0']),
    clone(initialAccepted.next_state), makeOptions(modifiedNow), 'certificate_invalid');

  const modifiedAddress = clone(initial.envelope.payload);
  modifiedAddress.sequence = 43;
  modifiedAddress.revision = 129;
  modifiedAddress.issued_at = '2026-01-01T00:15:00Z';
  modifiedAddress.expires = '2026-01-01T00:30:00Z';
  modifiedAddress.targets[0].addresses = ['100.64.0.99'];
  modifiedAddress.targets[0].certificate.document.addresses = ['100.64.0.99'];
  resignTargetCertificate(modifiedAddress, 0, 'ta_k0');
  assertRejected(signPayload(modifiedAddress, ['ta_k0']),
    clone(initialAccepted.next_state), makeOptions(modifiedNow), 'certificate_invalid');

  const noDigestState = clone(initialAccepted.next_state);
  delete noDigestState.certificates.dev_work_pc.document_sha256;
  assertRejected(clone(expiry.envelope), noDigestState,
    makeOptions(defaultNow(expiry.envelope.payload)), 'invalid_trust_state');
  const revisionOnlyState = clone(initialAccepted.next_state);
  revisionOnlyState.certificates = {
    dev_work_pc: { revision: 7 },
  };
  assertRejected(clone(expiry.envelope), revisionOnlyState,
    makeOptions(defaultNow(expiry.envelope.payload)), 'invalid_trust_state');

  const legacyHighWater = clone(initial.trust_state);
  legacyHighWater.target_revisions = {
    dev_work_pc: { revision: 7, certificate_id: initialCertDoc.certificate_id },
  };
  assertRejected(clone(initial.envelope), legacyHighWater,
    makeOptions(defaultNow(initial.envelope.payload)), 'invalid_trust_state');
  const otherPersistedState = clone(initial.trust_state);
  otherPersistedState.target_certs = {
    dev_work_pc: { revision: 7, sha256: initialDocSha },
  };
  assertRejected(clone(initial.envelope), otherPersistedState,
    makeOptions(defaultNow(initial.envelope.payload)), 'invalid_trust_state');

  const emptyTargets = clone(initial.envelope.payload);
  emptyTargets.sequence = 43;
  emptyTargets.revision = 129;
  emptyTargets.issued_at = '2026-01-01T00:15:00Z';
  emptyTargets.expires = '2026-01-01T00:30:00Z';
  emptyTargets.targets = [];
  emptyTargets.revoked_targets = [];
  const emptyResult = assertAccepted(signPayload(emptyTargets, ['ta_k0']),
    clone(initialAccepted.next_state), makeOptions(modifiedNow));
  assert.deepEqual(emptyResult.next_state.certificates, initialAccepted.next_state.certificates);
  assert.deepEqual(emptyResult.targets, []);
  assert.deepEqual(emptyResult.certificates, []);

  const reappearModified = clone(initial.envelope.payload);
  reappearModified.sequence = 44;
  reappearModified.revision = 130;
  reappearModified.issued_at = '2026-01-01T00:30:00Z';
  reappearModified.expires = '2026-01-01T00:45:00Z';
  reappearModified.targets[0].certificate.document.not_after = '2026-06-01T00:00:00Z';
  resignTargetCertificate(reappearModified, 0, 'ta_k0');
  const reappearNow = Date.parse('2026-01-01T00:30:01Z') / 1000;
  assertRejected(signPayload(reappearModified, ['ta_k0']),
    clone(emptyResult.next_state), makeOptions(reappearNow), 'certificate_invalid');

  const reappearOriginal = clone(reappearModified);
  reappearOriginal.targets[0].certificate.document.not_after = '2026-06-30T00:00:00Z';
  resignTargetCertificate(reappearOriginal, 0, 'ta_k0');
  const reappeared = assertAccepted(signPayload(reappearOriginal, ['ta_k0']),
    clone(emptyResult.next_state), makeOptions(reappearNow));
  assert.deepEqual(reappeared.next_state.certificates.dev_work_pc, initialCertState);
  assert.equal(reappeared.targets.some((target) => target.target_id === 'dev_work_pc'), true);
});

test('inventory history vectors are consumed as a continuous trusted-state sequence', () => {
  const history = JSON.parse(
    readFileSync(join(repoRoot, 'contracts/protocol/vectors/inventory-history.json'), 'utf8'));
  const localSubject = 'dev_phone_a';
  assert.equal(history.schema, 1);
  assert.equal(history.protocol, 'ownmesh-inventory-history-v1');
  assert.equal(history.subject_device_id, localSubject);
  assert.equal(typeof history.target_id, 'string');
  assert.ok(Array.isArray(history.steps) && history.steps.length > 0);

  function localReasonFor(result) {
    if (result.accepted) {
      return null;
    }
    if (result.reason === 'subject_mismatch') {
      return 'subject_mismatch';
    }
    if (result.reason === 'certificate_invalid' &&
        (result.detail === 'certificate revision went backwards' ||
          result.detail === 'same certificate revision and id has a different canonical document' ||
          result.detail === 'same certificate version cannot be trusted without a stored document digest')) {
      return 'certificate_revision_replay';
    }
    throw new assert.AssertionError({
      message: `unmapped verifier rejection reason ${result.reason}: ${result.detail}`,
    });
  }

  function assertEnvelopeSignatures(envelope) {
    const message = inventorySigningInput(envelope.payload);
    assert.ok(message !== null, 'history step payload must be canonical');
    const keysByKid = new Map(envelope.payload.authority_keys.map((key) => [key.kid, key]));
    for (const signature of envelope.signatures) {
      const key = keysByKid.get(signature.kid);
      assert.ok(key, `unknown history signer ${signature.kid}`);
      assert.equal(nodeCrypto.verifyEd25519(key.public_key, message, signature.signature), true,
        `history step signature by ${signature.kid}`);
    }
  }

  const seed = vectors.find((vector) => vector.id === history.seed_vector_id);
  assert.ok(seed, `missing seed vector ${history.seed_vector_id}`);
  const seedStateBefore = JSON.stringify(seed.trust_state);
  const seedEnvelopeBefore = JSON.stringify(seed.envelope);
  const seedResult = verifyInventory(seed.envelope, seed.trust_state, {
    nowSec: Date.parse(seed.envelope.payload.issued_at) / 1000,
    subjectDeviceId: localSubject,
    crypto: nodeCrypto,
  });
  assert.equal(seedResult.accepted, true, `seed rejected: ${seedResult.reason}: ${seedResult.detail}`);
  assert.ok(seedResult.next_state !== null);
  assert.equal(JSON.stringify(seed.trust_state), seedStateBefore);
  assert.equal(JSON.stringify(seed.envelope), seedEnvelopeBefore);

  let trustedState = seedResult.next_state;
  let lastAcceptedResult = seedResult;
  for (const step of history.steps) {
    const stateBefore = JSON.stringify(trustedState);
    const envelopeBefore = JSON.stringify(step.envelope);
    assertEnvelopeSignatures(step.envelope);
    const nowSec = Date.parse(step.envelope.payload.issued_at) / 1000;
    assert.ok(Number.isFinite(nowSec), `${step.id} synthetic clock`);
    const result = verifyInventory(step.envelope, trustedState, {
      nowSec,
      subjectDeviceId: localSubject,
      crypto: nodeCrypto,
    });
    assert.equal(JSON.stringify(trustedState), stateBefore,
      `${step.id} must not mutate the current trusted state`);
    assert.equal(JSON.stringify(step.envelope), envelopeBefore,
      `${step.id} must not mutate the candidate envelope`);
    assert.equal(result.accepted, step.expect.accepted, `${step.id} verdict`);
    assert.equal(localReasonFor(result), step.expect.reason, `${step.id} mapped rejection reason`);
    if (result.accepted) {
      assert.ok(result.next_state !== null, `${step.id} accepted without next state`);
      trustedState = result.next_state;
      lastAcceptedResult = result;
    } else {
      assert.equal(result.next_state, null, `${step.id} rejection must not expose next state`);
    }
    assert.equal(trustedState.highest_sequence, step.expect.highest_sequence,
      `${step.id} highest_sequence`);
    assert.equal(trustedState.highest_revision, step.expect.highest_revision,
      `${step.id} highest_revision`);
    const visible = lastAcceptedResult.targets.some((target) => target.target_id === history.target_id);
    assert.equal(visible, step.expect.target_present, `${step.id} target visibility`);
    const certState = trustedState.certificates === undefined ? undefined :
      trustedState.certificates[history.target_id];
    assert.ok(certState, `${step.id} trusted state lost certificate high-water for ${history.target_id}`);
    assert.equal(certState.revision, step.expect.certificate_revision,
      `${step.id} highest certificate revision`);
    assert.equal(certState.document_sha256, step.expect.document_sha256,
      `${step.id} certificate document_sha256`);
  }
});

test('crypto injection is required and invalid signatures cannot be bypassed', () => {
  const initial = vectorsById.get('initial_issuance');
  const state = clone(initial.trust_state);
  const envelope = clone(initial.envelope);
  const nowSec = defaultNow(envelope.payload);
  const alwaysFalse = {
    verifyEd25519: () => false,
    sha256HexUtf8: nodeCrypto.sha256HexUtf8,
  };
  const falseResult = assertRejected(clone(envelope), clone(state),
    makeOptions(nowSec, { crypto: alwaysFalse }), 'signature_verification_failed');
  assert.equal(falseResult.accepted, false);

  const tampered = clone(envelope);
  const sig = tampered.signatures[0].signature;
  tampered.signatures[0].signature = sig.slice(0, 9) + (sig.charAt(9) === 'A' ? 'B' : 'A') + sig.slice(10);
  const alwaysTrue = {
    verifyEd25519: () => true,
    sha256HexUtf8: nodeCrypto.sha256HexUtf8,
  };
  const realResult = verifyInventory(tampered, clone(state), makeOptions(nowSec));
  assert.equal(realResult.accepted, false);
  const stubResult = verifyInventory(tampered, clone(state), makeOptions(nowSec, { crypto: alwaysTrue }));
  assert.equal(stubResult.accepted, true, 'stub proves the real-crypto rejection is not shape-only');
});
