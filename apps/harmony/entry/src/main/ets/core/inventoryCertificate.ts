// SPDX-License-Identifier: GPL-3.0-or-later
// Embedded target-certificate validation and per-target certificate high-water checks.

import type {
  InventoryCertificateResult, InventoryCertificateState, InventoryCrypto, InventoryTrustKey,
  ParsedTarget,
} from './inventoryTypes';
import { CERTIFICATE_DOC_FIELDS, TARGET_CERTIFICATE_PREFIX } from './inventoryTypes';
import {
  HEX32_RE, KID_RE, SSH_FP_RE, UID_RE, canonicalText, checkExactKeys, isSafeInt, parseTimestamp,
  reject, requireB64Url, requireRecord, verifyEd25519,
} from './inventorySupport';

function parseCertificateDocument(value: unknown, targetId: string): {
  document: Record<string, unknown>;
  canonicalDocument: string;
  revision: number;
  certificateId: string;
  notBefore: number;
  notAfter: number;
} {
  const doc = requireRecord(value, 'certificate_invalid', 'certificate document must be an object');
  try {
    checkExactKeys(doc, CERTIFICATE_DOC_FIELDS, 'certificate document');
  } catch (e) {
    throw reject('certificate_invalid', 'certificate document shape is invalid');
  }
  if (doc['v'] !== 1 || typeof doc['v'] === 'boolean') {
    throw reject('certificate_invalid', 'certificate v must be 1');
  }
  if (typeof doc['target_id'] !== 'string' || !UID_RE.test(doc['target_id'])) {
    throw reject('certificate_invalid', 'certificate target_id is malformed');
  }
  if (doc['target_id'] !== targetId) {
    throw reject('certificate_invalid', 'certificate target_id mismatch');
  }
  if (doc['transport'] !== 'exchange' && doc['transport'] !== 'linux-ssh') {
    throw reject('certificate_invalid', 'certificate transport is invalid');
  }
  if (typeof doc['ssh_host_fingerprint'] !== 'string' ||
      !SSH_FP_RE.test(doc['ssh_host_fingerprint'])) {
    throw reject('certificate_invalid', 'certificate ssh_host_fingerprint is malformed');
  }
  const addresses = doc['addresses'];
  if (!Array.isArray(addresses) || addresses.length === 0) {
    throw reject('certificate_invalid', 'certificate addresses must be a non-empty array');
  }
  for (let i = 0; i < addresses.length; i++) {
    if (typeof addresses[i] !== 'string') {
      throw reject('certificate_invalid', 'certificate addresses must be strings');
    }
  }
  let nb: number;
  let na: number;
  try {
    nb = parseTimestamp(doc['not_before'], 'not_before');
    na = parseTimestamp(doc['not_after'], 'not_after');
  } catch (e) {
    throw reject('certificate_invalid', 'certificate timestamp is invalid');
  }
  if (na <= nb) {
    throw reject('certificate_invalid', 'certificate not_after must be after not_before');
  }
  const revision = doc['revision'];
  if (!isSafeInt(revision) || revision < 1) {
    throw reject('certificate_invalid', 'certificate revision is invalid');
  }
  const certificateId = doc['certificate_id'];
  if (typeof certificateId !== 'string' || !HEX32_RE.test(certificateId)) {
    throw reject('certificate_invalid', 'certificate_id must be 32 lowercase hex');
  }
  let canonicalDocument: string;
  try {
    canonicalDocument = canonicalText(doc, 'certificate_invalid');
  } catch (e) {
    throw reject('certificate_invalid', 'certificate document is not canonical JSON');
  }
  return {
    document: doc,
    canonicalDocument: canonicalDocument,
    revision: revision,
    certificateId: certificateId,
    notBefore: nb,
    notAfter: na,
  };
}

export function verifyTargetCertificate(
  target: ParsedTarget,
  keys: Map<string, InventoryTrustKey>,
  nowSec: number,
  crypto: InventoryCrypto,
  prior: InventoryCertificateState | undefined,
): InventoryCertificateResult {
  const parsed = parseCertificateDocument(target.certificate.document, target.target_id);
  const doc = parsed.document;
  const addresses = doc['addresses'] as unknown[];
  if (addresses.length !== target.addresses.length) {
    throw reject('certificate_invalid', 'certificate addresses mismatch');
  }
  for (let i = 0; i < addresses.length; i++) {
    if (addresses[i] !== target.addresses[i]) {
      throw reject('certificate_invalid', 'certificate addresses mismatch');
    }
  }
  if (doc['transport'] !== target.transport) {
    throw reject('certificate_invalid', 'certificate transport mismatch');
  }
  if (doc['ssh_host_fingerprint'] !== target.ssh_host_fingerprint) {
    throw reject('certificate_invalid', 'certificate fingerprint mismatch');
  }
  if (!(parsed.notBefore <= nowSec && nowSec < parsed.notAfter)) {
    throw reject('certificate_invalid', 'certificate is outside its validity window');
  }
  const kid = target.certificate.kid;
  if (!KID_RE.test(kid)) {
    throw reject('certificate_invalid', 'certificate kid is malformed', 'kid', kid);
  }
  const key = keys.get(kid);
  if (key === undefined) {
    throw reject('certificate_invalid', 'certificate signer is not in the authority set', 'kid', kid);
  }
  if (key.purpose !== 'target-authority' ||
      (key.status !== 'active' && key.status !== 'retiring' && key.status !== 'verify_only')) {
    throw reject('certificate_invalid', 'certificate signer is not eligible', 'kid', kid);
  }
  const knb = parseTimestamp(key.not_before, 'not_before');
  const kna = parseTimestamp(key.not_after, 'not_after');
  if (!(knb <= nowSec && nowSec <= kna)) {
    throw reject('certificate_invalid', 'certificate signer is outside its validity window',
      'kid', kid);
  }
  let sig: string;
  try {
    sig = requireB64Url(target.certificate.signature, 64, 'signature',
      'invalid_signature_encoding');
  } catch (e) {
    throw reject('certificate_invalid', 'certificate signature encoding is invalid', 'kid', kid);
  }
  const message = TARGET_CERTIFICATE_PREFIX + parsed.canonicalDocument;
  if (!verifyEd25519(crypto, key.public_key, message, sig)) {
    throw reject('certificate_invalid', 'certificate signature did not verify', 'kid', kid);
  }
  const documentSha256 = crypto.sha256HexUtf8(parsed.canonicalDocument);
  if (prior !== undefined) {
    if (parsed.revision < prior.revision) {
      throw reject('certificate_invalid', 'certificate revision went backwards', 'revision', kid);
    }
    if (parsed.revision === prior.revision) {
      // The same version is only trusted when the entire canonical document matches
      // the previously accepted digest as well as the revision and certificate_id.
      if (prior.document_sha256.length === 0 || prior.certificate_id.length === 0) {
        throw reject('certificate_invalid',
          'same certificate version cannot be trusted without a stored document digest',
          'revision', kid);
      }
      if (parsed.certificateId !== prior.certificate_id ||
          documentSha256 !== prior.document_sha256) {
        throw reject('certificate_invalid',
          'same certificate revision and id has a different canonical document',
          'revision', kid);
      }
    }
  }
  return {
    target_id: target.target_id,
    kid: kid,
    revision: parsed.revision,
    certificate_id: parsed.certificateId,
    document_sha256: documentSha256,
    verified: true,
  };
}
