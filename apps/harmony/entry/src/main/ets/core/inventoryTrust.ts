// SPDX-License-Identifier: GPL-3.0-or-later
// Pure signed-inventory verifier (docs/design/02 §4.6, 04 §3.3, 09 §2.3,
// 12 §4, contracts/protocol/vectors/inventory.json). No platform or Node imports:
// Ed25519 and SHA-256 are injected by the caller so the same logic can run under
// Node/TS tests and an ArkTS adapter. This verifier never reads test expectations.

import { canonicalJson } from './canonicalJson';
import type {
  InventoryCertificateResult, InventoryCertificateState, InventoryCrypto, InventoryRevokedTarget,
  InventoryTargetResult, InventoryTrustKey, InventoryTrustState, InventoryVerification,
  InventoryVerifyOptions, InventoryWitnessDetail, ParsedTarget, SignatureEntry,
} from './inventoryTypes';
import {
  CERTIFICATE_FIELDS, GRANT_FIELDS, INVENTORY_MAX_CLOCK_SKEW_S, INVENTORY_PREFIX,
  INVENTORY_MAX_LIFETIME_S, INVENTORY_VALIDATION_WINDOW_S, PAYLOAD_FIELDS, REVOKED_FIELDS,
  SIGNATURE_FIELDS, TARGET_CERTIFICATE_PREFIX, TARGET_FIELDS,
} from './inventoryTypes';
import {
  InventoryReject, UID_RE, KID_RE, DEVICE_NAME_RE, checkExactKeys, canonicalText,
  emptyVerification, hasField, isRecord, isSafeInt, parseAnnouncedKeys, parseAuthorityKeys,
  parseTimestamp, reject, rejectedResult, requireB64Url, requireRecord, verifyEd25519,
  withPureSha256,
} from './inventorySupport';
import { applyKeyTransitions, checkPayloadBindings, parseTrustState } from './inventoryTrustState';
import { verifyTargetCertificate } from './inventoryCertificate';

export { INVENTORY_PREFIX, TARGET_CERTIFICATE_PREFIX };
export { withPureSha256 };

function parseTargets(value: unknown): ParsedTarget[] {
  if (!Array.isArray(value)) {
    throw reject('invalid_payload', 'targets must be an array', 'targets');
  }
  const out: ParsedTarget[] = [];
  const seen = new Set<string>();
  for (let i = 0; i < value.length; i++) {
    const entry = requireRecord(value[i], 'invalid_payload', 'target entry must be an object');
    checkExactKeys(entry, TARGET_FIELDS, 'target entry');
    const targetId = entry['target_id'];
    if (typeof targetId !== 'string' || !UID_RE.test(targetId)) {
      throw reject('invalid_payload', 'target_id is malformed', 'target_id');
    }
    if (seen.has(targetId)) {
      throw reject('invalid_payload', 'duplicate target_id in inventory', 'target_id');
    }
    const name = entry['name'];
    if (typeof name !== 'string' || !DEVICE_NAME_RE.test(name)) {
      throw reject('invalid_payload', 'target name must be a lowercase slug', 'name');
    }
    const addressesRaw = entry['addresses'];
    if (!Array.isArray(addressesRaw)) {
      throw reject('invalid_payload', 'target addresses must be strings', 'addresses');
    }
    const addresses: string[] = [];
    for (let a = 0; a < addressesRaw.length; a++) {
      if (typeof addressesRaw[a] !== 'string') {
        throw reject('invalid_payload', 'target addresses must be strings', 'addresses');
      }
      addresses.push(addressesRaw[a] as string);
    }
    const transport = entry['transport'];
    if (transport !== 'exchange' && transport !== 'linux-ssh') {
      throw reject('invalid_payload', 'target transport is invalid', 'transport');
    }
    const sshFingerprint = entry['ssh_host_fingerprint'];
    if (typeof sshFingerprint !== 'string') {
      throw reject('invalid_payload', 'ssh_host_fingerprint must be a string', 'ssh_host_fingerprint');
    }
    const certificateObj = requireRecord(entry['certificate'], 'invalid_payload',
      'certificate must be an object');
    checkExactKeys(certificateObj, CERTIFICATE_FIELDS, 'certificate');
    const certKid = certificateObj['kid'];
    if (typeof certKid !== 'string' || !KID_RE.test(certKid)) {
      throw reject('invalid_payload', 'certificate kid is malformed', 'kid');
    }
    const certSignature = certificateObj['signature'];
    if (typeof certSignature !== 'string') {
      throw reject('invalid_payload', 'certificate signature must be a string', 'signature');
    }
    const grantObj = requireRecord(entry['grant'], 'invalid_payload', 'grant must be an object');
    checkExactKeys(grantObj, GRANT_FIELDS, 'grant');
    const remote = grantObj['remote'];
    const files = grantObj['files'];
    const clipboard = grantObj['clipboard'];
    if ((remote !== 'deny' && remote !== 'view' && remote !== 'control') ||
        (files !== 'deny' && files !== 'read' && files !== 'write')) {
      throw reject('invalid_payload', 'grant values are invalid', 'grant');
    }
    if (typeof clipboard !== 'boolean' || (clipboard && remote !== 'control')) {
      throw reject('invalid_payload', 'grant clipboard is invalid', 'clipboard');
    }
    seen.add(targetId);
    out.push({
      target_id: targetId,
      name: name,
      addresses: addresses,
      transport: transport,
      ssh_host_fingerprint: sshFingerprint,
      certificate: {
        document: certificateObj['document'] as Record<string, unknown>,
        signature: certSignature,
        kid: certKid,
      },
      grant: {
        remote: remote,
        files: files,
        clipboard: clipboard,
      },
    });
  }
  return out;
}

function parseRevokedTargets(value: unknown, activeTargetIds: Set<string>): InventoryRevokedTarget[] {
  if (!Array.isArray(value)) {
    throw reject('invalid_payload', 'revoked_targets must be an array', 'revoked_targets');
  }
  const out: InventoryRevokedTarget[] = [];
  const seen = new Set<string>();
  for (let i = 0; i < value.length; i++) {
    const item = value[i];
    if (!isRecord(item)) {
      throw reject('invalid_payload',
        'revoked_targets entries must be objects with target_id and revoked_at.', 'revoked_targets');
    }
    const itemKeys = Object.keys(item);
    for (let k = 0; k < itemKeys.length; k++) {
      if (REVOKED_FIELDS.indexOf(itemKeys[k]) < 0) {
        throw reject('unknown_field', `unknown field '${itemKeys[k]}' in revoked_targets entry`,
          itemKeys[k]);
      }
    }
    if (!hasField(item, 'target_id')) {
      throw reject('missing_field',
        'each revoked_targets object requires both target_id and revoked_at.', 'target_id');
    }
    if (!hasField(item, 'revoked_at')) {
      throw reject('missing_field',
        'each revoked_targets object requires both target_id and revoked_at.', 'revoked_at');
    }
    const targetId = item['target_id'];
    if (typeof targetId !== 'string' || !UID_RE.test(targetId)) {
      throw reject('invalid_payload', 'revoked target_id is malformed', 'target_id');
    }
    if (seen.has(targetId)) {
      throw reject('invalid_payload', 'duplicate target_id in revoked_targets', 'revoked_targets');
    }
    if (activeTargetIds.has(targetId)) {
      throw reject('invalid_payload', 'target is listed in both targets and revoked_targets',
        'revoked_targets');
    }
    const revokedAtRaw = item['revoked_at'];
    if (typeof revokedAtRaw !== 'string') {
      throw reject('invalid_timestamp', 'revoked_at must be a canonical UTC timestamp string.',
        'revoked_at');
    }
    parseTimestamp(revokedAtRaw, 'revoked_at');
    seen.add(targetId);
    out.push({ target_id: targetId, revoked_at: revokedAtRaw });
  }
  return out;
}

function parseSignatureEntries(value: unknown): SignatureEntry[] {
  if (!Array.isArray(value)) {
    throw reject('invalid_envelope', 'signatures must be an array');
  }
  if (value.length === 0 || value.length > 32) {
    throw reject('invalid_envelope', 'signatures must contain 1..32 entries');
  }
  const out: SignatureEntry[] = [];
  const seen = new Set<string>();
  for (let i = 0; i < value.length; i++) {
    const entry = requireRecord(value[i], 'invalid_envelope', 'signature entry must be an object');
    checkExactKeys(entry, SIGNATURE_FIELDS, 'signature entry');
    const kid = entry['kid'];
    if (typeof kid !== 'string' || !KID_RE.test(kid)) {
      throw reject('invalid_signature_encoding', 'invalid kid in signature entry', 'kid',
        typeof kid === 'string' ? kid : '');
    }
    if (seen.has(kid)) {
      throw reject('duplicate_kid', `duplicate signature kid ${kid}`, 'kid', kid);
    }
    const signature = requireB64Url(entry['signature'], 64, 'signature',
      'invalid_signature_encoding');
    seen.add(kid);
    out.push({ kid: kid, signature: signature });
  }
  return out;
}

function inventoryContentDigest(payload: Record<string, unknown>, crypto: InventoryCrypto): string {
  const reduced: Record<string, unknown> = {};
  const keys = Object.keys(payload);
  for (let i = 0; i < keys.length; i++) {
    const key = keys[i];
    if (key !== 'sequence' && key !== 'issued_at' && key !== 'expires') {
      reduced[key] = payload[key];
    }
  }
  return crypto.sha256HexUtf8(canonicalText(reduced, 'invalid_payload'));
}

export function inventorySigningInput(payload: unknown): string | null {
  const result = canonicalJson(payload);
  return result.ok ? INVENTORY_PREFIX + result.value : null;
}

export function inventoryContentDigestHex(payload: unknown, crypto: InventoryCrypto): string | null {
  if (!isRecord(payload)) {
    return null;
  }
  try {
    return inventoryContentDigest(payload, crypto);
  } catch (e) {
    return null;
  }
}

function buildWitnessDetail(kid: string, valid: boolean): InventoryWitnessDetail {
  return { kid: kid, signature: valid ? 'valid' : 'invalid', effect: 'ignored' };
}

export function verifyInventory(
  envelopeInput: unknown,
  trustStateInput: unknown,
  options: InventoryVerifyOptions,
): InventoryVerification {
  try {
    if (options === undefined || options === null ||
        typeof options.subjectDeviceId !== 'string' || options.subjectDeviceId.length === 0 ||
        !UID_RE.test(options.subjectDeviceId) ||
        !isSafeInt(options.nowSec) || options.nowSec <= 0 ||
        options.crypto === undefined || options.crypto === null ||
        typeof options.crypto.verifyEd25519 !== 'function' ||
        typeof options.crypto.sha256HexUtf8 !== 'function') {
      throw reject('invalid_input',
        'nowSec, crypto, and a non-empty local subjectDeviceId are required', 'subject_device_id');
    }
    const localSubject = options.subjectDeviceId;
    const nowSec = options.nowSec;
    const crypto = options.crypto;
    const envelope = requireRecord(envelopeInput, 'invalid_envelope', 'envelope must be an object');
    checkExactKeys(envelope, ['payload', 'signatures'], 'envelope');
    const payload = requireRecord(envelope['payload'], 'invalid_payload', 'payload must be an object');
    checkExactKeys(payload, PAYLOAD_FIELDS, 'payload');

    const version = payload['v'];
    if (typeof version !== 'number' || version !== 1) {
      throw reject('invalid_payload', 'v must be 1', 'v');
    }
    const revision = payload['revision'];
    if (!isSafeInt(revision) || revision < 0) {
      throw reject('invalid_payload', 'revision must be an integer >= 0', 'revision');
    }
    const sequence = payload['sequence'];
    if (!isSafeInt(sequence) || sequence < 1) {
      throw reject('invalid_payload', 'sequence must be an integer >= 1', 'sequence');
    }
    const subject = payload['subject_device_id'];
    if (typeof subject !== 'string' || !UID_RE.test(subject)) {
      throw reject('invalid_payload', 'subject_device_id is malformed', 'subject_device_id');
    }
    if (subject !== localSubject) {
      throw reject('subject_mismatch', 'inventory is for a different subject device');
    }
    const issuedAt = parseTimestamp(payload['issued_at'], 'issued_at');
    const expiresAt = parseTimestamp(payload['expires'], 'expires');
    if (expiresAt <= issuedAt) {
      throw reject('invalid_payload', 'expires must be after issued_at', 'expires');
    }
    const lifetime = expiresAt - issuedAt;
    if (lifetime > INVENTORY_MAX_LIFETIME_S) {
      throw reject('invalid_payload',
        `inventory lifetime ${lifetime}s exceeds ${INVENTORY_MAX_LIFETIME_S}s`, 'expires');
    }
    if (expiresAt <= nowSec) {
      throw reject('inventory_expired', 'inventory document is expired');
    }
    if (issuedAt > nowSec + INVENTORY_MAX_CLOCK_SKEW_S) {
      throw reject('inventory_issued_in_future', 'issued_at is too far in the future');
    }
    if (nowSec - issuedAt > INVENTORY_VALIDATION_WINDOW_S) {
      throw reject('inventory_validation_window_exceeded',
        'inventory document is outside the validation window');
    }

    const targets = parseTargets(payload['targets']);
    const activeTargetIds = new Set<string>();
    for (let i = 0; i < targets.length; i++) {
      activeTargetIds.add(targets[i].target_id);
    }
    const revokedTargets = parseRevokedTargets(payload['revoked_targets'], activeTargetIds);
    const revokedIds: string[] = [];
    for (let i = 0; i < revokedTargets.length; i++) {
      revokedIds.push(revokedTargets[i].target_id);
    }
    const authorityKeys = parseAuthorityKeys(payload['authority_keys']);
    const hostPolicyKeys = parseAnnouncedKeys(payload['host_policy_keys'], 'host-policy',
      'host_policy_keys');
    const passwordTicketKeys = parseAnnouncedKeys(payload['password_ticket_keys'], 'password-ticket',
      'password_ticket_keys');

    const state = parseTrustState(trustStateInput);
    if (state.subjectDeviceId !== null && state.subjectDeviceId !== localSubject) {
      throw reject('subject_mismatch', 'inventory trust state is bound to another subject device');
    }
    const payloadKeyMap = new Map<string, InventoryTrustKey>();
    for (let i = 0; i < authorityKeys.length; i++) {
      payloadKeyMap.set(authorityKeys[i].kid, authorityKeys[i]);
    }
    checkPayloadBindings(state, authorityKeys);

    const canonicalPayload = canonicalText(payload, 'invalid_payload');
    const message = INVENTORY_PREFIX + canonicalPayload;
    const signatureEntries = parseSignatureEntries(envelope['signatures']);
    const authenticated: string[] = [];
    const ignored: string[] = [];
    const witnessDetails: InventoryWitnessDetail[] = [];
    for (let i = 0; i < signatureEntries.length; i++) {
      const entry = signatureEntries[i];
      const kid = entry.kid;
      const stateKey = state.byKid.get(kid);
      if (stateKey === undefined) {
        const payloadKey = payloadKeyMap.get(kid);
        if (payloadKey !== undefined) {
          ignored.push(kid);
          let witnessValid = false;
          if (payloadKey.status !== 'retired') {
            witnessValid = verifyEd25519(crypto, payloadKey.public_key, message, entry.signature);
          }
          witnessDetails.push(buildWitnessDetail(kid, witnessValid));
          continue;
        }
        throw reject('unknown_kid', `signature kid ${kid} has no key binding`, 'kid', kid);
      }
      if (stateKey.purpose !== 'target-authority') {
        ignored.push(kid);
        witnessDetails.push(buildWitnessDetail(kid,
          verifyEd25519(crypto, stateKey.public_key, message, entry.signature)));
        continue;
      }
      const status = stateKey.status;
      if (status === 'active' || status === 'retiring') {
        const nb = parseTimestamp(stateKey.not_before, 'not_before');
        const na = parseTimestamp(stateKey.not_after, 'not_after');
        if (!(nb <= nowSec && nowSec <= na)) {
          ignored.push(kid);
          witnessDetails.push(buildWitnessDetail(kid,
            verifyEd25519(crypto, stateKey.public_key, message, entry.signature)));
          continue;
        }
        if (!verifyEd25519(crypto, stateKey.public_key, message, entry.signature)) {
          throw reject('signature_verification_failed',
            `signature verification failed for ${kid}`, 'signatures', kid);
        }
        authenticated.push(kid);
        continue;
      }
      ignored.push(kid);
      witnessDetails.push(buildWitnessDetail(kid,
        verifyEd25519(crypto, stateKey.public_key, message, entry.signature)));
    }
    authenticated.sort();
    ignored.sort();
    witnessDetails.sort((a: InventoryWitnessDetail, b: InventoryWitnessDetail): number =>
      a.kid < b.kid ? -1 : (a.kid > b.kid ? 1 : 0));
    if (authenticated.length === 0) {
      const unseenActive: string[] = [];
      for (let i = 0; i < authorityKeys.length; i++) {
        const key = authorityKeys[i];
        if (!state.byKid.has(key.kid) && (key.status === 'active' || key.status === 'retiring')) {
          unseenActive.push(key.kid);
        }
      }
      const signedUnseen: string[] = [];
      for (let i = 0; i < unseenActive.length; i++) {
        for (let j = 0; j < signatureEntries.length; j++) {
          if (signatureEntries[j].kid === unseenActive[i]) {
            signedUnseen.push(unseenActive[i]);
            break;
          }
        }
      }
      const introduced = signedUnseen.length > 0 ? signedUnseen[0] :
        (unseenActive.length > 0 ? unseenActive[0] : '');
      if (introduced.length > 0) {
        throw reject('no_pre_existing_eligible_signer',
          'An unseen kid declared active/retiring in a payload without a valid signature from a ' +
          'pre-existing active/retiring key is rejected before any key-state update.',
          '', '', introduced);
      }
      throw reject('no_pre_existing_eligible_signer',
        'Only pre-existing active/retiring keys authenticate inventory; ' +
        'verify_only/retired/next signatures are ignored.');
    }

    const contentDigest = inventoryContentDigest(payload, crypto);
    let replayed = false;
    if (sequence < state.highestSequence) {
      throw reject('sequence_rollback', 'sequence is lower than the persisted highest');
    }
    if (sequence === state.highestSequence) {
      let identical = state.lastPayloadCanonical !== null &&
        state.lastPayloadCanonical === canonicalPayload;
      if (!identical && state.lastPayloadSha256 !== null) {
        identical = state.lastPayloadSha256 === crypto.sha256HexUtf8(canonicalPayload);
      }
      if (!identical) {
        throw reject('sequence_not_advanced',
          'sequence must be strictly higher than the persisted highest');
      }
      replayed = true;
    }
    if (revision < state.highestRevision) {
      throw reject('revision_rollback', 'revision is lower than the persisted highest');
    }
    if (revision === state.highestRevision) {
      if (state.contentDigest === null) {
        throw reject('content_digest_mismatch',
          'equal revision without a persisted content_digest cannot be trusted');
      }
      if (contentDigest !== state.contentDigest) {
        throw reject('content_digest_mismatch', 'equal revision with a different content_digest');
      }
    } else if (sequence <= state.highestSequence) {
      throw reject('sequence_not_advanced', 'a higher revision requires a higher sequence');
    }

    const keyUpdate = applyKeyTransitions(state, authorityKeys, payloadKeyMap, authenticated);

    const requiredServerSigners: string[] = [];
    for (let i = 0; i < authorityKeys.length; i++) {
      if (authorityKeys[i].status === 'active' || authorityKeys[i].status === 'retiring') {
        requiredServerSigners.push(authorityKeys[i].kid);
      }
    }
    requiredServerSigners.sort();
    const missingRequired: string[] = [];
    for (let i = 0; i < requiredServerSigners.length; i++) {
      const kid = requiredServerSigners[i];
      const pk = payloadKeyMap.get(kid);
      let found: SignatureEntry | undefined = undefined;
      for (let j = 0; j < signatureEntries.length; j++) {
        if (signatureEntries[j].kid === kid) {
          found = signatureEntries[j];
          break;
        }
      }
      if (found === undefined || pk === undefined) {
        missingRequired.push(kid);
        continue;
      }
      if (!verifyEd25519(crypto, pk.public_key, message, found.signature)) {
        throw reject('signature_verification_failed',
          `mandatory signature verification failed for ${kid}`, 'signatures', kid);
      }
    }
    if (missingRequired.length > 0) {
      throw reject('missing_required_signature',
        `missing mandatory active/retiring signature for ${missingRequired[0]}`, 'signatures',
        missingRequired[0]);
    }
    let hasActiveAuthority = false;
    for (let i = 0; i < authorityKeys.length; i++) {
      if (authorityKeys[i].status === 'active') {
        hasActiveAuthority = true;
      }
    }
    if (!hasActiveAuthority) {
      throw reject('no_active_authority_key',
        'at least one active authority key is required', 'authority_keys');
    }

    const newKeyMap = new Map<string, InventoryTrustKey>();
    for (let i = 0; i < keyUpdate.keys.length; i++) {
      newKeyMap.set(keyUpdate.keys[i].kid, keyUpdate.keys[i]);
    }
    const certificates: InventoryCertificateResult[] = [];
    const targetResults: InventoryTargetResult[] = [];
    const newCertificates: Record<string, InventoryCertificateState> = {};
    const priorCertificateIds = Object.keys(state.certificates);
    for (let i = 0; i < priorCertificateIds.length; i++) {
      const priorCert = state.certificates[priorCertificateIds[i]];
      newCertificates[priorCertificateIds[i]] = {
        revision: priorCert.revision,
        certificate_id: priorCert.certificate_id,
        document_sha256: priorCert.document_sha256,
        kid: priorCert.kid,
      };
    }
    for (let i = 0; i < targets.length; i++) {
      const target = targets[i];
      const prior = state.certificates[target.target_id];
      const cert = verifyTargetCertificate(target, newKeyMap, nowSec, crypto, prior);
      certificates.push(cert);
      newCertificates[target.target_id] = {
        revision: cert.revision,
        certificate_id: cert.certificate_id,
        document_sha256: cert.document_sha256,
        kid: cert.kid,
      };
      targetResults.push({
        target_id: target.target_id,
        name: target.name,
        addresses: target.addresses.slice(),
        transport: target.transport,
        ssh_host_fingerprint: target.ssh_host_fingerprint,
        grant: {
          remote: target.grant.remote,
          files: target.grant.files,
          clipboard: target.grant.clipboard,
        },
        certificate_kid: cert.kid,
        certificate_revision: cert.revision,
        certificate_id: cert.certificate_id,
        certificate_document_sha256: cert.document_sha256,
      });
    }

    const nextState: InventoryTrustState = {
      content_digest: contentDigest,
      highest_revision: revision,
      highest_sequence: sequence,
      keys: keyUpdate.keys,
      subject_device_id: subject,
      certificates: newCertificates,
      last_payload_canonical: canonicalPayload,
      last_payload_sha256: crypto.sha256HexUtf8(canonicalPayload),
    };
    const result = emptyVerification();
    result.accepted = true;
    result.replayed = replayed;
    result.subject_device_id = subject;
    result.revision = revision;
    result.sequence = sequence;
    result.content_digest = contentDigest;
    result.authenticated_kids = authenticated;
    result.ignored_witness_kids = ignored;
    result.witness_details = witnessDetails;
    result.required_server_signers = requiredServerSigners;
    result.missing_required_signatures = [];
    result.key_transitions = keyUpdate.transitions;
    result.learned_keys = keyUpdate.learned;
    result.certificates = certificates;
    result.targets = targetResults;
    result.revoked_targets = revokedTargets;
    result.revoked_target_ids = revokedIds;
    result.authority_keys = authorityKeys;
    result.host_policy_keys = hostPolicyKeys;
    result.password_ticket_keys = passwordTicketKeys;
    result.next_state = nextState;
    return result;
  } catch (e) {
    if (e instanceof InventoryReject) {
      return rejectedResult(e);
    }
    const detail = e instanceof Error ? e.message : 'inventory verification failed';
    return rejectedResult(new InventoryReject('invalid_payload', detail, '', '', ''));
  }
}
