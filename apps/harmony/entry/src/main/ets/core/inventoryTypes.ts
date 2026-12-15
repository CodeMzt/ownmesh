// SPDX-License-Identifier: GPL-3.0-or-later
// Shared types and protocol constants for the pure signed-inventory verifier.

export const INVENTORY_PREFIX = 'OwnMesh inventory v1\n';
export const TARGET_CERTIFICATE_PREFIX = 'OwnMesh target-certificate v1\n';
export const INVENTORY_MAX_LIFETIME_S = 900;
export const INVENTORY_MAX_CLOCK_SKEW_S = 300;
export const INVENTORY_VALIDATION_WINDOW_S = 1200;

export const PAYLOAD_FIELDS = [
  'v', 'revision', 'sequence', 'issued_at', 'expires', 'subject_device_id', 'targets',
  'revoked_targets', 'authority_keys', 'host_policy_keys', 'password_ticket_keys',
];
export const AUTHORITY_KEY_FIELDS = ['kid', 'purpose', 'public_key', 'not_before', 'not_after', 'status'];
export const ANNOUNCED_KEY_FIELDS = ['kid', 'purpose', 'public_key', 'not_before', 'not_after'];
export const TARGET_FIELDS = [
  'target_id', 'name', 'addresses', 'transport', 'ssh_host_fingerprint', 'certificate', 'grant',
];
export const CERTIFICATE_FIELDS = ['document', 'signature', 'kid'];
export const CERTIFICATE_DOC_FIELDS = [
  'v', 'target_id', 'addresses', 'transport', 'ssh_host_fingerprint', 'not_before', 'not_after',
  'revision', 'certificate_id',
];
export const GRANT_FIELDS = ['remote', 'files', 'clipboard'];
export const REVOKED_FIELDS = ['target_id', 'revoked_at'];
export const SIGNATURE_FIELDS = ['kid', 'signature'];
export const TRUST_STATE_FIELDS = [
  'content_digest', 'highest_revision', 'highest_sequence', 'keys', 'subject_device_id',
  'certificates', 'last_payload_canonical', 'last_payload_sha256',
];
export const CERTIFICATE_STATE_FIELDS = ['revision', 'certificate_id', 'document_sha256', 'kid'];
export const AUTHORITY_STATUSES = ['active', 'next', 'retiring', 'verify_only', 'retired'];
export const TOMBSTONE_STATUSES = ['verify_only', 'retired'];

export interface InventoryCrypto {
  verifyEd25519: (publicKeyB64u: string, messageUtf8: string, signatureB64u: string) => boolean;
  sha256HexUtf8: (text: string) => string;
}

export interface InventoryGrant {
  remote: string;
  files: string;
  clipboard: boolean;
}

export interface InventoryAnnouncedKey {
  kid: string;
  purpose: string;
  public_key: string;
  not_before: string;
  not_after: string;
}

export interface InventoryTrustKey extends InventoryAnnouncedKey {
  status: string;
}

export interface InventoryCertificateState {
  revision: number;
  certificate_id: string;
  document_sha256: string;
  kid: string;
}

export interface InventoryTrustState {
  content_digest: string | null;
  highest_revision: number;
  highest_sequence: number;
  keys: InventoryTrustKey[];
  subject_device_id?: string;
  certificates?: Record<string, InventoryCertificateState>;
  last_payload_canonical?: string | null;
  last_payload_sha256?: string | null;
}

export interface InventoryRevokedTarget {
  target_id: string;
  revoked_at: string;
}

export interface InventoryKeyTransition {
  kid: string;
  from: string;
  to: string;
}

export interface InventoryLearnedKey {
  kid: string;
  status: string;
  via: string;
}

export interface InventoryWitnessDetail {
  kid: string;
  signature: string;
  effect: string;
}

export interface InventoryCertificateResult {
  target_id: string;
  kid: string;
  revision: number;
  certificate_id: string;
  document_sha256: string;
  verified: boolean;
}

export interface InventoryTargetResult {
  target_id: string;
  name: string;
  addresses: string[];
  transport: string;
  ssh_host_fingerprint: string;
  grant: InventoryGrant;
  certificate_kid: string;
  certificate_revision: number;
  certificate_id: string;
  certificate_document_sha256: string;
}

export interface InventoryVerifyOptions {
  nowSec: number;
  subjectDeviceId: string;
  crypto: InventoryCrypto;
}

export interface InventoryVerification {
  accepted: boolean;
  reason: string;
  detail: string;
  field: string;
  offending_kid: string;
  introduced_kid: string;
  replayed: boolean;
  subject_device_id: string;
  revision: number;
  sequence: number;
  content_digest: string;
  authenticated_kids: string[];
  ignored_witness_kids: string[];
  witness_details: InventoryWitnessDetail[];
  required_server_signers: string[];
  missing_required_signatures: string[];
  key_transitions: InventoryKeyTransition[];
  learned_keys: InventoryLearnedKey[];
  certificates: InventoryCertificateResult[];
  targets: InventoryTargetResult[];
  revoked_targets: InventoryRevokedTarget[];
  revoked_target_ids: string[];
  authority_keys: InventoryTrustKey[];
  host_policy_keys: InventoryAnnouncedKey[];
  password_ticket_keys: InventoryAnnouncedKey[];
  next_state: InventoryTrustState | null;
}

export interface ParsedCertificate {
  document: Record<string, unknown>;
  signature: string;
  kid: string;
}

export interface ParsedTarget {
  target_id: string;
  name: string;
  addresses: string[];
  transport: string;
  ssh_host_fingerprint: string;
  certificate: ParsedCertificate;
  grant: InventoryGrant;
}

export interface SignatureEntry {
  kid: string;
  signature: string;
}
