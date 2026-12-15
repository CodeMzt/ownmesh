// SPDX-License-Identifier: GPL-3.0-or-later
// Bootstrap bundle v1 structural and semantic validation (contracts/bootstrap).
// Cryptographic Ed25519 signature verification is NOT performed here: it belongs to
// packages/remote-go internal/trust (exposed through the native trust bridge). This
// module fails closed on every structural/binding/expiry issue and reports
// signatureVerified=false so callers must ask the native verifier before storing trust.

import { canonicalJson } from './canonicalJson';
import { formatFingerprintSummary, isCanonicalPortalOrigin, extractPortalHost } from './bootstrapLocator';
import { sha256Hex, utf8ByteLength } from './sha256';

export const MAX_BUNDLE_BYTES: number = 8192;
export const MAX_LOCATOR_BYTES: number = 512;
export const FINGERPRINT_PREFIX: string = 'OwnMesh bootstrap v1\n';
export const MAX_BUNDLE_LIFETIME_S: number = 900;
export const MAX_CLOCK_SKEW_S: number = 300;

const KID_RE = /^[a-z0-9_-]{1,32}$/;
const B64URL_43 = /^[A-Za-z0-9_-]{43}$/;
const B64URL_86 = /^[A-Za-z0-9_-]{86}$/;
const HEX32 = /^[0-9a-f]{32}$/;
const HEX64 = /^[0-9a-f]{64}$/;
const INSTANCE_RE = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/;
const DEVICE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/;
const DEVICE_NAME_RE = /^[a-z0-9][a-z0-9-]{1,31}$/;
const MEMBERSHIP_RE = /^[!-~]{8,256}$/;
const UTC_RE = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})Z$/;
const SUBSCRIPTION_PATH = /\/sub\/([A-Za-z0-9_-]{43})$/;
const DNS_NAME_RE = /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$/;
const IPV4_RE = /^((25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])$/;
const IPV6_RE = /^[0-9a-f:]+$/;
const SEMVER_RE = /^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$/;
const CONTROL_CA_RE = /^[A-Za-z0-9_-]{16,4096}$/;

const REQUIRED_FIELDS: string[] = [
  'v', 'purpose', 'instance_id', 'origin', 'portal_origin', 'internal_origin', 'subscription_url', 'token',
  'device', 'authority_keys', 'host_policy_keys', 'password_ticket_keys', 'bootstrap_id', 'issued_at', 'expires', 'signature',
];
const OPTIONAL_FIELDS: string[] = ['headscale_url', 'membership_key', 'control_ca', 'dns_rules', 'metadata'];
const AUTHORITY_STATUSES: string[] = ['active', 'next', 'retiring', 'verify_only', 'retired'];
const DEVICE_KINDS: string[] = ['client', 'target', 'infrastructure', 'proxy_only'];

export interface AuthorityKeyView {
  kid: string;
  purpose: string;
  publicKey: string;
  notBefore: string;
  notAfter: string;
  status: string;
}

export interface HostKeyView {
  kid: string;
  purpose: string;
  publicKey: string;
  notBefore: string;
  notAfter: string;
}

export interface BootstrapBundleView {
  v: number;
  purpose: string;
  instanceId: string;
  origin: string;
  originHost: string;
  portalOrigin: string;
  portalHost: string;
  internalOrigin: string;
  internalHost: string;
  headscaleUrl: string;
  headscaleHost: string;
  subscriptionUrl: string;
  token: string;
  deviceId: string;
  deviceName: string;
  deviceKind: string;
  authorityKeys: AuthorityKeyView[];
  hostPolicyKeys: HostKeyView[];
  passwordTicketKeys: HostKeyView[];
  bootstrapId: string;
  issuedAt: string;
  expires: string;
  signature: string;
  membershipKeyPresent: boolean;
  dnsRuleCount: number;
  hasControlCa: boolean;
  minClientVersion: string;
}

export interface BundleChecks {
  sizeOk: boolean;
  structureOk: boolean;
  bindingOk: boolean;
  fingerprintOk: boolean;
  expiryOk: boolean;
  signatureFormatOk: boolean;
}

export interface BundleValidation {
  ok: boolean;
  code: string;
  reason: string;
  errors: string[];
  bundle: BootstrapBundleView | null;
  rawJson: string;
  fingerprint: string;
  fingerprintSummary: string;
  signingInput: string;
  checks: BundleChecks;
}

export interface LocatorBinding {
  s: string;
  b: string;
  f: string;
}

export interface BundleValidationOptions {
  mode: string;
  locator: LocatorBinding | null;
  nowSec: number;
}

export function parseUtcSeconds(text: string): number | null {
  const m = UTC_RE.exec(text);
  if (!m) {
    return null;
  }
  const y = Number(m[1]);
  const mo = Number(m[2]);
  const d = Number(m[3]);
  const h = Number(m[4]);
  const mi = Number(m[5]);
  const s = Number(m[6]);
  if (mo < 1 || mo > 12 || d < 1 || d > 31 || h > 23 || mi > 59 || s > 59) {
    return null;
  }
  const ms = Date.UTC(y, mo - 1, d, h, mi, s);
  const check = new Date(ms);
  if (check.getUTCFullYear() !== y || check.getUTCMonth() !== mo - 1 || check.getUTCDate() !== d) {
    return null;
  }
  return Math.floor(ms / 1000);
}

export function formatFingerprintDisplay(fingerprint: string): string[] {
  const hex = fingerprint.toLowerCase();
  const groups: string[] = [];
  for (let i = 0; i < 64; i += 4) {
    groups.push(hex.substring(i, i + 4).toUpperCase());
  }
  return groups;
}

function isRecord(value: unknown): boolean {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function hasExactKeys(obj: Record<string, unknown>, required: string[], optional: string[]): string {
  const keys = Object.keys(obj);
  for (let i = 0; i < keys.length; i++) {
    if (required.indexOf(keys[i]) < 0 && optional.indexOf(keys[i]) < 0) {
      return keys[i];
    }
  }
  for (let i = 0; i < required.length; i++) {
    if (!(required[i] in obj)) {
      return 'missing:' + required[i];
    }
  }
  return '';
}

function isString(value: unknown): boolean {
  return typeof value === 'string';
}

function emptyChecks(): BundleChecks {
  return { sizeOk: false, structureOk: false, bindingOk: false, fingerprintOk: false, expiryOk: false, signatureFormatOk: false };
}

function result(ok: boolean, code: string, reason: string, errors: string[], checks: BundleChecks, bundle: BootstrapBundleView | null,
  rawJson: string, fingerprint: string, signingInput: string): BundleValidation {
  return {
    ok,
    code,
    reason,
    errors,
    bundle,
    rawJson,
    fingerprint,
    fingerprintSummary: fingerprint.length === 64 ? formatFingerprintSummary(fingerprint) : '',
    signingInput,
    checks,
  };
}

export function computeBundleFingerprint(completeBundle: unknown): string {
  const canonical = canonicalJson(completeBundle);
  if (!canonical.ok) {
    return '';
  }
  return sha256Hex(FINGERPRINT_PREFIX + canonical.value);
}

export function validateBundle(rawText: string, options: BundleValidationOptions): BundleValidation {
  const checks = emptyChecks();
  const errors: string[] = [];
  if (typeof rawText !== 'string') {
    return result(false, 'bootstrap_invalid', 'not_a_string', ['not_a_string'], checks, null, '', '', '');
  }
  const bytes = utf8ByteLength(rawText);
  if (bytes > MAX_BUNDLE_BYTES) {
    return result(false, 'bootstrap_invalid', 'too_large', ['too_large:' + bytes], checks, null, '', '', '');
  }
  checks.sizeOk = true;

  function fail(reason: string): BundleValidation {
    errors.push(reason);
    return result(false, 'bootstrap_invalid', reason, errors, checks, null, rawText, '', '');
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(rawText);
  } catch (e) {
    return fail('invalid_json');
  }
  if (!isRecord(parsed)) {
    return fail('not_an_object');
  }
  const obj = parsed as Record<string, unknown>;
  const keyIssue = hasExactKeys(obj, REQUIRED_FIELDS, OPTIONAL_FIELDS);
  if (keyIssue.length > 0) {
    return fail(keyIssue.startsWith('missing:') ? keyIssue : 'unknown_field:' + keyIssue);
  }

  // Primitive field checks.
  if (obj.v !== 1) {
    return fail('unsupported_version');
  }
  const purpose = obj.purpose;
  if (purpose !== 'enroll' && purpose !== 'reauth') {
    return fail('invalid_purpose');
  }
  if (!isString(obj.instance_id) || !INSTANCE_RE.test(obj.instance_id as string)) {
    return fail('invalid_instance_id');
  }
  const origin = obj.origin as string;
  const portalOrigin = obj.portal_origin as string;
  const internalOrigin = obj.internal_origin as string;
  if (!isString(origin) || !isCanonicalPortalOrigin(origin)) {
    return fail('invalid_origin');
  }
  if (!isString(portalOrigin) || !isCanonicalPortalOrigin(portalOrigin)) {
    return fail('invalid_portal_origin');
  }
  if (!isString(internalOrigin) || !isCanonicalPortalOrigin(internalOrigin)) {
    return fail('invalid_internal_origin');
  }
  if (obj.headscale_url !== undefined) {
    if (!isString(obj.headscale_url) || !isCanonicalPortalOrigin(obj.headscale_url as string)) {
      return fail('invalid_headscale_url');
    }
  }
  if (origin === portalOrigin || origin === internalOrigin || portalOrigin === internalOrigin) {
    return fail('origins_not_distinct');
  }
  if (obj.headscale_url !== undefined) {
    const hs = obj.headscale_url as string;
    if (hs === origin || hs === portalOrigin || hs === internalOrigin) {
      return fail('origins_not_distinct');
    }
  }

  if (!isString(obj.token) || !B64URL_43.test(obj.token as string)) {
    return fail('invalid_token');
  }
  const token = obj.token as string;
  if (!isString(obj.subscription_url) || (obj.subscription_url as string).length > 512) {
    return fail('invalid_subscription_url');
  }
  const subscriptionUrl = obj.subscription_url as string;
  if (subscriptionUrl !== portalOrigin + '/sub/' + token) {
    return fail('subscription_binding_mismatch');
  }
  const subMatch = SUBSCRIPTION_PATH.exec(subscriptionUrl);
  if (!subMatch || subMatch[1] !== token) {
    return fail('invalid_subscription_url');
  }

  const deviceRaw = obj.device;
  if (!isRecord(deviceRaw)) {
    return fail('invalid_device');
  }
  const device = deviceRaw as Record<string, unknown>;
  const deviceKeysIssue = hasExactKeys(device, ['id', 'name', 'kind'], []);
  if (deviceKeysIssue.length > 0) {
    return fail('invalid_device_fields:' + deviceKeysIssue);
  }
  if (!isString(device.id) || !DEVICE_ID_RE.test(device.id as string)) {
    return fail('invalid_device_id');
  }
  if (!isString(device.name) || !DEVICE_NAME_RE.test(device.name as string)) {
    return fail('invalid_device_name');
  }
  const kind = device.kind;
  if (!isString(kind) || DEVICE_KINDS.indexOf(kind as string) < 0) {
    return fail('invalid_device_kind');
  }
  const overlay = kind !== 'proxy_only';
  if (overlay && obj.headscale_url === undefined) {
    return fail('missing_headscale_url');
  }
  if (!overlay && obj.headscale_url !== undefined) {
    return fail('unexpected_headscale_url');
  }
  const hasMembership = obj.membership_key !== undefined;
  if (purpose === 'enroll' && overlay) {
    if (!hasMembership) {
      return fail('missing_membership_key');
    }
    if (!isString(obj.membership_key) || !MEMBERSHIP_RE.test(obj.membership_key as string)) {
      return fail('invalid_membership_key');
    }
  } else if (hasMembership) {
    return fail('unexpected_membership_key');
  }
  if (obj.control_ca !== undefined) {
    if (!isString(obj.control_ca) || !CONTROL_CA_RE.test(obj.control_ca as string)) {
      return fail('invalid_control_ca');
    }
  }

  // DNS rules.
  let dnsRuleCount = 0;
  if (obj.dns_rules !== undefined) {
    if (!Array.isArray(obj.dns_rules) || obj.dns_rules.length < 1 || obj.dns_rules.length > 32) {
      return fail('invalid_dns_rules');
    }
    const rules = obj.dns_rules as unknown[];
    for (let i = 0; i < rules.length; i++) {
      if (!isRecord(rules[i])) {
        return fail('invalid_dns_rules');
      }
      const rule = rules[i] as Record<string, unknown>;
      if (hasExactKeys(rule, ['name', 'address'], []).length > 0) {
        return fail('invalid_dns_rules');
      }
      const name = rule.name as string;
      const address = rule.address as string;
      if (!isString(rule.name) || !isString(rule.address) || name.length > 253 || !DNS_NAME_RE.test(name)) {
        return fail('invalid_dns_rules');
      }
      const v4 = IPV4_RE.test(address);
      const v6 = IPV6_RE.test(address) && address.length >= 2 && address.length <= 39;
      if (!v4 && !v6) {
        return fail('invalid_dns_rules');
      }
    }
    dnsRuleCount = rules.length;
  }

  // Metadata (display/capability guidance only).
  let minClientVersion = '';
  if (obj.metadata !== undefined) {
    if (!isRecord(obj.metadata)) {
      return fail('invalid_metadata');
    }
    const metadata = obj.metadata as Record<string, unknown>;
    const metaKeys = Object.keys(metadata);
    for (let i = 0; i < metaKeys.length; i++) {
      if (metaKeys[i] !== 'min_client_version' && metaKeys[i] !== 'features' && metaKeys[i] !== 'gates') {
        return fail('invalid_metadata_field:' + metaKeys[i]);
      }
    }
    if (metadata.min_client_version !== undefined) {
      if (!isString(metadata.min_client_version) || !SEMVER_RE.test(metadata.min_client_version as string)) {
        return fail('invalid_metadata_min_client_version');
      }
      minClientVersion = metadata.min_client_version as string;
    }
    for (const flagKey of ['features', 'gates']) {
      const bag = metadata[flagKey];
      if (bag !== undefined) {
        if (!isRecord(bag)) {
          return fail('invalid_metadata_' + flagKey);
        }
        const bagObj = bag as Record<string, unknown>;
        const bagKeys = Object.keys(bagObj);
        if (bagKeys.length > 64) {
          return fail('invalid_metadata_' + flagKey);
        }
        for (let i = 0; i < bagKeys.length; i++) {
          if (typeof bagObj[bagKeys[i]] !== 'boolean') {
            return fail('invalid_metadata_' + flagKey);
          }
        }
      }
    }
  }

  // Authority keys (status-bearing, canonical).
  if (!Array.isArray(obj.authority_keys) || obj.authority_keys.length < 1 || obj.authority_keys.length > 16) {
    return fail('invalid_authority_keys');
  }
  const authorityKeys: AuthorityKeyView[] = [];
  const authorityKids: string[] = [];
  let signingAuthorities = 0;
  const authorityRaw = obj.authority_keys as unknown[];
  for (let i = 0; i < authorityRaw.length; i++) {
    if (!isRecord(authorityRaw[i])) {
      return fail('invalid_authority_key');
    }
    const k = authorityRaw[i] as Record<string, unknown>;
    if (hasExactKeys(k, ['kid', 'purpose', 'public_key', 'not_before', 'not_after', 'status'], []).length > 0) {
      return fail('invalid_authority_key_fields');
    }
    if (!isString(k.kid) || !KID_RE.test(k.kid as string) || authorityKids.indexOf(k.kid as string) >= 0) {
      return fail('invalid_authority_kid');
    }
    if (k.purpose !== 'target-authority') {
      return fail('invalid_authority_purpose');
    }
    if (!isString(k.public_key) || !B64URL_43.test(k.public_key as string)) {
      return fail('invalid_authority_public_key');
    }
    const nb = isString(k.not_before) ? parseUtcSeconds(k.not_before as string) : null;
    const na = isString(k.not_after) ? parseUtcSeconds(k.not_after as string) : null;
    if (nb === null || na === null || nb >= na) {
      return fail('invalid_authority_validity');
    }
    if (!isString(k.status) || AUTHORITY_STATUSES.indexOf(k.status as string) < 0) {
      return fail('invalid_authority_status');
    }
    if (k.status === 'active' || k.status === 'retiring') {
      signingAuthorities++;
    }
    authorityKids.push(k.kid as string);
    authorityKeys.push({
      kid: k.kid as string,
      purpose: k.purpose as string,
      publicKey: k.public_key as string,
      notBefore: k.not_before as string,
      notAfter: k.not_after as string,
      status: k.status as string,
    });
  }
  if (signingAuthorities < 1) {
    return fail('no_signing_authority');
  }

  // Host-policy and password-ticket keys (status-less canonical key objects).
  const hostPolicyKeys: HostKeyView[] = [];
  const hostRaw = obj.host_policy_keys;
  if (!Array.isArray(hostRaw) || hostRaw.length < 1 || hostRaw.length > 16) {
    return fail('invalid_host_policy_keys');
  }
  const hostKids: string[] = [];
  for (let i = 0; i < hostRaw.length; i++) {
    const parsedKey = parseStatuslessKey(hostRaw[i], 'host-policy', hostKids);
    if (parsedKey === null) {
      return fail('invalid_host_policy_keys');
    }
    hostKids.push(parsedKey.kid);
    hostPolicyKeys.push(parsedKey);
  }
  const passwordTicketKeys: HostKeyView[] = [];
  const ticketRaw = obj.password_ticket_keys;
  if (!Array.isArray(ticketRaw) || ticketRaw.length < 1 || ticketRaw.length > 16) {
    return fail('invalid_password_ticket_keys');
  }
  const ticketKids: string[] = [];
  for (let i = 0; i < ticketRaw.length; i++) {
    const parsedKey = parseStatuslessKey(ticketRaw[i], 'password-ticket', ticketKids);
    if (parsedKey === null) {
      return fail('invalid_password_ticket_keys');
    }
    ticketKids.push(parsedKey.kid);
    passwordTicketKeys.push(parsedKey);
  }

  if (!isString(obj.bootstrap_id) || !HEX32.test(obj.bootstrap_id as string)) {
    return fail('invalid_bootstrap_id');
  }
  const bootstrapId = obj.bootstrap_id as string;
  if (!isString(obj.issued_at) || !isString(obj.expires)) {
    return fail('invalid_timestamps');
  }
  const issuedAt = obj.issued_at as string;
  const expires = obj.expires as string;
  const issuedSec = parseUtcSeconds(issuedAt);
  const expiresSec = parseUtcSeconds(expires);
  if (issuedSec === null || expiresSec === null) {
    return fail('invalid_timestamps');
  }
  if (expiresSec <= issuedSec || expiresSec - issuedSec > MAX_BUNDLE_LIFETIME_S) {
    return fail('invalid_lifetime');
  }
  if (!isString(obj.signature) || !B64URL_86.test(obj.signature as string)) {
    return fail('invalid_signature_format');
  }
  const signature = obj.signature as string;
  checks.signatureFormatOk = true;
  checks.structureOk = true;

  // Canonicalization, signing input, fingerprint over the complete signed bundle.
  const complete = canonicalJson(parsed);
  if (!complete.ok) {
    return fail('canonicalization_failed:' + complete.error);
  }
  const fingerprint = sha256Hex(FINGERPRINT_PREFIX + complete.value);
  const unsignedCopy: Record<string, unknown> = {};
  const allKeys = Object.keys(obj);
  for (let i = 0; i < allKeys.length; i++) {
    if (allKeys[i] !== 'signature') {
      unsignedCopy[allKeys[i]] = obj[allKeys[i]];
    }
  }
  const unsigned = canonicalJson(unsignedCopy);
  if (!unsigned.ok) {
    return fail('canonicalization_failed:' + unsigned.error);
  }
  const signingInput = unsigned.value;

  // Locator binding (portal origin, bootstrap id, full fingerprint).
  if (options.mode === 'locator') {
    if (options.locator === null || options.locator === undefined) {
      return fail('locator_context_missing');
    }
    const binding = options.locator;
    if (portalOrigin !== binding.s) {
      return result(false, 'bootstrap_invalid', 'portal_origin_mismatch', ['portal_origin_mismatch'], checks, null, rawText, fingerprint, signingInput);
    }
    if (bootstrapId !== binding.b) {
      return result(false, 'bootstrap_invalid', 'bootstrap_id_mismatch', ['bootstrap_id_mismatch'], checks, null, rawText, fingerprint, signingInput);
    }
    if (fingerprint !== binding.f) {
      return result(false, 'bootstrap_invalid', 'fingerprint_mismatch', ['fingerprint_mismatch'], checks, null, rawText, fingerprint, signingInput);
    }
    checks.bindingOk = true;
    checks.fingerprintOk = true;
  } else {
    checks.bindingOk = true;
    checks.fingerprintOk = true;
  }

  // Expiry / clock sanity.
  if (issuedSec > options.nowSec + MAX_CLOCK_SKEW_S) {
    return result(false, 'bootstrap_invalid', 'not_yet_valid', ['not_yet_valid'], checks, null, rawText, fingerprint, signingInput);
  }
  if (options.nowSec >= expiresSec) {
    return result(false, 'bootstrap_invalid', 'expired', ['expired'], checks, null, rawText, fingerprint, signingInput);
  }
  checks.expiryOk = true;

  const view: BootstrapBundleView = {
    v: 1,
    purpose: purpose as string,
    instanceId: obj.instance_id as string,
    origin,
    originHost: extractPortalHost(origin),
    portalOrigin,
    portalHost: extractPortalHost(portalOrigin),
    internalOrigin,
    internalHost: extractPortalHost(internalOrigin),
    headscaleUrl: obj.headscale_url !== undefined ? obj.headscale_url as string : '',
    headscaleHost: obj.headscale_url !== undefined ? extractPortalHost(obj.headscale_url as string) : '',
    subscriptionUrl,
    token,
    deviceId: device.id as string,
    deviceName: device.name as string,
    deviceKind: kind as string,
    authorityKeys,
    hostPolicyKeys,
    passwordTicketKeys,
    bootstrapId,
    issuedAt,
    expires,
    signature,
    membershipKeyPresent: hasMembership,
    dnsRuleCount,
    hasControlCa: obj.control_ca !== undefined,
    minClientVersion,
  };
  return result(true, 'ok', '', errors, checks, view, rawText, fingerprint, signingInput);
}

function parseStatuslessKey(raw: unknown, expectedPurpose: string, seenKids: string[]): HostKeyView | null {
  if (!isRecord(raw)) {
    return null;
  }
  const k = raw as Record<string, unknown>;
  if (hasExactKeys(k, ['kid', 'purpose', 'public_key', 'not_before', 'not_after'], []).length > 0) {
    return null;
  }
  if (!isString(k.kid) || !KID_RE.test(k.kid as string) || seenKids.indexOf(k.kid as string) >= 0) {
    return null;
  }
  if (k.purpose !== expectedPurpose) {
    return null;
  }
  if (!isString(k.public_key) || !B64URL_43.test(k.public_key as string)) {
    return null;
  }
  const nb = isString(k.not_before) ? parseUtcSeconds(k.not_before as string) : null;
  const na = isString(k.not_after) ? parseUtcSeconds(k.not_after as string) : null;
  if (nb === null || na === null || nb >= na) {
    return null;
  }
  return {
    kid: k.kid as string,
    purpose: k.purpose as string,
    publicKey: k.public_key as string,
    notBefore: k.not_before as string,
    notAfter: k.not_after as string,
  };
}

// Client-side device name rule (lowercase slug, 2-32 chars) used by the create form.
export function isValidDeviceName(name: string): boolean {
  return DEVICE_NAME_RE.test(name);
}

export { HEX64, B64URL_43 };
