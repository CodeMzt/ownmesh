// SPDX-License-Identifier: GPL-3.0-or-later
import test from 'node:test';
import { verifyLocatorTrust } from '../entry/src/main/ets/core/locatorTrust.ts';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { sha256Hex, utf8Encode, utf8ByteLength } from '../entry/src/main/ets/core/sha256.ts';
import { canonicalJson } from '../entry/src/main/ets/core/canonicalJson.ts';
import {
  parseLocator, buildLocator, formatFingerprintSummary, isCanonicalPortalOrigin, extractPortalHost,
} from '../entry/src/main/ets/core/bootstrapLocator.ts';
import {
  validateBundle, computeBundleFingerprint, parseUtcSeconds, formatFingerprintDisplay, MAX_BUNDLE_BYTES, isValidDeviceName,
} from '../entry/src/main/ets/core/bundleRules.ts';
import {
  emptyOnboarding, reduceOnboarding, onboardingProgressStep, isOnboardingFinished, ONBOARDING_POLL_TARGET_MS,
} from '../entry/src/main/ets/core/onboardingMachine.ts';
import {
  parseProblem, dispatchProblem, problemMessageKey, isSessionInvalid, isFreshRequired, errorMessageKeyForProblem,
} from '../entry/src/main/ets/core/problem.ts';
import {
  normalizeGrant, denyGrant, withRemote, withClipboard, effectiveClipboard, inputGate, validateClipboardText,
  clipboardTransferAllowed, canWriteFiles, canReadFiles, grantsEqual,
} from '../entry/src/main/ets/core/grants.ts';
import {
  actionAuthClass, availableActions, presenceOf, presenceLabelKey, countDevices, enableOutcome, needsTypedRevoke,
  revokeConfirmationMatches, validateCreateDevice, validateDisplayTitle, groupOf,
} from '../entry/src/main/ets/core/devices.ts';
import {
  CadenceController, RFB_ALLOWED_ENCODINGS, RFB_SET_PIXEL_FORMAT, isCanonicalSetPixelFormat, isEncodingAllowed,
  filterAllowedEncodings, tightCompressionControlAllowed, tightSubencodingAllowed, remoteErrorSpec, normalizeRemoteError,
  CADENCE_RATES, canSendPointer, canSendClipboard,
} from '../entry/src/main/ets/core/remote.ts';
import {
  TransferQueue, validateDisplayFileName, isHostInternalName, percentOf, MAX_QUEUE_DEPTH, RATE_LIMIT_OPTIONS_KIB,
} from '../entry/src/main/ets/core/transfers.ts';
import {
  nextBackoffDelay, honorRetryAfter, isSnapshotStale, finalPollDelay, clampSubscriptionRefreshMs, PollingCoordinator,
  LIVE_INTERVAL_MS, INVENTORY_INTERVAL_MS, LIVE_STALE_AFTER_MS, INVENTORY_STALE_AFTER_MS, BACKOFF_CAP_MS,
} from '../entry/src/main/ets/core/polling.ts';
import { formatBytes, formatRate, formatPercentBytes, formatDuration, formatUtcTimestamp, truncateMiddle } from '../entry/src/main/ets/core/format.ts';

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(here, '..', '..', '..');
const vectors = JSON.parse(readFileSync(join(repoRoot, 'contracts/protocol/vectors/bootstrap.json'), 'utf8'));

test('locator verifier requires external s/b/f, fresh confirmation and a matching eligible signer', () => {
  const vector = vectors.vectors[0];
  const locator = parseLocator(vector.locator).locator;
  const now = Date.parse(vector.bundle.issued_at) + 1000;
  const candidate = validateBundle(JSON.stringify(vector.bundle), { mode: 'locator', locator, nowSec: now / 1000 });
  let calls = 0;
  const response = { code: '', ok: true, result: { signer_kid: vector.signer_kid }, v: 1 };
  const verifier = {
    engineVersion: () => 'ownmesh-remote-go/1',
    trustVerifyBundle: (_raw, expected, at) => {
      calls++;
      assert.ok(expected === locator.f && at === now);
      return JSON.stringify(response);
    },
  };
  assert.ok(verifyLocatorTrust(verifier, candidate, locator, now, false).ok);
  for (const bad of [null, { ...locator, s: 'https://other.example.test' },
    { ...locator, b: '0'.repeat(32) }, { ...locator, f: 'a'.repeat(64) }]) {
    assert.equal(verifyLocatorTrust(verifier, candidate, bad, now, false).ok, false);
  }
  assert.equal(verifyLocatorTrust(verifier, candidate, locator, now, true).ok, false);
  assert.equal(verifyLocatorTrust(verifier, candidate, locator, Date.parse(vector.bundle.expires), false).ok, false);
  assert.equal(verifyLocatorTrust(null, candidate, locator, now, false).ok, false);
  assert.equal(calls, 1);
  for (const invalid of [null, '{}', JSON.stringify({ ...response, v: 2 }),
    JSON.stringify({ ...response, result: { signer_kid: '' } }),
    JSON.stringify({ ...response, result: { signer_kid: 'unknown-test-signer' } }),
    JSON.stringify({ ...response, ok: false }), JSON.stringify({ ...response, extra: 1 })]) {
    const malformed = { ...verifier, trustVerifyBundle: () => invalid };
    assert.equal(verifyLocatorTrust(malformed, candidate, locator, now, false).ok, false);
  }
  assert.equal(verifyLocatorTrust({ ...verifier, engineVersion: () => null }, candidate, locator, now, false).ok, false);
});

test('sha256 matches FIPS 180-4 test vectors and hashes UTF-8 correctly', () => {
  assert.equal(sha256Hex(''), 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
  assert.equal(sha256Hex('abc'), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  assert.equal(sha256Hex('abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq'),
    '248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1');
  assert.equal(utf8ByteLength('OwnMesh 自有组网'), utf8Encode('OwnMesh 自有组网').length);
  assert.equal(utf8ByteLength('é'), 2);
  assert.equal(utf8ByteLength('😀'), 4);
});

test('canonical JSON sorts keys, uses minimal escapes, and rejects floats', () => {
  const ok = canonicalJson({ b: 1, a: [true, null, 'x\ny', { z: 'q"', y: 2 }] });
  assert.equal(ok.ok, true);
  assert.equal(ok.value, '{"a":[true,null,"x\\ny",{"y":2,"z":"q\\""}],"b":1}');
  assert.equal(canonicalJson({ n: 1.5 }).ok, false);
  assert.equal(canonicalJson({ n: 9007199254740992 }).ok, false);
  assert.equal(canonicalJson({ s: '\u0001' }).value, '{"s":"\\u0001"}');
});

test('locator vectors: valid locators parse canonically, invalid locators never fetch', () => {
  assert.equal(vectors.locators.valid.length, 3);
  for (const c of vectors.locators.valid) {
    const parsed = parseLocator(c.locator);
    assert.equal(parsed.valid, true, `${c.id}: ${parsed.error}`);
    assert.equal(parsed.locator.s, c.expect.s, c.id);
    assert.equal(parsed.locator.b, c.expect.b, c.id);
    assert.equal(parsed.locator.f, c.expect.f, c.id);
    assert.equal(parsed.locator.bytes, c.expect.bytes, c.id);
    assert.equal(buildLocator(parsed.locator.s, parsed.locator.b, parsed.locator.f), c.locator, c.id);
    assert.equal(parsed.locator.fingerprintSummary, formatFingerprintSummary(c.expect.f));
    assert.match(parsed.locator.fingerprintSummary, /^([0-9A-F]{4}-){7}[0-9A-F]{4}$/);
  }
  for (const c of vectors.locators.invalid) {
    const parsed = parseLocator(c.locator);
    assert.equal(parsed.valid, false, `${c.id} must be rejected`);
    assert.equal(parsed.locator, null, c.id);
    assert.ok(parsed.error.length > 0, c.id);
  }
  assert.equal(parseLocator('ownmesh://join/v1?s=https%3A%2F%2Fmesh.example.test&b=3f9c2a7e5b1d4c6f8a0e2b4d6f8a1c3e&f=' + 'a'.repeat(63)).valid, false);
  assert.equal(formatFingerprintSummary('a00af0b821b17540f97ca7bbc49096e499e276a1c50b8386f9385ca3fdcbd703'),
    'A00A-F0B8-21B1-7540-F97C-A7BB-C490-96E4');
  assert.equal(isCanonicalPortalOrigin('https://mesh.example.test'), true);
  assert.equal(isCanonicalPortalOrigin('https://mesh.example.test/'), false);
  assert.equal(isCanonicalPortalOrigin('http://mesh.example.test'), false);
  assert.equal(isCanonicalPortalOrigin('http://127.0.0.1:8080'), true);
  assert.equal(extractPortalHost('https://mesh.example.test:8443'), 'mesh.example.test');
  assert.equal(extractPortalHost('http://127.0.0.1:8080'), '127.0.0.1');
});

test('bundle vectors: structural/binding/fingerprint validation matches frozen vectors', () => {
  for (const v of vectors.vectors) {
    const parsedLoc = parseLocator(v.locator);
    assert.equal(parsedLoc.valid, true, v.id);
    const nowSec = parseUtcSeconds(v.bundle.issued_at) + 60;
    const validation = validateBundle(v.canonical_signed_bundle, {
      mode: 'locator',
      locator: { s: parsedLoc.locator.s, b: parsedLoc.locator.b, f: parsedLoc.locator.f },
      nowSec,
    });
    assert.equal(validation.ok, true, `${v.id}: ${validation.reason} ${validation.errors.join(',')}`);
    assert.equal(validation.fingerprint, v.fingerprint, v.id);
    assert.equal(validation.bundle.bootstrapId, parsedLoc.locator.b, v.id);
    assert.equal(validation.bundle.deviceId, v.bundle.device.id, v.id);
    assert.equal(validation.bundle.bootstrapId, v.bundle.bootstrap_id, v.id);
    assert.equal(validation.signingInput, v.signing_input_without_signature, v.id + ' signing input is canonical');
    assert.equal(sha256Hex(validation.signingInput), v.signing_input_sha256_hex, v.id);
    assert.equal(validation.fingerprintSummary, v.fingerprint_display, v.id);
    assert.equal(validation.checks.structureOk, true);
    assert.equal(validation.checks.bindingOk, true);
    assert.equal(validation.checks.fingerprintOk, true);
    assert.equal(validation.checks.signatureFormatOk, true);
    assert.equal(canonicalJson(JSON.parse(v.canonical_signed_bundle)).value, v.canonical_signed_bundle);
    assert.ok(utf8ByteLength(v.canonical_signed_bundle) <= MAX_BUNDLE_BYTES);
    assert.equal(computeBundleFingerprint(JSON.parse(v.canonical_signed_bundle)), v.fingerprint);
    // Manual paste of the same bundle computes the same fingerprint without locator binding.
    const manual = validateBundle(v.canonical_signed_bundle, { mode: 'manual', locator: null, nowSec });
    assert.equal(manual.ok, true, v.id + ' manual');
    assert.equal(manual.fingerprint, v.fingerprint);
    assert.equal(manual.checks.bindingOk, true);
  }
});

test('bundle negative cases fail closed: binding, tamper, unknown fields, expiry, oversize', () => {
  const v = vectors.vectors[0];
  const loc = parseLocator(v.locator).locator;
  const nowSec = parseUtcSeconds(v.bundle.issued_at) + 60;
  const baseOpts = { mode: 'locator', locator: { s: loc.s, b: loc.b, f: loc.f }, nowSec };

  // Fingerprint mismatch (locator f swapped).
  const badF = { ...baseOpts.locator, f: '0'.repeat(64) };
  const fpMismatch = validateBundle(v.canonical_signed_bundle, { ...baseOpts, locator: badF });
  assert.equal(fpMismatch.ok, false);
  assert.equal(fpMismatch.reason, 'fingerprint_mismatch');
  assert.equal(fpMismatch.bundle, null);

  // bootstrap_id mismatch.
  const badB = { ...baseOpts.locator, b: '1'.repeat(32) };
  assert.equal(validateBundle(v.canonical_signed_bundle, { ...baseOpts, locator: badB }).reason, 'bootstrap_id_mismatch');

  // portal origin mismatch.
  const badS = { ...baseOpts.locator, s: 'https://other.example.test' };
  assert.equal(validateBundle(v.canonical_signed_bundle, { ...baseOpts, locator: badS }).reason, 'portal_origin_mismatch');

  // Tampered signature changes fingerprint: must fail locator binding.
  const tampered = JSON.parse(v.canonical_signed_bundle);
  tampered.signature = tampered.signature.slice(0, -2) + (tampered.signature.endsWith('AA') ? 'BB' : 'AA');
  const tamperedText = canonicalJson(tampered).value;
  assert.equal(validateBundle(tamperedText, baseOpts).reason, 'fingerprint_mismatch');
  // Manual mode accepts the structure but still reports a different fingerprint (signature check is native).
  const tamperedManual = validateBundle(tamperedText, { mode: 'manual', locator: null, nowSec });
  assert.equal(tamperedManual.ok, true);
  assert.notEqual(tamperedManual.fingerprint, v.fingerprint);

  // Unknown field.
  const extra = JSON.parse(v.canonical_signed_bundle);
  extra.role = 'admin';
  const extraResult = validateBundle(JSON.stringify(extra), { mode: 'manual', locator: null, nowSec });
  assert.equal(extraResult.ok, false);
  assert.match(extraResult.reason, /^unknown_field:role$/);

  // Unknown nested field in device.
  const extraDevice = JSON.parse(v.canonical_signed_bundle);
  extraDevice.device.extra = 'x';
  assert.equal(validateBundle(JSON.stringify(extraDevice), { mode: 'manual', locator: null, nowSec }).ok, false);

  // Unknown metadata capability type is rejected (boolean bags only).
  const badMetadata = JSON.parse(v.canonical_signed_bundle);
  badMetadata.metadata = { features: { something: 'yes' } };
  assert.equal(validateBundle(JSON.stringify(badMetadata), { mode: 'manual', locator: null, nowSec }).ok, false);

  // Expired and not-yet-valid.
  assert.equal(validateBundle(v.canonical_signed_bundle, { mode: 'manual', locator: null, nowSec: parseUtcSeconds(v.bundle.expires) + 1 }).reason, 'expired');
  assert.equal(validateBundle(v.canonical_signed_bundle, { mode: 'manual', locator: null, nowSec: parseUtcSeconds(v.bundle.issued_at) - 301 }).reason, 'not_yet_valid');

  // Oversize: > 8 KiB rejected before parsing.
  const huge = v.canonical_signed_bundle + ' '.repeat(9000);
  assert.equal(validateBundle(huge, { mode: 'manual', locator: null, nowSec }).reason, 'too_large');

  // Not JSON / array / non-object.
  assert.equal(validateBundle('not json', { mode: 'manual', locator: null, nowSec }).reason, 'invalid_json');
  assert.equal(validateBundle('[]', { mode: 'manual', locator: null, nowSec }).reason, 'not_an_object');

  // Overlay bundle without headscale_url.
  const proxyVector = vectors.vectors[1];
  const pvNow = parseUtcSeconds(proxyVector.bundle.issued_at) + 60;
  const withHeadscale = JSON.parse(proxyVector.canonical_signed_bundle);
  withHeadscale.headscale_url = 'https://hs.example.test';
  assert.equal(validateBundle(JSON.stringify(withHeadscale), { mode: 'manual', locator: null, nowSec: pvNow }).ok, false);

  // Overlay bundle with headscale_url removed.
  const noHeadscale = JSON.parse(v.canonical_signed_bundle);
  delete noHeadscale.headscale_url;
  assert.equal(validateBundle(JSON.stringify(noHeadscale), { mode: 'manual', locator: null, nowSec }).reason, 'missing_headscale_url');

  // reauth must not carry membership_key.
  const reauthWithMembership = JSON.parse(proxyVector.canonical_signed_bundle);
  reauthWithMembership.membership_key = 'om_preauth_test_key';
  assert.equal(validateBundle(JSON.stringify(reauthWithMembership), { mode: 'manual', locator: null, nowSec: pvNow }).reason, 'unexpected_membership_key');

  // All authority keys are non-signing (next/verify_only/retired): rejected.
  const noSigner = JSON.parse(v.canonical_signed_bundle);
  for (const k of noSigner.authority_keys) k.status = 'next';
  assert.equal(validateBundle(JSON.stringify(noSigner), { mode: 'manual', locator: null, nowSec }).reason, 'no_signing_authority');

  // Duplicate authority kid.
  const dupKid = JSON.parse(v.canonical_signed_bundle);
  dupKid.authority_keys.push({ ...dupKid.authority_keys[0] });
  assert.equal(validateBundle(JSON.stringify(dupKid), { mode: 'manual', locator: null, nowSec }).reason, 'invalid_authority_kid');

  // subscription_url token binding.
  const wrongSub = JSON.parse(v.canonical_signed_bundle);
  wrongSub.subscription_url = wrongSub.subscription_url.slice(0, -1) + (wrongSub.subscription_url.endsWith('A') ? 'B' : 'A');
  assert.equal(validateBundle(JSON.stringify(wrongSub), { mode: 'manual', locator: null, nowSec }).reason, 'subscription_binding_mismatch');

  // Bare signature format check.
  const badSig = JSON.parse(v.canonical_signed_bundle);
  badSig.signature = 'not-a-signature';
  assert.equal(validateBundle(JSON.stringify(badSig), { mode: 'manual', locator: null, nowSec }).reason, 'invalid_signature_format');

  // Helpers.
  assert.equal(formatFingerprintDisplay(v.fingerprint).length, 16);
  assert.equal(isValidDeviceName('studio-workstation'), true);
  assert.equal(isValidDeviceName('A'), false);
  assert.equal(isValidDeviceName('UPPER'), false);
});

test('onboarding state machine: overlay enroll two-phase flow', () => {
  let s = emptyOnboarding();
  s = reduceOnboarding(s, { type: 'locator_ok' });
  assert.equal(s.stage, 'locator_review');
  s = reduceOnboarding(s, { type: 'fetch_start' });
  assert.equal(s.stage, 'fetching');
  s = reduceOnboarding(s, { type: 'bundle_confirm', purpose: 'enroll', kind: 'client', signatureOk: true });
  assert.equal(s.stage, 'bundle_confirm');
  assert.equal(s.mode, 'enroll_overlay');
  assert.equal(s.signatureVerified, true);
  s = reduceOnboarding(s, { type: 'confirm' });
  assert.equal(s.stage, 'applying');
  s = reduceOnboarding(s, { type: 'join_profile_fetched' });
  assert.equal(s.stage, 'joining');
  s = reduceOnboarding(s, { type: 'vpn_up', phase: 'join', nowMs: 1000 });
  assert.equal(s.stage, 'polling_final');
  // Poll target exceeded -> pending activation, never a second node.
  s = reduceOnboarding(s, { type: 'poll', result: 'join', nowMs: 5000 });
  assert.equal(s.stage, 'polling_final');
  assert.equal(s.pollCount, 1);
  s = reduceOnboarding(s, { type: 'poll_tick', nowMs: 1000 + ONBOARDING_POLL_TARGET_MS });
  assert.equal(s.stage, 'pending_activation');
  s = reduceOnboarding(s, { type: 'retry_poll', nowMs: 70000 });
  assert.equal(s.stage, 'polling_final');
  assert.equal(s.pollStartedAtMs, 70000);
  s = reduceOnboarding(s, { type: 'poll', result: 'final', nowMs: 72000 });
  assert.equal(s.stage, 'switching');
  // Switching requires explicit profile_switched with egress state.
  s = reduceOnboarding(s, { type: 'vpn_restarted' });
  assert.equal(s.stage, 'switching');
  s = reduceOnboarding(s, { type: 'profile_switched', egressAvailable: true });
  assert.equal(s.stage, 'restarting_vpn');
  assert.equal(s.profiles.switched, true);
  assert.equal(s.egressAvailable, true);
  s = reduceOnboarding(s, { type: 'vpn_restarted' });
  assert.equal(s.stage, 'signing_in');
  assert.equal(s.profiles.vpnRestarts, 1);
  s = reduceOnboarding(s, { type: 'signed_in' });
  assert.equal(s.stage, 'connected');
  assert.equal(isOnboardingFinished(s.stage), true);
  assert.equal(onboardingProgressStep(s.stage), 5);
});

test('onboarding state machine: vpn_fail and retry_vpn resume same phase without resetting', () => {
  let s = emptyOnboarding();
  s = reduceOnboarding(s, { type: 'bundle_confirm', purpose: 'enroll', kind: 'client', signatureOk: true });
  s = reduceOnboarding(s, { type: 'confirm' });
  s = reduceOnboarding(s, { type: 'join_profile_fetched' });
  assert.equal(s.stage, 'joining');
  // apply_blocked is ignored while joining; vpn_fail transitions cleanly to failed.
  assert.equal(reduceOnboarding(s, { type: 'apply_blocked', errorCode: 'vpn_start_failed' }).stage, 'joining');
  s = reduceOnboarding(s, { type: 'vpn_fail', reason: 'vpn_start_failed' });
  assert.equal(s.stage, 'failed');
  assert.equal(s.errorCode, 'vpn_failed');
  assert.equal(s.retryable, true);
  // Retrying join returns to joining and keeps joinFetched=true.
  const retryJoin = reduceOnboarding(s, { type: 'retry_vpn', phase: 'join' });
  assert.equal(retryJoin.stage, 'joining');
  assert.equal(retryJoin.errorCode, '');
  assert.equal(retryJoin.profiles.joinFetched, true);
  // Retrying final transitions through switching -> restarting_vpn.
  let f = reduceOnboarding(s, { type: 'retry_vpn', phase: 'final' });
  assert.equal(f.stage, 'switching');
  f = reduceOnboarding(f, { type: 'profile_switched', egressAvailable: false });
  assert.equal(f.stage, 'restarting_vpn');
  f = reduceOnboarding(f, { type: 'vpn_fail', reason: 'vpn_stop_timeout' });
  assert.equal(f.stage, 'failed');
  assert.equal(f.errorCode, 'vpn_failed');
  assert.equal(reduceOnboarding(f, { type: 'retry_vpn', phase: 'final' }).stage, 'switching');
  // Non-vpn failures never trigger retry_vpn.
  const nonVpn = reduceOnboarding(emptyOnboarding(), { type: 'bundle_reject', reason: 'expired' });
  assert.equal(reduceOnboarding(nonVpn, { type: 'retry_vpn', phase: 'join' }).stage, 'failed');
});

test('onboarding state machine: overlay-only, proxy_only, reauth, errors, preview', () => {
  // Pending egress -> overlay_only.
  let s = emptyOnboarding();
  s = reduceOnboarding(s, { type: 'bundle_confirm', purpose: 'enroll', kind: 'target', signatureOk: true });
  s = reduceOnboarding(s, { type: 'confirm' });
  s = reduceOnboarding(s, { type: 'join_profile_fetched' });
  s = reduceOnboarding(s, { type: 'vpn_up', nowMs: 0 });
  s = reduceOnboarding(s, { type: 'poll', result: 'final' });
  s = reduceOnboarding(s, { type: 'profile_switched', egressAvailable: false });
  s = reduceOnboarding(s, { type: 'vpn_restarted' });
  s = reduceOnboarding(s, { type: 'signed_in' });
  assert.equal(s.stage, 'overlay_only');

  // proxy_only is single phase: no join, no polling.
  let p = emptyOnboarding();
  p = reduceOnboarding(p, { type: 'bundle_confirm', purpose: 'enroll', kind: 'proxy_only', signatureOk: true });
  assert.equal(p.mode, 'proxy_only');
  p = reduceOnboarding(p, { type: 'confirm' });
  assert.equal(p.stage, 'applying');
  p = reduceOnboarding(p, { type: 'join_profile_fetched' });
  assert.equal(p.stage, 'applying', 'proxy_only never enters join VPN');
  p = reduceOnboarding(p, { type: 'final_profile_fetched' });
  assert.equal(p.stage, 'switching');
  p = reduceOnboarding(p, { type: 'profile_switched', egressAvailable: true });
  p = reduceOnboarding(p, { type: 'vpn_restarted' });
  p = reduceOnboarding(p, { type: 'signed_in' });
  assert.equal(p.stage, 'connected');

  // reauth replaces the token, no join phase.
  let r = emptyOnboarding();
  r = reduceOnboarding(r, { type: 'bundle_confirm', purpose: 'reauth', kind: 'client', signatureOk: true });
  assert.equal(r.mode, 'reauth');
  r = reduceOnboarding(r, { type: 'confirm' });
  r = reduceOnboarding(r, { type: 'join_profile_fetched' });
  assert.equal(r.stage, 'applying');
  r = reduceOnboarding(r, { type: 'final_profile_fetched' });
  assert.equal(r.stage, 'switching');

  // 409 bootstrap_consumed stops and never retries.
  let c = emptyOnboarding();
  c = reduceOnboarding(c, { type: 'bundle_confirm', purpose: 'enroll', kind: 'client', signatureOk: true });
  c = reduceOnboarding(c, { type: 'confirm' });
  // The first subscription request can stop before any VPN or poll exists.
  for (const [result, code] of [['consumed', 'bootstrap_consumed'], ['disabled', 'device_disabled']]) {
    const stopped = reduceOnboarding(c, { type: 'poll', result });
    assert.equal(stopped.stage, 'stopped');
    assert.equal(stopped.errorCode, code);
    assert.equal(stopped.retryable, false);
  }
  assert.equal(reduceOnboarding(c, { type: 'poll', result: 'final' }).stage, 'applying');
  c = reduceOnboarding(c, { type: 'join_profile_fetched' });
  c = reduceOnboarding(c, { type: 'vpn_up', nowMs: 0 });
  c = reduceOnboarding(c, { type: 'poll', result: 'consumed' });
  assert.equal(c.stage, 'stopped');
  assert.equal(c.errorCode, 'bootstrap_consumed');
  assert.equal(reduceOnboarding(c, { type: 'retry_poll', nowMs: 5000 }).stage, 'stopped');
  assert.equal(reduceOnboarding(c, { type: 'poll', result: 'final' }).stage, 'stopped');

  // Uniform 404 -> disabled stop.
  let d = emptyOnboarding();
  d = reduceOnboarding(d, { type: 'bundle_confirm', purpose: 'enroll', kind: 'client', signatureOk: true });
  d = reduceOnboarding(d, { type: 'confirm' });
  d = reduceOnboarding(d, { type: 'join_profile_fetched' });
  d = reduceOnboarding(d, { type: 'vpn_up', nowMs: 0 });
  d = reduceOnboarding(d, { type: 'poll', result: 'disabled' });
  assert.equal(d.stage, 'stopped');
  assert.equal(d.errorCode, 'device_disabled');

  // Uniform lookup 404: neutral unavailable, not retryable.
  let f = reduceOnboarding(emptyOnboarding(), { type: 'locator_ok' });
  f = reduceOnboarding(f, { type: 'fetch_start' });
  f = reduceOnboarding(f, { type: 'fetch_fail', reason: 'unavailable' });
  assert.equal(f.stage, 'failed');
  assert.equal(f.errorCode, 'bundle_unavailable');
  assert.equal(f.retryable, false);

  // Transient fetch failure is retryable.
  let t = reduceOnboarding(emptyOnboarding(), { type: 'locator_ok' });
  t = reduceOnboarding(t, { type: 'fetch_start' });
  t = reduceOnboarding(t, { type: 'fetch_fail', reason: 'network' });
  assert.equal(t.errorCode, 'bundle_fetch_failed');
  assert.equal(t.retryable, true);
  t = reduceOnboarding(t, { type: 'fetch_start' });
  assert.equal(t.stage, 'fetching');

  // Missing native trust verification blocks confirmation (fail closed).
  let n = emptyOnboarding();
  n = reduceOnboarding(n, { type: 'bundle_confirm', purpose: 'enroll', kind: 'client', signatureOk: false });
  n = reduceOnboarding(n, { type: 'confirm' });
  assert.equal(n.stage, 'failed');
  assert.equal(n.errorCode, 'native_trust_missing');

  // Preview simulation advances locally through all stages.
  let pv = emptyOnboarding();
  pv = reduceOnboarding(pv, { type: 'bundle_confirm', purpose: 'enroll', kind: 'client', signatureOk: true, preview: true });
  pv = reduceOnboarding(pv, { type: 'confirm' });
  const stages = [];
  for (let i = 0; i < 8; i++) {
    pv = reduceOnboarding(pv, { type: 'preview_tick', nowMs: i * 1000 });
    stages.push(pv.stage);
  }
  assert.deepEqual(stages.slice(0, 6), ['joining', 'polling_final', 'switching', 'restarting_vpn', 'signing_in', 'connected']);
});

test('problem+json dispatch keeps step-up failures inline and expires only on 401', () => {
  const stepUpBody = JSON.stringify({ type: 'urn:ownmesh:problem:step_up_failed', code: 'step_up_failed', status: 403, title: 'Step-up failed', retryable: true });
  const failed = parseProblem(403, stepUpBody);
  assert.equal(failed.isProblemJson, true);
  assert.equal(dispatchProblem(failed, 'step_up'), 'step_up_inline_rate_limited');
  assert.equal(isSessionInvalid(failed), false);
  assert.equal(problemMessageKey(failed.code), 'errors.stepUpFailed');

  const limited = parseProblem(429, JSON.stringify({ code: 'rate_limited', status: 429, retry_after_s: 12 }), '30');
  assert.equal(limited.retryAfterS, 12);
  assert.equal(dispatchProblem(limited, 'step_up'), 'rate_limited');
  assert.equal(isSessionInvalid(limited), false);

  const expired = parseProblem(401, JSON.stringify({ code: 'session_invalid', status: 401 }));
  assert.equal(dispatchProblem(expired, 'step_up'), 'session_expired');
  assert.equal(dispatchProblem(expired, 'ordinary'), 'session_expired');
  assert.equal(isSessionInvalid(expired), true);

  const fresh = parseProblem(403, JSON.stringify({ code: 'fresh_login_required', status: 403, retryable: true }));
  assert.equal(dispatchProblem(fresh, 'ordinary'), 'step_up_required');
  assert.equal(isFreshRequired(fresh), true);

  const reset = parseProblem(409, JSON.stringify({ code: 'device_state_invalid', status: 409, recovery: 'reset-enrollment' }));
  assert.equal(dispatchProblem(reset, 'ordinary'), 'reset_enrollment');

  const lookupMiss = parseProblem(404, '');
  assert.equal(lookupMiss.code, 'not_found');
  assert.equal(dispatchProblem(lookupMiss, 'bootstrap_lookup'), 'bootstrap_unavailable');
  assert.equal(errorMessageKeyForProblem(lookupMiss, 'bootstrap_lookup'), 'errors.bundleUnavailable');
  assert.equal(dispatchProblem(lookupMiss, 'ordinary'), 'fatal');

  const quarantine = parseProblem(503, JSON.stringify({ code: 'restore_quarantined', status: 503, retryable: true }));
  assert.equal(dispatchProblem(quarantine, 'ordinary'), 'restore_quarantined');

  const gw = parseProblem(502, '<html>bad gateway</html>');
  assert.equal(gw.isProblemJson, false);
  assert.equal(gw.status, 502);
  assert.equal(gw.code, 'internal_error');
  assert.equal(problemMessageKey('bootstrap_consumed'), 'errors.bootstrapConsumed');
  assert.equal(problemMessageKey('some_future_code'), 'errors.unknown');
});

test('grants: clipboard requires control, input gating is fail-closed, clipboard limits hold', () => {
  const g = normalizeGrant('control', 'write', true);
  assert.deepEqual(g, { remote: 'control', files: 'write', clipboard: true });
  assert.equal(normalizeGrant('view', 'read', true).clipboard, false);
  assert.equal(normalizeGrant('deny', 'deny', false).remote, 'deny');
  assert.equal(effectiveClipboard(g), true);
  assert.equal(effectiveClipboard(withRemote(g, 'view')), false);
  assert.equal(withRemote(g, 'view').files, 'write');
  assert.equal(withClipboard(withRemote(g, 'view'), true).clipboard, false);
  assert.equal(withClipboard(g, true).clipboard, true);
  assert.equal(canWriteFiles(g), true);
  assert.equal(canReadFiles(normalizeGrant('deny', 'read', false)), true);
  assert.equal(grantsEqual(g, normalizeGrant('control', 'write', true)), true);
  assert.equal(grantsEqual(g, withClipboard(g, false)), false);

  const open = { foreground: true, visible: true, unlocked: true, ownsControl: true, connected: true, grant: g };
  const allowed = inputGate(open);
  assert.equal(allowed.pointer, true);
  assert.equal(allowed.key, true);
  assert.equal(allowed.clipboardSend, true);
  for (const key of ['foreground', 'visible', 'unlocked', 'ownsControl', 'connected']) {
    const ctx = { ...open, [key]: false };
    const gate = inputGate(ctx);
    assert.equal(gate.pointer, false, key);
    assert.equal(gate.key, false, key);
    assert.equal(gate.clipboardSend, false, key);
  }
  // View-only never sends input or clipboard even when it owns the surface.
  const viewOnly = inputGate({ ...open, grant: normalizeGrant('view', 'read', true) });
  assert.equal(viewOnly.view, true);
  assert.equal(viewOnly.pointer, false);
  assert.equal(viewOnly.key, false);
  assert.equal(viewOnly.clipboardSend, false);
  assert.equal(viewOnly.reason, 'view_only');
  // Control grant without clipboard flag.
  const noClip = inputGate({ ...open, grant: normalizeGrant('control', 'write', false) });
  assert.equal(noClip.pointer, true);
  assert.equal(noClip.clipboardSend, false);
  assert.equal(clipboardTransferAllowed(g, 'send', true), true);
  assert.equal(clipboardTransferAllowed(g, 'send', false), false);
  assert.equal(clipboardTransferAllowed(withClipboard(g, false), 'receive', true), false);
  // Explicit grant argument and ctx.grant must both allow input/clipboard; a
  // mismatched pair must never let a view-only grant escalate.
  const viewGrant = normalizeGrant('view', 'read', true);
  const noClipGrant = normalizeGrant('control', 'write', false);
  assert.equal(canSendPointer(g, open), true);
  assert.equal(canSendClipboard(g, open), true);
  assert.equal(canSendPointer(viewGrant, open), false, 'passed view grant must block pointer');
  assert.equal(canSendClipboard(viewGrant, open), false, 'passed view grant must block clipboard');
  assert.equal(canSendPointer(g, { ...open, grant: viewGrant }), false, 'ctx.grant view must block pointer');
  assert.equal(canSendClipboard(g, { ...open, grant: viewGrant }), false, 'ctx.grant view must block clipboard');
  assert.equal(canSendClipboard(noClipGrant, open), false);
  assert.equal(canSendClipboard(g, { ...open, grant: noClipGrant }), false);
  assert.equal(canSendPointer(g, { ...open, foreground: false }), false);
  assert.equal(canSendClipboard(g, { ...open, unlocked: false }), false);

  assert.equal(validateClipboardText('hello').ok, true);
  assert.equal(validateClipboardText('').reason, 'empty');
  assert.equal(validateClipboardText('a\u0000b').reason, 'nul_byte');
  assert.equal(validateClipboardText('a'.repeat(65536)).ok, true);
  assert.equal(validateClipboardText('a'.repeat(65537)).reason, 'too_large');
  // Multi-byte characters count by UTF-8 bytes, not code units.
  assert.equal(validateClipboardText('é'.repeat(32768)).ok, true);
  assert.equal(validateClipboardText('é'.repeat(32769)).reason, 'too_large');
});

test('devices: lifecycle actions, Fresh classification, enable reset recovery', () => {
  const base = { id: 'dev_a', name: 'studio', kind: 'client', status: 'active', managed: false, online: true, stale: false,
    lastSeenSec: null, ipv4: '', ipv6: '', addressConflict: false, isSelf: false };
  const ctx = { canManage: true, resetRecoveryOffered: false, egressActive: false };
  for (const write of ['recheck', 'rename', 'set-egress']) assert.equal(actionAuthClass(write), 'write');
  for (const fresh of ['enroll', 'disable', 'enable', 'revoke', 'reset-enrollment', 'rotate-token', 'rotate-credential', 'enroll-target', 'rotate-host-key', 'issue-certificate']) {
    assert.equal(actionAuthClass(fresh), 'fresh', fresh);
  }
  const active = availableActions({ ...base, managed: true }, ctx);
  assert.ok(active.includes('disable'));
  assert.ok(active.includes('rotate-token'));
  assert.ok(active.includes('rotate-credential'));
  assert.ok(active.includes('issue-certificate'));
  assert.ok(!active.includes('enable'));
  assert.ok(!active.includes('reset-enrollment'));
  assert.ok(!active.includes('set-egress'), 'egress pending hides set-egress');
  assert.ok(availableActions({ ...base, managed: true }, { ...ctx, egressActive: true }).includes('set-egress'));
  // Pending can enroll; disabled can enable and rotate-token, never enroll.
  const pending = availableActions({ ...base, status: 'pending' }, ctx);
  assert.deepEqual(pending, ['enroll', 'recheck', 'rename', 'revoke']);
  const disabled = availableActions({ ...base, status: 'disabled' }, ctx);
  assert.ok(disabled.includes('enable'));
  assert.ok(disabled.includes('rotate-token'));
  assert.ok(!disabled.includes('enroll'));
  assert.ok(!disabled.includes('reset-enrollment'), 'reset only offered after 409 recovery');
  const disabledReset = availableActions({ ...base, status: 'disabled' }, { ...ctx, resetRecoveryOffered: true });
  assert.equal(disabledReset[0], 'reset-enrollment');
  // proxy_only disabled never gets reset-enrollment.
  const proxyReset = availableActions({ ...base, kind: 'proxy_only', status: 'disabled' }, { ...ctx, resetRecoveryOffered: true });
  assert.ok(!proxyReset.includes('reset-enrollment'));
  // revoked is terminal.
  assert.deepEqual(availableActions({ ...base, status: 'revoked' }, ctx), []);
  // Without management capability no actions are offered.
  assert.deepEqual(availableActions({ ...base, managed: true }, { ...ctx, canManage: false }), []);

  assert.equal(enableOutcome(409, 'device_state_invalid', 'reset-enrollment'), 'reset_enrollment_required');
  assert.equal(enableOutcome(409, 'device_state_invalid', ''), 'error');
  assert.equal(enableOutcome(200, 'ok', ''), 'enabled');

  assert.equal(presenceOf({ ...base }), 'online');
  assert.equal(presenceOf({ ...base, stale: true }), 'stale');
  assert.equal(presenceOf({ ...base, online: false }), 'offline');
  assert.equal(presenceOf({ ...base, status: 'pending' }), 'pending');
  assert.equal(presenceOf({ ...base, status: 'disabled' }), 'disabled');
  assert.equal(presenceLabelKey('online'), 'devices.statusOnline');
  const counts = countDevices([
    { ...base },
    { ...base, id: 'dev_b', online: false },
    { ...base, id: 'dev_c', stale: true },
    { ...base, id: 'dev_d', status: 'pending' },
    { ...base, id: 'dev_e', status: 'disabled' },
    { ...base, id: 'dev_f', status: 'revoked' },
  ]);
  assert.deepEqual(counts, { total: 5, online: 1, stale: 1, offline: 1, pending: 1, disabled: 1 });
  assert.equal(needsTypedRevoke('studio'), true);
  assert.equal(revokeConfirmationMatches('studio', 'studio'), true);
  assert.equal(revokeConfirmationMatches('studio', 'Studio'), false);
  assert.equal(validateCreateDevice({ name: 'lab-phone', kind: 'client', platform: 'harmonyos' }), '');
  assert.equal(validateCreateDevice({ name: 'x', kind: 'client', platform: 'harmonyos' }), 'invalid_name');
  assert.equal(validateCreateDevice({ name: 'lab-phone', kind: 'infrastructure', platform: 'harmonyos' }), 'invalid_kind');
  assert.equal(validateDisplayTitle('  Studio workstation  '), true);
  assert.equal(validateDisplayTitle(''), false);
  assert.equal(validateDisplayTitle('x'.repeat(49)), false);
  assert.equal(groupOf({ ...base, isSelf: true }), 'self');
  assert.equal(groupOf({ ...base, managed: true }), 'managed');
  assert.equal(groupOf({ ...base, kind: 'infrastructure' }), 'other');
  assert.equal(groupOf(base), 'sources');
});

test('remote: canonical SetPixelFormat, allowlisted encodings, request pacing, achieved FPS, errors', () => {
  assert.equal(RFB_SET_PIXEL_FORMAT.length, 20);
  assert.deepEqual(RFB_SET_PIXEL_FORMAT, [0, 0, 0, 0, 32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0]);
  assert.equal(isCanonicalSetPixelFormat(RFB_SET_PIXEL_FORMAT), true);
  assert.equal(isCanonicalSetPixelFormat(RFB_SET_PIXEL_FORMAT.slice(0, 19)), false);
  const bigEndian = RFB_SET_PIXEL_FORMAT.slice();
  bigEndian[6] = 1;
  assert.equal(isCanonicalSetPixelFormat(bigEndian), false);

  assert.deepEqual(RFB_ALLOWED_ENCODINGS, [0, 1, 5, 7, -223, -308, -312]);
  for (const bad of [-313, 16, 15, 6, 2, 4, 8, 9, 12345, -314]) {
    assert.equal(isEncodingAllowed(bad), false, `encoding ${bad} must be rejected`);
  }
  assert.deepEqual(filterAllowedEncodings([-313, 7, 16, 0, -223, 7, 999, -308, -312, 1, 5]), [7, 0, -223, -308, -312, 1, 5]);
  assert.equal(tightCompressionControlAllowed(0x00), true);
  assert.equal(tightCompressionControlAllowed(0x40), true, 'filter type 4 allowed');
  assert.equal(tightCompressionControlAllowed(0x50), false, 'filter type 5 rejected');
  assert.equal(tightSubencodingAllowed(0x00), true);
  assert.equal(tightSubencodingAllowed(0x09), false, 'Tight JPEG subencoding rejected');
  assert.equal(tightSubencodingAllowed(0x0a), false, 'Tight PNG subencoding rejected');

  assert.deepEqual(CADENCE_RATES, { smooth: 60, balanced: 30, low: 15 });
  const cadence = new CadenceController('smooth');
  assert.equal(cadence.requestedRate(), 60);
  cadence.selectTier('balanced', 0);
  assert.equal(cadence.requestedRate(), 30);
  cadence.selectTier('low', 0);
  assert.equal(cadence.requestedRate(), 15);
  assert.equal(cadence.intervalMs(), 67);
  // Achieved FPS needs real painted frames and is separate from requested cadence.
  assert.equal(cadence.achievedFps(1000), null);
  for (let i = 0; i < 21; i++) cadence.recordFrame(i * 50);
  assert.equal(cadence.achievedFps(1000), 20);
  // Frames stop arriving -> achieved becomes unknown rather than a stale value.
  assert.equal(cadence.achievedFps(2500), null);
  assert.equal(cadence.achievedFps(5000), null);
  const snap = cadence.snapshot(1000);
  assert.equal(snap.achievedFps, 20);
  cadence.resetFrames();
  cadence.recordFrame(1020);
  assert.equal(cadence.achievedFps(1020), null, 'a new desktop cannot inherit the last session’s FPS');
  assert.equal(cadence.snapshot(2500).achievedFps, null);
  assert.equal(snap.selectedTier, 'low');
  assert.equal(snap.requestedRate, 15);
  assert.equal(snap.achievedFps, 20);

  // Auto tier switching requires hysteresis samples and min dwell time.
  const auto = new CadenceController('auto', 3, 1000);
  assert.equal(auto.resolvedTier, 'smooth');
  auto.observeLink(300, 4, 100);
  auto.observeLink(300, 4, 200);
  assert.equal(auto.resolvedTier, 'smooth', 'needs 3 consecutive samples');
  auto.observeLink(300, 4, 300);
  assert.equal(auto.resolvedTier, 'smooth', 'min dwell not reached');
  auto.observeLink(300, 4, 1200);
  assert.equal(auto.resolvedTier, 'low');
  assert.equal(auto.requestedRate(), 15);
  // Returning to a fixed tier leaves Auto mode and ignores link metrics.
  auto.observeLink(300, 9, 1500);
  assert.equal(auto.resolvedTier, 'low');
  // Selecting a fixed tier leaves auto mode.
  auto.selectTier('smooth', 1500);
  auto.observeLink(400, 9, 10000);
  assert.equal(auto.resolvedTier, 'smooth');

  assert.equal(remoteErrorSpec('password_required').i18nKey, 'remote.errPasswordRequired');
  assert.equal(remoteErrorSpec('vnc_auth_failed').clearsPassword, true);
  assert.equal(remoteErrorSpec('lease_expired').retryable, true);
  assert.equal(remoteErrorSpec('unsupported_pixel_format').i18nKey, 'remote.errUnsupportedPixelFormat');
  assert.equal(remoteErrorSpec('policy_denied').retryable, false);
  assert.equal(normalizeRemoteError('unsupported_pixel_format'), 'unsupported_pixel_format');
  assert.equal(normalizeRemoteError('vnc_auth_failed'), 'vnc_auth_failed');
  assert.equal(normalizeRemoteError('engine_not_linked'), 'engine_not_linked');
  assert.equal(normalizeRemoteError('password_required'), 'password_required');
  assert.equal(normalizeRemoteError('lease_expired'), 'lease_expired');
  assert.equal(normalizeRemoteError('something_else'), 'protocol_error');
});

test('desktop setup errors keep a specific message without triggering live-session recovery', () => {
  for (const [key, codes] of [
    ['remote.errConnectTimeout', ['handshake_timeout', 'first_frame_timeout']],
    ['remote.errConnectFailed', ['ssh_dial_failed', 'ssh_handshake_failed', 'channel_open_failed',
      'request_failed', 'ssh_client_closed', 'handshake_failed', 'io_error']],
    ['remote.errDesktopUnavailable', ['subsystem_not_allowed']],
    ['remote.sessionEnded', ['session_not_found', 'handle_stale', 'invalid_handle']],
  ]) {
    for (const raw of codes) {
      const code = normalizeRemoteError(raw);
      assert.equal(remoteErrorSpec(code).i18nKey, key, raw);
      assert.equal(remoteErrorSpec(code).clearsPassword, false, raw);
      assert.notEqual(code, 'transport_lost', raw);
    }
  }
});

test('transfers: queue concurrency, conflicts never overwrite, needs_reselect, host temp rules', () => {
  const q = new TransferQueue();
  assert.equal(isHostInternalName('.ownmesh-part-abc'), true);
  assert.equal(isHostInternalName('.ownmesh-trash-1'), true);
  assert.equal(validateDisplayFileName('.ownmesh-part-x'), 'host_internal_name');
  assert.equal(validateDisplayFileName('a/b'), 'path_separator');
  assert.equal(validateDisplayFileName('a:b'), 'illegal_character');
  assert.equal(validateDisplayFileName('report.pdf'), '');

  const up1 = q.add({ displayName: 'report.pdf', direction: 'upload', bytesTotal: 1000 });
  assert.equal(up1.ok, true);
  assert.equal(up1.item.state, 'transferring');
  assert.equal(up1.item.transferId, '', 'client never supplies transfer_id');
  const up2 = q.add({ displayName: 'notes.txt', direction: 'upload', bytesTotal: 100 });
  assert.equal(up2.item.state, 'queued', 'only one active upload');
  const down1 = q.add({ displayName: 'photo.png', direction: 'download', bytesTotal: 500 });
  assert.equal(down1.item.state, 'transferring', 'downloads run concurrently with uploads');
  assert.equal(q.add({ displayName: '.ownmesh-part-1', direction: 'upload', bytesTotal: 1 }).ok, false);
  assert.equal(q.add({ displayName: 'bad/name', direction: 'upload', bytesTotal: 1 }).ok, false);
  assert.equal(q.add({ displayName: 'x.bin', direction: 'upload', bytesTotal: -1 }).ok, false);

  // Host-assigned opaque transfer id.
  assert.equal(q.attachTransferId(up1.item.id, '.ownmesh-part-x'), false);
  assert.equal(q.attachTransferId(up1.item.id, 'tr_host_7f3a'), true);
  assert.equal(q.progress(up1.item.id, 500), true);
  assert.equal(q.progress(up1.item.id, 400), false, 'percent never moves backward');
  assert.equal(percentOf(q.snapshot().find((i) => i.id === up1.item.id)), 50);
  assert.equal(q.progress(up1.item.id, 1000), true);
  assert.equal(q.snapshot().find((i) => i.id === up1.item.id).state, 'verifying');
  assert.equal(q.complete(up1.item.id), true);
  // Next queued upload starts automatically.
  assert.equal(q.snapshot().find((i) => i.id === up2.item.id).state, 'transferring');

  // Conflict: never overwrite; rename validates; skip cancels; cancel aborts upload temp.
  const q2 = new TransferQueue();
  const a = q2.add({ displayName: 'doc.pdf', direction: 'upload', bytesTotal: 100 }).item;
  q2.attachTransferId(a.id, 'tr_host_1');
  q2.progress(a.id, 100);
  assert.equal(q2.markConflict(a.id, 'doc.pdf'), true);
  let conflictItem = q2.snapshot().find((i) => i.id === a.id);
  assert.equal(conflictItem.conflict, 'pending');
  assert.equal(conflictItem.state, 'paused');
  assert.equal(q2.resume(a.id).ok, false, 'cannot resume while conflict is pending');
  assert.equal(q2.resolveConflict(a.id, 'rename', 'doc.pdf').ok, false, 'name unchanged rejected');
  assert.equal(q2.resolveConflict(a.id, 'rename', 'doc (2).pdf').ok, true);
  conflictItem = q2.snapshot().find((i) => i.id === a.id);
  assert.equal(conflictItem.displayName, 'doc (2).pdf');
  assert.equal(conflictItem.conflict, 'none');
  assert.equal(conflictItem.state, 'transferring');
  q2.markConflict(a.id, 'doc (2).pdf');
  assert.equal(q2.resolveConflict(a.id, 'skip', '').reason, 'skipped');
  assert.equal(q2.snapshot().find((i) => i.id === a.id).state, 'canceled');
  const b = q2.add({ displayName: 'big.bin', direction: 'upload', bytesTotal: 1000 }).item;
  q2.attachTransferId(b.id, 'tr_host_2');
  q2.progress(b.id, 300);
  const cancelled = q2.cancel(b.id);
  assert.equal(cancelled.ok, true);
  assert.equal(cancelled.abortTransferId, 'tr_host_2', 'upload cancel returns opaque host transfer id for abort');
  assert.equal(q2.remove(b.id), true);

  // needs_reselect and reselect outcomes.
  const q3 = new TransferQueue();
  const r = q3.add({ displayName: 'archive.zip', direction: 'upload', bytesTotal: 400 }).item;
  q3.attachTransferId(r.id, 'tr_host_9');
  q3.progress(r.id, 100);
  assert.equal(q3.markNeedsReselect(r.id, 'root_permission_missing'), true);
  assert.equal(q3.snapshot().find((i) => i.id === r.id).state, 'needs_reselect');
  assert.equal(q3.reselect(r.id, false, true), 'still_blocked');
  assert.equal(q3.reselect(r.id, true, true), 'resumed');
  const resumed = q3.snapshot().find((i) => i.id === r.id);
  assert.equal(resumed.state, 'transferring');
  assert.equal(resumed.resumedFromPercent, 25);
  q3.markNeedsReselect(resumed.id, 'file_missing');
  assert.equal(q3.reselect(resumed.id, true, false), 'restarted');
  const restarted = q3.snapshot().find((i) => i.id === r.id);
  assert.equal(restarted.bytesDone, 0);
  assert.equal(restarted.transferId, '', 'mismatched reselect never reuses host transfer id');
  assert.equal(restarted.restartedFromZero, true);

  // Pause / resume / retry / pauseAll.
  const q4 = new TransferQueue();
  const x = q4.add({ displayName: 'a.txt', direction: 'download', bytesTotal: 200 }).item;
  q4.progress(x.id, 50);
  assert.equal(q4.pause(x.id), true);
  assert.equal(q4.snapshot()[0].state, 'paused');
  assert.equal(q4.fail(x.id, 'io'), false, 'paused item cannot fail');
  assert.equal(q4.resume(x.id).ok, true);
  assert.equal(q4.snapshot()[0].state, 'transferring');
  assert.equal(q4.fail(x.id, 'io_error'), true);
  assert.equal(q4.retry(x.id), true);
  assert.equal(q4.snapshot()[0].bytesDone, 0);
  assert.equal(q4.pauseAll(), 1);
  assert.equal(q4.resumeAll(), 1);
  assert.equal(q4.setRateLimit(256), true);
  assert.equal(q4.setRateLimit(300), false);
  assert.equal(q4.setRateLimit(null), true);
  assert.deepEqual(RATE_LIMIT_OPTIONS_KIB, [256, 1024, 4096, 10240]);

  // Queue bound 32 open items.
  const q5 = new TransferQueue();
  for (let i = 0; i < MAX_QUEUE_DEPTH; i++) {
    assert.equal(q5.add({ displayName: `f${i}.bin`, direction: 'download', bytesTotal: 10 }).ok, true);
  }
  const overflow = q5.add({ displayName: 'overflow.bin', direction: 'download', bytesTotal: 10 });
  assert.equal(overflow.ok, false);
  assert.equal(overflow.reason, 'queue_full');
});

test('polling: intervals, freshness, backoff with cap, Retry-After, one in-flight per key', () => {
  assert.equal(LIVE_INTERVAL_MS, 5000);
  assert.equal(LIVE_STALE_AFTER_MS, 10000);
  assert.equal(INVENTORY_INTERVAL_MS, 15000);
  assert.equal(INVENTORY_STALE_AFTER_MS, 45000);
  assert.equal(isSnapshotStale(0, 1000, 10000), true);
  assert.equal(isSnapshotStale(1000, 10999, 10000), false);
  assert.equal(isSnapshotStale(1000, 11001, 10000), true);

  assert.equal(nextBackoffDelay(1, { baseMs: 1000, random: 0.5 }), 1000);
  assert.equal(nextBackoffDelay(2, { baseMs: 1000, random: 0.5 }), 2000);
  assert.equal(nextBackoffDelay(3, { baseMs: 1000, random: 0.5 }), 4000);
  assert.equal(nextBackoffDelay(10, { baseMs: 1000, random: 0.5 }), BACKOFF_CAP_MS);
  const low = nextBackoffDelay(1, { baseMs: 1000, random: 0, jitterRatio: 0.2 });
  const high = nextBackoffDelay(1, { baseMs: 1000, random: 1, jitterRatio: 0.2 });
  assert.equal(low, 800);
  assert.equal(high, 1200);
  assert.ok(nextBackoffDelay(12, { baseMs: 1000, random: 1, jitterRatio: 0.2 }) <= BACKOFF_CAP_MS);
  assert.equal(honorRetryAfter(1000, 5), 5000);
  assert.equal(honorRetryAfter(8000, 5), 8000);
  assert.equal(honorRetryAfter(1000, null), 1000);
  assert.ok(finalPollDelay(0, 0.5) <= 1000);
  assert.ok(finalPollDelay(10, 0.5) <= 4000);
  assert.ok(finalPollDelay(10, 1) <= 4000);
  assert.equal(clampSubscriptionRefreshMs(1000), 900000);
  assert.equal(clampSubscriptionRefreshMs(999999999), 86400000);
  assert.equal(clampSubscriptionRefreshMs(3600000), 3600000);

  const pc = new PollingCoordinator();
  pc.register({ key: 'live', intervalMs: 5000, staleAfterMs: 10000, baseBackoffMs: 1000, scope: 'foreground' });
  pc.register({ key: 'inventory', intervalMs: 15000, staleAfterMs: 45000, baseBackoffMs: 1000, scope: 'foreground' });
  pc.register({ key: 'remote_frames', intervalMs: 16, staleAfterMs: 1000, baseBackoffMs: 100, scope: 'remote' });
  assert.deepEqual(pc.dueKeys(0, 'foreground').sort(), ['inventory', 'live'], 'only due keys in the active scope');
  assert.deepEqual(pc.dueKeys(0, 'foreground'), [], 'no duplicate in-flight requests per key');
  pc.finish('live', false, 100, 7, 0.5);
  assert.equal(pc.view('live', 100).nextDueAt, 7100);
  pc.finish('inventory', true, 100, null, 0.5);
  assert.equal(pc.view('inventory', 100).nextDueAt, 15100);
  assert.deepEqual(pc.dueKeys(7100, 'foreground'), ['live']);
  pc.finish('live', true, 7100, null, 0.5);
  assert.equal(pc.view('live', 10000).stale, false);
  assert.equal(pc.view('live', 17101).stale, true);
  pc.pauseAll();
  assert.deepEqual(pc.dueKeys(999999, 'foreground'), [], 'background pauses all tasks');
  pc.resumeAll(20000);
  assert.deepEqual(pc.dueKeys(20000, 'foreground').sort(), ['inventory', 'live']);
  pc.begin('inventory');
  pc.finishNotModified('inventory', 20000);
  assert.equal(pc.view('inventory', 20000).nextDueAt, 35000);
  pc.cancel('remote_frames');
  assert.equal(pc.view('remote_frames', 0), null);
  assert.equal(pc.begin('inventory'), true);
  assert.equal(pc.begin('inventory'), false, 'one in-flight request per key');
});

test('formatters keep missing values explicit and format byte sizes', () => {
  assert.equal(formatBytes(null), '—');
  assert.equal(formatBytes(-1), '—');
  assert.equal(formatBytes(0), '0 B');
  assert.equal(formatBytes(1023), '1023 B');
  assert.equal(formatBytes(1024), '1.00 KiB');
  assert.equal(formatBytes(1536), '1.50 KiB');
  assert.equal(formatBytes(10 * 1024 * 1024), '10.0 MiB');
  assert.equal(formatBytes(1024 * 1024 * 1024), '1.00 GiB');
  assert.equal(formatRate(null), '—');
  assert.equal(formatRate(2048), '2.00 KiB/s');
  assert.equal(formatPercentBytes(50, 200), '25%');
  assert.equal(formatPercentBytes(0, 0), '—');
  assert.equal(formatDuration(59000), '59 s');
  assert.equal(formatDuration(61000), '1 min 1 s');
  assert.equal(formatDuration(3661000), '1 h 1 min');
  assert.equal(formatUtcTimestamp(0), '—');
  assert.equal(formatUtcTimestamp(Date.UTC(2026, 0, 1, 0, 15, 0)), '2026-01-01 00:15 UTC');
  assert.equal(truncateMiddle('abcdefghijklmnopqrstuvwxyz', 10), 'abcde…wxyz');
  assert.equal(truncateMiddle('short', 10), 'short');
});
