// SPDX-License-Identifier: GPL-3.0-or-later
// Bootstrap verification is independent of the full remote engine and VPN.
import type { BundleValidation, LocatorBinding } from './bundleRules';
import { validateBundle } from './bundleRules';

export interface BootstrapVerifier {
  engineVersion(): string | null;
  trustVerifyBundle(raw: string, locatorFingerprint: string, nowMs: number): string | null;
}

export interface LocatorVerdict {
  ok: boolean;
  code: string;
  signerKid: string;
  preview: boolean;
}

function reject(code: string): LocatorVerdict {
  return { ok: false, code, signerKid: '', preview: false };
}

export function verifyLocatorTrust(
  verifier: BootstrapVerifier | null,
  candidate: BundleValidation,
  locator: LocatorBinding | null,
  nowMs: number,
  existingTrust: boolean,
): LocatorVerdict {
  if (verifier === null) return reject('native_not_linked');
  // This verifier cannot authorize replacing an existing authority history,
  // resurrecting retired keys or clearing inventory high-water marks.
  if (existingTrust) return reject('trust_replacement_blocked');
  if (!locator) return reject('independent_fingerprint_required');
  if (!candidate.ok || !candidate.bundle || !Number.isSafeInteger(nowMs) || nowMs <= 0 ||
      locator.s !== candidate.bundle.portalOrigin || locator.b !== candidate.bundle.bootstrapId ||
      locator.f !== candidate.fingerprint || !/^[0-9a-f]{64}$/.test(locator.f)) {
    return reject('bootstrap_invalid');
  }
  try {
    // Re-evaluate expiry and binding after the confirmation screen. Never
    // substitute a digest computed from the response for the locator's f.
    const checked = validateBundle(candidate.rawJson, {
      mode: 'locator', locator, nowSec: Math.floor(nowMs / 1000),
    });
    if (!checked.ok || !checked.bundle || checked.bundle.deviceId !== candidate.bundle.deviceId ||
        checked.bundle.instanceId !== candidate.bundle.instanceId) return reject('bootstrap_invalid');
    if (verifier.engineVersion() !== 'ownmesh-remote-go/1') return reject('native_not_linked');
    const response = verifier.trustVerifyBundle(candidate.rawJson, locator.f, nowMs);
    if (typeof response !== 'string' || response.length > 512) return reject('bootstrap_invalid');
    // The C ABI emits sorted compact JSON. Reject duplicate keys, missing
    // signer IDs, alternate versions and additional success fields.
    const match = /^\{"code":"","ok":true,"result":\{"signer_kid":"([a-z0-9_-]{1,32})"\},"v":1\}$/.exec(response);
    if (!match) return reject('bootstrap_invalid');
    const signerKid = match[1];
    for (const key of checked.bundle.authorityKeys) {
      if (key.kid === signerKid && (key.status === 'active' || key.status === 'retiring')) {
        return { ok: true, code: 'ok', signerKid, preview: false };
      }
    }
    return reject('signer_not_eligible');
  } catch {
    return reject('bootstrap_invalid');
  }
}
