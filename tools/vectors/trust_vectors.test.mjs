// SPDX-License-Identifier: GPL-3.0-or-later
// Node test entry for the TypeScript exact-byte trust vector runner.
import test from 'node:test';
import assert from 'node:assert/strict';

import {
  verifyAllTrustVectors,
  verifyBootstrapVectors,
  verifyDesktopPasswordVectors,
  verifyHostPolicyVectors,
  verifyInventoryHistory,
  verifyInventoryVectors,
  verifyTargetCertificateVectors,
} from './trust_vectors.ts';

test('inventory exact bytes, authority invalidation/revocation, dual-sign and catch-up vectors', () => {
  const result = verifyInventoryVectors();
  assert.equal(result.vectors, 13);
  assert.equal(result.accepted, 6);
  assert.equal(result.rejected, 7);
  assert.ok(result.checks > 100);
});

test('inventory history chain, rejects rollback and continues after rejection', () => {
  const result = verifyInventoryHistory();
  assert.equal(result.steps, 9);
  assert.ok(result.checks > 80);
});

test('host-policy exact bytes, pinned signers, unpinned witnesses and key learning', () => {
  const result = verifyHostPolicyVectors();
  assert.equal(result.vectors, 8);
  assert.ok(result.checks > 80);
});

test('desktop-password ticket exact bytes, multi-sign, duplicate/witness/expiry rules', () => {
  const result = verifyDesktopPasswordVectors();
  assert.equal(result.vectors, 5);
  assert.ok(result.checks > 60);
});

test('target-certificate exact bytes and signing-key purpose vectors', () => {
  const result = verifyTargetCertificateVectors();
  assert.equal(result.vectors, 2);
  assert.ok(result.checks > 30);
});

test('bootstrap bundle/signature/fingerprint/locator vectors', () => {
  const result = verifyBootstrapVectors();
  assert.equal(result.bundles, 2);
  assert.equal(result.locators, 25);
  assert.ok(result.checks > 100);
});

test('full TypeScript trust-vector entry executes every family with real crypto', (t) => {
  const summary = verifyAllTrustVectors();
  assert.ok(summary.checks > 500, `checks=${summary.checks}`);
  assert.equal(summary.families.inventory.vectors, 13);
  assert.equal(summary.families.inventory_history.steps, 9);
  assert.equal(summary.families.host_policy.vectors, 8);
  assert.equal(summary.families.desktop_password.vectors, 5);
  assert.equal(summary.families.target_certificate.vectors, 2);
  assert.equal(summary.families.bootstrap.bundles, 2);
  assert.equal(summary.families.bootstrap.locators, 25);
  t.diagnostic(JSON.stringify({
    checks: summary.checks,
    families: Object.fromEntries(Object.entries(summary.families).map(([name, data]) => [
      name,
      {
        ...(data.vectors !== undefined ? { vectors: data.vectors } : {}),
        ...(data.steps !== undefined ? { steps: data.steps } : {}),
        ...(data.bundles !== undefined ? { bundles: data.bundles } : {}),
        ...(data.locators !== undefined ? { locators: data.locators } : {}),
        checks: data.checks,
      },
    ])),
  }, null, 2));
});
