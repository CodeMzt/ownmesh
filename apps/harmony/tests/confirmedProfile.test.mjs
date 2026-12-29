// SPDX-License-Identifier: GPL-3.0-or-later
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { stripTypeScriptTypes } from 'node:module';
import { prepareMobileProfile } from '../entry/src/main/ets/core/mobileProfile.ts';
import { sha256Hex, utf8ByteLength } from '../entry/src/main/ets/core/sha256.ts';

// Run the production store and validator with an in-memory Asset boundary.
const read = name => readFileSync(new URL(name, import.meta.url), 'utf8');
const services = ['Json', 'ConfirmedProfile', 'StoredTrust'].map(name =>
  read('../entry/src/main/ets/services/' + name + '.ets').replace(/^import .*;$/gm, '').replaceAll('export ', ''));
const { StoredTrust, SUBSCRIPTION_TOKEN_ALIAS, PROFILE_HEAD } = new Function('utf8ByteLength', 'sha256Hex', 'prepareMobileProfile',
  stripTypeScriptTypes(services.join('\n')) + '\nreturn { StoredTrust, SUBSCRIPTION_TOKEN_ALIAS, PROFILE_HEAD }')(
  utf8ByteLength, sha256Hex, prepareMobileProfile);
// Reuse the synthetic dual-stack and exit fixtures without running unrelated tests.
const fixture = read('./mobileProfile.test.mjs');
const { candidate, bundle } = new Function(fixture.slice(fixture.indexOf('const id ='), fixture.indexOf('function prepare(')) +
  '\nreturn { candidate, bundle }')();
const token = 'A'.repeat(43);
const trust = {
  schema: 1, instanceId: bundle.instance_id, origin: bundle.origin, portalOrigin: 'https://portal.example.test',
  internalOrigin: bundle.internal_origin, headscaleUrl: bundle.headscale_url,
  subscriptionUrl: 'https://portal.example.test/sub/' + token, deviceId: bundle.device.id, deviceName: 'fixture',
  deviceKind: bundle.device.kind, authorityKeys: [], hostPolicyKeys: [], passwordTicketKeys: [],
  verifiedAtMs: 10, dnsRules: bundle.dns_rules,
};
const confirmed = (exit = false, checkedAtMs = 20) => ({
  rawJson: JSON.stringify(candidate('final', exit)), etag: '"' + 'C'.repeat(43) + '"', checkedAtMs,
});

async function setup() {
  const data = new Map();
  const assets = {
    async putSecret(key, value) {
      assert.ok(Buffer.byteLength(value) <= 1024);
      data.set(key, value);
      return true;
    },
    async getSecret(key) { return data.get(key) ?? null; },
    async removeSecret(key) { data.delete(key); return true; },
  };
  const store = new StoredTrust(assets);
  assert.ok(await store.saveTrustState(trust, token));
  return { store, assets, data };
}

test('a cold read restores confirmed overlay and exit profiles with the currently unlocked pairing only', async () => {
  const { store, assets, data } = await setup();
  for (const exit of [false, true]) {
    const saved = confirmed(exit);
    assert.ok(await store.saveConfirmedProfile(trust, saved));
    const cold = new StoredTrust(assets);
    assert.deepEqual(await cold.loadConfirmedProfile(await cold.loadTrustState()), saved);
    for (const change of [{ instanceId: 'other' }, { deviceId: 'other' }, { verifiedAtMs: 999 },
      { subscriptionUrl: trust.portalOrigin + '/sub/' + 'B'.repeat(43) }, { dnsRules: [] }]) {
      assert.equal(await cold.loadConfirmedProfile({ ...trust, ...change }), null);
    }
    data.set(SUBSCRIPTION_TOKEN_ALIAS, 'B'.repeat(43));
    assert.equal(await cold.loadConfirmedProfile(trust), null);
    assert.equal(await cold.saveConfirmedProfile(trust, saved), false);
    data.set(SUBSCRIPTION_TOKEN_ALIAS, token);
  }
  const locked = new StoredTrust({ ...assets, getSecret: async () => null });
  assert.equal(await locked.loadConfirmedProfile(trust), null);
  assert.equal(await locked.saveConfirmedProfile(trust, confirmed()), false);
});

test('only a valid final profile is committed and interrupted chunk or pointer writes keep its predecessor', async () => {
  const { store, assets, data } = await setup();
  const current = confirmed();
  assert.ok(await store.saveConfirmedProfile(trust, current));
  for (const change of [{ rawJson: JSON.stringify(candidate('join')) }, { rawJson: current.rawJson + ' '.repeat(8192) },
    { rawJson: current.rawJson.replace('dev_test', 'other') }, { etag: '"bad"\r\n' }, { checkedAtMs: 19 }]) {
    assert.equal(await store.saveConfirmedProfile(trust, { ...current, ...change }), false);
  }
  const put = assets.putSecret;
  for (const bad of [PROFILE_HEAD + 'b1', PROFILE_HEAD]) {
    assets.putSecret = async (key, value) => key !== bad && put(key, value);
    assert.equal(await store.saveConfirmedProfile(trust, confirmed(true, 21)), false);
    assert.deepEqual(await new StoredTrust(assets).loadConfirmedProfile(trust), current);
  }
  data.set(PROFILE_HEAD + 'a1', 'corrupt');
  assert.equal(await store.loadConfirmedProfile(trust), null);
});

test('clear and re-pair invalidate prior profiles even when a confirmation was in flight', async t => {
  t.mock.timers.enable({ apis: ['Date'], now: 30 });
  const { store, data } = await setup();
  const saving = store.saveConfirmedProfile(trust, confirmed(true));
  const purging = store.clearConfirmedProfile();
  assert.ok(await saving);
  assert.ok(await purging);
  assert.equal(await store.loadConfirmedProfile(trust), null);
  assert.equal(await store.saveConfirmedProfile(trust, confirmed()), false);
  t.mock.timers.tick(10);
  assert.ok(await store.saveConfirmedProfile(trust, confirmed(false, 35)));
  const renewed = { ...trust, verifiedAtMs: 36 };
  assert.ok(await store.saveTrustState(renewed, token));
  assert.equal(await store.loadConfirmedProfile(renewed), null);
  assert.equal(await store.saveConfirmedProfile(trust, confirmed(false, 40)), false);
  assert.ok(await store.saveConfirmedProfile(renewed, confirmed(true, 40)));
  assert.ok(await store.clear());
  assert.equal(await store.saveConfirmedProfile(renewed, confirmed(true, 40)), false);
  assert.equal(await store.loadConfirmedProfile(renewed), null);
  assert.equal(data.size, 0);
});
