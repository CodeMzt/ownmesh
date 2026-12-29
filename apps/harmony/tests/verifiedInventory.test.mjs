// SPDX-License-Identifier: GPL-3.0-or-later
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  INV_STATE_FILE_MAX_BYTES, buildSeedGoTrustStateJson, invalidateInventoryChecks,
  parseUtcTimestampMs, verifyInventoryWithDeps,
} from '../entry/src/main/ets/services/verifiedInventoryCore.ts';

const vectors = JSON.parse(readFileSync(new URL('../../../contracts/protocol/vectors/inventory.json', import.meta.url))).vectors;
const first = vectors.find(v => v.id === 'initial_issuance');
const refresh = vectors.find(v => v.id === 'expiry_only_refresh');
const paired = {
  schema: 1, instanceId: 'prod-inst/01', deviceId: 'dev_phone_a',
  authorityKeys: first.trust_state.keys.map(k => ({
    kid: k.kid, purpose: k.purpose, publicKey: k.public_key,
    notBefore: k.not_before, notAfter: k.not_after, status: k.status,
  })),
};

function disk(t) {
  const dir = mkdtempSync(join(tmpdir(), 'ownmesh-inv-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const file = join(dir, 'state.json');
  return {
    file, writes: 0,
    read() {
      try { return { status: 'ok', text: readFileSync(file, 'utf8') }; }
      catch (err) { return { status: err.code === 'ENOENT' ? 'missing' : 'error', text: '' }; }
    },
    writeAtomic(content) {
      writeFileSync(file + '.tmp', content, { flush: true });
      renameSync(file + '.tmp', file);
      this.writes++;
      return true;
    },
  };
}

function payload(vector = first) {
  const p = vector.envelope.payload;
  return {
    state: {
      subject_device_id: paired.deviceId, keys: p.authority_keys, content_digest: vector.content_digest,
      highest_revision: p.revision, highest_sequence: p.sequence, last_payload_sha256: 'b'.repeat(64),
    },
    targets: p.targets, revision: p.revision, sequence: p.sequence, expires_at: p.expires,
  };
}

const ok = value => ({ ok: true, code: 'ok', payload: JSON.stringify(value) });
function verify(io, { vector = first, trust = paired, now = Date.parse(vector.envelope.payload.issued_at) + 1000,
  value = payload(vector), native = async () => ok(value) } = {}) {
  return verifyInventoryWithDeps(JSON.stringify(vector.envelope), trust, native, io, now);
}

test('seed retains only eligible keys and UTC parsing rejects normalized or noncanonical dates', () => {
  const retired = { ...paired.authorityKeys[0], status: 'retired' };
  const seed = JSON.parse(buildSeedGoTrustStateJson({ ...paired, authorityKeys: [...paired.authorityKeys, retired] }));
  assert.deepEqual(seed, { subject_device_id: paired.deviceId, content_digest: null,
    highest_revision: 0, highest_sequence: 0, keys: first.trust_state.keys });
  for (const bad of ['2026-04-31T00:00:00Z', '2026-01-01T00:00:00.000Z', 'invalid']) {
    assert.equal(parseUtcTimestampMs(bad), -1);
  }
});

test('queued checks use the preceding commit, skip exact replay, and persist a refresh', async t => {
  const io = disk(t);
  const seen = [];
  const value = { ...payload(), targets: [] };
  const native = async (_, state) => { seen.push(JSON.parse(state).highest_sequence); return ok(value); };
  const [initial, replay] = await Promise.all([verify(io, { native }), verify(io, { native })]);
  assert.deepEqual(seen, [0, 42]);
  assert.deepEqual(initial, { targets: [], revision: 128, sequence: 42, expiresAtMs: Date.parse(value.expires_at) });
  assert.deepEqual(replay, initial);
  assert.deepEqual(JSON.parse(io.read().text), { instanceId: paired.instanceId, deviceId: paired.deviceId, state: value.state });
  assert.equal(io.writes, 1);
  assert.equal((await verify(io, { vector: refresh })).sequence, 43);
  assert.equal(io.writes, 2);
});

test('only ENOENT allows seeding, corrupt or differently bound state never reaches Go', async t => {
  const io = disk(t);
  const saved = { instanceId: paired.instanceId, deviceId: paired.deviceId, state: payload().state };
  let calls = 0;
  const native = async () => { calls++; return ok(payload()); };
  for (const text of ['', '{', 'x'.repeat(INV_STATE_FILE_MAX_BYTES + 1), JSON.stringify({ ...saved, instanceId: 'other' }),
    JSON.stringify({ ...saved, deviceId: 'other' }), JSON.stringify({ ...saved, state: { ...saved.state, highest_sequence: 0 } }),
    JSON.stringify({ ...saved, state: { ...saved.state, subject_device_id: 'other' } })]) {
    writeFileSync(io.file, text);
    assert.equal(await verify(io, { native }), null);
  }
  io.read = () => ({ status: 'error', text: '' });
  assert.equal(await verify(io, { native }), null);
  assert.equal(calls, 0);
});

test('rollback, expiry, malformed replies and storage failures cannot replace accepted state', async t => {
  const io = disk(t);
  assert.ok(await verify(io));
  const original = io.read().text;
  const p = payload();
  for (const value of [
    { ...p, sequence: 41, state: { ...p.state, highest_sequence: 41 } },
    { ...p, state: { ...p.state, last_payload_sha256: 'c'.repeat(64) } },
    { ...p, state: { ...p.state, subject_device_id: 'dev_phone_b' } },
    { ...p, targets: [{ ...p.targets[0], grant: null }] }, { ...p, expires_at: 'invalid' },
  ]) assert.equal(await verify(io, { value }), null);
  assert.equal(await verify(io, { now: Date.parse(p.expires_at) }), null);
  assert.equal(await verify(io, { native: async () => ({ ...ok(p), ok: false }) }), null);
  assert.equal(await verify(io, { native: async () => { throw new Error('bridge'); } }), null);
  io.writeAtomic = () => false;
  assert.equal(await verify(io, { vector: refresh }), null);
  assert.equal(io.read().text, original);
});

test('forgetting a network invalidates both active and queued checks before a fresh pairing', { timeout: 3000 }, async t => {
  const io = disk(t);
  const started = Promise.withResolvers();
  const response = Promise.withResolvers();
  const active = verify(io, { native: () => { started.resolve(); return response.promise; } });
  await started.promise;
  let calls = 0;
  const queued = verify(io, { native: async () => { calls++; return ok(payload()); } });
  invalidateInventoryChecks();
  rmSync(io.file, { force: true });
  const fresh = await verify(io, { trust: { ...paired, instanceId: 'new' } });
  assert.equal(fresh.targets.length, 1);
  response.resolve(ok(payload()));
  assert.deepEqual(await Promise.all([active, queued]), [null, null]);
  assert.equal(calls, 0);
  assert.equal(io.writes, 1);
  assert.equal(JSON.parse(io.read().text).instanceId, 'new');
});
