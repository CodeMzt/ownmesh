// SPDX-License-Identifier: GPL-3.0-or-later
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createSign, generateKeyPairSync, verify } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { CATALOG_EN, CATALOG_ZH } from '../entry/src/main/ets/i18n/catalog.ts';
import {
  PAIRING_KEY_ALIAS,
  SSH_KEY_ALIAS,
  base64UrlEncode,
  buildPairingMessage,
  derSignatureToRawP1363,
  encodeRawP1363Signature,
  parseP256PublicKeyPointB64Url,
  pairingPointDigest,
  sanitizePairingLabel,
  verifyPairingChallenge,
} from '../entry/src/main/ets/core/pairing.ts';

const here = dirname(fileURLToPath(import.meta.url));
const appRoot = resolve(here, '..');
const read = (p) => readFileSync(join(appRoot, p), 'utf8');

test('HUKS aliases are distinct and base64url is unpadded', () => {
  assert.notEqual(PAIRING_KEY_ALIAS, SSH_KEY_ALIAS);
  assert.equal(base64UrlEncode(new Uint8Array([0xfb, 0xff, 0xfe])), '-__-');
  assert.equal(base64UrlEncode(new Uint8Array([0x04])), 'BA');
});

test('SPKI DER P-256 public key and DER->raw P1363 signature round-trip with node:crypto', () => {
  const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const spki = new Uint8Array(publicKey.export({ type: 'spki', format: 'der' }));
  assert.equal(spki.length, 91);
  const pointB64 = parseP256PublicKeyPointB64Url(spki);
  assert.match(pointB64, /^[A-Za-z0-9_-]{87}$/);
  assert.equal(pointB64, parseP256PublicKeyPointB64Url(spki.subarray(26, 91)));
  const digest = createHash('sha256').update(spki.subarray(26)).digest('hex');
  assert.equal(pairingPointDigest(spki), digest);
  assert.equal(pairingPointDigest(spki.subarray(26)), digest);
  assert.equal(pairingPointDigest(spki.subarray(27)), null);
  assert.equal(parseP256PublicKeyPointB64Url(spki.subarray(0, 90)), null);
  const badCurve = new Uint8Array(spki);
  badCurve[20] ^= 1;
  assert.equal(parseP256PublicKeyPointB64Url(badCurve), null);
  assert.equal(pairingPointDigest(badCurve), null);

  const origin = 'https://admin.example.test';
  const deviceId = 'dev_tablet_1';
  const nonce = 'A'.repeat(43);
  const sshPoint = 'B'.repeat(87);
  const message = buildPairingMessage(origin, 'register', deviceId, nonce, sshPoint);
  assert.equal(message, `OwnMesh v1\n${origin}\nregister\n${deviceId}\n${nonce}\nssh-p256:${sshPoint}`);

  const signer = createSign('SHA256');
  signer.update(Buffer.from(message, 'ascii'));
  const der = new Uint8Array(signer.sign(privateKey));
  const raw = derSignatureToRawP1363(der);
  assert.equal(raw.length, 64);
  const sigB64 = encodeRawP1363Signature(der);
  assert.match(sigB64, /^[A-Za-z0-9_-]{86}$/);
  assert.equal(sigB64, encodeRawP1363Signature(raw));
  assert.ok(verify('sha256', Buffer.from(message, 'ascii'), { key: publicKey, dsaEncoding: 'ieee-p1363' }, Buffer.from(raw)));
});

test('DER parser rejects trailing bytes, negatives, non-minimal padding, and zero scalars', () => {
  const zeroDer = new Uint8Array([0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x01]);
  assert.equal(derSignatureToRawP1363(zeroDer), null);
  const negDer = new Uint8Array([0x30, 0x06, 0x02, 0x01, 0x80, 0x02, 0x01, 0x01]);
  assert.equal(derSignatureToRawP1363(negDer), null);
  const nonMinDer = new Uint8Array([0x30, 0x07, 0x02, 0x02, 0x00, 0x01, 0x02, 0x01, 0x01]);
  assert.equal(derSignatureToRawP1363(nonMinDer), null);
  const validWithPad = new Uint8Array([0x30, 0x07, 0x02, 0x02, 0x00, 0x80, 0x02, 0x01, 0x01]);
  const padded = derSignatureToRawP1363(validWithPad);
  assert.equal(padded[31], 0x80);
  assert.equal(padded[63], 0x01);
  const trailing = new Uint8Array([...validWithPad, 0x00]);
  assert.equal(derSignatureToRawP1363(trailing), null);
  assert.equal(encodeRawP1363Signature(new Uint8Array(64)), null);
});

test('pairing challenge strictly binds origin, purpose, device, nonce, sshPublic and expiry', () => {
  const origin = 'https://admin.example.test';
  const deviceId = 'dev_tab';
  const nonce = 'c'.repeat(43);
  const ssh = 'd'.repeat(87);
  const now = Date.parse('2026-12-23T15:00:00Z');
  const future = '2026-12-23T15:01:30Z';
  const regMsg = `OwnMesh v1\n${origin}\nregister\n${deviceId}\n${nonce}\nssh-p256:${ssh}`;
  const loginOnly = `OwnMesh v1\n${origin}\nregister\n${deviceId}\n${nonce}`;
  const loginMsg = `OwnMesh v1\n${origin}\nlogin\n${deviceId}\n${nonce}`;

  assert.ok(verifyPairingChallenge(origin, 'register', deviceId, ssh, nonce, regMsg, future, now).ok);
  assert.ok(verifyPairingChallenge(origin, 'register', deviceId, null, nonce, loginOnly, future, now).ok);
  assert.equal(verifyPairingChallenge(origin, 'register', deviceId, ssh, nonce, loginOnly, future, now).ok, false);
  assert.equal(verifyPairingChallenge(origin, 'register', deviceId, '', nonce, loginOnly, future, now).ok, false);
  assert.ok(verifyPairingChallenge(origin, 'login', deviceId, null, nonce, loginMsg, future, now).ok);
  assert.equal(verifyPairingChallenge('https://evil.example.test', 'login', deviceId, null, nonce, loginMsg, future, now).ok, false);
  assert.equal(verifyPairingChallenge(origin, 'login', 'other', null, nonce, loginMsg, future, now).ok, false);
  assert.equal(verifyPairingChallenge(origin, 'register', deviceId, null, nonce, regMsg, future, now).ok, false);
  assert.equal(verifyPairingChallenge(origin, 'login', deviceId, ssh, nonce, loginMsg, future, now).ok, false);
  assert.equal(verifyPairingChallenge(origin, 'login', deviceId, null, 'short', loginMsg, future, now).ok, false);
  assert.equal(verifyPairingChallenge(origin, 'login', deviceId, null, nonce, loginMsg + ' ', future, now).ok, false);
  assert.equal(verifyPairingChallenge(origin, 'login', deviceId, null, nonce, loginMsg, '2026-12-23T14:59:59Z', now).ok, false);
  assert.equal(sanitizePairingLabel('Tab\nOne\x7f' + 'x'.repeat(80)).length, 64);
});

test('HUKS pairing service and UI wiring avoid plaintext keys and preserve unverified label', () => {
  const huksSrc = read('entry/src/main/ets/services/HuksPairing.ets');
  assert.match(huksSrc, /HUKS_KEY_PURPOSE_SIGN/);
  assert.match(huksSrc, /PAIRING_KEY_ALIAS/);
  assert.match(huksSrc, /SSH_KEY_ALIAS/);
  assert.match(huksSrc, /abortSession/);
  assert.match(huksSrc, /loginPublic === sshPublic/);
  assert.doesNotMatch(huksSrc, /HUKS_KEY_PURPOSE_ENCRYPT|privateKey|putSecret/);

  const api = read('entry/src/main/ets/services/ApiClient.ets');
  assert.match(api, /\/api\/v1\/pairing\/challenge/);
  assert.match(api, /\/api\/v1\/pairing/);
  assert.match(api, /body\['sshPublic'\] = sshPublic/);

  const signIn = read('entry/src/main/ets/features/SignInView.ets');
  assert.match(signIn, /signInWithDeviceKey\(\)/);
  assert.match(signIn, /auth\.pairedHint/);
  assert.match(signIn, /signInWithDeviceKey\(\)[\s\S]*auth\.usePassword[\s\S]*this\.passwordForm\(\)/);
  assert.match(signIn, /if \(!this\.deviceLogin\(\) \|\| this\.passwordOpen\)/);
  assert.doesNotMatch(signIn, /auth\.registerKey/);

  const security = read('entry/src/main/ets/features/SecurityPage.ets');
  assert.match(security, /registerDeviceKeyRequest\(\)/);
  assert.match(security, /security\.keyProtection/);
  for (const key of ['auth.pairedHint', 'security.keyProtection']) {
    assert.match(CATALOG_EN.get(key), /HUKS P-256.*hardware.*unverified/i);
    assert.match(CATALOG_ZH.get(key), /HUKS P-256.*未验证/);
  }
});
