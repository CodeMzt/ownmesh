import { describe, expect, it } from 'vitest';
import {
  bootstrapFingerprint,
  buildLocator,
  canonicalJson,
  encodeLocatorOrigin,
  isCanonicalPortalOrigin,
  parseLocator,
  sha256Hex,
} from '@/lib/locator';

const B = '3f9c2a7e5b1d4c6f8a0e2b4d6f8a1c3e';
const F = 'a00af0b821b17540f97ca7bbc49096e499e276a1c50b8386f9385ca3fdcbd703';
const VALID =
  'ownmesh://join/v1?s=https%3A%2F%2Fmesh.example.test&b=' + B + '&f=' + F;

describe('bootstrap locator', () => {
  it('encodes the origin canonically (uppercase percent hex, unreserved untouched)', () => {
    expect(encodeLocatorOrigin('https://mesh.example.test')).toBe('https%3A%2F%2Fmesh.example.test');
    expect(encodeLocatorOrigin('https://mesh.example.test:8443')).toBe('https%3A%2F%2Fmesh.example.test%3A8443');
    expect(encodeLocatorOrigin('https://a-b_c.test')).toBe('https%3A%2F%2Fa-b_c.test');
  });

  it('parses the canonical enroll example (153 bytes)', () => {
    const parsed = parseLocator(VALID);
    expect(parsed.ok).toBe(true);
    if (!parsed.ok) return;
    expect(parsed.portalOrigin).toBe('https://mesh.example.test');
    expect(parsed.portalHost).toBe('mesh.example.test');
    expect(parsed.bootstrapId).toBe(B);
    expect(parsed.fingerprint).toBe(F);
    expect(buildLocator(parsed.portalOrigin, parsed.bootstrapId, parsed.fingerprint)).toBe(VALID);
  });

  it('accepts the dev loopback http exception only', () => {
    const dev = `ownmesh://join/v1?s=http%3A%2F%2F127.0.0.1%3A8080&b=${B}&f=${F}`;
    expect(parseLocator(dev).ok).toBe(true);
    expect(isCanonicalPortalOrigin('http://localhost:8080')).toBe(true);
    expect(isCanonicalPortalOrigin('http://mesh.example.test')).toBe(false);
    expect(isCanonicalPortalOrigin('https://mesh.example.test/')).toBe(false);
    expect(isCanonicalPortalOrigin('https://mesh.example.test/path')).toBe(false);
    expect(isCanonicalPortalOrigin('https://user@mesh.example.test')).toBe(false);
  });

  it.each([
    ['legacy bundle deep link', 'ownmesh://join/v1?b=eyJ2IjoxLCJwdXJwb3NlIjoiZW5yb2xsIn0'],
    ['reordered params', `ownmesh://join/v1?b=${B}&s=https%3A%2F%2Fmesh.example.test&f=${F}`],
    ['missing fingerprint', `ownmesh://join/v1?s=https%3A%2F%2Fmesh.example.test&b=${B}`],
    ['duplicate bootstrap id', `${VALID}&b=${B}`],
    ['unknown param', `${VALID}&x=1`],
    ['uppercase hex bootstrap id', VALID.replace(B, B.toUpperCase())],
    ['percent-encoded bootstrap id', VALID.replace(B, '%33' + B.slice(1))],
    ['truncated fingerprint', VALID.slice(0, -2)],
    ['lowercase percent hex', VALID.replace('%3A', '%3a')],
    ['http non-loopback origin', `ownmesh://join/v1?s=http%3A%2F%2Fmesh.example.test&b=${B}&f=${F}`],
    ['trailing newline', VALID + '\n'],
    ['empty', ''],
  ])('rejects invalid locator: %s', (_name, locator) => {
    expect(parseLocator(locator).ok).toBe(false);
  });
});

describe('canonical JSON + fingerprints', () => {
  it('matches the published SHA-256 test vector', () => {
    expect(sha256Hex('abc')).toBe('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
    expect(sha256Hex('')).toBe('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
  });

  it('sorts keys recursively and removes whitespace', () => {
    expect(canonicalJson({ b: 1, a: { d: [3, { z: true, y: null }], c: 'x' } })).toBe(
      '{"a":{"c":"x","d":[3,{"y":null,"z":true}]},"b":1}',
    );
  });

  it('computes the bootstrap fingerprint over the signed-bundle prefix', () => {
    const fp = bootstrapFingerprint({ v: 1, purpose: 'enroll' });
    expect(fp).toMatch(/^[0-9a-f]{64}$/);
    expect(bootstrapFingerprint({ purpose: 'enroll', v: 1 })).toBe(fp);
    expect(sha256Hex('OwnMesh bootstrap v1\n' + '{"purpose":"enroll","v":1}')).toBe(fp);
  });
});
