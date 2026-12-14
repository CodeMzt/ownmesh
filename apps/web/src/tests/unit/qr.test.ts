import jsQR from 'jsqr';
import { describe, expect, it } from 'vitest';
import { QrCapacityError, encodeQr, qrSvgPath } from '@/lib/qr';

function decode(matrix: ReturnType<typeof encodeQr>, scale = 4, quiet = 4): string | null {
  const dim = (matrix.size + quiet * 2) * scale;
  const data = new Uint8ClampedArray(dim * dim * 4);
  for (let y = 0; y < dim; y++) {
    for (let x = 0; x < dim; x++) {
      const mr = Math.floor(y / scale) - quiet;
      const mc = Math.floor(x / scale) - quiet;
      const dark = mr >= 0 && mc >= 0 && mr < matrix.size && mc < matrix.size && matrix.modules[mr][mc];
      const v = dark ? 0 : 255;
      const o = (y * dim + x) * 4;
      data[o] = v;
      data[o + 1] = v;
      data[o + 2] = v;
      data[o + 3] = 255;
    }
  }
  return jsQR(data, dim, dim)?.data ?? null;
}

const locator =
  'ownmesh://join/v1?s=https%3A%2F%2Fmesh.example.test&b=3f9c2a7e5b1d4c6f8a0e2b4d6f8a1c3e&f=' + 'ab'.repeat(32);

describe('QR encoder', () => {
  it('round-trips a short string (version 1–2)', () => {
    const m = encodeQr('OwnMesh');
    expect(m.version).toBeLessThanOrEqual(2);
    expect(decode(m)).toBe('OwnMesh');
    expect(qrSvgPath(m).path.startsWith('M')).toBe(true);
  });

  it('round-trips the 153-byte locator (the only payload the console ever encodes)', () => {
    expect(locator.length).toBe(153);
    const m = encodeQr(locator);
    expect(m.ecc).toBe('M');
    expect(decode(m)).toBe(locator);
  });

  it('round-trips across versions including mixed-size RS blocks and version info', () => {
    for (const len of [60, 100, 180, 214, 250, 270]) {
      const text = 'A'.repeat(len - 4) + String(len).padStart(4, '0');
      const m = encodeQr(text);
      expect(decode(m, 4, 4)).toBe(text);
    }
  });

  it('rejects payloads beyond version 10-L capacity', () => {
    expect(() => encodeQr('x'.repeat(280))).toThrow(QrCapacityError);
  });
});
