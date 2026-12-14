// Minimal QR Code encoder (ISO/IEC 18004), byte mode, ECC levels M (preferred) and L,
// versions 1–10 (up to 271 bytes, which covers the 512-byte locator grammar in practice).
// No external dependency; the UI renders the returned module matrix as an SVG path and the
// unit tests decode it back with jsQR.
//
// The locator passed to this encoder is NEVER the full bundle/token: callers must encode
// only the compact `ownmesh://join/v1?...` locator (07 §3.2, 03 §4.2).

export class QrCapacityError extends Error {
  constructor(public readonly byteLength: number) {
    super(`QR payload too long (${byteLength} bytes)`);
    this.name = 'QrCapacityError';
  }
}

export interface QrMatrix {
  size: number;
  /** modules[row][col] === true when dark */
  modules: boolean[][];
  version: number;
  ecc: 'L' | 'M';
  mask: number;
}

interface BlockSpec {
  /** total data codewords for this version+level */
  data: number;
  /** ECC codewords per block */
  eccPerBlock: number;
  /** groups of blocks: [count, dataCodewordsPerBlock] */
  groups: Array<[number, number]>;
}

// Data capacity and RS block structure for byte mode versions 1–10 (ISO/IEC 18004 Table 9).
const BLOCKS: Record<'L' | 'M', Record<number, BlockSpec>> = {
  L: {
    1: { data: 19, eccPerBlock: 7, groups: [[1, 19]] },
    2: { data: 34, eccPerBlock: 10, groups: [[1, 34]] },
    3: { data: 55, eccPerBlock: 15, groups: [[1, 55]] },
    4: { data: 80, eccPerBlock: 20, groups: [[1, 80]] },
    5: { data: 108, eccPerBlock: 26, groups: [[1, 108]] },
    6: { data: 136, eccPerBlock: 18, groups: [[2, 68]] },
    7: { data: 156, eccPerBlock: 20, groups: [[2, 78]] },
    8: { data: 194, eccPerBlock: 24, groups: [[2, 97]] },
    9: { data: 232, eccPerBlock: 30, groups: [[2, 116]] },
    10: { data: 274, eccPerBlock: 18, groups: [[2, 68], [2, 69]] },
  },
  M: {
    1: { data: 16, eccPerBlock: 10, groups: [[1, 16]] },
    2: { data: 28, eccPerBlock: 16, groups: [[1, 28]] },
    3: { data: 44, eccPerBlock: 26, groups: [[1, 44]] },
    4: { data: 64, eccPerBlock: 18, groups: [[2, 32]] },
    5: { data: 86, eccPerBlock: 24, groups: [[2, 43]] },
    6: { data: 108, eccPerBlock: 16, groups: [[4, 27]] },
    7: { data: 124, eccPerBlock: 18, groups: [[4, 31]] },
    8: { data: 154, eccPerBlock: 22, groups: [[2, 38], [2, 39]] },
    9: { data: 182, eccPerBlock: 22, groups: [[3, 36], [2, 37]] },
    10: { data: 216, eccPerBlock: 26, groups: [[4, 43], [1, 44]] },
  },
};

const ALIGNMENT: Record<number, number[]> = {
  1: [],
  2: [6, 18],
  3: [6, 22],
  4: [6, 26],
  5: [6, 30],
  6: [6, 34],
  7: [6, 22, 38],
  8: [6, 24, 42],
  9: [6, 26, 46],
  10: [6, 28, 50],
};

const ECC_BITS: Record<'L' | 'M', number> = { L: 1, M: 0 };

function headerBytes(version: number): number {
  // 4-bit mode + char count (8 bits for v1–9, 16 bits for v10+) rounded up to whole bytes.
  return version <= 9 ? 2 : 3;
}

function byteCapacity(version: number, ecc: 'L' | 'M'): number {
  return BLOCKS[ecc][version].data - headerBytes(version);
}

function chooseVersion(length: number): { version: number; ecc: 'L' | 'M' } {
  for (const ecc of ['M', 'L'] as const) {
    for (let v = 1; v <= 10; v++) {
      if (length <= byteCapacity(v, ecc)) return { version: v, ecc };
    }
  }
  throw new QrCapacityError(length);
}

/* ------------------------------------------------------------------------- */
/* GF(256) Reed–Solomon                                                       */
/* ------------------------------------------------------------------------- */
const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);
(() => {
  let x = 1;
  for (let i = 0; i < 255; i++) {
    GF_EXP[i] = x;
    GF_LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i++) GF_EXP[i] = GF_EXP[i - 255];
})();

function gfMul(a: number, b: number): number {
  if (a === 0 || b === 0) return 0;
  return GF_EXP[GF_LOG[a] + GF_LOG[b]];
}

function rsGenerator(degree: number): Uint8Array {
  let poly = new Uint8Array([1]);
  for (let i = 0; i < degree; i++) {
    const next = new Uint8Array(poly.length + 1);
    for (let j = 0; j < poly.length; j++) {
      next[j] ^= poly[j];
      next[j + 1] ^= gfMul(poly[j], GF_EXP[i]);
    }
    poly = next;
  }
  return poly;
}

function rsEncode(data: Uint8Array, eccLen: number): Uint8Array {
  const gen = rsGenerator(eccLen);
  const res = new Uint8Array(eccLen);
  for (const byte of data) {
    const factor = byte ^ res[0];
    res.copyWithin(0, 1);
    res[eccLen - 1] = 0;
    if (factor !== 0) {
      for (let i = 0; i < eccLen; i++) res[i] ^= gfMul(gen[i + 1], factor);
    }
  }
  return res;
}

/* ------------------------------------------------------------------------- */
/* Bit buffer                                                                 */
/* ------------------------------------------------------------------------- */
class BitBuffer {
  bits: number[] = [];
  put(value: number, length: number): void {
    for (let i = length - 1; i >= 0; i--) this.bits.push((value >>> i) & 1);
  }
}

function buildCodewords(bytes: Uint8Array, version: number, ecc: 'L' | 'M'): { data: Uint8Array; blocks: Uint8Array[] } {
  const spec = BLOCKS[ecc][version];
  const bb = new BitBuffer();
  bb.put(0b0100, 4);
  bb.put(bytes.length, version <= 9 ? 8 : 16);
  for (const b of bytes) bb.put(b, 8);
  const capacityBits = spec.data * 8;
  bb.put(0, Math.min(4, capacityBits - bb.bits.length));
  while (bb.bits.length % 8 !== 0) bb.bits.push(0);
  const data = new Uint8Array(spec.data);
  let idx = 0;
  for (let i = 0; i < bb.bits.length; i += 8) {
    let byte = 0;
    for (let j = 0; j < 8; j++) byte = (byte << 1) | bb.bits[i + j];
    data[idx++] = byte;
  }
  const pad = [0xec, 0x11];
  let padIdx = 0;
  while (idx < spec.data) data[idx++] = pad[padIdx++ % 2];

  // Split into blocks.
  const dataBlocks: Uint8Array[] = [];
  let offset = 0;
  for (const [count, len] of spec.groups) {
    for (let i = 0; i < count; i++) {
      dataBlocks.push(data.slice(offset, offset + len));
      offset += len;
    }
  }
  const eccBlocks = dataBlocks.map((b) => rsEncode(b, spec.eccPerBlock));

  // Interleave data then ECC codewords.
  const out: number[] = [];
  const maxData = Math.max(...dataBlocks.map((b) => b.length));
  for (let i = 0; i < maxData; i++) {
    for (const b of dataBlocks) if (i < b.length) out.push(b[i]);
  }
  for (let i = 0; i < spec.eccPerBlock; i++) {
    for (const b of eccBlocks) out.push(b[i]);
  }
  return { data: Uint8Array.from(out), blocks: dataBlocks };
}

/* ------------------------------------------------------------------------- */
/* Matrix construction                                                        */
/* ------------------------------------------------------------------------- */
function formatBits(ecc: 'L' | 'M', mask: number): number {
  const data = (ECC_BITS[ecc] << 3) | mask;
  let rem = data;
  for (let i = 0; i < 10; i++) rem = (rem << 1) ^ ((rem >>> 9) * 0x537);
  return ((data << 10) | rem) ^ 0x5412;
}

function versionBits(version: number): number {
  let rem = version;
  for (let i = 0; i < 12; i++) rem = (rem << 1) ^ ((rem >>> 11) * 0x1f25);
  return (version << 12) | rem;
}

interface Grid {
  size: number;
  dark: boolean[][];
  reserved: boolean[][];
}

function makeGrid(version: number): Grid {
  const size = version * 4 + 17;
  const dark = Array.from({ length: size }, () => new Array<boolean>(size).fill(false));
  const reserved = Array.from({ length: size }, () => new Array<boolean>(size).fill(false));
  return { size, dark, reserved };
}

function setModule(g: Grid, r: number, c: number, v: boolean, reserve = true): void {
  if (r < 0 || c < 0 || r >= g.size || c >= g.size) return;
  g.dark[r][c] = v;
  if (reserve) g.reserved[r][c] = true;
}

function placeFinder(g: Grid, row: number, col: number): void {
  for (let r = -1; r <= 7; r++) {
    for (let c = -1; c <= 7; c++) {
      const rr = row + r;
      const cc = col + c;
      if (rr < 0 || cc < 0 || rr >= g.size || cc >= g.size) continue;
      const inOuter = r >= 0 && r <= 6 && c >= 0 && c <= 6;
      const border = r === 0 || r === 6 || c === 0 || c === 6;
      const center = r >= 2 && r <= 4 && c >= 2 && c <= 4;
      setModule(g, rr, cc, inOuter && (border || center));
    }
  }
}

function placeFunctionPatterns(g: Grid, version: number): void {
  const { size } = g;
  placeFinder(g, 0, 0);
  placeFinder(g, 0, size - 7);
  placeFinder(g, size - 7, 0);
  // Timing patterns.
  for (let i = 8; i < size - 8; i++) {
    if (!g.reserved[6][i]) setModule(g, 6, i, i % 2 === 0);
    if (!g.reserved[i][6]) setModule(g, i, 6, i % 2 === 0);
  }
  // Alignment patterns.
  const pos = ALIGNMENT[version];
  for (const r of pos) {
    for (const c of pos) {
      // Skip the three centres that would overlap a finder pattern; centres on row/col 6
      // intentionally overwrite the timing pattern modules.
      const overlapsFinder =
        (r === 6 && c === 6) || (r === 6 && c === size - 7) || (r === size - 7 && c === 6);
      if (overlapsFinder) continue;
      for (let dr = -2; dr <= 2; dr++) {
        for (let dc = -2; dc <= 2; dc++) {
          const dist = Math.max(Math.abs(dr), Math.abs(dc));
          setModule(g, r + dr, c + dc, dist !== 1);
        }
      }
    }
  }
  // Dark module.
  setModule(g, 4 * version + 9, 8, true);
  // Reserve format info (written later) + version info.
  for (let i = 0; i < 9; i++) {
    if (!g.reserved[8][i]) setModule(g, 8, i, false);
    if (!g.reserved[i][8]) setModule(g, i, 8, false);
  }
  for (let i = 0; i < 8; i++) {
    setModule(g, 8, size - 1 - i, false);
    setModule(g, size - 1 - i, 8, false);
  }
  if (version >= 7) {
    const bits = versionBits(version);
    for (let i = 0; i < 18; i++) {
      const bit = ((bits >>> i) & 1) === 1;
      const a = Math.floor(i / 3);
      const b = size - 11 + (i % 3);
      setModule(g, a, b, bit);
      setModule(g, b, a, bit);
    }
  }
}

function writeFormatInfo(g: Grid, ecc: 'L' | 'M', mask: number): void {
  const bits = formatBits(ecc, mask);
  const { size } = g;
  // Copy 1 around the top-left finder.
  for (let i = 0; i <= 5; i++) g.dark[i][8] = ((bits >>> i) & 1) === 1;
  g.dark[7][8] = ((bits >>> 6) & 1) === 1;
  g.dark[8][8] = ((bits >>> 7) & 1) === 1;
  g.dark[8][7] = ((bits >>> 8) & 1) === 1;
  for (let i = 9; i < 15; i++) g.dark[8][14 - i] = ((bits >>> i) & 1) === 1;
  // Copy 2 along bottom-left and top-right.
  for (let i = 0; i < 8; i++) g.dark[8][size - 1 - i] = ((bits >>> i) & 1) === 1;
  for (let i = 8; i < 15; i++) g.dark[size - 15 + i][8] = ((bits >>> i) & 1) === 1;
  g.dark[size - 8][8] = true; // dark module
}

function placeData(g: Grid, codewords: Uint8Array): void {
  const { size } = g;
  let bitIndex = 0;
  const totalBits = codewords.length * 8;
  let upward = true;
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    for (let step = 0; step < size; step++) {
      const row = upward ? size - 1 - step : step;
      for (let j = 0; j < 2; j++) {
        const col = right - j;
        if (g.reserved[row][col]) continue;
        let bit = false;
        if (bitIndex < totalBits) {
          bit = ((codewords[bitIndex >>> 3] >>> (7 - (bitIndex & 7))) & 1) === 1;
          bitIndex++;
        }
        g.dark[row][col] = bit;
      }
    }
    upward = !upward;
  }
}

function maskBit(mask: number, r: number, c: number): boolean {
  switch (mask) {
    case 0:
      return (r + c) % 2 === 0;
    case 1:
      return r % 2 === 0;
    case 2:
      return c % 3 === 0;
    case 3:
      return (r + c) % 3 === 0;
    case 4:
      return (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0;
    case 5:
      return ((r * c) % 2) + ((r * c) % 3) === 0;
    case 6:
      return (((r * c) % 2) + ((r * c) % 3)) % 2 === 0;
    default:
      return (((r + c) % 2) + ((r * c) % 3)) % 2 === 0;
  }
}

function applyMask(g: Grid, mask: number): void {
  for (let r = 0; r < g.size; r++) {
    for (let c = 0; c < g.size; c++) {
      if (!g.reserved[r][c] && maskBit(mask, r, c)) g.dark[r][c] = !g.dark[r][c];
    }
  }
}

const N1 = 3;
const N2 = 3;
const N3 = 40;
const N4 = 10;

function penalty(g: Grid): number {
  const { size, dark } = g;
  let score = 0;
  const lineScore = (get: (i: number) => boolean): number => {
    let s = 0;
    let run = 1;
    for (let i = 1; i <= size; i++) {
      if (i < size && get(i) === get(i - 1)) run++;
      else {
        if (run >= 5) s += N1 + (run - 5);
        run = 1;
      }
    }
    // Finder-like patterns 1011101 0000 or 0000 1011101.
    let bits = '';
    for (let i = 0; i < size; i++) bits += get(i) ? '1' : '0';
    const patterns = ['10111010000', '00001011101'];
    for (const p of patterns) {
      let from = 0;
      for (;;) {
        const at = bits.indexOf(p, from);
        if (at === -1) break;
        s += N3;
        from = at + 1;
      }
    }
    return s;
  };
  for (let r = 0; r < size; r++) score += lineScore((i) => dark[r][i]);
  for (let c = 0; c < size; c++) score += lineScore((i) => dark[i][c]);
  // Rule 2: 2×2 blocks.
  for (let r = 0; r < size - 1; r++) {
    for (let c = 0; c < size - 1; c++) {
      const v = dark[r][c];
      if (v === dark[r][c + 1] && v === dark[r + 1][c] && v === dark[r + 1][c + 1]) score += N2;
    }
  }
  // Rule 4: balance.
  let darkCount = 0;
  for (let r = 0; r < size; r++) for (let c = 0; c < size; c++) if (dark[r][c]) darkCount++;
  const percent = (darkCount * 100) / (size * size);
  score += Math.floor(Math.abs(percent - 50) / 5) * N4;
  return score;
}

/** Encode text (UTF-8) into a QR module matrix. */
export function encodeQr(text: string): QrMatrix {
  const bytes = new TextEncoder().encode(text);
  const { version, ecc } = chooseVersion(bytes.length);
  const { data } = buildCodewords(bytes, version, ecc);
  let best: { grid: Grid; mask: number; score: number } | null = null;
  for (let mask = 0; mask < 8; mask++) {
    const g = makeGrid(version);
    placeFunctionPatterns(g, version);
    writeFormatInfo(g, ecc, mask);
    placeData(g, data);
    applyMask(g, mask);
    // Format info bits are masked too but are already written in final form.
    const score = penalty(g);
    if (!best || score < best.score) best = { grid: g, mask, score };
  }
  const grid = best!.grid;
  return { size: grid.size, modules: grid.dark.map((row) => row.slice()), version, ecc, mask: best!.mask };
}

/** Compact SVG path for a QR matrix, including a 4-module quiet zone. */
export function qrSvgPath(matrix: QrMatrix, quiet = 4): { path: string; viewBox: string } {
  const parts: string[] = [];
  for (let r = 0; r < matrix.size; r++) {
    let c = 0;
    while (c < matrix.size) {
      if (!matrix.modules[r][c]) {
        c++;
        continue;
      }
      let run = 1;
      while (c + run < matrix.size && matrix.modules[r][c + run]) run++;
      parts.push(`M${c + quiet} ${r + quiet}h${run}v1h-${run}z`);
      c += run;
    }
  }
  const dim = matrix.size + quiet * 2;
  return { path: parts.join(''), viewBox: `0 0 ${dim} ${dim}` };
}
