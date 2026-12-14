import { describe, expect, it } from 'vitest';
import {
  formatBytes,
  formatClock,
  formatDateTime,
  formatDuration,
  formatFingerprintFull,
  formatFingerprintGroups,
  formatNumber,
  formatPercent,
  formatRate,
  formatRelative,
  parseIso,
} from '@/i18n/format';
import { orbitPositions, ORBIT_COMPACT, ORBIT_DESKTOP } from '@/lib/orbit';

describe('format helpers (binary units, explicit /s, local time, fingerprints)', () => {
  it('formats bytes with binary units', () => {
    expect(formatBytes(0, 'en')).toBe('0 B');
    expect(formatBytes(1023, 'en')).toBe('1,023 B');
    expect(formatBytes(1024, 'en')).toBe('1 KB');
    expect(formatBytes(1536, 'en')).toBe('1.5 KB');
    expect(formatBytes(1024 * 1024, 'en')).toBe('1 MB');
    expect(formatBytes(5 * 1024 ** 3, 'en')).toBe('5 GB');
    expect(formatBytes(null, 'en')).toBe('—');
    expect(formatBytes(undefined, 'en')).toBe('—');
    expect(formatBytes(Number.NaN, 'en')).toBe('—');
    expect(formatBytes(1536, 'zh-CN')).toBe('1.5 KB');
  });

  it('formats rates with explicit /s and clamps negatives', () => {
    expect(formatRate(0, 'en')).toBe('0 B/s');
    expect(formatRate(1536, 'en')).toBe('1.5 KB/s');
    expect(formatRate(2 * 1024 * 1024, 'en')).toBe('2 MB/s');
    expect(formatRate(null, 'en')).toBe('—');
    expect(formatRate(-50, 'en')).toBe('0 B/s');
  });

  it('formats countdown durations', () => {
    expect(formatDuration(0)).toBe('0:00');
    expect(formatDuration(-1000)).toBe('0:00');
    expect(formatDuration(61_000)).toBe('1:01');
    expect(formatDuration(3_661_000)).toBe('1:01:01');
    expect(formatDuration(899_000)).toBe('14:59');
  });

  it('formats numbers and percentages per locale', () => {
    expect(formatNumber(1234567, 'en')).toBe('1,234,567');
    expect(formatPercent(0.82, 'en', 0)).toBe('82%');
    expect(formatPercent(Number.NaN, 'en')).toBe('0%');
  });

  it('parses strict ISO timestamps and formats dates/relative time', () => {
    expect(parseIso('2026-02-01T10:00:00Z')).toBeInstanceOf(Date);
    expect(parseIso('2026-02-01 10:00:00')).toBeNull();
    expect(parseIso('not-a-date')).toBeNull();
    expect(parseIso(null)).toBeNull();
    expect(formatDateTime(null, 'en')).toBe('—');
    expect(formatDateTime('garbage', 'en')).toBe('—');
    expect(formatDateTime('2026-02-01T10:00:00Z', 'en')).toMatch(/2026/);
    expect(formatRelative('2026-02-01T09:59:00Z', 'en', Date.parse('2026-02-01T10:00:00Z'))).toMatch(/minute/);
    expect(formatRelative(null, 'en')).toBe('—');
    expect(formatClock(Date.parse('2026-02-01T10:05:09Z'), 'en', true)).toMatch(/\d{2}:\d{2}:\d{2}/);
  });

  it('formats fingerprints as 8×4 uppercase groups from the first 16 bytes', () => {
    const fp = 'a00af0b821b17540f97ca7bbc49096e499e276a1c50b8386f9385ca3fdcbd703';
    expect(formatFingerprintFull(fp.toUpperCase())).toBe(fp);
    expect(formatFingerprintGroups(fp)).toBe('A00A-F0B8-21B1-7540-F97C-A7BB-C490-96E4');
    expect(formatFingerprintGroups(fp).split('-')).toHaveLength(8);
    expect(formatFingerprintGroups(fp).split('-')[0]).toHaveLength(4);
  });
});

describe('orbital layout math', () => {
  it('places equally spaced nodes clockwise from the top', () => {
    const slots = orbitPositions(4, ORBIT_DESKTOP);
    expect(slots).toHaveLength(4);
    expect(slots[0].leftPct).toBeCloseTo(50, 5);
    expect(slots[0].topPct).toBeLessThan(50);
    expect(slots[1].leftPct).toBeGreaterThan(50);
    expect(slots[2].topPct).toBeGreaterThan(50);
    expect(slots[3].leftPct).toBeLessThan(50);
    for (const slot of slots) {
      expect(slot.leftPct).toBeGreaterThan(0);
      expect(slot.leftPct).toBeLessThan(100);
      expect(slot.topPct).toBeGreaterThan(0);
      expect(slot.topPct).toBeLessThan(100);
    }
  });

  it('clamps to the spec capacity and handles zero safely', () => {
    expect(orbitPositions(0)).toEqual([]);
    expect(orbitPositions(99, ORBIT_DESKTOP)).toHaveLength(ORBIT_DESKTOP.maxNodes);
    expect(orbitPositions(99, ORBIT_COMPACT)).toHaveLength(ORBIT_COMPACT.maxNodes);
  });
});
