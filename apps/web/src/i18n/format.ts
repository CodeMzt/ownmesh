// Locale-aware formatting helpers (docs/design/08 §5). Binary units for bytes and rates,
// explicit "/s" for rates, local-time display, 24-hour clock for timestamps, strict ISO input.

const BYTE_UNITS = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'] as const;

export function formatNumber(value: number, locale: string, digits = 0): string {
  if (!Number.isFinite(value)) return '—';
  return new Intl.NumberFormat(locale, { maximumFractionDigits: digits, minimumFractionDigits: 0 }).format(value);
}

export function formatBytes(bytes: number | null | undefined, locale = 'en', digits?: number): string {
  if (bytes === null || bytes === undefined || !Number.isFinite(bytes)) return '—';
  const negative = bytes < 0;
  let n = Math.abs(bytes);
  let unit = 0;
  while (n >= 1024 && unit < BYTE_UNITS.length - 1) {
    n /= 1024;
    unit++;
  }
  const d = digits ?? (unit === 0 ? 0 : n >= 100 ? 0 : n >= 10 ? 1 : 2);
  const formatted = new Intl.NumberFormat(locale, { maximumFractionDigits: d, minimumFractionDigits: 0 }).format(n);
  return `${negative ? '-' : ''}${formatted} ${BYTE_UNITS[unit]}`;
}

export function formatRate(bytesPerSecond: number | null | undefined, locale = 'en'): string {
  if (bytesPerSecond === null || bytesPerSecond === undefined || !Number.isFinite(bytesPerSecond)) return '—';
  return `${formatBytes(Math.max(0, bytesPerSecond), locale)}/s`;
}

export function parseIso(value: string | null | undefined): Date | null {
  if (!value) return null;
  // Server timestamps are ISO-8601 UTC; reject non-ISO input rather than guessing.
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$/.test(value)) return null;
  const d = new Date(value);
  return Number.isNaN(d.getTime()) ? null : d;
}

export function formatDateTime(iso: string | null | undefined, locale = 'en', fallback = '—'): string {
  const d = parseIso(iso);
  if (!d) return iso ? fallback : fallback;
  return new Intl.DateTimeFormat(locale, { year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', hour12: false }).format(d);
}

export function formatTime(iso: string | null | undefined, locale = 'en', withSeconds = false): string {
  const d = parseIso(iso);
  if (!d) return '—';
  return new Intl.DateTimeFormat(locale, {
    hour: '2-digit',
    minute: '2-digit',
    ...(withSeconds ? { second: '2-digit' } : {}),
    hour12: false,
  }).format(d);
}

export function formatClock(epochMs: number, locale = 'en', withSeconds = false): string {
  const d = new Date(epochMs);
  if (Number.isNaN(d.getTime())) return '—';
  return new Intl.DateTimeFormat(locale, {
    hour: '2-digit',
    minute: '2-digit',
    ...(withSeconds ? { second: '2-digit' } : {}),
    hour12: false,
  }).format(d);
}

export function formatRelative(iso: string | null | undefined, locale = 'en', now = Date.now()): string {
  const d = parseIso(iso);
  if (!d) return '—';
  const diffSeconds = Math.round((d.getTime() - now) / 1000);
  const abs = Math.abs(diffSeconds);
  const rtf = new Intl.RelativeTimeFormat(locale, { numeric: 'auto' });
  if (abs < 60) return rtf.format(diffSeconds, 'second');
  if (abs < 3600) return rtf.format(Math.round(diffSeconds / 60), 'minute');
  if (abs < 86400) return rtf.format(Math.round(diffSeconds / 3600), 'hour');
  return rtf.format(Math.round(diffSeconds / 86400), 'day');
}

/** Countdown clock: mm:ss or h:mm:ss. Negative values clamp to 0:00. */
export function formatDuration(ms: number): string {
  const total = Math.max(0, Math.floor(ms / 1000));
  const h = Math.floor(total / 3600);
  const m = Math.floor((total % 3600) / 60);
  const s = total % 60;
  const mm = h > 0 ? String(m).padStart(2, '0') : String(m);
  const ss = String(s).padStart(2, '0');
  return h > 0 ? `${h}:${mm}:${ss}` : `${mm}:${ss}`;
}

export function formatPercent(ratio: number, locale = 'en', digits = 0): string {
  if (!Number.isFinite(ratio)) return '0%';
  return new Intl.NumberFormat(locale, { style: 'percent', maximumFractionDigits: digits }).format(ratio);
}

/** Eight groups of four uppercase hex digits from the first 16 bytes (locator.md). */
export function formatFingerprintGroups(hex: string): string {
  const clean = hex.toLowerCase().replace(/[^0-9a-f]/g, '').slice(0, 32);
  const groups: string[] = [];
  for (let i = 0; i < clean.length; i += 4) groups.push(clean.slice(i, i + 4).toUpperCase());
  return groups.join('-');
}

export function formatFingerprintFull(hex: string): string {
  return hex.toLowerCase().replace(/[^0-9a-f]/g, '');
}
