// SPDX-License-Identifier: GPL-3.0-or-later
// Locale-neutral formatting helpers for byte sizes, rates, percentages, durations,
// and timestamps. Missing samples stay an explicit dash, never zero.

const BYTE_UNITS: string[] = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];

export function formatBytes(bytes: number | null): string {
  if (bytes === null || !Number.isFinite(bytes) || bytes < 0) {
    return '—';
  }
  let value = bytes;
  let unit = 0;
  while (value >= 1024 && unit < BYTE_UNITS.length - 1) {
    value = value / 1024;
    unit++;
  }
  if (unit === 0) {
    return Math.round(value).toString() + ' B';
  }
  const digits = value >= 100 ? 0 : (value >= 10 ? 1 : 2);
  return value.toFixed(digits) + ' ' + BYTE_UNITS[unit];
}

export function formatRate(bytesPerSecond: number | null): string {
  if (bytesPerSecond === null) {
    return '—';
  }
  return formatBytes(bytesPerSecond) + '/s';
}

export function formatPercentBytes(done: number, total: number): string {
  if (total <= 0) {
    return '—';
  }
  const pct = Math.floor((done * 100) / total);
  return Math.max(0, Math.min(100, pct)).toString() + '%';
}

export function formatDuration(ms: number): string {
  if (!Number.isFinite(ms) || ms < 0) {
    return '—';
  }
  const totalSeconds = Math.floor(ms / 1000);
  if (totalSeconds < 60) {
    return totalSeconds.toString() + ' s';
  }
  const minutes = Math.floor(totalSeconds / 60);
  const seconds = totalSeconds % 60;
  if (minutes < 60) {
    return minutes.toString() + ' min ' + seconds.toString() + ' s';
  }
  const hours = Math.floor(minutes / 60);
  return hours.toString() + ' h ' + (minutes % 60).toString() + ' min';
}

// Renders an ISO-8601 UTC timestamp as "YYYY-MM-DD HH:MM:SS UTC"; invalid input is shown as a dash.
export function formatUtcTimestamp(ms: number): string {
  if (!Number.isFinite(ms) || ms <= 0) {
    return '—';
  }
  const d = new Date(ms);
  const pad = (n: number): string => n < 10 ? '0' + n.toString() : n.toString();
  return d.getUTCFullYear().toString() + '-' + pad(d.getUTCMonth() + 1) + '-' + pad(d.getUTCDate()) + ' ' +
    pad(d.getUTCHours()) + ':' + pad(d.getUTCMinutes()) + ' UTC';
}

export function formatClockTime(ms: number): string {
  if (!Number.isFinite(ms) || ms <= 0) {
    return '—';
  }
  const d = new Date(ms);
  const pad = (n: number): string => n < 10 ? '0' + n.toString() : n.toString();
  return pad(d.getHours()) + ':' + pad(d.getMinutes()) + ':' + pad(d.getSeconds());
}

export function truncateMiddle(text: string, maxLength: number): string {
  if (text.length <= maxLength || maxLength < 8) {
    return text;
  }
  const head = Math.ceil((maxLength - 1) / 2);
  const tail = Math.floor((maxLength - 1) / 2);
  return text.substring(0, head) + '…' + text.substring(text.length - tail);
}

export function escapeNonce(text: string): string {
  return text.replace(/\s+/g, ' ').trim();
}
