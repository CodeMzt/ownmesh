// SPDX-License-Identifier: GPL-3.0-or-later
// Case-insensitive HTTP response header lookup shared by the transport wrapper.
// Header-name casing is not significant across platforms/proxies; malformed maps
// are treated as absent so replay detection fails closed.

export function headerValueIgnoreCase(header: Object, name: string): string {
  try {
    const map = header as Record<string, Object>;
    const lowered = name.toLowerCase();
    const keys: string[] = Object.keys(map);
    for (let i = 0; i < keys.length; i++) {
      if (keys[i].toLowerCase() !== lowered) {
        continue;
      }
      const value: Object = map[keys[i]];
      if (typeof value === 'string') {
        return value as string;
      }
      if (Array.isArray(value)) {
        const values = value as Object[];
        for (let j = 0; j < values.length; j++) {
          if (typeof values[j] === 'string') {
            return values[j] as string;
          }
        }
      }
      return '';
    }
  } catch (e) {
    // Malformed header objects are treated as absent, never as replayed.
  }
  return '';
}

export function isReplayedHeader(header: Object): boolean {
  return headerValueIgnoreCase(header, 'Idempotent-Replayed').trim().toLowerCase() === 'true';
}

// Only return the single cookie used by the control plane. Some NetworkKit
// versions expose the cookie jar as tab-separated rows instead of Set-Cookie.
export function adminSessionCookie(header: Object, cookies: string): string {
  const raw = headerValueIgnoreCase(header, 'Set-Cookie');
  if (raw.length > 0) return checkedCookiePair(raw);
  if (!cookies) return '';
  const rows = cookies.split('\n');
  for (const row of rows) {
    const fields = row.trim().split('\t');
    if (fields.length === 7 && fields[5] === 'mesh_admin_session') {
      return checkedCookiePair(fields[5] + '=' + fields[6]);
    }
    const pair = checkedCookiePair(row);
    if (pair.length > 0) return pair;
  }
  return '';
}

function checkedCookiePair(line: string): string {
  const pair = line.split(';')[0].trim();
  return /^mesh_admin_session=[A-Za-z0-9_-]{43}$/.test(pair) ? pair : '';
}
