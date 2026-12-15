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
