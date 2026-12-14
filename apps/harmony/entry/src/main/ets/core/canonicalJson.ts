// SPDX-License-Identifier: GPL-3.0-or-later
// RFC 8785-style canonical JSON for the OwnMesh signed-document subset:
// strings, booleans, null, arrays, objects and safe integers only. Floating point
// numbers, non-finite numbers, and undefined are rejected. Object keys are sorted by
// Unicode code point (identical to UTF-16 order for the ASCII contract keys).

export interface CanonicalResult {
  ok: boolean;
  value: string;
  error: string;
}

function escapeString(text: string): string {
  let out = '"';
  for (let i = 0; i < text.length; i++) {
    const ch = text.charAt(i);
    const code = text.charCodeAt(i);
    if (ch === '"') {
      out += '\\"';
    } else if (ch === '\\') {
      out += '\\\\';
    } else if (code === 0x08) {
      out += '\\b';
    } else if (code === 0x09) {
      out += '\\t';
    } else if (code === 0x0a) {
      out += '\\n';
    } else if (code === 0x0c) {
      out += '\\f';
    } else if (code === 0x0d) {
      out += '\\r';
    } else if (code < 0x20) {
      out += '\\u' + code.toString(16).padStart(4, '0');
    } else {
      out += ch;
    }
  }
  return out + '"';
}

function canon(value: unknown, depth: number): string {
  if (depth > 32) {
    throw new Error('nesting_too_deep');
  }
  if (value === null) {
    return 'null';
  }
  const kind = typeof value;
  if (kind === 'boolean') {
    return value === true ? 'true' : 'false';
  }
  if (kind === 'string') {
    return escapeString(value as string);
  }
  if (kind === 'number') {
    const n = value as number;
    if (!Number.isFinite(n) || !Number.isInteger(n)) {
      throw new Error('non_integer_number');
    }
    if (!Number.isSafeInteger(n)) {
      throw new Error('integer_out_of_range');
    }
    return String(n === 0 ? 0 : n);
  }
  if (Array.isArray(value)) {
    const arr = value as unknown[];
    const parts: string[] = [];
    for (let i = 0; i < arr.length; i++) {
      const item = arr[i];
      if (item === undefined || typeof item === 'function') {
        throw new Error('unsupported_value');
      }
      parts.push(canon(item, depth + 1));
    }
    return '[' + parts.join(',') + ']';
  }
  if (kind === 'object') {
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj).sort();
    const parts: string[] = [];
    for (let i = 0; i < keys.length; i++) {
      const key = keys[i];
      const item = obj[key];
      if (item === undefined || typeof item === 'function') {
        throw new Error('unsupported_value');
      }
      parts.push(escapeString(key) + ':' + canon(item, depth + 1));
    }
    return '{' + parts.join(',') + '}';
  }
  throw new Error('unsupported_value');
}

export function canonicalJson(value: unknown): CanonicalResult {
  try {
    return { ok: true, value: canon(value, 0), error: '' };
  } catch (e) {
    const message = e instanceof Error ? e.message : 'canonicalization_failed';
    return { ok: false, value: '', error: message };
  }
}
