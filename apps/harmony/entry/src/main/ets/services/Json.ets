// SPDX-License-Identifier: GPL-3.0-or-later
// Small defensive JSON access helpers for control-plane response parsing.
// Problem codes are mapped through i18n; server prose is never rendered.

export type JsonObject = Record<string, Object>;

export function parseJsonObject(text: string): JsonObject | null {
  try {
    const parsed: Object = JSON.parse(text) as Object;
    if (parsed === null || parsed === undefined || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return null;
    }
    return parsed as JsonObject;
  } catch (e) {
    return null;
  }
}

export function jsonStr(obj: JsonObject | null, key: string, fallback: string): string {
  if (obj === null) {
    return fallback;
  }
  const value: Object = obj[key];
  return typeof value === 'string' ? value as string : fallback;
}

export function jsonNum(obj: JsonObject | null, key: string, fallback: number): number {
  if (obj === null) {
    return fallback;
  }
  const value: Object = obj[key];
  return typeof value === 'number' ? value as number : fallback;
}

export function jsonBool(obj: JsonObject | null, key: string, fallback: boolean): boolean {
  if (obj === null) {
    return fallback;
  }
  const value: Object = obj[key];
  return typeof value === 'boolean' ? value as boolean : fallback;
}

export function jsonObj(obj: JsonObject | null, key: string): JsonObject | null {
  if (obj === null) {
    return null;
  }
  const value: Object = obj[key];
  if (value === null || value === undefined || typeof value !== 'object' || Array.isArray(value)) {
    return null;
  }
  return value as JsonObject;
}

export function jsonArr(obj: JsonObject | null, key: string): Object[] {
  if (obj === null) {
    return [];
  }
  const value: Object = obj[key];
  return Array.isArray(value) ? value as Object[] : [];
}

export function jsonObjArr(obj: JsonObject | null, key: string): JsonObject[] {
  const raw: Object[] = jsonArr(obj, key);
  const out: JsonObject[] = [];
  for (let i = 0; i < raw.length; i++) {
    const item: Object = raw[i];
    if (item !== null && item !== undefined && typeof item === 'object' && !Array.isArray(item)) {
      out.push(item as JsonObject);
    }
  }
  return out;
}

export function jsonStrArr(obj: JsonObject | null, key: string): string[] {
  const raw: Object[] = jsonArr(obj, key);
  const out: string[] = [];
  for (let i = 0; i < raw.length; i++) {
    const item: Object = raw[i];
    if (typeof item === 'string') {
      out.push(item as string);
    }
  }
  return out;
}

export function jsonHas(obj: JsonObject | null, key: string): boolean {
  return obj !== null && obj[key] !== undefined && obj[key] !== null;
}
