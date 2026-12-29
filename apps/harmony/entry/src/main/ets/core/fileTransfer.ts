// SPDX-License-Identifier: GPL-3.0-or-later
// Pure helpers for single-file transfers on mobile (07 §3.7): readable save
// location from a document URI, a non-overwriting rename suggestion, and the
// mapping from native transfer codes to one user-facing outcome.

export type TransferOutcomeKind =
  'done' | 'cancelled' | 'conflict' | 'interrupted' | 'invalid' | 'denied' | 'changed' | 'unavailable' | 'failed';

// Native codes from cabi/transfer_openharmony_huks.go and the host transfer manager.
export function transferOutcomeKind(code: string): TransferOutcomeKind {
  if (code === 'ok') return 'done';
  if (code === 'cancelled') return 'cancelled';
  if (code === 'destination_exists' || code === 'exists' || code === 'already_exists' || code === 'conflict') {
    return 'conflict';
  }
  if (code === 'unsupported' || code === 'native_not_linked') return 'unavailable';
  if (code === 'permission_denied' || code === 'policy_denied' || code === 'grant_denied') return 'denied';
  if (code === 'path_invalid' || code === 'fd_not_regular' || code === 'invalid_request' || code === 'name_invalid') {
    return 'invalid';
  }
  if (code === 'source_changed') return 'changed';
  if (code === 'digest_mismatch' || code === 'offset_mismatch' || code === 'invalid_response' ||
    code === 'fd_cleanup_failed' || code === 'fd_write_failed' || code === 'fd_read_failed' || code === 'fd_unavailable') {
    return 'failed';
  }
  // A lost reply cannot tell us whether the host already committed the file.
  return 'interrupted';
}

// "report.pdf" -> "report (1).pdf"; "archive.tar.gz" -> "archive (1).tar.gz";
// "notes (2).txt" -> "notes (3).txt". Hidden dot-files keep their leading dot.
export function suggestRename(name: string): string {
  let base = name;
  let ext = '';
  const lower = name.toLowerCase();
  const multi = ['.tar.gz', '.tar.bz2', '.tar.xz'];
  let matched = false;
  for (let i = 0; i < multi.length; i++) {
    if (lower.endsWith(multi[i]) && name.length > multi[i].length) {
      base = name.substring(0, name.length - multi[i].length);
      ext = name.substring(name.length - multi[i].length);
      matched = true;
      break;
    }
  }
  if (!matched) {
    const dot = name.lastIndexOf('.');
    if (dot > 0) {
      base = name.substring(0, dot);
      ext = name.substring(dot);
    }
  }
  const m = /^(.*) \((\d{1,6})\)$/.exec(base);
  if (m !== null) {
    return m[1] + ' (' + (Number(m[2]) + 1).toString() + ')' + ext;
  }
  return base + ' (1)' + ext;
}

// A destination name the host can accept: one safe segment within 240 bytes.
export function isValidUploadName(name: string): boolean {
  if (name.length === 0 || name.trim() !== name || name === '.' || name === '..') return false;
  if (/[\/\\\u0000-\u001f\u007f]/.test(name)) return false;
  if (name.toLowerCase().startsWith('.ownmesh-')) return false;
  let bytes = 0;
  for (const ch of name) {
    const cp = ch.codePointAt(0);
    const c = cp === undefined ? 0 : cp;
    bytes += c < 0x80 ? 1 : (c < 0x800 ? 2 : (c < 0x10000 ? 3 : 4));
  }
  return bytes <= 240;
}

function safeDecode(raw: string): string {
  try {
    return decodeURIComponent(raw);
  } catch (e) {
    return raw;
  }
}

// file://docs/storage/.../Download/a.txt -> { folder: "Download", name: "a.txt" }
export interface SavedLocation {
  folder: string;
  name: string;
}

export function savedLocation(uri: string): SavedLocation {
  let path = uri;
  const scheme = path.indexOf('://');
  if (scheme >= 0) {
    path = path.substring(scheme + 3);
    const slash = path.indexOf('/');
    path = slash >= 0 ? path.substring(slash) : '';
  }
  const query = path.indexOf('?');
  if (query >= 0) {
    path = path.substring(0, query);
  }
  const parts = path.split('/').filter((p: string) => p.length > 0).map((p: string) => safeDecode(p));
  const name = parts.length > 0 ? parts[parts.length - 1] : '';
  let start = 0;
  for (let i = 0; i + 1 < parts.length; i++) {
    if (parts[i] === 'currentUser' || parts[i] === 'Users') {
      start = i + 1;
    }
  }
  const folderParts = parts.slice(start, Math.max(start, parts.length - 1));
  return { folder: folderParts.join('/'), name: name };
}
