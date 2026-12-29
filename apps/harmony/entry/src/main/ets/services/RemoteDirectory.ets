// SPDX-License-Identifier: GPL-3.0-or-later
// Thin read-only SFTP directory helper over NativeBridge.files().listRemote().
// Go enforces full path, fingerprint, host, and SFTP rules.
import { JsonObject, parseJsonObject } from './Json';
import { BridgeResult, getNativeBridge } from './NativeBridge';
import { VerifiedTarget } from './VerifiedInventory';
import { normalizeRemoteError, remoteErrorSpec } from '../core/remote';

export interface DirectoryFailure {
  path: string;
  key: string;
}

export interface RemoteEntry {
  name: string;
  kind: string;
  isDirectory: boolean;
  size: number;
  mtime: number;
}

interface FilesListRequest {
  target_id: string;
  host: string;
  port: number;
  ssh_host_fingerprint: string;
  path: string;
}

export const DEFAULT_SSH_PORT: number = 22380;

export function isSafeRemoteSegment(s: string): boolean {
  return s.length > 0 && s !== '.' && s !== '..' && s.indexOf('/') < 0 && s.indexOf('\\') < 0;
}

export function targetEndpointHost(target: VerifiedTarget): string {
  return target.addresses.length > 0 ? target.addresses[0] : '';
}

export function normalizeRemotePath(raw: string): string | null {
  if (raw.length === 0 || raw === '/' || raw === '.') return '';
  const rel: string = raw.startsWith('/') ? raw.substring(1) : raw;
  if (rel.length === 0) return '';
  if (rel.startsWith('/') || rel.endsWith('/') || rel.indexOf('\\') >= 0 || rel.indexOf('//') >= 0) {
    return null;
  }
  const parts: string[] = rel.split('/');
  for (let i = 0; i < parts.length; i++) {
    if (!isSafeRemoteSegment(parts[i])) return null;
  }
  return rel;
}

export function displayRemotePath(raw: string): string {
  const norm: string | null = normalizeRemotePath(raw);
  return norm === null || norm.length === 0 ? '/' : '/' + norm;
}

export function parentRemotePath(raw: string): string {
  const norm: string | null = normalizeRemotePath(raw);
  if (norm === null || norm.length === 0) return '/';
  const slash: number = norm.lastIndexOf('/');
  return slash < 0 ? '/' : '/' + norm.substring(0, slash);
}

export function joinRemotePath(parent: string, name: string): string | null {
  const normParent: string | null = normalizeRemotePath(parent);
  if (normParent === null || !isSafeRemoteSegment(name)) return null;
  return normParent.length === 0 ? '/' + name : '/' + normParent + '/' + name;
}

function parseEntries(payload: string, expectedPath: string): RemoteEntry[] | null {
  const obj: JsonObject | null = parseJsonObject(payload);
  if (obj === null || typeof obj['path'] !== 'string' || (obj['path'] as string) !== expectedPath) return null;
  if (!Array.isArray(obj['entries'])) return null;
  const items: Object[] = obj['entries'] as Object[];
  const out: RemoteEntry[] = [];
  for (let i = 0; i < items.length; i++) {
    const raw: Object = items[i];
    if (raw === null || raw === undefined || typeof raw !== 'object' || Array.isArray(raw)) return null;
    const e: JsonObject = raw as JsonObject;
    const name: Object = e['name'];
    const kind: Object = e['kind'];
    const isDir: Object = e['is_directory'];
    const size: Object = e['size'];
    const mtime: Object = e['mtime'];
    if (typeof name !== 'string' || !isSafeRemoteSegment(name as string) || (kind !== 'dir' && kind !== 'file') ||
      typeof isDir !== 'boolean' || (kind === 'dir') !== (isDir as boolean) ||
      typeof size !== 'number' || !Number.isSafeInteger(size as number) || (size as number) < 0 ||
      typeof mtime !== 'number' || !Number.isSafeInteger(mtime as number) || (mtime as number) < 0) {
      return null;
    }
    out.push({ name: name as string, kind: kind as string, isDirectory: isDir as boolean, size: size as number, mtime: mtime as number });
  }
  return out;
}

// Return only a known local message key on failure, never a server message.
function directoryError(code: string): string {
  // SFTP reads may fail after an authenticated connection was established.
  if (code === 'io_error') return 'files.directoryInterrupted';
  if (code === 'not_found') return 'files.directoryNotFound';
  if (code === 'permission_denied' || code === 'policy_denied') return 'errors.forbidden';
  if (code === 'grant_denied') return 'files.permissionDenied';
  const reason = normalizeRemoteError(code);
  switch (reason) {
    case 'handshake_timeout':
    case 'connection_failed':
    case 'transport_lost':
    case 'ssh_auth_failed':
    case 'lease_expired':
    case 'host_key_mismatch':
      return remoteErrorSpec(reason).i18nKey;
    default:
      return 'files.remotePathUnavailable';
  }
}

export async function readRemoteDirectory(target: VerifiedTarget, path: string, sessionId: string): Promise<RemoteEntry[] | string> {
  if (target.grant.files !== 'read' && target.grant.files !== 'write') return 'files.permissionDenied';
  const host: string = targetEndpointHost(target);
  const relPath: string | null = normalizeRemotePath(path);
  if (relPath === null || target.target_id.length === 0 || host.length === 0 || target.ssh_host_fingerprint.length === 0) {
    return 'files.remotePathUnavailable';
  }
  const req: FilesListRequest = {
    target_id: target.target_id, host: host, port: DEFAULT_SSH_PORT, ssh_host_fingerprint: target.ssh_host_fingerprint, path: relPath,
  };
  try {
    const res: BridgeResult = await getNativeBridge().files().listRemote(sessionId, JSON.stringify(req));
    if (!res.ok || res.code !== 'ok') return directoryError(res.code);
    return parseEntries(res.payload, relPath) ?? 'files.remotePathUnavailable';
  } catch (e) { return 'files.remotePathUnavailable'; }
}
