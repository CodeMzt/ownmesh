// SPDX-License-Identifier: GPL-3.0-or-later
// Single-file download/upload helpers using the system document picker and
// NativeBridge.files().downloadToFd/uploadFromFd. Caller retains and closes the
// borrowed fd in finally. The picker owns the saved document. Keep the
// original upload descriptor through a name conflict.

import { common, wantConstant } from '@kit.AbilityKit';
import { picker, fileIo as fs } from '@kit.CoreFileKit';
import { BridgeResult, getNativeBridge } from './NativeBridge';
import {
  DEFAULT_SSH_PORT,
  RemoteEntry,
  isSafeRemoteSegment,
  joinRemotePath,
  normalizeRemotePath,
  targetEndpointHost,
} from './RemoteDirectory';
import { VerifiedTarget } from './VerifiedInventory';
import {
  TransferOutcomeKind,
  isValidUploadName,
  savedLocation,
  suggestRename,
  transferOutcomeKind,
} from '../core/fileTransfer';

interface DownloadRequest {
  target_id: string;
  host: string;
  port: number;
  ssh_host_fingerprint: string;
  path: string;
}

interface UploadRequest {
  target_id: string;
  host: string;
  port: number;
  ssh_host_fingerprint: string;
  dest_rel_dir: string;
  dest_name: string;
}

export interface DownloadResult {
  outcome: TransferOutcomeKind;
  messageKey: string;
  savedUri: string;
  savedName: string;
  savedFolder: string;
  cleanupWarning: boolean;
}

export interface PendingUpload {
  handle: fs.File;
  originalName: string;
  suggestedName: string;
  destDir: string;
  target: VerifiedTarget;
}

export interface UploadResult {
  outcome: TransferOutcomeKind;
  messageKey: string;
  conflictName: string;
  pending: PendingUpload | null;
}

function closeQuietly(file: fs.File | null): void {
  if (file !== null) {
    try {
      fs.closeSync(file);
    } catch (_e) {
      // Ignore close failures after transfer completion or abort.
    }
  }
}

export function closePendingUpload(pending: PendingUpload | null): void {
  if (pending !== null) {
    closeQuietly(pending.handle);
  }
}

export async function openSavedDocument(ctx: common.UIAbilityContext, uri: string): Promise<boolean> {
  if (uri.length === 0) {
    return false;
  }
  try {
    await ctx.startAbility({
      action: 'ohos.want.action.viewData',
      uri: uri,
      flags: wantConstant.Flags.FLAG_AUTH_READ_URI_PERMISSION,
    });
    return true;
  } catch (_e) {
    return false;
  }
}

function mapTransferMessageKey(outcome: TransferOutcomeKind, isUpload: boolean): string {
  if (outcome === 'done') return isUpload ? 'files.uploadDone' : 'files.downloadDone';
  if (outcome === 'cancelled') return 'files.transferCancelled';
  if (outcome === 'conflict') return 'files.transferExists';
  if (outcome === 'unavailable') return 'files.engineNotLinkedBody';
  if (outcome === 'denied') return 'files.permissionDenied';
  if (outcome === 'invalid') return 'files.transferInvalidFile';
  if (outcome === 'interrupted') return 'files.transferInterrupted';
  return 'files.transferFailed';
}

function nameFromUri(uri: string): string {
  const slash: number = uri.lastIndexOf('/');
  const tail: string = slash >= 0 ? uri.substring(slash + 1) : uri;
  const query: number = tail.indexOf('?');
  const raw: string = query >= 0 ? tail.substring(0, query) : tail;
  try {
    return decodeURIComponent(raw);
  } catch (_e) {
    return raw;
  }
}

function downloadFail(outcome: TransferOutcomeKind, messageKey: string, cleanupWarning: boolean = false): DownloadResult {
  return {
    outcome: outcome,
    messageKey: messageKey,
    savedUri: '',
    savedName: '',
    savedFolder: '',
    cleanupWarning: cleanupWarning,
  };
}

function uploadFail(outcome: TransferOutcomeKind, messageKey: string): UploadResult {
  return {
    outcome: outcome,
    messageKey: messageKey,
    conflictName: '',
    pending: null,
  };
}

export async function downloadDocument(
  ctx: common.UIAbilityContext,
  target: VerifiedTarget,
  directory: string,
  file: RemoteEntry,
  onFd: (fd: number) => boolean,
): Promise<DownloadResult> {
  if (target.grant.files !== 'read' && target.grant.files !== 'write') {
    return downloadFail('denied', 'files.permissionDenied');
  }
  if (file.isDirectory || !isSafeRemoteSegment(file.name)) {
    return downloadFail('invalid', 'files.transferInvalidFile');
  }
  const host: string = targetEndpointHost(target);
  const joined: string | null = joinRemotePath(directory, file.name);
  const wirePath: string | null = joined !== null ? normalizeRemotePath(joined) : null;
  if (target.target_id.length === 0 || host.length === 0 || target.ssh_host_fingerprint.length === 0 ||
    wirePath === null || wirePath.length === 0 || wirePath.startsWith('/')) {
    return downloadFail('failed', 'files.transferFailed');
  }
  let handle: fs.File | null = null;
  let savedUri: string = '';
  let emptyDestination: boolean = false;
  let completed: boolean = false;
  let notified: boolean = false;
  let result: DownloadResult = downloadFail('failed', 'files.transferFailed');
  try {
    const opts: picker.DocumentSaveOptions = new picker.DocumentSaveOptions();
    opts.newFileNames = [file.name];
    const uris: Array<string> = await new picker.DocumentViewPicker(ctx).save(opts);
    if (uris === undefined || uris.length === 0 || uris[0].length === 0) {
      result = downloadFail('cancelled', 'files.transferCancelled');
      return result;
    }
    savedUri = uris[0];
    // The default save picker resolves name conflicts and supplies a document.
    // Open only this grant. Never create, truncate or unlink a returned path.
    handle = fs.openSync(savedUri, fs.OpenMode.READ_WRITE | fs.OpenMode.NOFOLLOW);
    const stat: fs.Stat = fs.statSync(handle.fd);
    if (!stat.isFile()) {
      result = downloadFail('invalid', 'files.transferInvalidFile');
      return result;
    }
    if (stat.size !== 0) {
      result = downloadFail('conflict', 'files.transferExists');
      return result;
    }
    emptyDestination = true;
    const req: DownloadRequest = {
      target_id: target.target_id, host: host, port: DEFAULT_SSH_PORT,
      ssh_host_fingerprint: target.ssh_host_fingerprint, path: wirePath,
    };
    if (!onFd(handle.fd)) {
      result = downloadFail('cancelled', 'files.transferCancelled');
      return result;
    }
    notified = true;
    const res: BridgeResult = await getNativeBridge().files().downloadToFd(JSON.stringify(req), handle.fd);
    if (res.ok && res.code === 'ok') {
      completed = true;
      const loc = savedLocation(savedUri);
      result = {
        outcome: 'done',
        messageKey: 'files.downloadDone',
        savedUri: savedUri,
        savedName: loc.name.length > 0 ? loc.name : file.name,
        savedFolder: loc.folder,
        cleanupWarning: false,
      };
      return result;
    }
    const kind: TransferOutcomeKind = transferOutcomeKind(res.code);
    result = downloadFail(kind, mapTransferMessageKey(kind, false));
    return result;
  } catch (_e) {
    result = downloadFail('failed', 'files.transferFailed');
    return result;
  } finally {
    if (notified) {
      try {
        onFd(-1);
      } catch (_e) {
        // Ignore callback failures during cleanup.
      }
    }
    if (!completed && emptyDestination && handle !== null) {
      result.cleanupWarning = true;
    }
    closeQuietly(handle);
  }
}

async function runUploadWithHandle(
  handle: fs.File,
  target: VerifiedTarget,
  destDir: string,
  destName: string,
  onFd: (fd: number) => boolean,
): Promise<UploadResult> {
  const host: string = targetEndpointHost(target);
  let keepOpen: boolean = false;
  let notified: boolean = false;
  try {
    const req: UploadRequest = {
      target_id: target.target_id, host: host, port: DEFAULT_SSH_PORT,
      ssh_host_fingerprint: target.ssh_host_fingerprint, dest_rel_dir: destDir, dest_name: destName,
    };
    if (!onFd(handle.fd)) {
      return uploadFail('cancelled', 'files.transferCancelled');
    }
    notified = true;
    const res: BridgeResult = await getNativeBridge().files().uploadFromFd(JSON.stringify(req), handle.fd);
    if (res.ok && res.code === 'ok') {
      return { outcome: 'done', messageKey: 'files.uploadDone', conflictName: '', pending: null };
    }
    const kind: TransferOutcomeKind = transferOutcomeKind(res.code);
    if (kind === 'conflict') {
      keepOpen = true;
      return {
        outcome: 'conflict',
        messageKey: 'files.transferExists',
        conflictName: destName,
        pending: {
          handle: handle,
          originalName: destName,
          suggestedName: suggestRename(destName),
          destDir: destDir,
          target: target,
        },
      };
    }
    return uploadFail(kind, mapTransferMessageKey(kind, true));
  } catch (_e) {
    return uploadFail('failed', 'files.transferFailed');
  } finally {
    if (notified) {
      try {
        onFd(-1);
      } catch (_e) {
        // Ignore callback failures during cleanup.
      }
    }
    if (!keepOpen) {
      closeQuietly(handle);
    }
  }
}

export async function uploadDocument(
  ctx: common.UIAbilityContext,
  target: VerifiedTarget,
  directory: string,
  onFd: (fd: number) => boolean,
): Promise<UploadResult> {
  if (target.grant.files !== 'write') {
    return uploadFail('denied', 'files.permissionReadOnly');
  }
  const host: string = targetEndpointHost(target);
  const destDir: string | null = normalizeRemotePath(directory);
  if (target.target_id.length === 0 || host.length === 0 || target.ssh_host_fingerprint.length === 0 ||
    destDir === null) {
    return uploadFail('failed', 'files.transferFailed');
  }
  let handle: fs.File | null = null;
  try {
    const opts: picker.DocumentSelectOptions = new picker.DocumentSelectOptions();
    opts.maxSelectNumber = 1;
    opts.selectMode = picker.DocumentSelectMode.FILE;
    const uris: Array<string> = await new picker.DocumentViewPicker(ctx).select(opts);
    if (uris === undefined || uris.length === 0 || uris[0].length === 0) {
      return uploadFail('cancelled', 'files.transferCancelled');
    }
    const uri: string = uris[0];
    handle = fs.openSync(uri, fs.OpenMode.READ_ONLY);
    const stat: fs.Stat = fs.statSync(handle.fd);
    if (!stat.isFile()) {
      closeQuietly(handle);
      return uploadFail('invalid', 'files.transferInvalidFile');
    }
    const candidateName: string = handle.name.length > 0 && handle.name.indexOf('/') < 0 &&
      handle.name.indexOf('\\') < 0 ? handle.name : nameFromUri(uri);
    if (!isSafeRemoteSegment(candidateName) || !isValidUploadName(candidateName)) {
      closeQuietly(handle);
      return uploadFail('invalid', 'files.transferInvalidFile');
    }
    const opened: fs.File = handle;
    handle = null;
    return await runUploadWithHandle(opened, target, destDir, candidateName, onFd);
  } catch (_e) {
    closeQuietly(handle);
    return uploadFail('failed', 'files.transferFailed');
  }
}

export async function retryUploadDocument(
  pending: PendingUpload,
  destName: string,
  onFd: (fd: number) => boolean,
): Promise<UploadResult> {
  if (pending.target.grant.files !== 'write') {
    closePendingUpload(pending);
    return uploadFail('denied', 'files.permissionReadOnly');
  }
  if (!isSafeRemoteSegment(destName) || !isValidUploadName(destName)) {
    return {
      outcome: 'invalid',
      messageKey: 'files.transferInvalidFile',
      conflictName: pending.originalName,
      pending: pending,
    };
  }
  // runFileTransfer seeks to zero on every attempt. Reopening the URI here
  // could silently send a replacement document after a name conflict.
  return runUploadWithHandle(pending.handle, pending.target, pending.destDir, destName, onFd);
}
