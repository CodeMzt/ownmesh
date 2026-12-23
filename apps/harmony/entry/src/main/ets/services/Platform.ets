// SPDX-License-Identifier: GPL-3.0-or-later
// Thin platform adapters (clipboard, document picker, QR scanner). Each adapter is
// explicit about failure; nothing here silently succeeds.

import { pasteboard, BusinessError } from '@kit.BasicServicesKit';
import { common } from '@kit.AbilityKit';
import { picker, fileIo as fs } from '@kit.CoreFileKit';
import { scanBarcode, scanCore } from '@kit.ScanKit';
import { util } from '@kit.ArkTS';
import { sha256Hex } from '../core/sha256';

export interface ClipboardRead {
  ok: boolean;
  text: string;
  reason: string;
}

export async function copyText(text: string): Promise<boolean> {
  try {
    const data: pasteboard.PasteData = pasteboard.createData(pasteboard.MIMETYPE_TEXT_PLAIN, text);
    const board: pasteboard.SystemPasteboard = pasteboard.getSystemPasteboard();
    await board.setData(data);
    return true;
  } catch (e) {
    return false;
  }
}

// Reads the local clipboard only when called from an explicit user action.
// HarmonyOS API 12+ gates SystemPasteboard.getData() behind the restricted ACL
// permission ohos.permission.READ_PASTEBOARD, which module.json5 intentionally
// omits to stay permission-minimal. Without that permission (or migrating the
// UI trigger to ArkUI's PasteButton security component), getData() throws
// BusinessError 201 and this adapter returns 'clipboard_permission_required'.
export async function readText(): Promise<ClipboardRead> {
  try {
    const board: pasteboard.SystemPasteboard = pasteboard.getSystemPasteboard();
    const data: pasteboard.PasteData = await board.getData();
    const count: number = data.getRecordCount();
    if (count <= 0) {
      return { ok: false, text: '', reason: 'empty' };
    }
    const record: pasteboard.PasteDataRecord = data.getRecord(0);
    const plain: string | undefined = record.plainText;
    if (plain === undefined || plain.length === 0) {
      return { ok: false, text: '', reason: 'empty' };
    }
    return { ok: true, text: plain, reason: '' };
  } catch (e) {
    const err = e as BusinessError;
    if (err !== undefined && err !== null && err.code === 201) {
      return { ok: false, text: '', reason: 'clipboard_permission_required' };
    }
    return { ok: false, text: '', reason: 'unavailable' };
  }
}

export interface FilePickResult {
  ok: boolean;
  text: string;
  reason: string;
}

// Picks one bundle file and reads at most maxBytes + 1 bytes so oversize input is
// rejected before parsing (manual bundle import cap is 8 KiB).
export async function pickTextFile(context: common.UIAbilityContext, maxBytes: number, suffixes: string[]): Promise<FilePickResult> {
  let file: fs.File | null = null;
  try {
    const options: picker.DocumentSelectOptions = new picker.DocumentSelectOptions();
    options.maxSelectNumber = 1;
    options.fileSuffixFilters = suffixes;
    const documentPicker: picker.DocumentViewPicker = new picker.DocumentViewPicker(context);
    const uris: Array<string> = await documentPicker.select(options);
    if (uris === undefined || uris.length === 0) {
      return { ok: false, text: '', reason: 'cancelled' };
    }
    file = fs.openSync(uris[0], fs.OpenMode.READ_ONLY);
    const stat: fs.Stat = fs.statSync(file.fd);
    if (stat.size > maxBytes) {
      fs.closeSync(file);
      file = null;
      return { ok: false, text: '', reason: 'too_large' };
    }
    const buffer: ArrayBuffer = new ArrayBuffer(Math.min(stat.size + 1, maxBytes + 1));
    const length: number = fs.readSync(file.fd, buffer);
    fs.closeSync(file);
    file = null;
    const decoder: util.TextDecoder = util.TextDecoder.create('utf-8', { ignoreBOM: true });
    const bytes: Uint8Array = new Uint8Array(buffer, 0, length);
    return { ok: true, text: decoder.decodeToString(bytes), reason: '' };
  } catch (e) {
    if (file !== null) {
      try {
        fs.closeSync(file);
      } catch (closeError) {
        // ignore close failures
      }
    }
    return { ok: false, text: '', reason: 'unavailable' };
  }
}

// Picks a local folder root. The UI receives only a deterministic,
// collision-resistant SHA-256 token; the raw URI stays in ephemeral process
// memory (`persisted: false`) until the files module persists verified grants,
// so entries disappear after restart (needs_reselect semantics).
const FOLDER_ROOT_DOMAIN: string = 'ownmesh-folder-root-v1\u0000';
const FOLDER_ROOT_TOKEN_HEX_LENGTH: number = 16;
const pickedFolderRoots: Map<string, string> = new Map<string, string>();

export function deriveFolderRootToken(uri: string): string {
  return 'root_' + sha256Hex(FOLDER_ROOT_DOMAIN + uri).substring(0, FOLDER_ROOT_TOKEN_HEX_LENGTH);
}

export function getPickedFolderUri(rootToken: string): string | null {
  const uri = pickedFolderRoots.get(rootToken);
  return uri !== undefined ? uri : null;
}

export function clearPickedFolderRoots(): void {
  pickedFolderRoots.clear();
}

export interface FolderPickResult {
  ok: boolean;
  rootToken: string;
  persisted: boolean;
  reason: string;
}

export async function pickFolder(context: common.UIAbilityContext): Promise<FolderPickResult> {
  try {
    const options: picker.DocumentSelectOptions = new picker.DocumentSelectOptions();
    options.maxSelectNumber = 1;
    options.selectMode = picker.DocumentSelectMode.FOLDER;
    const documentPicker: picker.DocumentViewPicker = new picker.DocumentViewPicker(context);
    const uris: Array<string> = await documentPicker.select(options);
    if (uris === undefined || uris.length === 0) {
      return { ok: false, rootToken: '', persisted: false, reason: 'cancelled' };
    }
    const uri: string = uris[0];
    if (uri === undefined || uri.length === 0) {
      return { ok: false, rootToken: '', persisted: false, reason: 'unavailable' };
    }
    const rootToken: string = deriveFolderRootToken(uri);
    pickedFolderRoots.set(rootToken, uri);
    return { ok: true, rootToken: rootToken, persisted: false, reason: '' };
  } catch (e) {
    return { ok: false, rootToken: '', persisted: false, reason: 'unavailable' };
  }
}

export interface ScanOutcome {
  ok: boolean;
  value: string;
  reason: string;
}

// QR scan via ScanKit; the scanned locator is only validated locally afterwards.
export async function scanJoinQr(context: common.UIAbilityContext): Promise<ScanOutcome> {
  try {
    const options: scanBarcode.ScanOptions = {
      scanTypes: [scanCore.ScanType.QR_CODE],
      enableMultiMode: false,
      enableAlbum: false,
    };
    const result: scanBarcode.ScanResult = await scanBarcode.startScanForResult(context, options);
    if (result === undefined || result === null || result.originalValue === undefined || result.originalValue.length === 0) {
      return { ok: false, value: '', reason: 'empty' };
    }
    return { ok: true, value: result.originalValue, reason: '' };
  } catch (e) {
    const err = e as BusinessError;
    const message: string = err !== undefined && err !== null && err.message !== undefined ? err.message.toLowerCase() : '';
    if (message.indexOf('cancel') >= 0) {
      return { ok: false, value: '', reason: 'cancelled' };
    }
    return { ok: false, value: '', reason: 'unavailable' };
  }
}
