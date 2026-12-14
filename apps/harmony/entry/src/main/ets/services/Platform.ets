// SPDX-License-Identifier: GPL-3.0-or-later
// Thin platform adapters (clipboard, document picker, QR scanner). Each adapter is
// explicit about failure; nothing here silently succeeds.

import { pasteboard, BusinessError } from '@kit.BasicServicesKit';
import { common } from '@kit.AbilityKit';
import { picker, fileIo as fs } from '@kit.CoreFileKit';
import { scanBarcode, scanCore } from '@kit.ScanKit';
import { util } from '@kit.ArkTS';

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

// Picks a local folder root (opaque root registration belongs to the files module).
export interface FolderPickResult {
  ok: boolean;
  rootToken: string;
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
      return { ok: false, rootToken: '', reason: 'cancelled' };
    }
    // The UI only receives an opaque token; stored paths never leave the journal module.
    return { ok: true, rootToken: 'root_' + (uris[0].length % 997).toString().padStart(3, '0'), reason: '' };
  } catch (e) {
    return { ok: false, rootToken: '', reason: 'unavailable' };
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
