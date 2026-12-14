// SPDX-License-Identifier: GPL-3.0-or-later
// File transfer queue state machine (docs/design/07 §3.7, 09 §3.5).
// Uploads use the host-owned ownmesh-transfer subsystem: the host allocates the
// opaque transfer_id; the client never sends, displays, or supplies host temp paths.
// Conflicts never overwrite: the caller must resolve Rename / Skip / Cancel.

export type TransferDirection = 'upload' | 'download';
export type TransferState =
  'queued' | 'transferring' | 'paused' | 'verifying' | 'completed' | 'failed' | 'canceled' | 'needs_reselect';
export type ConflictDecision = 'rename' | 'skip' | 'cancel';
export type ReselectOutcome = 'resumed' | 'restarted' | 'still_blocked';

export const MAX_QUEUE_DEPTH: number = 32;
export const RATE_LIMIT_OPTIONS_KIB: number[] = [256, 1024, 4096, 10240];

export interface TransferItem {
  id: string;
  displayName: string;
  direction: TransferDirection;
  state: TransferState;
  bytesTotal: number;
  bytesDone: number;
  transferId: string;
  conflict: string;
  conflictWith: string;
  reselectReason: string;
  errorCode: string;
  resumedFromPercent: number | null;
  restartedFromZero: boolean;
  skipped: boolean;
}

export interface TransferAddInput {
  displayName: string;
  direction: TransferDirection;
  bytesTotal: number;
}

export interface TransferAddResult {
  ok: boolean;
  reason: string;
  item: TransferItem | null;
}

export interface TransferMutation {
  ok: boolean;
  reason: string;
  item: TransferItem | null;
  abortTransferId: string;
}

function cloneItem(item: TransferItem): TransferItem {
  return {
    id: item.id,
    displayName: item.displayName,
    direction: item.direction,
    state: item.state,
    bytesTotal: item.bytesTotal,
    bytesDone: item.bytesDone,
    transferId: item.transferId,
    conflict: item.conflict,
    conflictWith: item.conflictWith,
    reselectReason: item.reselectReason,
    errorCode: item.errorCode,
    resumedFromPercent: item.resumedFromPercent,
    restartedFromZero: item.restartedFromZero,
    skipped: item.skipped,
  };
}

// Host internal temp/trash names must never be accepted from or shown to users.
export function isHostInternalName(name: string): boolean {
  return name.startsWith('.ownmesh-part-') || name.startsWith('.ownmesh-trash') || name.indexOf('.ownmesh-part-') >= 0 ||
    name.indexOf('.ownmesh-trash') >= 0;
}

// Validates a user-visible basename (new file name for conflict Rename or upload source name).
export function validateDisplayFileName(name: string): string {
  if (name.length === 0) {
    return 'empty';
  }
  if (name.length > 255) {
    return 'too_long';
  }
  if (name === '.' || name === '..') {
    return 'reserved';
  }
  if (name.indexOf('/') >= 0 || name.indexOf('\\') >= 0) {
    return 'path_separator';
  }
  for (let i = 0; i < name.length; i++) {
    const code = name.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) {
      return 'control_character';
    }
  }
  if (isHostInternalName(name)) {
    return 'host_internal_name';
  }
  const illegal = ':*?"<>|';
  for (let i = 0; i < illegal.length; i++) {
    if (name.indexOf(illegal.charAt(i)) >= 0) {
      return 'illegal_character';
    }
  }
  return '';
}

export function percentOf(item: TransferItem): number | null {
  if (item.bytesTotal <= 0) {
    return null;
  }
  const pct = Math.floor((item.bytesDone * 100) / item.bytesTotal);
  return pct < 0 ? 0 : (pct > 100 ? 100 : pct);
}

export function isTerminalState(state: TransferState): boolean {
  return state === 'completed' || state === 'canceled';
}

function isOpenForQueue(state: TransferState): boolean {
  return state !== 'completed' && state !== 'canceled';
}

export class TransferQueue {
  private items: TransferItem[];
  private counter: number;
  private rateLimitKiB: number | null;

  constructor() {
    this.items = [];
    this.counter = 0;
    this.rateLimitKiB = null;
  }

  snapshot(): TransferItem[] {
    const out: TransferItem[] = [];
    for (let i = 0; i < this.items.length; i++) {
      out.push(cloneItem(this.items[i]));
    }
    return out;
  }

  private find(id: string): TransferItem | null {
    for (let i = 0; i < this.items.length; i++) {
      if (this.items[i].id === id) {
        return this.items[i];
      }
    }
    return null;
  }

  openCount(): number {
    let count = 0;
    for (let i = 0; i < this.items.length; i++) {
      if (isOpenForQueue(this.items[i].state)) {
        count++;
      }
    }
    return count;
  }

  activeId(direction: TransferDirection): string {
    for (let i = 0; i < this.items.length; i++) {
      const item = this.items[i];
      if (item.direction === direction && (item.state === 'transferring' || item.state === 'verifying')) {
        return item.id;
      }
    }
    return '';
  }

  rateLimit(): number | null {
    return this.rateLimitKiB;
  }

  setRateLimit(kibPerSecond: number | null): boolean {
    if (kibPerSecond === null) {
      this.rateLimitKiB = null;
      return true;
    }
    if (RATE_LIMIT_OPTIONS_KIB.indexOf(kibPerSecond) < 0) {
      return false;
    }
    this.rateLimitKiB = kibPerSecond;
    return true;
  }

  add(input: TransferAddInput): TransferAddResult {
    if (this.openCount() >= MAX_QUEUE_DEPTH) {
      return { ok: false, reason: 'queue_full', item: null };
    }
    if (input.direction !== 'upload' && input.direction !== 'download') {
      return { ok: false, reason: 'invalid_direction', item: null };
    }
    if (!Number.isInteger(input.bytesTotal) || input.bytesTotal < 0) {
      return { ok: false, reason: 'invalid_size', item: null };
    }
    const nameIssue = validateDisplayFileName(input.displayName);
    if (nameIssue.length > 0) {
      return { ok: false, reason: nameIssue, item: null };
    }
    this.counter++;
    const item: TransferItem = {
      id: 'tr_' + this.counter,
      displayName: input.displayName,
      direction: input.direction,
      state: 'queued',
      bytesTotal: input.bytesTotal,
      bytesDone: 0,
      // transfer_id is assigned by the host via ownmesh-transfer begin/resume, never by the client.
      transferId: '',
      conflict: 'none',
      conflictWith: '',
      reselectReason: '',
      errorCode: '',
      resumedFromPercent: null,
      restartedFromZero: false,
      skipped: false,
    };
    this.items.push(item);
    this.schedule();
    return { ok: true, reason: '', item: cloneItem(item) };
  }

  private schedule(): void {
    // At most one active upload and one active download; FIFO within each direction.
    for (const direction of ['upload', 'download']) {
      if (this.activeId(direction as TransferDirection).length > 0) {
        continue;
      }
      for (let i = 0; i < this.items.length; i++) {
        const item = this.items[i];
        if (item.direction === direction && item.state === 'queued' && item.conflict !== 'pending') {
          item.state = 'transferring';
          item.errorCode = '';
          break;
        }
      }
    }
  }

  private freeSlot(id: string): void {
    const item = this.find(id);
    if (item !== null && (item.state === 'transferring' || item.state === 'verifying')) {
      this.schedule();
    } else {
      this.schedule();
    }
  }

  // Host-assigned opaque transfer id from ownmesh-transfer begin/resume.
  attachTransferId(id: string, transferId: string): boolean {
    const item = this.find(id);
    if (item === null || item.direction !== 'upload') {
      return false;
    }
    if (transferId.length === 0 || transferId.length > 128 || isHostInternalName(transferId)) {
      return false;
    }
    item.transferId = transferId;
    return true;
  }

  progress(id: string, bytesDone: number): boolean {
    const item = this.find(id);
    if (item === null || item.state !== 'transferring') {
      return false;
    }
    if (!Number.isFinite(bytesDone) || bytesDone < 0) {
      return false;
    }
    // Verification reflects host-side readback/commit; percent never moves backward.
    if (bytesDone < item.bytesDone) {
      return false;
    }
    const clamped = item.bytesTotal > 0 && bytesDone > item.bytesTotal ? item.bytesTotal : bytesDone;
    item.bytesDone = clamped;
    if (item.bytesTotal > 0 && clamped >= item.bytesTotal) {
      item.state = 'verifying';
    }
    return true;
  }

  complete(id: string): boolean {
    const item = this.find(id);
    if (item === null || (item.state !== 'verifying' && item.state !== 'transferring')) {
      return false;
    }
    if (item.bytesTotal > 0) {
      item.bytesDone = item.bytesTotal;
    }
    item.state = 'completed';
    item.errorCode = '';
    this.schedule();
    return true;
  }

  fail(id: string, errorCode: string): boolean {
    const item = this.find(id);
    if (item === null || (item.state !== 'transferring' && item.state !== 'verifying')) {
      return false;
    }
    item.state = 'failed';
    item.errorCode = errorCode;
    this.schedule();
    return true;
  }

  pause(id: string): boolean {
    const item = this.find(id);
    if (item === null || (item.state !== 'transferring' && item.state !== 'queued' && item.state !== 'verifying')) {
      return false;
    }
    item.state = 'paused';
    this.schedule();
    return true;
  }

  resume(id: string): TransferMutation {
    const item = this.find(id);
    if (item === null || item.state !== 'paused' || item.conflict === 'pending') {
      return { ok: false, reason: 'not_resumable', item: item !== null ? cloneItem(item) : null, abortTransferId: '' };
    }
    item.state = 'queued';
    this.schedule();
    return { ok: true, reason: '', item: cloneItem(item), abortTransferId: '' };
  }

  // Cancel confirms caller-side when bytes > 0; uploads return the opaque transfer id
  // so the caller sends host abort(transfer_id) and the host removes its temp.
  cancel(id: string): TransferMutation {
    const item = this.find(id);
    if (item === null || isTerminalState(item.state) || item.state === 'needs_reselect') {
      return { ok: false, reason: 'not_cancelable', item: item !== null ? cloneItem(item) : null, abortTransferId: '' };
    }
    const abortId = item.direction === 'upload' ? item.transferId : '';
    item.state = 'canceled';
    item.conflict = 'none';
    item.errorCode = '';
    this.schedule();
    return { ok: true, reason: '', item: cloneItem(item), abortTransferId: abortId };
  }

  retry(id: string): boolean {
    const item = this.find(id);
    if (item === null || (item.state !== 'failed' && item.state !== 'paused')) {
      return false;
    }
    // Failed transfers restart from zero; host temp handling stays on the host.
    item.bytesDone = 0;
    item.transferId = '';
    item.errorCode = '';
    item.conflict = 'none';
    item.state = 'queued';
    this.schedule();
    return true;
  }

  // Same-name destination: never overwrite. Item waits for Rename / Skip / Cancel.
  markConflict(id: string, existingName: string): boolean {
    const item = this.find(id);
    if (item === null || (item.state !== 'transferring' && item.state !== 'verifying')) {
      return false;
    }
    item.conflict = 'pending';
    item.conflictWith = existingName;
    item.state = 'paused';
    this.schedule();
    return true;
  }

  resolveConflict(id: string, decision: ConflictDecision, newName: string): TransferMutation {
    const item = this.find(id);
    if (item === null || item.conflict !== 'pending') {
      return { ok: false, reason: 'no_conflict', item: item !== null ? cloneItem(item) : null, abortTransferId: '' };
    }
    if (decision === 'rename') {
      const issue = validateDisplayFileName(newName);
      if (issue.length > 0 || newName === item.conflictWith) {
        return { ok: false, reason: issue.length > 0 ? issue : 'name_unchanged', item: cloneItem(item), abortTransferId: '' };
      }
      item.displayName = newName;
      item.conflict = 'none';
      item.conflictWith = '';
      // Re-enter the queue for host commit/rename path; no overwrite is attempted.
      item.state = 'queued';
      this.schedule();
      return { ok: true, reason: '', item: cloneItem(item), abortTransferId: '' };
    }
    const abortId = item.direction === 'upload' ? item.transferId : '';
    item.conflict = 'none';
    if (decision === 'skip') {
      item.state = 'canceled';
      item.skipped = true;
      this.schedule();
      return { ok: true, reason: 'skipped', item: cloneItem(item), abortTransferId: abortId };
    }
    item.state = 'canceled';
    this.schedule();
    return { ok: true, reason: '', item: cloneItem(item), abortTransferId: abortId };
  }

  // Root/URI grant missing or expired (or source file moved): item waits for user reselect.
  markNeedsReselect(id: string, reason: string): boolean {
    const item = this.find(id);
    if (item === null || isTerminalState(item.state) || item.state === 'needs_reselect') {
      return false;
    }
    item.state = 'needs_reselect';
    item.reselectReason = reason;
    this.schedule();
    return true;
  }

  // After the user selects the root/file again: resume only when the recomputed
  // binding hash and prefix digest match; a mismatched selection restarts from zero
  // (never a silent wrong-file resume) and clears the opaque host transfer id.
  reselect(id: string, rootOk: boolean, bindingMatches: boolean): ReselectOutcome {
    const item = this.find(id);
    if (item === null || item.state !== 'needs_reselect') {
      return 'still_blocked';
    }
    if (!rootOk) {
      item.reselectReason = 'root_permission_missing';
      return 'still_blocked';
    }
    item.reselectReason = '';
    if (bindingMatches) {
      const pct = percentOf(item);
      item.resumedFromPercent = pct !== null && pct > 0 ? pct : null;
      item.restartedFromZero = false;
      item.state = 'queued';
      this.schedule();
      return 'resumed';
    }
    item.bytesDone = 0;
    item.transferId = '';
    item.resumedFromPercent = null;
    item.restartedFromZero = true;
    item.state = 'queued';
    this.schedule();
    return 'restarted';
  }

  remove(id: string): boolean {
    for (let i = 0; i < this.items.length; i++) {
      const item = this.items[i];
      if (item.id !== id) {
        continue;
      }
      if (!isTerminalState(item.state) && item.state !== 'failed' && item.state !== 'needs_reselect') {
        return false;
      }
      this.items.splice(i, 1);
      return true;
    }
    return false;
  }

  pauseAll(): number {
    let changed = 0;
    for (let i = 0; i < this.items.length; i++) {
      const item = this.items[i];
      if (item.state === 'transferring' || item.state === 'queued' || item.state === 'verifying') {
        item.state = 'paused';
        changed++;
      }
    }
    return changed;
  }

  resumeAll(): number {
    let changed = 0;
    for (let i = 0; i < this.items.length; i++) {
      const item = this.items[i];
      if (item.state === 'paused' && item.conflict !== 'pending') {
        item.state = 'queued';
        changed++;
      }
    }
    this.schedule();
    return changed;
  }

  // Leaving the app pauses after the current chunk and shows "Transfer paused while away".
  pauseForBackground(): number {
    return this.pauseAll();
  }
}
