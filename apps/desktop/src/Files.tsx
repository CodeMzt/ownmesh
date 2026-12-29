import { memo, useCallback, useImperativeHandle, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { invoke } from '@tauri-apps/api/core';
import { listen } from '@tauri-apps/api/event';
import { Button, buttonClass } from '@/components/ui/Button';
import { ConfirmDialog } from '@/components/ui/ConfirmDialog';
import { MenuButton } from '@/components/ui/Menu';
import { StatusPill } from '@/components/ui/Badge';
import { Icon } from '@/components/icons';
import { useI18n } from '@/i18n';
import { desktopLeaveGuard } from '@/app/router';
import { codeOf, desktop, type FileEntry, type FileSession, type Target } from './bridge';

type RateLimitPreset = 'unlimited' | '256k' | '1m' | '4m' | '10m';
type TransferState =
  | 'queued'
  | 'active'
  | 'verifying'
  | 'paused'
  | 'needs_reselect'
  | 'completed'
  | 'failed'
  | 'cancelled';

interface RootView {
  root_id: string;
  display_name: string;
}

interface FolderSelection {
  selection_id: string;
  display_name: string;
}

interface TransferItem {
  transfer_id: string;
  direction: 'upload' | 'download';
  state: TransferState;
  display_name: string;
  peer_id: string;
  local_root_id: string;
  bytes_transferred: number;
  total_bytes: number;
  rate_limit: RateLimitPreset;
  journal_id?: string;
  error_code?: string;
  reason?: string;
  updated_at: number;
}

interface JournalSummary {
  journal_id: string;
  local_root_id: string;
  direction: 'upload' | 'download';
  state: string;
  total_size: number;
  bytes_committed: number;
  updated_at: number;
  peer_id: string;
}

interface JournalScanResult {
  journals: JournalSummary[];
  corrupt_count: number;
}

interface TrashEntry {
  trash_id: string;
  original_name: string;
  trashed_at: string;
  kind: 'file' | 'dir';
}

interface PickedUpload {
  root_id: string;
  name: string;
  file: string;
}

const RATE_OPTIONS: { value: RateLimitPreset; label: string; zhLabel: string }[] = [
  { value: 'unlimited', label: 'Unlimited', zhLabel: '不限速' },
  { value: '256k', label: '256 KiB/s', zhLabel: '256 KiB/s' },
  { value: '1m', label: '1 MiB/s', zhLabel: '1 MiB/s' },
  { value: '4m', label: '4 MiB/s', zhLabel: '4 MiB/s' },
  { value: '10m', label: '10 MiB/s', zhLabel: '10 MiB/s' },
];

function formatBytes(bytes: number, numbers: Intl.NumberFormat) {
  if (!Number.isFinite(bytes) || bytes < 0) return '0 B';
  return numbers.format(Math.floor(bytes)) + ' B';
}

function release(session: FileSession | null) {
  if (session) void desktop.closeFiles(session.session_id).catch(() => undefined);
}

function transferError(err: unknown, describe: (err: unknown, zh: boolean) => string, zh: boolean): string {
  switch (codeOf(err)) {
    case 'NOT_IMPLEMENTED':
      return zh ? '传输操作在当前版本尚未启用。' : 'Transfer operations are not enabled yet.';
    case 'DESTINATION_EXISTS':
      return zh ? '目标文件已存在，未覆盖。请改名后再传输。' : 'Destination already exists. Nothing was overwritten. Rename and try again.';
    case 'UPLOAD_UNCONFIRMED':
      return zh ? '请先刷新目标文件夹，检查文件是否已保存。' : 'Refresh the destination folder and check the file before uploading again.';
    case 'SOURCE_CHANGED':
      return zh ? '源文件已变更，请重新开始传输。' : 'Source file changed. Restart the transfer.';
    case 'DIGEST_MISMATCH':
      return zh ? '文件校验失败，已丢弃临时文件。' : 'SHA-256 verification failed. Temporary file discarded.';
    case 'NO_SPACE':
      return zh ? '存储空间不足。' : 'Not enough storage space.';
    case 'QUEUE_FULL':
      return zh ? '传输队列已满（最多 32 项）。' : 'Transfer queue is full (max 32 items).';
    case 'JOURNAL_RESELECT_REQUIRED':
      return zh ? '请重新选择本地文件夹以继续传输。' : 'Re-select the local folder to resume this transfer.';
    case 'JOURNAL_KEY_MISSING': case 'JOURNAL_KEY_INVALID': case 'VAULT_UNAVAILABLE':
      return zh ? '无法读取续传密钥。请检查系统凭据库，再重试。' : 'Cannot read the transfer key. Check the system vault and retry.';
    case 'TRANSFER_RESTART_REQUIRED':
      return zh ? '需要从头重新开始此传输。' : 'This transfer must be restarted from the beginning.';
    case 'TRANSFER_EXPIRED':
      return zh ? '传输会话已过期，请重新开始。' : 'Transfer session expired. Start again.';
    case 'NOT_FOUND':
      return zh ? '未找到目标文件或目录。' : 'File or folder not found.';
    case 'INVALID_INPUT':
      return zh ? '输入名称或路径无效。' : 'Invalid name or relative path.';
    default:
      return describe(err, zh);
  }
}

function isSingleUploadRoot(rootId: string): boolean {
  return rootId.startsWith('upload_');
}

function journalStateLabel(state: string, rootId: string, zh: boolean): string {
  if (state === 'needs_reselect') {
    return isSingleUploadRoot(rootId)
      ? (zh ? '需重选原文件' : 'Needs original file')
      : (zh ? '需重选目录' : 'Needs folder');
  }
  if (state === 'verifying') return zh ? '待校验' : 'Pending verification';
  return zh ? '待继续' : 'Ready to resume';
}

function stateLabel(state: TransferState, zh: boolean, localRootId?: string): string {
  switch (state) {
    case 'queued': return zh ? '排队中' : 'Queued';
    case 'active': return zh ? '传输中' : 'Active';
    case 'verifying': return zh ? '校验中' : 'Verifying';
    case 'paused': return zh ? '已暂停' : 'Paused';
    case 'needs_reselect':
      return localRootId && isSingleUploadRoot(localRootId)
        ? (zh ? '需重选原文件' : 'Needs original file')
        : (zh ? '需重选目录' : 'Needs folder');
    case 'completed': return zh ? '已完成' : 'Completed';
    case 'failed': return zh ? '失败' : 'Failed';
    case 'cancelled': return zh ? '已取消' : 'Cancelled';
  }
}

function revealRowActions(node: HTMLDivElement | null) {
  node?.scrollIntoView?.({ block: 'nearest' });
}

function stateTone(state: TransferState): 'neutral' | 'ok' | 'warn' | 'danger' {
  switch (state) {
    case 'completed': return 'ok';
    case 'active': case 'verifying': case 'queued': return 'neutral';
    case 'paused': case 'needs_reselect': return 'warn';
    case 'failed': case 'cancelled': return 'danger';
  }
}

type Operation = 'rename' | 'copy' | 'delete';
interface DirectoryActions {
  browse(entry: FileEntry): void;
  download(entry: FileEntry): void;
  toggle(name: string | null): void;
  edit(entry: FileEntry, kind: Operation): void;
  trash(entry: FileEntry): void;
  submit(name: string): void;
}

const DirectoryRow = memo(function DirectoryRow({
  entry, numbers, dates, zh, canWrite, busy, expanded, operation, actions,
}: {
  entry: FileEntry; numbers: Intl.NumberFormat; dates: Intl.DateTimeFormat;
  zh: boolean; canWrite: boolean; busy: boolean; expanded: boolean;
  operation: Operation | null; actions: { current: DirectoryActions };
}) {
  const toggle = useRef<HTMLButtonElement>(null);
  const { name, size_bytes: bytes, modified_unix_s: modified } = entry;
  const dismiss = () => {
    actions.current.toggle(null);
    toggle.current?.focus();
  };
  return <>
    <tr>
      <td>{entry.directory
        ? <button type="button" onClick={() => actions.current.browse(entry)}>
            <Icon name="chevron-right" size={16} /><bdi>{name}</bdi>
          </button>
        : <span><Icon name="file-text" size={16} /><bdi>{name}</bdi></span>}</td>
      <td>{bytes && /^\d{1,20}$/.test(bytes) ? numbers.format(BigInt(bytes)) + ' B' : '—'}</td>
      <td>{modified === null ? '—' : dates.format(modified * 1000)}</td>
      <td className="desk-files-row-cell">
        <div className="desk-files-row-actions">
          {!entry.directory && <Button size="sm" variant="ghost" icon="download"
            onClick={() => actions.current.download(entry)}>{zh ? '下载' : 'Download'}</Button>}
          {canWrite && <button ref={toggle} type="button" className="desk-row-toggle"
            aria-label={zh ? `${name} 更多操作` : `More actions for ${name}`}
            aria-expanded={expanded || !!operation} disabled={busy}
            onClick={() => actions.current.toggle(expanded || operation ? null : name)}
            onKeyDown={e => { if (e.key === 'Escape' && expanded) dismiss(); }}>
            <Icon name="more" />
          </button>}
        </div>
      </td>
    </tr>
    {canWrite && (expanded || operation) && <tr className="desk-row-tools"
      onKeyDown={e => { if (e.key === 'Escape' && !e.nativeEvent.isComposing && !busy) dismiss(); }}>
      <td colSpan={4}>
        {operation
          ? <EntryEditor operation={operation} entry={entry} zh={zh} busy={busy} dismiss={dismiss}
              submit={value => actions.current.submit(value)} />
          : <div className="desk-bar__actions" role="group" aria-label={name} ref={revealRowActions}>
              <Button size="sm" variant="ghost" icon="pencil" disabled={busy}
                onClick={() => actions.current.edit(entry, 'rename')}>{zh ? '重命名' : 'Rename'}</Button>
              {!entry.directory && <Button size="sm" variant="ghost" icon="copy" disabled={busy}
                onClick={() => actions.current.edit(entry, 'copy')}>{zh ? '复制' : 'Copy'}</Button>}
              <Button size="sm" variant="ghost" icon="trash" disabled={busy}
                onClick={() => actions.current.trash(entry)}>{zh ? '移入回收站' : 'Trash'}</Button>
              <Button size="sm" variant="ghost" icon="x-circle" disabled={busy}
                onClick={() => actions.current.edit(entry, 'delete')}>{zh ? '删除' : 'Delete'}</Button>
            </div>}
      </td>
    </tr>}
  </>;
});

function EntryEditor({ operation, entry, zh, busy, dismiss, submit }: {
  operation: Operation; entry: FileEntry; zh: boolean; busy: boolean;
  dismiss(): void; submit(value: string): void;
}) {
  const deleting = operation === 'delete';
  const [name, setName] = useState(operation === 'copy' ? entry.name + '.copy' : entry.name);
  const field = useRef<HTMLInputElement>(null);
  const cancel = useRef<HTMLButtonElement>(null);
  useLayoutEffect(() => {
    const input = field.current;
    if (!input) { cancel.current?.focus(); return; }
    input.focus();
    const dot = entry.name.lastIndexOf('.');
    input.setSelectionRange(0, !entry.directory && dot > 0 && operation === 'rename' ? dot : input.value.length);
  }, [entry, operation]);
  const label = deleting ? (zh ? '删除' : 'Delete')
    : operation === 'rename' ? (zh ? '重命名' : 'Rename') : (zh ? '复制' : 'Copy');
  return <div className="desk-entry-editor" role="group" aria-label={label} ref={revealRowActions}>
    {deleting ? <span>{zh ? '永久删除 “' : 'Permanently delete "'}<bdi>{entry.name}</bdi>{zh ? '”？' : '"?'}</span> : <>
      <span>{label}</span>
      <input ref={field} className="desk-files-input" type="text" value={name} disabled={busy}
        onChange={e => setName(e.target.value)} aria-label={zh ? '目标名称' : 'Destination name'}
        onKeyDown={e => {
          if (e.key === 'Enter' && !e.nativeEvent.isComposing && name.trim() && !busy) submit(name);
        }} />
    </>}
    <Button size="sm" variant={deleting ? 'danger' : 'primary'} disabled={busy || (!deleting && !name.trim())}
      onClick={() => submit(name)}>
      {deleting ? (zh ? '确认删除' : 'Confirm delete') : (zh ? '确定' : 'Confirm')}
    </Button>
    <button type="button" ref={cancel} className={buttonClass('ghost', 'sm')} disabled={busy} onClick={dismiss}>
      {zh ? '取消' : 'Cancel'}
    </button>
  </div>;
}

export function Files({ target, describe, browseOnEntry }: {
  target: Target; describe: (err: unknown, zh: boolean) => string; browseOnEntry?: boolean;
}) {
  const { locale } = useI18n();
  const zh = locale === 'zh-CN';
  const session = useRef<FileSession | null>(null);
  const request = useRef(0);
  const listing = useRef<Promise<void> | null>(null);
  const opener = useRef<Element | null>(null);
  const listener = useRef<Promise<(() => void) | null> | null>(null);
  const latestTarget = useRef(target);
  latestTarget.current = target;
  const enqueueInFlight = useRef(false);
  const uploadFolders = useRef(new Map<string, string>());

  const [pending, setPending] = useState(false);
  const [entries, setEntries] = useState<FileEntry[] | null>(null);
  const [path, setPath] = useState<string[]>([]);
  const [error, setError] = useState('');
  const [readOnly, setReadOnly] = useState(target.grant.files !== 'write');

  // Transfer queue / roots / journal state (all populated lazily on explicit user action).
  const [showTransfers, setShowTransfers] = useState(false);
  const [transferNotice, setTransferNotice] = useState('');
  const [defaultRate, setDefaultRate] = useState<RateLimitPreset>('unlimited');
  const [roots, setRoots] = useState<RootView[]>([]);
  const [selectedRootId, setSelectedRootId] = useState('');
  const [queue, setQueue] = useState<TransferItem[]>([]);
  const [leave, setLeave] = useState<(() => void) | null>(null);
  const unfinished = queue.some(item => item.state !== 'completed' && item.state !== 'cancelled' && item.state !== 'failed');
  // Intercept only user actions. Expiry and revoked grants must still close
  // the session immediately, discarding any pending destination with it.
  const confirmLeave = (proceed: () => void) => {
    if (!unfinished && !enqueueInFlight.current) return false;
    setLeave(() => proceed);
    return true;
  };
  useImperativeHandle(desktopLeaveGuard, () => confirmLeave);
  const [journals, setJournals] = useState<JournalSummary[]>([]);
  const [corruptCount, setCorruptCount] = useState(0);
  const [uploadLocalRel, setUploadLocalRel] = useState('');
  const [uploadRemoteName, setUploadRemoteName] = useState('');
  const [pickedUpload, setPickedUpload] = useState<PickedUpload | null>(null);

  // File-op state (strictly gated on !readOnly).
  const [newFolderOpen, setNewFolderOpen] = useState(false);
  const [newFolderName, setNewFolderName] = useState('');
  const [expandedEntry, setExpandedEntry] = useState<string | null>(null);
  const [opTarget, setOpTarget] = useState<{ kind: Operation; entry: FileEntry } | null>(null);
  const numbers = useMemo(() => new Intl.NumberFormat(locale), [locale]);
  const dates = useMemo(
    () => new Intl.DateTimeFormat(locale, { dateStyle: 'medium', timeStyle: 'short' }), [locale],
  );
  const [trashEntries, setTrashEntries] = useState<TrashEntry[] | null>(null);
  const [busyOp, setBusyOp] = useState(false);

  const detachProgress = () => {
    void listener.current?.then(remove => remove?.()).catch(() => undefined);
    listener.current = null;
  };

  const ensureProgressListener = () => {
    const owner = session.current;
    if (!owner) return null;
    listener.current ??= listen<TransferItem>('transfer-progress', ({ payload }) => {
      if (owner !== session.current || !payload?.transfer_id || payload.peer_id !== owner.target_id) return;
      setQueue(prev => {
        const idx = prev.findIndex(item => item.transfer_id === payload.transfer_id);
        if (idx === -1) return [...prev, payload];
        const next = [...prev];
        next[idx] = payload;
        return next;
      });
    }).catch(err => {
      if (owner === session.current) {
        listener.current = null;
        setTransferNotice(transferError(err, describe, zh));
      }
      return null;
    });
    return listener.current;
  };

  // Dispatch can emit active or completed before the queued IPC reply arrives.
  const rememberTransfer = (item: TransferItem, directory = path.join('/')) => {
    if (item.direction === 'upload') uploadFolders.current.set(item.transfer_id, directory);
    // Reconcile even if the final event arrived before we knew its destination.
    setQueue(prev => prev.some(x => x.transfer_id === item.transfer_id) ? [...prev] : [...prev, item]);
  };

  const clear = () => {
    request.current++;
    listing.current = null;
    opener.current = null;
    uploadFolders.current.clear();
    enqueueInFlight.current = false;
    detachProgress();
    release(session.current);
    session.current = null;
  };

  const stop = () => {
    clear();
    setLeave(null);
    setEntries(null);
    setPath([]);
    setError('');
    setTransferNotice('');
    setPending(false);
    setReadOnly(target.grant.files !== 'write');
    setShowTransfers(false);
    setQueue([]);
    setRoots([]);
    setSelectedRootId('');
    setUploadLocalRel('');
    setUploadRemoteName('');
    setPickedUpload(null);
    setJournals([]);
    setCorruptCount(0);
    setTrashEntries(null);
    setNewFolderOpen(false);
    setBusyOp(false);
    setNewFolderName('');
    setExpandedEntry(null);
    setOpTarget(null);
  };

  useLayoutEffect(() => {
    if (browseOnEntry) {
      const id = request.current;
      queueMicrotask(() => {
        if (id === request.current && !document.hidden) void browse([]);
      });
    }
    window.addEventListener('pagehide', stop);
    return () => { clear(); window.removeEventListener('pagehide', stop); };
  }, []);

  const joinRemote = (name: string) => (path.length ? [...path, name].join('/') : name);

  // The native file browser accepts one list at a time. A navigation can replace
  // a pending upload refresh, but must wait for the active read to release its lock.
  const readDirectory = async (parts: string[], id: number) => {
    if (listing.current) await listing.current;
    const owner = session.current;
    if (!owner || id !== request.current) return;
    const read = desktop.list(owner, parts.join('/')).then(next => {
      if (id !== request.current) return;
      setPath(parts);
      setEntries(next);
      setError('');
    }).catch(err => {
      if (owner !== session.current) return;
      if (entries && ['NOT_FOUND', 'INPUT_TOO_LARGE', 'FILES_BUSY'].includes(codeOf(err))) {
        if (id !== request.current) return;
      } else {
        // A revoked grant or lost transport invalidates even newer queued reads.
        stop();
      }
      setError(transferError(err, describe, zh));
    });
    listing.current = read;
    await read;
    if (listing.current === read) listing.current = null;
  };

  useLayoutEffect(() => {
    const active = session.current;
    const folders = uploadFolders.current;
    if (pending || busyOp || !active || !folders.size || active.target_id !== target.target_id) return;
    const directory = path.join('/');
    let refresh = false;
    for (const item of queue) {
      if (item.state !== 'completed' && item.state !== 'cancelled') continue;
      if (item.state === 'completed' && folders.get(item.transfer_id) === directory) refresh = true;
      folders.delete(item.transfer_id);
    }
    if (!refresh) return;
    // Update rows in place without closing the editor or changing the user's navigation.
    void readDirectory(path, ++request.current);
  }, [queue, path, pending, busyOp, target.target_id, describe, zh]);

  const focusFolder = useCallback((folder: HTMLElement | null) => {
    // Browse becomes Disconnect. Don't leave Enter on it or steal a new focus.
    if (!folder || !opener.current) return;
    if (!document.hidden && document.activeElement === opener.current) folder.focus({ preventScroll: true });
    opener.current = null;
  }, []);

  const browse = async (parts: string[], from: Element = document.body) => {
    const id = ++request.current;
    if (parts.join('/') !== path.join('/')) setTrashEntries(null);
    setExpandedEntry(null);
    setOpTarget(null);
    setNewFolderOpen(false);
    setPending(true);
    setError('');
    try {
      if (!session.current) {
        opener.current = from;
        const connected = await desktop.openFiles(target.target_id);
        if (id !== request.current) return release(connected);
        session.current = connected;
        if (connected.target_id !== target.target_id) throw { code: 'GRANT_DENIED' };
        if (target.grant.files !== 'write' && !connected.read_only) throw { code: 'GRANT_DENIED' };
        setReadOnly(connected.read_only || target.grant.files !== 'write');
      }
      await readDirectory(parts, id);
    } catch (err) {
      if (id !== request.current) return;
      stop();
      setError(describe(err, zh));
    } finally {
      if (id === request.current) setPending(false);
    }
  };

  const loadRoots = async () => {
    const active = session.current;
    if (!active) return;
    try {
      const list = (await invoke<RootView[]>('files_list_roots')).filter(r => !isSingleUploadRoot(r.root_id));
      if (active !== session.current) return;
      setRoots(list);
      setSelectedRootId(prev => prev && list.some(r => r.root_id === prev) ? prev : list[0]?.root_id ?? '');
    } catch (err) {
      if (active === session.current) setTransferNotice(transferError(err, describe, zh));
    }
  };

  const loadJournals = async () => {
    const owner = session.current;
    if (!owner) return;
    setShowTransfers(true);
    setTransferNotice('');
    try {
      const scan = await invoke<JournalScanResult>('journal_scan');
      if (owner !== session.current) return;
      setJournals(scan.journals.filter(j => j.peer_id === owner.target_id && (!readOnly || j.direction === 'download')));
      setCorruptCount(scan.corrupt_count);
    } catch (err) {
      if (owner === session.current) setTransferNotice(transferError(err, describe, zh));
    }
  };

  const openTransfers = () => {
    const next = !showTransfers;
    setShowTransfers(next);
    if (next) {
      void ensureProgressListener();
      void loadRoots();
    }
  };

  const pickLocalFolder = async (replaceRootId?: string): Promise<RootView | null> => {
    const active = session.current;
    if (!active) return null;
    setTransferNotice('');
    try {
      const selected = await invoke<FolderSelection | null>('files_pick_local_folder', {
        root_id: replaceRootId ?? null,
      });
      if (!selected || active !== session.current) return null;
      const root = replaceRootId
        ? await invoke<RootView>('files_reselect_root', {
            root_id: replaceRootId,
            selection_id: selected.selection_id,
          })
        : await invoke<RootView>('files_register_root', {
            selection_id: selected.selection_id,
          });
      if (active !== session.current) return null;
      if (!(replaceRootId && isSingleUploadRoot(replaceRootId)) && !isSingleUploadRoot(root.root_id)) {
        setRoots(prev => {
          const filtered = prev.filter(r => r.root_id !== root.root_id);
          return [...filtered, root];
        });
        setSelectedRootId(root.root_id);
      }
      return root;
    } catch (err) {
      if (active === session.current) setTransferNotice(transferError(err, describe, zh));
      return null;
    }
  };

  const handlePickUpload = async () => {
    const active = session.current;
    const ownerTarget = latestTarget.current;
    if (!active || readOnly || ownerTarget.grant.files !== 'write' || enqueueInFlight.current) return;
    enqueueInFlight.current = true;
    setTransferNotice('');
    try {
      const picked = await desktop.pickUpload();
      if (!picked || session.current !== active || latestTarget.current.target_id !== ownerTarget.target_id ||
        latestTarget.current.grant.files !== 'write' || active.read_only) {
        return;
      }
      if (!picked.root_id || !picked.file || picked.file.includes('/') || picked.file.includes('\\')) {
        setTransferNotice(transferError({ code: 'INVALID_INPUT' }, describe, zh));
        return;
      }
      setPickedUpload({
        root_id: picked.root_id,
        name: picked.name || picked.root_id,
        file: picked.file,
      });
      setUploadLocalRel(picked.file);
      setUploadRemoteName(picked.file);
      setShowTransfers(true);
      void ensureProgressListener();
    } catch (err) {
      if (session.current === active) setTransferNotice(transferError(err, describe, zh));
    } finally {
      if (session.current === active) enqueueInFlight.current = false;
    }
  };

  const enqueueTransfer = async (
    direction: 'upload' | 'download',
    localRelPath: string,
    remoteRelPath: string,
    oneTimeRootId?: string,
  ): Promise<boolean> => {
    const active = session.current;
    const ownerTarget = latestTarget.current;
    if (!active || enqueueInFlight.current) return false;
    if (direction === 'upload' && (readOnly || active.read_only || ownerTarget.grant.files !== 'write')) return false;
    if (direction === 'download' && (ownerTarget.grant.files === 'deny' || oneTimeRootId)) return false;
    enqueueInFlight.current = true;
    setTransferNotice('');
    try {
      let rootId = oneTimeRootId || selectedRootId;
      if (!rootId) {
        const picked = await pickLocalFolder();
        if (!picked) return false;
        rootId = picked.root_id;
      }
      const currentTarget = latestTarget.current;
      if (session.current !== active ||
        active.target_id !== ownerTarget.target_id ||
        currentTarget.target_id !== ownerTarget.target_id ||
        (direction === 'upload' && (active.read_only || currentTarget.grant.files !== 'write')) ||
        (direction === 'download' && currentTarget.grant.files === 'deny')) {
        return false;
      }
      setShowTransfers(true);
      if (!await ensureProgressListener() || session.current !== active) return false;
      const item = await invoke<TransferItem>('files_enqueue', {
        request: {
          session_id: active.session_id,
          direction,
          local_root_id: rootId,
          local_rel_path: localRelPath,
          remote_rel_path: remoteRelPath,
          rate_limit: defaultRate,
        },
      });
      if (active === session.current) {
        rememberTransfer(item, remoteRelPath.slice(0, Math.max(0, remoteRelPath.lastIndexOf('/'))));
        return true;
      }
      return false;
    } catch (err) {
      if (session.current === active) setTransferNotice(transferError(err, describe, zh));
      return false;
    } finally {
      if (session.current === active) enqueueInFlight.current = false;
    }
  };

  const clearPickedUpload = () => {
    setPickedUpload(null);
    setUploadLocalRel('');
    setUploadRemoteName('');
  };

  const confirmUpload = async () => {
    const remote = uploadRemoteName.trim();
    if (!remote) return;
    if (pickedUpload) {
      const ok = await enqueueTransfer('upload', pickedUpload.file, joinRemote(remote), pickedUpload.root_id);
      if (ok) clearPickedUpload();
      return;
    }
    const local = uploadLocalRel.trim();
    if (!local) return;
    await enqueueTransfer('upload', local, joinRemote(remote));
  };

  const controlTransfer = async (
    transferId: string,
    change: { action: 'pause' | 'resume' | 'cancel' | 'retry' } | { preset: RateLimitPreset },
  ) => {
    const active = session.current;
    if (!active) return;
    setTransferNotice('');
    try {
      const command = 'action' in change ? 'files_control' : 'files_set_rate_limit';
      const updated = await invoke<TransferItem>(command, { transfer_id: transferId, ...change });
      if (active !== session.current) return;
      setQueue(prev => prev.map(item => item.transfer_id === transferId ? updated : item));
    } catch (err) {
      if (active === session.current) setTransferNotice(transferError(err, describe, zh));
    }
  };

  const reselectForItem = async (item: TransferItem) => {
    const root = await pickLocalFolder(item.local_root_id);
    if (!root) return;
    await controlTransfer(item.transfer_id, { action: 'resume' });
  };

  const resumeJournal = async (journal: JournalSummary) => {
    const active = session.current;
    if (!active || enqueueInFlight.current || journal.peer_id !== active.target_id || (readOnly && journal.direction === 'upload')) return;
    enqueueInFlight.current = true;
    setTransferNotice('');
    try {
      if (journal.state === 'needs_reselect' && !await pickLocalFolder(journal.local_root_id)) return;
      if (active !== session.current || !await ensureProgressListener() || active !== session.current) return;
      const item = await invoke<TransferItem>('files_resume_journal', {
        session_id: active.session_id,
        journal_id: journal.journal_id,
        rate_limit: defaultRate,
      });
      if (active !== session.current) return;
      rememberTransfer(item);
      setJournals(prev => prev.filter(j => j.journal_id !== journal.journal_id));
    } catch (err) {
      if (active === session.current) setTransferNotice(transferError(err, describe, zh));
    } finally {
      if (active === session.current) enqueueInFlight.current = false;
    }
  };

  const runManage = async (action: string, payload: Record<string, unknown>) => {
    const active = session.current;
    if (!active || readOnly || pending) return null;
    // A write may finish after navigation. Only its original directory
    // may refresh or show the resulting action panel.
    const id = request.current;
    setBusyOp(true);
    setTransferNotice('');
    try {
      const result = await invoke<unknown>('files_manage', {
        session_id: active.session_id,
        action,
        payload,
      });
      return active === session.current && id === request.current ? result : null;
    } catch (err) {
      if (active === session.current && id === request.current) setTransferNotice(transferError(err, describe, zh));
      return null;
    } finally {
      if (active === session.current) setBusyOp(false);
    }
  };

  const handleMkdir = async () => {
    const trimmed = newFolderName.trim();
    if (!trimmed) return;
    const res = await runManage('mkdir', { path: joinRemote(trimmed) });
    if (res !== null) {
      setNewFolderOpen(false);
      setNewFolderName('');
      await browse(path);
    }
  };

  const handleEntryOp = async (opValue: string) => {
    if (!opTarget) return;
    const src = joinRemote(opTarget.entry.name);
    if (opTarget.kind === 'delete') {
      const res = await runManage('delete', { path: src });
      if (res !== null) {
        setOpTarget(null);
        await browse(path);
      }
      return;
    }
    const trimmed = opValue.trim();
    if (!trimmed) return;
    const res = await runManage(opTarget.kind, { src, dst: joinRemote(trimmed) });
    if (res !== null) {
      setOpTarget(null);
      await browse(path);
    }
  };

  const handleTrash = async (entry: FileEntry) => {
    const res = await runManage('trash', { path: joinRemote(entry.name) });
    if (res !== null) await browse(path);
  };

  const openTrash = async () => {
    const res = await runManage('list_trash', { dir: path.join('/') }) as { entries?: TrashEntry[] } | null;
    if (res && Array.isArray(res.entries)) {
      setTrashEntries(res.entries);
    }
  };

  const restoreTrash = async (trashId: string) => {
    const res = await runManage('restore', { trash_id: trashId });
    if (res !== null) {
      setTrashEntries(prev => prev?.filter(item => item.trash_id !== trashId) ?? null);
      await browse(path);
    }
  };

  const canWrite = !readOnly && entries !== null;

  // File progress and inventory updates don't invalidate directory rows. Handlers
  // still use the latest committed destination, rate limit and current session.
  const currentActions = {
    browse: (entry: FileEntry) => browse([...path, entry.name]),
    download: (entry: FileEntry) => enqueueTransfer('download', entry.name, joinRemote(entry.name)),
    toggle: (name: string | null) => {
      setExpandedEntry(name);
      setOpTarget(null);
      setNewFolderOpen(false);
    },
    edit: (entry: FileEntry, kind: Operation) => {
      setExpandedEntry(null);
      setOpTarget({ kind, entry });
    },
    trash: (entry: FileEntry) => {
      setExpandedEntry(null);
      void handleTrash(entry);
    },
    submit: handleEntryOp,
  };
  const actions = useRef(currentActions);
  useLayoutEffect(() => { actions.current = currentActions; });

  return <div className="desk-files">
    <div className="desk-bar desk-files-bar">
      <StatusPill tone={readOnly ? 'neutral' : 'ok'} icon="shield-check">
        {readOnly ? (zh ? '只读' : 'Read only') : (zh ? '可读写' : 'Read & write')}
      </StatusPill>
      <div className="desk-bar__actions desk-files-actions">
        {canWrite && <Button icon="upload" variant="primary" size="sm" disabled={busyOp || pending}
          onClick={() => { void handlePickUpload(); }}>
          {zh ? '上传文件' : 'Upload file'}
        </Button>}
        {entries && <Button icon="list" variant={showTransfers ? 'secondary' : 'ghost'} size="sm"
          aria-expanded={showTransfers} onClick={openTransfers}>
          {queue.length > 0
            ? (zh ? `传输队列 (${queue.length})` : `Transfers (${queue.length})`)
            : (zh ? '传输队列' : 'Transfers')}
        </Button>}
        {entries && <Button icon="refresh" variant="ghost" size="sm" disabled={pending || busyOp} onClick={() => browse(path)}>
          {zh ? '刷新' : 'Refresh'}
        </Button>}
        {canWrite && (
          <MenuButton
            label={zh ? '更多文件操作' : 'More folder actions'}
            items={[
              { id: 'mkdir', label: zh ? '新建文件夹' : 'New folder', icon: 'plus', disabled: busyOp || pending,
                onSelect: () => { setExpandedEntry(null); setNewFolderOpen(v => !v); setOpTarget(null); } },
              { id: 'trash', label: zh ? '回收站' : 'Trash bin', icon: 'trash', disabled: busyOp || pending,
                onSelect: () => { void openTrash(); } },
            ]}
          />
        )}
        {entries || pending
          ? <Button icon="x" size="sm" onClick={() => { if (!confirmLeave(stop)) stop(); }}>
              {entries ? (zh ? '断开' : 'Disconnect') : (zh ? '取消' : 'Cancel')}
            </Button>
          : <Button icon="file-text" size="sm" variant="primary" onClick={e => browse([], e.currentTarget)}>
              {zh ? '浏览文件' : 'Browse files'}
            </Button>}
      </div>
    </div>

    {unfinished && <small className="desk-files-location" role="status">
      {zh ? '离开此页会中断未完成的传输。' : 'Leaving this page interrupts unfinished transfers.'}
    </small>}
    {leave && <ConfirmDialog open title={zh ? '离开文件浏览？' : 'Leave files?'}
      body={zh ? '未完成的传输会中断。已经提交的文件仍可能保存到对方电脑。'
        : 'Unfinished transfers will stop. Files already submitted may still be saved on the other computer.'}
      initialFocus="cancel" confirmLabel={zh ? '离开' : 'Leave'}
      onCancel={() => setLeave(null)} onConfirm={() => { setLeave(null); leave(); }} />}
    {error && <p role="alert" className="desk-error">{error}</p>}
    {transferNotice && <p role="alert" className="desk-error">{transferNotice}</p>}

    {canWrite && newFolderOpen && (
      <div className="desk-bar desk-files-bar desk-files-inline-bar" role="region" aria-label={zh ? '新建文件夹' : 'New folder'}>
        <input
          className="desk-files-input"
          type="text"
          value={newFolderName}
          onChange={e => setNewFolderName(e.target.value)}
          placeholder={zh ? '文件夹名称' : 'Folder name'}
          aria-label={zh ? '文件夹名称' : 'Folder name'}
        />
        <div className="desk-bar__actions">
          <Button size="sm" variant="primary" disabled={busyOp || !newFolderName.trim()} onClick={handleMkdir}>
            {zh ? '创建' : 'Create'}
          </Button>
          <Button size="sm" variant="ghost" onClick={() => { setNewFolderOpen(false); setNewFolderName(''); }}>
            {zh ? '取消' : 'Cancel'}
          </Button>
        </div>
      </div>
    )}

    {canWrite && trashEntries !== null && (
      <section aria-label={zh ? '回收站' : 'Trash bin'} className="desk-files-panel desk-table desk-files-meta-table">
        <div className="desk-bar desk-files-bar">
          <strong>{zh ? '回收站' : 'Trash bin'}</strong>
          <Button size="sm" variant="ghost" icon="x" onClick={() => setTrashEntries(null)}>
            {zh ? '关闭' : 'Close'}
          </Button>
        </div>
        {trashEntries.length === 0 ? <p role="status">{zh ? '回收站为空' : 'Trash is empty'}</p> : (
          <table>
            <thead><tr><th>{zh ? '原名称' : 'Original name'}</th><th>{zh ? '类型' : 'Kind'}</th><th>{zh ? '操作' : 'Action'}</th></tr></thead>
            <tbody>{trashEntries.map(item => (
              <tr key={item.trash_id}>
                <td><bdi>{item.original_name}</bdi></td>
                <td>{item.kind === 'dir' ? (zh ? '文件夹' : 'Folder') : (zh ? '文件' : 'File')}</td>
                <td>
                  <Button size="sm" variant="ghost" icon="rotate-ccw" disabled={busyOp || pending}
                    onClick={() => restoreTrash(item.trash_id)}>
                    {zh ? '恢复' : 'Restore'}
                  </Button>
                </td>
              </tr>
            ))}</tbody>
          </table>
        )}
      </section>
    )}

    {!entries || pending ? <div role="status" className="desk-empty" aria-busy={pending}>
      <Icon name={pending ? 'loader' : 'file-text'} size={34} strokeWidth={1.4} />
      {pending ? zh ? '正在读取目录…' : 'Loading directory…'
        : zh ? '浏览主机共享目录中的名称、大小和修改时间。' : 'Browse names, sizes and modification times in the shared folder.'}
    </div> : <>
      <nav className="desk-breadcrumb" aria-label={zh ? '目录路径' : 'Folder path'}>
        {[zh ? '共享目录' : 'Shared folder', ...path].map((name, i) =>
          <span key={i}>{i > 0 && <Icon name="chevron-right" size={14} />}
            {i === path.length
              ? <bdi aria-current="page" tabIndex={-1} ref={focusFolder}>{name}</bdi>
              : <button type="button" onClick={() => browse(path.slice(0, i))}><bdi>{name}</bdi></button>}
          </span>)}
      </nav>
      {entries.length === 0 ? <p className="desk-empty" role="status">{zh ? '空目录' : 'Empty folder'}</p> :
        <div key={path.join('/')} className="desk-table desk-files-list">
          <table>
            <thead><tr>
              <th>{zh ? '名称' : 'Name'}</th>
              <th>{zh ? '大小' : 'Size'}</th>
              <th>{zh ? '修改时间' : 'Modified'}</th>
              <th>{zh ? '操作' : 'Actions'}</th>
            </tr></thead>
            <tbody>{entries.map(entry => <DirectoryRow key={entry.name} entry={entry}
              numbers={numbers} dates={dates} zh={zh} canWrite={canWrite} busy={busyOp}
              expanded={expandedEntry === entry.name} operation={opTarget?.entry === entry ? opTarget.kind : null}
              actions={actions} />)}</tbody>
          </table>
        </div>}
    </>}

    {showTransfers && (
      <section className="desk-files-panel" aria-label={zh ? '传输队列' : 'Transfer queue'} data-testid="transfer-queue">
        <div className="desk-bar desk-files-bar">
          <strong>{zh ? '传输队列' : 'Transfer queue'}</strong>
          <div className="desk-bar__actions desk-files-actions">
            <label className="desk-files-field">
              <span>{zh ? '限速：' : 'Rate limit: '}</span>
              <select
                className="desk-files-select"
                aria-label={zh ? '默认限速' : 'Default rate limit'}
                value={defaultRate}
                onChange={e => setDefaultRate(e.target.value as RateLimitPreset)}
              >
                {RATE_OPTIONS.map(opt => (
                  <option key={opt.value} value={opt.value}>{zh ? opt.zhLabel : opt.label}</option>
                ))}
              </select>
            </label>
            <Button size="sm" variant="ghost" onClick={() => pickLocalFolder()}>
              {zh ? '选择本地文件夹' : 'Choose local folder'}
            </Button>
            <Button size="sm" variant="ghost" icon="clock" onClick={loadJournals}>
              {zh ? '加载待续传' : 'Load pending transfers'}
            </Button>
          </div>
        </div>

        {roots.length > 0 && (
          <div className="desk-bar desk-files-bar">
            <label className="desk-files-field">
              <span>{zh ? '本地目录：' : 'Local folder: '}</span>
              <select
                className="desk-files-select"
                aria-label={zh ? '本地目录' : 'Local folder'}
                value={selectedRootId}
                onChange={e => setSelectedRootId(e.target.value)}
              >
                {roots.map(root => (
                  <option key={root.root_id} value={root.root_id}>{root.display_name}</option>
                ))}
              </select>
            </label>
          </div>
        )}

        {canWrite && (
          <div className="desk-files-upload">
            {pickedUpload ? (
              <div className="desk-bar desk-files-bar" role="status">
                <span>
                  {zh ? `已选上传文件：${pickedUpload.file}（${pickedUpload.name}，仅本次上传使用）`
                    : `Selected upload: ${pickedUpload.file} (${pickedUpload.name}, single upload only)`}
                </span>
                <Button size="sm" variant="ghost" onClick={clearPickedUpload}>
                  {zh ? '取消选择' : 'Clear selection'}
                </Button>
              </div>
            ) : (
              <p className="desk-files-hint">
                {zh ? '可点“上传文件”自动回填，或手填本地相对路径后确认加入队列。'
                  : 'Use "Upload file" to prefill, or enter a local relative path and confirm below.'}
              </p>
            )}
            <div className="desk-files-upload-form">
              <input
                className="desk-files-input"
                type="text"
                value={pickedUpload ? pickedUpload.file : uploadLocalRel}
                readOnly={pickedUpload !== null}
                onChange={e => setUploadLocalRel(e.target.value)}
                placeholder={zh ? '本地相对路径' : 'Local relative path'}
                aria-label={zh ? '本地相对路径' : 'Local relative path'}
              />
              <input
                className="desk-files-input"
                type="text"
                value={uploadRemoteName}
                onChange={e => setUploadRemoteName(e.target.value)}
                placeholder={zh ? '远程文件名' : 'Remote file name'}
                aria-label={zh ? '远程文件名' : 'Remote file name'}
              />
              <Button
                size="sm"
                variant="primary"
                icon="upload"
                disabled={(!pickedUpload && !uploadLocalRel.trim()) || !uploadRemoteName.trim()}
                onClick={() => { void confirmUpload(); }}
              >
                {zh ? '加入上传队列' : 'Enqueue upload'}
              </Button>
            </div>
          </div>
        )}

        {queue.length === 0 ? (
          journals.length === 0 && <p role="status">{zh ? '当前没有传输任务。' : 'No transfers in queue.'}</p>
        ) : (
          <div className="desk-table desk-files-meta-table desk-transfer-queue">
            <table>
              <thead><tr>
                <th>{zh ? '文件' : 'File'}</th>
                <th>{zh ? '方向' : 'Direction'}</th>
                <th>{zh ? '状态' : 'State'}</th>
                <th>{zh ? '进度' : 'Progress'}</th>
                <th>{zh ? '限速' : 'Limit'}</th>
                <th>{zh ? '控制' : 'Controls'}</th>
              </tr></thead>
              <tbody>{queue.map(item => {
                const unconfirmed = item.error_code === 'UPLOAD_UNCONFIRMED';
                const committing = item.direction === 'upload' && item.state === 'verifying';
                const downloadFolder = item.direction === 'download'
                  ? roots.find(r => r.root_id === item.local_root_id)?.display_name
                  : undefined;
                return (
                <tr key={item.transfer_id}>
                  <td>
                    <bdi>{item.display_name}</bdi>
                    {item.state === 'completed' && downloadFolder && (
                      <small className="desk-files-location">
                        {zh ? `已保存到 ${downloadFolder}` : `Saved to ${downloadFolder}`}
                      </small>
                    )}
                  </td>
                  <td>{item.direction === 'upload' ? (zh ? '上传' : 'Upload') : (zh ? '下载' : 'Download')}</td>
                  <td className="desk-files-state">
                    <StatusPill tone={stateTone(item.state)}>{unconfirmed ? (zh ? '上传待确认' : 'Upload not confirmed')
                      : committing ? (zh ? '正在保存' : 'Saving') : stateLabel(item.state, zh, item.local_root_id)}</StatusPill>
                    {item.error_code && <small className="desk-files-error-detail">{transferError({ code: item.error_code }, describe, zh)}</small>}
                  </td>
                  <td>{formatBytes(item.bytes_transferred, numbers)} / {formatBytes(item.total_bytes, numbers)}</td>
                  <td>
                    <select
                      className="desk-files-select"
                      aria-label={zh ? `${item.display_name} 限速` : `${item.display_name} rate limit`}
                      value={item.rate_limit}
                      onChange={e => controlTransfer(item.transfer_id, { preset: e.target.value as RateLimitPreset })}
                    >
                      {RATE_OPTIONS.map(opt => (
                        <option key={opt.value} value={opt.value}>{zh ? opt.zhLabel : opt.label}</option>
                      ))}
                    </select>
                  </td>
                  <td>
                    <div className="desk-bar__actions desk-files-controls">
                      {(item.state === 'queued' || item.state === 'active') && (
                        <Button size="sm" variant="ghost" icon="pause"
                          onClick={() => controlTransfer(item.transfer_id, { action: 'pause' })}>
                          {zh ? '暂停' : 'Pause'}
                        </Button>
                      )}
                      {item.state === 'paused' && (
                        <Button size="sm" variant="ghost" icon="play"
                          onClick={() => controlTransfer(item.transfer_id, { action: 'resume' })}>
                          {zh ? '继续' : 'Resume'}
                        </Button>
                      )}
                      {item.state === 'needs_reselect' && (
                        <Button size="sm" variant="primary"
                          onClick={() => reselectForItem(item)}>
                          {isSingleUploadRoot(item.local_root_id)
                            ? (zh ? '选择原文件' : 'Select original file')
                            : (zh ? '重新选择文件夹' : 'Select local folder')}
                        </Button>
                      )}
                      {item.state === 'failed' && !unconfirmed && (
                        <Button size="sm" variant="ghost" icon="rotate-ccw"
                          onClick={() => controlTransfer(item.transfer_id, { action: 'retry' })}>
                          {zh ? '重试' : 'Retry'}
                        </Button>
                      )}
                      {!unconfirmed && !committing && item.state !== 'completed' && item.state !== 'cancelled' && (
                        <Button size="sm" variant="ghost" icon="x"
                          onClick={() => controlTransfer(item.transfer_id, { action: 'cancel' })}>
                          {zh ? '取消' : 'Cancel'}
                        </Button>
                      )}
                    </div>
                  </td>
                </tr>
              );})}</tbody>
            </table>
          </div>
        )}

        {(journals.length > 0 || corruptCount > 0) && (
          <div className="desk-files-panel desk-table desk-files-meta-table" role="region" aria-label={zh ? '断点续传记录' : 'Pending journals'}>
            {corruptCount > 0 && (
              <p role="alert" className="desk-error">
                {zh ? `发现 ${corruptCount} 条损坏的传输记录。` : `${corruptCount} corrupt transfer record(s) quarantined.`}
              </p>
            )}
            {journals.length > 0 && (
              <table>
                <thead><tr>
                  <th>{zh ? '方向' : 'Direction'}</th>
                  <th>{zh ? '状态' : 'State'}</th>
                  <th>{zh ? '已提交' : 'Committed'}</th>
                  <th>{zh ? '操作' : 'Action'}</th>
                </tr></thead>
                <tbody>{journals.map(j => (
                  <tr key={j.journal_id}>
                    <td>{j.direction === 'upload' ? (zh ? '上传' : 'Upload') : (zh ? '下载' : 'Download')}</td>
                    <td>{journalStateLabel(j.state, j.local_root_id, zh)}</td>
                    <td>{formatBytes(j.bytes_committed, numbers)} / {formatBytes(j.total_size, numbers)}</td>
                    <td>
                      <Button size="sm" variant="primary" onClick={() => resumeJournal(j)}>
                        {j.state === 'needs_reselect'
                          ? (isSingleUploadRoot(j.local_root_id)
                            ? (zh ? '选择原文件' : 'Select original file')
                            : (zh ? '重新选择文件夹' : 'Select local folder'))
                          : (zh ? '继续传输' : 'Resume transfer')}
                      </Button>
                    </td>
                  </tr>
                ))}</tbody>
              </table>
            )}
          </div>
        )}
      </section>
    )}
  </div>;
}
