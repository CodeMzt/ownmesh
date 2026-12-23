import { useLayoutEffect, useRef, useState } from 'react';
import { invoke } from '@tauri-apps/api/core';
import { listen } from '@tauri-apps/api/event';
import { Button } from '@/components/ui/Button';
import { StatusPill } from '@/components/ui/Badge';
import { Icon } from '@/components/icons';
import { useI18n } from '@/i18n';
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

const RATE_OPTIONS: { value: RateLimitPreset; label: string; zhLabel: string }[] = [
  { value: 'unlimited', label: 'Unlimited', zhLabel: '不限速' },
  { value: '256k', label: '256 KiB/s', zhLabel: '256 KiB/s' },
  { value: '1m', label: '1 MiB/s', zhLabel: '1 MiB/s' },
  { value: '4m', label: '4 MiB/s', zhLabel: '4 MiB/s' },
  { value: '10m', label: '10 MiB/s', zhLabel: '10 MiB/s' },
];

function size(bytes: string | null, locale: string) {
  if (!bytes || !/^\d{1,20}$/.test(bytes)) return '—';
  return new Intl.NumberFormat(locale).format(BigInt(bytes)) + ' B';
}

function formatBytes(bytes: number, locale: string) {
  if (!Number.isFinite(bytes) || bytes < 0) return '0 B';
  return new Intl.NumberFormat(locale).format(Math.floor(bytes)) + ' B';
}

function date(value: number | null, locale: string) {
  if (value == null) return '—';
  return new Intl.DateTimeFormat(locale, { dateStyle: 'medium', timeStyle: 'short' }).format(value * 1000);
}

function release(session: FileSession | null) {
  if (session) void desktop.closeFiles(session.session_id).catch(() => undefined);
}

function transferError(err: unknown, describe: (err: unknown, zh: boolean) => string, zh: boolean): string {
  switch (codeOf(err)) {
    case 'NOT_IMPLEMENTED':
      return zh ? '传输操作在当前版本尚未启用。' : 'Transfer operations are not enabled yet.';
    case 'DESTINATION_EXISTS':
      return zh ? '目标文件已存在，未覆盖。' : 'Destination already exists. Nothing was overwritten.';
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

function stateLabel(state: TransferState, zh: boolean): string {
  switch (state) {
    case 'queued': return zh ? '排队中' : 'Queued';
    case 'active': return zh ? '传输中' : 'Active';
    case 'verifying': return zh ? '校验中' : 'Verifying';
    case 'paused': return zh ? '已暂停' : 'Paused';
    case 'needs_reselect': return zh ? '需重选目录' : 'Needs folder';
    case 'completed': return zh ? '已完成' : 'Completed';
    case 'failed': return zh ? '失败' : 'Failed';
    case 'cancelled': return zh ? '已取消' : 'Cancelled';
  }
}

function stateTone(state: TransferState): 'neutral' | 'ok' | 'warn' | 'danger' {
  switch (state) {
    case 'completed': return 'ok';
    case 'active': case 'verifying': case 'queued': return 'neutral';
    case 'paused': case 'needs_reselect': return 'warn';
    case 'failed': case 'cancelled': return 'danger';
  }
}

export function Files({ target, describe }: { target: Target; describe: (err: unknown, zh: boolean) => string }) {
  const { locale } = useI18n();
  const zh = locale === 'zh-CN';
  const session = useRef<FileSession | null>(null);
  const request = useRef(0);
  const unlistenRef = useRef<(() => void) | null>(null);
  const listeningRef = useRef(false);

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
  const [journals, setJournals] = useState<JournalSummary[]>([]);
  const [corruptCount, setCorruptCount] = useState(0);
  const [uploadLocalRel, setUploadLocalRel] = useState('');
  const [uploadRemoteName, setUploadRemoteName] = useState('');

  // File-op state (strictly gated on !readOnly).
  const [newFolderOpen, setNewFolderOpen] = useState(false);
  const [newFolderName, setNewFolderName] = useState('');
  const [opTarget, setOpTarget] = useState<{ kind: 'rename' | 'copy' | 'delete'; entry: FileEntry } | null>(null);
  const [opValue, setOpValue] = useState('');
  const [trashEntries, setTrashEntries] = useState<TrashEntry[] | null>(null);
  const [busyOp, setBusyOp] = useState(false);

  const detachProgress = () => {
    listeningRef.current = false;
    unlistenRef.current?.();
    unlistenRef.current = null;
  };

  const ensureProgressListener = () => {
    if (listeningRef.current) return;
    listeningRef.current = true;
    void Promise.resolve(
      listen<TransferItem>('transfer-progress', ({ payload }) => {
        if (!payload || !payload.transfer_id) return;
        setQueue(prev => {
          const idx = prev.findIndex(item => item.transfer_id === payload.transfer_id);
          if (idx === -1) return [...prev, payload];
          const next = [...prev];
          next[idx] = payload;
          return next;
        });
      }),
    )
      .then(unlisten => {
        if (!listeningRef.current) {
          unlisten?.();
          return;
        }
        unlistenRef.current = typeof unlisten === 'function' ? unlisten : null;
      })
      .catch(() => {
        listeningRef.current = false;
      });
  };

  const clear = () => {
    request.current++;
    detachProgress();
    release(session.current);
    session.current = null;
  };

  const stop = () => {
    clear();
    setEntries(null);
    setPath([]);
    setError('');
    setTransferNotice('');
    setPending(false);
    setReadOnly(target.grant.files !== 'write');
    setShowTransfers(false);
    setQueue([]);
    setJournals([]);
    setCorruptCount(0);
    setTrashEntries(null);
    setNewFolderOpen(false);
    setOpTarget(null);
  };

  useLayoutEffect(() => {
    window.addEventListener('pagehide', stop);
    return () => { clear(); window.removeEventListener('pagehide', stop); };
  }, []);

  const joinRemote = (name: string) => (path.length ? [...path, name].join('/') : name);

  const browse = async (parts: string[]) => {
    const id = ++request.current;
    setPending(true);
    setError('');
    try {
      if (!session.current) {
        const connected = await desktop.openFiles(target.target_id);
        if (id !== request.current) return release(connected);
        session.current = connected;
        if (connected.target_id !== target.target_id) throw { code: 'GRANT_DENIED' };
        if (target.grant.files !== 'write' && !connected.read_only) throw { code: 'GRANT_DENIED' };
        setReadOnly(connected.read_only || target.grant.files !== 'write');
      }
      const next = await desktop.list(session.current, parts.join('/'));
      if (id !== request.current) return;
      setPath(parts);
      setEntries(next);
    } catch (err) {
      if (id !== request.current) return;
      stop();
      setError(describe(err, zh));
    } finally {
      if (id === request.current) setPending(false);
    }
  };

  const loadRoots = async () => {
    try {
      const list = await invoke<RootView[]>('files_list_roots');
      setRoots(list);
      setSelectedRootId(prev => prev && list.some(r => r.root_id === prev) ? prev : list[0]?.root_id ?? '');
    } catch (err) {
      setTransferNotice(transferError(err, describe, zh));
    }
  };

  const loadJournals = async () => {
    setShowTransfers(true);
    setTransferNotice('');
    try {
      const scan = await invoke<JournalScanResult>('journal_scan');
      setJournals(scan.journals);
      setCorruptCount(scan.corrupt_count);
    } catch (err) {
      setTransferNotice(transferError(err, describe, zh));
    }
  };

  const openTransfers = () => {
    const next = !showTransfers;
    setShowTransfers(next);
    if (next) {
      ensureProgressListener();
      void loadRoots();
    }
  };

  const pickLocalFolder = async (replaceRootId?: string): Promise<RootView | null> => {
    setTransferNotice('');
    try {
      const selected = await invoke<FolderSelection | null>('files_pick_local_folder', {
        root_id: replaceRootId ?? null,
      });
      if (!selected) return null;
      const root = replaceRootId
        ? await invoke<RootView>('files_reselect_root', {
            root_id: replaceRootId,
            selection_id: selected.selection_id,
          })
        : await invoke<RootView>('files_register_root', {
            selection_id: selected.selection_id,
          });
      setRoots(prev => {
        const filtered = prev.filter(r => r.root_id !== root.root_id);
        return [...filtered, root];
      });
      setSelectedRootId(root.root_id);
      return root;
    } catch (err) {
      setTransferNotice(transferError(err, describe, zh));
      return null;
    }
  };

  const enqueueTransfer = async (
    direction: 'upload' | 'download',
    localRelPath: string,
    remoteRelPath: string,
    journalId?: string,
  ) => {
    const active = session.current;
    if (!active) return;
    if (direction === 'upload' && readOnly) return;
    setShowTransfers(true);
    ensureProgressListener();
    setTransferNotice('');
    if (!selectedRootId) {
      setTransferNotice(zh ? '请先选择一个本地文件夹。' : 'Select a local folder first.');
      return;
    }
    try {
      const item = await invoke<TransferItem>('files_enqueue', {
        request: {
          session_id: active.session_id,
          direction,
          local_root_id: selectedRootId,
          local_rel_path: localRelPath,
          remote_rel_path: remoteRelPath,
          rate_limit: defaultRate,
          ...(journalId ? { journal_id: journalId } : {}),
        },
      });
      setQueue(prev => [...prev.filter(x => x.transfer_id !== item.transfer_id), item]);
    } catch (err) {
      setTransferNotice(transferError(err, describe, zh));
    }
  };

  const controlTransfer = async (transferId: string, action: 'pause' | 'resume' | 'cancel' | 'retry') => {
    setTransferNotice('');
    try {
      const updated = await invoke<TransferItem>('files_control', {
        transfer_id: transferId,
        action,
      });
      setQueue(prev => prev.map(item => item.transfer_id === transferId ? updated : item));
    } catch (err) {
      setTransferNotice(transferError(err, describe, zh));
    }
  };

  const reselectForItem = async (item: TransferItem) => {
    const root = await pickLocalFolder(item.local_root_id);
    if (!root) return;
    await controlTransfer(item.transfer_id, 'resume');
  };

  const reselectForJournal = async (journal: JournalSummary) => {
    const root = await pickLocalFolder();
    if (!root) return;
    try {
      const res = await invoke<{ outcome: string; reason?: string }>('journal_validate_for_resume', {
        journal_id: journal.journal_id,
      });
      if (res.outcome === 'needs_reselect') {
        setTransferNotice(zh ? '仍需重新选择正确的本地文件夹。' : 'Re-select the matching local folder to resume.');
      } else if (res.outcome === 'restart_required') {
        setTransferNotice(zh ? '源文件已变更，需要从头重新开始。' : 'Source file changed. Restart the transfer.');
      } else {
        await loadJournals();
      }
    } catch (err) {
      setTransferNotice(transferError(err, describe, zh));
    }
  };

  const changeRateLimit = async (transferId: string, preset: RateLimitPreset) => {
    setTransferNotice('');
    try {
      const updated = await invoke<TransferItem>('files_set_rate_limit', {
        transfer_id: transferId,
        preset,
      });
      setQueue(prev => prev.map(item => item.transfer_id === transferId ? updated : item));
    } catch (err) {
      setTransferNotice(transferError(err, describe, zh));
    }
  };

  const runManage = async (action: string, payload: Record<string, unknown>) => {
    const active = session.current;
    if (!active || readOnly) return null;
    setBusyOp(true);
    setTransferNotice('');
    try {
      const result = await invoke<unknown>('files_manage', {
        session_id: active.session_id,
        action,
        payload,
      });
      return result;
    } catch (err) {
      setTransferNotice(transferError(err, describe, zh));
      return null;
    } finally {
      setBusyOp(false);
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

  const handleEntryOp = async () => {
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
      setOpValue('');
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
      await openTrash();
      await browse(path);
    }
  };

  const canWrite = !readOnly && entries !== null;

  return <>
    <div className="desk-bar">
      <StatusPill tone={readOnly ? 'neutral' : 'ok'} icon="shield-check">
        {readOnly ? (zh ? '只读' : 'Read only') : (zh ? '可读写' : 'Read & write')}
      </StatusPill>
      <div className="desk-bar__actions">
        {entries && <Button icon="list" variant="ghost" size="sm" onClick={openTransfers}>
          {zh ? '传输队列' : 'Transfers'}
        </Button>}
        {canWrite && <Button icon="plus" variant="ghost" size="sm" disabled={busyOp}
          onClick={() => { setNewFolderOpen(v => !v); setOpTarget(null); }}>
          {zh ? '新建文件夹' : 'New folder'}
        </Button>}
        {canWrite && <Button icon="trash" variant="ghost" size="sm" disabled={busyOp} onClick={openTrash}>
          {zh ? '回收站' : 'Trash bin'}
        </Button>}
        {entries && <Button icon="refresh" variant="ghost" size="sm" disabled={pending} onClick={() => browse(path)}>
          {zh ? '刷新' : 'Refresh'}
        </Button>}
        {entries || pending
          ? <Button icon="x" size="sm" onClick={stop}>{zh ? '断开' : 'Disconnect'}</Button>
          : <Button icon="file-text" size="sm" variant="primary" onClick={() => browse([])}>
              {zh ? '浏览文件' : 'Browse files'}
            </Button>}
      </div>
    </div>

    {error && <p role="alert" className="desk-error">{error}</p>}
    {transferNotice && <p role="alert" className="desk-error">{transferNotice}</p>}

    {canWrite && newFolderOpen && (
      <div className="desk-bar" role="region" aria-label={zh ? '新建文件夹' : 'New folder'}>
        <input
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

    {canWrite && opTarget && (
      <div className="desk-bar" role="region" aria-label={opTarget.kind}>
        <span>
          {opTarget.kind === 'delete'
            ? (zh ? `永久删除 “${opTarget.entry.name}”？` : `Permanently delete "${opTarget.entry.name}"?`)
            : (zh ? `${opTarget.kind === 'rename' ? '重命名' : '复制'} “${opTarget.entry.name}” 为：` : `${opTarget.kind === 'rename' ? 'Rename' : 'Copy'} "${opTarget.entry.name}" to:`)}
        </span>
        <div className="desk-bar__actions">
          {opTarget.kind !== 'delete' && (
            <input
              type="text"
              value={opValue}
              onChange={e => setOpValue(e.target.value)}
              aria-label={zh ? '目标名称' : 'Destination name'}
            />
          )}
          <Button
            size="sm"
            variant={opTarget.kind === 'delete' ? 'danger' : 'primary'}
            disabled={busyOp || (opTarget.kind !== 'delete' && !opValue.trim())}
            onClick={handleEntryOp}
          >
            {opTarget.kind === 'delete' ? (zh ? '确认删除' : 'Confirm delete') : (zh ? '确定' : 'Confirm')}
          </Button>
          <Button size="sm" variant="ghost" onClick={() => { setOpTarget(null); setOpValue(''); }}>
            {zh ? '取消' : 'Cancel'}
          </Button>
        </div>
      </div>
    )}

    {canWrite && trashEntries !== null && (
      <section aria-label={zh ? '回收站' : 'Trash bin'} className="desk-table">
        <div className="desk-bar">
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
                <td>{item.kind}</td>
                <td>
                  <Button size="sm" variant="ghost" icon="rotate-ccw" disabled={busyOp}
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
            <button type="button" aria-current={i === path.length ? 'page' : undefined}
              disabled={i === path.length} onClick={() => browse(path.slice(0, i))}><bdi>{name}</bdi></button>
          </span>)}
      </nav>
      {entries.length === 0 ? <p className="desk-empty" role="status">{zh ? '空目录' : 'Empty folder'}</p> :
        <div className="desk-table">
          <table>
            <thead><tr>
              <th>{zh ? '名称' : 'Name'}</th>
              <th>{zh ? '大小' : 'Size'}</th>
              <th>{zh ? '修改时间' : 'Modified'}</th>
              <th>{zh ? '操作' : 'Actions'}</th>
            </tr></thead>
            <tbody>{entries.map(entry => <tr key={entry.name}>
              <td>{entry.directory
                ? <button type="button" onClick={() => browse([...path, entry.name])}>
                    <Icon name="chevron-right" size={16} /><bdi>{entry.name}</bdi>
                  </button>
                : <span><Icon name="file-text" size={16} /><bdi>{entry.name}</bdi></span>}</td>
              <td>{size(entry.size_bytes, locale)}</td>
              <td>{date(entry.modified_unix_s, locale)}</td>
              <td>
                <div className="desk-bar__actions">
                  {!entry.directory && (
                    <Button size="sm" variant="ghost" icon="download"
                      onClick={() => enqueueTransfer('download', entry.name, joinRemote(entry.name))}>
                      {zh ? '下载' : 'Download'}
                    </Button>
                  )}
                  {canWrite && (
                    <>
                      <Button size="sm" variant="ghost" icon="pencil"
                        onClick={() => { setOpTarget({ kind: 'rename', entry }); setOpValue(entry.name); setNewFolderOpen(false); }}>
                        {zh ? '重命名' : 'Rename'}
                      </Button>
                      {!entry.directory && (
                        <Button size="sm" variant="ghost" icon="copy"
                          onClick={() => { setOpTarget({ kind: 'copy', entry }); setOpValue(`${entry.name}.copy`); setNewFolderOpen(false); }}>
                          {zh ? '复制' : 'Copy'}
                        </Button>
                      )}
                      <Button size="sm" variant="ghost" icon="trash" disabled={busyOp}
                        onClick={() => handleTrash(entry)}>
                        {zh ? '移入回收站' : 'Trash'}
                      </Button>
                      <Button size="sm" variant="ghost" icon="x-circle" disabled={busyOp}
                        onClick={() => { setOpTarget({ kind: 'delete', entry }); setNewFolderOpen(false); }}>
                        {zh ? '删除' : 'Delete'}
                      </Button>
                    </>
                  )}
                </div>
              </td>
            </tr>)}</tbody>
          </table>
        </div>}
    </>}

    {showTransfers && (
      <section aria-label={zh ? '传输队列' : 'Transfer queue'} data-testid="transfer-queue">
        <div className="desk-bar">
          <strong>{zh ? '传输队列' : 'Transfer queue'}</strong>
          <div className="desk-bar__actions">
            <label>
              <span>{zh ? '限速：' : 'Rate limit: '}</span>
              <select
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
          <div className="desk-bar">
            <label>
              <span>{zh ? '本地目录：' : 'Local folder: '}</span>
              <select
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
          <div className="desk-bar">
            <input
              type="text"
              value={uploadLocalRel}
              onChange={e => setUploadLocalRel(e.target.value)}
              placeholder={zh ? '本地相对路径' : 'Local relative path'}
              aria-label={zh ? '本地相对路径' : 'Local relative path'}
            />
            <input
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
              disabled={!uploadLocalRel.trim() || !uploadRemoteName.trim()}
              onClick={() => enqueueTransfer('upload', uploadLocalRel.trim(), joinRemote(uploadRemoteName.trim()))}
            >
              {zh ? '加入上传队列' : 'Enqueue upload'}
            </Button>
          </div>
        )}

        {queue.length === 0 ? (
          <p role="status">{zh ? '当前没有传输任务。' : 'No transfers in queue.'}</p>
        ) : (
          <div className="desk-table">
            <table>
              <thead><tr>
                <th>{zh ? '文件' : 'File'}</th>
                <th>{zh ? '方向' : 'Direction'}</th>
                <th>{zh ? '状态' : 'State'}</th>
                <th>{zh ? '进度' : 'Progress'}</th>
                <th>{zh ? '限速' : 'Limit'}</th>
                <th>{zh ? '控制' : 'Controls'}</th>
              </tr></thead>
              <tbody>{queue.map(item => (
                <tr key={item.transfer_id}>
                  <td><bdi>{item.display_name}</bdi></td>
                  <td>{item.direction === 'upload' ? (zh ? '上传' : 'Upload') : (zh ? '下载' : 'Download')}</td>
                  <td><StatusPill tone={stateTone(item.state)}>{stateLabel(item.state, zh)}</StatusPill></td>
                  <td>{formatBytes(item.bytes_transferred, locale)} / {formatBytes(item.total_bytes, locale)}</td>
                  <td>
                    <select
                      aria-label={`${item.display_name} rate limit`}
                      value={item.rate_limit}
                      onChange={e => changeRateLimit(item.transfer_id, e.target.value as RateLimitPreset)}
                    >
                      {RATE_OPTIONS.map(opt => (
                        <option key={opt.value} value={opt.value}>{zh ? opt.zhLabel : opt.label}</option>
                      ))}
                    </select>
                  </td>
                  <td>
                    <div className="desk-bar__actions">
                      {(item.state === 'queued' || item.state === 'active') && (
                        <Button size="sm" variant="ghost" icon="pause"
                          onClick={() => controlTransfer(item.transfer_id, 'pause')}>
                          {zh ? '暂停' : 'Pause'}
                        </Button>
                      )}
                      {item.state === 'paused' && (
                        <Button size="sm" variant="ghost" icon="play"
                          onClick={() => controlTransfer(item.transfer_id, 'resume')}>
                          {zh ? '继续' : 'Resume'}
                        </Button>
                      )}
                      {item.state === 'needs_reselect' && (
                        <Button size="sm" variant="primary"
                          onClick={() => reselectForItem(item)}>
                          {zh ? '重新选择文件夹' : 'Select local folder'}
                        </Button>
                      )}
                      {item.state === 'failed' && (
                        <Button size="sm" variant="ghost" icon="rotate-ccw"
                          onClick={() => controlTransfer(item.transfer_id, 'retry')}>
                          {zh ? '重试' : 'Retry'}
                        </Button>
                      )}
                      {item.state !== 'completed' && item.state !== 'cancelled' && (
                        <Button size="sm" variant="ghost" icon="x"
                          onClick={() => controlTransfer(item.transfer_id, 'cancel')}>
                          {zh ? '取消' : 'Cancel'}
                        </Button>
                      )}
                    </div>
                  </td>
                </tr>
              ))}</tbody>
            </table>
          </div>
        )}

        {(journals.length > 0 || corruptCount > 0) && (
          <div className="desk-table" role="region" aria-label={zh ? '断点续传记录' : 'Pending journals'}>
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
                    <td>{j.state}</td>
                    <td>{formatBytes(j.bytes_committed, locale)} / {formatBytes(j.total_size, locale)}</td>
                    <td>
                      {j.state === 'needs_reselect' && (
                        <Button size="sm" variant="primary" onClick={() => reselectForJournal(j)}>
                          {zh ? '重新选择文件夹' : 'Select local folder'}
                        </Button>
                      )}
                    </td>
                  </tr>
                ))}</tbody>
              </table>
            )}
          </div>
        )}
      </section>
    )}
  </>;
}
