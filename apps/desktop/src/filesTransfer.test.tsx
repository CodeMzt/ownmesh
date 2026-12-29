import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { I18nProvider } from '@/i18n';
import { Files } from './Files';
import { desktop, type FileSession, type Target } from './bridge';

const native = vi.hoisted(() => ({ invoke: vi.fn(), listen: vi.fn() }));
vi.mock('@tauri-apps/api/core', () => ({ invoke: native.invoke }));
vi.mock('@tauri-apps/api/event', () => ({ listen: native.listen }));

function target(files: 'read' | 'write'): Target {
  return {
    target_id: 'dev_target',
    name: 'work-pc',
    revoked: false,
    certificate_valid_now: true,
    certificate: {
      certificate_id: 'cert_1',
      revision: 1,
      not_after: new Date(Date.now() + 60_000).toISOString(),
    },
    grant: { remote: 'deny', files },
  };
}

function sessionFor(readOnly: boolean): FileSession {
  return {
    session_id: 'files_s1',
    remote_root_id: 'remote_r1',
    target_id: 'dev_target',
    read_only: readOnly,
  };
}

function renderFiles(files: 'read' | 'write' = 'write') {
  return render(
    <I18nProvider initialLocale="en">
      <Files target={target(files)} describe={(err) => {
        const code = err && typeof err === 'object' && 'code' in err ? String(err.code) : '';
        return code === 'GRANT_DENIED' ? 'Access denied.' : 'Unavailable.';
      }} />
    </I18nProvider>,
  );
}

beforeEach(() => {
  native.invoke.mockReset();
  native.listen.mockReset();
  native.listen.mockResolvedValue(() => undefined);
  vi.spyOn(desktop, 'closeFiles').mockResolvedValue();
});

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

it('never auto-calls files_manage or transfer IPC on mount or read-only browse', async () => {
  vi.spyOn(desktop, 'openFiles').mockResolvedValue(sessionFor(true));
  vi.spyOn(desktop, 'list').mockResolvedValue([
    { name: 'report.txt', directory: false, size_bytes: '42', modified_unix_s: 1_767_225_600 },
  ]);
  renderFiles('read');
  expect(native.invoke).not.toHaveBeenCalled();
  expect(screen.getByText('Read only')).toBeTruthy();

  const browse = screen.getByRole('button', { name: 'Browse files' });
  browse.focus();
  fireEvent.click(browse);
  expect(await screen.findByText('report.txt')).toBeTruthy();
  expect(document.activeElement).toBe(screen.getByText('Shared folder'));
  expect(native.invoke).not.toHaveBeenCalled();
  // Write-gated controls stay hidden on read-only grant.
  expect(screen.queryByText('New folder')).toBeNull();
  expect(screen.queryByText('Trash bin')).toBeNull();
  expect(screen.queryByLabelText('More actions for report.txt')).toBeNull();
  expect(screen.queryByText('Rename')).toBeNull();
  expect(screen.queryByText('Delete')).toBeNull();
  expect(screen.queryByText('Enqueue upload')).toBeNull();
});

it('clears a pending file action when navigating to a different folder with the same file name', async () => {
  vi.spyOn(desktop, 'openFiles').mockResolvedValue(sessionFor(false));
  const file = { name: 'report.txt', directory: false, size_bytes: '42', modified_unix_s: null };
  vi.spyOn(desktop, 'list').mockResolvedValueOnce([
    { name: 'archive', directory: true, size_bytes: null, modified_unix_s: null }, file,
  ]).mockResolvedValueOnce([file]);
  renderFiles();
  fireEvent.click(screen.getByText('Browse files'));
  fireEvent.click(await screen.findByRole('button', { name: 'More actions for report.txt' }));
  fireEvent.click(screen.getByRole('button', { name: 'Delete' }));
  expect(screen.getByRole('button', { name: 'Confirm delete' })).toBeTruthy();
  expect(document.activeElement).toBe(screen.getByRole('button', { name: 'Cancel' }));
  fireEvent.click(screen.getByRole('button', { name: 'archive' }));
  await screen.findByText('report.txt');
  expect(screen.queryByText('Confirm delete')).toBeNull();
  expect(native.invoke).not.toHaveBeenCalled();
});

it('keeps the selected folder when an earlier file operation finishes', async () => {
  vi.spyOn(desktop, 'openFiles').mockResolvedValue(sessionFor(false));
  const file = { name: 'report.txt', directory: false, size_bytes: '42', modified_unix_s: null };
  const list = vi.spyOn(desktop, 'list').mockImplementation(async (_session, dir) => dir
    ? [{ ...file, name: 'inside.txt' }]
    : [file, { name: 'archive', directory: true, size_bytes: null, modified_unix_s: null }]);
  let finish!: () => void;
  native.invoke.mockReturnValue(new Promise(resolve => { finish = () => resolve({ op: 'trash' }); }));
  renderFiles();
  fireEvent.click(screen.getByText('Browse files'));
  fireEvent.click(await screen.findByLabelText('More actions for report.txt'));
  fireEvent.click(screen.getByText('Trash'));
  fireEvent.click(screen.getByText('archive'));
  await screen.findByText('inside.txt');
  await act(async () => finish());
  expect(list.mock.calls.map(([, dir]) => dir)).toEqual(['', 'archive']);
  expect(screen.getByText('inside.txt')).toBeTruthy();
});

it('does not reopen files after disconnect during the post-restore refresh', async () => {
  const open = vi.spyOn(desktop, 'openFiles').mockResolvedValue(sessionFor(false));
  let finish!: () => void;
  const pending = new Promise<void>(resolve => { finish = resolve; });
  vi.spyOn(desktop, 'list').mockResolvedValueOnce([]).mockImplementation(async () => {
    await pending;
    return [];
  });
  let scans = 0;
  native.invoke.mockImplementation(async (_command: string, { action }: { action: string }) => {
    if (action === 'restore') return { op: 'restore', trash_id: 't1', path: 'old.txt' };
    if (++scans > 1) await pending;
    return { entries: [{ trash_id: 't1', original_name: 'old.txt', kind: 'file' }] };
  });
  renderFiles();
  fireEvent.click(screen.getByText('Browse files'));
  fireEvent.click(await screen.findByRole('button', { name: 'More folder actions' }));
  fireEvent.click(screen.getByRole('menuitem', { name: 'Trash bin' }));
  const restore = await screen.findByText('Restore');
  await act(async () => { fireEvent.click(restore); });
  fireEvent.click(screen.getByText('Disconnect'));
  await act(async () => finish());
  expect(open).toHaveBeenCalledOnce();
  expect(scans).toBe(1);
  expect(screen.getByText('Browse files')).toBeTruthy();
});

it('edits in the selected row, preserves the extension and lets IME and Escape cancel safely', async () => {
  vi.spyOn(desktop, 'openFiles').mockResolvedValue(sessionFor(false));
  vi.spyOn(desktop, 'list').mockResolvedValue([
    { name: 'report.txt', directory: false, size_bytes: '42', modified_unix_s: null },
  ]);
  renderFiles();
  fireEvent.click(screen.getByText('Browse files'));
  const toggle = await screen.findByRole('button', { name: 'More actions for report.txt' });
  fireEvent.click(toggle);
  fireEvent.click(screen.getByRole('button', { name: 'Rename' }));
  const input = screen.getByRole<HTMLInputElement>('textbox', { name: 'Destination name' });
  expect(document.activeElement).toBe(input);
  expect(input.value.slice(input.selectionStart!, input.selectionEnd!)).toBe('report');
  fireEvent.change(input, { target: { value: '资料.txt' } });
  fireEvent.keyDown(input, { key: 'Enter', isComposing: true });
  fireEvent.keyDown(input, { key: 'Escape', isComposing: true });
  expect(document.activeElement).toBe(input);
  fireEvent.keyDown(input, { key: 'Escape' });
  expect(document.activeElement).toBe(toggle);
  expect(screen.queryByLabelText('Destination name')).toBeNull();
  expect(native.invoke).not.toHaveBeenCalled();
});

it('uses native folder consent on first download and retries after cancellation', async () => {
  vi.spyOn(desktop, 'openFiles').mockResolvedValue(sessionFor(true));
  vi.spyOn(desktop, 'list').mockResolvedValue([
    { name: 'report.txt', directory: false, size_bytes: '42', modified_unix_s: null },
  ]);
  native.invoke
    .mockResolvedValueOnce(null)
    .mockResolvedValueOnce({ selection_id: 'pick_1', display_name: 'Downloads' })
    .mockResolvedValueOnce({ root_id: 'root_1', display_name: 'Downloads' })
    .mockResolvedValueOnce({
      transfer_id: 'xfer_1', peer_id: 'dev_target', state: 'active', direction: 'download',
      display_name: 'report.txt', local_root_id: 'root_1', rate_limit: 'unlimited',
      bytes_transferred: 0, total_bytes: 42, updated_at: 101,
    });
  renderFiles('read');
  fireEvent.click(screen.getByText('Browse files'));
  const button = await screen.findByRole('button', { name: 'Download' });
  await act(async () => { fireEvent.click(button); });
  expect(native.invoke).toHaveBeenCalledTimes(1);
  expect(native.invoke).toHaveBeenCalledWith('files_pick_local_folder', { root_id: null });
  fireEvent.click(button);
  expect(await screen.findByText('Active')).toBeTruthy();
  expect(native.invoke).toHaveBeenCalledWith('files_register_root', { selection_id: 'pick_1' });
  expect(native.invoke).toHaveBeenCalledWith('files_enqueue', { request: expect.objectContaining({
    direction: 'download', local_root_id: 'root_1', remote_rel_path: 'report.txt',
  }) });
});

it('enqueues download, changes rate limit, controls queue items, and handles needs_reselect', async () => {
  let emitProgress: ((event: { payload: unknown }) => void) | null = null;
  native.listen.mockImplementation(async (_event: string, cb: (event: { payload: unknown }) => void) => {
    emitProgress = cb;
    return () => { emitProgress = null; };
  });
  vi.spyOn(desktop, 'openFiles').mockResolvedValue(sessionFor(false));
  vi.spyOn(desktop, 'list').mockResolvedValue([
    { name: 'movie.bin', directory: false, size_bytes: '2048', modified_unix_s: 1_767_225_600 },
  ]);
  native.invoke.mockImplementation(async (cmd: string, args: Record<string, unknown>) => {
    switch (cmd) {
      case 'files_list_roots':
        return [{ root_id: 'root_1', display_name: 'Downloads' }];
      case 'files_enqueue':
        return {
          transfer_id: 'xfer_1',
          direction: 'download',
          state: 'active',
          display_name: 'movie.bin',
          peer_id: 'dev_target',
          local_root_id: 'root_1',
          bytes_transferred: 512,
          total_bytes: 2048,
          rate_limit: 'unlimited',
          updated_at: 100,
        };
      case 'files_set_rate_limit':
        return {
          transfer_id: 'xfer_1',
          direction: 'download',
          state: 'active',
          display_name: 'movie.bin',
          peer_id: 'dev_target',
          local_root_id: 'root_1',
          bytes_transferred: 512,
          total_bytes: 2048,
          rate_limit: args.preset,
          updated_at: 101,
        };
      case 'files_control':
        return {
          transfer_id: 'xfer_1',
          direction: 'download',
          state: args.action === 'pause' ? 'paused' : args.action === 'resume' ? 'queued' : 'cancelled',
          display_name: 'movie.bin',
          peer_id: 'dev_target',
          local_root_id: 'root_1',
          bytes_transferred: 512,
          total_bytes: 2048,
          rate_limit: '1m',
          updated_at: 102,
        };
      case 'files_pick_local_folder':
        return { selection_id: 'pick_1', display_name: 'NewDownloads' };
      case 'files_reselect_root':
        return { root_id: 'root_1', display_name: 'NewDownloads' };
      default:
        throw new Error(`unexpected ${cmd}`);
    }
  });

  renderFiles('write');
  fireEvent.click(screen.getByText('Browse files'));
  expect(await screen.findByText('movie.bin')).toBeTruthy();
  expect(screen.getByText('Read & write')).toBeTruthy();

  fireEvent.click(screen.getByText('Transfers'));
  expect(await screen.findByText('Downloads')).toBeTruthy();

  fireEvent.click(screen.getByText('Download'));
  expect(await screen.findByText('Active')).toBeTruthy();
  expect(native.invoke).toHaveBeenCalledWith('files_enqueue', {
    request: {
      session_id: 'files_s1',
      direction: 'download',
      local_root_id: 'root_1',
      local_rel_path: 'movie.bin',
      remote_rel_path: 'movie.bin',
      rate_limit: 'unlimited',
    },
  });

  fireEvent.change(screen.getByLabelText('movie.bin rate limit'), { target: { value: '1m' } });
  await waitFor(() =>
    expect(native.invoke).toHaveBeenCalledWith('files_set_rate_limit', {
      transfer_id: 'xfer_1',
      preset: '1m',
    }),
  );

  fireEvent.click(screen.getByText('Pause'));
  expect(await screen.findByText('Paused')).toBeTruthy();

  await act(async () => {
    emitProgress?.({
      payload: {
        transfer_id: 'xfer_1',
        direction: 'download',
        state: 'needs_reselect',
        display_name: 'movie.bin',
        peer_id: 'dev_target',
        local_root_id: 'root_1',
        bytes_transferred: 512,
        total_bytes: 2048,
        rate_limit: '1m',
        updated_at: 103,
      },
    });
  });

  fireEvent.click(await screen.findByText('Select local folder'));
  await waitFor(() =>
    expect(native.invoke).toHaveBeenCalledWith('files_reselect_root', {
      root_id: 'root_1',
      selection_id: 'pick_1',
    }),
  );
  await waitFor(() =>
    expect(native.invoke).toHaveBeenCalledWith('files_control', {
      transfer_id: 'xfer_1',
      action: 'resume',
    }),
  );
});

it('runs write-gated file operations only on explicit user action and handles NOT_IMPLEMENTED gracefully', async () => {
  vi.spyOn(desktop, 'openFiles').mockResolvedValue(sessionFor(false));
  vi.spyOn(desktop, 'list').mockResolvedValue([
    { name: 'note.txt', directory: false, size_bytes: '10', modified_unix_s: 1_767_225_600 },
  ]);
  native.invoke.mockImplementation(async (cmd: string, args: Record<string, unknown>) => {
    if (cmd === 'files_manage' && args.action === 'mkdir') {
      return { op: 'mkdir', path: 'Sub' };
    }
    if (cmd === 'files_manage' && args.action === 'list_trash') {
      return {
        entries: [{ trash_id: 'tok_1', original_name: 'old.txt', trashed_at: '2026-01-01T00:00:00Z', kind: 'file' }],
      };
    }
    if (cmd === 'files_manage' && args.action === 'restore') {
      return { op: 'restore', trash_id: 'tok_1', path: 'old.txt' };
    }
    if (cmd === 'files_manage' && args.action === 'trash') {
      throw { code: 'NOT_IMPLEMENTED', details: 'secret-detail' };
    }
    throw new Error(`unexpected ${cmd}`);
  });

  renderFiles('write');
  fireEvent.click(screen.getByText('Browse files'));
  expect(await screen.findByText('note.txt')).toBeTruthy();

  fireEvent.click(screen.getByRole('button', { name: 'More folder actions' }));
  fireEvent.click(screen.getByRole('menuitem', { name: 'New folder' }));
  fireEvent.change(screen.getByLabelText('Folder name'), { target: { value: 'Sub' } });
  fireEvent.click(screen.getByText('Create'));
  await waitFor(() =>
    expect(native.invoke).toHaveBeenCalledWith('files_manage', {
      session_id: 'files_s1',
      action: 'mkdir',
      payload: { path: 'Sub' },
    }),
  );

  fireEvent.click(screen.getByRole('button', { name: 'More folder actions' }));
  fireEvent.click(screen.getByRole('menuitem', { name: 'Trash bin' }));
  expect(await screen.findByText('old.txt')).toBeTruthy();
  fireEvent.click(screen.getByText('Restore'));
  await waitFor(() =>
    expect(native.invoke).toHaveBeenCalledWith('files_manage', {
      session_id: 'files_s1',
      action: 'restore',
      payload: { trash_id: 'tok_1' },
    }),
  );

  fireEvent.click(await screen.findByRole('button', { name: 'More actions for note.txt' }));
  fireEvent.click(screen.getByRole('button', { name: 'Trash' }));
  const alert = await screen.findByRole('alert');
  expect(alert.textContent).toContain('not enabled yet');
  expect(document.body.textContent).not.toContain('secret-detail');
});

it('shows needs_reselect recovery for pending journals loaded on demand', async () => {
  vi.spyOn(desktop, 'openFiles').mockResolvedValue(sessionFor(true));
  vi.spyOn(desktop, 'list').mockResolvedValue([]);
  let finish!: () => void;
  const pending = new Promise<void>(resolve => { finish = resolve; });
  native.invoke.mockImplementation(async (cmd: string) => {
    if (cmd === 'files_list_roots') return [];
    if (cmd === 'journal_scan') {
      return {
        journals: [{
          journal_id: 'a'.repeat(64),
          local_root_id: 'root_1',
          direction: 'download',
          state: 'needs_reselect',
          total_size: 4096,
          bytes_committed: 1024,
          updated_at: 100,
          peer_id: 'dev_target',
        }],
        corrupt_count: 1,
      };
    }
    if (cmd === 'files_pick_local_folder') return { selection_id: 'pick_1', display_name: 'Downloads' };
    if (cmd === 'files_reselect_root') return { root_id: 'root_1', display_name: 'Downloads' };
    if (cmd === 'files_resume_journal') {
      await pending;
      return {
        transfer_id: 'xfer_1', peer_id: 'dev_target', state: 'active', direction: 'download',
        display_name: 'restored.bin', local_root_id: 'root_1', rate_limit: 'unlimited',
        bytes_transferred: 1024, total_bytes: 4096, updated_at: 101,
      };
    }
    throw new Error(`unexpected ${cmd}`);
  });

  renderFiles('read');
  fireEvent.click(screen.getByText('Browse files'));
  await screen.findByText('Empty folder');
  fireEvent.click(screen.getByText('Transfers'));
  fireEvent.click(await screen.findByText('Load pending transfers'));
  expect(await screen.findByText(/1 corrupt transfer record/)).toBeTruthy();
  fireEvent.click(screen.getByText('Select local folder'));
  fireEvent.click(screen.getByText('Select local folder'));
  await waitFor(() => expect(native.invoke.mock.calls.filter(([op]) => op === 'files_resume_journal')).toHaveLength(1));
  expect(native.invoke.mock.calls.filter(([op]) => op === 'files_pick_local_folder')).toHaveLength(1);
  fireEvent.click(screen.getByRole('button', { name: 'Disconnect' }));
  expect(await screen.findByText('Leave files?')).toBeTruthy();
  fireEvent.keyDown(document, { key: 'Escape' });
  await waitFor(() => expect(screen.queryByText('Leave files?')).toBeNull());
  await act(async () => finish());
  expect(await screen.findByText('restored.bin')).toBeTruthy();
  expect(native.invoke).toHaveBeenCalledWith('files_reselect_root', { root_id: 'root_1', selection_id: 'pick_1' });
  expect(native.invoke).toHaveBeenCalledWith('files_resume_journal', {
    session_id: 'files_s1', journal_id: 'a'.repeat(64), rate_limit: 'unlimited',
  });
});

it('resumes only authorized journals and keeps progress arriving before the queued reply', async () => {
  vi.spyOn(desktop, 'openFiles').mockResolvedValue(sessionFor(true));
  vi.spyOn(desktop, 'list').mockResolvedValue([]);
  let emit: (event: { payload: unknown }) => void;
  native.listen.mockImplementation(async (_event: string, cb: typeof emit) => {
    emit = cb;
    return () => undefined;
  });
  const pending = {
    journal_id: 'b'.repeat(64), local_root_id: 'root_1', direction: 'download', state: 'active',
    peer_id: 'dev_target', bytes_committed: 100, total_size: 500, updated_at: 50,
  };
  native.invoke.mockImplementation(async (cmd: string) => {
    if (cmd === 'files_list_roots') return [];
    if (cmd === 'journal_scan') return {
      journals: [
        pending, { ...pending, journal_id: 'c'.repeat(64), direction: 'upload' },
        { ...pending, journal_id: 'd'.repeat(64), peer_id: 'other_peer' },
      ], corrupt_count: 0,
    };
    if (cmd === 'files_resume_journal') {
      const item = {
        ...pending, transfer_id: 'xfer_2', display_name: 'resumed.txt',
        rate_limit: 'unlimited', bytes_transferred: 500, total_bytes: 500,
      };
      emit({ payload: { ...item, state: 'completed' } });
      return { ...item, state: 'queued' };
    }
    throw new Error(`unexpected ${cmd}`);
  });
  renderFiles('read');
  fireEvent.click(screen.getByText('Browse files'));
  fireEvent.click(await screen.findByText('Transfers'));
  fireEvent.click(await screen.findByText('Load pending transfers'));
  fireEvent.click(await screen.findByText('Resume transfer'));
  expect(await screen.findByText('Completed')).toBeTruthy();
  expect(screen.queryByText('Queued')).toBeNull();
  expect(native.invoke).toHaveBeenCalledWith('files_resume_journal', {
    session_id: 'files_s1', journal_id: pending.journal_id, rate_limit: 'unlimited',
  });
});

async function startUpload(early = false) {
  vi.spyOn(desktop, 'openFiles').mockResolvedValue(sessionFor(false));
  vi.spyOn(desktop, 'pickUpload').mockResolvedValue({ root_id: 'upload_trial', name: 'Docs', file: 'notes.txt' });
  const item = {
    transfer_id: 'xfer_up', peer_id: 'dev_target', direction: 'upload', state: 'queued',
    display_name: 'notes.txt', local_root_id: 'upload_trial', rate_limit: 'unlimited',
    bytes_transferred: 0, total_bytes: 12, updated_at: 200,
  };
  let emit: (event: { payload: unknown }) => void;
  native.listen.mockImplementation(async (_event, cb) => { emit = cb; return () => undefined; });
  const progress = (state: string, error_code?: string) => emit({ payload: { ...item, state, error_code } });
  native.invoke.mockImplementation(async (cmd: string) => {
    if (cmd !== 'files_enqueue') throw new Error(`unexpected ${cmd}`);
    if (early) progress('completed');
    return item;
  });
  renderFiles();
  fireEvent.click(screen.getByText('Browse files'));
  fireEvent.click(await screen.findByRole('button', { name: 'Upload file' }));
  fireEvent.click(await screen.findByRole('button', { name: 'Enqueue upload' }));
  await screen.findByText(early ? 'Completed' : 'Queued');
  return progress;
}

it('never offers a late cancel or blind retry while the upload result is uncertain', async () => {
  vi.spyOn(desktop, 'list').mockResolvedValue([]);
  const progress = await startUpload();
  await act(async () => progress('verifying'));
  expect(screen.getByText('Saving')).toBeTruthy();
  expect(screen.queryByRole('button', { name: 'Cancel' })).toBeNull();
  await act(async () => progress('failed', 'UPLOAD_UNCONFIRMED'));
  expect(screen.getByText('Upload not confirmed')).toBeTruthy();
  expect(screen.getByText(/Refresh the destination folder/)).toBeTruthy();
  expect(screen.queryByRole('button', { name: /^(Cancel|Retry)$/ })).toBeNull();
});

it('refreshes once when an upload finishes before the enqueue reply', async () => {
  const list = vi.spyOn(desktop, 'list').mockResolvedValueOnce([]).mockResolvedValue([
    { name: 'notes.txt', directory: false, size_bytes: '12', modified_unix_s: null },
  ]);
  const progress = await startUpload(true);
  expect(await screen.findByRole('button', { name: 'Download' })).toBeTruthy();
  await act(async () => progress('completed'));
  expect(list).toHaveBeenCalledTimes(2);
});

const archive = { name: 'archive', directory: true, size_bytes: null, modified_unix_s: null };

it('waits for a silent upload refresh before listing the newly selected folder', async () => {
  let finish!: (entries: typeof archive[]) => void;
  const list = vi.spyOn(desktop, 'list').mockResolvedValueOnce([archive])
    .mockImplementationOnce(() => new Promise(resolve => { finish = resolve; }))
    .mockResolvedValueOnce([{ ...archive, name: 'newer' }]);
  const progress = await startUpload();
  await act(async () => progress('active'));
  await act(async () => progress('verifying'));
  expect(list).toHaveBeenCalledTimes(1);
  await act(async () => progress('completed'));
  expect(list).toHaveBeenCalledTimes(2);
  fireEvent.click(screen.getByRole('button', { name: 'archive' }));
  // Rust's browser.busy.try_lock() rejects any concurrent list.
  expect(list).toHaveBeenCalledTimes(2);
  await act(async () => finish([archive]));
  expect(screen.getByRole('button', { name: 'newer' })).toBeTruthy();
  expect(list).toHaveBeenCalledTimes(3);
  expect(list).toHaveBeenLastCalledWith(sessionFor(false), 'archive');
  expect(desktop.closeFiles).not.toHaveBeenCalled();
});

it.each(['NOT_FOUND', 'INPUT_TOO_LARGE'])('keeps the parent and transfer queue on %s', async code => {
  vi.spyOn(desktop, 'list').mockResolvedValueOnce([archive]).mockRejectedValueOnce({ code })
    .mockResolvedValueOnce([{ ...archive, name: 'inside' }]);
  await startUpload();
  fireEvent.click(screen.getByRole('button', { name: 'archive' }));
  expect(await screen.findByRole('alert')).toBeTruthy();
  expect(screen.getByText('Queued')).toBeTruthy();
  fireEvent.click(screen.getByRole('button', { name: 'archive' }));
  expect(await screen.findByRole('button', { name: 'inside' })).toBeTruthy();
  expect(screen.queryByRole('alert')).toBeNull();
  expect(desktop.openFiles).toHaveBeenCalledTimes(1);
  expect(desktop.closeFiles).not.toHaveBeenCalled();
});

it('drops queued navigation and clears the files when a silent refresh loses its grant', async () => {
  let revoke!: () => void;
  const list = vi.spyOn(desktop, 'list').mockResolvedValueOnce([archive])
    .mockImplementationOnce(() => new Promise((_, reject) => { revoke = () => reject({ code: 'GRANT_DENIED' }); }));
  const progress = await startUpload();
  await act(async () => progress('completed'));
  fireEvent.click(screen.getByRole('button', { name: 'archive' }));
  await act(async () => revoke());
  expect(screen.getByRole('alert').textContent).toBe('Access denied.');
  expect(screen.queryByText('archive')).toBeNull();
  expect(screen.queryByTestId('transfer-queue')).toBeNull();
  expect(desktop.closeFiles).toHaveBeenCalledWith('files_s1');
  expect(list).toHaveBeenCalledTimes(2);
});

it('scopes pickUpload root_id to one upload without replacing the folder root', async () => {
  vi.spyOn(desktop, 'openFiles').mockResolvedValue(sessionFor(false));
  vi.spyOn(desktop, 'list').mockResolvedValue([
    { name: 'remote.txt', directory: false, size_bytes: '8', modified_unix_s: null },
  ]);
  vi.spyOn(desktop, 'pickUpload').mockResolvedValue({ root_id: 'upload_trial', name: 'Docs', file: 'notes.txt' });
  native.invoke.mockImplementation(async (cmd: string, args: Record<string, unknown>) => {
    if (cmd === 'files_list_roots') return [{ root_id: 'root_dir', display_name: 'Downloads' }];
    if (cmd === 'files_enqueue') {
      const req = args.request as Record<string, unknown>;
      return {
        transfer_id: req.direction === 'upload' ? 'xfer_up' : 'xfer_dl',
        peer_id: 'dev_target', state: 'queued', direction: req.direction,
        display_name: String(req.remote_rel_path), local_root_id: String(req.local_root_id),
        rate_limit: 'unlimited', bytes_transferred: 0, total_bytes: 12, updated_at: 200,
      };
    }
    throw new Error(`unexpected ${cmd}`);
  });
  renderFiles('write');
  fireEvent.click(screen.getByText('Browse files'));
  await screen.findByText('remote.txt');
  fireEvent.click(screen.getByText('Transfers'));
  await screen.findByText('Downloads');
  fireEvent.click(screen.getByRole('button', { name: 'Upload file' }));
  await waitFor(() =>
    expect((screen.getByLabelText('Local relative path') as HTMLInputElement).value).toBe('notes.txt'),
  );
  expect((screen.getByLabelText('Remote file name') as HTMLInputElement).value).toBe('notes.txt');
  expect((screen.getByLabelText('Local folder') as HTMLSelectElement).value).toBe('root_dir');
  expect(screen.getByText(/single upload only/)).toBeTruthy();
  expect(native.invoke).not.toHaveBeenCalledWith('files_enqueue', expect.anything());
  fireEvent.click(screen.getByRole('button', { name: 'Enqueue upload' }));
  await waitFor(() => expect(native.invoke).toHaveBeenCalledWith('files_enqueue', {
    request: {
      session_id: 'files_s1', direction: 'upload', local_root_id: 'upload_trial',
      local_rel_path: 'notes.txt', remote_rel_path: 'notes.txt', rate_limit: 'unlimited',
    },
  }));
  await waitFor(() => expect(screen.queryByRole('button', { name: 'Clear selection' })).toBeNull());
  fireEvent.click(screen.getByRole('button', { name: 'Download' }));
  await waitFor(() => expect(native.invoke).toHaveBeenCalledWith('files_enqueue', {
    request: {
      session_id: 'files_s1', direction: 'download', local_root_id: 'root_dir',
      local_rel_path: 'remote.txt', remote_rel_path: 'remote.txt', rate_limit: 'unlimited',
    },
  }));
  // Clear selection cancels back to the existing folder root without enqueueing.
  fireEvent.click(screen.getByRole('button', { name: 'Upload file' }));
  fireEvent.click(await screen.findByRole('button', { name: 'Clear selection' }));
  expect((screen.getByLabelText('Local folder') as HTMLSelectElement).value).toBe('root_dir');
  expect((screen.getByLabelText('Local relative path') as HTMLInputElement).value).toBe('');
});

it('handles upload_ journal reselect as original file and hides empty-queue copy when journals exist', async () => {
  vi.spyOn(desktop, 'openFiles').mockResolvedValue(sessionFor(false));
  vi.spyOn(desktop, 'list').mockResolvedValue([]);
  native.invoke.mockImplementation(async (cmd: string) => {
    if (cmd === 'files_list_roots') return [{ root_id: 'root_dir', display_name: 'Downloads' }, { root_id: 'upload_old', display_name: 'Docs' }];
    if (cmd === 'journal_scan') return {
      journals: [
        { journal_id: 'e'.repeat(64), local_root_id: 'upload_old', direction: 'upload', state: 'needs_reselect', total_size: 100, bytes_committed: 50, updated_at: 10, peer_id: 'dev_target' },
        { journal_id: 'f'.repeat(64), local_root_id: 'root_dir', direction: 'download', state: 'active', total_size: 100, bytes_committed: 20, updated_at: 11, peer_id: 'dev_target' },
      ],
      corrupt_count: 0,
    };
    if (cmd === 'files_pick_local_folder') return { selection_id: 'pick_up', display_name: 'Docs' };
    if (cmd === 'files_reselect_root') return { root_id: 'upload_old', display_name: 'Docs' };
    if (cmd === 'files_resume_journal') return {
      transfer_id: 'xfer_res', peer_id: 'dev_target', state: 'queued', direction: 'upload',
      display_name: 'orig.txt', local_root_id: 'upload_old', rate_limit: 'unlimited',
      bytes_transferred: 50, total_bytes: 100, updated_at: 12,
    };
    throw new Error(`unexpected ${cmd}`);
  });
  renderFiles('write');
  fireEvent.click(screen.getByText('Browse files'));
  fireEvent.click(await screen.findByText('Transfers'));
  fireEvent.click(await screen.findByText('Load pending transfers'));
  expect(await screen.findByText('Ready to resume')).toBeTruthy();
  expect(screen.queryByText('active')).toBeNull();
  expect(screen.queryByText('No transfers in queue.')).toBeNull();
  expect((screen.getByLabelText('Local folder') as HTMLSelectElement).options.length).toBe(1);
  fireEvent.click(screen.getByRole('button', { name: 'Select original file' }));
  await waitFor(() => expect(native.invoke).toHaveBeenCalledWith('files_pick_local_folder', { root_id: 'upload_old' }));
  await waitFor(() => expect(native.invoke).toHaveBeenCalledWith('files_reselect_root', { root_id: 'upload_old', selection_id: 'pick_up' }));
  expect((screen.getByLabelText('Local folder') as HTMLSelectElement).options.length).toBe(1);
});

it('closes More menu on click, reflects aria-expanded, and localizes single-file upload state and trash kind in zh-CN', async () => {
  let emit: (event: { payload: unknown }) => void;
  native.listen.mockImplementation(async (_event: string, cb: typeof emit) => {
    emit = cb;
    return () => undefined;
  });
  vi.spyOn(desktop, 'openFiles').mockResolvedValue(sessionFor(false));
  vi.spyOn(desktop, 'list').mockResolvedValue([
    { name: 'doc.txt', directory: false, size_bytes: '12', modified_unix_s: null },
  ]);
  native.invoke.mockImplementation(async (cmd: string, args: Record<string, unknown>) => {
    if (cmd === 'files_list_roots') return [];
    if (cmd === 'files_manage' && args.action === 'list_trash') {
      return {
        entries: [
          { trash_id: 't1', original_name: 'a.txt', trashed_at: '2026-01-01T00:00:00Z', kind: 'file' },
          { trash_id: 't2', original_name: 'sub', trashed_at: '2026-01-01T00:00:00Z', kind: 'dir' },
        ],
      };
    }
    throw new Error(`unexpected ${cmd}`);
  });
  render(
    <I18nProvider initialLocale="zh-CN">
      <Files target={target('write')} describe={() => '不可用'} />
    </I18nProvider>,
  );
  fireEvent.click(screen.getByText('浏览文件'));
  await screen.findByText('doc.txt');

  const more = screen.getByRole('button', { name: '更多文件操作' });
  fireEvent.click(more);
  fireEvent.keyDown(document, { key: 'Escape' });
  expect(screen.queryByRole('menu')).toBeNull();
  expect(document.activeElement).toBe(more);
  fireEvent.click(more);
  fireEvent.click(screen.getByRole('menuitem', { name: '回收站' }));
  expect(more.getAttribute('aria-expanded')).toBe('false');
  expect(await screen.findByText('文件')).toBeTruthy();
  expect(screen.getByText('文件夹')).toBeTruthy();

  const toggle = screen.getByRole('button', { name: '传输队列' });
  expect(toggle.getAttribute('aria-expanded')).toBe('false');
  fireEvent.click(toggle);
  expect(toggle.getAttribute('aria-expanded')).toBe('true');
  await waitFor(() => expect(emit!).toBeDefined());
  await act(async () => {
    emit({
      payload: {
        transfer_id: 'xfer_up_1',
        direction: 'upload',
        state: 'needs_reselect',
        display_name: 'doc.txt',
        peer_id: 'dev_target',
        local_root_id: 'upload_single',
        bytes_transferred: 0,
        total_bytes: 12,
        rate_limit: 'unlimited',
        updated_at: 300,
      },
    });
  });
  expect(await screen.findByText('需重选原文件')).toBeTruthy();
  expect(screen.getByLabelText('doc.txt 限速')).toBeTruthy();
});

it('shows the opaque local folder name on completed downloads and clear non-overwriting guidance on conflict', async () => {
  let emit: (event: { payload: unknown }) => void;
  native.listen.mockImplementation(async (_event: string, cb: typeof emit) => {
    emit = cb;
    return () => undefined;
  });
  vi.spyOn(desktop, 'openFiles').mockResolvedValue(sessionFor(true));
  vi.spyOn(desktop, 'list').mockResolvedValue([
    { name: 'invoice.pdf', directory: false, size_bytes: '128', modified_unix_s: null },
  ]);
  native.invoke.mockImplementation(async (cmd: string) => {
    if (cmd === 'files_list_roots') return [{ root_id: 'root_dl', display_name: 'Downloads' }];
    if (cmd === 'files_enqueue') {
      return {
        transfer_id: 'xfer_dl_1',
        direction: 'download',
        state: 'active',
        display_name: 'invoice.pdf',
        peer_id: 'dev_target',
        local_root_id: 'root_dl',
        bytes_transferred: 64,
        total_bytes: 128,
        rate_limit: 'unlimited',
        updated_at: 100,
      };
    }
    throw new Error(`unexpected ${cmd}`);
  });
  renderFiles('read');
  fireEvent.click(screen.getByText('Browse files'));
  await screen.findByText('invoice.pdf');
  fireEvent.click(screen.getByText('Transfers'));
  await screen.findByText('Downloads');
  fireEvent.click(screen.getByRole('button', { name: 'Download' }));
  await screen.findByText('Active');

  await act(async () => {
    emit({
      payload: {
        transfer_id: 'xfer_dl_1',
        direction: 'download',
        state: 'failed',
        error_code: 'DESTINATION_EXISTS',
        display_name: 'invoice.pdf',
        peer_id: 'dev_target',
        local_root_id: 'root_dl',
        bytes_transferred: 128,
        total_bytes: 128,
        rate_limit: 'unlimited',
        updated_at: 101,
      },
    });
  });
  expect(await screen.findByText(/Nothing was overwritten\. Rename and try again\./)).toBeTruthy();

  await act(async () => {
    emit({
      payload: {
        transfer_id: 'xfer_dl_1',
        direction: 'download',
        state: 'completed',
        display_name: 'invoice.pdf',
        peer_id: 'dev_target',
        local_root_id: 'root_dl',
        bytes_transferred: 128,
        total_bytes: 128,
        rate_limit: 'unlimited',
        updated_at: 102,
      },
    });
  });
  expect(await screen.findByText('Saved to Downloads')).toBeTruthy();
});
