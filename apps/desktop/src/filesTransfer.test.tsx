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

  fireEvent.click(screen.getByText('Browse files'));
  expect(await screen.findByText('report.txt')).toBeTruthy();
  expect(native.invoke).not.toHaveBeenCalled();
  // Write-gated controls stay hidden on read-only grant.
  expect(screen.queryByText('New folder')).toBeNull();
  expect(screen.queryByText('Trash bin')).toBeNull();
  expect(screen.queryByText('Rename')).toBeNull();
  expect(screen.queryByText('Delete')).toBeNull();
  expect(screen.queryByText('Enqueue upload')).toBeNull();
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

  fireEvent.click(screen.getByText('New folder'));
  fireEvent.change(screen.getByLabelText('Folder name'), { target: { value: 'Sub' } });
  fireEvent.click(screen.getByText('Create'));
  await waitFor(() =>
    expect(native.invoke).toHaveBeenCalledWith('files_manage', {
      session_id: 'files_s1',
      action: 'mkdir',
      payload: { path: 'Sub' },
    }),
  );

  fireEvent.click(screen.getByText('Trash bin'));
  expect(await screen.findByText('old.txt')).toBeTruthy();
  fireEvent.click(screen.getByText('Restore'));
  await waitFor(() =>
    expect(native.invoke).toHaveBeenCalledWith('files_manage', {
      session_id: 'files_s1',
      action: 'restore',
      payload: { trash_id: 'tok_1' },
    }),
  );

  fireEvent.click(screen.getByText('Trash'));
  const alert = await screen.findByRole('alert');
  expect(alert.textContent).toContain('not enabled yet');
  expect(document.body.textContent).not.toContain('secret-detail');
});

it('shows needs_reselect recovery for pending journals loaded on demand', async () => {
  vi.spyOn(desktop, 'openFiles').mockResolvedValue(sessionFor(true));
  vi.spyOn(desktop, 'list').mockResolvedValue([]);
  native.invoke.mockImplementation(async (cmd: string) => {
    if (cmd === 'files_list_roots') return [];
    if (cmd === 'journal_scan') {
      return {
        journals: [{
          journal_id: 'a'.repeat(64),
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
    throw new Error(`unexpected ${cmd}`);
  });

  renderFiles('read');
  fireEvent.click(screen.getByText('Browse files'));
  await screen.findByText('Empty folder');
  fireEvent.click(screen.getByText('Transfers'));
  fireEvent.click(await screen.findByText('Load pending transfers'));
  expect(await screen.findByText(/1 corrupt transfer record/)).toBeTruthy();
  expect(screen.getByText('Select local folder')).toBeTruthy();
});
