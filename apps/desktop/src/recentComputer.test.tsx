import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { I18nProvider } from '@/i18n';
import { Link, RouterProvider, useRouter } from '@/app/router';
import Devices from './Devices';
import { RecentComputers } from './Overview';
import { desktop, type Inventory, type Target } from './bridge';
import { readRecentTarget, rememberTarget } from './recent';

const native = vi.hoisted(() => ({ invoke: vi.fn(), listen: vi.fn() }));
vi.mock('@tauri-apps/api/core', () => ({ invoke: native.invoke }));
vi.mock('@tauri-apps/api/event', () => ({ listen: native.listen }));
vi.mock('../third_party/novnc/dist/novnc/core/rfb.js', () => ({ default: class {} }));
vi.mock('../third_party/novnc/dist/novnc/core/util/logging.js', () => ({ initLogging: vi.fn() }));

function target(id: string, name: string, grant: Target['grant']): Target {
  const expires = new Date(Date.now() + 60_000).toISOString();
  return {
    target_id: id, name, revoked: false, certificate_valid_now: true,
    certificate: { revision: 1, certificate_id: `cert_${id}`, not_after: expires }, grant,
  };
}

function inventory(targets: Target[]): Inventory {
  return {
    verified: true, expires: new Date(Date.now() + 60_000).toISOString(),
    revoked_targets: [], sessions_ended: [], targets,
  };
}

const twoComputers = inventory([
  target('dev_lab', 'lab-pc', { remote: 'view', files: 'read' }),
  target('dev_work', 'work-pc', { remote: 'control', files: 'write' }),
]);

function show(node: React.ReactNode, path: string) {
  window.history.replaceState({}, '', path);
  return render(<I18nProvider initialLocale="en"><RouterProvider>{node}</RouterProvider></I18nProvider>);
}

beforeEach(() => {
  window.localStorage.clear();
  native.invoke.mockReset();
  native.listen.mockResolvedValue(() => undefined);
  vi.spyOn(desktop, 'deviceKeyNeeded').mockResolvedValue(null);
});

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  window.localStorage.clear();
});

it('stores only a valid target id', () => {
  rememberTarget('dev_work');
  expect(readRecentTarget()).toBe('dev_work');
  rememberTarget('../etc');
  expect(readRecentTarget()).toBe('dev_work');
  window.localStorage.setItem('ownmesh.desktop.recentTarget', '<script>');
  expect(readRecentTarget()).toBe('');
});

it('lists the recently used computer first and opens it directly', async () => {
  rememberTarget('dev_work');
  vi.spyOn(desktop, 'inventory').mockResolvedValue(twoComputers);
  show(<RecentComputers />, '/overview');
  const rows = await screen.findAllByRole('listitem');
  expect(rows[0].textContent).toContain('work-pc');
  expect(rows[0].textContent).toContain('Recently used');
  fireEvent.click(screen.getAllByRole('button', { name: 'Files' })[0]);
  expect(window.location.pathname).toBe('/files/dev_work');
});

function Workspace() {
  return useRouter().location.pathname === '/overview' ? <RecentComputers /> : <Devices />;
}

it.each(['/overview', '/remote'])('uses the first verified response when a wake also reports online at %s', async path => {
  const hidden = vi.spyOn(document, 'hidden', 'get').mockReturnValue(false);
  let deliver!: (next: Inventory) => void;
  const read = vi.spyOn(desktop, 'inventory').mockResolvedValueOnce(twoComputers)
    .mockReturnValueOnce(new Promise(resolve => { deliver = resolve; }))
    .mockReturnValue(new Promise(() => {}));
  show(<Workspace />, path);
  await screen.findByText('work-pc');
  hidden.mockReturnValue(true);
  fireEvent(document, new Event('visibilitychange'));
  expect(screen.queryByText('work-pc')).toBeNull();
  hidden.mockReturnValue(false);
  fireEvent(document, new Event('visibilitychange'));
  fireEvent(window, new Event('online'));
  await act(async () => deliver(twoComputers));
  expect(read).toHaveBeenCalledTimes(2); // mount and one resume, even if the first read is slow
  expect(screen.getByText('work-pc')).toBeTruthy();
});

it('rechecks a real network change during the same wake and keeps the newer revocation', async () => {
  let stale!: (next: Inventory) => void;
  const read = vi.spyOn(desktop, 'inventory').mockResolvedValueOnce(twoComputers)
    .mockReturnValueOnce(new Promise(resolve => { stale = resolve; }))
    .mockResolvedValue(inventory([twoComputers.targets[0]]));
  show(<Devices />, '/remote');
  await screen.findByText('work-pc');
  fireEvent(window, new Event('online'));
  fireEvent(document, new Event('visibilitychange'));
  fireEvent(window, new Event('offline'));
  fireEvent(window, new Event('online'));
  await act(async () => {
    stale(twoComputers);
    await new Promise(requestAnimationFrame);
  });
  expect(read).toHaveBeenCalledTimes(3);
  expect(screen.queryByText('work-pc')).toBeNull();
});

it('discards a scheduled foreground refresh when the page unmounts', async () => {
  const read = vi.spyOn(desktop, 'inventory').mockResolvedValue(twoComputers);
  const view = show(<RecentComputers />, '/overview');
  await screen.findByText('work-pc');
  fireEvent(document, new Event('visibilitychange'));
  view.unmount();
  await new Promise(requestAnimationFrame);
  expect(read).toHaveBeenCalledOnce();
});

it('lands keyboard navigation on the chosen computer’s actions without connecting', async () => {
  vi.spyOn(desktop, 'inventory').mockResolvedValue(twoComputers);
  show(<Workspace />, '/overview');
  fireEvent.click((await screen.findAllByRole('button', { name: 'Remote' }))[0]);
  const view = await screen.findByRole('button', { name: 'View screen' });
  // RouteFrame puts keyboard focus on the page heading after a navigation.
  screen.getByRole('heading', { level: 1 }).focus();
  expect(document.activeElement).toBe(view.parentElement);
  expect(document.activeElement?.getAttribute('role')).toBe('group');
  expect(native.invoke).not.toHaveBeenCalled();
});

it('does not move focus back to a remote target that took time to verify', async () => {
  let complete!: (inventory: Inventory) => void;
  const waiting = new Promise<Inventory>(resolve => { complete = resolve; });
  vi.spyOn(desktop, 'inventory').mockResolvedValueOnce(twoComputers).mockReturnValueOnce(waiting);
  show(<Workspace />, '/overview');
  fireEvent.click((await screen.findAllByRole('button', { name: 'Remote' }))[0]);
  screen.getByRole('heading', { level: 1 }).focus();
  const back = screen.getByRole('link', { name: 'Back to my computers' });
  back.focus();
  await act(async () => complete(twoComputers));
  expect(screen.getByRole('button', { name: 'View screen' })).toBeTruthy();
  expect(document.activeElement).toBe(back);
  expect(native.invoke).not.toHaveBeenCalled();
});

it('browses the selected home computer once, after verification, without replay on refresh or back', async () => {
  const inventory = vi.spyOn(desktop, 'inventory').mockResolvedValue(twoComputers);
  const open = vi.spyOn(desktop, 'openFiles').mockResolvedValue({
    target_id: 'dev_lab', session_id: 'session', remote_root_id: 'share', read_only: true,
  });
  const list = vi.spyOn(desktop, 'list').mockResolvedValue([
    { name: 'Documents', directory: true, size_bytes: null, modified_unix_s: null },
  ]);
  const close = vi.spyOn(desktop, 'closeFiles').mockResolvedValue();
  show(<Workspace />, '/overview');
  fireEvent.click((await screen.findAllByRole('button', { name: 'Files' }))[0]);
  await screen.findByRole('button', { name: 'Documents' });
  expect(open).toHaveBeenCalledExactlyOnceWith('dev_lab');
  expect(list).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({ target_id: 'dev_lab' }), '');
  expect(screen.queryByRole('button', { name: 'Upload file' })).toBeNull();
  fireEvent.click(screen.getByRole('button', { name: 'Disconnect' }));
  fireEvent.click(screen.getByRole('button', { name: 'Refresh devices' }));
  await waitFor(() => expect(inventory).toHaveBeenCalledTimes(3));
  fireEvent.click(screen.getByRole('link', { name: 'Back to my computers' }));
  await screen.findAllByRole('button', { name: 'Files' });
  window.history.back();
  await screen.findByRole('button', { name: 'Browse files' });
  expect(open).toHaveBeenCalledTimes(1);
  expect(close).toHaveBeenCalledExactlyOnceWith('session');
});

it('drops the home file request if the newly verified list withdraws access', async () => {
  vi.spyOn(desktop, 'inventory').mockResolvedValue(twoComputers)
    .mockResolvedValueOnce(twoComputers).mockResolvedValueOnce(inventory([twoComputers.targets[1]]));
  const open = vi.spyOn(desktop, 'openFiles');
  show(<Workspace />, '/overview');
  fireEvent.click((await screen.findAllByRole('button', { name: 'Files' }))[0]);
  await screen.findByText(/No access/);
  fireEvent.click(screen.getByRole('button', { name: 'Refresh devices' }));
  await screen.findByRole('button', { name: 'Browse files' });
  expect(open).not.toHaveBeenCalled();
});

it('keeps an open directory when minimized and closes it on withdrawal during the next restore', async () => {
  const hidden = vi.spyOn(document, 'hidden', 'get').mockReturnValue(false);
  const visible = (show: boolean) => {
    hidden.mockReturnValue(!show);
    fireEvent(document, new Event('visibilitychange'));
  };
  const fetch = vi.spyOn(desktop, 'inventory').mockResolvedValue(twoComputers);
  const open = vi.spyOn(desktop, 'openFiles').mockResolvedValue({
    target_id: 'dev_lab', session_id: 'session', remote_root_id: 'share', read_only: true,
  });
  const list = vi.spyOn(desktop, 'list').mockResolvedValue([
    { name: 'report.txt', directory: false, size_bytes: '12', modified_unix_s: null },
  ]);
  const close = vi.spyOn(desktop, 'closeFiles').mockResolvedValue();
  show(<Devices />, '/files/dev_lab');
  fireEvent.click(await screen.findByRole('button', { name: 'Browse files' }));
  await screen.findByText('report.txt');
  visible(false);
  expect(fetch).toHaveBeenCalledOnce();
  expect(close).not.toHaveBeenCalled();
  visible(true);
  await waitFor(() => expect(fetch).toHaveBeenCalledTimes(2));
  expect(screen.getByText('report.txt')).toBeTruthy();
  visible(false);
  fetch.mockResolvedValue(inventory([]));
  visible(true);
  await waitFor(() => expect(close).toHaveBeenCalledExactlyOnceWith('session'));
  expect(screen.queryByText('report.txt')).toBeNull();
  expect(open).toHaveBeenCalledOnce();
  expect(list).toHaveBeenCalledOnce();
});

it('hides computers without a usable grant and offers a retry when verification fails', async () => {
  const spy = vi.spyOn(desktop, 'inventory').mockRejectedValueOnce(new Error('offline'));
  spy.mockResolvedValueOnce(inventory([target('dev_none', 'no-access', { remote: 'deny', files: 'deny' })]));
  show(<RecentComputers />, '/overview');
  fireEvent.click(await screen.findByRole('button', { name: 'Try again' }));
  expect(await screen.findByText(/No computer is available/)).toBeTruthy();
  expect(screen.queryByText('no-access')).toBeNull();
  fireEvent.click(screen.getByRole('button', { name: 'Open Devices' }));
  expect(window.location.pathname).toBe('/devices');
});

it('offers Reconnect network on Overview and Devices when the isolated overlay engine stops', async () => {
  const inv = vi.spyOn(desktop, 'inventory')
    .mockRejectedValueOnce({ code: 'NETWORK_ENGINE_UNAVAILABLE' })
    .mockResolvedValueOnce(twoComputers);
  const resume = vi.spyOn(desktop, 'firstDeviceResume').mockResolvedValue({
    phase: 'ready', origin: 'https://admin.example.test', isolated: true, reconnect: false,
  });
  show(<RecentComputers />, '/overview');
  fireEvent.click(await screen.findByRole('button', { name: 'Reconnect network' }));
  expect(resume).toHaveBeenCalledTimes(1);
  expect(await screen.findByText('work-pc')).toBeTruthy();
  cleanup();

  inv.mockRejectedValueOnce({ code: 'NETWORK_ENGINE_UNAVAILABLE' })
    .mockResolvedValueOnce(twoComputers);
  show(<Devices />, '/remote');
  fireEvent.click(await screen.findByRole('button', { name: 'Reconnect network' }));
  expect(resume).toHaveBeenCalledTimes(2);
  expect(await screen.findByRole('heading', { level: 2, name: 'lab-pc' })).toBeTruthy();
});

it('only refreshes the computer list once native reconnect is ready', async () => {
  const inv = vi.spyOn(desktop, 'inventory')
    .mockRejectedValueOnce({ code: 'NETWORK_ENGINE_UNAVAILABLE' })
    .mockResolvedValueOnce(twoComputers);
  const origin = 'https://admin.example.test';
  const resume = vi.spyOn(desktop, 'firstDeviceResume')
    .mockResolvedValueOnce({ phase: 'waiting_for_network', origin, isolated: true, reconnect: true })
    .mockResolvedValueOnce({ phase: 'ready', origin, isolated: true });
  show(<RecentComputers />, '/overview');
  fireEvent.click(await screen.findByRole('button', { name: 'Reconnect network' }));
  expect(await screen.findByText(/Network still unavailable/)).toBeTruthy();
  expect(inv).toHaveBeenCalledOnce();
  expect(resume).toHaveBeenCalledOnce();
  fireEvent.click(screen.getByRole('button', { name: 'Reconnect network' }));
  expect(await screen.findByText('work-pc')).toBeTruthy();
  expect(inv).toHaveBeenCalledTimes(2);
});

it('keeps one pending reconnect cancellable across Overview and Devices until native cancellation settles', async () => {
  const inv = vi.spyOn(desktop, 'inventory').mockRejectedValue({ code: 'NETWORK_ENGINE_UNAVAILABLE' });
  let finish!: () => void;
  const resume = vi.spyOn(desktop, 'firstDeviceResume').mockImplementation(() =>
    new Promise((_, reject) => { finish = () => reject({ code: 'CANCELLED' }); }));
  const cancel = vi.spyOn(desktop, 'firstDeviceCancel').mockResolvedValue();
  show(<RecentComputers />, '/overview');
  fireEvent.click(await screen.findByRole('button', { name: 'Reconnect network' }));
  cleanup();
  show(<Devices />, '/remote');
  fireEvent.click(await screen.findByRole('button', { name: 'Cancel' }));
  expect(cancel).toHaveBeenCalledOnce();
  expect(screen.queryByRole('button', { name: 'Reconnect network' })).toBeNull();
  finish();
  expect(await screen.findByRole('button', { name: 'Reconnect network' })).toBeTruthy();
  expect(resume).toHaveBeenCalledOnce();
  expect(inv).toHaveBeenCalledTimes(2);
});

async function beginUpload() {
  vi.spyOn(desktop, 'inventory').mockResolvedValue(twoComputers);
  vi.spyOn(desktop, 'openFiles').mockResolvedValue({
    target_id: 'dev_work', session_id: 'work', remote_root_id: 'share', read_only: false,
  });
  vi.spyOn(desktop, 'list').mockResolvedValue([]);
  vi.spyOn(desktop, 'pickUpload').mockResolvedValue({ root_id: 'upload_trial', name: 'Docs', file: 'notes.txt' });
  const close = vi.spyOn(desktop, 'closeFiles').mockResolvedValue();
  native.invoke.mockResolvedValue({
    transfer_id: 'xfer_up', peer_id: 'dev_work', direction: 'upload', state: 'active',
    display_name: 'notes.txt', local_root_id: 'upload_trial', rate_limit: 'unlimited',
    bytes_transferred: 4, total_bytes: 12, updated_at: 200,
  });
  function Shell() {
    const { location, navigate } = useRouter();
    return location.pathname === '/login' ? <p>Signed out</p> : <>
      <Link to="/overview">Global home</Link>
      <button onClick={() => navigate('/login', { replace: true })}>Expire session</button>
      <Workspace />
    </>;
  }
  show(<Shell />, '/files/dev_work');
  fireEvent.click(await screen.findByRole('button', { name: 'Browse files' }));
  fireEvent.click(await screen.findByRole('button', { name: 'Upload file' }));
  fireEvent.click(await screen.findByRole('button', { name: 'Enqueue upload' }));
  await screen.findByText(/Leaving this page/);
  return close;
}

it('lets the user stay with unfinished work before switching computers or disconnecting', async () => {
  const close = await beginUpload();
  for (const name of ['Disconnect', 'Remote desktop']) {
    fireEvent.click(screen.getByRole('button', { name }));
    expect(await screen.findByText('Leave files?')).toBeTruthy();
    fireEvent.keyDown(document, { key: 'Escape' });
    await waitFor(() => expect(screen.queryByText('Leave files?')).toBeNull());
    expect(close).not.toHaveBeenCalled();
  }
  fireEvent.click(screen.getByRole('button', { name: /lab-pc/ }));
  expect(window.location.pathname).toBe('/files/dev_work');
  fireEvent.click(await screen.findByRole('button', { name: 'Leave' }));
  expect(window.location.pathname).toBe('/files/dev_lab');
  expect(close).toHaveBeenCalledExactlyOnceWith('work');
});

it('protects an active upload on Back and a link outside the workspace', async () => {
  window.history.replaceState(null, '', '/overview');
  window.history.pushState(null, '', '/files/dev_work');
  const close = await beginUpload();
  window.history.back();
  expect(await screen.findByText('Leave files?')).toBeTruthy();
  expect(window.location.pathname).toBe('/files/dev_work');
  fireEvent.keyDown(document, { key: 'Escape' });
  await waitFor(() => expect(screen.queryByText('Leave files?')).toBeNull());
  expect(close).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole('link', { name: 'Global home' }));
  expect(await screen.findByText('Leave files?')).toBeTruthy();
  fireEvent.keyDown(document, { key: 'Escape' });
  await waitFor(() => expect(screen.queryByText('Leave files?')).toBeNull());
  expect(close).not.toHaveBeenCalled();
  window.history.back();
  expect(await screen.findByText('Leave files?')).toBeTruthy();
  expect(window.location.pathname).toBe('/files/dev_work');
  fireEvent.click(await screen.findByRole('button', { name: 'Leave' }));
  await waitFor(() => expect(window.location.pathname).toBe('/overview'));
  expect(close).toHaveBeenCalledExactlyOnceWith('work');
});

it('discarding the file grant dismisses a pending navigation without following it', async () => {
  const close = await beginUpload();
  fireEvent.click(screen.getByRole('link', { name: 'Global home' }));
  expect(await screen.findByText('Leave files?')).toBeTruthy();
  vi.mocked(desktop.inventory).mockResolvedValue(inventory([]));
  fireEvent(window, new Event('online'));
  expect(await screen.findByText('No target devices available.')).toBeTruthy();
  expect(screen.queryByText('Leave files?')).toBeNull();
  expect(window.location.pathname).toBe('/files/dev_work');
  expect(close).toHaveBeenCalledExactlyOnceWith('work');
});

it('an expired session leaves an active transfer immediately', async () => {
  const close = await beginUpload();
  fireEvent.click(screen.getByRole('button', { name: 'Expire session' }));
  expect(await screen.findByText('Signed out')).toBeTruthy();
  expect(screen.queryByText('Leave files?')).toBeNull();
  expect(close).toHaveBeenCalledExactlyOnceWith('work');
});

it('opens the same computer’s files in one action without repeating it for other targets', async () => {
  rememberTarget('dev_work');
  const fetch = vi.spyOn(desktop, 'inventory').mockResolvedValue(twoComputers);
  const open = vi.spyOn(desktop, 'openFiles').mockResolvedValue({
    target_id: 'dev_work', session_id: 'work', remote_root_id: 'share', read_only: false,
  });
  vi.spyOn(desktop, 'list').mockResolvedValue([]);
  const close = vi.spyOn(desktop, 'closeFiles').mockResolvedValue();
  show(<Devices />, '/remote');
  expect(await screen.findByRole('heading', { level: 2, name: 'work-pc' })).toBeTruthy();
  fireEvent.click(screen.getByRole('button', { name: 'Files on this computer' }));
  expect(window.location.pathname).toBe('/files/dev_work');
  await waitFor(() => expect(screen.getByRole('heading', { level: 2, name: 'work-pc' })).toBeTruthy());
  expect(screen.getByRole('button', { name: 'Remote desktop' })).toBeTruthy();
  expect(await screen.findByText('Empty folder')).toBeTruthy();
  expect(document.activeElement).toBe(screen.getByText('Shared folder'));
  fireEvent.click(screen.getByRole('button', { name: /lab-pc/ }));
  expect(screen.getByRole('button', { name: 'Browse files' })).toBeTruthy();
  expect(fetch).toHaveBeenCalledOnce();
  expect(open).toHaveBeenCalledExactlyOnceWith('dev_work');
  expect(close).toHaveBeenCalledExactlyOnceWith('work');
});

it('selects a usable computer only on entering a mode, retaining one verified list', async () => {
  const fetch = vi.spyOn(desktop, 'inventory').mockResolvedValue(inventory([
    target('dev_files', 'files-only', { remote: 'deny', files: 'read' }),
    ...twoComputers.targets,
  ]));
  show(<><Link to="/remote">Remote</Link><Link to="/files">Files</Link><Devices /></>, '/files');
  await screen.findByRole('heading', { level: 2, name: 'files-only' });
  fireEvent.click(screen.getByRole('link', { name: 'Remote' }));
  expect(screen.getByRole('heading', { level: 2, name: 'lab-pc' })).toBeTruthy();
  fireEvent.click(screen.getByRole('button', { name: /work-pc/ }));
  fireEvent.click(screen.getByRole('link', { name: 'Files' }));
  expect(screen.getByRole('heading', { level: 2, name: 'work-pc' })).toBeTruthy();
  expect(fetch).toHaveBeenCalledTimes(1);
});

it.each(['/files/dev_work', '/files'])('keeps the selected computer on %s when access is withdrawn', async path => {
  rememberTarget('dev_work');
  const inv = vi.spyOn(desktop, 'inventory').mockResolvedValue(twoComputers);
  show(<Devices />, path);
  await screen.findByRole('heading', { level: 2, name: 'work-pc' });
  inv.mockResolvedValue(inventory([twoComputers.targets[0]]));
  fireEvent.click(screen.getByRole('button', { name: 'Refresh devices' }));
  expect(await screen.findByText(/No access/)).toBeTruthy();
  expect(screen.queryByRole('button', { name: 'Browse files' })).toBeNull();
  expect(readRecentTarget()).toBe('dev_work');
  fireEvent.click(screen.getByRole('button', { name: /lab-pc/ }));
  expect(await screen.findByRole('button', { name: 'Browse files' })).toBeTruthy();
  expect(window.location.pathname).toBe('/files/dev_lab');
});

it('falls back to a usable computer when the remembered one lost access and remembers the new choice', async () => {
  rememberTarget('dev_gone');
  vi.spyOn(desktop, 'inventory').mockResolvedValue(inventory([
    target('dev_gone', 'old-pc', { remote: 'deny', files: 'deny' }),
    ...twoComputers.targets,
  ]));
  show(<Devices />, '/remote');
  expect(await screen.findByRole('heading', { level: 2, name: 'lab-pc' })).toBeTruthy();
  await waitFor(() => expect(readRecentTarget()).toBe('dev_lab'));
  fireEvent.click(screen.getByRole('button', { name: /work-pc/ }));
  expect(window.location.pathname).toBe('/remote/dev_work');
  expect(readRecentTarget()).toBe('dev_work');
});
