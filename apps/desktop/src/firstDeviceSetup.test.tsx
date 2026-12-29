import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { I18nProvider } from '@/i18n';
import { ThemeProvider } from '@/app/providers/ThemeProvider';
import { FirstDeviceSetup } from './FirstDeviceSetup';
import { CancelReconnect } from './NetworkReconnect';

const native = vi.hoisted(() => ({ invoke: vi.fn(), listen: vi.fn() }));
vi.mock('@tauri-apps/api/core', () => ({ invoke: native.invoke }));
vi.mock('@tauri-apps/api/event', () => ({ listen: native.listen }));
vi.mock('@/app/App', () => ({ default: () => <div data-testid="console-app">console</div> }));

import { Root } from './main';

const samplePreview = {
  fingerprint: '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
  instance_id: 'inst_example_01',
  origin: 'https://admin.example.test',
  portal_origin: 'https://mesh.example.test',
  device: { id: 'dev_01', name: 'laptop-main', kind: 'client' },
  expires: '2026-12-31T23:59:59Z',
  bundle: 'secret-raw-bundle',
  path: '/secret/file/path',
  key: 'secret-key-material',
};

function renderSetup(locale: 'en' | 'zh-CN' = 'en', initialStatus: { phase: 'waiting_for_network' | 'ready'; origin: string } | null = null) {
  const onReady = vi.fn();
  const onRecheck = vi.fn();
  render(
    <I18nProvider initialLocale={locale}>
      <FirstDeviceSetup initialStatus={initialStatus} onReady={onReady} onRecheck={onRecheck} />
    </I18nProvider>,
  );
  return { onReady, onRecheck };
}

beforeEach(() => {
  native.invoke.mockReset();
  native.listen.mockResolvedValue(() => undefined);
});
afterEach(cleanup);

it('keeps the existing configured GUI flow when first_device_status returns null', async () => {
  native.invoke.mockImplementation((cmd: string) => {
    if (cmd === 'first_device_status') return Promise.resolve(null);
    if (cmd === 'session_state') return Promise.resolve({ configured: true, session: { authenticated: false } });
    return Promise.reject(new Error('unexpected'));
  });
  render(<I18nProvider initialLocale="en"><ThemeProvider><Root /></ThemeProvider></I18nProvider>);
  expect(await screen.findByTestId('console-app')).toBeTruthy();
});

it('shows full preview fields without leaking extra fields, supports cancel and confirm into waiting then ready', async () => {
  native.invoke.mockImplementation((cmd: string, args?: unknown) => {
    if (cmd === 'first_device_status') return Promise.resolve(null);
    if (cmd === 'session_state') return Promise.resolve({ configured: false, session: { authenticated: false } });
    if (cmd === 'first_device_pick') return Promise.resolve(samplePreview);
    if (cmd === 'first_device_cancel') return Promise.resolve(undefined);
    if (cmd === 'first_device_confirm') {
      expect(args).toEqual({ fingerprint: samplePreview.fingerprint });
      return Promise.resolve({ phase: 'waiting_for_network', origin: samplePreview.origin });
    }
    if (cmd === 'first_device_resume') {
      return Promise.resolve({ phase: 'ready', origin: samplePreview.origin });
    }
    return Promise.reject(new Error('unexpected'));
  });
  const { onReady } = renderSetup('en', null);

  expect(screen.queryByRole('button', { name: 'Check again' })).toBeNull();
  fireEvent.click(screen.getByRole('button', { name: 'Import setup bundle' }));
  const fpEl = await screen.findByTestId('setup-fingerprint');
  expect(fpEl.textContent).toBe(samplePreview.fingerprint);
  expect(fpEl.querySelectorAll('.desk-setup__fp-group')).toHaveLength(8);
  expect(screen.getByText(samplePreview.instance_id)).toBeTruthy();
  expect(screen.getByText(samplePreview.origin)).toBeTruthy();
  expect(screen.getByText(samplePreview.portal_origin)).toBeTruthy();
  expect(screen.getByText(samplePreview.device.name)).toBeTruthy();
  expect(screen.getByText(samplePreview.device.id)).toBeTruthy();
  expect(screen.getByText('Access device')).toBeTruthy();
  expect(screen.getByTitle(samplePreview.expires).getAttribute('datetime')).toBe(samplePreview.expires);
  expect(document.body.textContent).not.toContain('secret-raw-bundle');
  expect(document.body.textContent).not.toContain('/secret/file/path');
  expect(document.body.textContent).not.toContain('secret-key-material');

  fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
  await waitFor(() => expect(native.invoke).toHaveBeenCalledWith('first_device_cancel'));
  expect(await screen.findByRole('button', { name: 'Import setup bundle' })).toBeTruthy();

  fireEvent.click(screen.getByRole('button', { name: 'Import setup bundle' }));
  fireEvent.click(await screen.findByRole('button', { name: 'Confirm import' }));
  expect(await screen.findByText(/OwnMesh overlay network/)).toBeTruthy();
  expect(onReady).not.toHaveBeenCalled();

  fireEvent.click(screen.getByRole('button', { name: 'Check connection' }));
  await waitFor(() => expect(onReady).toHaveBeenCalledOnce());
});

it('stays in waiting state on resume until ready and never leaks raw error text', async () => {
  native.invoke
    .mockResolvedValueOnce({ phase: 'waiting_for_network', origin: 'https://admin.example.test' })
    .mockRejectedValueOnce({ code: 'SECRET_TOKEN_LEAK', message: 'raw-secret-error-text' });
  const { onReady } = renderSetup('zh-CN', { phase: 'waiting_for_network', origin: 'https://admin.example.test' });
  expect(screen.getByText(/请检查本机的 Tailscale 服务/)).toBeTruthy();
  fireEvent.click(screen.getByRole('button', { name: '检查连接' }));
  expect(await screen.findByText(/仍未检测到可用连接/)).toBeTruthy();
  expect(onReady).not.toHaveBeenCalled();

  fireEvent.click(screen.getByRole('button', { name: '检查连接' }));
  const alert = await screen.findByRole('alert');
  expect(alert.textContent).toContain('操作未完成');
  expect(document.body.textContent).not.toContain('SECRET_TOKEN_LEAK');
  expect(document.body.textContent).not.toContain('raw-secret-error-text');
});

it('keeps root on waiting state until first_device_resume returns ready and session_state is configured', async () => {
  let stateConfigured = false;
  native.invoke.mockImplementation((cmd: string) => {
    if (cmd === 'first_device_status') {
      return Promise.resolve({
        phase: stateConfigured ? 'ready' : 'waiting_for_network',
        origin: 'https://admin.example.test',
      });
    }
    if (cmd === 'session_state') {
      return Promise.resolve({ configured: stateConfigured, session: { authenticated: false } });
    }
    if (cmd === 'first_device_resume') {
      stateConfigured = true;
      return Promise.resolve({ phase: 'ready', origin: 'https://admin.example.test' });
    }
    return Promise.reject(new Error('unexpected'));
  });
  render(<I18nProvider initialLocale="zh-CN"><ThemeProvider><Root /></ThemeProvider></I18nProvider>);
  expect(await screen.findByText('等待组网连接')).toBeTruthy();
  expect(screen.queryByTestId('console-app')).toBeNull();
  expect(screen.queryByRole('button', { name: '重新检查' })).toBeNull();
  fireEvent.click(screen.getByRole('button', { name: '检查连接' }));
  expect(await screen.findByTestId('console-app')).toBeTruthy();
});

it('auto-resumes once on mount when isolated=true and reconnect=true, and shows retryable waiting without looping on failure', async () => {
  let resumeCalls = 0;
  let stateConfigured = false;
  let failResume!: (error: unknown) => void;
  const pending = new Promise((_, reject) => { failResume = reject; });
  native.invoke.mockImplementation((cmd: string) => {
    if (cmd === 'first_device_status') {
      return Promise.resolve({
        phase: stateConfigured ? 'ready' : 'waiting_for_network',
        origin: 'https://admin.example.test',
        isolated: true,
        reconnect: true,
      });
    }
    if (cmd === 'session_state') {
      return Promise.resolve({ configured: stateConfigured, session: { authenticated: false } });
    }
    if (cmd === 'first_device_resume') {
      resumeCalls += 1;
      if (resumeCalls === 1) return pending;
      stateConfigured = true;
      return Promise.resolve({ phase: 'ready', origin: 'https://admin.example.test', isolated: true, reconnect: true });
    }
    return Promise.reject(new Error('unexpected'));
  });
  render(<I18nProvider initialLocale="zh-CN"><ThemeProvider><Root /></ThemeProvider></I18nProvider>);
  expect(await screen.findByText('正在重新连接组网…')).toBeTruthy();
  expect(screen.queryByText('正在检查本机信任状态…')).toBeNull();
  expect(screen.queryByRole('button', { name: '重新连接组网' })).toBeNull();
  failResume({ code: 'TRANSPORT_LOST', message: 'secret' });
  expect(await screen.findByText('本机已配对')).toBeTruthy();
  expect(resumeCalls).toBe(1);
  expect((await screen.findByRole('alert')).textContent).toContain('连不上管理服务');
  expect(document.body.textContent).not.toContain('Tailscale');
  expect(document.body.textContent).not.toContain('secret');
  expect(screen.queryByRole('button', { name: '重新检查' })).toBeNull();

  fireEvent.click(screen.getByRole('button', { name: '重新连接组网' }));
  expect(await screen.findByTestId('console-app')).toBeTruthy();
  expect(resumeCalls).toBe(2);
});

it('cancels both automatic and manual reconnect without retrying or surfacing a failure', async () => {
  let cancel!: () => void;
  let attempts = 0;
  native.invoke.mockImplementation(async (cmd: string) => {
    if (cmd === 'first_device_status') {
      return { phase: 'waiting_for_network', origin: samplePreview.origin, isolated: true, reconnect: true };
    }
    if (cmd === 'session_state') return { configured: false };
    if (cmd === 'first_device_resume') {
      attempts++;
      return new Promise((_, reject) => { cancel = () => reject({ code: 'CANCELLED' }); });
    }
    if (cmd === 'first_device_cancel') return cancel();
    throw new Error('unexpected');
  });
  render(<I18nProvider initialLocale="en"><ThemeProvider><Root /></ThemeProvider></I18nProvider>);
  for (const attempt of [1, 2]) {
    if (attempt === 2) {
      vi.useFakeTimers();
      try {
        fireEvent.click(screen.getByRole('button', { name: 'Reconnect network' }));
        act(() => { vi.advanceTimersByTime(8000); });
        expect(screen.getByRole('status').textContent).toContain('stay paired');
        expect(attempts).toBe(2);
      } finally {
        vi.useRealTimers();
      }
    }
    fireEvent.click(await screen.findByRole('button', { name: 'Cancel' }));
    expect(await screen.findByRole('button', { name: 'Reconnect network' })).toBeTruthy();
    expect(screen.getAllByRole('button')).toHaveLength(1);
    expect(screen.getByRole('heading', { name: 'This computer is paired' })).toBeTruthy();
    expect(screen.queryByText(samplePreview.origin)).toBeNull();
    expect(screen.queryByRole('alert')).toBeNull();
    expect(screen.queryByTestId('console-app')).toBeNull();
    expect(attempts).toBe(attempt);
  }
});

it('reads progress only for a slow reconnect and stops once the network is up', async () => {
  vi.useFakeTimers();
  try {
    const waiting = { phase: 'waiting_for_network', isolated: true, reconnect: true };
    let resolve!: () => void;
    native.invoke.mockImplementationOnce(() => new Promise(done => { resolve = () => done(waiting); }))
      .mockResolvedValue({ ...waiting, network_joined: true });
    render(<I18nProvider initialLocale="zh-CN"><CancelReconnect /></I18nProvider>);
    const advance = (ms: number) => act(async () => { await vi.advanceTimersByTimeAsync(ms); });
    await advance(7999);
    expect(native.invoke).not.toHaveBeenCalled();
    await advance(20_000);
    expect(screen.getByRole('status').textContent).toContain('仍在连接组网');
    expect(native.invoke.mock.calls.map(([cmd]) => cmd)).toEqual(['first_device_status']);
    await act(async () => resolve());
    await advance(8000);
    expect(screen.getByRole('status').textContent).toContain('正在等待服务');
    await advance(60_000);
    expect(native.invoke.mock.calls.map(([cmd]) => cmd)).toEqual(['first_device_status', 'first_device_status']);
    fireEvent.click(screen.getByRole('button', { name: '取消' }));
    expect(native.invoke).toHaveBeenLastCalledWith('first_device_cancel');
  } finally {
    vi.useRealTimers();
  }
});

it('leaves completion to the original reconnect when progress is ready or unavailable', async () => {
  vi.useFakeTimers();
  try {
    native.invoke.mockResolvedValueOnce({ phase: 'ready' }).mockRejectedValueOnce(new Error('unavailable'));
    for (const count of [1, 2]) {
      const view = render(<I18nProvider initialLocale="en"><CancelReconnect /></I18nProvider>);
      await act(async () => { await vi.advanceTimersByTimeAsync(40_000); });
      expect(native.invoke).toHaveBeenCalledTimes(count);
      expect(screen.getByRole('button', { name: 'Cancel' })).toBeTruthy();
      expect(screen.queryByRole('alert')).toBeNull();
      view.unmount();
    }
  } finally {
    vi.useRealTimers();
  }
});

it('keeps the console closed when trust fails during reconnect', async () => {
  let blocked = false;
  native.invoke.mockImplementation(async (cmd: string) => {
    if (cmd === 'first_device_status') {
      return { phase: blocked ? 'ready' : 'waiting_for_network', origin: samplePreview.origin, isolated: true, reconnect: true };
    }
    if (cmd === 'session_state') return { configured: true, fail_closed: blocked };
    if (cmd === 'first_device_resume') {
      blocked = true;
      throw { code: 'TLS_PIN_MISMATCH' };
    }
    throw new Error('unexpected');
  });
  render(<I18nProvider initialLocale="en"><ThemeProvider><Root /></ThemeProvider></I18nProvider>);
  expect(await screen.findByText('Device trust unavailable')).toBeTruthy();
  expect(screen.queryByTestId('console-app')).toBeNull();
  expect(screen.queryByRole('button', { name: 'Check connection' })).toBeNull();
  expect(screen.queryByRole('button', { name: 'Reconnect network' })).toBeNull();
});

it('shows isolated preview copy only when isolated=true', async () => {
  native.invoke.mockResolvedValueOnce({ ...samplePreview, isolated: true });
  renderSetup('zh-CN', null);
  fireEvent.click(screen.getByRole('button', { name: '导入配置包' }));
  expect(await screen.findByText(/应用内组网不改系统网络.*受管主机/)).toBeTruthy();
});

it('offers re-import after rejection, keeps the old setup on cancel and confirms the new fingerprint', async () => {
  const waiting = { phase: 'waiting_for_network' as const, origin: samplePreview.origin };
  native.invoke.mockImplementation(async (cmd: string, args?: unknown) => {
    if (cmd === 'first_device_resume') throw { code: 'SETUP_BUNDLE_REJECTED' };
    if (cmd === 'first_device_status') return { ...waiting, can_replace: true };
    if (cmd === 'first_device_pick') return samplePreview;
    if (cmd === 'first_device_cancel') return;
    if (cmd === 'first_device_confirm') {
      expect(args).toEqual({ fingerprint: samplePreview.fingerprint });
      return { ...waiting, phase: 'ready' };
    }
    throw new Error('unexpected');
  });
  const { onReady } = renderSetup('zh-CN', waiting);
  fireEvent.click(screen.getByRole('button', { name: '检查连接' }));
  fireEvent.click(await screen.findByRole('button', { name: '选择新配置包' }));
  fireEvent.click(await screen.findByRole('button', { name: '取消' }));
  expect(native.invoke).not.toHaveBeenCalledWith('first_device_confirm', expect.anything());
  fireEvent.click(await screen.findByRole('button', { name: '选择新配置包' }));
  fireEvent.click(await screen.findByRole('button', { name: '替换未完成的配置' }));
  await waitFor(() => expect(onReady).toHaveBeenCalledOnce());
});

it('ignores cancelled file picker without showing an error', async () => {
  native.invoke.mockResolvedValueOnce(null);
  renderSetup('en', null);
  fireEvent.click(screen.getByRole('button', { name: 'Import setup bundle' }));
  await waitFor(() => expect(native.invoke).toHaveBeenCalledWith('first_device_pick'));
  expect(screen.queryByRole('alert')).toBeNull();
});

it.each([
  ['bundle_expired', '配置包已过期'],
  ['desktop_enrollment_required', '轮换令牌生成的配置包不能用于首次入网'],
  ['unknown_detail', 'host-agent.json 仅供主机程序使用'],
])('offers the correct next step for a rejected selection (%s)', async (reason, hint) => {
  native.invoke.mockRejectedValueOnce({ code: 'BUNDLE_INVALID', details: { reason } });
  renderSetup('zh-CN');
  fireEvent.click(screen.getByRole('button', { name: '导入配置包' }));
  expect((await screen.findByRole('alert')).textContent).toContain(hint);
  expect(document.body.textContent).not.toContain(reason);
  expect(screen.queryByRole('button', { name: '确认导入' })).toBeNull();
});

it('discloses local Tailscale behavior before confirm and maps new errors with status recovery', async () => {
  native.invoke
    .mockResolvedValueOnce(samplePreview)
    .mockRejectedValueOnce({ code: 'NETWORK_JOIN_FAILED', message: 'private-join-detail' })
    .mockResolvedValueOnce({ phase: 'waiting_for_network', origin: samplePreview.origin })
    .mockResolvedValueOnce({ phase: 'ready', origin: samplePreview.origin });
  const { onReady } = renderSetup('zh-CN', null);

  fireEvent.click(screen.getByRole('button', { name: '导入配置包' }));
  expect(await screen.findByText(/本机未登录的 Tailscale.*默认出口不变.*启动主机程序/)).toBeTruthy();

  fireEvent.click(screen.getByRole('button', { name: '确认导入' }));
  expect(await screen.findByText('等待组网连接')).toBeTruthy();
  expect((await screen.findByRole('alert')).textContent).toContain('确认服务权限与网络');
  expect(document.body.textContent).not.toContain('private-join-detail');
  expect(document.body.textContent).not.toContain('NETWORK_JOIN_FAILED');
  expect(screen.queryByRole('button', { name: '选择新配置包' })).toBeNull();
  expect(native.invoke).toHaveBeenCalledWith('first_device_status');

  fireEvent.click(screen.getByRole('button', { name: '检查连接' }));
  await waitFor(() => expect(onReady).toHaveBeenCalledOnce());
});

it.each([
  ['NETWORK_IN_USE', '保留原有连接，请使用未绑定设备'],
  ['NETWORK_SERVICE_UNAVAILABLE', '请安装并启动 Tailscale'],
  ['NETWORK_OPERATOR_REQUIRED', 'Linux 需要 Tailscale 运维者权限'],
  ['NETWORK_ENGINE_UNAVAILABLE', '专用组网引擎暂不可用'],
  ['NETWORK_JOIN_FAILED', '确认服务权限与网络'],
  ['NETWORK_PROFILE_INVALID', '网络配置校验未通过'],
  ['BUNDLE_INVALID', '配置包校验未通过'],
  ['VAULT_UNAVAILABLE', '本机安全存储暂不可用'],
  ['TRANSPORT_TIMEOUT', '连接管理服务超时'],
  ['TLS_PIN_MISMATCH', '服务证书与本机信任记录不符'],
  ['TLS_UNAVAILABLE', '无法加载系统信任的证书'],
  ['UNAVAILABLE', '管理服务暂时无法处理请求'],
  ['NETWORK_SERVICE_RESPONSE_INVALID', '管理服务返回了异常响应'],
])('maps %s to a generic zh-CN retry hint without leaking raw details', async (code, expected) => {
  native.invoke
    .mockResolvedValueOnce(samplePreview)
    .mockRejectedValueOnce({ code, message: 'raw-detail-must-not-appear' })
    .mockResolvedValueOnce(null);
  renderSetup('zh-CN', null);
  fireEvent.click(screen.getByRole('button', { name: '导入配置包' }));
  fireEvent.click(await screen.findByRole('button', { name: '确认导入' }));
  const alert = await screen.findByRole('alert');
  expect(alert.textContent).toContain(expected);
  expect(document.body.textContent).not.toContain(code);
  expect(document.body.textContent).not.toContain('raw-detail-must-not-appear');
});
