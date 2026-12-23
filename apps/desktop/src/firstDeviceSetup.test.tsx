import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { I18nProvider } from '@/i18n';
import { ThemeProvider } from '@/app/providers/ThemeProvider';
import { FirstDeviceSetup } from './FirstDeviceSetup';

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
  device: { id: 'dev_01', name: 'laptop-main', kind: 'desktop' },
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

  fireEvent.click(screen.getByRole('button', { name: 'Import setup bundle' }));
  expect(await screen.findByText(samplePreview.fingerprint)).toBeTruthy();
  expect(screen.getByText(samplePreview.instance_id)).toBeTruthy();
  expect(screen.getByText(samplePreview.origin)).toBeTruthy();
  expect(screen.getByText(samplePreview.portal_origin)).toBeTruthy();
  expect(screen.getByText(samplePreview.device.name)).toBeTruthy();
  expect(screen.getByText(samplePreview.device.id)).toBeTruthy();
  expect(screen.getByText(samplePreview.device.kind)).toBeTruthy();
  expect(screen.getByText(new RegExp(samplePreview.expires))).toBeTruthy();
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
  expect(screen.getByText(/OwnMesh 覆盖网络/)).toBeTruthy();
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
  expect(await screen.findByText('等待连接覆盖网络')).toBeTruthy();
  expect(screen.queryByTestId('console-app')).toBeNull();
  fireEvent.click(screen.getByRole('button', { name: '检查连接' }));
  expect(await screen.findByTestId('console-app')).toBeTruthy();
});

it('ignores cancelled file picker without showing an error', async () => {
  native.invoke.mockResolvedValueOnce(null);
  renderSetup('en', null);
  fireEvent.click(screen.getByRole('button', { name: 'Import setup bundle' }));
  await waitFor(() => expect(native.invoke).toHaveBeenCalledWith('first_device_pick'));
  expect(screen.queryByRole('alert')).toBeNull();
});

it('discloses local Tailscale behavior before confirm and maps new errors with status recovery', async () => {
  native.invoke
    .mockResolvedValueOnce(samplePreview)
    .mockRejectedValueOnce({ code: 'NETWORK_JOIN_FAILED', message: 'private-join-detail' })
    .mockResolvedValueOnce({ phase: 'waiting_for_network', origin: samplePreview.origin })
    .mockResolvedValueOnce({ phase: 'ready', origin: samplePreview.origin });
  const { onReady } = renderSetup('zh-CN', null);

  fireEvent.click(screen.getByRole('button', { name: '导入引导包' }));
  expect(await screen.findByText('将使用本机未登录的 Tailscale 服务加入该网络，不接管默认出口。')).toBeTruthy();

  fireEvent.click(screen.getByRole('button', { name: '确认导入' }));
  expect(await screen.findByText('等待连接覆盖网络')).toBeTruthy();
  expect((await screen.findByRole('alert')).textContent).toContain('确认服务权限与网络');
  expect(document.body.textContent).not.toContain('private-join-detail');
  expect(document.body.textContent).not.toContain('NETWORK_JOIN_FAILED');
  expect(native.invoke).toHaveBeenCalledWith('first_device_status');

  fireEvent.click(screen.getByRole('button', { name: '检查连接' }));
  await waitFor(() => expect(onReady).toHaveBeenCalledOnce());
});

it.each([
  ['NETWORK_IN_USE', '保留原有连接，请使用未绑定设备'],
  ['NETWORK_SERVICE_UNAVAILABLE', '请安装并启动 Tailscale'],
  ['NETWORK_JOIN_FAILED', '确认服务权限与网络'],
  ['NETWORK_PROFILE_INVALID', '网络配置校验未通过'],
  ['BUNDLE_INVALID', '引导信息校验未通过'],
  ['VAULT_UNAVAILABLE', '本机安全存储暂不可用'],
])('maps %s to a generic zh-CN retry hint without leaking raw details', async (code, expected) => {
  native.invoke
    .mockResolvedValueOnce(samplePreview)
    .mockRejectedValueOnce({ code, message: 'raw-detail-must-not-appear' })
    .mockResolvedValueOnce(null);
  renderSetup('zh-CN', null);
  fireEvent.click(screen.getByRole('button', { name: '导入引导包' }));
  fireEvent.click(await screen.findByRole('button', { name: '确认导入' }));
  const alert = await screen.findByRole('alert');
  expect(alert.textContent).toContain(expected);
  expect(document.body.textContent).not.toContain(code);
  expect(document.body.textContent).not.toContain('raw-detail-must-not-appear');
});
