import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { I18nProvider } from '@/i18n';
import { RouterProvider } from '@/app/router';
import Devices from './Devices';
import { desktop, type Inventory } from './bridge';
import { openViewer } from './screen';

vi.mock('./screen', () => ({ openViewer: vi.fn() }));

function inventory(): Inventory {
  const expires = new Date(Date.now() + 60_000).toISOString();
  return {
    verified: true, expires, revoked_targets: [], sessions_ended: [],
    targets: [{
      target_id: 'dev_target', name: 'work-pc', revoked: false, certificate_valid_now: true,
      certificate: { revision: 1, certificate_id: 'cert', not_after: expires },
      grant: { remote: 'view', files: 'deny' },
    }],
  };
}

function show() {
  window.history.replaceState({}, '', '/remote');
  return render(
    <I18nProvider initialLocale="en">
      <RouterProvider><Devices /></RouterProvider>
    </I18nProvider>,
  );
}

const handle = { stop: vi.fn(), setPacing: vi.fn() };

beforeEach(() => {
  handle.stop.mockReset();
  handle.setPacing.mockReset();
  vi.mocked(openViewer).mockReset().mockReturnValue(handle);
  vi.spyOn(desktop, 'inventory').mockResolvedValue(inventory());
});
afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

it('offers keyboard-accessible 60/30/15 request-frequency options after the main action', async () => {
  show();
  const main = await screen.findByRole('button', { name: 'View screen' });
  expect(document.querySelector('.desk-bar button')).toBe(main);

  expect(screen.queryByRole('button', { name: 'Motion quality' })).toBeNull();
  fireEvent.click(screen.getByRole('button', { name: 'More connection options' }));
  fireEvent.click(screen.getByRole('menuitem', { name: 'Motion quality' }));
  const group = screen.getByRole('radiogroup', {
    name: 'Requested update frequency (updates per second, not actual FPS)',
  });
  const smooth = within(group).getByRole('radio', { name: 'Smooth 60/s' });
  const balanced = within(group).getByRole('radio', { name: 'Balanced 30/s' });
  const low = within(group).getByRole('radio', { name: 'Low 15/s' });
  expect(balanced.getAttribute('aria-checked')).toBe('true');
  expect(smooth.getAttribute('aria-checked')).toBe('false');
  expect(low.getAttribute('aria-checked')).toBe('false');

  fireEvent.click(main);
  expect(openViewer).toHaveBeenCalledWith(
    expect.any(HTMLElement),
    'dev_target',
    expect.any(Function),
    { preset: 'balanced', onHostVerified: expect.any(Function) },
  );
  expect(screen.queryByTestId('remote-pacing')).toBeNull();
  fireEvent.click(screen.getByRole('button', { name: 'Motion quality' }));
  expect(screen.getByTestId('remote-pacing').getAttribute('data-pacing')).toBe('balanced');

  fireEvent.click(screen.getByRole('radio', { name: 'Low 15/s' }));
  expect(handle.setPacing).toHaveBeenCalledWith('low');
  expect(screen.getByTestId('remote-pacing').getAttribute('data-pacing')).toBe('low');

  fireEvent.keyDown(screen.getByRole('radio', { name: 'Low 15/s' }), { key: 'ArrowLeft' });
  expect(handle.setPacing).toHaveBeenLastCalledWith('balanced');
  expect(screen.getByTestId('remote-pacing').getAttribute('data-pacing')).toBe('balanced');
});

it('stops the active viewer on cancel, disconnect, and unmount', async () => {
  let notifyFn: ((status: 'connected' | 'closed' | 'failed', err?: unknown) => void) | undefined;
  vi.mocked(openViewer).mockImplementation((_el, _target, notify) => {
    notifyFn = notify;
    return handle;
  });

  const { unmount } = show();
  fireEvent.click(await screen.findByRole('button', { name: 'View screen' }));
  fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
  expect(handle.stop).toHaveBeenCalledTimes(1);

  fireEvent.click(screen.getByRole('button', { name: 'View screen' }));
  await waitFor(() => expect(notifyFn).toBeDefined());
  act(() => notifyFn?.('connected'));
  fireEvent.click(screen.getByRole('button', { name: 'Disconnect' }));
  expect(handle.stop).toHaveBeenCalledTimes(2);
  unmount();
  expect(handle.stop).toHaveBeenCalledTimes(2);

  const second = show();
  fireEvent.click(await screen.findByRole('button', { name: 'View screen' }));
  second.unmount();
  expect(handle.stop).toHaveBeenCalledTimes(3);
});
