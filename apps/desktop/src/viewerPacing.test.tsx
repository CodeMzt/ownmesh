import { cleanup, fireEvent, render, screen, within } from '@testing-library/react';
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
    { preset: 'balanced' },
  );
  expect(screen.getByTestId('remote-pacing').getAttribute('data-pacing')).toBe('balanced');

  fireEvent.click(low);
  expect(handle.setPacing).toHaveBeenCalledWith('low');
  expect(screen.getByTestId('remote-pacing').getAttribute('data-pacing')).toBe('low');

  fireEvent.keyDown(within(group).getByRole('radio', { name: 'Low 15/s' }), { key: 'ArrowLeft' });
  expect(handle.setPacing).toHaveBeenLastCalledWith('balanced');
  expect(screen.getByTestId('remote-pacing').getAttribute('data-pacing')).toBe('balanced');
});

it('stops the active viewer on disconnect and unmount', async () => {
  const { unmount } = show();
  fireEvent.click(await screen.findByRole('button', { name: 'View screen' }));
  fireEvent.click(screen.getByRole('button', { name: 'Disconnect' }));
  expect(handle.stop).toHaveBeenCalledTimes(1);
  unmount();
  expect(handle.stop).toHaveBeenCalledTimes(1);

  const second = show();
  fireEvent.click(await screen.findByRole('button', { name: 'View screen' }));
  second.unmount();
  expect(handle.stop).toHaveBeenCalledTimes(2);
});
