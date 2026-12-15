import { renderHook, waitFor } from '@testing-library/react';
import { beforeEach, expect, it, vi } from 'vitest';
import { ApiError, clientError } from '@/api/errors';
import { normalizeDevice, normalizeDeviceAction, normalizeSession } from '@/api/normalize';
import { useDeviceWrites } from '@/features/devices/useDeviceWrites';
import { createAuthStore } from '@/stores/auth';
import { createStepUpRunner, StepUpCancelledError } from '@/stores/stepUp';

vi.mock('@/app/providers/runtime', () => ({ useRuntime: () => runtime }));

const send = vi.fn();
const prompt = vi.fn<() => Promise<boolean>>();
const refresh = vi.fn();
const authStore = createAuthStore();
const runtime = {
  authStore,
  stepUp: createStepUpRunner(prompt),
  queryClient: { invalidateQueries: refresh },
  api: { devices: { create: send, action: send } },
};

function login(id = 'a') {
  loginAs(id, id);
}

function loginAs(deviceId: string, sessionId: string) {
  authStore.setSession(normalizeSession({ authenticated: true, device: { id: deviceId }, session_id: sessionId }));
}

function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

const confirmedAction = (extra: Record<string, unknown> = {}) =>
  normalizeDeviceAction({ ok: true, device: { id: 'dev', name: 'dev', kind: 'client', status: 'active' }, ...extra });

const confirmedEnroll = () =>
  normalizeDeviceAction({ ok: true, device: { id: 'dev', name: 'dev', kind: 'client', status: 'pending' }, bundle: { bootstrap_id: 'a'.repeat(32) } });

beforeEach(() => {
  send.mockReset();
  prompt.mockReset();
  refresh.mockReset();
  login();
});

it('keeps uncertain create requests scoped to the draft and terminates a 404', async () => {
  const { result } = renderHook(() => useDeviceWrites('create'));
  send.mockRejectedValueOnce(clientError('timeout'))
    .mockRejectedValueOnce(new ApiError({ status: 404, code: 'not_found' }))
    .mockResolvedValue(normalizeDevice({ id: 'new' }));
  const body = { name: 'new', kind: 'client' as const, platform: 'windows' };
  await expect(result.current.create(body)).rejects.toMatchObject({ code: 'timeout' });
  await expect(result.current.create(body)).rejects.toMatchObject({ status: 404 });
  expect(refresh).toHaveBeenCalledWith({ queryKey: ['devices'] });
  await result.current.create(body);
  expect(send.mock.calls[0][1]).toBe(send.mock.calls[1][1]);
  expect(send.mock.calls[2][1]).not.toBe(send.mock.calls[1][1]);
});

it('keeps unresolved native results across step-up, splits drafts and clears keys on logout', async () => {
  const { result } = renderHook(() => useDeviceWrites('rotate'));
  send.mockResolvedValue({ ...normalizeDeviceAction({}), nativeDelivery: 'unknown' });
  const rotate = () => result.current.action('one', { action: 'rotate-token' });
  await rotate();
  authStore.markFresh(null);
  await rotate();
  await result.current.action('two', { action: 'rotate-token' });
  await result.current.action('one', { action: 'enroll' });
  authStore.signedOut();
  await expect(rotate()).rejects.toBeInstanceOf(StepUpCancelledError);
  login();
  await rotate();
  expect(send.mock.calls[0][2]).toBe(send.mock.calls[1][2]);
  expect(new Set(send.mock.calls.map(c => c[2])).size).toBe(4);
});

it.each(['switch', 'unmount', 'relogin'])('rejects a late step-up retry on %s', async change => {
  const { result, rerender, unmount } = renderHook(scope => useDeviceWrites(scope), { initialProps: 'one' });
  let resume!: (approved: boolean) => void;
  prompt.mockImplementation(() => new Promise(resolve => { resume = resolve; }));
  send.mockRejectedValueOnce(new ApiError({ status: 403, code: 'fresh_login_required' }))
    .mockResolvedValue(normalizeDeviceAction({}));
  const old = result.current;
  const pending = old.action('one', { action: 'disable' });
  await waitFor(() => expect(prompt).toHaveBeenCalledOnce());
  if (change === 'switch') rerender('two');
  if (change === 'unmount') unmount();
  if (change === 'relogin') login('b');
  resume(true);
  await expect(pending).rejects.toBeInstanceOf(StepUpCancelledError);
  if (change !== 'relogin') await expect(old.action('one', { action: 'disable' })).rejects.toBeInstanceOf(StepUpCancelledError);
  expect(send).toHaveBeenCalledOnce();
});

it('does not display a delayed enrollment response after leaving a device', async () => {
  const { result, rerender } = renderHook(scope => useDeviceWrites(scope), { initialProps: 'one' });
  let done!: () => void;
  send.mockImplementation(() => new Promise(resolve => { done = () => resolve(normalizeDeviceAction({ ok: true })); }));
  const pending = result.current.action('one', { action: 'enroll' });
  rerender('two');
  done();
  await expect(pending).rejects.toBeInstanceOf(StepUpCancelledError);
});

it('coalesces repeated clicks for one intent and preserves its key across uncertain failures', async () => {
  const { result } = renderHook(() => useDeviceWrites('one'));
  const firstResponse = deferred<ReturnType<typeof normalizeDeviceAction>>();
  const retryResponse = deferred<ReturnType<typeof normalizeDeviceAction>>();
  send.mockImplementationOnce(() => firstResponse.promise)
    .mockImplementationOnce(() => retryResponse.promise)
    .mockResolvedValueOnce(confirmedAction());
  const body = { action: 'disable' as const };
  const first = result.current.action('dev', body);
  const duplicate = result.current.action('dev', body);
  expect(duplicate).toBe(first);
  expect(send).toHaveBeenCalledOnce();
  const settled = Promise.allSettled([first, duplicate]);
  firstResponse.reject(new ApiError({ status: 503, code: 'unavailable' }));
  expect(await settled).toMatchObject([{ status: 'rejected' }, { status: 'rejected' }]);
  const retry = result.current.action('dev', body);
  retryResponse.resolve(confirmedAction());
  await expect(retry).resolves.toMatchObject({ ok: true });
  await result.current.action('dev', body);
  expect(send).toHaveBeenCalledTimes(3);
  expect(send.mock.calls[1][2]).toBe(send.mock.calls[0][2]);
  expect(send.mock.calls[2][2]).not.toBe(send.mock.calls[1][2]);
});

it.each([
  ['session', 'a', 'b'],
  ['device', 'b', 'a'],
] as const)('rejects a late result and isolates a new request when only the %s identity changes', async (_field, deviceId, sessionId) => {
  const { result } = renderHook(() => useDeviceWrites('one'));
  const oldResponse = deferred<ReturnType<typeof normalizeDeviceAction>>();
  const nextResponse = deferred<ReturnType<typeof normalizeDeviceAction>>();
  send.mockImplementationOnce(() => oldResponse.promise)
    .mockImplementationOnce(() => nextResponse.promise);
  const body = { action: 'disable' as const };
  const old = result.current.action('dev', body);
  loginAs(deviceId, sessionId);
  const next = result.current.action('dev', body);
  expect(next).not.toBe(old);
  expect(send).toHaveBeenCalledTimes(2);
  expect(send.mock.calls[1][2]).not.toBe(send.mock.calls[0][2]);
  oldResponse.resolve(confirmedAction());
  await expect(old).rejects.toBeInstanceOf(StepUpCancelledError);
  nextResponse.resolve(confirmedAction());
  await expect(next).resolves.toMatchObject({ ok: true });
});

it('uses a fresh key after a replay even when native delivery is uncertain', async () => {
  const { result } = renderHook(() => useDeviceWrites('one'));
  send.mockResolvedValueOnce({ ...normalizeDeviceAction({ replay_secret_omitted: true }), nativeDelivery: 'unknown' })
    .mockResolvedValueOnce(confirmedEnroll());
  await result.current.action('dev', { action: 'enroll' });
  await result.current.action('dev', { action: 'enroll' });
  expect(send.mock.calls[1][2]).not.toBe(send.mock.calls[0][2]);
});

it('keeps the key for ambiguous action responses until a confirmed payload arrives', async () => {
  const { result } = renderHook(() => useDeviceWrites('one'));
  send.mockResolvedValueOnce(normalizeDeviceAction({ ok: true, device: { id: 'dev' } }))
    .mockResolvedValueOnce(normalizeDeviceAction({ ok: true, device: { id: 'dev' } }))
    .mockResolvedValueOnce(confirmedEnroll());
  const enroll = () => result.current.action('dev', { action: 'enroll' });
  await expect(enroll()).rejects.toMatchObject({ code: 'invalid_response' });
  await expect(enroll()).rejects.toMatchObject({ code: 'invalid_response' });
  await enroll();
  expect(send.mock.calls[1][2]).toBe(send.mock.calls[0][2]);
  expect(send.mock.calls[2][2]).toBe(send.mock.calls[0][2]);
});

it('keeps the create key for an empty normalized device and settles only with an identity', async () => {
  const { result } = renderHook(() => useDeviceWrites('create'));
  const body = { name: 'new', kind: 'client' as const, platform: 'windows' };
  send.mockResolvedValueOnce(normalizeDevice({})).mockResolvedValueOnce(normalizeDevice({ id: 'new' }));
  await expect(result.current.create(body)).rejects.toMatchObject({ code: 'invalid_response' });
  await result.current.create(body);
  expect(send.mock.calls[0][1]).toBe(send.mock.calls[1][1]);
});

it('releases keys for explicit native success and legal replay without payload details', async () => {
  const { result } = renderHook(() => useDeviceWrites('one'));
  const saved = { ...normalizeDeviceAction({ ok: true }), nativeDelivery: 'saved' as const };
  send.mockResolvedValueOnce(saved).mockResolvedValueOnce(saved);
  await result.current.action('dev', { action: 'rotate-token' });
  await result.current.action('dev', { action: 'rotate-token' });
  expect(send.mock.calls[1][2]).not.toBe(send.mock.calls[0][2]);
  const replay = normalizeDeviceAction({ ok: true, replay_secret_omitted: true });
  send.mockResolvedValueOnce(replay).mockResolvedValueOnce(replay);
  await result.current.action('two', { action: 'enroll' });
  await result.current.action('two', { action: 'enroll' });
  expect(send.mock.calls[3][2]).not.toBe(send.mock.calls[2][2]);
});
