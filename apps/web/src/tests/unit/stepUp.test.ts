import { describe, expect, it, vi } from 'vitest';
import { ApiError } from '@/api/errors';
import { createStepUpRunner, isStepUpCancelled, StepUpCancelledError, StepUpManager } from '@/stores/stepUp';

const freshRequired = () => new ApiError({ status: 403, code: 'fresh_login_required' });
const invalid = () => new ApiError({ status: 401, code: 'session_invalid' });

describe('step-up runner (Fresh retry contract)', () => {
  it('opens the prompt on 403 fresh_login_required and retries the same payload exactly once', async () => {
    const prompt = vi.fn(async () => true);
    const action = vi.fn().mockRejectedValueOnce(freshRequired()).mockResolvedValueOnce({ ok: true, device: { id: 'd1' } });
    const runner = createStepUpRunner(prompt);
    const result = await runner.run(action);
    expect(result).toEqual({ ok: true, device: { id: 'd1' } });
    expect(prompt).toHaveBeenCalledTimes(1);
    expect(action).toHaveBeenCalledTimes(2);
  });

  it('passes through successful actions and non-fresh errors without prompting', async () => {
    const prompt = vi.fn(async () => true);
    const runner = createStepUpRunner(prompt);
    await expect(runner.run(async () => 'ok')).resolves.toBe('ok');
    await expect(runner.run(async () => Promise.reject(invalid()))).rejects.toMatchObject({ status: 401 });
    await expect(runner.run(async () => Promise.reject(new ApiError({ status: 409, code: 'device_state_invalid' })))).rejects.toMatchObject({
      code: 'device_state_invalid',
    });
    expect(prompt).not.toHaveBeenCalled();
  });

  it('cancel throws StepUpCancelledError, sends nothing and lets callers keep the draft', async () => {
    const prompt = vi.fn(async () => false);
    const action = vi.fn(async () => 'never');
    const runner = createStepUpRunner(prompt);
    // First action attempt fails fresh; the retry must never run after cancellation.
    action.mockRejectedValueOnce(freshRequired());
    const error = (await runner.run(action).catch((e: unknown) => e)) as ApiError;
    expect(error).toBeInstanceOf(StepUpCancelledError);
    expect(isStepUpCancelled(error)).toBe(true);
    expect(action).toHaveBeenCalledTimes(1);
    expect(prompt).toHaveBeenCalledTimes(1);
  });

  it('does not loop when the single retry fails fresh again (returns the error to the caller)', async () => {
    const prompt = vi.fn(async () => true);
    const action = vi.fn().mockRejectedValue(freshRequired());
    const runner = createStepUpRunner(prompt);
    const error = (await runner.run(action).catch((e: unknown) => e)) as ApiError;
    expect(error).toBeInstanceOf(ApiError);
    expect(error.isFreshLoginRequired).toBe(true);
    expect(prompt).toHaveBeenCalledTimes(1);
    expect(action).toHaveBeenCalledTimes(2);
  });

  it('returns non-fresh errors from the retry without prompting twice', async () => {
    const prompt = vi.fn(async () => true);
    const action = vi.fn().mockRejectedValueOnce(freshRequired()).mockRejectedValueOnce(new ApiError({ status: 500, code: 'internal_error' }));
    const runner = createStepUpRunner(prompt);
    await expect(runner.run(action)).rejects.toMatchObject({ status: 500 });
    expect(prompt).toHaveBeenCalledTimes(1);
  });
});

describe('StepUpManager (single dialog)', () => {
  it('shares one pending prompt between concurrent callers and settles once', async () => {
    const manager = new StepUpManager();
    expect(manager.getState().open).toBe(false);
    const a = manager.request();
    const b = manager.request();
    expect(manager.getState().open).toBe(true);
    expect(manager.getState().sequence).toBe(1);
    manager.settle(true);
    await expect(a).resolves.toBe(true);
    await expect(b).resolves.toBe(true);
    expect(manager.getState().open).toBe(false);
    manager.settle(false); // no pending prompt → no-op
    const c = manager.request();
    expect(manager.getState().sequence).toBe(2);
    manager.abort();
    await expect(c).resolves.toBe(false);
  });
});
