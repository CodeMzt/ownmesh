import { ApiError, isApiError } from '@/api/errors';

/** Thrown when the user cancels the step-up dialog: callers keep their draft and send nothing. */
export class StepUpCancelledError extends Error {
  constructor() {
    super('step-up cancelled');
    this.name = 'StepUpCancelledError';
  }
}

export function isStepUpCancelled(error: unknown): boolean {
  return error instanceof StepUpCancelledError;
}

export interface StepUpRunner {
  run<T>(action: () => Promise<T>): Promise<T>;
}

/**
 * Wraps a Fresh mutation: if it fails with 403 fresh_login_required, asks for step-up
 * credentials, then retries the SAME action exactly once (02 §4.1, 07 §2.6, 08 §4.2).
 * - Cancel → StepUpCancelledError (no request sent, draft untouched).
 * - Retry fails again with fresh_login_required → the error is returned to the caller (no loop).
 * - 401 session_invalid is dispatched by the API client directly, never here.
 */
export function createStepUpRunner(promptForStepUp: () => Promise<boolean>): StepUpRunner {
  return {
    async run<T>(action: () => Promise<T>): Promise<T> {
      try {
        return await action();
      } catch (error) {
        if (!isApiError(error) || !error.isFreshLoginRequired) throw error;
        const ok = await promptForStepUp();
        if (!ok) throw new StepUpCancelledError();
        // Retry the original request exactly once with the preserved payload/idempotency key.
        try {
          return await action();
        } catch (retryError) {
          if (isApiError(retryError) && retryError.isFreshLoginRequired) throw retryError;
          throw retryError;
        }
      }
    },
  };
}

export interface StepUpRequestState {
  open: boolean;
  /** increments each time a new prompt is opened (used to reset the dialog form). */
  sequence: number;
}

interface PendingPrompt {
  promise: Promise<boolean>;
  resolve: (ok: boolean) => void;
}

/**
 * Coordinates the single global step-up dialog. Concurrent callers share the open prompt.
 * The dialog itself performs POST /session/step-up and owns its inline error handling.
 */
export class StepUpManager {
  private pending: PendingPrompt | null = null;
  private state: StepUpRequestState = { open: false, sequence: 0 };
  private listeners = new Set<() => void>();

  getState = (): StepUpRequestState => this.state;

  subscribe = (listener: () => void): (() => void) => {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  };

  private emit(): void {
    for (const l of this.listeners) l();
  }

  request = (): Promise<boolean> => {
    if (this.pending) return this.pending.promise;
    let resolve!: (ok: boolean) => void;
    const promise = new Promise<boolean>((res) => {
      resolve = res;
    });
    this.pending = { promise, resolve };
    this.state = { open: true, sequence: this.state.sequence + 1 };
    this.emit();
    return promise;
  };

  /** Called by the dialog: true when step-up succeeded, false when cancelled. */
  settle = (ok: boolean): void => {
    const p = this.pending;
    if (!p) return;
    this.pending = null;
    this.state = { open: false, sequence: this.state.sequence };
    this.emit();
    p.resolve(ok);
  };

  /** Forces the dialog closed without success (e.g., 401 session expiry). */
  abort = (): void => this.settle(false);
}

/** Convenience guard used by callers that need to distinguish API errors from cancellation. */
export function rethrowUnlessCancelled(error: unknown): never {
  throw error;
}

export { ApiError, isApiError };
