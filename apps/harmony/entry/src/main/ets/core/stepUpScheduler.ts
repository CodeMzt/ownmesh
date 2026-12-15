// SPDX-License-Identifier: GPL-3.0-or-later
// Step-up request/retry scheduler shared by AppStore and Node stub-transport tests.
// Platform independent: no ArkUI, @kit, or Node imports. Fresh requests open the
// existing step-up dialog; 403 step_up_failed / 429 stay inline with session and
// draft untouched; only a session-expiring 401 clears pending state; success
// resumes the pending action exactly once.

import type { ProblemDetails } from './problem';
import { dispatchProblem, isFreshRequired, isSessionInvalid, problemMessageKey } from './problem';

export interface FreshAttemptResult<T> {
  ok: boolean;
  value: T | null;
  problem: ProblemDetails | null;
}

export interface FreshRequestCallbacks<T> {
  onSuccess: (value: T) => Promise<void>;
  onProblem: (problem: ProblemDetails | null) => Promise<void>;
  onSessionExpired: () => void;
  onStepUpRequired: (labelKey: string) => void;
}

export interface StepUpTransportResult {
  ok: boolean;
  freshUntilMs: number;
  problem: ProblemDetails | null;
}

export interface StepUpSubmitCallbacks {
  onFresh: (freshUntilMs: number) => void;
  onInlineProblem: (problem: ProblemDetails | null, messageKey: string) => void;
  onSessionExpired: () => void;
}

export type StepUpSubmitOutcome = 'success' | 'inline_error' | 'session_expired' | 'stale';

export class StepUpScheduler {
  private pending: (() => Promise<void>) | null = null;
  private pendingLabelKey: string = '';
  private generation: number = 0;

  hasPending(): boolean {
    return this.pending !== null;
  }

  pendingLabel(): string {
    return this.pendingLabelKey;
  }

  invalidate(): void {
    this.pending = null;
    this.pendingLabelKey = '';
    this.generation = this.generation + 1;
  }

  cancel(): void {
    this.invalidate();
  }

  // Register an action that must wait for a local Fresh precheck to open step-up.
  stage(labelKey: string, retry: () => Promise<void>): void {
    this.invalidate();
    const generation = this.generation;
    this.pending = async (): Promise<void> => {
      if (generation !== this.generation) {
        return;
      }
      await retry();
    };
    this.pendingLabelKey = labelKey;
  }

  async runFresh<T>(
    labelKey: string,
    allowStepUp: boolean,
    attempt: (allowStepUp: boolean) => Promise<FreshAttemptResult<T> | null>,
    callbacks: FreshRequestCallbacks<T>,
    canResume: (() => boolean) | null,
  ): Promise<void> {
    const generation = this.generation;
    const result = await attempt(allowStepUp);
    if (generation !== this.generation) {
      return;
    }
    if (result === null) {
      return;
    }
    if (result.ok && result.value !== null) {
      this.invalidate();
      await callbacks.onSuccess(result.value);
      return;
    }
    const problem = result.problem;
    if (problem !== null && isFreshRequired(problem) && allowStepUp) {
      this.invalidate();
      const pendingGeneration = this.generation;
      this.pending = async (): Promise<void> => {
        if (pendingGeneration !== this.generation) {
          return;
        }
        if (canResume !== null && !canResume()) {
          return;
        }
        await this.runFresh<T>(labelKey, false, attempt, callbacks, null);
      };
      this.pendingLabelKey = labelKey;
      callbacks.onStepUpRequired(labelKey);
      return;
    }
    if (problem !== null && isSessionInvalid(problem)) {
      this.invalidate();
      callbacks.onSessionExpired();
      return;
    }
    await callbacks.onProblem(problem);
  }

  async submitStepUp(
    password: string,
    code: string,
    stepUp: (password: string, code: string) => Promise<StepUpTransportResult>,
    callbacks: StepUpSubmitCallbacks,
    canApply: (() => boolean) | null,
  ): Promise<StepUpSubmitOutcome> {
    const generation = this.generation;
    const result = await stepUp(password, code);
    if (generation !== this.generation) {
      return 'stale';
    }
    if (canApply !== null && !canApply()) {
      this.invalidate();
      return 'stale';
    }
    if (result.ok) {
      const resume = this.pending;
      this.pending = null;
      this.pendingLabelKey = '';
      callbacks.onFresh(result.freshUntilMs);
      if (resume !== null) {
        await resume();
      }
      return 'success';
    }
    const problem = result.problem;
    if (problem !== null) {
      if (dispatchProblem(problem, 'step_up') === 'session_expired') {
        this.invalidate();
        callbacks.onSessionExpired();
        return 'session_expired';
      }
      callbacks.onInlineProblem(problem, problemMessageKey(problem.code));
      return 'inline_error';
    }
    callbacks.onInlineProblem(null, 'errors.generic');
    return 'inline_error';
  }
}
