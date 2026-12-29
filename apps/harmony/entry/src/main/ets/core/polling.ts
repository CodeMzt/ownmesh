// SPDX-License-Identifier: GPL-3.0-or-later
// PollingCoordinator rules (docs/design/09 §1.2, §3.2): one scheduler owns every
// timer, one in-flight request per key, exponential backoff with jitter capped at
// 60 s, Retry-After honored, snapshots age out and are never shown as live.

export const LIVE_INTERVAL_MS: number = 5000;
export const LIVE_STALE_AFTER_MS: number = 10000;
export const INVENTORY_INTERVAL_MS: number = 15000;
export const INVENTORY_STALE_AFTER_MS: number = 45000;
export const FINAL_PROFILE_POLL_TARGET_MS: number = 60000;
export const FINAL_PROFILE_POLL_MAX_INTERVAL_MS: number = 4000;
export const BACKOFF_CAP_MS: number = 60000;
export const SUBSCRIPTION_REFRESH_DEFAULT_MS: number = 3600000;
export const SUBSCRIPTION_REFRESH_MIN_MS: number = 900000;
export const SUBSCRIPTION_REFRESH_MAX_MS: number = 86400000;

export interface BackoffOptions {
  baseMs: number;
  capMs?: number;
  jitterRatio?: number;
  random?: number;
}

// Exponential backoff with jitter: base * 2^(attempt-1), capped, then jittered into
// [d*(1-r), d*(1+r)] and clamped to capMs.
export function nextBackoffDelay(attempt: number, options: BackoffOptions): number {
  const cap = options.capMs !== undefined ? options.capMs : BACKOFF_CAP_MS;
  const jitter = options.jitterRatio !== undefined ? options.jitterRatio : 0.2;
  const rnd = options.random !== undefined ? options.random : 0.5;
  const power = attempt < 1 ? 1 : Math.min(attempt, 16);
  const raw = options.baseMs * Math.pow(2, power - 1);
  const bounded = Math.min(raw, cap);
  const factor = 1 + (Math.min(Math.max(rnd, 0), 1) * 2 - 1) * jitter;
  const delay = Math.round(bounded * factor);
  return Math.max(0, Math.min(delay, cap));
}

// Retry-After (seconds) wins over the computed backoff when it is larger.
export function honorRetryAfter(computedMs: number, retryAfterS: number | null): number {
  if (retryAfterS === null || retryAfterS <= 0) {
    return computedMs;
  }
  return Math.max(computedMs, Math.round(retryAfterS * 1000));
}

export function isSnapshotStale(fetchedAtMs: number, nowMs: number, staleAfterMs: number): boolean {
  if (fetchedAtMs <= 0) {
    return true;
  }
  return nowMs - fetchedAtMs > staleAfterMs;
}

export function finalPollDelay(pollIndex: number, random: number): number {
  // Bounded jittered backoff for the final-profile poll; target total <= 60 s.
  const base = pollIndex <= 0 ? 1000 : Math.min(1000 * Math.pow(2, pollIndex - 1), FINAL_PROFILE_POLL_MAX_INTERVAL_MS);
  const bounded = Math.min(base, FINAL_PROFILE_POLL_MAX_INTERVAL_MS);
  const factor = 0.8 + Math.min(Math.max(random, 0), 1) * 0.4;
  return Math.min(FINAL_PROFILE_POLL_MAX_INTERVAL_MS, Math.round(bounded * factor));
}

export function clampSubscriptionRefreshMs(requestedMs: number): number {
  if (!Number.isFinite(requestedMs) || requestedMs <= 0) {
    return SUBSCRIPTION_REFRESH_DEFAULT_MS;
  }
  const clamped = Math.min(Math.max(requestedMs, SUBSCRIPTION_REFRESH_MIN_MS), SUBSCRIPTION_REFRESH_MAX_MS);
  // +/-5% jitter is applied by the caller using applyJitter.
  return clamped;
}

export function applyJitter(baseMs: number, random: number, ratio?: number): number {
  const r = ratio !== undefined ? ratio : 0.05;
  const factor = 1 + (Math.min(Math.max(random, 0), 1) * 2 - 1) * r;
  return Math.round(baseMs * factor);
}

export interface PollTaskSpec {
  key: string;
  intervalMs: number;
  staleAfterMs: number;
  baseBackoffMs: number;
  scope: string;
}

interface PollTaskState {
  spec: PollTaskSpec;
  inFlight: boolean;
  nextDueAt: number;
  attempt: number;
  lastSuccessAt: number;
  lastErrorAt: number;
  paused: boolean;
}

export interface PollTaskView {
  key: string;
  inFlight: boolean;
  nextDueAt: number;
  attempt: number;
  lastSuccessAt: number;
  stale: boolean;
}

// Host-side scheduler state (the ArkTS store drives timers and calls these methods).
export class PollingCoordinator {
  private tasks: Map<string, PollTaskState>;
  private paused: boolean;

  constructor() {
    this.tasks = new Map<string, PollTaskState>();
    this.paused = false;
  }

  register(spec: PollTaskSpec): void {
    this.tasks.set(spec.key, {
      spec: spec,
      inFlight: false,
      nextDueAt: 0,
      attempt: 0,
      lastSuccessAt: 0,
      lastErrorAt: 0,
      paused: false,
    });
  }

  // A new account must not inherit pending reads or the previous backoff.
  // Keep the foreground/background state unchanged.
  reset(): void {
    this.tasks.forEach((task: PollTaskState) => this.register(task.spec));
  }

  // Visibility affects only future polls. Preserve both in-flight work and backoff.
  setPaused(key: string, paused: boolean): void {
    const task = this.tasks.get(key);
    if (task !== undefined) task.paused = paused;
  }

  pauseAll(): void {
    this.paused = true;
  }

  resumeAll(nowMs: number): void {
    this.paused = false;
    this.tasks.forEach((task: PollTaskState) => {
      if (task.nextDueAt < nowMs) {
        task.nextDueAt = nowMs;
      }
    });
  }

  // Returns keys due now; marks them in flight so only one request per key runs.
  dueKeys(nowMs: number, scopeFilter?: string): string[] {
    const due: string[] = [];
    if (this.paused) {
      return due;
    }
    this.tasks.forEach((task: PollTaskState, key: string) => {
      if (task.inFlight || task.paused) {
        return;
      }
      if (scopeFilter !== undefined && task.spec.scope !== scopeFilter) {
        return;
      }
      if (task.nextDueAt <= nowMs) {
        task.inFlight = true;
        due.push(key);
      }
    });
    return due;
  }

  // An explicit post-write read supersedes an older one, even if the app
  // was backgrounded during the write. Only its owner may finish the slot.
  begin(key: string, replace: boolean = false): boolean {
    const task = this.tasks.get(key);
    if (task === undefined || (!replace && (task.inFlight || this.paused))) {
      return false;
    }
    task.inFlight = true;
    return true;
  }

  finish(key: string, ok: boolean, nowMs: number, retryAfterS: number | null, random: number): void {
    const task = this.tasks.get(key);
    if (task === undefined) {
      return;
    }
    task.inFlight = false;
    if (ok) {
      task.attempt = 0;
      task.lastSuccessAt = nowMs;
      task.nextDueAt = nowMs + task.spec.intervalMs;
      return;
    }
    task.attempt++;
    task.lastErrorAt = nowMs;
    const backoff = nextBackoffDelay(task.attempt, { baseMs: task.spec.baseBackoffMs, capMs: BACKOFF_CAP_MS, random: random });
    task.nextDueAt = nowMs + honorRetryAfter(backoff, retryAfterS);
  }

  // 304 keeps the existing data: refresh fetched_at and schedule the next cycle.
  finishNotModified(key: string, nowMs: number): void {
    const task = this.tasks.get(key);
    if (task === undefined) {
      return;
    }
    task.inFlight = false;
    task.attempt = 0;
    task.lastSuccessAt = nowMs;
    task.nextDueAt = nowMs + task.spec.intervalMs;
  }

  cancel(key: string): void {
    this.tasks.delete(key);
  }

  view(key: string, nowMs: number): PollTaskView | null {
    const task = this.tasks.get(key);
    if (task === undefined) {
      return null;
    }
    return {
      key: key,
      inFlight: task.inFlight,
      nextDueAt: task.nextDueAt,
      attempt: task.attempt,
      lastSuccessAt: task.lastSuccessAt,
      stale: isSnapshotStale(task.lastSuccessAt, nowMs, task.spec.staleAfterMs),
    };
  }

  keys(): string[] {
    return Array.from(this.tasks.keys());
  }
}
