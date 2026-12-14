import type { SessionInfo } from '@/api/types';

export type AuthStatus = 'unknown' | 'authenticated' | 'anonymous';
export type AuthNotice = 'session_expired' | 'signed_out' | null;

export interface AuthState {
  status: AuthStatus;
  session: SessionInfo | null;
  /** CSRF token lives only in memory (08 §4.4) and is never persisted. */
  csrf: string | null;
  notice: AuthNotice;
}

/**
 * Framework-agnostic auth store. React consumes it via useSyncExternalStore.
 * Only a real 401 (`session_invalid`) or an explicit sign-out expires the session;
 * step-up failures (403 step_up_failed / 429 rate_limited) never touch this store.
 */
export class AuthStore {
  private state: AuthState;
  private listeners = new Set<() => void>();

  constructor(initial?: Partial<AuthState>) {
    this.state = {
      status: initial?.status ?? 'unknown',
      session: initial?.session ?? null,
      csrf: initial?.csrf ?? initial?.session?.csrf ?? null,
      notice: initial?.notice ?? null,
    };
  }

  getState = (): AuthState => this.state;

  subscribe = (listener: () => void): (() => void) => {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  };

  getCsrfToken = (): string | null => this.state.csrf;

  private set(next: AuthState): void {
    this.state = next;
    for (const l of this.listeners) l();
  }

  setSession(session: SessionInfo): void {
    if (session.authenticated) {
      this.set({
        status: 'authenticated',
        session,
        csrf: session.csrf ?? this.state.csrf,
        notice: null,
      });
    } else {
      this.set({ status: 'anonymous', session: null, csrf: null, notice: this.state.notice });
    }
  }

  /** Marks the session fresh after a successful step-up (same session id / cookie). */
  markFresh(freshUntil: string | null): void {
    if (!this.state.session) return;
    this.set({
      ...this.state,
      session: { ...this.state.session, fresh: true, freshUntil },
    });
  }

  /** Session expiry from any 401 except the login call itself. Idempotent. */
  expire(notice: AuthNotice = 'session_expired'): void {
    if (this.state.status === 'anonymous' && this.state.notice === notice) return;
    this.set({ status: 'anonymous', session: null, csrf: null, notice });
  }

  signedOut(): void {
    this.set({ status: 'anonymous', session: null, csrf: null, notice: 'signed_out' });
  }

  clearNotice(): void {
    if (this.state.notice === null) return;
    this.set({ ...this.state, notice: null });
  }
}

export function createAuthStore(initial?: Partial<AuthState>): AuthStore {
  return new AuthStore(initial);
}
