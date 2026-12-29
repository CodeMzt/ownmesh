// SPDX-License-Identifier: GPL-3.0-or-later
// Pure session-handle lifecycle and engine-event filtering for the 8.5b RFB
// session. Kept free of ArkUI imports so Node-hosted logic tests can exercise
// target switching, stale open results and event isolation deterministically.

export type RemoteCloseHook = (sessionId: string) => void;

export class RemoteSessionTracker {
  private epochValue: number = 0;
  private activeSessionId: string = '';
  private closeHook: RemoteCloseHook;

  constructor(closeHook: RemoteCloseHook) {
    this.closeHook = closeHook;
  }

  current(): string {
    return this.activeSessionId;
  }

  epoch(): number {
    return this.epochValue;
  }

  hasActive(): boolean {
    return this.activeSessionId.length > 0;
  }

  // Start a new connection attempt: invalidate earlier in-flight attempts and
  // close any current/pending native handle before the new open is sent.
  beginAttempt(): number {
    this.epochValue = this.epochValue + 1;
    this.closeActive();
    return this.epochValue;
  }

  // Target switch or session end: invalidate in-flight opens and close handle.
  invalidate(): void {
    this.epochValue = this.epochValue + 1;
    this.closeActive();
  }

  isCurrent(epoch: number): boolean {
    return epoch === this.epochValue;
  }

  // Adopt a handle returned by open/submit. A stale attempt closes the returned
  // handle immediately; a current attempt replaces and closes any previous one.
  adopt(epoch: number, sessionId: string): boolean {
    if (sessionId.length === 0) {
      return false;
    }
    if (epoch !== this.epochValue) {
      this.release(sessionId);
      return false;
    }
    if (this.activeSessionId !== sessionId) {
      if (this.activeSessionId.length > 0) {
        this.release(this.activeSessionId);
      }
      this.activeSessionId = sessionId;
    }
    return true;
  }

  // Close a handle that was never adopted (for example a stale result).
  release(sessionId: string): void {
    if (sessionId.length > 0) {
      this.closeHook(sessionId);
    }
  }

  closeActive(): void {
    const id = this.activeSessionId;
    this.activeSessionId = '';
    if (id.length > 0) {
      this.closeHook(id);
    }
  }

  closeIfActive(sessionId: string): boolean {
    if (sessionId.length === 0 || sessionId !== this.activeSessionId) {
      return false;
    }
    this.closeActive();
    return true;
  }

  matches(sessionId: string): boolean {
    return sessionId.length > 0 && sessionId === this.activeSessionId;
  }
}

export interface RemoteEventState {
  sessionId: string;
  sessionState: string;
  errorCode: string;
  frameSequence: number;
}

export interface RemoteEventInput {
  sessionId: string;
  state: string;
  code: string;
  sequence: number;
  width: number;
  height: number;
}

export interface RemoteEventOutcome {
  accepted: boolean;
  closeHandle: boolean;
  state: RemoteEventState;
  firstFrame: boolean;
  frame: boolean;
  error: boolean;
  closed: boolean;
}

export function applyRemoteEngineEvent(current: RemoteEventState, event: RemoteEventInput): RemoteEventOutcome {
  const unchanged: RemoteEventOutcome = {
    accepted: false,
    closeHandle: false,
    state: {
      sessionId: current.sessionId,
      sessionState: current.sessionState,
      errorCode: current.errorCode,
      frameSequence: current.frameSequence,
    },
    firstFrame: false,
    frame: false,
    error: false,
    closed: false,
  };
  // Events from an older/stale handle must never touch the current session.
  if (current.sessionId.length === 0 || event.sessionId.length === 0 ||
    event.sessionId !== current.sessionId) {
    return unchanged;
  }
  const next: RemoteEventState = {
    sessionId: current.sessionId,
    sessionState: current.sessionState,
    errorCode: current.errorCode,
    frameSequence: current.frameSequence,
  };
  if (event.state === 'first_frame' || event.state === 'frame') {
    if (event.sequence > next.frameSequence) {
      next.frameSequence = event.sequence;
    }
    // NAPI posts are nonblocking. A later published frame is also proof of
    // real pixels if the first_frame notification was lost.
    const first = (current.sessionState === 'connecting' || current.sessionState === 'authenticating') &&
      (event.state === 'first_frame' || (event.sequence > 0 && event.width > 0 && event.height > 0));
    if (first) {
      next.sessionState = 'connected';
      next.errorCode = '';
    }
    return {
      accepted: true, closeHandle: false, state: next,
      firstFrame: first, frame: !first, error: false, closed: false,
    };
  }
  // The engine posts error followed by closed with the same reason. Either
  // one may be the only notification to reach ArkTS.
  if (event.state === 'error' || (event.state === 'closed' && event.code.length > 0)) {
    next.sessionState = 'error';
    next.errorCode = event.code;
    next.sessionId = '';
    return {
      accepted: true, closeHandle: true, state: next,
      firstFrame: false, frame: false, error: true, closed: false,
    };
  }
  if (event.state === 'closed') {
    next.sessionId = '';
    next.sessionState = current.sessionState === 'error' ? 'error' : 'idle';
    if (next.sessionState === 'idle') {
      next.errorCode = '';
    }
    return {
      accepted: true, closeHandle: true, state: next,
      firstFrame: false, frame: false, error: false, closed: true,
    };
  }
  return unchanged;
}
