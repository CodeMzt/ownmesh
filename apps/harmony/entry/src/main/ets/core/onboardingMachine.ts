// SPDX-License-Identifier: GPL-3.0-or-later
// Two-phase onboarding state machine (docs/design/07 §2.2, 09 §2.3, 09 §3.3).
// Pure reducer: no timers, network, or storage. The UI store calls the services and
// feeds the resulting events here.
//
// Overlay enroll:  confirm -> applying -> joining -> polling_final -> switching ->
//                  restarting_vpn -> signing_in -> connected | overlay_only
// Reauth:          confirm -> applying -> switching (final refresh) -> restarting_vpn ->
//                  signing_in -> connected | overlay_only
// proxy_only:      confirm -> applying -> switching (final subscription) -> restarting_vpn ->
//                  signing_in -> connected
// 409 bootstrap_consumed and uniform-404 disabled stop the attempt; no automatic retry.
// Polling past 60 s enters pending_activation and never creates a second node.

export type OnboardingStage =
  'idle' | 'locator_review' | 'fetching' | 'bundle_confirm' | 'applying' | 'joining' | 'polling_final' |
  'switching' | 'restarting_vpn' | 'signing_in' | 'connected' | 'overlay_only' | 'pending_activation' |
  'failed' | 'stopped';

export type OnboardingMode = '' | 'enroll_overlay' | 'reauth' | 'proxy_only';

export interface OnboardingProfiles {
  joinFetched: boolean;
  finalFetched: boolean;
  switched: boolean;
  vpnRestarts: number;
}

export interface OnboardingState {
  stage: OnboardingStage;
  mode: OnboardingMode;
  bundlePurpose: string;
  deviceKind: string;
  signatureVerified: boolean;
  previewSimulation: boolean;
  errorCode: string;
  errorReason: string;
  retryable: boolean;
  pollStartedAtMs: number;
  pollCount: number;
  egressAvailable: boolean;
  profiles: OnboardingProfiles;
  attempt: number;
}

export type OnboardingEventType =
  'reset' | 'locator_ok' | 'fetch_start' | 'fetch_fail' | 'bundle_confirm' | 'bundle_reject' | 'confirm' |
  'apply_blocked' | 'join_profile_fetched' | 'final_profile_fetched' | 'vpn_up' | 'vpn_fail' | 'poll' |
  'poll_tick' | 'retry_poll' | 'retry_vpn' | 'profile_switched' | 'vpn_restarted' | 'signed_in' | 'sign_in_failed' | 'preview_tick';

export interface OnboardingEvent {
  type: OnboardingEventType;
  failedBeforeConnect?: boolean;
  reason?: string;
  errorCode?: string;
  purpose?: string;
  kind?: string;
  signatureOk?: boolean;
  preview?: boolean;
  phase?: string;
  result?: string;
  nowMs?: number;
  egressAvailable?: boolean;
}

export const ONBOARDING_POLL_TARGET_MS: number = 60000;

export function canRetryFirstProfile(state: OnboardingState): boolean {
  return state.stage === 'failed' && state.errorCode === 'network_unreachable' && state.retryable &&
    state.signatureVerified && !state.previewSimulation && !state.profiles.joinFetched && !state.profiles.finalFetched;
}

export function emptyOnboarding(): OnboardingState {
  return {
    stage: 'idle',
    mode: '',
    bundlePurpose: '',
    deviceKind: '',
    signatureVerified: false,
    previewSimulation: false,
    errorCode: '',
    errorReason: '',
    retryable: false,
    pollStartedAtMs: 0,
    pollCount: 0,
    egressAvailable: false,
    profiles: { joinFetched: false, finalFetched: false, switched: false, vpnRestarts: 0 },
    attempt: 0,
  };
}

function modeFor(purpose: string, kind: string): OnboardingMode {
  if (purpose === 'reauth') {
    return 'reauth';
  }
  if (kind === 'proxy_only') {
    return 'proxy_only';
  }
  return 'enroll_overlay';
}

function copyWith(state: OnboardingState, patch: Partial<OnboardingState>): OnboardingState {
  return {
    stage: patch.stage !== undefined ? patch.stage : state.stage,
    mode: patch.mode !== undefined ? patch.mode : state.mode,
    bundlePurpose: patch.bundlePurpose !== undefined ? patch.bundlePurpose : state.bundlePurpose,
    deviceKind: patch.deviceKind !== undefined ? patch.deviceKind : state.deviceKind,
    signatureVerified: patch.signatureVerified !== undefined ? patch.signatureVerified : state.signatureVerified,
    previewSimulation: patch.previewSimulation !== undefined ? patch.previewSimulation : state.previewSimulation,
    errorCode: patch.errorCode !== undefined ? patch.errorCode : state.errorCode,
    errorReason: patch.errorReason !== undefined ? patch.errorReason : state.errorReason,
    retryable: patch.retryable !== undefined ? patch.retryable : state.retryable,
    pollStartedAtMs: patch.pollStartedAtMs !== undefined ? patch.pollStartedAtMs : state.pollStartedAtMs,
    pollCount: patch.pollCount !== undefined ? patch.pollCount : state.pollCount,
    egressAvailable: patch.egressAvailable !== undefined ? patch.egressAvailable : state.egressAvailable,
    profiles: patch.profiles !== undefined ? patch.profiles : state.profiles,
    attempt: state.attempt,
  };
}

function withProfiles(_state: OnboardingState, joinFetched: boolean, finalFetched: boolean, switched: boolean, vpnRestarts: number): OnboardingProfiles {
  return {
    joinFetched: joinFetched,
    finalFetched: finalFetched,
    switched: switched,
    vpnRestarts: vpnRestarts,
  };
}

function fail(state: OnboardingState, stage: OnboardingStage, errorCode: string, reason: string, retryable: boolean): OnboardingState {
  return copyWith(state, { stage, errorCode, errorReason: reason, retryable });
}

export function reduceOnboarding(state: OnboardingState, event: OnboardingEvent): OnboardingState {
  const now = event.nowMs !== undefined ? event.nowMs : 0;
  switch (event.type) {
    case 'reset': {
      const next = emptyOnboarding();
      next.attempt = state.attempt + 1;
      next.previewSimulation = event.preview === true;
      return next;
    }
    case 'locator_ok': {
      if (state.stage === 'idle' || state.stage === 'failed' || state.stage === 'stopped') {
        return copyWith(state, { stage: 'locator_review', errorCode: '', errorReason: '', retryable: false });
      }
      return state;
    }
    case 'fetch_start': {
      if (state.stage !== 'locator_review' && state.stage !== 'failed') {
        return state;
      }
      return copyWith(state, { stage: 'fetching', errorCode: '', errorReason: '', retryable: false });
    }
    case 'fetch_fail': {
      if (state.stage !== 'fetching') {
        return state;
      }
      const reason = event.reason !== undefined ? event.reason : 'fetch_failed';
      if (reason === 'unavailable') {
        // Uniform 404: neutral unavailable copy, no retry loop.
        return fail(state, 'failed', 'bundle_unavailable', 'unavailable', false);
      }
      return fail(state, 'failed', 'bundle_fetch_failed', reason, true);
    }
    case 'bundle_confirm': {
      if (state.stage !== 'fetching' && state.stage !== 'idle') {
        return state;
      }
      const purpose = event.purpose !== undefined ? event.purpose : '';
      const kind = event.kind !== undefined ? event.kind : '';
      return copyWith(state, {
        stage: 'bundle_confirm',
        mode: modeFor(purpose, kind),
        bundlePurpose: purpose,
        deviceKind: kind,
        signatureVerified: event.signatureOk === true,
        previewSimulation: event.preview === true,
        errorCode: '',
        errorReason: '',
        retryable: false,
        pollStartedAtMs: 0,
        pollCount: 0,
        egressAvailable: false,
        profiles: withProfiles(state, false, false, false, 0),
      });
    }
    case 'bundle_reject': {
      const reason = event.reason !== undefined ? event.reason : 'invalid';
      return fail(state, 'failed', event.errorCode !== undefined ? event.errorCode : 'bootstrap_invalid', reason, false);
    }
    case 'confirm': {
      if (state.stage !== 'bundle_confirm' && !canRetryFirstProfile(state)) {
        return state;
      }
      if (!state.signatureVerified) {
        return fail(state, 'failed', 'native_trust_missing', 'native_trust_missing', false);
      }
      return copyWith(state, { stage: 'applying', errorCode: '', errorReason: '', retryable: false });
    }
    case 'apply_blocked': {
      if (state.stage !== 'bundle_confirm' && state.stage !== 'applying') {
        return state;
      }
      // A timeout or a lost response can mean the one-time bootstrap was consumed.
      const safeToRetry = state.stage === 'applying' && event.errorCode === 'network_unreachable' &&
        event.failedBeforeConnect === true;
      return fail(state, 'failed', event.errorCode !== undefined ? event.errorCode : 'apply_blocked',
        event.reason !== undefined ? event.reason : 'apply_blocked', safeToRetry);
    }
    case 'join_profile_fetched': {
      // Only overlay enroll has a join VPN phase; proxy_only and reauth go straight
      // from applying to the final subscription/refresh.
      if (state.stage !== 'applying' || state.mode !== 'enroll_overlay') {
        return state;
      }
      return copyWith(state, {
        stage: 'joining',
        profiles: withProfiles(state, true, state.profiles.finalFetched, state.profiles.switched, state.profiles.vpnRestarts),
      });
    }
    case 'final_profile_fetched': {
      if (state.stage !== 'applying' && state.stage !== 'polling_final') {
        return state;
      }
      return copyWith(state, {
        stage: 'switching',
        profiles: withProfiles(state, state.profiles.joinFetched, true, state.profiles.switched, state.profiles.vpnRestarts),
      });
    }
    case 'vpn_up': {
      if (state.stage !== 'joining') {
        return state;
      }
      // Join profile is up; wait for Headscale registration and the final profile (<= 60 s target).
      return copyWith(state, { stage: 'polling_final', pollStartedAtMs: now, pollCount: 0 });
    }
    case 'vpn_fail': {
      if (state.stage !== 'joining' && state.stage !== 'restarting_vpn' && state.stage !== 'switching') {
        return state;
      }
      return fail(state, 'failed', 'vpn_failed', event.reason !== undefined ? event.reason : 'vpn_failed', true);
    }
    case 'poll': {
      // The first /sub request can also report a consumed bundle or a
      // disabled device. Only a real final-profile poll may advance the join.
      if (state.stage !== 'polling_final' && state.stage !== 'applying') {
        return state;
      }
      const outcome = event.result !== undefined ? event.result : 'pending';
      if (outcome === 'consumed') {
        return fail(state, 'stopped', 'bootstrap_consumed', 'consumed', false);
      }
      if (outcome === 'disabled') {
        return fail(state, 'stopped', 'device_disabled', 'disabled', false);
      }
      if (state.stage === 'applying') {
        return state;
      }
      if (outcome === 'error') {
        return fail(state, 'failed', 'poll_failed', 'poll_failed', true);
      }
      if (outcome === 'final') {
        return copyWith(state, { stage: 'switching', pollCount: state.pollCount + 1 });
      }
      return copyWith(state, { pollCount: state.pollCount + 1, errorCode: '', errorReason: '', retryable: false });
    }
    case 'poll_tick': {
      if (state.stage !== 'polling_final') {
        return state;
      }
      if (now - state.pollStartedAtMs >= ONBOARDING_POLL_TARGET_MS) {
        return copyWith(state, { stage: 'pending_activation', errorCode: '', errorReason: '', retryable: false });
      }
      return state;
    }
    case 'retry_poll': {
      if (state.stage === 'pending_activation') {
        return copyWith(state, { stage: 'polling_final', pollStartedAtMs: now, pollCount: 0 });
      }
      if (state.stage === 'failed' && state.errorCode === 'poll_failed') {
        return copyWith(state, { stage: 'polling_final', pollStartedAtMs: now, errorCode: '', errorReason: '', retryable: false });
      }
      return state;
    }
    case 'retry_vpn': {
      if (state.stage !== 'failed' || state.errorCode !== 'vpn_failed' || !state.retryable) {
        return state;
      }
      if (event.phase === 'join' && state.mode === 'enroll_overlay') {
        return copyWith(state, { stage: 'joining', errorCode: '', errorReason: '', retryable: false });
      }
      if (event.phase === 'final') {
        return copyWith(state, { stage: 'switching', errorCode: '', errorReason: '', retryable: false });
      }
      return state;
    }
    case 'profile_switched': {
      if (state.stage !== 'switching') {
        return state;
      }
      // Atomic switch with the same state directory/node identity; the tunnel must be
      // restarted on the final profile before sign-in.
      return copyWith(state, {
        stage: 'restarting_vpn',
        egressAvailable: event.egressAvailable === true,
        profiles: withProfiles(state, state.profiles.joinFetched, state.profiles.finalFetched, true, state.profiles.vpnRestarts),
        errorCode: '',
        errorReason: '',
        retryable: false,
      });
    }
    case 'vpn_restarted': {
      if (state.stage !== 'restarting_vpn') {
        return state;
      }
      return copyWith(state, {
        stage: 'signing_in',
        profiles: withProfiles(state, state.profiles.joinFetched, state.profiles.finalFetched, state.profiles.switched, state.profiles.vpnRestarts + 1),
      });
    }
    case 'signed_in': {
      if (state.stage !== 'signing_in') {
        return state;
      }
      return copyWith(state, { stage: state.egressAvailable ? 'connected' : 'overlay_only', errorCode: '', errorReason: '', retryable: false });
    }
    case 'sign_in_failed': {
      if (state.stage !== 'signing_in') {
        return state;
      }
      return fail(state, 'failed', event.errorCode !== undefined ? event.errorCode : 'sign_in_failed', 'sign_in_failed', true);
    }
    case 'preview_tick': {
      if (!state.previewSimulation) {
        return state;
      }
      if (state.stage === 'applying') {
        return state.mode === 'enroll_overlay'
          ? reduceOnboarding(state, { type: 'join_profile_fetched' })
          : reduceOnboarding(state, { type: 'final_profile_fetched' });
      }
      if (state.stage === 'joining') {
        return reduceOnboarding(state, { type: 'vpn_up', phase: 'join', nowMs: now });
      }
      if (state.stage === 'polling_final') {
        return reduceOnboarding(state, { type: 'final_profile_fetched' });
      }
      if (state.stage === 'switching') {
        return reduceOnboarding(state, { type: 'profile_switched', egressAvailable: true });
      }
      if (state.stage === 'restarting_vpn') {
        return reduceOnboarding(state, { type: 'vpn_restarted' });
      }
      if (state.stage === 'signing_in') {
        return reduceOnboarding(state, { type: 'signed_in' });
      }
      return state;
    }
    default:
      return state;
  }
}

export function isOnboardingFinished(stage: OnboardingStage): boolean {
  return stage === 'connected' || stage === 'overlay_only';
}

export function isOnboardingBlocked(stage: OnboardingStage): boolean {
  return stage === 'failed' || stage === 'stopped' || stage === 'pending_activation';
}

// 0 = entry, 1 = locator review, 2 = bundle confirmation, 3 = join/poll, 4 = switch/restart, 5 = done.
export function onboardingProgressStep(stage: OnboardingStage): number {
  switch (stage) {
    case 'idle':
      return 0;
    case 'locator_review':
    case 'fetching':
      return 1;
    case 'bundle_confirm':
      return 2;
    case 'applying':
    case 'joining':
    case 'polling_final':
    case 'pending_activation':
    case 'switching':
    case 'restarting_vpn':
      return 3;
    case 'signing_in':
      return 4;
    case 'connected':
    case 'overlay_only':
      return 5;
    default:
      return 0;
  }
}
