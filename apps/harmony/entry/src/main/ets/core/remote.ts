// SPDX-License-Identifier: GPL-3.0-or-later
// Remote desktop pure rules: RFB canonical pixel format and allowlisted encodings,
// request-paced cadence presets (60/30/15), achieved-vs-requested separation, input
// gating, and stable error mapping (docs/design/09 §3.5, 07 §3.6, ADR-0008).

import type { Grant, InputContext, InputPermissions } from './grants';
import { canControlRemote, effectiveClipboard, inputGate } from './grants';

export type CadenceTier = 'auto' | 'smooth' | 'balanced' | 'low';
export type ResolvedTier = 'smooth' | 'balanced' | 'low';

// 1.x never negotiates or enables RFB Continuous Updates (-313): presets pace
// incremental FramebufferUpdateRequest messages only.
export const CADENCE_RATES: Record<ResolvedTier, number> = {
  'smooth': 60,
  'balanced': 30,
  'low': 15,
};

export const RFB_CANONICAL_PIXEL_FORMAT_SPEC: string =
  '32 bpp, depth 24, little-endian, true-colour, max 255/255/255, shifts 16/8/0';

export interface TightFilterCheck {
  allowed: boolean;
  reason: string;
}

export type RemoteErrorCode =
  'password_required' | 'vnc_auth_failed' | 'ssh_auth_failed' | 'auth_failed_unknown' | 'policy_denied' | 'lease_expired' | 'unsupported_pixel_format' |
  'host_key_mismatch' | 'grant_denied' | 'transport_lost' | 'engine_not_linked' | 'session_not_found' |
  'handshake_timeout' | 'connection_failed' | 'subsystem_not_allowed' | 'protocol_error' | 'not_configured';

export interface RemoteOpenRequestShape {
  transport: string;
  ssh_host_fingerprint: string;
}

export function remoteOpenBlocker(request: RemoteOpenRequestShape): string {
  if (request.transport === 'ssh' && /^SHA256:[A-Za-z0-9+\/]{43}=$/.test(request.ssh_host_fingerprint)) {
    return '';
  }
  if (request.transport === 'tcp') {
    return request.ssh_host_fingerprint.length === 0 ? 'not_configured' : '';
  }
  return 'not_configured';
}

// SetPixelFormat (type 0) with the canonical fixed 32-bpp true-colour format.
// Layout: type=0, 3 pad, bpp=32, depth=24, big-endian=0, true-colour=1,
// red-max=255, green-max=255, blue-max=255, red-shift=16, green-shift=8, blue-shift=0, 3 pad.
export const RFB_SET_PIXEL_FORMAT: number[] = [
  0, 0, 0, 0,
  32, 24, 0, 1,
  0, 255, 0, 255, 0, 255,
  16, 8, 0,
  0, 0, 0,
];

export function setPixelFormatMessage(): number[] {
  return RFB_SET_PIXEL_FORMAT.slice();
}

export function isCanonicalSetPixelFormat(bytes: number[]): boolean {
  if (bytes.length !== 20) {
    return false;
  }
  for (let i = 0; i < 20; i++) {
    if ((bytes[i] & 0xff) !== RFB_SET_PIXEL_FORMAT[i]) {
      return false;
    }
  }
  return true;
}

// Offer/accept only guard-allowlisted encodings. Continuous Updates (-313),
// Tight JPEG/PNG subencodings, QualityLevel/CompressLevel, ZRLE/TRLE and unknown
// encodings are rejected.
export const RFB_ALLOWED_ENCODINGS: number[] = [0, 1, 5, 7, -223, -308, -312];

export function isEncodingAllowed(encoding: number): boolean {
  return RFB_ALLOWED_ENCODINGS.indexOf(encoding) >= 0;
}

export function filterAllowedEncodings(encodings: number[]): number[] {
  const out: number[] = [];
  for (let i = 0; i < encodings.length; i++) {
    if (isEncodingAllowed(encodings[i]) && out.indexOf(encodings[i]) < 0) {
      out.push(encodings[i]);
    }
  }
  return out;
}

// Tight compression-control byte: high nibble is the filter type (0-4 only).
export function tightCompressionControlAllowed(control: number): boolean {
  const filterType = (control >> 4) & 0x0f;
  return filterType >= 0 && filterType <= 4;
}

// Tight explicit subencoding byte: 0x09 JPEG and 0x0A PNG are never accepted.
export function tightSubencodingAllowed(subencoding: number): boolean {
  const code = subencoding & 0x0f;
  return code !== 0x09 && code !== 0x0a;
}

export function isContinuousUpdates(encoding: number): boolean {
  return encoding === -313;
}

export interface CadenceSnapshot {
  selectedTier: CadenceTier;
  resolvedTier: ResolvedTier;
  requestedRate: number;
  achievedFps: number | null;
  intervalMs: number;
}

// Request pacing + Auto tier switching with latency/queue hysteresis. Achieved FPS
// is measured separately from frames actually painted and is never promised.
export class CadenceController {
  selectedTier: CadenceTier;
  resolvedTier: ResolvedTier;
  private frameTimestamps: number[];
  private candidateTier: ResolvedTier;
  private candidateStreak: number;
  private lastSwitchAtMs: number;
  private readonly hysteresisSamples: number;
  private readonly minDwellMs: number;

  constructor(initialTier: CadenceTier, hysteresisSamples?: number, minDwellMs?: number) {
    this.selectedTier = initialTier;
    this.resolvedTier = initialTier === 'auto' ? 'smooth' : initialTier;
    this.frameTimestamps = [];
    this.candidateTier = this.resolvedTier;
    this.candidateStreak = 0;
    this.lastSwitchAtMs = 0;
    this.hysteresisSamples = hysteresisSamples !== undefined ? hysteresisSamples : 3;
    this.minDwellMs = minDwellMs !== undefined ? minDwellMs : 3000;
  }

  requestedRate(): number {
    return CADENCE_RATES[this.resolvedTier];
  }

  intervalMs(): number {
    return Math.round(1000 / this.requestedRate());
  }

  selectTier(tier: CadenceTier, nowMs: number): void {
    this.selectedTier = tier;
    if (tier !== 'auto') {
      this.resolvedTier = tier;
    }
    this.candidateTier = this.resolvedTier;
    this.candidateStreak = 0;
    this.lastSwitchAtMs = nowMs;
  }

  // Called with connection metrics (RTT and queued update requests).
  observeLink(rttMs: number, queueDepth: number, nowMs: number): ResolvedTier {
    if (this.selectedTier !== 'auto') {
      return this.resolvedTier;
    }
    let wanted: ResolvedTier = 'smooth';
    if (queueDepth >= 3 || rttMs >= 220) {
      wanted = 'low';
    } else if (queueDepth >= 1 || rttMs >= 110) {
      wanted = 'balanced';
    }
    if (wanted === this.resolvedTier) {
      this.candidateTier = wanted;
      this.candidateStreak = 0;
      return this.resolvedTier;
    }
    if (wanted === this.candidateTier) {
      this.candidateStreak++;
    } else {
      this.candidateTier = wanted;
      this.candidateStreak = 1;
    }
    if (this.candidateStreak >= this.hysteresisSamples && nowMs - this.lastSwitchAtMs >= this.minDwellMs) {
      this.resolvedTier = wanted;
      this.candidateStreak = 0;
      this.lastSwitchAtMs = nowMs;
    }
    return this.resolvedTier;
  }

  resetFrames(): void {
    this.frameTimestamps.length = 0;
  }

  // Records a painted frame (not a request) for achieved FPS accounting.
  recordFrame(nowMs: number): void {
    this.frameTimestamps.push(nowMs);
    const cutoff = nowMs - 2000;
    while (this.frameTimestamps.length > 0 && this.frameTimestamps[0] < cutoff) {
      this.frameTimestamps.shift();
    }
  }

  achievedFps(nowMs: number): number | null {
    if (this.frameTimestamps.length < 2) {
      return null;
    }
    const first = this.frameTimestamps[0];
    const last = this.frameTimestamps[this.frameTimestamps.length - 1];
    const span = last - first;
    if (span <= 0 || nowMs - last > 1000) {
      return null;
    }
    const fps = ((this.frameTimestamps.length - 1) * 1000) / span;
    return Math.round(fps * 10) / 10;
  }

  snapshot(nowMs: number): CadenceSnapshot {
    return {
      selectedTier: this.selectedTier,
      resolvedTier: this.resolvedTier,
      requestedRate: this.requestedRate(),
      achievedFps: this.achievedFps(nowMs),
      intervalMs: this.intervalMs(),
    };
  }
}

export interface RemoteErrorSpec {
  code: RemoteErrorCode;
  i18nKey: string;
  retryable: boolean;
  clearsPassword: boolean;
}

const REMOTE_ERRORS: RemoteErrorSpec[] = [
  { code: 'password_required', i18nKey: 'remote.errPasswordRequired', retryable: true, clearsPassword: false },
  { code: 'vnc_auth_failed', i18nKey: 'remote.errVncAuthFailed', retryable: true, clearsPassword: true },
  { code: 'ssh_auth_failed', i18nKey: 'remote.errDeviceAuthFailed', retryable: true, clearsPassword: false },
  { code: 'auth_failed_unknown', i18nKey: 'errors.unknown', retryable: true, clearsPassword: false },
  { code: 'policy_denied', i18nKey: 'remote.errPolicyDenied', retryable: false, clearsPassword: false },
  { code: 'lease_expired', i18nKey: 'remote.errLeaseExpired', retryable: true, clearsPassword: false },
  { code: 'unsupported_pixel_format', i18nKey: 'remote.errUnsupportedPixelFormat', retryable: false, clearsPassword: false },
  { code: 'host_key_mismatch', i18nKey: 'errors.hostKeyMismatch', retryable: false, clearsPassword: false },
  { code: 'grant_denied', i18nKey: 'remote.grantDenied', retryable: false, clearsPassword: false },
  { code: 'transport_lost', i18nKey: 'remote.errTransportLost', retryable: true, clearsPassword: false },
  { code: 'handshake_timeout', i18nKey: 'remote.errConnectTimeout', retryable: true, clearsPassword: false },
  { code: 'connection_failed', i18nKey: 'remote.errConnectFailed', retryable: true, clearsPassword: false },
  { code: 'subsystem_not_allowed', i18nKey: 'remote.errDesktopUnavailable', retryable: true, clearsPassword: false },
  { code: 'engine_not_linked', i18nKey: 'remote.engineNotLinkedBody', retryable: false, clearsPassword: false },
  { code: 'session_not_found', i18nKey: 'remote.sessionEnded', retryable: false, clearsPassword: false },
  { code: 'protocol_error', i18nKey: 'errors.unknown', retryable: false, clearsPassword: false },
  { code: 'not_configured', i18nKey: 'remote.notConfigured', retryable: false, clearsPassword: false },
];

export function remoteErrorSpec(code: string): RemoteErrorSpec {
  for (let i = 0; i < REMOTE_ERRORS.length; i++) {
    if (REMOTE_ERRORS[i].code === code) {
      return REMOTE_ERRORS[i];
    }
  }
  return { code: 'protocol_error', i18nKey: 'errors.unknown', retryable: false, clearsPassword: false };
}

// Normalizes engine error strings (C ABI error codes / JSON error.code) to stable codes.
export function normalizeRemoteError(raw: string): RemoteErrorCode {
  const lowered = raw.toLowerCase();
  // Only transport_lost can trigger automatic recovery of a live session.
  // Opening a connection or desktop channel must remain a manual retry.
  switch (lowered) {
    case 'handshake_timeout':
    case 'first_frame_timeout':
      return 'handshake_timeout';
    case 'ssh_dial_failed':
    case 'ssh_handshake_failed':
    case 'channel_open_failed':
    case 'request_failed':
    case 'ssh_client_closed':
    case 'handshake_failed':
    case 'io_error':
    case 'connection_failed':
      return 'connection_failed';
    case 'subsystem_not_allowed':
      return 'subsystem_not_allowed';
    case 'invalid_handle':
    case 'handle_stale':
    case 'session_not_found':
      return 'session_not_found';
  }
  if (lowered.indexOf('password') >= 0 && lowered.indexOf('fail') < 0) {
    return 'password_required';
  }
  // A failed SSH identity check or an unknown RFB result says nothing
  // about the desktop password. Only an explicit VncAuth rejection clears it.
  if (lowered === 'auth_failed' || lowered === 'vnc_auth_failed') return 'vnc_auth_failed';
  if (lowered === 'ssh_auth_failed') return 'ssh_auth_failed';
  if (lowered === 'auth_failed_unknown') return 'auth_failed_unknown';
  if (lowered.indexOf('lease') >= 0) {
    return 'lease_expired';
  }
  if (lowered.indexOf('policy') >= 0) {
    return 'policy_denied';
  }
  if (lowered.indexOf('pixel_format') >= 0 || lowered.indexOf('unsupported_pixel_format') >= 0) {
    return 'unsupported_pixel_format';
  }
  if (lowered.indexOf('host_key') >= 0 || lowered.indexOf('hostkey') >= 0) {
    return 'host_key_mismatch';
  }
  if (lowered.indexOf('grant') >= 0 || lowered.indexOf('permission') >= 0) {
    return 'grant_denied';
  }
  if (lowered.indexOf('not_linked') >= 0 || lowered.indexOf('unavailable') >= 0) {
    return 'engine_not_linked';
  }
  if (lowered.indexOf('not_configured') >= 0) {
    return 'not_configured';
  }
  if (lowered.indexOf('closed') >= 0 || lowered.indexOf('transport') >= 0 || lowered.indexOf('eof') >= 0) {
    return 'transport_lost';
  }
  return 'protocol_error';
}

export function remoteInputGate(ctx: InputContext): InputPermissions {
  return inputGate(ctx);
}

// View-only sessions must not send buttons, keys, or clipboard even if a buggy caller asks.
export function canSendPointer(grant: Grant, ctx: InputContext): boolean {
  return canControlRemote(grant) && inputGate(ctx).pointer;
}

export function canSendClipboard(grant: Grant, ctx: InputContext): boolean {
  return effectiveClipboard(grant) && inputGate(ctx).clipboardSend;
}
