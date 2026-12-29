// SPDX-License-Identifier: GPL-3.0-or-later
// VPN controller boundary (docs/design/09 §3.3). The sing-box kernel runs only in
// the VPN extension process (OwnMeshVpnAbility). The UI never loads the kernel; it
// starts/stops the extension through a Want with a transaction generation and reads
// an atomic status snapshot guarded by a private-storage lock lease.
//
// Default builds keep UnlinkedVpnController (fail-closed) when VPN_RUNTIME_LINKED
// is false. ExtensionVpnController stages encrypted requests via VpnHandoff and
// passes only the non-secret `generation` in Want. PreviewVpnController is only
// for Preview data mode.

import { common, Want } from '@kit.AbilityKit';
import { vpnExtension } from '@kit.NetworkKit';
import { BUNDLE_NAME } from './BuildInfo';
import { VpnAttempt } from '../core/vpnAttempt';
import { stageVpnRequest, clearVpnRequest } from './VpnHandoff';
import { isValidFingerprint } from '../core/vpnHandoff';
import {
  VpnStatusRecord,
  VPN_STATUS_STALE_MS,
  VPN_START_TIMEOUT_MS,
  VPN_RESUME_TIMEOUT_MS,
  readVpnStatus,
  isVpnLeaseHeld,
  clearVpnStatusIfGeneration,
} from './VpnStatus';

export interface VpnSnapshot {
  state: string;
  kernelLinked: boolean;
  profilePhase: string;
  egressAvailable: boolean;
  addresses: string[];
  updatedAtMs: number;
  generation: number;
  message: string;
}

export interface VpnStartResult {
  ok: boolean;
  code: string;
}

export interface VpnController {
  snapshot(): VpnSnapshot;
  startJoin(joinProfileJson: string): Promise<VpnStartResult>;
  markJoinRunning(): Promise<VpnStartResult>;
  startFinal(finalProfileJson: string, egressAvailable: boolean): Promise<VpnStartResult>;
  stop(): Promise<VpnStartResult>;
  clearState(): Promise<boolean>;
}

export const VPN_NOT_LINKED: string = 'vpn_kernel_not_linked';

export class UnlinkedVpnController implements VpnController {
  private snap: VpnSnapshot;

  constructor() {
    this.snap = {
      state: 'unavailable',
      kernelLinked: false,
      profilePhase: '',
      egressAvailable: false,
      addresses: [],
      updatedAtMs: Date.now(),
      generation: 0,
      message: 'sing-box kernel not linked in this build',
    };
  }

  snapshot(): VpnSnapshot {
    return this.snap;
  }

  async startJoin(_joinProfileJson: string): Promise<VpnStartResult> {
    return { ok: false, code: VPN_NOT_LINKED };
  }

  async markJoinRunning(): Promise<VpnStartResult> {
    return { ok: false, code: VPN_NOT_LINKED };
  }

  async startFinal(_finalProfileJson: string, _egressAvailable: boolean): Promise<VpnStartResult> {
    return { ok: false, code: VPN_NOT_LINKED };
  }

  async stop(): Promise<VpnStartResult> {
    return { ok: false, code: VPN_NOT_LINKED };
  }

  async clearState(): Promise<boolean> {
    this.snap = {
      state: 'unavailable',
      kernelLinked: false,
      profilePhase: '',
      egressAvailable: false,
      addresses: [],
      updatedAtMs: Date.now(),
      generation: this.snap.generation + 1,
      message: 'sing-box kernel not linked in this build',
    };
    return true;
  }
}

// Synthetic simulator for Preview data mode only. Never used for a real session.
export class PreviewVpnController implements VpnController {
  private snap: VpnSnapshot;

  constructor() {
    this.snap = {
      state: 'connected',
      kernelLinked: false,
      profilePhase: 'final',
      egressAvailable: true,
      addresses: ['100.64.0.11', 'fd7a:115c:a1e0::11'],
      updatedAtMs: Date.now(),
      generation: 1,
      message: 'preview simulation',
    };
  }

  snapshot(): VpnSnapshot {
    return this.snap;
  }

  private setState(state: string, profilePhase: string, egress: boolean, addresses: string[]): void {
    this.snap = {
      state: state,
      kernelLinked: false,
      profilePhase: profilePhase,
      egressAvailable: egress,
      addresses: addresses,
      updatedAtMs: Date.now(),
      generation: this.snap.generation + 1,
      message: 'preview simulation',
    };
  }

  async startJoin(joinProfileJson: string): Promise<VpnStartResult> {
    if (joinProfileJson.indexOf('phase') < 0 && joinProfileJson.length === 0) {
      return { ok: false, code: 'join_profile_invalid' };
    }
    this.setState('joining', 'join', false, []);
    return { ok: true, code: 'preview' };
  }

  async markJoinRunning(): Promise<VpnStartResult> {
    this.setState('polling_final', 'join', false, []);
    return { ok: true, code: 'preview' };
  }

  async startFinal(_finalProfileJson: string, egressAvailable: boolean): Promise<VpnStartResult> {
    this.setState(egressAvailable ? 'connected' : 'overlay_only', 'final', egressAvailable,
      ['100.64.0.11', 'fd7a:115c:a1e0::11']);
    return { ok: true, code: 'preview' };
  }

  async stop(): Promise<VpnStartResult> {
    this.setState('stopped', '', false, []);
    return { ok: true, code: 'preview' };
  }

  async clearState(): Promise<boolean> {
    this.setState('stopped', '', false, []);
    return true;
  }
}

const VPN_ABILITY_NAME: string = 'OwnMeshVpnAbility';
const VPN_STOP_TIMEOUT_MS: number = 8000;
const VPN_POLL_INTERVAL_MS: number = 250;

function delayMs(ms: number): Promise<void> {
  return new Promise<void>((resolve: () => void) => {
    setTimeout(() => {
      resolve();
    }, ms);
  });
}

function isFreshRunning(status: VpnStatusRecord | null, generation: number, phase: string, nowMs: number,
  includePending: boolean = false): boolean {
  if (status === null || status.generation !== generation || status.phase !== phase) return false;
  if (status.state !== 'running' && !(includePending && phase === 'final' && status.state === 'starting')) return false;
  return isFreshStatus(status, nowMs);
}

function isFreshStatus(status: VpnStatusRecord, now: number): boolean {
  return now >= status.updatedAtMs - 5000 && now - status.updatedAtMs <= VPN_STATUS_STALE_MS;
}

// A missing heartbeat or an old failure is not evidence of a network change.
function vpnFailure(status: VpnStatusRecord | null, generation: number, phase: string, now: number): string {
  if (generation <= 0 || status === null || status.generation !== generation ||
    status.state !== 'failed' || !isFreshStatus(status, now)) return '';
  const code = status.failure;
  if (status.phase !== phase && code !== 'vpn_handoff_failed') return '';
  return code === 'vpn_start_timeout' || /^vpn_[a-z_]+_failed$/.test(code) ||
    (phase === 'final' && code === 'vpn_network_changed') ? code : '';
}

// UI-side controller talking to OwnMeshVpnAbility via encrypted VpnHandoff + Want(generation).
// Never imports or loads the native VPN kernel in the UI process.
export class ExtensionVpnController implements VpnController {
  private filesDir: string;
  private bundleName: string;
  private pendingRawProfile: string = '';
  private pendingBundleJson: string = '';
  private pendingFingerprint: string = '';
  private ownedGeneration: number = 0;
  private snap: VpnSnapshot;

  constructor(context: common.UIAbilityContext) {
    this.filesDir = context.filesDir;
    this.bundleName = context.abilityInfo.bundleName.length > 0 ? context.abilityInfo.bundleName : BUNDLE_NAME;
    this.snap = {
      state: 'stopped',
      kernelLinked: true,
      profilePhase: '',
      egressAvailable: false,
      addresses: [],
      updatedAtMs: Date.now(),
      generation: 0,
      message: '',
    };
  }

  isFinalRunning(generation: number): boolean {
    const current = readVpnStatus(this.filesDir);
    return generation > 0 && this.ownedGeneration === generation && this.snap.generation === generation &&
      current !== null && current.addresses.length > 0 &&
      isFreshRunning(current, generation, 'final', Date.now()) && isVpnLeaseHeld(this.filesDir);
  }

  refreshFinal(): void {
    const current = readVpnStatus(this.filesDir);
    const held = isVpnLeaseHeld(this.filesDir);
    const now = Date.now();
    if (held && current !== null && current.addresses.length > 0 &&
        isFreshRunning(current, current.generation, 'final', now)) {
      this.ownedGeneration = current.generation;
      this.updateSnap(current.egressAvailable ? 'connected' : 'overlay_only', 'final',
        current.egressAvailable, current.addresses, current.generation, '');
      this.snap.updatedAtMs = current.updatedAtMs;
    } else if (held && this.ownedGeneration > 0) {
      // A brief status-file miss can still be covered by the last heartbeat.
      // A lease on its own proves neither readiness nor disconnection.
      if (current === null && now - this.snap.updatedAtMs <= VPN_STATUS_STALE_MS) return;
      this.updateSnap('restarting', '', false, [], this.snap.generation, '');
    } else if (current?.state === 'starting' || !held) {
      const message = this.ownedGeneration === this.snap.generation ? vpnFailure(current, this.ownedGeneration, 'final', now) : '';
      this.ownedGeneration = 0;
      this.updateSnap('stopped', '', false, [], this.snap.generation, message);
    }
  }

  setPendingSource(rawProfile: string, signedBundleJson: string, fingerprint: string): void {
    this.pendingRawProfile = rawProfile;
    this.pendingBundleJson = signedBundleJson;
    this.pendingFingerprint = fingerprint;
  }

  private consumePendingSource(): [string, string, string] {
    const raw: string = this.pendingRawProfile;
    const bundle: string = this.pendingBundleJson;
    const fp: string = this.pendingFingerprint;
    this.pendingRawProfile = '';
    this.pendingBundleJson = '';
    this.pendingFingerprint = '';
    return [raw, bundle, fp];
  }

  private wantFor(generation: number): Want {
    const params: Record<string, Object> = {};
    if (generation > 0) {
      params['generation'] = generation;
    }
    const want: Want = {
      bundleName: this.bundleName,
      abilityName: VPN_ABILITY_NAME,
      parameters: params,
    };
    return want;
  }

  private nextGeneration(current: VpnStatusRecord | null): number {
    const seen: number = current !== null ? current.generation : 0;
    const base: number = Math.max(this.snap.generation, Math.max(this.ownedGeneration, seen));
    return Math.max(Date.now(), base + 1);
  }

  private updateSnap(state: string, phase: string, egress: boolean, addresses: string[], generation: number, message: string): void {
    this.snap = {
      state: state,
      kernelLinked: true,
      profilePhase: phase,
      egressAvailable: egress,
      addresses: addresses.slice(),
      updatedAtMs: Date.now(),
      generation: generation,
      message: message,
    };
  }

  snapshot(): VpnSnapshot {
    return this.snap;
  }

  // The OS may keep a failed extension alive without calling onCreate again.
  // Only stop an idle instance whose terminal record still matches this attempt.
  private async stopIdleExtension(generation: number): Promise<boolean> {
    const status = readVpnStatus(this.filesDir);
    if (status === null || status.generation !== generation || (status.state !== 'failed' && status.state !== 'stopped') ||
      isVpnLeaseHeld(this.filesDir)) return false;
    let stopped = false;
    try {
      await vpnExtension.stopVpnExtensionAbility(this.wantFor(0));
      stopped = true;
    } catch (_) {
      // A manual retry can still proceed. Do not restart automatically on uncertainty.
    }
    clearVpnStatusIfGeneration(this.filesDir, generation);
    return stopped && vpnFailure(status, generation, 'final', Date.now()) === 'vpn_network_changed' &&
      !isVpnLeaseHeld(this.filesDir) && readVpnStatus(this.filesDir) === null;
  }

  private async startPhase(phase: string, egressAvailable: boolean, attempt?: VpnAttempt,
    handoverSource?: [string, string, string]): Promise<VpnStartResult> {
    const source: [string, string, string] = handoverSource ?? this.consumePendingSource();
    if (attempt?.cancelled) return { ok: false, code: 'vpn_cancelled' };
    if (source[0].length === 0 || source[1].length === 0 || !isValidFingerprint(source[2])) {
      return { ok: false, code: 'handoff_source_missing' };
    }
    if (isVpnLeaseHeld(this.filesDir)) return { ok: false, code: 'vpn_not_owned' };
    const previous = readVpnStatus(this.filesDir);
    if (handoverSource && previous !== null) return { ok: false, code: 'vpn_not_owned' };
    const generation: number = this.nextGeneration(previous);
    if (previous !== null && previous.state === 'failed') {
      await this.stopIdleExtension(previous.generation);
      if (isVpnLeaseHeld(this.filesDir) || readVpnStatus(this.filesDir) !== null) {
        return { ok: false, code: 'vpn_not_owned' };
      }
    }
    const staged: boolean = await stageVpnRequest(this.filesDir, {
      generation: generation,
      phase: phase,
      useExit: phase === 'final' && egressAvailable,
      rawProfile: source[0],
      bundleJson: source[1],
      fingerprint: source[2],
    });
    if (!staged) {
      return { ok: false, code: 'handoff_stage_failed' };
    }
    if (attempt?.cancelled || (handoverSource && (attempt?.keepWaiting?.() !== true ||
      isVpnLeaseHeld(this.filesDir) || readVpnStatus(this.filesDir) !== null))) {
      await clearVpnRequest(this.filesDir, generation);
      return { ok: false, code: 'vpn_cancelled' };
    }
    this.updateSnap(phase === 'join' ? 'joining' : 'restarting', phase, false, [], generation, '');
    try {
      await vpnExtension.startVpnExtensionAbility(this.wantFor(generation));
    } catch (e) {
      await clearVpnRequest(this.filesDir, generation);
      this.updateSnap('failed', phase, false, [], generation, 'vpn_start_failed');
      return { ok: false, code: 'vpn_start_failed' };
    }
    const startedAt = Date.now();
    const resume = phase === 'final' && !egressAvailable && attempt?.keepWaiting !== undefined;
    const deadline = startedAt + (resume ? VPN_RESUME_TIMEOUT_MS : VPN_START_TIMEOUT_MS);
    while (Date.now() < deadline) {
      const status: VpnStatusRecord | null = readVpnStatus(this.filesDir);
      if (attempt?.cancelled) {
        if (status !== null && status.generation === generation) {
          this.ownedGeneration = generation;
          const stopped = await this.stop();
          return { ok: false, code: stopped.ok ? 'vpn_cancelled' : 'vpn_rollback_failed' };
        }
        if (!isVpnLeaseHeld(this.filesDir)) {
          await clearVpnRequest(this.filesDir, generation);
          if (isVpnLeaseHeld(this.filesDir)) continue;
          this.updateSnap('stopped', '', false, [], generation, '');
          return { ok: false, code: 'vpn_cancelled' };
        }
        if (status !== null) return { ok: false, code: 'vpn_generation_mismatch' };
        // The owner may be between acquiring its lease and publishing it.
        await delayMs(VPN_POLL_INTERVAL_MS);
        continue;
      }
      // A pending heartbeat proves progress only. It must not authorize
      // management reads or be adopted by refreshFinal as a working VPN.
      const now = Date.now();
      const extended = now >= startedAt + VPN_START_TIMEOUT_MS;
      if (status !== null && isFreshRunning(status, generation, phase, now, true)) {
        // The extension publishes 'running' only after starting this generation.
        // A fresh, owned result needs no second heartbeat.
        if (extended && (!resume || attempt?.keepWaiting?.() !== true || status.egressAvailable)) break;
        if ((extended || status.state === 'running') && !isVpnLeaseHeld(this.filesDir)) break;
        if (status.state !== 'running') {
          await delayMs(VPN_POLL_INTERVAL_MS);
          continue;
        }
        this.ownedGeneration = generation;
        const addrs: string[] = phase === 'join' ? [] : status.addresses;
        const usingExit = phase === 'final' && egressAvailable && status.egressAvailable;
        this.updateSnap(phase === 'join' ? 'joining' : (usingExit ? 'connected' : 'overlay_only'),
          phase, usingExit, addrs, generation, '');
        return { ok: true, code: 'ok' };
      }
      if (status !== null && status.generation === generation && (status.state === 'failed' || status.state === 'stopped')) {
        await clearVpnRequest(this.filesDir, generation);
        const code = vpnFailure(status, generation, phase, now) || 'vpn_start_failed';
        const detached = await this.stopIdleExtension(generation);
        this.updateSnap('failed', phase, false, [], generation, code);
        // Retry once within this tap. Reuse only its validated final, never a
        // join, exit, or live session, and never take over a replacement.
        if (code === 'vpn_network_changed' && detached && !handoverSource && !egressAvailable &&
          attempt && !attempt.cancelled && attempt.keepWaiting?.() === true) {
          return this.startPhase('final', false, attempt, source);
        }
        return { ok: false, code: code };
      }
      if (extended) break;
      await delayMs(VPN_POLL_INTERVAL_MS);
    }
    // Roll back only our own generation; never stop another/unknown generation.
    await clearVpnRequest(this.filesDir, generation);
    const latest: VpnStatusRecord | null = readVpnStatus(this.filesDir);
    if (latest !== null && latest.generation === generation) {
      try {
        await vpnExtension.stopVpnExtensionAbility(this.wantFor(0));
      } catch (e) {
        // Best-effort stop for this timed-out generation.
      }
      clearVpnStatusIfGeneration(this.filesDir, generation);
    }
    this.updateSnap('failed', phase, false, [], generation, 'vpn_start_timeout');
    return { ok: false, code: 'vpn_start_timeout' };
  }

  async startJoin(_joinProfileJson: string): Promise<VpnStartResult> {
    return this.startPhase('join', false);
  }

  async markJoinRunning(): Promise<VpnStartResult> {
    if (this.ownedGeneration <= 0) {
      return { ok: false, code: 'vpn_not_owned' };
    }
    const status: VpnStatusRecord | null = readVpnStatus(this.filesDir);
    if (!isFreshRunning(status, this.ownedGeneration, 'join', Date.now()) || !isVpnLeaseHeld(this.filesDir)) {
      return { ok: false, code: 'vpn_not_running' };
    }
    this.updateSnap('polling_final', 'join', false, [], this.ownedGeneration, '');
    return { ok: true, code: 'ok' };
  }

  async startFinal(_finalProfileJson: string, egressAvailable: boolean, attempt?: VpnAttempt): Promise<VpnStartResult> {
    if (this.ownedGeneration > 0) {
      // Stop our own prior generation (e.g. join) and confirm lock release before
      // starting final, keeping pendingSource intact for startPhase('final').
      const stopped: VpnStartResult = await this.stop();
      if (!stopped.ok) {
        this.consumePendingSource();
        this.updateSnap('failed', 'final', false, [], this.snap.generation, stopped.code);
        return stopped;
      }
    }
    return this.startPhase('final', egressAvailable, attempt);
  }

  async stop(): Promise<VpnStartResult> {
    const target: number = this.ownedGeneration;
    if (target <= 0) {
      return { ok: false, code: 'vpn_not_owned' };
    }
    const current: VpnStatusRecord | null = readVpnStatus(this.filesDir);
    if ((current !== null && current.generation !== target) ||
      (current === null && isVpnLeaseHeld(this.filesDir))) {
      return { ok: false, code: 'vpn_generation_mismatch' };
    }
    await clearVpnRequest(this.filesDir, target);
    // Clearing the handoff can yield to a replacement extension.
    const latest = readVpnStatus(this.filesDir);
    if (latest !== null ? latest.generation !== target : isVpnLeaseHeld(this.filesDir)) {
      return { ok: false, code: 'vpn_generation_mismatch' };
    }
    try {
      await vpnExtension.stopVpnExtensionAbility(this.wantFor(0));
    } catch (e) {
      return { ok: false, code: 'vpn_stop_failed' };
    }
    const deadline: number = Date.now() + VPN_STOP_TIMEOUT_MS;
    while (Date.now() < deadline) {
      if (!isVpnLeaseHeld(this.filesDir)) {
        this.ownedGeneration = 0;
        clearVpnStatusIfGeneration(this.filesDir, target);
        this.updateSnap('stopped', '', false, [], target, vpnFailure(latest, target, 'final', Date.now()));
        return { ok: true, code: 'ok' };
      }
      await delayMs(VPN_POLL_INTERVAL_MS);
    }
    return { ok: false, code: 'vpn_stop_timeout' };
  }

  async clearState(): Promise<boolean> {
    this.consumePendingSource();
    if (this.ownedGeneration <= 0) {
      return true;
    }
    const stopped: VpnStartResult = await this.stop();
    return stopped.ok;
  }
}
