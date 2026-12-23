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
import { stageVpnRequest, clearVpnRequest } from './VpnHandoff';
import { isValidFingerprint } from '../core/vpnHandoff';
import {
  VpnStatusRecord,
  VPN_STATUS_STALE_MS,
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
const VPN_START_TIMEOUT_MS: number = 30000;
const VPN_STOP_TIMEOUT_MS: number = 8000;
const VPN_POLL_INTERVAL_MS: number = 250;

function delayMs(ms: number): Promise<void> {
  return new Promise<void>((resolve: () => void) => {
    setTimeout(() => {
      resolve();
    }, ms);
  });
}

function isFreshRunning(status: VpnStatusRecord | null, generation: number, phase: string, nowMs: number): boolean {
  if (status === null || status.generation !== generation || status.state !== 'running' || status.phase !== phase) {
    return false;
  }
  return nowMs >= status.updatedAtMs - 5000 && nowMs - status.updatedAtMs <= VPN_STATUS_STALE_MS;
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

  refreshFinal(): void {
    const current = readVpnStatus(this.filesDir);
    if (current !== null && current.phase === 'final' && current.addresses.length > 0 &&
        isFreshRunning(current, current.generation, 'final', Date.now()) && isVpnLeaseHeld(this.filesDir)) {
      this.ownedGeneration = current.generation;
      this.updateSnap(current.egressAvailable ? 'connected' : 'overlay_only', 'final',
        current.egressAvailable, current.addresses, current.generation, '');
    } else if (!isVpnLeaseHeld(this.filesDir)) {
      this.ownedGeneration = 0;
      this.updateSnap('stopped', '', false, [], this.snap.generation, '');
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

  private nextGeneration(): number {
    const current: VpnStatusRecord | null = readVpnStatus(this.filesDir);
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

  private async startPhase(phase: string, egressAvailable: boolean): Promise<VpnStartResult> {
    const source: [string, string, string] = this.consumePendingSource();
    if (source[0].length === 0 || source[1].length === 0 || !isValidFingerprint(source[2])) {
      return { ok: false, code: 'handoff_source_missing' };
    }
    if (isVpnLeaseHeld(this.filesDir)) return { ok: false, code: 'vpn_not_owned' };
    const generation: number = this.nextGeneration();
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
    this.updateSnap(phase === 'join' ? 'joining' : 'restarting', phase, false, [], generation, '');
    try {
      await vpnExtension.startVpnExtensionAbility(this.wantFor(generation));
    } catch (e) {
      await clearVpnRequest(this.filesDir, generation);
      this.updateSnap('failed', phase, false, [], generation, 'vpn_start_failed');
      return { ok: false, code: 'vpn_start_failed' };
    }
    let firstBeat: number = 0;
    const deadline: number = Date.now() + VPN_START_TIMEOUT_MS;
    while (Date.now() < deadline) {
      const status: VpnStatusRecord | null = readVpnStatus(this.filesDir);
      if (status !== null && isFreshRunning(status, generation, phase, Date.now())) {
        if (firstBeat === 0) firstBeat = status.updatedAtMs;
        if (status.updatedAtMs <= firstBeat || !isVpnLeaseHeld(this.filesDir)) {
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
        const code = /^vpn_[a-z_]+_failed$/.test(status.failure) ? status.failure : 'vpn_start_failed';
        // The platform can keep a failed extension alive without another onCreate.
        if (!isVpnLeaseHeld(this.filesDir)) {
          try {
            await vpnExtension.stopVpnExtensionAbility(this.wantFor(0));
          } catch (_) {
            // The extension may already have exited.
          }
        }
        this.updateSnap('failed', phase, false, [], generation, code);
        return { ok: false, code: code };
      }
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

  async startFinal(_finalProfileJson: string, egressAvailable: boolean): Promise<VpnStartResult> {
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
    return this.startPhase('final', egressAvailable);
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
        this.updateSnap('stopped', '', false, [], target, '');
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
