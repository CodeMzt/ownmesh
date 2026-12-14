// SPDX-License-Identifier: GPL-3.0-or-later
// VPN controller boundary (docs/design/09 §3.3). The sing-box kernel runs only in
// the VPN extension process (OwnMeshVpnAbility). The UI never loads the kernel; it
// starts/stops the extension through a Want with a transaction generation and reads
// an atomic status snapshot (state, profile_phase, profile_revision, counters,
// updated_at, generation) guarded by a private-storage lock lease.
//
// This build does not link the sing-box kernel: UnlinkedVpnController fails closed
// and never reports connected. PreviewVpnController is a synthetic, clearly labelled
// design-review simulator used only while Preview data is enabled.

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
