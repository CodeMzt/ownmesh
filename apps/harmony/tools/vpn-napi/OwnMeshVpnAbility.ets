// SPDX-License-Identifier: GPL-3.0-or-later
// This entry replaces the disabled extension only in builds that package the VPN kernel.
import { hilog } from '@kit.PerformanceAnalysisKit';
import { VpnExtensionAbility } from '@kit.NetworkKit';
import { Want } from '@kit.AbilityKit';
import { fileIo as fs } from '@kit.CoreFileKit';
import { VpnPlatform } from './VpnPlatform';
import { secureStore } from '../services/SecureStore';
import { StoredTrust, finalProfileBinding } from '../services/StoredTrust';
import { sha256Hex } from '../core/sha256';
import { validateBundle } from '../core/bundleRules';
import { isValidGeneration } from '../core/vpnHandoff';
import { prepareMobileProfile } from '../core/mobileProfile';
import { jsonObj, jsonObjArr, jsonNum, jsonStr, jsonStrArr, parseJsonObject } from '../services/Json';
import { pendingVpnGeneration, takeVpnRequest } from '../services/VpnHandoff';
import { VpnLease, VPN_HEARTBEAT_INTERVAL_MS, VPN_START_TIMEOUT_MS, VPN_RESUME_TIMEOUT_MS } from '../services/VpnStatus';

export default class OwnMeshVpnAbility extends VpnExtensionAbility {
  private lease: VpnLease | null = null;
  private platform: VpnPlatform | null = null;
  private heartbeat: number = -1;
  private readyPoll: number = -1;
  private checkingNetwork: boolean = false;
  private networkChanged: boolean = false;
  private generation: number = 0;
  private destroyed: boolean = false;
  private starting: Promise<void> | null = null;

  onCreate(want: Want): void {
    const generation = pendingVpnGeneration(this.context.filesDir);
    const hint = want.parameters?.['generation'];
    if (!isValidGeneration(generation) || this.lease !== null ||
      (hint !== undefined && String(hint) !== generation.toString())) return;
    const lease = new VpnLease(this.context.filesDir);
    if (!lease.acquire()) return;
    this.lease = lease;
    this.generation = generation;
    // A cancellation can arrive before the first heartbeat. Identify the
    // lease owner now, without reporting a working tunnel.
    lease.publish(generation, 'starting', '', false, []);
    this.starting = this.start(generation, lease);
  }

  private async start(generation: number, lease: VpnLease): Promise<void> {
    const startedAt = Date.now();
    let running = false;
    let phase = '';
    let failure = 'vpn_handoff_failed';
    try {
      const dir = this.context.filesDir;
      const req = await takeVpnRequest(dir, generation);
      if (!req || this.destroyed || req.generation !== generation) return;
      phase = req.phase;
      failure = 'vpn_profile_failed';
      // Initial install uses the exact signed bundle verified by the UI.
      // A resume must instead match the pinned public subset in our own
      // Asset Store, with no membership key and no join phase.
      const resume = phase === 'final' && sha256Hex(req.bundleJson) === req.fingerprint;
      if (resume) {
        const stored = await new StoredTrust(secureStore).loadTrustState();
        if (!stored || finalProfileBinding(stored) !== req.bundleJson) return;
      } else {
        const check = validateBundle(req.bundleJson, {
          mode: 'manual', locator: null, nowSec: Math.floor(Date.now() / 1000),
        });
        if (!check.ok || !check.bundle || check.fingerprint !== req.fingerprint) return;
      }

      const profile = prepareMobileProfile(req.rawProfile, req.bundleJson, phase, dir);
      if (!profile.ok || profile.phase !== phase || !profile.kernelJson) return;
      const join = phase === 'join';
      const root = parseJsonObject(profile.kernelJson);
      const tun = jsonObjArr(root, 'inbounds')[0];
      if (!tun) return;
      const addresses = jsonStrArr(tun, 'address');
      const dns = jsonStrArr(tun, 'dns_address');
      const ips: string[] = join ? [] : addresses.map((cidr: string) => cidr.split('/')[0]);
      const routes: string[] = [];
      const egress = !join && req.useExit && profile.egressAvailable;
      if (req.useExit && !egress) return;
      if (!join) {
        const rules = jsonObjArr(jsonObj(root, 'route'), 'rules');
        if (rules.length !== 4) return;
        const cidrs = egress ? jsonStrArr(tun, 'route_address') : jsonStrArr(rules[1], 'ip_cidr');
        if (cidrs.length === 0) return;
        for (const cidr of cidrs) {
          if (!cidr.includes(':') || ips.length > 1) routes.push(cidr);
        }
      }
      failure = 'vpn_platform_failed';
      const work = dir + '/mesh';
      if (!fs.accessSync(work)) fs.mkdirSync(work);
      const platform = new VpnPlatform(this.context);
      this.platform = platform;
      if (this.destroyed || !await platform.start(profile.kernelJson, work, addresses, dns,
        jsonNum(tun, 'mtu', 0), routes, egress ? jsonStr(parseJsonObject(req.bundleJson), 'portal_origin', '') : '') || this.destroyed) return;
      // Keep orphan cleanup bounded even if the UI dies while waiting.
      const timeout = resume && !req.useExit ? VPN_RESUME_TIMEOUT_MS : VPN_START_TIMEOUT_MS;
      this.startHeartbeat(platform, lease, phase, egress, ips, startedAt + timeout);
      running = true;
    } catch (_) {
      // Neither the request nor a platform error may appear in logs or status.
    } finally {
      if (!running && !this.destroyed) await this.shutdown('failed', phase, this.platform?.failure ?? failure);
    }
  }

  private startHeartbeat(platform: VpnPlatform, lease: VpnLease, phase: string,
    egress: boolean, ips: string[], deadline: number): void {
    const join = phase === 'join';
    const generation = this.generation;
    let online = join;
    const publish = (): void => {
      lease.publish(generation, online ? 'running' : 'starting', phase, egress, ips);
    };
    publish();
    this.heartbeat = setInterval(() => {
      if (this.destroyed || this.lease !== lease) return;
      publish();
      if (!join) this.checkNetwork(platform, lease);
    }, VPN_HEARTBEAT_INTERVAL_MS);
    if (join) return;

    // Readiness itself advances the initial starting heartbeat. The UI still
    // checks generation, lock and two timestamps before probing the service.
    this.readyPoll = setInterval(() => {
      if (this.destroyed || this.lease !== lease) return;
      if (Date.now() >= deadline) {
        // Also bound a cold start if the UI disappeared while waiting.
        this.shutdown('failed', phase, 'vpn_start_timeout');
      } else if (platform.ready()) {
        clearInterval(this.readyPoll);
        this.readyPoll = -1;
        online = true;
        publish();
      }
    }, 400);
  }

  private async checkNetwork(platform: VpnPlatform, lease: VpnLease): Promise<void> {
    if (this.checkingNetwork) return;
    this.checkingNetwork = true;
    const changed = await platform.physicalNetworkChanged();
    this.checkingNetwork = false;
    if (this.destroyed || this.lease !== lease) return;
    // Require two consecutive observations. A handover can briefly report no networks.
    const confirmed = changed && this.networkChanged;
    this.networkChanged = changed;
    if (!confirmed) return;
    hilog.info(0, 'OwnMeshProbe', 'physical network change confirmed');
    await this.shutdown('failed', 'final', 'vpn_network_changed');
  }

  onDestroy(): void {
    this.destroyed = true;
    this.finish();
  }

  private async finish(): Promise<void> {
    try {
      await this.starting;
    } finally {
      await this.shutdown('stopped', '');
    }
  }

  private async shutdown(state: string, phase: string, failure: string = ''): Promise<void> {
    const lease = this.lease;
    if (lease === null) return;
    this.lease = null;
    if (this.heartbeat >= 0) clearInterval(this.heartbeat);
    if (this.readyPoll >= 0) clearInterval(this.readyPoll);
    this.heartbeat = -1;
    this.readyPoll = -1;
    try {
      await this.platform?.stop();
      lease.publish(this.generation, state, phase, false, [], failure);
    } finally {
      lease.release();
    }
  }
}
