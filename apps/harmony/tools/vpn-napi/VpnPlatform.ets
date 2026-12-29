// SPDX-License-Identifier: GPL-3.0-or-later
// Isolated VpnExtensionAbility platform wrapper. MUST NOT be imported by UI processes.
import { connection, vpnExtension } from '@kit.NetworkKit';
import { jsonObj, jsonObjArr, jsonStr, JsonObject, parseJsonObject } from '../services/Json';
import { BUNDLE_NAME } from '../services/BuildInfo';

interface VpnNapiBridge {
  start(
    config: string,
    tunFd: number,
    workDir: string,
    iface: string,
    tunName: string,
    netId: number,
  ): Promise<boolean>;
  ready(): boolean;
  stop(): Promise<void>;
  tunName(fd: number, ipv4: string, ipv6: string): string;
}

interface PhysicalNet {
  handle: connection.NetHandle;
  interfaceName: string;
}

interface ParsedAddresses {
  linkAddresses: Array<connection.LinkAddress>;
  ipv4: string;
  ipv6: string;
}

function isValidIpv4(text: string): boolean {
  const parts: string[] = text.split('.');
  if (parts.length !== 4) {
    return false;
  }
  for (let i: number = 0; i < 4; i++) {
    const p: string = parts[i];
    if (p.length === 0 || p.length > 3 || !/^[0-9]+$/.test(p)) {
      return false;
    }
    const n: number = Number(p);
    if (n < 0 || n > 255 || (p.length > 1 && p.startsWith('0'))) {
      return false;
    }
  }
  return true;
}

function isValidIpv6(text: string): boolean {
  if (text.length < 2 || text.length > 45 || !/^[0-9a-fA-F:]+$/.test(text)) {
    return false;
  }
  if (!text.includes(':')) {
    return false;
  }
  const doubleColons: string[] = text.split('::');
  if (doubleColons.length > 2) {
    return false;
  }
  const left: string[] = doubleColons[0].length > 0 ? doubleColons[0].split(':') : [];
  const right: string[] = doubleColons.length === 2 && doubleColons[1].length > 0 ? doubleColons[1].split(':') : [];
  const all: string[] = [...left, ...right];
  for (let i: number = 0; i < all.length; i++) {
    if (all[i].length === 0 || all[i].length > 4) {
      return false;
    }
  }
  return doubleColons.length === 2 ? all.length < 8 : all.length === 8;
}

function parseAddresses(addresses: string[]): ParsedAddresses {
  if (addresses.length < 1 || addresses.length > 2) {
    throw new Error('addresses must contain an IPv4 /32 and optional IPv6 /128 CIDR');
  }
  let ipv4: string = '';
  let ipv6: string = '';
  const linkAddresses: Array<connection.LinkAddress> = [];
  for (let i: number = 0; i < addresses.length; i++) {
    const entry: string = addresses[i];
    const slash: number = entry.indexOf('/');
    if (slash <= 0 || entry.indexOf('/', slash + 1) !== -1) {
      throw new Error('invalid CIDR address');
    }
    const ip: string = entry.slice(0, slash);
    const prefix: string = entry.slice(slash + 1);
    if (prefix === '32' && isValidIpv4(ip) && ipv4.length === 0) {
      ipv4 = ip;
      linkAddresses.push({ address: { address: ip, family: 1 }, prefixLength: 32 });
    } else if (prefix === '128' && isValidIpv6(ip) && ipv6.length === 0) {
      ipv6 = ip;
      linkAddresses.push({ address: { address: ip, family: 2 }, prefixLength: 128 });
    } else {
      throw new Error('addresses must be unique IPv4 /32 and optional IPv6 /128');
    }
  }
  if (ipv4.length === 0) {
    throw new Error('IPv4 /32 address is required');
  }
  return { linkAddresses, ipv4, ipv6 };
}

function validateWorkDir(workDir: string, filesDir: string): void {
  const base: string = filesDir.endsWith('/') ? filesDir.slice(0, -1) : filesDir;
  if (base.length === 0 || !workDir.startsWith(`${base}/`)) {
    throw new Error('workDir must reside under context.filesDir');
  }
  if (workDir.includes('\0') || workDir.includes('\r') || workDir.includes('\n')) {
    throw new Error('workDir contains invalid characters');
  }
  const segments: string[] = workDir.split('/');
  for (let i: number = 0; i < segments.length; i++) {
    if (segments[i] === '..') {
      throw new Error('workDir must not contain parent traversal');
    }
  }
}

function buildRoutes(networks: string[]): Array<connection.RouteInfo> {
  const routes: Array<connection.RouteInfo> = [];
  for (const cidr of networks) {
    const parts = cidr.split('/');
    const ipv6 = parts[0].includes(':');
    const family = ipv6 ? 2 : 1;
    const prefix = Number(parts[1]);
    if (parts.length !== 2 || !Number.isInteger(prefix) || prefix < 0 || prefix > (ipv6 ? 128 : 32)) {
      throw new Error('invalid route');
    }
    routes.push({
      interface: '',
      destination: { address: { address: parts[0], family: family }, prefixLength: prefix },
      gateway: { address: '', family: family },
      hasGateway: false,
      isDefaultRoute: prefix === 0,
    });
  }
  return routes;
}

async function loadBridge(): Promise<VpnNapiBridge> {
  const module = await import('libownmeshvpn_napi.so');
  return module.default;
}

async function findPhysicalNetwork(): Promise<PhysicalNet> {
  const candidates: Array<connection.NetHandle> = [];
  try {
    const preferred: connection.NetHandle = await connection.getDefaultNet();
    if (preferred.netId > 0) {
      candidates.push(preferred);
    }
  } catch (_) {
    // Fall back to enumerating all active networks below.
  }
  const allNets: Array<connection.NetHandle> = await connection.getAllNets();
  for (let i: number = 0; i < allNets.length; i++) {
    if (allNets[i].netId > 0) {
      candidates.push(allNets[i]);
    }
  }
  for (let i: number = 0; i < candidates.length; i++) {
    const handle: connection.NetHandle = candidates[i];
    const caps: connection.NetCapabilities = await connection.getNetCapabilities(handle);
    if (caps.bearerTypes.includes(connection.NetBearType.BEARER_VPN)) {
      continue;
    }
    if (!caps.networkCap?.includes(connection.NetCap.NET_CAPABILITY_INTERNET)) {
      continue;
    }
    const props: connection.ConnectionProperties = await connection.getConnectionProperties(handle);
    if (props.interfaceName.length > 0) {
      return { handle: handle, interfaceName: props.interfaceName };
    }
  }
  throw new Error('no physical internet network available');
}

// Resolve infrastructure names on the physical network before creating a
// tunnel. Keep the TLS names, pins and overlay DNS rules intact.
async function physicalAddresses(handle: connection.NetHandle, host: string): Promise<string[]> {
  const entries = await handle.getAddressesByName(host);
  const ips: string[] = [];
  for (const item of entries) {
    if (isValidIpv4(item.address) && !ips.includes(item.address)) ips.push(item.address);
  }
  return ips;
}

// A single-host deployment can block egress connections back to itself.
// Limit direct access to the pinned portal origin, requiring both its physical
// address and its TLS name. Other sites on the same IP keep using the exit.
async function routePortal(origin: string, handle: connection.NetHandle, route: JsonObject, dns: JsonObject,
  predefined: Record<string, string[]>): Promise<void> {
  const match = /^https:\/\/([a-z0-9.-]+)(?::([0-9]+))?$/.exec(origin);
  if (!match) throw new Error('invalid portal origin');
  const host = match[1];
  // A literal has no TLS server name. Keep the normal exit policy for it.
  if (isValidIpv4(host)) return;
  const port = match[2] ? Number(match[2]) : 443;
  const ips = predefined[host] ?? await physicalAddresses(handle, host);
  if (ips.length === 0) throw new Error('portal lookup failed');
  // A tunnel DNS answer may differ from these /32s. Reuse this lookup for
  // the UI's portal DNS, after the signed management rules and before final.
  predefined[host] = ips;
  const dnsRules = jsonObjArr(dns, 'rules');
  const portal: JsonObject = {};
  portal['domain'] = [host];
  portal['action'] = 'route';
  portal['server'] = 'physical-control';
  dnsRules.push(portal);
  dns['rules'] = dnsRules;
  const dest: JsonObject = {};
  dest['ip_cidr'] = ips.map((ip: string) => ip + '/32');
  dest['network'] = 'tcp';
  dest['port'] = port;
  const tls: JsonObject = {};
  tls['domain'] = [host];
  const sniff: JsonObject = {};
  sniff['action'] = 'sniff';
  sniff['sniffer'] = ['tls'];
  sniff['network'] = 'tcp';
  sniff['port'] = port;
  sniff['ip_cidr'] = dest['ip_cidr'];
  const direct: JsonObject = {};
  direct['type'] = 'logical';
  direct['mode'] = 'and';
  direct['rules'] = [dest, tls];
  direct['action'] = 'route';
  direct['outbound'] = 'direct';
  const rules = jsonObjArr(route, 'rules');
  rules.push(sniff, direct);
  route['rules'] = rules;
}

async function platformConfig(config: string, handle: connection.NetHandle, useExit: boolean,
  portalOrigin: string): Promise<string> {
  const root = parseJsonObject(config);
  const endpoint = jsonObjArr(root, 'endpoints')[0];
  const dns = jsonObj(root, 'dns');
  const route = jsonObj(root, 'route');
  if (!root || !endpoint || !dns || !route) throw new Error('missing control endpoint');
  // Bind core sockets to the pre-VPN NetHandle even after the OS changes its default route.
  route['auto_detect_interface'] = true;

  const host = jsonStr(endpoint, 'control_url', '').slice(8).split(':')[0];
  const ips = await physicalAddresses(handle, host);
  if (ips.length === 0) throw new Error('physical control lookup failed');
  const predefined: Record<string, string[]> = {};
  predefined[host] = ips;
  if (useExit) {
    await routePortal(portalOrigin, handle, route, dns, predefined);
    for (const outbound of jsonObjArr(root, 'outbounds')) {
      if (jsonStr(outbound, 'type', '') !== 'hysteria2') continue;
      const server = jsonStr(outbound, 'server', '');
      const resolved = predefined[server] ?? await physicalAddresses(handle, server);
      if (resolved.length === 0) continue;
      predefined[server] = resolved;
      outbound['domain_resolver'] = 'physical-control';
    }
  } else if (jsonStr(route, 'final', '') === 'egress') {
    // The server advertises capability. Only an explicit exit choice enables
    // it, including for DNS. Keep the signed overlay-hosts rule in both modes.
    root['outbounds'] = jsonObjArr(root, 'outbounds').filter((o: JsonObject) => jsonStr(o, 'tag', '') === 'direct');
    route['final'] = 'direct';
    route['default_domain_resolver'] = 'bootstrap-dns';
    dns['final'] = 'bootstrap-dns';
    dns['servers'] = jsonObjArr(dns, 'servers').filter((o: JsonObject) => jsonStr(o, 'tag', '') !== 'tunnel-dns');
  }

  const servers = jsonObjArr(dns, 'servers');
  if (!useExit && jsonObjArr(route, 'rules').length > 0) {
    const props = await connection.getConnectionProperties(handle);
    const local = props.dnses.find((addr: connection.NetAddress) => isValidIpv4(addr.address));
    if (local && jsonStr(servers[0], 'tag', '') === 'bootstrap-dns') servers[0]['server'] = local.address;
  }
  const control: JsonObject = {};
  control['type'] = 'hosts';
  control['tag'] = 'physical-control';
  control['predefined'] = predefined;
  servers.push(control);
  dns['servers'] = servers;
  endpoint['domain_resolver'] = 'physical-control';
  return JSON.stringify(root);
}

export class VpnPlatform {
  failure: string = 'vpn_platform_failed';
  private readonly context: vpnExtension.VpnExtensionContext;
  private conn?: vpnExtension.VpnConnection;
  private bridge?: VpnNapiBridge;
  private boundNetwork?: connection.NetHandle;
  private coreStarted: boolean = false;
  private busy: boolean = false;

  constructor(context: vpnExtension.VpnExtensionContext) {
    this.context = context;
  }

  async start(
    kernelJson: string,
    workDir: string,
    addresses: string[],
    dnsServers: string[],
    mtu: number,
    networks: string[],
    portalOrigin: string,
  ): Promise<boolean> {
    if (this.busy || this.conn !== undefined) {
      throw new Error('vpn platform already active');
    }
    if (kernelJson.length === 0) {
      throw new Error('kernelJson is empty');
    }

    if (!Number.isInteger(mtu) || mtu < 576 || mtu > 1500) {
      throw new Error('mtu must be an integer in [576, 1500]');
    }
    for (let i: number = 0; i < dnsServers.length; i++) {
      if (!isValidIpv4(dnsServers[i]) && !isValidIpv6(dnsServers[i])) {
        throw new Error('invalid dns server address');
      }
    }
    validateWorkDir(workDir, this.context.filesDir);
    const parsed: ParsedAddresses = parseAddresses(addresses);
    const hasIpv6: boolean = parsed.ipv6.length > 0;

    this.busy = true;
    try {
      this.failure = 'vpn_network_failed';
      const physical: PhysicalNet = await findPhysicalNetwork();
      const physicalConfig = await platformConfig(kernelJson, physical.handle, networks.includes('0.0.0.0/0'), portalOrigin);
      this.failure = 'vpn_bridge_failed';
      const bridge: VpnNapiBridge = await loadBridge();
      this.failure = 'vpn_connection_failed';
      const conn: vpnExtension.VpnConnection = vpnExtension.createVpnConnection(this.context);
      this.bridge = bridge;
      this.conn = conn;

      // During registration no overlay routes exist yet. Avoid the OS
      // treating an empty route list as a default VPN. Keep the UI's portal
      // polling on its original network until the final profile is applied.
      const joining = networks.length === 0;
      const vpnConfig: vpnExtension.VpnConfig = {
        addresses: parsed.linkAddresses,
        routes: buildRoutes(joining ? addresses : networks),
        dnsAddresses: dnsServers,
        mtu,
        isIPv4Accepted: true,
        isIPv6Accepted: hasIpv6,
        isBlocking: false,
      };
      if (joining) vpnConfig.blockedApplications = [BUNDLE_NAME];
      this.failure = 'vpn_tun_failed';
      const tunFd: number = await conn.create(vpnConfig);
      if (!Number.isInteger(tunFd) || tunFd < 0) {
        await this.cleanup();
        return false;
      }
      // Protect the extension after the OS has installed its VPN network,
      // before the first connection from the native core.
      this.failure = 'vpn_protect_failed';
      await conn.protectProcessNet();
      this.failure = 'vpn_interface_failed';
      const tunName: string = bridge.tunName(tunFd, parsed.ipv4, parsed.ipv6);
      // Mark started before awaiting so stop() always tears down partial starts.
      this.coreStarted = true;
      this.failure = 'vpn_kernel_failed';
      const ok: boolean = await bridge.start(
        physicalConfig,
        tunFd,
        workDir,
        physical.interfaceName,
        tunName,
        physical.handle.netId,
      );
      if (!ok) {
        await this.cleanup();
        return false;
      }
      this.boundNetwork = physical.handle;
      return true;
    } catch (_) {
      await this.cleanup();
      return false;
    } finally {
      this.busy = false;
    }
  }

  ready(): boolean {
    try {
      return this.coreStarted && this.bridge?.ready() === true;
    } catch (_) {
      return false;
    }
  }

  async stop(): Promise<void> {
    await this.cleanup();
  }

  // The core binds all dials to this handle for its entire lifetime. A VPN
  // becoming the OS default is normal and does not replace that physical link.
  async physicalNetworkChanged(): Promise<boolean> {
    const bound = this.boundNetwork;
    if (bound === undefined) return false;
    try {
      let caps: connection.NetCapabilities;
      try {
        caps = await connection.getNetCapabilities(bound);
      } catch (_) {
        // An expired handle and a transient service error can both throw.
        const nets = await connection.getAllNets();
        return !nets.some((net: connection.NetHandle) => net.netId === bound.netId);
      }
      if (caps.bearerTypes.includes(connection.NetBearType.BEARER_VPN) ||
        (caps.networkCap !== undefined && !caps.networkCap.includes(connection.NetCap.NET_CAPABILITY_INTERNET))) return true;
      const current = await connection.getDefaultNet();
      if (current.netId <= 0 || current.netId === bound.netId) return false;
      const preferred = await connection.getNetCapabilities(current);
      return !preferred.bearerTypes.includes(connection.NetBearType.BEARER_VPN) &&
        preferred.networkCap?.includes(connection.NetCap.NET_CAPABILITY_INTERNET) === true;
    } catch (_) {
      return false;
    }
  }

  private async cleanup(): Promise<void> {
    const bridge: VpnNapiBridge | undefined = this.bridge;
    const conn: vpnExtension.VpnConnection | undefined = this.conn;
    const started: boolean = this.coreStarted;
    this.bridge = undefined;
    this.conn = undefined;
    this.boundNetwork = undefined;
    this.coreStarted = false;
    try {
      if (started && bridge !== undefined) {
        await bridge.stop();
      }
    } catch (_) {
      // Always proceed to destroy the system VpnConnection.
    }
    if (conn !== undefined) {
      try {
        await conn.destroy();
      } catch (_) {
        // Best-effort teardown when the system already destroyed the tunnel.
      }
    }
  }
}
