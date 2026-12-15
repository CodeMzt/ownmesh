"""Mobile wire profile. Removing the single profile key leaves sing-box 1.14 JSON."""

from __future__ import annotations

import base64
import ipaddress
from urllib.parse import urlsplit

from app.config import valid_profile_host, valid_profile_resolver
from app.domain.crypto import B64URL43_RE, DEVICE_ID_RE, b64url_decode, b64url_encode
from app.errors import ProblemError

LAN = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")
RESERVED = (
    "0.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "192.0.0.0/24",
    "192.0.2.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4",
    "240.0.0.0/4", "::/128", "::1/128", "2001:db8::/32", "fe80::/10", "ff00::/8",
)


def applies(device):
    return device["kind"] in ("client", "target") and (device.get("platform") or "").strip().lower() in (
        "android", "harmony", "harmonyos"
    )


def _require(ok):
    if not ok:
        raise ProblemError("subscription_template_unavailable")


def _adopted(value, network):
    addr = ipaddress.ip_address(value)
    _require(str(addr) == value and addr in network and addr != network.network_address)
    _require(addr.version != 4 or addr != network.broadcast_address)
    return value


def _management(settings, rules, network):
    names = sorted(urlsplit(origin).hostname for origin in (
        settings.server.public_origin, settings.server.internal_origin
    ))
    _require(len(set(names)) == 2 and all(valid_profile_host(name) for name in names))
    _require(len(rules) == 2 and [r["name"] for r in rules] == names)
    control = _adopted(rules[0]["address"], network)
    _require(rules[1]["address"] == control)
    return names, control


def _pins(egress):
    values = egress["pin_set"]
    _require(1 <= len(values) <= 2 and len(set(values)) == len(values) and egress["spki_sha256"] in values)
    result = []
    for value in values:
        raw = b64url_decode(value, expected_len=32)
        _require(b64url_encode(raw) == value)
        result.append(base64.b64encode(raw).decode("ascii"))
    return result


def _exit_outbounds(settings, device, egress, credential, network):
    options = settings.egress
    if not options.enabled or egress["phase"] == "pending" or not egress["pin_set"]:
        return []
    _require(egress["phase"] in ("active", "degraded"))
    transport = egress["transport"]
    _require(transport in ("hy2", "socks5", "both"))
    pins = _pins(egress)
    did = device["id"]
    _require(credential and B64URL43_RE.fullmatch(credential))
    server = _adopted(egress["addresses"][0], network)
    _require(server != device["ipv4"])
    result = []
    if transport in ("hy2", "both") and options.hy2_host:
        host = options.hy2_host
        _require(valid_profile_host(host) and host not in (
            urlsplit(settings.server.public_origin).hostname, urlsplit(settings.server.internal_origin).hostname
        ))
        result.append({
            "type": "hysteria2", "tag": "egress-hy2", "server": host, "server_port": options.hy2_port,
            "password": f"{did}:{credential}", "domain_resolver": "bootstrap-dns",
            "tls": {"enabled": True, "server_name": host, "certificate_public_key_sha256": pins},
        })
    if transport in ("socks5", "both"):
        # The SOCKS handshake and credentials must never leave via direct.
        result.append({
            "type": "socks", "tag": "egress-socks", "version": "5", "server": server,
            "server_port": options.socks_port, "username": did, "password": credential, "detour": "overlay",
        })
    if result:
        tags = [o["tag"] for o in result]
        default = "egress-socks" if device["egress_pref"] == "mesh-socks" else "egress-hy2"
        result.append({"type": "selector", "tag": "egress", "outbounds": tags,
                       "default": default if default in tags else tags[0]})
    return result


def render(settings, device, *, link, rules, egress, membership_key=None, credential=None):
    """Build strictly from adopted addresses, the authenticated bundle and current credential."""
    try:
        return _render(settings, device, link, rules, egress, membership_key, credential)
    except (ValueError, KeyError, TypeError, IndexError, OverflowError):
        # Do not propagate credential, pin, membership or endpoint material.
        raise ProblemError("subscription_template_unavailable") from None


def _render(settings, device, link, rules, egress, membership_key, credential):
    did = device["id"]
    _require(applies(device) and DEVICE_ID_RE.fullmatch(did) and not did.endswith("."))
    _require(device["status"] in ("pending", "active") and not device.get("address_conflict"))
    control_url = settings.server.headscale_url
    origin = urlsplit(control_url)
    _require(origin.scheme == "https" and valid_profile_host(origin.hostname))
    _require(not (origin.username or origin.password or origin.query or origin.fragment or origin.path))
    resolver = settings.subscription.resolver_ip
    _require(valid_profile_resolver(resolver))
    networks = [ipaddress.ip_network(c) for c in settings.mesh.cidrs]
    names, control = _management(settings, rules, networks[0])
    final = device["status"] == "active"
    endpoint = {
        "type": "tailscale", "tag": "overlay", "control_url": control_url,
        "state_directory": f"mesh/{did}", "domain_resolver": "bootstrap-dns",
    }
    v6 = []
    exits = []
    if final:
        addr = _adopted(device["ipv4"], networks[0])
        _require(addr != control and device.get("headscale_node_id"))
        if device.get("ipv6"):
            v6 = [_adopted(device["ipv6"], networks[1]) + "/128"]
        exits = _exit_outbounds(settings, device, egress, credential, networks[0])
    else:
        addr = _adopted(link, ipaddress.ip_network("169.254.0.0/16"))
        if membership_key is not None:
            _require(isinstance(membership_key, str) and 16 <= len(membership_key) <= 512
                     and all("!" <= char <= "~" for char in membership_key))
            endpoint["auth_key"] = membership_key
        # A later pending poll is phase information only, never a new login.
    v4 = [addr + "/32"]
    vpn = {"ipv4_cidr": v4, "ipv6_cidr": v6, "dns4": [control] if final else [], "dns6": [], "mtu": 1280}
    profile = {
        "schema_version": 1, "kind": "mobile", "device_id": did, "phase": "final" if final else "join",
        "vpn": vpn, "refresh_interval_seconds": settings.subscription.refresh_interval_s,
        "egress_available": bool(exits),
    }
    # sing-tun system/mixed requires a second address in each prefix.
    # Keep the exact host prefixes assigned to this device in both phases.
    tun = {"type": "tun", "tag": "tun", "stack": "gvisor", "address": v4 + v6, "mtu": vpn["mtu"],
           "auto_route": final, "strict_route": final}
    servers = [{"type": "udp", "tag": "bootstrap-dns", "server": resolver, "server_port": 53}]
    dns = {"servers": servers, "rules": [], "final": "bootstrap-dns"}
    route = {"rules": [], "final": "egress" if exits else "direct"}
    if final:
        tun["route_address"] = ["0.0.0.0/0"] + (["::/0"] if v6 else [])
        tun["dns_address"] = vpn["dns4"]
        servers.append({"type": "hosts", "tag": "overlay-hosts", "predefined": {n: [control] for n in names}})
        dns["rules"] = [{"domain": names, "action": "route", "server": "overlay-hosts"}]
        if exits:
            servers.append({"type": "udp", "tag": "tunnel-dns", "server": resolver, "server_port": 53,
                            "detour": "egress"})
            dns["final"] = "tunnel-dns"
        # With multiple servers, sing-box 1.14 requires an explicit resolver.
        # Control-plane bootstrapping has its own resolver. Other dials follow
        # the selected DNS path, including tunnel DNS when egress is active.
        route["default_domain_resolver"] = dns["final"]
        # First intercept the overlay DNS destination, then route the mesh
        # before broader private and reserved ranges that contain it.
        route["rules"] = [
            {"port": 53, "action": "hijack-dns"},
            {"ip_cidr": list(settings.mesh.cidrs), "action": "route", "outbound": "overlay"},
            {"ip_cidr": list(LAN), "action": "route", "outbound": "direct"},
            {"ip_cidr": list(RESERVED), "action": "reject"},
        ]
    return {
        "profile": profile, "dns": dns, "endpoints": [endpoint], "inbounds": [tun],
        "outbounds": [{"type": "direct", "tag": "direct"}, *exits], "route": route,
    }
