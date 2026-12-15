"""Render Headscale, egress-proxy/egress-ctl, overlay, and firewall plan artifacts."""

from __future__ import annotations

import ipaddress
import json
import re
from typing import Any

import yaml

from .caddy import HEADSCALE_PIN
from .config import DEFAULT_EGRESS_GID, Issue, error
from .util import parse_duration

ADOPTED_OVERLAY_PLACEHOLDER = "${OWNMESH_ADOPTED_OVERLAY_ADDRESS}"
INTERNAL_OVERLAY_IP_PLACEHOLDER = "@OWNMESH_INTERNAL_OVERLAY_IP@"
DNS_RESOLVER_PLACEHOLDER = "@OWNMESH_EGRESS_DNS_RESOLVER@"

HY2_STATS_LISTEN = "127.0.0.1:21090"
GOST_STATS_LISTEN = "127.0.0.1:21091"
EGRESS_RUNTIME_DIR = "/run/ownmesh/egress"
EGRESS_TLS_DIR = "/var/lib/ownmesh/egress-tls"
EGRESS_STATE_DIR = "/var/lib/ownmesh/egress-state"
NODE_ID_PLACEHOLDER = "${OWNMESH_EGRESS_NODE_ID}"


def render_headscale_config(dep: dict[str, Any]) -> dict[str, Any]:
    inst = dep.get("instance", {})
    domain = inst.get("domain", "example.test")
    hs_host = inst.get("headscale_host", f"hs.{domain}")
    overlay = dep.get("overlay", {})
    ports = dep.get("ports", {})
    features = dep.get("features", {})
    stun_port = ports.get("stun_udp", 3478)
    stun_addr = f"0.0.0.0:{stun_port}" if stun_port else ""
    config: dict[str, Any] = {
        "server_url": f"https://{hs_host}",
        "listen_addr": "127.0.0.1:8080",
        "metrics_listen_addr": "127.0.0.1:9090",
        "grpc_listen_addr": "127.0.0.1:50443",
        "grpc_allow_insecure": False,
        "noise": {"private_key_path": "/var/lib/headscale/noise_private.key"},
        "prefixes": {
            "v4": overlay.get("ipv4_cidr", "100.64.0.0/16"),
            "v6": overlay.get("ipv6_cidr", "fd7a:115c:a1e0::/48"),
            "allocation": "sequential",
        },
        "derp": {
            "server": {
                "enabled": bool(features.get("embedded_derp", True)),
                "region_id": 900,
                "region_code": overlay.get("derp_region_code", "home"),
                "region_name": "OwnMesh embedded DERP",
                "verify_clients": True,
                "stun_listen_addr": stun_addr,
                "private_key_path": "/var/lib/headscale/derp_server_private.key",
                "automatically_add_embedded_derp_region": True,
            },
            "urls": [],
            "paths": [],
            "auto_update_enabled": False,
            "update_frequency": "24h",
        },
        "disable_check_updates": True,
        "ephemeral_node_inactivity_timeout": "30m",
        "database": {
            "type": "sqlite",
            "debug": False,
            "sqlite": {
                "path": "/var/lib/headscale/state.sqlite",
                "write_ahead_log": True,
                "wal_autocheckpoint": 1000,
            },
        },
        "log": {"level": "info", "format": "json"},
        "policy": {"mode": "database"},
        "dns": {
            "magic_dns": True,
            "base_domain": overlay.get("magic_dns_suffix", "mesh.internal"),
            "override_local_dns": True,
            "nameservers": {"global": ["1.1.1.1"], "split": {}},
            "search_domains": [],
            "extra_records": [],
        },
        "unix_socket": "/var/lib/headscale/headscale.sock",
        "unix_socket_permission": "0770",
        "logtail": {"enabled": False},
        "randomize_client_port": False,
    }
    return config


def render_headscale_yaml(dep: dict[str, Any]) -> str:
    header = (
        f"# OwnMesh Headscale configuration — rendered by meshctl; pinned Headscale v{HEADSCALE_PIN}.\n"
        "# Loopback-only HTTP API/DERP; public exposure is exclusively Caddy's hs vhost allowlist.\n"
        "# UNVERIFIED against the real pinned binary until M0.5 Compose/real-binary tests run.\n"
    )
    return header + yaml.safe_dump(render_headscale_config(dep), sort_keys=False, allow_unicode=True)


def _egress_paths() -> dict[str, str]:
    return {
        "runtime_dir": EGRESS_RUNTIME_DIR,
        "auth_socket": f"{EGRESS_RUNTIME_DIR}/auth.sock",
        "gost_auth_socket": f"{EGRESS_RUNTIME_DIR}/gost-auth.sock",
        "proxy_stats_socket": f"{EGRESS_RUNTIME_DIR}/proxy-stats.sock",
        "control_socket": f"{EGRESS_RUNTIME_DIR}/proxy/control.sock",
        "stats_auth_file": f"{EGRESS_RUNTIME_DIR}/stats-auth.json",
    }


def _egress_ports(dep: dict[str, Any]) -> dict[str, Any]:
    ports = dep.get("ports", {})
    first, last = ports.get("socks_udp_range", "21100-21199").split("-")
    return {
        "socks_port": ports.get("socks_tcp", 21080),
        "relay_port_min": int(first),
        "relay_port_max": int(last),
        "blocked_ports": list(dep.get("egress", {}).get("blocked_ports", [25, 465, 587])),
    }


def egress_proxy_config(
    dep: dict[str, Any], *, egress_gid: int = DEFAULT_EGRESS_GID,
    overlay_ipv4: str = ADOPTED_OVERLAY_PLACEHOLDER,
) -> dict[str, Any]:
    """Match the strict ProxyConfig. Only ctl can read control credentials."""
    return {
        "identity": {"proxy_uid": 10002, "proxy_gid": 10002, "ctl_uid": 10003, "egress_gid": egress_gid},
        "paths": {
            **_egress_paths(),
            "proxy_dir": f"{EGRESS_RUNTIME_DIR}/proxy",
            "hy2_cert_file": f"{EGRESS_TLS_DIR}/hy2/cert.pem",
            "hy2_key_file": f"{EGRESS_TLS_DIR}/hy2/key.pem",
        },
        "binaries": {"hy2": "/usr/local/libexec/ownmesh/hysteria", "gost": "/usr/local/libexec/ownmesh/gost"},
        "listeners": {
            "overlay_ip": overlay_ipv4,
            "hy2_listen": f"0.0.0.0:{dep.get('ports', {}).get('hy2_udp', 443)}",
            **_egress_ports(dep),
        },
        "stats": {"hy2_stats_bind": HY2_STATS_LISTEN, "gost_stats_bind": GOST_STATS_LISTEN},
    }


def egress_ctl_config(
    dep: dict[str, Any], *, profile: str = "single-host", egress_gid: int = DEFAULT_EGRESS_GID,
    node_id: str = NODE_ID_PLACEHOLDER, overlay_ipv4: str = ADOPTED_OVERLAY_PLACEHOLDER,
    overlay_ipv6: str | None = None,
) -> dict[str, Any]:
    """Render CtlConfig with the Headscale identity of the infrastructure node."""
    inst = dep.get("instance", {})
    domain = inst.get("domain", "example.test")
    internal_host = inst.get("internal_host", f"internal.{domain}")
    control = dep.get("control", {})
    ports = dep.get("ports", {})
    overlay = dep.get("overlay", {})
    traffic = dep.get("traffic", {})
    single = profile == "single-host"
    origin = "http://127.0.0.1:8002" if single else control.get("internal_url", f"https://{internal_host}")
    if "egress_auth_url" in control:
        origin = control["egress_auth_url"].removesuffix("/internal/v1/egress/auth")
    return {
        "identity": {
            "proxy_uid": 10002, "proxy_gid": 10002, "ctl_uid": 10003,
            "ctl_gid": 10003, "egress_gid": egress_gid,
        },
        "paths": {**_egress_paths(), "tls_dir": EGRESS_TLS_DIR, "state_dir": EGRESS_STATE_DIR},
        "secrets": {
            "service_token_file": "/run/secrets/egress/egress.service_token",
            "metrics_token_file": "/run/secrets/egress/egress.metrics_token",
            "join_token_file": "/run/secrets/egress/join.token",
        },
        "control": {"base_url": origin, "auth_timeout_ms": 1000},
        "egress": {
            "node_id": node_id,
            "profile": "single-host" if single else "split",
            "transport": "both",
            "overlay_ipv4": overlay_ipv4,
            **({"overlay_ipv6": overlay_ipv6} if overlay_ipv6 is not None else {}),
            "overlay_prefixes": [overlay.get("ipv4_cidr", "100.64.0.0/16"), overlay.get("ipv6_cidr", "fd7a:115c:a1e0::/48")],
            "metrics_port": ports.get("egress_metrics", 9100),
            "hy2_public_port": ports.get("hy2_udp", 443),
            **_egress_ports(dep),
        },
        "tls": {"drain_wait_s": parse_duration(dep.get("profiles", {}).get("refresh_interval", "1h"))},
        "stats": {
            "hy2_poll_url": f"http://{HY2_STATS_LISTEN}/traffic",
            "gost_poll_url": f"http://{GOST_STATS_LISTEN}/metrics",
            "sample_interval_ms": traffic.get("sample_seconds", 2) * 1000,
            "stale_after_s": parse_duration(traffic.get("collector_stale_after", "8s")),
        },
    }


def firewall_matrix(dep: dict[str, Any]) -> dict[str, Any]:
    inst = dep.get("instance", {})
    domain = inst.get("domain", "example.test")
    internal_host = inst.get("internal_host", f"internal.{domain}")
    overlay = dep.get("overlay", {})
    egress = dep.get("egress", {})
    v4 = overlay.get("ipv4_cidr", "100.64.0.0/16")
    v6 = overlay.get("ipv6_cidr", "fd7a:115c:a1e0::/48")
    return {
        "schema": 1,
        "generated_by": "meshctl config render",
        "note": "Planning matrix for host firewall/cgroup-v2 rules keyed to real UIDs. Enforcement is installed at bootstrap/upgrade on Linux; meshctl does not claim the rules are installed by rendering.",
        "uid_matrix": {
            "egress-proxy": {
                "uid": 10002,
                "gid": 10002,
                "supplementary_groups": ["ownmesh-egress"],
                "inbound": [
                    {"bind": "0.0.0.0", "port": dep.get("ports", {}).get("hy2_udp", 443), "proto": "udp", "scope": "public-wildcard", "purpose": "Hysteria 2"},
                    {"bind": "adopted-overlay", "port": dep.get("ports", {}).get("socks_tcp", 21080), "proto": "tcp", "scope": "overlay-only", "purpose": "GOST SOCKS5"},
                    {"bind": "adopted-overlay", "port_range": dep.get("ports", {}).get("socks_udp_range", "21100-21199"), "proto": "udp", "scope": "overlay-only", "purpose": "SOCKS5 UDP relay"},
                    {"bind": "127.0.0.1", "port": 21090, "proto": "tcp", "scope": "loopback-only", "purpose": "HY2 trafficStats API (secret auth)"},
                    {"bind": "127.0.0.1", "port": 21091, "proto": "tcp", "scope": "loopback-only", "purpose": "GOST API/metrics (secret auth)"},
                    {"bind": "unix", "path": f"{EGRESS_RUNTIME_DIR}/proxy/control.sock", "directory_owner": "10002:ownmesh-egress", "directory_mode": "0750", "socket_mode": "0660", "purpose": "TLS reload control (peer UID 10003)"},
                ],
                "outbound_allow": ["public Internet only (plus established replies to its own listeners; local UDS is not IP)"],
                "outbound_deny": ["127.0.0.0/8", "::1/128", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "fe80::/10", v4, v6, "fc00::/7", "224.0.0.0/4", "ff00::/8", "169.254.169.254/32", "fd00:ec2::254/128", "blocked_ports 25/465/587"],
                "tokens": "none; only its own stats secret",
            },
            "egress-ctl": {
                "uid": 10003,
                "gid": 10003,
                "supplementary_groups": ["ownmesh-egress"],
                "inbound": [
                    {"bind": "adopted-overlay", "port": dep.get("ports", {}).get("egress_metrics", 9100), "proto": "tcp", "scope": "overlay-only", "purpose": "HTTPS metrics/health (P-256 SPKI pin, metrics token)"},
                    {"bind": "unix", "path": f"{EGRESS_RUNTIME_DIR}/auth.sock", "owner": "10003:ownmesh-egress", "dir_mode": "0750", "socket_mode": "0660", "accepted_peer_uid": 10002, "purpose": "proxy auth provider"},
                    {"bind": "unix", "path": f"{EGRESS_RUNTIME_DIR}/gost-auth.sock", "owner": "10003:ownmesh-egress", "dir_mode": "0750", "socket_mode": "0660", "accepted_peer_uid": 10002, "purpose": "GOST auth provider"},
                    {"bind": "unix", "path": f"{EGRESS_RUNTIME_DIR}/proxy-stats.sock", "owner": "10003:ownmesh-egress", "dir_mode": "0750", "socket_mode": "0660", "accepted_peer_uid": 10002, "optional": True, "purpose": "optional proxy stats provider"},
                ],
                "outbound_allow": [
                    {"destination": "127.0.0.1/32 (or ::1/128)", "port": 8002, "proto": "tcp", "scope": "single-host egress-auth only"},
                    {"destination": internal_host, "resolved": "adopted overlay address", "port": 443, "proto": "tcp", "scope": "split egress-auth/register/TLS via Caddy internal vhost"},
                    {"destination": DNS_RESOLVER_PLACEHOLDER, "port": 53, "proto": "udp/tcp", "scope": "configured resolver only"},
                    {"destination": HY2_STATS_LISTEN, "port": 21090, "proto": "tcp", "scope": "local HY2 stats API"},
                    {"destination": GOST_STATS_LISTEN, "port": 21091, "proto": "tcp", "scope": "local GOST stats API"},
                    {"destination": "local UDS", "scope": "auth.sock, gost-auth.sock, proxy-stats.sock, proxy/control.sock"},
                ],
                "outbound_deny": ["all other loopback/private/link-local/CGNAT/overlay/metadata/multicast destinations"],
                "tokens": ["egress.service_token", "egress.metrics_token", "proxy stats secret"],
            },
        },
        "overlay_cidrs": [v4, v6],
        "blocked_ports": list(egress.get("blocked_ports", [25, 465, 587])),
    }


def render_firewall_nft(dep: dict[str, Any]) -> str:
    matrix = firewall_matrix(dep)
    internal_host = dep.get("instance", {}).get("internal_host", "internal.example.test")
    v4 = matrix["overlay_cidrs"][0]
    v6 = matrix["overlay_cidrs"][1]
    hy2_port = dep.get("ports", {}).get("hy2_udp", 443)
    blocked = ", ".join(str(p) for p in matrix["blocked_ports"])
    return f"""#!/usr/sbin/nft -f
# OwnMesh egress host firewall plan — rendered by meshctl config render (M0.5 skeleton).
# UNVERIFIED: load only on a Linux host after review and after substituting the placeholders:
#   {DNS_RESOLVER_PLACEHOLDER}  -> configured DNS resolver IP for the egress node
#   {INTERNAL_OVERLAY_IP_PLACEHOLDER} -> adopted overlay address of {internal_host}
# Rules are keyed to real service UIDs (egress-proxy 10002, egress-ctl 10003) and applied on
# the host. Established/related replies are accepted so loopback stats scrapes work.
# This file only covers egress-node OUTPUT; host/provider firewalls must also restrict INPUT
# (only HY2 {hy2_port}/udp public; metrics 9100/tcp and SOCKS/relay on adopted overlay; no public admin).
table inet ownmesh_egress {{
  set ownmesh_private_v4 {{
    type ipv4_addr; flags interval
    elements = {{ 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, {v4}, 224.0.0.0/4, 0.0.0.0/8, 169.254.169.254/32 }}
  }}
  set ownmesh_private_v6 {{
    type ipv6_addr; flags interval
    elements = {{ ::1/128, fc00::/7, fe80::/10, {v6}, ff00::/8, fd00:ec2::254/128 }}
  }}

  chain proxy_output {{
    type filter hook output priority 0; policy accept;
    meta skuid 10002 ct state established,related accept
    meta skuid 10002 ip daddr @ownmesh_private_v4 drop
    meta skuid 10002 ip6 daddr @ownmesh_private_v6 drop
    meta skuid 10002 tcp dport {{ {blocked} }} drop
    # Remaining destinations are public Internet only (private/overlay/metadata ranges dropped above).
    meta skuid 10002 accept
  }}

  chain ctl_output {{
    type filter hook output priority 0; policy accept;
    meta skuid 10003 ct state established,related accept
    meta skuid 10003 ip daddr 127.0.0.1 tcp dport {{ 8002, 21090, 21091 }} accept
    meta skuid 10003 ip6 daddr ::1 tcp dport {{ 8002 }} accept
    meta skuid 10003 ip daddr {INTERNAL_OVERLAY_IP_PLACEHOLDER} tcp dport 443 accept
    meta skuid 10003 ip daddr {DNS_RESOLVER_PLACEHOLDER} udp dport 53 accept
    meta skuid 10003 ip daddr {DNS_RESOLVER_PLACEHOLDER} tcp dport 53 accept
    meta skuid 10003 drop
  }}
}}
"""


def check_egress_plan(proxy: dict[str, Any], ctl: dict[str, Any], matrix: dict[str, Any]) -> list[Issue]:
    """Verify the shared runtime contract and the host enforcement plan separately."""
    issues: list[Issue] = []
    pid = proxy.get("identity", {})
    cid = ctl.get("identity", {})
    for key, value in (("proxy_uid", 10002), ("proxy_gid", 10002), ("ctl_uid", 10003), ("egress_gid", cid.get("egress_gid"))):
        if pid.get(key) != value or cid.get(key) != value or not value:
            issues.append(error("EGR101", "egress.identity", f"invalid or inconsistent {key}", "check the fixed UIDs and installed egress GID"))
    if cid.get("ctl_gid") != 10003 or "secrets" in proxy:
        issues.append(error("EGR101", "egress.identity", "only ctl (10003:10003) may hold service credentials", "check UID separation"))
    matrix_proxy = matrix.get("uid_matrix", {}).get("egress-proxy", {})
    matrix_ctl = matrix.get("uid_matrix", {}).get("egress-ctl", {})
    listeners = proxy.get("listeners", {})
    egress = ctl.get("egress", {})
    if listeners.get("hy2_listen") != f"0.0.0.0:{egress.get('hy2_public_port')}":
        issues.append(error("EGR102", "listeners.hy2_listen", "HY2 must bind the configured wildcard UDP port", "check ports.hy2_udp"))
    for key in ("socks_port", "relay_port_min", "relay_port_max", "blocked_ports"):
        if listeners.get(key) != egress.get(key):
            issues.append(error("EGR102", f"listeners.{key}", "ctl and proxy settings differ", "render both configs together"))

    if egress.get("relay_port_max", 0) - egress.get("relay_port_min", 0) > 1000:
        issues.append(error("EGR102", "ports.socks_udp_range", "relay port span exceeds the agent limit", "use a maximum difference of 1000"))
    if ctl.get("stats", {}).get("stale_after_s", 0) > 300:
        issues.append(error("EGR104", "traffic.collector_stale_after", "egress agent supports up to 300s", "shorten the stale interval"))
    v4, v6 = egress.get("overlay_ipv4"), egress.get("overlay_ipv6")
    node_id = egress.get("node_id")
    pending = (v4, node_id, v6) == (ADOPTED_OVERLAY_PLACEHOLDER, NODE_ID_PLACEHOLDER, None)
    if not pending:
        try:
            v4_net, v6_net = matrix["overlay_cidrs"]
            ipv4 = ipaddress.IPv4Address(v4)
            network = ipaddress.IPv4Network(v4_net)
            if ipv4 not in network or ipv4 in (network.network_address, network.broadcast_address):
                raise ValueError
            if v6 is not None:
                ipv6 = ipaddress.IPv6Address(v6)
                if "%" in v6 or str(ipv6) != v6 or ipv6 not in ipaddress.IPv6Network(v6_net):
                    raise ValueError
            if not re.fullmatch(r"[1-9][0-9]{0,19}", node_id or "") or int(node_id) >= 2**64:
                raise ValueError
        except (ValueError, TypeError):
            issues.append(error("EGR103", "egress", "invalid or incomplete Headscale identity", "supply --egress-node-id and --adopted-overlay-ipv4 together, with optional --adopted-overlay-ipv6 inside the configured prefixes"))
    if listeners.get("overlay_ip") != v4 or egress.get("metrics_bind", v4) != v4 or egress.get("allow_loopback_metrics_for_tests"):
        issues.append(error("EGR103", "egress", "SOCKS5 and metrics must bind the same adopted address", "check the Headscale node"))
    for proto, bind, path in (("hy2", HY2_STATS_LISTEN, "traffic"), ("gost", GOST_STATS_LISTEN, "metrics")):
        if (proxy.get("stats", {}).get(f"{proto}_stats_bind") != bind
                or ctl.get("stats", {}).get(f"{proto}_poll_url") != f"http://{bind}/{path}"):
            issues.append(error("EGR104", "egress.stats", f"{proto} stats must use loopback {bind}", "align poll URL and local listener"))
    for key, path in _egress_paths().items():
        if proxy.get("paths", {}).get(key) != path or ctl.get("paths", {}).get(key) != path:
            issues.append(error("EGR105" if key == "control_socket" else "EGR107", f"paths.{key}", "incorrect shared runtime path", f"use {path}"))
    if not any(
        rule.get("path") == _egress_paths()["control_socket"] and rule.get("directory_owner") == "10002:ownmesh-egress"
        and rule.get("directory_mode") == "0750" and rule.get("socket_mode") == "0660"
        for rule in matrix_proxy.get("inbound", [])
    ):
        issues.append(error("EGR105", "egress-proxy.control_socket", "control.sock must use the provider-owned directory", "G4-01"))
    allowed = matrix_ctl.get("outbound_allow", [])
    if sorted(item.get("port") for item in allowed if "port" in item) != [53, 443, 8002, 21090, 21091]:
        issues.append(error("EGR106", "egress-ctl.outbound_allow", "invalid control, stats or DNS ports", "see the egress firewall matrix"))
    expected_url = "http://127.0.0.1:8002" if egress.get("profile") == "single-host" else next(
        (f"https://{rule.get('destination')}" for rule in allowed if rule.get("port") == 443), None
    )
    if ctl.get("control", {}).get("base_url") != expected_url:
        issues.append(error("EGR106", "control.egress_auth_url", "origin is outside this profile's allowlist", "use loopback port 8002 or the split internal host"))
    if matrix_proxy.get("uid") != 10002 or matrix_ctl.get("uid") != 10003:
        issues.append(error("EGR108", "egress/firewall-matrix.json", "firewall matrix must key rules to UIDs 10002 and 10003", "egress UID split"))
    deny_text = " ".join(matrix_proxy.get("outbound_deny", []))
    for needle in ("127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "224.0.0.0/4", "169.254.169.254/32"):
        if needle not in deny_text:
            issues.append(error("EGR109", "egress/firewall-matrix.json", f"egress-proxy deny list is missing {needle}", "default-deny private/loopback/link-local/CGNAT/overlay/metadata/multicast"))
            break
    allow_text = " ".join(str(x) for x in matrix_ctl.get("outbound_allow", []))
    for needle in ("8002", "21090", "21091", "53", "443"):
        if needle not in allow_text:
            issues.append(error("EGR110", "egress/firewall-matrix.json", f"egress-ctl allowlist is missing port {needle}", "ctl allowlist: 8002, 21090, 21091, internal 443, dns 53"))
            break
    return issues


def render_overlay_join_template(dep: dict[str, Any]) -> dict[str, Any]:
    """Non-secret join configuration template. Secret auth keys never live in rendered config."""
    inst = dep.get("instance", {})
    domain = inst.get("domain", "example.test")
    hs_host = inst.get("headscale_host", f"hs.{domain}")
    overlay = dep.get("overlay", {})
    return {
        "schema": 1,
        "phase": "join-template",
        "note": "Rendered per node; one-time auth_key is injected at runtime into a root-only 0400 runtime file, never into rendered non-secret config or logs.",
        "control_url": f"https://{hs_host}",
        "state_directory": "/var/lib/tailscale",
        "magic_dns_suffix": overlay.get("magic_dns_suffix", "mesh.internal"),
        "overlay_cidrs": [overlay.get("ipv4_cidr", "100.64.0.0/16"), overlay.get("ipv6_cidr", "fd7a:115c:a1e0::/48")],
        "auth_key": "${OWNMESH_ONE_TIME_PREAUTH_KEY}",
    }
