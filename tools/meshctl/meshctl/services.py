"""Render Headscale, egress-proxy/egress-ctl, overlay, and firewall plan artifacts."""

from __future__ import annotations

import json
from typing import Any

import yaml

from .caddy import HEADSCALE_PIN
from .util import parse_duration

ADOPTED_OVERLAY_PLACEHOLDER = "${OWNMESH_ADOPTED_OVERLAY_ADDRESS}"
INTERNAL_OVERLAY_IP_PLACEHOLDER = "@OWNMESH_INTERNAL_OVERLAY_IP@"
DNS_RESOLVER_PLACEHOLDER = "@OWNMESH_EGRESS_DNS_RESOLVER@"

HY2_STATS_LISTEN = "127.0.0.1:21090"
GOST_STATS_LISTEN = "127.0.0.1:21091"
EGRESS_RUNTIME_DIR = "/run/ownmesh/egress"
EGRESS_TLS_DIR = "/var/lib/ownmesh/egress-tls"
EGRESS_STATE_DIR = "/var/lib/ownmesh/egress-state"
PROXY_STATS_SECRET_MOUNT = "/run/secrets/egress-proxy-stats.secret"


def render_headscale_config(dep: dict[str, Any]) -> dict[str, Any]:
    inst = dep.get("instance", {})
    domain = inst.get("domain", "example.test")
    hs_host = inst.get("headscale_host", f"hs.{domain}")
    overlay = dep.get("overlay", {})
    ports = dep.get("ports", {})
    features = dep.get("features", {})
    stun_port = ports.get("stun_udp", 3478)
    derp_enabled = bool(features.get("embedded_derp", True)) and stun_port != 0 or bool(features.get("embedded_derp", True))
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
        "unix_socket": "/var/run/headscale/headscale.sock",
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


def egress_proxy_config(dep: dict[str, Any]) -> dict[str, Any]:
    inst = dep.get("instance", {})
    domain = inst.get("domain", "example.test")
    egress_host = inst.get("egress_host", f"egress.{domain}")
    ports = dep.get("ports", {})
    egress = dep.get("egress", {})
    traffic = dep.get("traffic", {})
    return {
        "service": {
            "name": "egress-proxy",
            "uid": 10002,
            "gid": 10002,
            "supplementary_groups": ["ownmesh-egress"],
            "rootfs": "read-only",
            "tokens": "none",
        },
        "hy2": {
            "listen": f"0.0.0.0:{ports.get('hy2_udp', 443)}",
            "transport": "udp",
            "sni": egress_host,
            "cert_path": f"{EGRESS_TLS_DIR}/hy2/egress-tls.crt",
            "key_path": f"{EGRESS_TLS_DIR}/hy2/egress-tls.key",
            "auth_socket": f"{EGRESS_RUNTIME_DIR}/auth.sock",
            "stats_listen": HY2_STATS_LISTEN,
            "stats_secret_file": PROXY_STATS_SECRET_MOUNT,
        },
        "socks5": {
            "listen": f"{ADOPTED_OVERLAY_PLACEHOLDER}:{ports.get('socks_tcp', 21080)}",
            "udp_relay_range": ports.get("socks_udp_range", "21100-21199"),
            "auth_socket": f"{EGRESS_RUNTIME_DIR}/gost-auth.sock",
            "stats_listen": GOST_STATS_LISTEN,
            "stats_secret_file": PROXY_STATS_SECRET_MOUNT,
        },
        "control_socket": {
            "path": f"{EGRESS_RUNTIME_DIR}/proxy/control.sock",
            "provider": "egress-proxy",
            "provider_uid": 10002,
            "provider_gid": "ownmesh-egress",
            "mode": "0660",
            "accepted_peer_uid": 10003,
            "directory": f"{EGRESS_RUNTIME_DIR}/proxy",
            "directory_mode": "0750",
            "directory_owner": "10002:ownmesh-egress",
        },
        "policy": {
            "allow_private_targets": bool(egress.get("allow_private_targets", False)),
            "blocked_ports": list(egress.get("blocked_ports", [25, 465, 587])),
            "outbound": "public-internet-only; loopback/private/link-local/CGNAT/overlay/multicast/metadata denied for UID 10002",
            "loopback_outbound": "denied",
        },
        "traffic": {
            "sample_seconds": traffic.get("sample_seconds", 2),
            "quota_bytes": traffic.get("quota_bytes", 0),
            "quota_cycle_day": traffic.get("quota_cycle_day", 4),
            "quota_interface": traffic.get("quota_interface", "auto"),
            "timezone": inst.get("timezone", "UTC"),
        },
        "firewall_plan": "/etc/ownmesh/egress/firewall-matrix.json",
    }


def egress_ctl_config(dep: dict[str, Any]) -> dict[str, Any]:
    inst = dep.get("instance", {})
    domain = inst.get("domain", "example.test")
    internal_host = inst.get("internal_host", f"internal.{domain}")
    control = dep.get("control", {})
    ports = dep.get("ports", {})
    egress = dep.get("egress", {})
    traffic = dep.get("traffic", {})
    traffic_ret = traffic.get("retention", {})
    control_url = control.get("egress_auth_url", "http://127.0.0.1:8002/internal/v1/egress/auth")
    return {
        "service": {
            "name": "egress-ctl",
            "uid": 10003,
            "gid": 10003,
            "supplementary_groups": ["ownmesh-egress"],
            "rootfs": "read-only",
        },
        "runtime": {
            "dir": EGRESS_RUNTIME_DIR,
            "dir_mode": "0750",
            "dir_owner": "10003:ownmesh-egress",
            "auth_socket": f"{EGRESS_RUNTIME_DIR}/auth.sock",
            "gost_auth_socket": f"{EGRESS_RUNTIME_DIR}/gost-auth.sock",
            "proxy_stats_socket": f"{EGRESS_RUNTIME_DIR}/proxy-stats.sock",
            "proxy_stats_optional": True,
            "socket_mode": "0660",
            "accepted_proxy_peer_uid": 10002,
            "proxy_control_socket": f"{EGRESS_RUNTIME_DIR}/proxy/control.sock",
            "proxy_control_peer_uid": 10002,
            "stats_secret_file": PROXY_STATS_SECRET_MOUNT,
        },
        "auth": {
            "control_url": control_url,
            "service_token_file": "/run/secrets/egress.service_token",
            "metrics_token_file": "/run/secrets/egress.metrics_token",
            "timeout_s": 1.0,
            "fail_closed": True,
            "cache_positive_authorizations": False,
        },
        "stats": {
            "hy2_stats_url": f"http://{HY2_STATS_LISTEN}",
            "gost_stats_url": f"http://{GOST_STATS_LISTEN}",
            "secret_file": PROXY_STATS_SECRET_MOUNT,
        },
        "metrics": {
            "listen": f"{ADOPTED_OVERLAY_PLACEHOLDER}:{ports.get('egress_metrics', 9100)}",
            "tls": {
                "cert_path": f"{EGRESS_TLS_DIR}/metrics/egress-tls.crt",
                "key_path": f"{EGRESS_TLS_DIR}/metrics/egress-tls.key",
            },
            "tls_mode": egress.get("tls_mode", "pinned-self-signed"),
            "require_pinned_spki": True,
        },
        "tls_dir": {
            "root": EGRESS_TLS_DIR,
            "mode": "0750",
            "owner": "10003:ownmesh-egress",
            "hy2_subdir": {"mode": "0750", "cert_mode": "0644", "key_mode": "0440", "key_group": "ownmesh-egress"},
            "metrics_subdir": {"mode": "0700", "owner": "10003:10003", "cert_mode": "0644", "key_mode": "0400"},
            "writer": "egress-ctl only",
        },
        "registration": {
            "endpoint": "/internal/v1/egress/register",
            "tls_pin_endpoint": "/internal/v1/egress/tls",
            "split_internal_origin": f"https://{internal_host}",
            "join_token_file": "/var/lib/ownmesh/egress-state/join.token",
        },
        "traffic": {
            "sample_seconds": traffic.get("sample_seconds", 2),
            "quota_bytes": traffic.get("quota_bytes", 0),
            "quota_cycle_day": traffic.get("quota_cycle_day", 4),
            "quota_interface": traffic.get("quota_interface", "auto"),
            "collector_stale_after_s": parse_duration(traffic.get("collector_stale_after", "8s")),
            "retention_raw_s": parse_duration(traffic_ret.get("raw", "15m")),
            "retention_minute_s": parse_duration(traffic_ret.get("minute", "25h")),
            "retention_hour_s": parse_duration(traffic_ret.get("hour", "31d")),
        },
        "outbound_allowlist": {
            "loopback_tcp": [8002, 21090, 21091],
            "overlay_internal_tcp": [443],
            "dns_udp_tcp": [53],
            "denied": [
                "loopback (other ports and all new connections except the allowlist)",
                "RFC1918 private",
                "link-local",
                "CGNAT/overlay (except internal.<domain>:443)",
                "metadata 169.254.169.254 / fd00:ec2::254",
                "multicast",
                "public inbound",
            ],
        },
    }


def render_egress_configs(dep: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    return egress_proxy_config(dep), egress_ctl_config(dep)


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


def check_egress_plan(proxy: dict[str, Any], ctl: dict[str, Any], matrix: dict[str, Any]) -> list[Any]:
    """Self-check rendered egress configs/firewall plan (UID split, listeners, stats allowlist)."""
    from .config import error

    issues: list[Any] = []
    if proxy.get("service", {}).get("uid") != 10002 or proxy.get("service", {}).get("gid") != 10002:
        issues.append(error("EGR101", "egress-proxy.service", "egress-proxy must run as 10002:10002", "fixed identity matrix"))
    if proxy.get("service", {}).get("tokens") != "none":
        issues.append(error("EGR101", "egress-proxy.service", "egress-proxy must not hold control/service/metrics tokens", "only egress-ctl holds tokens"))
    if ctl.get("service", {}).get("uid") != 10003 or ctl.get("service", {}).get("gid") != 10003:
        issues.append(error("EGR101", "egress-ctl.service", "egress-ctl must run as 10003:10003", "fixed identity matrix"))
    hy2 = proxy.get("hy2", {})
    if hy2.get("transport") != "udp" or not str(hy2.get("listen", "")).startswith("0.0.0.0:"):
        issues.append(error("EGR102", "egress-proxy.hy2", "HY2 must bind the configured public wildcard UDP address (0.0.0.0:<port>)", "public clients connect to HY2 independently of the overlay identity"))
    for path, label in (("socks5", "egress-proxy.socks5"),):
        listen = str(proxy.get(path, {}).get("listen", ""))
        if not listen.startswith(f"{ADOPTED_OVERLAY_PLACEHOLDER}:"):
            issues.append(error("EGR103", label, "SOCKS5 must bind the adopted overlay address only (never public/0.0.0.0)", "runtime substitutes the Headscale-adopted address"))
    if not str(ctl.get("metrics", {}).get("listen", "")).startswith(f"{ADOPTED_OVERLAY_PLACEHOLDER}:"):
        issues.append(error("EGR103", "egress-ctl.metrics", "metrics/health must bind the adopted overlay address only", "runtime substitutes the Headscale-adopted address"))
    if proxy.get("hy2", {}).get("stats_listen") != HY2_STATS_LISTEN:
        issues.append(error("EGR104", "egress-proxy.hy2.stats_listen", f"HY2 trafficStats must bind loopback {HY2_STATS_LISTEN}", "loopback-only stats API"))
    if proxy.get("socks5", {}).get("stats_listen") != GOST_STATS_LISTEN:
        issues.append(error("EGR104", "egress-proxy.socks5.stats_listen", f"GOST API/metrics must bind loopback {GOST_STATS_LISTEN}", "loopback-only stats API"))
    cs = proxy.get("control_socket", {})
    if cs.get("path") != f"{EGRESS_RUNTIME_DIR}/proxy/control.sock" or cs.get("accepted_peer_uid") != 10003:
        issues.append(error("EGR105", "egress-proxy.control_socket", "control.sock must live in the provider-owned proxy subdir and accept only peer UID 10003", "G4-01"))
    if cs.get("directory_owner") != "10002:ownmesh-egress" or cs.get("directory_mode") != "0750" or cs.get("mode") != "0660":
        issues.append(error("EGR105", "egress-proxy.control_socket", "control.sock directory/mode must be 0750 10002:ownmesh-egress / socket 0660", "G4-01"))
    allow = ctl.get("outbound_allowlist", {})
    if allow.get("loopback_tcp") != [8002, 21090, 21091]:
        issues.append(error("EGR106", "egress-ctl.outbound_allowlist", "ctl loopback allowlist must be exactly [8002, 21090, 21091]", "egress-auth 8002 + local HY2/GOST stats APIs"))
    if allow.get("overlay_internal_tcp") != [443] or allow.get("dns_udp_tcp") != [53]:
        issues.append(error("EGR106", "egress-ctl.outbound_allowlist", "ctl overlay/DNS allowlist must be exactly internal tcp/443 and dns 53", "narrow allowlist"))
    if ctl.get("runtime", {}).get("gost_auth_socket") != f"{EGRESS_RUNTIME_DIR}/gost-auth.sock" or ctl.get("runtime", {}).get("auth_socket") != f"{EGRESS_RUNTIME_DIR}/auth.sock":
        issues.append(error("EGR107", "egress-ctl.runtime", "ctl must provide auth.sock and gost-auth.sock in /run/ownmesh/egress", "sockets 0660, peer UID 10002"))
    matrix_proxy = matrix.get("uid_matrix", {}).get("egress-proxy", {})
    matrix_ctl = matrix.get("uid_matrix", {}).get("egress-ctl", {})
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
