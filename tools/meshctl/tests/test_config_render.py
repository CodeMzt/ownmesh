"""Rendering tests: control.toml, Caddy JSON, Headscale, egress, firewall plan, .env/lock, deploy sync."""

from __future__ import annotations

import copy
import json
import re
import tomllib
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from meshctl.caddy import (
    ADMIN_SPA_ROUTES,
    ADMIN_WEB_ROOT,
    HEADSCALE_ALLOWLIST,
    check_caddy_config,
    headscale_allowlist_document,
    render_caddy,
)
from meshctl.cli import app
from meshctl.compose_render import compose_files
from meshctl.config import build_control_config, validate_control_data, validate_deployment_data
from meshctl.render import render_all
from meshctl.util import sha256_hex

runner = CliRunner()


@pytest.fixture(scope="module")
def rendered(example_dep):
    return render_all(example_dep, profile="single-host")


def _all_files_text(result) -> str:
    return "\n".join(result.files.values())


def test_control_toml_mapping_and_schema(rendered, example_dep):
    raw = rendered.files["control.toml"]
    control = tomllib.loads(raw)
    assert validate_control_data(control) == []
    assert control == build_control_config(example_dep)
    server = control["server"]
    assert server["public_origin"] == "https://admin.example.test"
    assert server["portal_origin"] == "https://mesh.example.test"
    assert server["internal_origin"] == "https://internal.example.test"
    assert server["headscale_url"] == "https://hs.example.test"
    assert len({server[k] for k in ("public_origin", "portal_origin", "internal_origin", "headscale_url")}) == 4
    assert server["socket_path"] == "/run/ownmesh/control/app.sock"
    assert server["egress_auth_bind"] == "127.0.0.1:8002"
    assert server["ops_bind"] == "127.0.0.1:8003"
    assert control["mesh"]["cidrs"] == ["100.64.0.0/16", "fd7a:115c:a1e0::/48"]
    assert control["egress"]["enabled"] is True
    # pending egress: never invent a metrics URL or pin at render time
    assert control["egress"]["metrics_url"] == ""
    assert control["egress"]["spki_sha256"] == ""
    assert control["egress"]["stale_after_s"] == 8
    assert control["traffic"]["collector_interval_s"] == 2
    assert control["traffic"]["retention_raw_s"] == 900
    assert control["traffic"]["retention_minute_s"] == 90000
    assert control["traffic"]["retention_hour_s"] == 2678400
    assert control["retention"]["audit_days"] == 180
    assert control["subscription"]["templates_dir"] == "/etc/ownmesh/profiles"
    assert control["subscription"]["refresh_interval_s"] == 3600
    assert control["secrets"] == {"dir": "/run/secrets", "state_dir": "/var/lib/ownmesh/secrets"}
    assert control["db"]["path"] == "/var/lib/ownmesh/control.db"
    assert control["development"]["insecure_http"] is False


def test_removed_control_keys_absent(rendered):
    control = tomllib.loads(rendered.files["control.toml"])
    for removed in ("bind", "port", "internal_bind", "internal_port", "behind_proxy", "trusted_proxies"):
        assert removed not in control["server"]
    for removed in ("address_index_min", "address_index_max"):
        assert removed not in control["mesh"]
    assert "backup_schedule_s" not in control["db"]
    assert "backup_freeze_timeout_s" not in control["db"]
    assert "phase" not in control["egress"]


def test_egress_host_defaults_to_egress_domain(dep_copy):
    dep = dep_copy
    dep["instance"].pop("egress_host", None)
    control = build_control_config(dep)
    assert control["egress"]["hy2_host"] == f"egress.{dep['instance']['domain']}"


def test_control_mapping_reflects_custom_deployment(dep_copy):
    dep = dep_copy
    dep["instance"]["admin_host"] = "console.example.test"
    dep["ports"]["egress_metrics"] = 9200
    dep["traffic"]["sample_seconds"] = 3
    dep["traffic"]["collector_stale_after"] = "10s"
    dep["traffic"]["retention"] = {"raw": "30m", "minute": "2d", "hour": "60d"}
    dep["profiles"]["refresh_interval"] = "30m"
    dep["control"]["audit_retention_days"] = 90
    dep["features"]["egress"] = False
    res = render_all(dep, http_gid=21101, egress_gid=21102)
    assert not [i for i in res.issues if i.severity == "error"]
    control = tomllib.loads(res.files["control.toml"])
    assert control["server"]["public_origin"] == "https://console.example.test"
    assert control["egress"]["enabled"] is False
    assert control["traffic"]["collector_interval_s"] == 3
    assert control["egress"]["stale_after_s"] == 10
    assert control["traffic"]["retention_raw_s"] == 1800
    assert control["traffic"]["retention_minute_s"] == 172800
    assert control["traffic"]["retention_hour_s"] == 5184000
    assert control["subscription"]["refresh_interval_s"] == 1800
    assert control["retention"]["audit_days"] == 90


def test_caddy_admin_off_protocols_and_no_udp(rendered, example_dep):
    cfg = json.loads(rendered.files["caddy/caddy.json"])
    assert cfg["admin"] == {"disabled": True}
    servers = cfg["apps"]["http"]["servers"]
    assert set(servers) == {"http", "https"}
    assert servers["http"]["listen"] == [":80"]
    assert servers["https"]["listen"] == [":443"]
    for name, server in servers.items():
        assert server["protocols"] == ["h1", "h2"], name
        for listen in server["listen"]:
            assert "udp" not in listen
            assert "2019" not in listen
    blob = json.dumps(cfg)
    for forbidden in ("2019", "h3", "http3", "quic", "50443", ":8003", "8002"):
        assert forbidden not in blob, forbidden
    assert check_caddy_config(cfg, example_dep) == []


def test_caddy_public_portal_exact_allowlist(rendered, example_dep):
    cfg = json.loads(rendered.files["caddy/caddy.json"])
    routes = cfg["apps"]["http"]["servers"]["https"]["routes"]
    portal_routes = [r for r in routes if r.get("match") == [{"host": ["mesh.example.test"]}]]
    assert portal_routes, "portal fallback route missing"
    # collect every path/method matcher route that targets the portal host
    portal_only = []
    for r in routes:
        for m in r.get("match", []):
            if m.get("host") == ["mesh.example.test"] and "method" in m:
                assert len(r["match"]) == 1
                portal_only.append(r)
    assert len(portal_only) == 3
    allowed_paths = []
    methods = {}
    regexes = []
    for r in portal_only:
        handlers = r["handle"]
        assert handlers[0]["handler"] == "reverse_proxy"
        assert handlers[0]["upstreams"] == [{"dial": "unix//run/ownmesh/control/app.sock"}]
        matches = {k: v for m in r["match"] for k, v in m.items()}
        assert matches["host"] == ["mesh.example.test"]
        methods[json.dumps(matches.get("method"))] = matches.get("method")
        if "path" in matches:
            allowed_paths.extend(matches["path"])
        if "path_regexp" in matches:
            regexes.append(matches["path_regexp"]["pattern"])
    assert sorted(allowed_paths) == sorted(["/sub/*", "/usage/*", "/api/v1/well-known/mesh"])
    methods_flat = [m for ms in methods.values() if ms for m in ms]
    assert "GET" in methods_flat
    assert regexes == [r"^/api/v1/bootstrap/[0-9a-f]{32}$"]
    # bootstrap regex must be GET-only
    boot = [r for r in portal_only if any("path_regexp" in m for m in r["match"])][0]
    boot_methods = [m["method"] for m in boot["match"] if "method" in m][0]
    assert boot_methods == ["GET"]
    # fallback for the portal host is 404 (everything else, incl. / and other /api/*)
    fallback = portal_routes[0]["handle"][0]
    assert fallback["handler"] == "static_response" and fallback["status_code"] == 404
    # unknown hosts fall through to a final 404
    last = routes[-1]
    assert last["handle"][0]["status_code"] == 404
    # regex must reject malformed bootstrap paths: uppercase, extra segments, short ids
    rx = re.compile(regexes[0])
    assert rx.match("/api/v1/bootstrap/" + "a" * 32)
    for bad in ("/api/v1/bootstrap/" + "A" * 32, "/api/v1/bootstrap/" + "a" * 31, "/api/v1/bootstrap/" + "a" * 32 + "/x", "/api/v1/bootstrap/" + "g" * 32, "/api/v1/bootstrap/" + "a" * 33, "/api/v1/bootstrap/" + "a" * 32 + "?x=1"):
        assert not rx.fullmatch(bad), bad


def test_caddy_headscale_allowlist_only(rendered, example_dep):
    cfg = json.loads(rendered.files["caddy/caddy.json"])
    routes = cfg["apps"]["http"]["servers"]["https"]["routes"]
    hs_routes = []
    for r in routes:
        for m in r.get("match", []):
            if m.get("host") == ["hs.example.test"]:
                hs_routes.append(r)
    allow_routes = [r for r in hs_routes if "path" in r["match"][0]]
    assert len(allow_routes) == len(HEADSCALE_ALLOWLIST)
    seen = []
    for r in allow_routes:
        matches = {k: v for m in r["match"] for k, v in m.items()}
        assert matches["method"]
        assert r["handle"][0]["handler"] == "reverse_proxy"
        assert r["handle"][0]["upstreams"] == [{"dial": "127.0.0.1:8080"}]
        seen.append((matches["path"][0], tuple(matches["method"])))
    assert ("/ts2021", ("GET", "POST")) in seen
    assert ("/derp", ("GET", "POST", "HEAD")) in seen
    assert ("/key", ("GET",)) in seen
    blob = json.dumps(hs_routes)
    for forbidden in ("/api/v1", "HeadscaleService", "50443", "/swagger", "/metrics", "/debug", "/admin", "/register"):
        assert forbidden not in blob, forbidden
    # fallback 404 for every other hs path
    fallback = [r for r in hs_routes if r["match"] == [{"host": ["hs.example.test"]}]][0]
    assert fallback["handle"][0]["status_code"] == 404
    doc = headscale_allowlist_document()
    assert doc["headscale_version"] == "0.27.0"
    assert any("HeadscaleService" in p for p in doc["never_proxied"])


def test_caddy_overlay_vhosts_source_restricted(rendered, example_dep):
    cfg = json.loads(rendered.files["caddy/caddy.json"])
    routes = cfg["apps"]["http"]["servers"]["https"]["routes"]
    cidrs = ["100.64.0.0/16", "fd7a:115c:a1e0::/48"]
    def route_index_with(host: str, *, overlay: bool) -> int:
        for i, r in enumerate(routes):
            ms = r.get("match", [])
            has_host = any(m.get("host") == [host] for m in ms)
            has_overlay = any(m.get("remote_ip", {}).get("ranges") == cidrs for m in ms)
            if overlay and has_host and has_overlay:
                return i
            if not overlay and any(m.get("host") == ["admin.example.test", "internal.example.test"] for m in ms):
                return i
        raise AssertionError(f"route not found for {host} overlay={overlay}")

    admin_idx = route_index_with("admin.example.test", overlay=True)
    internal_idx = route_index_with("internal.example.test", overlay=True)
    deny_idx = route_index_with("admin.example.test", overlay=False)
    assert deny_idx < admin_idx and deny_idx < internal_idx, "non-overlay deny route must precede overlay routes"
    deny = routes[deny_idx]["handle"][0]
    assert deny["status_code"] == 404
    # admin vhost: bootstrap/well-known/internal explicitly 404, /api/v1/* to app.sock
    # (SSE unbuffered), / redirects to /overview, static assets & known SPA routes only,
    # and everything else falls through to 404.
    admin_sub = routes[admin_idx]["handle"][0]["routes"]
    assert any("api/v1/bootstrap" in json.dumps(r) and "404" in json.dumps(r) for r in admin_sub)
    assert any("/internal/*" in json.dumps(r) and "404" in json.dumps(r) for r in admin_sub)
    deny_block = admin_sub[0]
    assert deny_block["handle"][0]["status_code"] == 404
    assert {"/api/v1/bootstrap", "/api/v1/bootstrap/*", "/api/v1/well-known/mesh", "/internal", "/internal/*"} == set(
        deny_block["match"][0]["path"]
    )
    api_route = next(r for r in admin_sub if r.get("match", [{}])[0].get("path") == ["/api/v1", "/api/v1/*"])
    assert api_route["handle"][0]["upstreams"] == [{"dial": "unix//run/ownmesh/control/app.sock"}]
    assert api_route["handle"][0]["flush_interval"] == -1
    root_route = next(r for r in admin_sub if r.get("match", [{}])[0].get("path") == ["/"])
    assert root_route["match"][0]["method"] == ["GET", "HEAD"]
    assert root_route["handle"][0]["status_code"] == 302
    assert root_route["handle"][0]["headers"]["Location"] == ["/overview"]
    assert root_route["handle"][0]["headers"]["Cache-Control"] == ["no-store"]
    static_route = next(r for r in admin_sub if r.get("match", [{}])[0].get("path") == ["/assets/*", "/brand/*"])
    assert static_route["match"][0]["method"] == ["GET", "HEAD"]
    assert static_route["match"][0]["file"] == {"root": ADMIN_WEB_ROOT}
    assert static_route["handle"][0] == {"handler": "file_server", "root": ADMIN_WEB_ROOT, "index_names": []}
    spa_route = next(r for r in admin_sub if "/devices" in r.get("match", [{}])[0].get("path", []))
    assert spa_route["match"][0]["method"] == ["GET", "HEAD"]
    expected_spa = [p for route in ADMIN_SPA_ROUTES for p in (route, f"{route}/")]
    assert spa_route["match"][0]["path"] == expected_spa
    spa_handlers = spa_route["handle"][0]["routes"]
    assert spa_handlers[0]["handle"][0]["response"]["set"]["Cache-Control"] == ["no-store"]
    assert spa_handlers[1]["handle"][0] == {"handler": "rewrite", "uri": "/index.html"}
    assert spa_handlers[2]["handle"][0] == {"handler": "file_server", "root": ADMIN_WEB_ROOT, "index_names": []}
    assert admin_sub[-1]["handle"][0]["status_code"] == 404
    # SPA route list must stay aligned with apps/web/src/app/router.tsx routeLoaders().
    router_src = (Path(__file__).resolve().parents[3] / "apps" / "web" / "src" / "app" / "router.tsx").read_text(encoding="utf-8")
    block = re.search(r"export function routeLoaders\(\)\s*\{\s*return\s*\{(.*?)\};", router_src, re.S)
    assert block, "routeLoaders() not found in apps/web/src/app/router.tsx"
    assert set(ADMIN_SPA_ROUTES) == set(re.findall(r"'(/[^']+)'\s*:", block.group(1)))
    # Public portal, headscale, and internal vhosts must never serve admin web assets or HTML.
    for r in routes:
        hosts = [h for m in r.get("match", []) for h in m.get("host", [])]
        if any(h in hosts for h in ("mesh.example.test", "hs.example.test", "internal.example.test")) and "admin.example.test" not in hosts:
            blob = json.dumps(r)
            assert "file_server" not in blob and ADMIN_WEB_ROOT not in blob and "index.html" not in blob
    # internal vhost: exactly the four internal paths, POST/GET methods, fallback 404
    internal_sub = routes[internal_idx]["handle"][0]["routes"]
    allowed = []
    for r in internal_sub:
        s = json.dumps(r)
        if "reverse_proxy" in s:
            paths = [m["path"] for m in r["match"] if "path" in m][0]
            meths = [m["method"] for m in r["match"] if "method" in m][0]
            allowed.append((paths[0], tuple(meths)))
    assert allowed == [
        ("/internal/v1/egress/auth", ("POST",)),
        ("/internal/v1/egress/register", ("POST",)),
        ("/internal/v1/egress/tls", ("POST",)),
        ("/internal/v1/host-policy", ("GET",)),
    ]
    assert internal_sub[-1]["handle"][0]["status_code"] == 404
    # TLS automation uses wildcard subject only and never exposes overlay-only names publicly
    tls = cfg["apps"]["tls"]["automation"]["policies"][0]
    assert tls["subjects"] == ["*.example.test"]
    assert tls["issuers"][0]["module"] == "acme"
    assert tls["issuers"][0]["challenges"]["dns"]["provider"]["name"] == "rfc2136"


def test_caddy_internal_ca_and_custom_ports(dep_copy):
    dep = dep_copy
    dep["tls"]["provider"] = "internal-ca"
    dep["ports"]["http"] = 8080
    dep["ports"]["https"] = 8443
    cfg = render_caddy(dep)
    assert check_caddy_config(cfg, dep) == []
    servers = cfg["apps"]["http"]["servers"]
    assert servers["http"]["listen"] == [":8080"]
    assert servers["https"]["listen"] == [":8443"]
    policy = cfg["apps"]["tls"]["automation"]["policies"][0]
    assert policy["issuers"] == [{"module": "internal"}]
    assert "mesh.example.test" in policy["subjects"] and "admin.example.test" in policy["subjects"]
    # HY2 UDP port is never part of Caddy listeners even when sharing numeric 443/8443
    assert "udp" not in json.dumps(servers)


def test_check_caddy_config_detects_violations(rendered, example_dep):
    cfg = json.loads(rendered.files["caddy/caddy.json"])
    bad = copy.deepcopy(cfg)
    bad["admin"] = {"listen": "127.0.0.1:2019"}
    assert any(i.code == "CAD001" for i in check_caddy_config(bad, example_dep))
    bad = copy.deepcopy(cfg)
    bad["apps"]["http"]["servers"]["https"]["protocols"] = ["h1", "h2", "h3"]
    assert any(i.code == "CAD003" for i in check_caddy_config(bad, example_dep))
    bad = copy.deepcopy(cfg)
    bad["apps"]["http"]["servers"]["https"]["listen"] = ["udp/:443"]
    assert any(i.code == "CAD004" for i in check_caddy_config(bad, example_dep))
    bad = copy.deepcopy(cfg)
    blob = json.dumps(bad).replace("127.0.0.1:8080", "127.0.0.1:50443")
    assert any(i.code == "CAD008" for i in check_caddy_config(json.loads(blob), example_dep))


def test_headscale_config_yaml(rendered, example_dep):
    doc = yaml.safe_load(rendered.files["headscale/config.yaml"])
    assert doc["server_url"] == "https://hs.example.test"
    assert doc["listen_addr"] == "127.0.0.1:8080"
    assert doc["metrics_listen_addr"].startswith("127.0.0.1:")
    assert doc["grpc_listen_addr"] == "127.0.0.1:50443"
    assert doc["prefixes"] == {"v4": "100.64.0.0/16", "v6": "fd7a:115c:a1e0::/48", "allocation": "sequential"}
    assert doc["database"]["sqlite"]["path"] == "/var/lib/headscale/state.sqlite"
    assert doc["derp"]["server"]["enabled"] is True
    assert doc["derp"]["server"]["region_code"] == "home"
    assert doc["derp"]["server"]["stun_listen_addr"] == "0.0.0.0:3478"
    assert any(w.code == "NET005" and "UDP 3478" in w.message for w in rendered.warnings)
    assert doc["derp"]["urls"] == []
    assert doc["dns"]["magic_dns"] is True
    assert doc["dns"]["base_domain"] == "mesh.internal"
    assert doc["policy"]["mode"] == "database"
    allow = json.loads(rendered.files["headscale/allowlist.json"])
    assert allow["headscale_version"] == "0.27.0"


def test_headscale_custom_prefixes_and_stun_disabled(dep_copy):
    dep = dep_copy
    dep["overlay"]["ipv4_cidr"] = "100.100.0.0/20"
    dep["overlay"]["ipv6_cidr"] = "fd7a:115c:a1e0:ab00::/56"
    dep["ports"]["stun_udp"] = 0
    res = render_all(dep)
    doc = yaml.safe_load(res.files["headscale/config.yaml"])
    assert doc["prefixes"]["v4"] == "100.100.0.0/20"
    assert doc["prefixes"]["v6"] == "fd7a:115c:a1e0:ab00::/56"
    assert doc["derp"]["server"]["stun_listen_addr"] == ""
    assert not any(w.code == "NET005" for w in res.warnings)
    control = tomllib.loads(res.files["control.toml"])
    assert control["mesh"]["cidrs"] == ["100.100.0.0/20", "fd7a:115c:a1e0:ab00::/56"]


@pytest.mark.parametrize("profile,enabled", [("control", True), ("egress", True), ("control", False)])
def test_stun_ingress_notice_only_on_control_host(dep_copy, profile, enabled):
    dep_copy["control"]["egress_auth_url"] = "https://internal.example.test/internal/v1/egress/auth"
    dep_copy["features"]["embedded_derp"] = enabled
    dep_copy["ports"]["stun_udp"] = 3535
    result = render_all(dep_copy, profile=profile)
    server = yaml.safe_load(result.files["headscale/config.yaml"])["derp"]["server"]
    assert server["stun_listen_addr"] == ("0.0.0.0:3535" if enabled else "")
    plan = json.loads(result.files["deployment.lock.json"])
    notices = [w for w in plan["warnings"] if w["code"] == "NET005"]
    if enabled and profile == "control":
        assert len(notices) == 1 and "UDP 3535" in notices[0]["message"]
    else:
        assert not notices


def test_egress_configs_uid_split_and_stats_alignment(rendered):
    proxy = tomllib.loads(rendered.files["egress/egress-proxy.toml"])
    ctl = tomllib.loads(rendered.files["egress/egress-ctl.toml"])
    assert proxy["identity"] == {"proxy_uid": 10002, "proxy_gid": 10002, "ctl_uid": 10003, "egress_gid": 21002}
    assert ctl["identity"] == dict(proxy["identity"], ctl_gid=10003)
    assert "secrets" not in proxy
    assert "/run/secrets" not in rendered.files["egress/egress-proxy.toml"]
    listeners = proxy["listeners"]
    assert listeners["hy2_listen"] == "0.0.0.0:443"
    assert listeners["overlay_ip"] == ctl["egress"]["overlay_ipv4"] == "${OWNMESH_ADOPTED_OVERLAY_ADDRESS}"
    assert any(w.code == "EGR111" for w in rendered.warnings)
    assert listeners["socks_port"] == 21080
    assert (listeners["relay_port_min"], listeners["relay_port_max"]) == (21100, 21199)
    for key in ("relay_port_min", "relay_port_max", "socks_port", "blocked_ports"):
        assert listeners[key] == ctl["egress"][key]
    assert ctl["egress"]["metrics_port"] == 9100
    assert ctl["egress"]["profile"] == "single-host"
    assert ctl["control"]["base_url"] == "http://127.0.0.1:8002"
    assert ctl["control"]["auth_timeout_ms"] == 1000
    assert ctl["secrets"] == {
        "service_token_file": "/run/secrets/egress/egress.service_token",
        "metrics_token_file": "/run/secrets/egress/egress.metrics_token",
        "join_token_file": "/run/secrets/egress/join.token",
    }
    assert proxy["stats"]["hy2_stats_bind"] == "127.0.0.1:21090"
    assert proxy["stats"]["gost_stats_bind"] == "127.0.0.1:21091"
    assert ctl["stats"]["hy2_poll_url"] == "http://127.0.0.1:21090/traffic"
    assert ctl["stats"]["gost_poll_url"] == "http://127.0.0.1:21091/metrics"
    for key, suffix in {
        "auth_socket": "auth.sock", "gost_auth_socket": "gost-auth.sock",
        "proxy_stats_socket": "proxy-stats.sock", "control_socket": "proxy/control.sock",
        "stats_auth_file": "stats-auth.json",
    }.items():
        assert proxy["paths"][key] == ctl["paths"][key] == f"/run/ownmesh/egress/{suffix}"
    assert proxy["paths"]["hy2_key_file"] == ctl["paths"]["tls_dir"] + "/hy2/key.pem"
    assert proxy["paths"]["hy2_cert_file"] == ctl["paths"]["tls_dir"] + "/hy2/cert.pem"
    # proxy config must never reference egress service/metrics token files
    proxy_text = rendered.files["egress/egress-proxy.toml"]
    assert "egress.service_token" not in proxy_text and "egress.metrics_token" not in proxy_text
    assert "ops.token" not in proxy_text and "master.key" not in proxy_text


def test_split_egress_auth_config(dep_copy):
    dep = dep_copy
    dep["control"]["egress_auth_url"] = "https://internal.example.test/internal/v1/egress/auth"
    res = render_all(dep, profile="control")
    assert not [issue for issue in res.issues if issue.severity == "error"]
    # A fresh split control node has no collector endpoint until registration.
    egress = tomllib.loads(res.files["control.toml"])["egress"]
    assert egress["enabled"] is True
    assert egress["metrics_url"] == egress["spki_sha256"] == ""
    assert "phase" not in egress
    compose = yaml.safe_load(res.files["compose/compose.split-control.yml"])
    assert set(compose["services"]) == {"migrate", "headscale", "control-plane", "caddy", "overlay-client"}
    ctl = tomllib.loads(res.files["egress/egress-ctl.toml"])
    assert ctl["control"]["base_url"] == "https://internal.example.test"
    assert ctl["egress"]["profile"] == "split"
    assert res.env["MESH_PROFILE"] == "control"


def test_firewall_plan_matrix_and_nft(rendered, example_dep):
    matrix = json.loads(rendered.files["egress/firewall-matrix.json"])
    proxy = matrix["uid_matrix"]["egress-proxy"]
    ctl = matrix["uid_matrix"]["egress-ctl"]
    assert proxy["uid"] == 10002 and ctl["uid"] == 10003
    proxy_in = json.dumps(proxy["inbound"])
    for needle in ("21090", "21091", "/run/ownmesh/egress/proxy/control.sock", "0750", "0660"):
        assert needle in proxy_in, needle
    proxy_deny = " ".join(proxy["outbound_deny"])
    for needle in ("127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "224.0.0.0/4", "100.64.0.0/16", "fd7a:115c:a1e0::/48", "169.254.169.254/32"):
        assert needle in proxy_deny, needle
    ctl_allow = json.dumps(ctl["outbound_allow"])
    for needle in ("8002", "21090", "21091"):
        assert needle in ctl_allow
    assert "internal.example.test" not in ctl_allow
    assert not any(rule.get("port") in (53, 443) for rule in ctl["outbound_allow"])
    assert "all other loopback/private/link-local/CGNAT/overlay/metadata/multicast" in " ".join(ctl["outbound_deny"])
    nft = rendered.files["egress/firewall.nft"]
    assert "OWNMESH_EGRESS_FIREWALL_NOT_READY" in nft and "accept" not in nft
    assert matrix["firewall"] == {"plan": "blocked", "kernel": "not_checked"}
    assert any(w.code == "EGR114" for w in rendered.warnings)


def test_env_and_lock_are_secret_free_and_digest_pinned(rendered, example_dep):
    env_text = rendered.files[".env"]
    env = {}
    for line in env_text.splitlines():
        if "=" in line and not line.startswith("#"):
            k, v = line.split("=", 1)
            env[k] = v
    assert env["MESH_PROFILE"] == "single-host"
    assert env["MESH_STATE_ROOT"] == "/srv/ownmesh"
    assert env["MESH_PORTAL_HOST"] == "mesh.example.test"
    assert env["MESH_HTTP_GID"] == "21001" and env["MESH_EGRESS_GID"] == "21002"
    assert re.fullmatch(r"sha256:[0-9a-f]{64}", env["MESH_DEPLOY_LOCK"])
    for key in ("MESH_IMAGE_CONTROL", "MESH_IMAGE_EGRESS", "MESH_IMAGE_CADDY", "MESH_IMAGE_HEADSCALE", "MESH_IMAGE_OVERLAY"):
        assert re.fullmatch(r"[a-z0-9./-]+@sha256:[0-9a-f]{64}", env[key]), env[key]
        assert ":latest" not in env[key]
    assert env["MESH_LOCK_IMAGE_STATUS"] == "synthetic-example-unresolved"
    # no secret material / no key-like values in any rendered file
    all_text = _all_files_text(rendered)
    assert "PRIVATE KEY" not in all_text
    assert "admin.verifier" not in rendered.files[".env"]
    assert "\nMESH_SECRET" not in env_text and "TOKEN=" not in env_text.upper()
    for secret_name in ("master.key", "ops.token", "admin.verifier", "admin.totp"):
        assert secret_name not in env_text
    lock = json.loads(rendered.files["deployment.lock.json"])
    assert lock["deployment_lock"] == env["MESH_DEPLOY_LOCK"]
    assert lock["image_lock"]["resolved"] is False
    for rel, digest in lock["files"].items():
        assert sha256_hex(rendered.files[rel].encode("utf-8")) == digest
    assert lock["control_schema"] == 1


def test_render_is_deterministic(example_dep):
    a = render_all(example_dep, http_gid=21001, egress_gid=21002)
    b = render_all(example_dep, http_gid=21001, egress_gid=21002)
    assert a.files == b.files
    assert a.lock_digest == b.lock_digest


def test_unresolved_image_lock_warns_but_pinned_lock_is_clean(tmp_path, example_dep):
    import hashlib

    lines = ["schema = 1", 'status = "release"', "resolved = true"]
    images = {"control": "ownmesh/control-plane", "egress": "ownmesh/egress", "caddy": "ownmesh/caddy", "headscale": "ghcr.io/juanfont/headscale", "overlay": "ghcr.io/tailscale/tailscale"}
    for k, ref in images.items():
        digest = hashlib.sha256(("real-release:" + ref).encode()).hexdigest()
        lines += ["", f"[images.{k}]", f'ref = "{ref}"', f'digest = "sha256:{digest}"']
    lock_path = tmp_path / "images.lock.toml"
    lock_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    res = runner.invoke(app, ["config", "validate", "--strict", "--no-compose", "--config", str(Path(__file__).resolve().parents[3] / "deploy" / "deployment.example.toml"), "--image-lock", str(lock_path), "--json"])
    assert res.exit_code == 0, res.output
    payload = json.loads(res.stdout)
    assert payload["ok"] is True
    assert "CFG092" not in {w["code"] for w in payload["warnings"]}
    # unpinned (:latest) lock is rejected by strict validate
    bad_lock = tmp_path / "bad.lock.toml"
    bad_lock.write_text(lock_path.read_text(encoding="utf-8").replace('ref = "ownmesh/control-plane"', 'ref = "ownmesh/control-plane:latest"'), encoding="utf-8")
    res2 = runner.invoke(app, ["config", "validate", "--strict", "--no-compose", "--config", str(Path(__file__).resolve().parents[3] / "deploy" / "deployment.example.toml"), "--image-lock", str(bad_lock), "--json"])
    assert res2.exit_code == 2
    assert "CFG062" in {e["code"] for e in json.loads(res2.stdout)["errors"]}


def test_unsigned_real_digest_lock_warns_without_synthetic_wording(example_dep):
    from meshctl.render import load_image_lock, render_all

    lock = load_image_lock()
    synthetic = [w for w in render_all(example_dep, image_lock=lock).warnings if w.code == "CFG092"]
    assert synthetic and "synthetic placeholders" in synthetic[0].message

    unsigned = dict(lock)
    unsigned["status"] = "isolated-r9-unsigned-public-r11"
    unsigned["resolved"] = False
    warnings = [w for w in render_all(example_dep, image_lock=unsigned).warnings if w.code == "CFG092"]
    assert len(warnings) == 1
    assert "synthetic placeholders" not in warnings[0].message
    assert "unsigned/unresolved" in warnings[0].message
    assert "signed release manifest" in warnings[0].message


def test_release_unsigned_lock_warns_distinct_and_strict_validate_passes(tmp_path, example_dep):
    import hashlib

    from meshctl.render import load_image_lock, render_all

    lines = ["schema = 1", 'status = "release-unsigned"', "resolved = true"]
    images = {
        "control": "ghcr.io/codemzt/ownmesh-control-plane",
        "egress": "ghcr.io/codemzt/ownmesh-egress",
        "caddy": "ghcr.io/codemzt/ownmesh-caddy",
        "headscale": "docker.io/headscale/headscale",
        "overlay": "ghcr.io/codemzt/ownmesh-overlay",
    }
    for key, ref in images.items():
        digest = hashlib.sha256(("unsigned-release:" + ref).encode()).hexdigest()
        lines += ["", f"[images.{key}]", f'ref = "{ref}"', f'digest = "sha256:{digest}"']
    lock_path = tmp_path / "images.lock.toml"
    lock_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    lock = render_all(example_dep, image_lock=load_image_lock(lock_path))
    warnings = [w for w in lock.warnings if w.code == "CFG092"]
    assert len(warnings) == 1
    assert "synthetic placeholders" not in warnings[0].message
    assert "unsigned/unresolved" not in warnings[0].message
    assert "unsigned release lock" in warnings[0].message
    assert "not a signed release manifest" in warnings[0].message

    res = runner.invoke(
        app,
        [
            "config",
            "validate",
            "--strict",
            "--no-compose",
            "--config",
            str(Path(__file__).resolve().parents[3] / "deploy" / "deployment.example.toml"),
            "--image-lock",
            str(lock_path),
            "--json",
        ],
    )
    assert res.exit_code == 0, res.output
    payload = json.loads(res.stdout)
    assert payload["ok"] is True
    assert payload["errors"] == []
    assert "CFG092" in {w["code"] for w in payload["warnings"]}

    rendered = render_all(example_dep, image_lock=load_image_lock(lock_path), http_gid=21001, egress_gid=21002)
    for key, env_key in (
        ("control", "MESH_IMAGE_CONTROL"),
        ("egress", "MESH_IMAGE_EGRESS"),
        ("caddy", "MESH_IMAGE_CADDY"),
        ("headscale", "MESH_IMAGE_HEADSCALE"),
        ("overlay", "MESH_IMAGE_OVERLAY"),
    ):
        digest = hashlib.sha256(("unsigned-release:" + images[key]).encode()).hexdigest()
        assert f"{env_key}={images[key]}@sha256:{digest}" in rendered.files[".env"]


def test_cli_render_writes_out_dir_and_preserves_gids(tmp_path, repo):
    out = tmp_path / "config"
    res = runner.invoke(app, ["config", "render", "--config", str(repo / "deploy" / "deployment.example.toml"), "--out-dir", str(out), "--json"])
    assert res.exit_code == 0, res.output
    payload = json.loads(res.stdout)
    assert payload["ok"] is True
    assert payload["secrets"] == "none generated or embedded"
    for rel in ("control.toml", "caddy/caddy.json", "headscale/config.yaml", "headscale/allowlist.json", "egress/egress-proxy.toml", "egress/egress-ctl.toml", "egress/firewall-matrix.json", "egress/firewall.nft", "overlay/join.template.json", ".env", "deployment.lock.json", "render-report.json", "compose/compose.single-host.yml", "compose/compose.split-control.yml", "compose/compose.split-egress.yml"):
        assert (out / rel).is_file(), rel
    assert not list(out.rglob("*admin.verifier*"))
    assert not list(out.rglob("*.key"))
    env1 = (out / ".env").read_text(encoding="utf-8")
    assert "MESH_HTTP_GID=21001" in env1 and "MESH_EGRESS_GID=21002" in env1
    # custom GIDs first render, then preserved when omitted on re-render
    out2 = tmp_path / "config2"
    res = runner.invoke(app, ["config", "render", "--config", str(repo / "deploy" / "deployment.example.toml"), "--out-dir", str(out2), "--http-gid", "22001", "--egress-gid", "22002", "--json"])
    assert res.exit_code == 0, res.output
    assert "MESH_HTTP_GID=22001" in (out2 / ".env").read_text(encoding="utf-8")
    res = runner.invoke(app, ["config", "render", "--config", str(repo / "deploy" / "deployment.example.toml"), "--out-dir", str(out2), "--json"])
    assert res.exit_code == 0, res.output
    assert "MESH_HTTP_GID=22001" in (out2 / ".env").read_text(encoding="utf-8")
    # hand edit is discarded on re-render
    (out2 / ".env").write_text((out2 / ".env").read_text(encoding="utf-8").replace("MESH_HTTP_GID=22001", "MESH_HTTP_GID=9999"), encoding="utf-8")
    res = runner.invoke(app, ["config", "render", "--config", str(repo / "deploy" / "deployment.example.toml"), "--out-dir", str(out2), "--json"])
    assert res.exit_code == 0, res.output
    assert "MESH_HTTP_GID=22001" in (out2 / ".env").read_text(encoding="utf-8")
    # rendered report has no error entries
    report = json.loads((out2 / "render-report.json").read_text(encoding="utf-8"))
    assert report["errors"] == []
    assert report["control_egress_pending"] is True


def test_gid_validation(dep_copy):
    res = render_all(dep_copy, http_gid=21001, egress_gid=21001)
    assert any(i.code == "CFG093" for i in res.issues)
    res = render_all(dep_copy, http_gid=0, egress_gid=21002)
    assert any(i.code == "CFG093" for i in res.issues)


def test_checked_in_deploy_files_match_renderer(repo, example_dep):
    generated = compose_files()
    for name, text in generated.items():
        disk = (repo / "deploy" / "compose" / name).read_text(encoding="utf-8")
        assert disk == text, f"deploy/compose/{name} drifted from meshctl.compose_render; regenerate"
    rendered = render_all(example_dep, http_gid=21001, egress_gid=21002)
    assert (repo / "deploy" / "env.example").read_text(encoding="utf-8") == rendered.files[".env"]
    # checked-in compose parses and passes invariant check
    for name in generated:
        parsed = yaml.safe_load((repo / "deploy" / "compose" / name).read_text(encoding="utf-8"))
        assert isinstance(parsed, dict)


def test_egress_plan_selfcheck_rejects_public_or_broad_listeners(example_dep):
    from meshctl.services import check_egress_plan, egress_ctl_config, egress_proxy_config, firewall_matrix

    proxy, ctl = egress_proxy_config(example_dep), egress_ctl_config(example_dep)
    matrix = firewall_matrix(example_dep)
    assert check_egress_plan(proxy, ctl, matrix) == []
    bad = copy.deepcopy(proxy)
    bad["listeners"]["overlay_ip"] = "0.0.0.0:21080"
    assert any(i.code == "EGR103" for i in check_egress_plan(bad, ctl, matrix))
    bad = copy.deepcopy(proxy)
    bad["listeners"]["hy2_listen"] = "127.0.0.1:443"
    assert any(i.code == "EGR102" for i in check_egress_plan(bad, ctl, matrix))
    bad = copy.deepcopy(proxy)
    bad["secrets"] = "egress.service_token"
    assert any(i.code == "EGR101" for i in check_egress_plan(bad, ctl, matrix))
    bad = copy.deepcopy(proxy)
    bad["stats"]["hy2_stats_bind"] = "0.0.0.0:21090"
    assert any(i.code == "EGR104" for i in check_egress_plan(bad, ctl, matrix))
    bad = copy.deepcopy(proxy)
    bad["paths"]["control_socket"] = "10003:ownmesh-egress"
    assert any(i.code == "EGR105" for i in check_egress_plan(bad, ctl, matrix))
    bad_ctl = copy.deepcopy(ctl)
    bad_ctl["control"]["base_url"] = "http://127.0.0.1:8003"
    assert any(i.code == "EGR106" for i in check_egress_plan(proxy, bad_ctl, matrix))
    bad_ctl = copy.deepcopy(ctl)
    bad_ctl["egress"]["metrics_bind"] = "0.0.0.0:9100"
    assert any(i.code == "EGR103" for i in check_egress_plan(proxy, bad_ctl, matrix))
    bad_ctl = copy.deepcopy(ctl)
    bad_ctl["paths"]["auth_socket"] = "/tmp/auth.sock"
    assert any(i.code == "EGR107" for i in check_egress_plan(proxy, bad_ctl, matrix))
    bad_matrix = copy.deepcopy(matrix)
    bad_matrix["uid_matrix"]["egress-proxy"]["outbound_deny"] = ["127.0.0.0/8"]
    assert any(i.code == "EGR109" for i in check_egress_plan(proxy, ctl, bad_matrix))
    bad_matrix = copy.deepcopy(matrix)
    bad_matrix["uid_matrix"]["egress-ctl"]["outbound_allow"] = []
    assert any(i.code == "EGR110" for i in check_egress_plan(proxy, ctl, bad_matrix))

def test_mobile_endpoint_and_dns_mapping(example_dep):
    deployment = copy.deepcopy(example_dep)
    deployment["profiles"]["resolver_ip"] = "9.9.9.9"
    deployment["instance"]["egress_host"] = "exit.example.test"
    deployment["ports"].update(hy2_udp=4443, socks_tcp=21087)
    assert not [i for i in validate_deployment_data(deployment) if i.severity == "error"]
    control = build_control_config(deployment)
    assert validate_control_data(control) == []
    assert control["subscription"]["resolver_ip"] == "9.9.9.9"
    assert control["egress"]["hy2_host"] == "exit.example.test"
    assert control["egress"]["hy2_port"] == 4443
    assert control["egress"]["socks_port"] == 21087
    del deployment["profiles"]["resolver_ip"]
    assert build_control_config(deployment)["subscription"]["resolver_ip"] == ""
    control["egress"]["metrics_url"] = "https://100.64.0.2:9100/traffic"
    assert validate_control_data(control) == []
    control["egress"]["metrics_url"] = "https://100.64.0.2:9100/metrics"
    assert validate_control_data(control)


@pytest.mark.parametrize("value", ["127.0.0.1", "10.9.0.1", "100.64.0.2", "169.254.169.254",
                                   "192.0.2.3", "224.0.0.251", "::1", "example.test", "0.0.0.0"])
def test_mobile_resolver_rejects_nonpublic_and_ambiguous_values(example_dep, value):
    deployment = copy.deepcopy(example_dep)
    deployment["profiles"]["resolver_ip"] = value
    assert any(issue.severity == "error" for issue in validate_deployment_data(deployment))
    assert validate_control_data(build_control_config(deployment))
