"""Native Caddy JSON regressions. Set OWNMESH_CADDY_BIN for the loopback TLS test."""

from __future__ import annotations

import http.client
import json
import os
import socket
import ssl
import subprocess
import time
from pathlib import Path

import pytest

from meshctl.caddy import ADMIN_SPA_ROUTES, check_caddy_config, render_caddy


def test_dns01_uses_pinned_module_fields_and_only_orders_wildcard(example_dep):
    apps = render_caddy(example_dep)["apps"]
    assert apps["tls"]["certificates"] == {"automate": ["*.example.test"]}
    policy, = apps["tls"]["automation"]["policies"]
    issuer, = policy["issuers"]
    assert issuer["challenges"] == {
        "http": {"disabled": True},
        "tls-alpn": {"disabled": True},
        "dns": {"provider": {
            "name": "rfc2136",
            "server": "{env.ACME_DNS_NAMESERVER}",
            "key_name": "{env.ACME_DNS_TSIG_KEY_NAME}",
            "key": "{env.ACME_DNS_TSIG_KEY}",
            "key_alg": "{env.ACME_DNS_TSIG_ALGORITHM}",
        }},
    }
    for server in apps["http"]["servers"].values():
        assert server["automatic_https"] == {"disable": True}


def test_overlay_predicates_are_complements_and_methods_are_required(example_dep):
    https = render_caddy(example_dep)["apps"]["http"]["servers"]["https"]
    assert https["strict_sni_host"] is True
    admin, internal = "admin.example.test", "internal.example.test"
    assert https["tls_connection_policies"][0] == {
        "match": {"sni": [admin, internal]},
        "protocol_min": "tls1.3",
    }
    remote = {"remote_ip": {"ranges": ["100.64.0.0/16", "fd7a:115c:a1e0::/48"]}}
    routes = https["routes"]
    assert any(r.get("match") == [{"host": [admin, internal], "not": [remote]}] for r in routes)
    for host in (admin, internal):
        route, = [r for r in routes if r.get("match") == [{"host": [host], **remote}]]
        if host == internal:
            for subroute in route["handle"][0]["routes"][:-1]:
                match, = subroute["match"]
                assert set(match) == {"method", "path"}


@pytest.mark.parametrize("nested", [False, True])
def test_separating_conjuncts_is_rejected(example_dep, nested):
    cfg = render_caddy(example_dep)
    routes = cfg["apps"]["http"]["servers"]["https"]["routes"]
    if nested:
        internal = next(r for r in routes if r.get("match", [{}])[0].get("host") == ["internal.example.test"])
        routes = internal["handle"][0]["routes"]
    constrained = next(r for r in routes if "method" in r.get("match", [{}])[0])
    match, = constrained["match"]
    constrained["match"] = [{key: value} for key, value in match.items()]
    assert any(issue.code == "CAD010" for issue in check_caddy_config(cfg, example_dep))


def _replace_upstreams(routes, web_root: Path):
    # Keep Caddy's matcher and middleware logic, without connecting to any
    # locally configured control-plane socket or Headscale management API.
    for route in routes:
        for matcher in route.get("match", []):
            if "file" in matcher:
                matcher["file"] = {**matcher["file"], "root": str(web_root)}
        for idx, handler in enumerate(route["handle"]):
            if handler["handler"] == "reverse_proxy":
                upstream = handler["upstreams"][0]["dial"]
                route["handle"][idx] = {
                    "handler": "static_response",
                    "status_code": 200 if upstream.startswith("unix/") else 202,
                }
            elif handler["handler"] == "file_server":
                route["handle"][idx] = {**handler, "root": str(web_root)}
            elif handler["handler"] == "subroute":
                _replace_upstreams(handler["routes"], web_root)


def test_caddy_loopback_tls_and_routing(tmp_path: Path, dep_copy):
    binary = os.getenv("OWNMESH_CADDY_BIN")
    if not binary:
        if os.getenv("CI"):
            pytest.fail("OWNMESH_CADDY_BIN must be set in CI")
        pytest.skip("set OWNMESH_CADDY_BIN to a Caddy 2.10.2 binary")
    with socket.socket() as plain, socket.socket() as secure:
        plain.bind(("127.0.0.1", 0))
        secure.bind(("127.0.0.1", 0))
        http_port = plain.getsockname()[1]
        https_port = secure.getsockname()[1]
    dep_copy["ports"].update(http=http_port, https=https_port)
    dep_copy["tls"]["provider"] = "internal-ca"
    # Use distinct loopback source IPs to test both branches of remote_ip,
    # without creating an interface or binding to the actual overlay.
    dep_copy["overlay"]["ipv4_cidr"] = "127.0.0.2/32"
    web_root = tmp_path / "web"
    (web_root / "assets").mkdir(parents=True)
    (web_root / "brand").mkdir(parents=True)
    index_html = "<!doctype html><title>OwnMesh fixture</title>\n"
    asset_js = "console.log('ownmesh-fixture');\n"
    brand_svg = "<svg xmlns='http://www.w3.org/2000/svg'></svg>\n"
    (web_root / "index.html").write_text(index_html, encoding="utf-8", newline="\n")
    (web_root / "assets" / "app.js").write_text(asset_js, encoding="utf-8", newline="\n")
    (web_root / "brand" / "favicon.svg").write_text(brand_svg, encoding="utf-8", newline="\n")
    cfg = render_caddy(dep_copy)
    assert cfg["apps"]["pki"]["certificate_authorities"]["local"]["install_trust"] is False
    for server in cfg["apps"]["http"]["servers"].values():
        server["listen"] = ["127.0.0.1" + server["listen"][0]]
        _replace_upstreams(server["routes"], web_root)
    path = tmp_path / "caddy.json"
    path.write_text(json.dumps(cfg), encoding="utf-8")
    envfile = tmp_path / "acme-dns.env"
    envfile.write_text("# No DNS credentials for the local issuer.\n", encoding="utf-8")
    env = dict(
        os.environ,
        HOME=str(tmp_path),
        XDG_DATA_HOME=str(tmp_path),
        XDG_CONFIG_HOME=str(tmp_path),
        XDG_CACHE_HOME=str(tmp_path),
        XDG_STATE_HOME=str(tmp_path),
    )
    ca = tmp_path / "caddy" / "pki" / "authorities" / "local" / "root.crt"

    def fetch(host, method, path, *, overlay=False):
        name = f"{host}.example.test"
        ctx = ssl.create_default_context(cafile=str(ca))
        source = ("127.0.0.2" if overlay else "127.0.0.1", 0)
        with socket.create_connection(("127.0.0.1", https_port), timeout=3, source_address=source) as sock:
            with ctx.wrap_socket(sock, server_hostname=name) as tls:
                request = f"{method} {path} HTTP/1.1\r\nHost: {name}\r\nX-Forwarded-For: 127.0.0.2\r\nConnection: close\r\n\r\n"
                tls.sendall(request.encode("ascii"))
                with http.client.HTTPResponse(tls) as response:
                    response.begin()
                    body = response.read().decode("utf-8", errors="replace") if method != "HEAD" else ""
                    assert response.getheader("Strict-Transport-Security") == "max-age=31536000"
                    if host == "mesh":
                        assert "default-src 'none'" in response.getheader("Content-Security-Policy")
                    if host == "admin" and overlay and response.status in (200, 302):
                        assert "frame-ancestors 'none'" in response.getheader("Content-Security-Policy")
                    return response.status, response.headers, body

    def status(host, method, path, *, overlay=False):
        code, _headers, _body = fetch(host, method, path, overlay=overlay)
        return code

    proc = subprocess.Popen(
        [binary, "run", "--config", str(path), "--envfile", str(envfile)],
        env=env, cwd=tmp_path,
    )
    try:
        deadline = time.monotonic() + 10
        while True:
            assert proc.poll() is None, "Caddy exited during startup"
            try:
                assert status("mesh", "GET", "/api/v1/well-known/mesh") == 200
                break
            except OSError:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(0.1)
        assert status("mesh", "POST", "/api/v1/well-known/mesh") == 404
        assert status("mesh", "GET", "/api/v1/bootstrap/" + "a" * 32) == 200
        assert status("mesh", "GET", "/api/v1/bootstrap/" + "A" * 32) == 404
        assert status("mesh", "GET", "/api/v1/session") == 404
        assert status("mesh", "GET", "/") == 404
        assert status("mesh", "GET", "/devices") == 404
        assert status("mesh", "GET", "/assets/app.js") == 404
        assert status("mesh", "GET", "/brand/favicon.svg") == 404
        assert status("hs", "GET", "/key") == 202
        assert status("hs", "POST", "/key") == 404
        assert status("hs", "GET", "/api/v1/node") == 404
        assert status("hs", "GET", "/") == 404
        assert status("hs", "GET", "/devices") == 404
        assert status("hs", "GET", "/assets/app.js") == 404
        assert status("admin", "GET", "/api/v1/session") == 404
        assert status("admin", "GET", "/") == 404
        assert status("admin", "GET", "/devices") == 404
        assert status("admin", "GET", "/assets/app.js") == 404
        assert status("internal", "POST", "/internal/v1/egress/auth") == 404
        assert status("internal", "GET", "/", overlay=True) == 404
        assert status("internal", "GET", "/devices", overlay=True) == 404
        assert status("internal", "GET", "/assets/app.js", overlay=True) == 404
        assert status("internal", "GET", "/brand/favicon.svg", overlay=True) == 404
        assert status("admin", "GET", "/api/v1/session", overlay=True) == 200
        assert status("admin", "GET", "/api/v1/traffic/stream", overlay=True) == 200
        assert status("admin", "GET", "/api/v1/well-known/mesh", overlay=True) == 404
        assert status("admin", "GET", "/api/v1/bootstrap/" + "a" * 32, overlay=True) == 404
        assert status("admin", "GET", "/internal/v1/host-policy", overlay=True) == 404
        assert status("admin", "GET", "/internal", overlay=True) == 404
        code, headers, _body = fetch("admin", "GET", "/", overlay=True)
        assert code == 302 and headers.get("Location") == "/overview" and headers.get("Cache-Control") == "no-store"
        code, headers, _body = fetch("admin", "HEAD", "/", overlay=True)
        assert code == 302 and headers.get("Location") == "/overview"
        assert status("admin", "POST", "/", overlay=True) == 404
        for spa_path in ADMIN_SPA_ROUTES:
            code, headers, body = fetch("admin", "GET", spa_path, overlay=True)
            assert code == 200 and body == index_html, spa_path
            assert headers.get("Cache-Control") == "no-store", spa_path
            assert "text/html" in (headers.get("Content-Type") or ""), spa_path
        code, _headers, body = fetch("admin", "GET", "/devices/?device=d1", overlay=True)
        assert code == 200 and body == index_html
        assert status("admin", "POST", "/devices", overlay=True) == 404
        code, headers, body = fetch("admin", "GET", "/assets/app.js", overlay=True)
        assert code == 200 and body == asset_js and "javascript" in (headers.get("Content-Type") or "")
        code, headers, body = fetch("admin", "GET", "/brand/favicon.svg", overlay=True)
        assert code == 200 and body == brand_svg and "svg" in (headers.get("Content-Type") or "")
        for non_html_404 in (
            "/assets/missing.js",
            "/assets/",
            "/brand/missing.svg",
            "/assets/%2e%2e/index.html",
            "/index.html",
            "/devices/extra",
            "/remote",
            "/files",
            "/unknown",
            "/api/unknown",
        ):
            code, headers, body = fetch("admin", "GET", non_html_404, overlay=True)
            assert code == 404 and "OwnMesh fixture" not in body, (non_html_404, code, body)
            assert "frame-ancestors 'none'" in (headers.get("Content-Security-Policy") or ""), non_html_404
        assert status("internal", "POST", "/internal/v1/egress/auth", overlay=True) == 200
        assert status("internal", "GET", "/internal/v1/egress/auth", overlay=True) == 404
        assert status("internal", "POST", "/api/v1/session", overlay=True) == 404
        assert status("unknown", "GET", "/sub/item") == 404
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
