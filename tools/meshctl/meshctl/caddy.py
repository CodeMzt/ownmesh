"""Render and self-check the Caddy JSON configuration (admin off, protocols h1 h2 only)."""

from __future__ import annotations

from typing import Any

from .config import Issue, error

CONTROL_SOCKET = "/run/ownmesh/control/app.sock"
ADMIN_WEB_ROOT = "/srv/ownmesh/web"
HEADSCALE_HTTP_UPSTREAM = "127.0.0.1:8080"
HEADSCALE_PIN = "0.27.0"
# Real web console routes from apps/web/src/app/router.tsx (routeLoaders).
ADMIN_SPA_ROUTES = (
    "/login",
    "/overview",
    "/devices",
    "/permissions",
    "/traffic",
    "/security",
    "/settings",
    "/onboarding",
)

# Pinned Headscale v0.27.0 client-facing route allowlist (reviewed from upstream
# hscontrol/app.go createRouter at tag v0.27.0). Management gRPC (/api/v1/*,
# /headscale.v1.HeadscaleService/*), swagger, metrics, debug and registration UI routes
# are deliberately absent.
HEADSCALE_ALLOWLIST: list[dict[str, Any]] = [
    {"path": "/ts2021", "methods": ["GET", "POST"]},
    {"path": "/key", "methods": ["GET"]},
    {"path": "/verify", "methods": ["POST"]},
    {"path": "/derp", "methods": ["GET", "POST", "HEAD"]},
    {"path": "/derp/probe", "methods": ["GET"]},
    {"path": "/derp/latency-check", "methods": ["GET"]},
    {"path": "/bootstrap-dns", "methods": ["GET"]},
]
INTERNAL_PATHS = [
    "/internal/v1/egress/auth",
    "/internal/v1/egress/register",
    "/internal/v1/egress/tls",
    "/internal/v1/host-policy",
]
BOOTSTRAP_REGEX = r"^/api/v1/bootstrap/[0-9a-f]{32}$"


def _unix_proxy(socket_path: str, *, flush: bool = False) -> dict[str, Any]:
    handler: dict[str, Any] = {
        "handler": "reverse_proxy",
        "upstreams": [{"dial": f"unix/{socket_path}"}],
    }
    if flush:
        handler["flush_interval"] = -1
    return handler


def _tcp_proxy(dial: str, *, flush: bool = False) -> dict[str, Any]:
    handler: dict[str, Any] = {"handler": "reverse_proxy", "upstreams": [{"dial": dial}]}
    if flush:
        handler["flush_interval"] = -1
    return handler


def _not_found() -> dict[str, Any]:
    return {"handler": "static_response", "status_code": 404, "body": "not found"}


def _file_server(root: str) -> dict[str, Any]:
    return {"handler": "file_server", "root": root, "index_names": []}


def _subroute(routes: list[dict[str, Any]]) -> dict[str, Any]:
    return {"handler": "subroute", "routes": routes}


def _route(match: dict[str, Any], handler: dict[str, Any]) -> dict[str, Any]:
    # Each object in match is an OR alternative. Keep all constraints in one set.
    return {"match": [match], "handle": [handler]}


def _response_headers(headers: dict[str, list[str]]) -> dict[str, Any]:
    return {"handler": "headers", "response": {"deferred": True, "set": headers}}


def _overlay_ranges(cidrs: list[str]) -> list[str]:
    return [c for c in cidrs if c]


def _provider_config(dns_provider: str) -> dict[str, Any]:
    # caddy-dns/rfc2136 v1.0.0 expands placeholders in Provision. Caddy reads
    # --envfile /run/secrets/caddy/acme-dns.env inside the container.
    if dns_provider == "rfc2136":
        return {
            "name": "rfc2136",
            "server": "{env.ACME_DNS_NAMESERVER}",
            "key_name": "{env.ACME_DNS_TSIG_KEY_NAME}",
            "key": "{env.ACME_DNS_TSIG_KEY}",
            "key_alg": "{env.ACME_DNS_TSIG_ALGORITHM}",
        }
    return {"name": dns_provider}


def render_caddy(dep: dict[str, Any]) -> dict[str, Any]:
    inst = dep.get("instance", {})
    domain = inst.get("domain", "example.test")
    portal_host = inst.get("portal_host", f"mesh.{domain}")
    hs_host = inst.get("headscale_host", f"hs.{domain}")
    admin_host = inst.get("admin_host", f"admin.{domain}")
    internal_host = inst.get("internal_host", f"internal.{domain}")
    ports = dep.get("ports", {})
    http_port = ports.get("http", 80)
    https_port = ports.get("https", 443)
    overlay = dep.get("overlay", {})
    cidrs = [overlay.get("ipv4_cidr", "100.64.0.0/16"), overlay.get("ipv6_cidr", "fd7a:115c:a1e0::/48")]
    tls = dep.get("tls", {})
    provider = tls.get("provider", "acme")
    acme = tls.get("acme", {})
    dns_provider = acme.get("dns_provider", "rfc2136")
    acme_email = inst.get("acme_email", "ops@example.test")

    acme_route = _route({"path": ["/.well-known/acme-challenge/*"]}, _not_found())
    authority = portal_host if https_port == 443 else f"{portal_host}:{https_port}"
    redirect_route = _route(
        {"host": [portal_host]},
        {
            "handler": "static_response",
            "status_code": 308,
            "headers": {"Location": [f"https://{authority}{{http.request.uri}}"]},
        },
    )

    # Public portal vhost: exactly /sub/*, /usage/*, GET /api/v1/well-known/mesh and
    # exact GET /api/v1/bootstrap/<32 lowercase hex>; everything else 404.
    app_sock = _unix_proxy(CONTROL_SOCKET)
    portal_routes = [
        _route(
            {"host": [portal_host], "path": ["/*"]},
            _response_headers({"Content-Security-Policy": ["default-src 'none'; frame-ancestors 'none'"]}),
        ),
        _route({"host": [portal_host], "path": ["/sub/*", "/usage/*"], "method": ["GET", "HEAD"]}, app_sock),
        _route({"host": [portal_host], "path": ["/api/v1/well-known/mesh"], "method": ["GET"]}, app_sock),
        _route(
            {
                "host": [portal_host],
                "method": ["GET"],
                "path_regexp": {"name": "bootstrap_lookup", "pattern": BOOTSTRAP_REGEX},
            },
            app_sock,
        ),
        _route({"host": [portal_host]}, _not_found()),
    ]

    # Headscale public vhost: pinned allowlist only.
    hs_routes: list[dict[str, Any]] = []
    for entry in HEADSCALE_ALLOWLIST:
        hs_routes.append(
            _route(
                {"host": [hs_host], "path": [entry["path"]], "method": entry["methods"]},
                _tcp_proxy(HEADSCALE_HTTP_UPSTREAM, flush=True),
            )
        )
    hs_routes.append(_route({"host": [hs_host]}, _not_found()))

    # Overlay-only management vhosts: any non-overlay source is rejected before routing.
    overlay_matcher = {"remote_ip": {"ranges": _overlay_ranges(cidrs)}}
    non_overlay_deny = _route({"host": [admin_host, internal_host], "not": [overlay_matcher]}, _not_found())

    console_headers = {
        "Content-Security-Policy": [
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
            "font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; "
            "form-action 'self'; object-src 'none'"
        ],
        "Cross-Origin-Opener-Policy": ["same-origin"],
        "Cross-Origin-Resource-Policy": ["same-origin"],
        "Permissions-Policy": ["camera=(), microphone=(), geolocation=()"],
        "X-Frame-Options": ["DENY"],
    }
    spa_paths = [path for route in ADMIN_SPA_ROUTES for path in (route, f"{route}/")]
    admin_subroutes = [
        _route(
            {
                "path": [
                    "/api/v1/bootstrap",
                    "/api/v1/bootstrap/*",
                    "/api/v1/well-known/mesh",
                    "/internal",
                    "/internal/*",
                ]
            },
            _not_found(),
        ),
        {"handle": [_response_headers(console_headers)]},
        _route({"path": ["/api/v1", "/api/v1/*"]}, _unix_proxy(CONTROL_SOCKET, flush=True)),
        _route(
            {"path": ["/"], "method": ["GET", "HEAD"]},
            {
                "handler": "static_response",
                "status_code": 302,
                "headers": {"Location": ["/overview"], "Cache-Control": ["no-store"]},
            },
        ),
        _route(
            {
                "path": ["/assets/*", "/brand/*"],
                "method": ["GET", "HEAD"],
                "file": {"root": ADMIN_WEB_ROOT},
            },
            _file_server(ADMIN_WEB_ROOT),
        ),
        _route(
            {"path": spa_paths, "method": ["GET", "HEAD"]},
            _subroute(
                [
                    {"handle": [_response_headers({"Cache-Control": ["no-store"]})]},
                    {"handle": [{"handler": "rewrite", "uri": "/index.html"}]},
                    {"handle": [_file_server(ADMIN_WEB_ROOT)]},
                ]
            ),
        ),
        {"handle": [_not_found()]},
    ]
    admin_route = _route(
        {"host": [admin_host], **overlay_matcher},
        _subroute(admin_subroutes),
    )

    internal_subroutes = [
        _route({"path": [path], "method": ["GET" if path == "/internal/v1/host-policy" else "POST"]}, app_sock)
        for path in INTERNAL_PATHS
    ]
    internal_subroutes.append({"handle": [_not_found()]})
    internal_route = _route(
        {"host": [internal_host], **overlay_matcher},
        _subroute(internal_subroutes),
    )

    security_headers = {
        "Strict-Transport-Security": ["max-age=31536000"],
        "X-Content-Type-Options": ["nosniff"],
        "Referrer-Policy": ["no-referrer"],
    }
    https_routes = [
        {"handle": [_response_headers(security_headers)]},
        _route({"host": [portal_host, admin_host, internal_host]}, {"handler": "request_body", "max_size": 1048576}),
        *portal_routes,
        *hs_routes,
        non_overlay_deny,
        admin_route,
        internal_route,
        {"handle": [_not_found()]},
    ]

    if provider == "internal-ca":
        issuer: dict[str, Any] = {"module": "internal"}
        subjects = [f"*.{domain}", portal_host, hs_host, admin_host, internal_host]
    else:
        issuer = {
            "module": "acme",
            "email": acme_email,
            "challenges": {
                "http": {"disabled": True},
                "tls-alpn": {"disabled": True},
                "dns": {"provider": _provider_config(dns_provider)},
            },
        }
        subjects = [f"*.{domain}"]
    tls_app = {
        # An automation policy alone only selects the issuer. Schedule exactly
        # the wildcard, preventing per-host public ACME orders for private names.
        "certificates": {"automate": [f"*.{domain}"]},
        "automation": {
            "policies": [
                {
                    "subjects": subjects,
                    "issuers": [issuer],
                }
            ]
        }
    }

    return {
        "admin": {"disabled": True},
        "logging": {
            "logs": {
                "default": {
                    "level": "INFO",
                    # Proxy errors can carry a full request even when access
                    # logging is off. Never log locators, tokens or queries.
                    "encoder": {
                        "format": "filter",
                        "wrap": {"format": "json"},
                        "fields": {
                            "request>uri": {"filter": "delete"},
                            "request>headers": {"filter": "delete"},
                        },
                    },
                    "writer": {"output": "stdout"},
                }
            }
        },
        "apps": {
            **({"pki": {"certificate_authorities": {"local": {"install_trust": False}}}} if provider == "internal-ca" else {}),
            "http": {
                "http_port": http_port,
                "https_port": https_port,
                "servers": {
                    "http": {
                        "listen": [f":{http_port}"],
                        "protocols": ["h1", "h2"],
                        "automatic_https": {"disable": True},
                        "routes": [acme_route, redirect_route, {"handle": [_not_found()]}],
                    },
                    "https": {
                        "listen": [f":{https_port}"],
                        "protocols": ["h1", "h2"],
                        "automatic_https": {"disable": True},
                        "strict_sni_host": True,
                        "tls_connection_policies": [
                            {"match": {"sni": [admin_host, internal_host]}, "protocol_min": "tls1.3"},
                            {},
                        ],
                        "routes": https_routes,
                    },
                }
            },
            "tls": tls_app,
        },
    }


def headscale_allowlist_document() -> dict[str, Any]:
    return {
        "schema": 1,
        "headscale_version": HEADSCALE_PIN,
        "description": "Public hs.<domain> allowlist routes (client node-control/Noise/DERP only). Regenerate and re-review when the pinned Headscale version changes.",
        "routes": HEADSCALE_ALLOWLIST,
        "never_proxied": [
            "/api/v1/*",
            "/headscale.v1.HeadscaleService/*",
            "/metrics",
            "/debug/*",
            "/swagger*",
            "/register/*",
            "/apple*",
            "/windows",
            "gRPC 127.0.0.1:50443",
        ],
    }


def check_caddy_config(cfg: dict[str, Any], dep: dict[str, Any]) -> list[Issue]:
    """Self-check security invariants of a rendered Caddy JSON config."""
    issues: list[Issue] = []
    if cfg.get("admin") != {"disabled": True}:
        issues.append(error("CAD001", "caddy.admin", "admin must be exactly disabled (admin off)", "Caddy has no admin API in any profile"))
    servers = cfg.get("apps", {}).get("http", {}).get("servers", {})
    if not servers:
        issues.append(error("CAD002", "caddy.servers", "no HTTP servers rendered"))
    for name, server in servers.items():
        if server.get("protocols") != ["h1", "h2"]:
            issues.append(error("CAD003", f"caddy.servers.{name}.protocols", "every server must explicitly declare protocols [\"h1\", \"h2\"]", "HTTP/3/QUIC is disabled; no UDP listeners"))
        for listen in server.get("listen", []):
            text = str(listen)
            if text.startswith("udp/") or "/udp" in text or text.endswith(" udp") or text.endswith("/udp"):
                issues.append(error("CAD004", f"caddy.servers.{name}.listen", f"UDP listener {text!r} is forbidden in Caddy", "UDP 443 belongs to egress-proxy HY2"))
            if "2019" in text:
                issues.append(error("CAD005", f"caddy.servers.{name}.listen", "admin port 2019 must not be bound", "admin off"))
        blob = json_dumps(server)
        if "127.0.0.1:2019" in blob or "localhost:2019" in blob:
            issues.append(error("CAD005", f"caddy.servers.{name}", "admin API address 2019 found in server config", "admin off"))
        if '"h3"' in blob or '"http3"' in blob:
            issues.append(error("CAD004", f"caddy.servers.{name}", "HTTP/3/QUIC found in server config", "protocols h1 h2 only"))
    # OwnMesh only generates conjunctions. Splitting any set, including one in
    # a subroute, turns a required condition into an independent alternative.
    def validate_routes(routes: list[dict[str, Any]], location: str) -> None:
        for i, route in enumerate(routes):
            path = f"{location}[{i}]"
            if "match" in route and (len(route["match"]) != 1 or not route["match"][0]):
                issues.append(error("CAD010", path, "expected one nonempty matcher set per constrained route"))
            for handler in route.get("handle", []):
                if handler.get("handler") == "subroute":
                    validate_routes(handler.get("routes", []), f"{path}.routes")

    for name, server in servers.items():
        validate_routes(server.get("routes", []), f"caddy.servers.{name}.routes")

    # bootstrap lookup must not exist on admin/internal/hs
    inst = dep.get("instance", {})
    domain = inst.get("domain", "example.test")
    hs_host = inst.get("headscale_host", f"hs.{domain}")
    admin_host = inst.get("admin_host", f"admin.{domain}")
    internal_host = inst.get("internal_host", f"internal.{domain}")
    portal_host = inst.get("portal_host", f"mesh.{domain}")
    https = servers.get("https", {})
    routes = https.get("routes", [])
    blob_all = json_dumps(cfg)
    if "unix//run/ownmesh/control/app.sock" not in blob_all:
        issues.append(error("CAD006", "caddy.upstreams", "control-plane upstream must be unix//run/ownmesh/control/app.sock", "no TCP Caddy-facing listener"))
    if "8003" in blob_all or ":2019" in blob_all:
        issues.append(error("CAD007", "caddy", "ops/health port 8003 or admin port 2019 appears in Caddy config", "ops is never routed by Caddy"))
    # ensure hs vhost has no /api/v1 passthrough
    for route in routes:
        match = route.get("match") or []
        hosts = [h for m in match if "host" in m for h in m["host"]]
        if hs_host in hosts:
            blob = json_dumps(route)
            if "/api/v1" in blob or "50443" in blob:
                issues.append(error("CAD008", "caddy.routes.hs", "hs vhost must not proxy management API or gRPC", "pinned allowlist only"))
    if not any(portal_host in json_dumps(r) for r in routes):
        issues.append(error("CAD009", "caddy.routes.mesh", "public portal vhost missing", "render mesh.<domain>"))
    for host in (admin_host, internal_host):
        if not any(host in json_dumps(r) for r in routes):
            issues.append(error("CAD009", f"caddy.routes.{host}", "overlay-only vhost missing", "render admin/internal with remote_ip matcher"))
    # every server must be TCP-only, listening on configured ports
    return issues


def json_dumps(value: Any) -> str:
    import json

    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


__all__ = [
    "ADMIN_SPA_ROUTES",
    "ADMIN_WEB_ROOT",
    "CONTROL_SOCKET",
    "HEADSCALE_ALLOWLIST",
    "HEADSCALE_PIN",
    "INTERNAL_PATHS",
    "check_caddy_config",
    "headscale_allowlist_document",
    "render_caddy",
]
