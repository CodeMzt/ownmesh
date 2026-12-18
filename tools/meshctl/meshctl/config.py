"""deployment.toml validation and rendering to non-secret runtime configuration."""

from __future__ import annotations

import ipaddress
import json
import re
import tomllib
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from jsonschema import Draft202012Validator

from . import __version__
from .util import (
    MeshctlError,
    canonical_json,
    parse_duration,
    sha256_hex,
)

SUPPORTED_DNS_PROVIDERS = {"rfc2136"}
FIXED_UIDS = {
    "control-plane": (10001, 10001),
    "egress-proxy": (10002, 10002),
    "egress-ctl": (10003, 10003),
    "caddy": (20001, 20001),
    "headscale": (20002, 20002),
    "overlay-client": (20003, 20003),
}
DEFAULT_HTTP_GID = 21001
DEFAULT_EGRESS_GID = 21002

REMOVED_DEPLOYMENT_KEYS = {
    ("overlay", "control_address"),
    ("overlay", "egress_address"),
    ("overlay", "control_ipv4"),
    ("overlay", "egress_ipv4"),
    ("overlay", "address_index_min"),
    ("overlay", "address_index_max"),
    ("server", "bind"),
    ("server", "port"),
    ("server", "internal_bind"),
    ("server", "internal_port"),
    ("server", "behind_proxy"),
    ("server", "trusted_proxies"),
    ("mesh", "address_index_min"),
    ("mesh", "address_index_max"),
    ("db", "backup_schedule_s"),
    ("db", "backup_freeze_timeout_s"),
}
REMOVED_HINTS = {
    "overlay.control_address": "delete it; Headscale assigns and OwnMesh adopts infrastructure addresses",
    "overlay.egress_address": "delete it; Headscale assigns and OwnMesh adopts infrastructure addresses",
}

HOST_RE = re.compile(r"(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?")
DNS_PROVIDER_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
DURATION_RE = re.compile(r"^[1-9][0-9]*(s|m|h|d)$")
INTERNAL_URL_RE = re.compile(r"^https://([a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*)(:[1-9][0-9]{0,4})?$")
EGRESS_AUTH_URL_RE = re.compile(r"^(http://(127\.0\.0\.1|\[::1\]):[0-9]{1,5}|https://[a-z0-9.-]+(:[0-9]{1,5})?)/internal/v1/egress/auth$")
PROFILES = ("single-host", "control", "egress", "all")


@dataclass
class Issue:
    code: str
    path: str
    message: str
    hint: str = ""
    severity: str = "error"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def format_text(self) -> str:
        tag = "error" if self.severity == "error" else "warning"
        hint = f"; hint: {self.hint}" if self.hint else ""
        return f"{tag}[{self.code}] {self.path}: {self.message}{hint}"


def error(code: str, path: str, message: str, hint: str = "") -> Issue:
    return Issue(code=code, path=path, message=message, hint=hint)


def warning(code: str, path: str, message: str, hint: str = "") -> Issue:
    return Issue(code=code, path=path, message=message, hint=hint, severity="warning")


def schema_path() -> Path:
    from .util import repo_root

    return repo_root() / "contracts" / "config" / "deployment.schema.json"


def control_schema_path() -> Path:
    from .util import repo_root

    return repo_root() / "contracts" / "config" / "control.schema.json"


def load_json_file(path: Path) -> Any:
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise MeshctlError(f"cannot read {path}: {exc}", code="CFG900", exit_code=2) from exc


def load_toml_text(text: str) -> dict[str, Any]:
    try:
        return tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise MeshctlError(f"TOML parse error: {exc}", code="CFG000", hint="fix the TOML syntax", exit_code=2) from exc


def load_deployment(path: Path) -> dict[str, Any]:
    try:
        raw = Path(path).read_bytes()
    except FileNotFoundError as exc:
        raise MeshctlError(f"deployment file not found: {path}", code="CFG000", exit_code=2) from exc
    try:
        return load_toml_text(raw.decode("utf-8"))
    except UnicodeDecodeError as exc:
        raise MeshctlError(f"{path} is not UTF-8", code="CFG000", exit_code=2) from exc


def _cfg(path: str, message: str, hint: str = "", code: str = "CFG001") -> Issue:
    return error(code, path, message, hint)


def _walk_strings(value: Any, path: str = "") -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    if isinstance(value, str):
        out.append((path, value))
    elif isinstance(value, dict):
        for k, v in value.items():
            child = f"{path}.{k}" if path else str(k)
            out.extend(_walk_strings(v, child))
    elif isinstance(value, list):
        for i, item in enumerate(value):
            out.extend(_walk_strings(item, f"{path}[{i}]"))
    return out


def _collect_paths(value: Any, prefix: tuple[str, ...] = ()) -> set[tuple[str, ...]]:
    paths: set[tuple[str, ...]] = set()
    if isinstance(value, dict):
        for k, v in value.items():
            p = prefix + (str(k),)
            paths.add(p)
            paths |= _collect_paths(v, p)
    return paths


def validate_ipv4_cidr(value: str) -> ipaddress.IPv4Network:
    try:
        net = ipaddress.ip_network(value, strict=True)
    except ValueError as exc:
        raise ValueError("not a canonical network-aligned IPv4 CIDR") from exc
    if not isinstance(net, ipaddress.IPv4Network):
        raise ValueError("not an IPv4 CIDR")
    if not (16 <= net.prefixlen <= 24):
        raise ValueError(f"prefix /{net.prefixlen} is outside /16-/24")
    if not net.subnet_of(ipaddress.ip_network("100.64.0.0/10")):
        raise ValueError("outside 100.64.0.0/10")
    if str(net) != value:
        raise ValueError("CIDR text must be a canonical network address")
    return net


def validate_ipv6_cidr(value: str) -> ipaddress.IPv6Network:
    try:
        net = ipaddress.ip_network(value, strict=True)
    except ValueError as exc:
        raise ValueError("not a canonical network-aligned IPv6 CIDR") from exc
    if not isinstance(net, ipaddress.IPv6Network):
        raise ValueError("not an IPv6 CIDR")
    if not (48 <= net.prefixlen <= 64):
        raise ValueError(f"prefix /{net.prefixlen} is outside /48-/64")
    if not net.subnet_of(ipaddress.ip_network("fd7a:115c:a1e0::/48")):
        raise ValueError("outside fd7a:115c:a1e0::/48")
    if str(net) != value:
        raise ValueError("CIDR text must be a canonical IPv6 network address")
    return net


def _check_absolute_local_path(p: str) -> str | None:
    if not isinstance(p, str):
        return "must be a string path"
    if not p.startswith("/") or p.startswith("//"):
        return "must be an absolute local path"
    if re.fullmatch(r"/[A-Za-z0-9._/-]+", p) is None:
        return "must contain only local path characters"
    if ".." in p.split("/"):
        return "must not contain '..'"
    if p.rstrip("/") == "":
        return "must not be the filesystem root"
    return None


def valid_profile_resolver(value: str) -> bool:
    try:
        address = ipaddress.IPv4Address(value)
    except ValueError:
        return False
    return (
        str(address) == value and address.is_global and not address.is_multicast and not address.is_reserved
        and address not in ipaddress.IPv4Network("192.0.0.0/24")
        and address not in ipaddress.IPv4Network("192.88.99.0/24")
    )


def validate_deployment_data(
    data: Any,
    *,
    strict: bool = False,
    profile: str = "single-host",
    deploy_profile: str | None = None,
) -> list[Issue]:
    """Validate deployment.toml against contract schema + semantic rules."""
    issues: list[Issue] = []
    if not isinstance(data, dict):
        return [_cfg("$", "deployment file must be a TOML table")]

    schema = load_json_file(schema_path())
    validator = Draft202012Validator(schema)
    for err in sorted(validator.iter_errors(data), key=lambda e: list(e.absolute_path)):
        path = ".".join(str(p) for p in err.absolute_path) or "$"
        leaf = tuple(str(p) for p in err.absolute_path)
        if leaf in REMOVED_DEPLOYMENT_KEYS or (len(leaf) >= 1 and leaf in REMOVED_DEPLOYMENT_KEYS):
            hint = REMOVED_HINTS.get(path, "delete it; removed keys have no fallback semantics")
            issues.append(error("CFG040", path, "removed key", hint))
        elif err.validator == "additionalProperties":
            # jsonschema does not expose the offending key directly; recover from the message
            m = re.search(r"'([^']+)' was unexpected", err.message)
            bad = m.group(1) if m else "?"
            full = f"{path}.{bad}" if path not in ("$", "") else bad
            leaf_tuple = tuple(full.split("."))
            if leaf_tuple in REMOVED_DEPLOYMENT_KEYS:
                issues.append(error("CFG040", full, "removed key", REMOVED_HINTS.get(full, "delete it; removed keys have no fallback semantics")))
            else:
                issues.append(error("CFG001", full, "unknown key", "remove it; unknown keys and removed keys are rejected"))
        elif err.validator == "const" and leaf == ("egress", "allow_private_targets"):
            issues.append(error("CFG031", path, "egress.allow_private_targets must remain false", "private/overlay/metadata destinations are always denied for egress-proxy UID 10002"))
        else:
            issues.append(error("CFG001", path, f"schema violation ({err.validator}): {err.message.splitlines()[0]}", "fix the value to match contracts/config/deployment.schema.json"))

    # Explicitly report removed keys even when they are nested inside unknown tables.
    for removed in sorted(_collect_paths(data) & REMOVED_DEPLOYMENT_KEYS):
        dotted = ".".join(removed)
        if not any(i.code == "CFG040" and i.path == dotted for i in issues):
            issues.append(error("CFG040", dotted, "removed key", REMOVED_HINTS.get(dotted, "delete it; removed keys have no fallback semantics")))

    # Secret-looking values are never allowed in deployment.toml.
    for path, text in _walk_strings(data):
        if "-----BEGIN" in text or re.search(r"(?i)(password|secret|token)\s*[=:]", text):
            issues.append(error("CFG050", path or "$", "secret-looking value in deployment.toml", "deployment.toml must not contain secrets; use meshctl bootstrap / host secret files"))

    inst = data.get("instance") if isinstance(data.get("instance"), dict) else {}
    domain = inst.get("domain", "") if isinstance(inst.get("domain"), str) else ""
    hosts: dict[str, str] = {}
    for field, prefix in (
        ("portal_host", "mesh"),
        ("headscale_host", "hs"),
        ("admin_host", "admin"),
        ("internal_host", "internal"),
        ("egress_host", "egress"),
    ):
        default = f"{prefix}.{domain}" if domain else ""
        value = inst.get(field, default)
        if not isinstance(value, str):
            continue
        hosts[field] = value
        if not HOST_RE.fullmatch(value):
            issues.append(error("CFG010", f"instance.{field}", f"{value!r} is not a lowercase hostname", "use a lowercase DNS name without scheme, port, path, or userinfo"))
        elif domain and not value.endswith("." + domain):
            issues.append(error("CFG010", f"instance.{field}", f"{value!r} is not a strict subdomain of instance.domain {domain!r}", f"use <label>.{domain}"))
    if len(set(hosts.values())) != len(hosts) and hosts:
        issues.append(error("CFG011", "instance", "hostnames must be distinct: " + ", ".join(sorted(hosts)), "assign a unique label to each service host"))

    tz = inst.get("timezone", "UTC")
    if isinstance(tz, str) and tz != "UTC":
        try:
            ZoneInfo(tz)
        except (ZoneInfoNotFoundError, ValueError):
            issues.append(error("CFG013", "instance.timezone", f"unknown IANA timezone {tz!r}", "use UTC or a valid IANA zone such as Europe/Berlin"))

    overlay = data.get("overlay") if isinstance(data.get("overlay"), dict) else {}
    v4_text = overlay.get("ipv4_cidr", "100.64.0.0/16")
    v6_text = overlay.get("ipv6_cidr", "fd7a:115c:a1e0::/48")
    try:
        validate_ipv4_cidr(v4_text)
    except (ValueError, TypeError) as exc:
        issues.append(error("CFG014", "overlay.ipv4_cidr", f"{v4_text!r}: {exc}", "choose a /16–/24 network-aligned prefix inside 100.64.0.0/10, e.g. 100.64.0.0/16"))
    try:
        validate_ipv6_cidr(v6_text)
    except (ValueError, TypeError) as exc:
        issues.append(error("CFG015", "overlay.ipv6_cidr", f"{v6_text!r}: {exc}", "choose a /48–/64 network-aligned prefix inside fd7a:115c:a1e0::/48, e.g. fd7a:115c:a1e0::/48"))
    magic = overlay.get("magic_dns_suffix", "mesh.internal")
    if isinstance(magic, str):
        if not magic.endswith(".internal"):
            issues.append(error("CFG012", "overlay.magic_dns_suffix", "must end in .internal", "use a name such as mesh.internal"))
        if domain and (magic == domain or magic.endswith("." + domain)):
            issues.append(error("CFG012", "overlay.magic_dns_suffix", "must not be under instance.domain", "use a separate .internal suffix"))
        if magic in hosts.values():
            issues.append(error("CFG012", "overlay.magic_dns_suffix", "must not equal a service hostname", "use a separate .internal suffix"))

    ports = data.get("ports") if isinstance(data.get("ports"), dict) else {}
    http_p = ports.get("http", 80)
    https_p = ports.get("https", 443)
    hy2_p = ports.get("hy2_udp", 443)
    stun_p = ports.get("stun_udp", 3478)
    socks_tcp = ports.get("socks_tcp", 21080)
    metrics_p = ports.get("egress_metrics", 9100)
    tcp_ports = {"ports.http": http_p, "ports.https": https_p, "ports.socks_tcp": socks_tcp, "ports.egress_metrics": metrics_p}
    if http_p == https_p:
        issues.append(error("CFG016", "ports", "ports.http and ports.https must differ", "use different TCP ports"))
    if len(set(tcp_ports.values())) != len(tcp_ports):
        issues.append(error("CFG016", "ports", f"TCP ports must be distinct: {tcp_ports}", "assign distinct TCP ports"))
    udp_ports = {"ports.hy2_udp": hy2_p}
    if stun_p != 0:
        udp_ports["ports.stun_udp"] = stun_p
    if len(set(udp_ports.values())) != len(udp_ports):
        issues.append(error("CFG016", "ports", f"UDP ports must be distinct: {udp_ports}", "HY2 and STUN must not share a UDP port"))
    # TCP and UDP may share a numeric port (Caddy 443/tcp coexists with HY2 443/udp), so only
    # same-transport conflicts are rejected. SOCKS UDP relay range must be a valid, sorted range.
    socks_range = ports.get("socks_udp_range", "21100-21199")
    if isinstance(socks_range, str):
        m = re.fullmatch(r"([0-9]{1,5})-([0-9]{1,5})", socks_range)
        if not m or not (1 <= int(m.group(1)) <= int(m.group(2)) <= 65535):
            issues.append(error("CFG016", "ports.socks_udp_range", f"{socks_range!r} is not a valid port range", "use <start>-<end> within 1-65535 with start <= end"))
        elif stun_p and int(m.group(1)) <= stun_p <= int(m.group(2)):
            issues.append(error("CFG016", "ports.socks_udp_range", "overlaps ports.stun_udp", "choose a disjoint relay range"))
        elif int(m.group(1)) <= hy2_p <= int(m.group(2)):
            issues.append(error("CFG016", "ports.socks_udp_range", "overlaps ports.hy2_udp", "choose a disjoint relay range"))
    if isinstance(socks_tcp, int) and isinstance(stun_p, int) and socks_tcp == stun_p:
        pass  # TCP vs UDP: distinct transports, allowed

    traffic = data.get("traffic") if isinstance(data.get("traffic"), dict) else {}
    sample = traffic.get("sample_seconds", 2)
    try:
        stale = parse_duration(traffic.get("collector_stale_after", "8s"))
        if isinstance(sample, int) and stale < 3 * sample:
            issues.append(error("CFG020", "traffic.collector_stale_after", f"{traffic.get('collector_stale_after')} is less than 3 x sample_seconds ({3 * sample}s)", "use at least 3 x traffic.sample_seconds, e.g. 8s"))
    except ValueError:
        pass  # schema pattern catches malformed durations
    retention = traffic.get("retention") if isinstance(traffic.get("retention"), dict) else {}
    try:
        raw_s = parse_duration(retention.get("raw", "15m"))
        minute_s = parse_duration(retention.get("minute", "25h"))
        hour_s = parse_duration(retention.get("hour", "31d"))
        if not (raw_s <= minute_s <= hour_s):
            issues.append(error("CFG021", "traffic.retention", "retention must satisfy raw <= minute <= hour", "e.g. raw=15m, minute=25h, hour=31d"))
    except ValueError:
        pass
    qcd = traffic.get("quota_cycle_day", 4)
    if isinstance(qcd, int) and not (1 <= qcd <= 28):
        issues.append(error("CFG020", "traffic.quota_cycle_day", "must be 1-28", "choose a day of month that exists in every month"))

    profiles = data.get("profiles") if isinstance(data.get("profiles"), dict) else {}
    try:
        refresh = parse_duration(profiles.get("refresh_interval", "1h"))
        if not (900 <= refresh <= 86400):
            issues.append(error("CFG022", "profiles.refresh_interval", "must be between 15m and 24h", "use e.g. 1h"))
    except ValueError:
        pass
    resolver = profiles.get("resolver_ip")
    if resolver not in (None, "") and not valid_profile_resolver(resolver):
        issues.append(error("CFG022", "profiles.resolver_ip", "must be a public unicast IPv4 resolver", "set a trusted DNS address or leave empty to disable mobile issuance"))
    tdir = profiles.get("template_dir", "/etc/ownmesh/profiles")
    problem = _check_absolute_local_path(tdir)
    if problem:
        issues.append(error("CFG023", "profiles.template_dir", problem, "use an absolute local path such as /etc/ownmesh/profiles"))

    paths = data.get("paths") if isinstance(data.get("paths"), dict) else {}
    for key, default in (("state_root", "/srv/ownmesh"), ("backup_dir", "/srv/ownmesh/backups"), ("secrets_dir", "/srv/ownmesh/secrets")):
        value = paths.get(key, default)
        problem = _check_absolute_local_path(value)
        if problem:
            issues.append(error("CFG023", f"paths.{key}", problem, "use an absolute local path without '..'"))
    state_root = paths.get("state_root", "/srv/ownmesh")
    backup_dir = paths.get("backup_dir", f"{state_root.rstrip('/')}/backups")
    secrets_dir = paths.get("secrets_dir", f"{state_root.rstrip('/')}/secrets")
    if isinstance(backup_dir, str) and isinstance(secrets_dir, str):
        b = backup_dir.rstrip("/") + "/"
        s = secrets_dir.rstrip("/") + "/"
        if b == s or b.startswith(s):
            issues.append(error("CFG024", "paths.backup_dir", "must not be inside paths.secrets_dir", "store backups outside the secrets tree"))

    egress = data.get("egress") if isinstance(data.get("egress"), dict) else {}
    if egress.get("allow_private_targets", False) is not False:
        if not any(i.code == "CFG031" for i in issues):
            issues.append(error("CFG031", "egress.allow_private_targets", "must remain false", "egress-proxy UID 10002 always denies loopback/private/overlay/metadata destinations"))
    tls = data.get("tls") if isinstance(data.get("tls"), dict) else {}
    acme = tls.get("acme") if isinstance(tls.get("acme"), dict) else {}
    provider = tls.get("provider", "acme")
    mode = acme.get("mode", "wildcard-dns-01")
    if mode != "wildcard-dns-01":
        issues.append(error("CFG032", "tls.acme.mode", f"unsupported ACME mode {mode!r}", "only wildcard-dns-01 is supported"))
    dns_provider = acme.get("dns_provider", "rfc2136")
    if provider == "acme" and dns_provider not in SUPPORTED_DNS_PROVIDERS:
        issues.append(error("CFG032", "tls.acme.dns_provider", f"{dns_provider!r} is not compiled into the selected Caddy image", f"supported providers in this meshctl build: {sorted(SUPPORTED_DNS_PROVIDERS)}"))

    control = data.get("control") if isinstance(data.get("control"), dict) else {}
    internal_url = control.get("internal_url", f"https://{hosts.get('internal_host', 'internal.example.test')}")
    if isinstance(internal_url, str):
        m = INTERNAL_URL_RE.fullmatch(internal_url)
        if not m:
            issues.append(error("CFG034", "control.internal_url", f"{internal_url!r} is not a canonical https origin", "use https://<internal_host>"))
        elif hosts.get("internal_host") and m.group(1) != hosts["internal_host"]:
            issues.append(error("CFG034", "control.internal_url", f"host {m.group(1)!r} must equal instance.internal_host {hosts['internal_host']!r}", "use https://<internal_host>"))
    egress_auth = control.get("egress_auth_url")
    effective_auth = egress_auth or (f"{internal_url}/internal/v1/egress/auth" if profile != "single-host" else "http://127.0.0.1:8002/internal/v1/egress/auth")
    if isinstance(effective_auth, str) and not EGRESS_AUTH_URL_RE.fullmatch(effective_auth):
        issues.append(error("CFG034", "control.egress_auth_url", "must be loopback http://127.0.0.1:<port>/internal/v1/egress/auth or https://<internal_host>/internal/v1/egress/auth", "single-host: http://127.0.0.1:8002/internal/v1/egress/auth; split: ${control.internal_url}/internal/v1/egress/auth"))
    if isinstance(effective_auth, str):
        if profile == "single-host" and egress_auth is not None and not effective_auth.startswith("http://127.0.0.1:"):
            issues.append(error("CFG034", "control.egress_auth_url", "single-host egress auth must use loopback 127.0.0.1:8002", "use http://127.0.0.1:8002/internal/v1/egress/auth"))
        if profile in ("control", "egress") and egress_auth is not None and effective_auth != f"{internal_url}/internal/v1/egress/auth":
            issues.append(error("CFG034", "control.egress_auth_url", "split profiles must use https://<internal_host>/internal/v1/egress/auth", f"set control.egress_auth_url = \"{internal_url}/internal/v1/egress/auth\""))
        if egress_auth is None and profile in ("control", "egress") and isinstance(effective_auth, str) and effective_auth.startswith("http://127.0.0.1"):
            pass
    audit = control.get("audit_retention_days", 180)
    if isinstance(audit, int) and not (audit == 0 or 30 <= audit <= 3650):
        issues.append(error("CFG033", "control.audit_retention_days", "must be 0 or 30-3650", "use 0 to disable or a value in 30..3650"))

    if strict:
        # Strict checks that need no host filesystem: supported providers, egress constraints, and
        # an always-false private-target matrix. Image-ref and compose checks happen in render_and_verify.
        if data.get("egress", {}).get("tls_mode", "pinned-self-signed") not in ("pinned-self-signed", "acme"):
            issues.append(error("CFG032", "egress.tls_mode", "unsupported mode", "use pinned-self-signed or acme"))
    return issues


def validate_deployment_file(path: Path, *, strict: bool = False, profile: str = "single-host") -> tuple[dict[str, Any] | None, list[Issue]]:
    try:
        data = load_deployment(path)
    except MeshctlError as exc:
        return None, [error(exc.code, "$", exc.message, exc.hint)]
    return data, validate_deployment_data(data, strict=strict, profile=profile)


# ---------------------------------------------------------------------------
# deployment.toml -> control.toml mapping
# ---------------------------------------------------------------------------

def _duration_or(value: Any, default: str) -> int:
    try:
        return parse_duration(value if isinstance(value, str) else default)
    except ValueError:
        return parse_duration(default)


def build_control_config(dep: dict[str, Any]) -> dict[str, Any]:
    """Derive the full non-secret control.toml model from deployment.toml (contracts/config/README)."""
    inst = dep.get("instance", {})
    domain = inst.get("domain", "example.test")
    portal_host = inst.get("portal_host", f"mesh.{domain}")
    hs_host = inst.get("headscale_host", f"hs.{domain}")
    admin_host = inst.get("admin_host", f"admin.{domain}")
    internal_host = inst.get("internal_host", f"internal.{domain}")
    egress_host = inst.get("egress_host", f"egress.{domain}" if domain else "")
    overlay = dep.get("overlay", {})
    v4 = overlay.get("ipv4_cidr", "100.64.0.0/16")
    v6 = overlay.get("ipv6_cidr", "fd7a:115c:a1e0::/48")
    traffic = dep.get("traffic", {})
    ret = traffic.get("retention", {})
    profiles = dep.get("profiles", {})
    control = dep.get("control", {})
    features = dep.get("features", {})
    internal_url = control.get("internal_url", f"https://{internal_host}")

    cfg: dict[str, Any] = {
        "server": {
            "public_origin": f"https://{admin_host}",
            "portal_origin": f"https://{portal_host}",
            "internal_origin": internal_url,
            "headscale_url": f"https://{hs_host}",
            "socket_path": "/run/ownmesh/control/app.sock",
            "egress_auth_bind": "127.0.0.1:8002",
            "ops_bind": "127.0.0.1:8003",
            "max_body_bytes": 32768,
            "request_timeout_s": 15,
            "shutdown_grace_s": 12,
        },
        "secrets": {"dir": "/run/secrets", "state_dir": "/var/lib/ownmesh/secrets"},
        "db": {
            "path": "/var/lib/ownmesh/control.db",
            "busy_timeout_ms": 5000,
            "readers": 4,
            "wal_autocheckpoint": 1000,
            "backup_dir": "/var/lib/ownmesh/backups",
            "backup_keep": 7,
            "auto_migrate": False,
        },
        "security": {
            "session_ttl_s": 28800,
            "session_idle_s": 7200,
            "session_fresh_s": 300,
            "max_sessions": 128,
            "max_challenges_per_device": 12,
            "max_trusted_keys": 8,
            "challenge_ttl_s": 90,
            "host_policy_ttl_s": 120,
            "password_ticket_ttl_s": 45,
        },
        "mesh": {
            "cidrs": [v4, v6],
            "inventory_refresh_s": 15,
            "inventory_stale_s": 45,
            "health_probe_interval_s": 30,
            "health_timeout_s": 3,
        },
        "headscale": {"base_url": "http://127.0.0.1:8080", "timeout_s": 2.0, "retries": 1, "circuit_open_s": 15},
        "egress": {
            "enabled": bool(features.get("egress", False)),
            "hy2_host": egress_host,
            "hy2_port": dep.get("ports", {}).get("hy2_udp", 443),
            "socks_port": dep.get("ports", {}).get("socks_tcp", 21080),
            # pending until an authenticated egress registration commits; never invent a URL/pin
            "metrics_url": "",
            "spki_sha256": "",
            "timeout_s": 1.5,
            "stale_after_s": _duration_or(traffic.get("collector_stale_after"), "8s"),
            "kick_timeout_s": 2.0,
            "max_backfill": 8,
        },
        "traffic": {
            "collector_interval_s": traffic.get("sample_seconds", 2),
            "cleanup_interval_s": 300,
            "retention_raw_s": _duration_or(ret.get("raw"), "15m"),
            "retention_minute_s": _duration_or(ret.get("minute"), "25h"),
            "retention_hour_s": _duration_or(ret.get("hour"), "31d"),
            "min_bucket_coverage": 0.90,
            "max_streams": 12,
            "heartbeat_s": 15,
            "stream_queue": 4,
        },
        "subscription": {
            "resolver_ip": profiles.get("resolver_ip", ""),
            "templates_dir": profiles.get("template_dir", "/etc/ownmesh/profiles"),
            "cache_entries": 256,
            "cache_ttl_s": 86400,
            "warm_on_start": True,
            "refresh_interval_s": _duration_or(profiles.get("refresh_interval"), "1h"),
        },
        "rate_limit": {
            "window_s": 60,
            "login_failures_per_source": 6,
            "login_failures_total": 30,
            "pairing_creations_per_device": 20,
            "api_per_session": 600,
            "actions_per_session": 60,
            "portal_per_ip": 60,
            "portal_per_token": 120,
            "bootstrap_per_ip": 60,
            "internal_auth_per_service": 1200,
        },
        "retention": {
            "audit_days": control.get("audit_retention_days", 180),
            "revoked_device_days": 30,
            "idempotency_hours": 24,
            "outbox_days": 14,
        },
        "logging": {"level": "info", "format": "json", "access_log": True},
        "metrics": {"enabled": True},
        "development": {"insecure_http": False, "dev_bind": "", "fake_headscale": False, "seed_demo": False},
    }
    return cfg


def validate_control_data(control: dict[str, Any]) -> list[Issue]:
    """Validate rendered control.toml against contracts/config/control.schema.json + semantics."""
    issues: list[Issue] = []
    schema = load_json_file(control_schema_path())
    validator = Draft202012Validator(schema)
    for err in sorted(validator.iter_errors(control), key=lambda e: list(e.absolute_path)):
        path = ".".join(str(p) for p in err.absolute_path) or "$"
        issues.append(error("CFG101", f"control.{path}", f"schema violation ({err.validator}): {err.message.splitlines()[0]}", "fix the render mapping"))
    server = control.get("server", {})
    origins = [server.get(k) for k in ("public_origin", "portal_origin", "internal_origin", "headscale_url")]
    if len(set(origins)) != 4:
        issues.append(error("CFG102", "control.server", "the four origins public_origin, portal_origin, internal_origin, headscale_url must be distinct", "assign distinct hostnames"))
    for key, origin in zip(("public_origin", "portal_origin", "internal_origin", "headscale_url"), origins):
        if not isinstance(origin, str) or not origin.startswith("https://"):
            issues.append(error("CFG102", f"control.server.{key}", "must be an https origin", "rendered origins use https"))
    if server.get("egress_auth_bind") == server.get("ops_bind"):
        issues.append(error("CFG103", "control.server", "egress_auth_bind and ops_bind must differ", "use 127.0.0.1:8002 and 127.0.0.1:8003"))
    for key in ("egress_auth_bind", "ops_bind"):
        if not re.fullmatch(r"127\.0\.0\.1:[1-9][0-9]{0,4}", str(server.get(key, ""))):
            issues.append(error("CFG103", f"control.server.{key}", "must be a 127.0.0.1 ip:port", "loopback only"))
    if server.get("socket_path") != "/run/ownmesh/control/app.sock":
        issues.append(error("CFG103", "control.server.socket_path", "must be /run/ownmesh/control/app.sock", "fixed listener matrix"))
    mesh = control.get("mesh", {})
    cidrs = mesh.get("cidrs", [])
    if not cidrs or len(cidrs) > 2:
        issues.append(error("CFG104", "control.mesh.cidrs", "must contain 1-2 CIDRs (IPv4 first, optional IPv6)", "rendered from overlay.ipv4_cidr/ipv6_cidr"))
    else:
        try:
            validate_ipv4_cidr(cidrs[0])
        except (ValueError, TypeError):
            issues.append(error("CFG104", "control.mesh.cidrs", "first CIDR must be a supported IPv4 overlay prefix", "see overlay.ipv4_cidr"))
        if len(cidrs) == 2:
            try:
                validate_ipv6_cidr(cidrs[1])
            except (ValueError, TypeError):
                issues.append(error("CFG105", "control.mesh.cidrs", "second CIDR must be a supported IPv6 overlay prefix", "see overlay.ipv6_cidr"))
    if 0 < float(mesh.get("inventory_stale_s", 45)) < 2 * float(mesh.get("inventory_refresh_s", 15)):
        issues.append(error("CFG106", "control.mesh", "inventory_stale_s must be >= 2 x inventory_refresh_s", "keep the default 15/45"))
    sec = control.get("security", {})
    if not (sec.get("session_idle_s", 7200) <= sec.get("session_ttl_s", 28800) <= 604800):
        issues.append(error("CFG107", "control.security", "session_idle_s <= session_ttl_s <= 7 days required", "keep defaults"))
    egress = control.get("egress", {})
    if egress.get("enabled"):
        spki = egress.get("spki_sha256", "")
        if spki and not re.fullmatch(r"[A-Za-z0-9_-]{43}", spki):
            issues.append(error("CFG108", "control.egress.spki_sha256", "must be empty while pending or a 43-char unpadded base64url pin", "rendered pins come from egress registration"))
        url = egress.get("metrics_url", "")
        if url and not re.fullmatch(r"https://[a-z0-9.-]+(:[0-9]{1,5})?/traffic", url):
            issues.append(error("CFG108", "control.egress.metrics_url", "must be empty while pending or an https /traffic URL", "rendered URLs come from egress registration"))
    sub = control.get("subscription", {})
    if sub.get("resolver_ip") and not valid_profile_resolver(sub["resolver_ip"]):
        issues.append(error("CFG109", "control.subscription.resolver_ip", "must be a public unicast IPv4 resolver", "check profiles.resolver_ip"))
    if not (900 <= sub.get("refresh_interval_s", 3600) <= 86400):
        issues.append(error("CFG109", "control.subscription.refresh_interval_s", "must be 900-86400 seconds", "profiles.refresh_interval is 15m-24h"))
    return issues


# ---------------------------------------------------------------------------
# TOML serializer
# ---------------------------------------------------------------------------

def _toml_key(key: str) -> str:
    if re.fullmatch(r"[A-Za-z0-9_-]+", key):
        return key
    return json.dumps(key)


def _toml_value(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int,)):
        return str(value)
    if isinstance(value, float):
        if value != value or value in (float("inf"), float("-inf")):
            raise ValueError("non-finite float in TOML output")
        return repr(value)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, list):
        return "[" + ", ".join(_toml_value(v) for v in value) + "]"
    if isinstance(value, dict):
        return "{ " + ", ".join(f"{_toml_key(k)} = {_toml_value(v)}" for k, v in value.items()) + " }"
    raise TypeError(f"unsupported TOML value: {type(value).__name__}")


def toml_dumps(value: dict[str, Any], *, header_comment: str = "") -> str:
    lines: list[str] = []
    if header_comment:
        for line in header_comment.rstrip("\n").splitlines():
            lines.append(f"# {line}" if line else "#")

    def emit_table(table: dict[str, Any], prefix: list[str]) -> None:
        scalars = [(k, v) for k, v in table.items() if not isinstance(v, dict)]
        subtables = [(k, v) for k, v in table.items() if isinstance(v, dict)]
        if prefix:
            if lines and lines[-1] != "":
                lines.append("")
            lines.append("[" + ".".join(_toml_key(p) for p in prefix) + "]")
        for k, v in scalars:
            lines.append(f"{_toml_key(k)} = {_toml_value(v)}")
        for k, v in subtables:
            emit_table(v, prefix + [k])

    emit_table(value, [])
    return "\n".join(lines).rstrip() + "\n"


# ---------------------------------------------------------------------------
# runtime service config renderers
# ---------------------------------------------------------------------------

def render_control_toml(dep: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    control = build_control_config(dep)
    header = (
        "OwnMesh control.toml — generated by meshctl config render; do not edit by hand.\n"
        "Non-secret runtime configuration only. Validated against contracts/config/control.schema.json.\n"
        "Secrets live under secrets.dir (/run/secrets) and secrets.state_dir (/var/lib/ownmesh/secrets).\n"
        "Precedence: MESH__<SECTION>__<KEY> environment > TOML > default. Unknown keys fail startup.\n"
        "egress.metrics_url/spki_sha256 stay empty while egress.phase=pending; control fills them from registration."
    )
    return toml_dumps(control, header_comment=header), control


def max_body_default() -> int:
    return 32768


def deployment_lock_digest(dep: dict[str, Any]) -> str:
    payload = {"schema": 1, "deployment": dep, "renderer": f"meshctl-{__version__}"}
    return "sha256:" + sha256_hex(canonical_json(payload).encode("utf-8"))
