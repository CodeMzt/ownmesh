"""Control-plane configuration: TOML plus ``MESH__*`` environment overlay.

Validation follows docs/design/02 §3.1 and contracts/config/control.schema.json.
Unknown and removed keys fail startup. Secret values never come from this file
or the environment; only the paths to secret volumes live here.
"""

from __future__ import annotations

import copy
import ipaddress
import json
import re
import tomllib
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator


class ConfigError(ValueError):
    """Configuration is invalid or contains unknown/removed keys."""


_HOST_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*$")
_WIN_ABS_RE = re.compile(r"^[A-Za-z]:[\\/]")

REMOVED_KEYS: dict[str, set[str]] = {
    "server": {
        "bind",
        "port",
        "internal_bind",
        "internal_port",
        "behind_proxy",
        "trusted_proxies",
    },
    "mesh": {"address_index_min", "address_index_max"},
    "db": {"backup_schedule_s", "backup_freeze_timeout_s"},
}


def _is_abs_path(value: str) -> bool:
    return bool(value) and (value.startswith("/") or bool(_WIN_ABS_RE.match(value)))


def _parse_origin(value: str, *, allow_http: bool, label: str) -> tuple[str, str]:
    if not isinstance(value, str) or not value or value != value.strip():
        raise ValueError(f"{label}: not a canonical origin")
    if "?" in value or "#" in value or "@" in value:
        raise ValueError(f"{label}: origin must not contain query, fragment, or userinfo")
    parts = urlsplit(value)
    if parts.scheme not in ("https", "http"):
        raise ValueError(f"{label}: origin must use https")
    if parts.scheme == "http" and not allow_http:
        raise ValueError(f"{label}: http origins require development.insecure_http=true")
    if parts.username is not None or parts.password is not None:
        raise ValueError(f"{label}: userinfo is not allowed")
    if parts.path not in ("",) or parts.query or parts.fragment:
        raise ValueError(f"{label}: origin must not have a path, query, or fragment")
    host = (parts.hostname or "").lower()
    if not host or host != parts.hostname:
        raise ValueError(f"{label}: host must be canonical lowercase")
    try:
        port = parts.port
    except ValueError as exc:
        raise ValueError(f"{label}: invalid port") from exc
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
        if not _HOST_RE.fullmatch(host):
            raise ValueError(f"{label}: invalid hostname") from None
    if parts.scheme == "http":
        loopback = (ip is not None and ip.is_loopback) or host == "localhost"
        if not loopback:
            raise ValueError(f"{label}: http origins are limited to loopback with development.insecure_http=true")
    if port is not None and port == (443 if parts.scheme == "https" else 80):
        raise ValueError(f"{label}: default ports must be omitted")
    host_out = f"[{host}]" if ip is not None and ip.version == 6 else host
    netloc = f"{host_out}:{port}" if port is not None else host_out
    if parts.netloc.lower() != netloc:
        raise ValueError(f"{label}: origin is not canonical")
    canonical = f"{parts.scheme}://{netloc}"
    if canonical != value:
        raise ValueError(f"{label}: origin is not canonical")
    return canonical, host


def _parse_loopback_bind(value: str, *, label: str, allow_empty: bool = False) -> tuple[str, int] | None:
    if value == "" and allow_empty:
        return None
    if not value:
        raise ValueError(f"{label}: bind address is required")
    host: str
    port_s: str
    if value.startswith("["):
        m = re.fullmatch(r"\[([^\]]+)\]:(\d{1,5})", value)
        if not m:
            raise ValueError(f"{label}: expected ip:port")
        host, port_s = m.group(1), m.group(2)
    else:
        if value.count(":") != 1:
            raise ValueError(f"{label}: expected ip:port")
        host, port_s = value.rsplit(":", 1)
        if not re.fullmatch(r"\d{1,5}", port_s):
            raise ValueError(f"{label}: invalid port")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError as exc:
        raise ValueError(f"{label}: must be a loopback IP literal") from exc
    if not ip.is_loopback:
        raise ValueError(f"{label}: must be a loopback IP literal")
    port = int(port_s)
    if not 1 <= port <= 65535:
        raise ValueError(f"{label}: invalid port")
    return host, port


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", validate_assignment=False)


class ServerSettings(_Model):
    public_origin: str
    portal_origin: str
    internal_origin: str
    headscale_url: str
    socket_path: str = "/run/ownmesh/control/app.sock"
    egress_auth_bind: str = "127.0.0.1:8002"
    ops_bind: str = "127.0.0.1:8003"
    max_body_bytes: int = Field(default=32768, ge=1024, le=1048576)
    request_timeout_s: float = Field(default=15, ge=1, le=120)
    shutdown_grace_s: int = Field(default=12, ge=1, le=60)

    @field_validator("socket_path")
    @classmethod
    def _socket_abs(cls, v: str) -> str:
        if not _is_abs_path(v):
            raise ValueError("socket_path must be absolute")
        return v


class SecretsSettings(_Model):
    dir: str = "/run/secrets"
    state_dir: str = "/var/lib/ownmesh/secrets"

    @field_validator("dir", "state_dir")
    @classmethod
    def _abs(cls, v: str) -> str:
        if not _is_abs_path(v):
            raise ValueError("secret paths must be absolute")
        return v


class DbSettings(_Model):
    path: str = "/var/lib/ownmesh/control.db"
    busy_timeout_ms: int = Field(default=5000, ge=100, le=60000)
    readers: int = Field(default=4, ge=1, le=16)
    wal_autocheckpoint: int = Field(default=1000, ge=100, le=100000)
    backup_dir: str = "/var/lib/ownmesh/backups"
    backup_keep: int = Field(default=7, ge=0, le=365)
    auto_migrate: bool = False

    @field_validator("path", "backup_dir")
    @classmethod
    def _abs(cls, v: str) -> str:
        if not _is_abs_path(v):
            raise ValueError("db paths must be absolute")
        return v


class SecuritySettings(_Model):
    session_ttl_s: int = Field(default=28800, ge=60, le=604800)
    session_idle_s: int = Field(default=7200, ge=60, le=604800)
    session_fresh_s: int = Field(default=300, ge=60, le=900)
    max_sessions: int = Field(default=128, ge=8, le=1024)
    max_challenges_per_device: int = Field(default=12, ge=1, le=64)
    max_trusted_keys: int = Field(default=8, ge=1, le=64)
    challenge_ttl_s: int = Field(default=90, ge=30, le=300)
    host_policy_ttl_s: int = Field(default=120, ge=60, le=300)
    password_ticket_ttl_s: int = Field(default=45, ge=30, le=120)


class MeshSettings(_Model):
    cidrs: list[str] = Field(min_length=1, max_length=2)
    inventory_refresh_s: int = Field(default=15, ge=5, le=300)
    inventory_stale_s: int = Field(default=45, ge=10, le=3600)
    health_probe_interval_s: int = Field(default=30, ge=10, le=300)
    health_timeout_s: int = Field(default=3, ge=1, le=10)


class HeadscaleSettings(_Model):
    base_url: str = "http://127.0.0.1:8080"
    timeout_s: float = Field(default=2.0, ge=0.2, le=10)
    retries: int = Field(default=1, ge=0, le=2)
    circuit_open_s: int = Field(default=15, ge=5, le=120)


class EgressSettings(_Model):
    enabled: bool = False
    hy2_host: str = ""
    hy2_port: int = Field(default=443, ge=1, le=65535, strict=True)
    socks_port: int = Field(default=21080, ge=1, le=65535, strict=True)
    metrics_url: str = ""
    spki_sha256: str = ""
    timeout_s: float = Field(default=1.5, ge=0.2, le=5)
    stale_after_s: int = Field(default=8, ge=3, le=3600)
    kick_timeout_s: float = Field(default=2, ge=0.2, le=10)
    max_backfill: int = Field(default=8, ge=0, le=16)

    @field_validator("hy2_host")
    @classmethod
    def _hostname(cls, v: str) -> str:
        if v and not valid_profile_host(v):
            raise ValueError("egress.hy2_host must be a lowercase DNS name without a scheme, port or path")
        return v


class TrafficSettings(_Model):
    collector_interval_s: float = Field(default=2, ge=1, le=10)
    cleanup_interval_s: int = Field(default=300, ge=60, le=3600)
    retention_raw_s: int = Field(default=900, ge=60, le=7200)
    retention_minute_s: int = Field(default=90000, ge=3600, le=604800)
    retention_hour_s: int = Field(default=2678400, ge=86400, le=7776000)
    min_bucket_coverage: float = Field(default=0.90, ge=0.5, le=1.0)
    max_streams: int = Field(default=12, ge=1, le=128)
    heartbeat_s: int = Field(default=15, ge=5, le=60)
    stream_queue: int = Field(default=4, ge=1, le=32)


class SubscriptionSettings(_Model):
    resolver_ip: str = ""
    templates_dir: str = "/usr/share/ownmesh/templates"
    cache_entries: int = Field(default=256, ge=16, le=4096)
    cache_ttl_s: int = Field(default=86400, ge=60, le=604800)
    warm_on_start: bool = True
    refresh_interval_s: int = Field(default=3600, ge=900, le=86400)

    @field_validator("resolver_ip")
    @classmethod
    def _resolver(cls, v: str) -> str:
        if v and not valid_profile_resolver(v):
            raise ValueError("subscription.resolver_ip must be a public unicast IPv4 address")
        return v

    @field_validator("templates_dir")
    @classmethod
    def _abs(cls, v: str) -> str:
        if not _is_abs_path(v):
            raise ValueError("templates_dir must be absolute")
        return v


class RateLimitSettings(_Model):
    window_s: int = Field(default=60, ge=10, le=3600)
    login_failures_per_source: int = Field(default=6, ge=1, le=10000)
    login_failures_total: int = Field(default=30, ge=1, le=100000)
    pairing_creations_per_device: int = Field(default=20, ge=1, le=10000)
    api_per_session: int = Field(default=600, ge=1, le=100000)
    actions_per_session: int = Field(default=60, ge=1, le=100000)
    portal_per_ip: int = Field(default=60, ge=1, le=100000)
    portal_per_token: int = Field(default=120, ge=1, le=100000)
    bootstrap_per_ip: int = Field(default=60, ge=1, le=100000)
    internal_auth_per_service: int = Field(default=1200, ge=1, le=1000000)


class RetentionSettings(_Model):
    audit_days: int = 180
    revoked_device_days: int = Field(default=30, ge=1, le=365)
    idempotency_hours: int = Field(default=24, ge=1, le=168)
    outbox_days: int = Field(default=14, ge=1, le=90)

    @field_validator("audit_days")
    @classmethod
    def _audit_days(cls, v: int) -> int:
        if v != 0 and not 30 <= v <= 3650:
            raise ValueError("audit_days must be 0 (keep forever) or 30..3650")
        return v


class LoggingSettings(_Model):
    level: Literal["debug", "info", "warning", "error"] = "info"
    format: Literal["json", "text"] = "json"
    access_log: bool = True


class MetricsSettings(_Model):
    enabled: bool = True


class DevelopmentSettings(_Model):
    insecure_http: bool = False
    dev_bind: str = ""
    fake_headscale: bool = False
    seed_demo: bool = False


class Settings(_Model):
    server: ServerSettings
    secrets: SecretsSettings = Field(default_factory=SecretsSettings)
    db: DbSettings = Field(default_factory=DbSettings)
    security: SecuritySettings = Field(default_factory=SecuritySettings)
    mesh: MeshSettings
    headscale: HeadscaleSettings = Field(default_factory=HeadscaleSettings)
    egress: EgressSettings = Field(default_factory=EgressSettings)
    traffic: TrafficSettings = Field(default_factory=TrafficSettings)
    subscription: SubscriptionSettings = Field(default_factory=SubscriptionSettings)
    rate_limit: RateLimitSettings = Field(default_factory=RateLimitSettings)
    retention: RetentionSettings = Field(default_factory=RetentionSettings)
    logging: LoggingSettings = Field(default_factory=LoggingSettings)
    metrics: MetricsSettings = Field(default_factory=MetricsSettings)
    development: DevelopmentSettings = Field(default_factory=DevelopmentSettings)

    @model_validator(mode="after")
    def _cross_field(self) -> Settings:
        insecure = self.development.insecure_http
        origins: dict[str, str] = {}
        hosts: list[str] = []
        for name in ("public_origin", "portal_origin", "internal_origin", "headscale_url"):
            raw = getattr(self.server, name)
            try:
                canonical, host = _parse_origin(raw, allow_http=insecure, label=f"server.{name}")
            except ValueError as exc:
                raise ValueError(str(exc)) from exc
            origins[name] = canonical
            hosts.append(host)
        if len(set(origins.values())) != 4 or len(set(hosts)) != 4:
            raise ValueError("server.public_origin, portal_origin, internal_origin, and headscale_url must be four distinct origins/hosts")
        if self.egress.hy2_host in (hosts[0], hosts[2]):
            raise ValueError("egress.hy2_host cannot be an overlay-only management host")
        _parse_loopback_bind(self.server.egress_auth_bind, label="server.egress_auth_bind")
        _parse_loopback_bind(self.server.ops_bind, label="server.ops_bind")
        if self.server.egress_auth_bind == self.server.ops_bind:
            raise ValueError("server.egress_auth_bind and server.ops_bind must differ")
        _parse_loopback_bind(self.development.dev_bind, label="development.dev_bind", allow_empty=True)

        if not (self.security.session_idle_s <= self.security.session_ttl_s <= 7 * 86400):
            raise ValueError("security.session_ttl_s must be >= session_idle_s and <= 7 days")
        if self.mesh.inventory_stale_s < 2 * self.mesh.inventory_refresh_s:
            raise ValueError("mesh.inventory_stale_s must be >= 2 x mesh.inventory_refresh_s")

        nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        for raw in self.mesh.cidrs:
            try:
                net = ipaddress.ip_network(raw, strict=True)
            except ValueError as exc:
                raise ValueError(f"mesh.cidrs: invalid CIDR {raw!r}: {exc}") from exc
            if str(net) != raw:
                raise ValueError(f"mesh.cidrs: CIDR {raw!r} is not canonical")
            nets.append(net)
        if not isinstance(nets[0], ipaddress.IPv4Network):
            raise ValueError("mesh.cidrs: IPv4 prefix must be first")
        v4 = nets[0]
        if not v4.subnet_of(ipaddress.ip_network("100.64.0.0/10")) or not 16 <= v4.prefixlen <= 24:
            raise ValueError("mesh.cidrs: IPv4 must be inside 100.64.0.0/10 with prefix /16-/24")
        if len(nets) == 2:
            v6 = nets[1]
            if not isinstance(v6, ipaddress.IPv6Network):
                raise ValueError("mesh.cidrs: optional second prefix must be IPv6")
            if not v6.subnet_of(ipaddress.ip_network("fd7a:115c:a1e0::/48")) or not 48 <= v6.prefixlen <= 64:
                raise ValueError("mesh.cidrs: IPv6 must be inside fd7a:115c:a1e0::/48 with prefix /48-/64")

        if self.headscale.base_url:
            try:
                _parse_headscale_base(self.headscale.base_url)
            except ValueError as exc:
                raise ValueError(str(exc)) from exc
        if self.egress.metrics_url:
            try:
                _parse_metrics_url(self.egress.metrics_url)
            except ValueError as exc:
                raise ValueError(str(exc)) from exc
        if self.egress.spki_sha256:
            _parse_b64url_32(self.egress.spki_sha256, "egress.spki_sha256")

        if self.development.fake_headscale and not insecure:
            raise ValueError("development.fake_headscale requires development.insecure_http=true")
        if self.development.seed_demo and not insecure:
            raise ValueError("development.seed_demo requires development.insecure_http=true")
        if self.db.auto_migrate and not insecure:
            raise ValueError("db.auto_migrate=true requires development.insecure_http=true")
        return self


def valid_profile_host(value: str) -> bool:
    return bool(
        isinstance(value, str) and "." in value and len(value) <= 253 and _HOST_RE.fullmatch(value)
        and all(len(part) <= 63 for part in value.split(".")) and not value.rsplit(".", 1)[-1].isdigit()
    )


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


def _parse_b64url_32(value: str, label: str) -> None:
    import base64
    import binascii

    if not re.fullmatch(r"[A-Za-z0-9_-]{43}", value):
        raise ValueError(f"{label}: expected 43-char unpadded base64url")
    try:
        raw = base64.urlsafe_b64decode(value + "=")
    except (binascii.Error, ValueError) as exc:
        raise ValueError(f"{label}: invalid base64url") from exc
    if len(raw) != 32 or base64.urlsafe_b64encode(raw).rstrip(b"=").decode() != value:
        raise ValueError(f"{label}: not canonical base64url of 32 bytes")


def _parse_headscale_base(value: str) -> None:
    parts = urlsplit(value)
    if parts.port == 0 or "\\" in value or any(c.isspace() for c in value) or "@" in parts.netloc:
        raise ValueError("headscale.base_url must be an origin with a valid port and no userinfo")
    if parts.scheme not in ("http", "https") or parts.path not in ("", "/"):
        raise ValueError("headscale.base_url must be an origin")
    if parts.path == "/":
        raise ValueError("headscale.base_url must not have a trailing slash")
    if parts.username or parts.password or parts.query or parts.fragment:
        raise ValueError("headscale.base_url must be an origin without userinfo/query/fragment")
    host = (parts.hostname or "").lower()
    if not host:
        raise ValueError("headscale.base_url has no host")
    if parts.scheme == "http":
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            ip = None
        allowed_networks = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7")
        if host != "localhost" and not (
            ip is not None and (ip.is_loopback or any(ip in ipaddress.ip_network(cidr) for cidr in allowed_networks))
        ):
            raise ValueError("headscale.base_url http is allowed only for loopback/private/overlay addresses")


def _parse_metrics_url(value: str) -> None:
    parts = urlsplit(value)
    if (not value.startswith("https://") or parts.path != "/traffic" or any(c in value for c in "?#\\")
            or any(c.isspace() for c in value) or parts.netloc.endswith(":")):
        raise ValueError("egress.metrics_url must be https://<host>[:port]/traffic")
    if not parts.hostname:
        raise ValueError("egress.metrics_url has no host")
    if parts.username is not None or parts.password is not None:
        raise ValueError("egress.metrics_url must not contain userinfo")
    try:
        port = parts.port
    except ValueError as exc:
        raise ValueError("egress.metrics_url has an invalid port") from exc
    if port is not None and not 1 <= port <= 65535:
        raise ValueError("egress.metrics_url has an invalid port")


def _validate_removed(raw: dict[str, Any]) -> None:
    for section, keys in REMOVED_KEYS.items():
        table = raw.get(section)
        if isinstance(table, dict):
            for key in keys:
                if key in table:
                    raise ConfigError(f"removed config key: {section}.{key}")
    if "overlay.control_address" in raw or "overlay.egress_address" in raw:
        raise ConfigError("removed deployment-level overlay address keys are not valid in control.toml")


def _parse_env_value(field_name: str, annotation: Any, raw: str) -> Any:
    annotation = _resolve_annotation(annotation)
    origin = getattr(annotation, "__origin__", None)
    if annotation is bool:
        try:
            val = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ConfigError(f"{field_name}: boolean env value must use JSON syntax (true/false)") from exc
        if not isinstance(val, bool):
            raise ConfigError(f"{field_name}: boolean env value must be true or false")
        return val
    if annotation is int:
        if not re.fullmatch(r"[+-]?\d+", raw.strip()):
            raise ConfigError(f"{field_name}: integer env value must use TOML syntax")
        return int(raw)
    if annotation is float:
        if not re.fullmatch(r"[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?", raw.strip()):
            raise ConfigError(f"{field_name}: number env value must use TOML syntax")
        return float(raw)
    if annotation is str:
        if raw.startswith('"'):
            try:
                val = json.loads(raw)
            except json.JSONDecodeError as exc:
                raise ConfigError(f"{field_name}: invalid quoted string env value") from exc
            if not isinstance(val, str):
                raise ConfigError(f"{field_name}: invalid string env value")
            return val
        return raw
    if origin is list:
        try:
            val = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ConfigError(f"{field_name}: array env value must use JSON syntax") from exc
        if not isinstance(val, list):
            raise ConfigError(f"{field_name}: array env value must use JSON syntax")
        return val
    raise ConfigError(f"{field_name}: cannot parse environment value for type {annotation!r}")


def _resolve_annotation(annotation: Any) -> Any:
    # Pydantic resolves forward annotations when a model is built, but keep a
    # small fallback for safety.
    if isinstance(annotation, str):
        return {"bool": bool, "int": int, "float": float, "str": str}.get(annotation, annotation)
    return annotation


def _apply_env(data: dict[str, Any], env: dict[str, str]) -> dict[str, Any]:
    out = copy.deepcopy(data)
    for key, raw in env.items():
        if not key.startswith("MESH__"):
            continue
        parts = key.split("__")
        if len(parts) != 3 or parts[0] != "MESH":
            raise ConfigError(f"unknown environment variable: {key}")
        section, name = parts[1].lower(), parts[2].lower()
        if section not in Settings.model_fields:
            raise ConfigError(f"unknown environment key: {key}")
        section_model = Settings.model_fields[section].annotation
        if name not in section_model.model_fields:
            raise ConfigError(f"unknown or removed environment key: {key}")
        field = section_model.model_fields[name]
        value = _parse_env_value(f"{section}.{name}", field.annotation, raw)
        bucket = out.setdefault(section, {})
        if not isinstance(bucket, dict):
            raise ConfigError(f"cannot override {section}.{name}: section is not a table")
        bucket[name] = value
    return out


def load_config(toml_path: str | Path | None = None, env: dict[str, str] | None = None) -> Settings:
    """Load and validate control TOML plus ``MESH__*`` overrides."""

    import os

    raw: dict[str, Any] = {}
    if toml_path is not None:
        path = Path(toml_path)
        try:
            raw = tomllib.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError as exc:
            raise ConfigError(f"config file not found: {path}") from exc
        except tomllib.TOMLDecodeError as exc:
            raise ConfigError(f"invalid TOML in {path}: {exc}") from exc
    _validate_removed(raw)
    merged = _apply_env(raw, os.environ if env is None else env)
    try:
        return Settings.model_validate(merged)
    except ValidationError as exc:
        raise ConfigError(str(exc)) from exc


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    out = copy.deepcopy(base)
    for k, v in override.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _deep_merge(out[k], v)
        else:
            out[k] = copy.deepcopy(v)
    return out


def test_config_dict(base_dir: str | Path, overrides: dict[str, Any] | None = None) -> dict[str, Any]:
    """Return a self-contained development/test configuration dictionary."""

    root = Path(base_dir).resolve()
    data: dict[str, Any] = {
        "server": {
            "public_origin": "https://admin.example.test",
            "portal_origin": "https://mesh.example.test",
            "internal_origin": "https://internal.example.test",
            "headscale_url": "https://hs.example.test",
            "socket_path": str(root / "run" / "control" / "app.sock"),
            "egress_auth_bind": "127.0.0.1:8002",
            "ops_bind": "127.0.0.1:8003",
            "max_body_bytes": 32768,
            "request_timeout_s": 15,
            "shutdown_grace_s": 12,
        },
        "secrets": {
            "dir": str(root / "secrets"),
            "state_dir": str(root / "auth-secrets"),
        },
        "db": {
            "path": str(root / "data" / "control.db"),
            "backup_dir": str(root / "backups"),
            "auto_migrate": True,
        },
        "mesh": {"cidrs": ["100.64.0.0/16", "fd7a:115c:a1e0::/48"]},
        "headscale": {"base_url": ""},
        "egress": {"enabled": True, "metrics_url": "", "spki_sha256": ""},
        "subscription": {"templates_dir": str(root / "templates"), "warm_on_start": False},
        "development": {
            "insecure_http": True,
            "dev_bind": "",
            "fake_headscale": True,
            "seed_demo": False,
        },
    }
    if overrides:
        data = _deep_merge(data, overrides)
    return data


def make_test_config(base_dir: str | Path, overrides: dict[str, Any] | None = None) -> Settings:
    """Build a validated test Settings object rooted at ``base_dir``."""

    raw = test_config_dict(base_dir, overrides)
    try:
        return Settings.model_validate(raw)
    except ValidationError as exc:
        raise ConfigError(str(exc)) from exc


def write_test_config(base_dir: str | Path, overrides: dict[str, Any] | None = None) -> Path:
    """Write an example TOML test config under ``base_dir/control.toml`` and return its path."""

    raw = test_config_dict(base_dir, overrides)
    # Validate before writing.
    make_test_config(base_dir, overrides)
    lines: list[str] = ["# OwnMesh synthetic test configuration (generated by app.config.write_test_config)"]
    for section, values in raw.items():
        lines.append("")
        lines.append(f"[{section}]")
        for key, value in values.items():
            if isinstance(value, bool):
                rendered = "true" if value else "false"
            elif isinstance(value, str):
                rendered = json.dumps(value, ensure_ascii=False)
            elif isinstance(value, list):
                rendered = "[" + ", ".join(json.dumps(x, ensure_ascii=False) for x in value) + "]"
            elif isinstance(value, float):
                rendered = repr(value)
            else:
                rendered = str(value)
            lines.append(f"{key} = {rendered}")
    path = Path(base_dir).resolve() / "control.toml"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path
