"""Protected split-egress handoff, infrastructure adoption, and identity files.

This module is used on the *control* host.  It never writes the control DB
directly: infrastructure rows are created/verified only by the control-plane
container's local ``python -m app.adopt_infrastructure`` CLI.  No secret value
is ever placed in argv, rendered config, logs, reports, or exception text.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import os
import re
import stat
import subprocess
import tempfile
import tomllib
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx
from cryptography import x509

from .util import IS_WINDOWS, MeshctlError, atomic_write_bytes, ensure_dir, try_chmod

ROLE_SPECS: dict[str, tuple[str, str]] = {
    "control": ("dev_control", "om-dev-control"),
    "egress": ("dev_egress", "om-dev-egress"),
}
CONTROL_UID = 10001
CONTROL_GID = 10001
EGRESS_UID = 10003
EGRESS_GID = 10003
OVERLAY_UID = 20003
OVERLAY_GID = 20003

BUNDLE_REQUIRED = ("join.token", "overlay.auth_key", "egress.service_token", "egress.metrics_token")
BUNDLE_CA_FILE = "control.ca.crt"
BUNDLE_ALLOWED = frozenset((*BUNDLE_REQUIRED, BUNDLE_CA_FILE))

IDENTITY_KIND = "ownmesh-infrastructure-identity"
IDENTITY_SCHEMA = 1
IDENTITY_MAX_BYTES = 16 * 1024
OVERLAY_HOSTNAME = "ownmesh-egress"

_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{43}$")
_NODE_ID_RE = re.compile(r"^[1-9][0-9]{0,19}$")
_PREAUTH_RE = re.compile(r"^[!-~]{16,512}$")
_PRINTABLE_RE = re.compile(r"^[!-~]{16,1000}$")
_ERROR_CODE_RE = re.compile(r"^ADOPT_INFRA_[A-Z0-9_]+$")
_ENV_KEYS_TO_PASS = (
    "PATH", "HOME", "USER", "LOGNAME", "TMPDIR", "TMP", "TEMP",
    "SystemRoot", "SystemDrive", "ComSpec", "WINDIR", "PATHEXT",
)


@dataclass
class CommandResult:
    returncode: int
    stdout: str
    stderr: str


def _error(code: str, message: str, *, hint: str = "", exit_code: int = 1) -> MeshctlError:
    return MeshctlError(message, code=code, hint=hint, exit_code=exit_code)


def _compose_env(state_root: Path) -> dict[str, str]:
    env = {key: os.environ[key] for key in _ENV_KEYS_TO_PASS if key in os.environ}
    env["MESH_STATE_ROOT"] = str(state_root)
    return env


def _default_runner(argv: list[str], *, timeout_s: float, env: dict[str, str]) -> CommandResult:
    try:
        proc = subprocess.run(
            argv,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout_s,
            env=env,
            check=False,
            shell=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise _error("EGH009", "local command timed out", exit_code=1) from exc
    except FileNotFoundError as exc:
        raise _error("EGH010", "required local command is unavailable", hint="install Docker Engine with Compose v2", exit_code=1) from exc
    except OSError as exc:
        raise _error("EGH010", "local command could not be executed", exit_code=1) from exc
    return CommandResult(int(proc.returncode), proc.stdout or "", proc.stderr or "")


def _lstat_regular(path: Path, *, max_bytes: int, label: str) -> os.stat_result:
    try:
        info = path.lstat()
    except FileNotFoundError as exc:
        raise _error("EGH020", f"{label} is missing", exit_code=2) from exc
    except OSError as exc:
        raise _error("EGH020", f"{label} could not be inspected") from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise _error("EGH020", f"{label} must be a regular file, not a symlink or special file")
    if info.st_size <= 0 or info.st_size > max_bytes:
        raise _error("EGH020", f"{label} has an invalid size")
    return info


def _read_regular_bytes(path: Path, *, max_bytes: int, label: str) -> bytes:
    _lstat_regular(path, max_bytes=max_bytes, label=label)
    try:
        return path.read_bytes()
    except OSError as exc:
        raise _error("EGH020", f"{label} could not be read") from exc


def _read_private_regular(path: Path, *, max_bytes: int, label: str) -> bytes:
    info = _lstat_regular(path, max_bytes=max_bytes, label=label)
    if not IS_WINDOWS:
        mode = stat.S_IMODE(info.st_mode)
        if mode & 0o077:
            raise _error("EGH021", f"{label} is not private (expected mode 0400/0600)")
    return _read_regular_bytes(path, max_bytes=max_bytes, label=label)


def _read_token_file(path: Path, *, label: str, private: bool = True) -> str:
    raw = _read_private_regular(path, max_bytes=4096, label=label) if private else _read_regular_bytes(path, max_bytes=4096, label=label)
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError as exc:
        raise _error("EGH020", f"{label} is not ASCII") from exc
    text = text.removesuffix("\n")
    if "\n" in text or "\r" in text or not _TOKEN_RE.fullmatch(text):
        raise _error("EGH020", f"{label} is not a 43-character base64url token")
    return text


def _validate_token_text(value: Any, *, label: str) -> str:
    if not isinstance(value, str) or not _TOKEN_RE.fullmatch(value):
        raise _error("EGH020", f"{label} is not a 43-character base64url token")
    return value


def _validate_preauth_text(value: Any) -> str:
    if not isinstance(value, str) or not _PREAUTH_RE.fullmatch(value) or "\n" in value or "\r" in value:
        raise _error("EGH020", "overlay preauth key has an invalid shape")
    return value


def _validate_public_ca(data: bytes) -> bytes:
    if len(data) > 1024 * 1024 or b"PRIVATE KEY" in data or b"BEGIN RSA PRIVATE KEY" in data:
        raise _error("EGH022", "control CA must be a public certificate only")
    try:
        parser = data.decode("ascii")
    except UnicodeDecodeError as exc:
        raise _error("EGH022", "control CA is not ASCII PEM") from exc
    begin = parser.count("-----BEGIN CERTIFICATE-----")
    end = parser.count("-----END CERTIFICATE-----")
    if begin != 1 or end != 1:
        raise _error("EGH022", "control CA must contain exactly one public certificate")
    try:
        x509.load_pem_x509_certificate(data)
    except ValueError as exc:
        raise _error("EGH022", "control CA is not a valid public X.509 certificate") from exc
    return data if data.endswith(b"\n") else data + b"\n"


def _validate_canonical_ipv4(value: Any, *, label: str) -> str:
    if not isinstance(value, str):
        raise _error("EGH023", f"{label} must be an IPv4 address")
    try:
        parsed = ipaddress.IPv4Address(value)
    except ValueError as exc:
        raise _error("EGH023", f"{label} must be an IPv4 address") from exc
    if str(parsed) != value:
        raise _error("EGH023", f"{label} must be canonical")
    return value


def _validate_canonical_ipv6(value: Any, *, label: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise _error("EGH023", f"{label} must be an IPv6 address")
    try:
        parsed = ipaddress.IPv6Address(value)
    except ValueError as exc:
        raise _error("EGH023", f"{label} must be an IPv6 address") from exc
    if str(parsed) != value:
        raise _error("EGH023", f"{label} must be canonical")
    return value


def _validate_node_id(value: Any, *, label: str = "node_id") -> str:
    if not isinstance(value, (str, int)) or isinstance(value, bool) or not _NODE_ID_RE.fullmatch(str(value)):
        raise _error("EGH023", f"{label} is invalid")
    if int(str(value)) >= 2**64:
        raise _error("EGH023", f"{label} is out of range")
    return str(value)


def _mesh_prefixes(state_root: Path) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    control = _load_control_toml(state_root)
    mesh = control.get("mesh") if isinstance(control.get("mesh"), dict) else {}
    cidrs = mesh.get("cidrs")
    if not isinstance(cidrs, list) or len(cidrs) not in (1, 2):
        raise _error("EGH024", "rendered control.toml has invalid mesh.cidrs")
    try:
        networks = [ipaddress.ip_network(str(c), strict=True) for c in cidrs]
    except (TypeError, ValueError) as exc:
        raise _error("EGH024", "rendered control.toml has invalid mesh.cidrs") from exc
    if not isinstance(networks[0], ipaddress.IPv4Network):
        raise _error("EGH024", "rendered control.toml mesh.cidrs must start with IPv4")
    if len(networks) == 2 and not isinstance(networks[1], ipaddress.IPv6Network):
        raise _error("EGH024", "rendered control.toml mesh.cidrs IPv6 entry is invalid")
    return networks


def _validate_ip_in_mesh(value: str, networks: Sequence[ipaddress.IPv4Network | ipaddress.IPv6Network]) -> None:
    parsed = ipaddress.ip_address(value)
    for network in networks:
        if parsed.version == network.version and parsed in network:
            return
    raise _error("EGH025", "adopted address is outside the configured overlay prefixes")


def _load_control_toml(state_root: Path) -> dict[str, Any]:
    path = Path(state_root) / "config" / "control.toml"
    try:
        doc = tomllib.loads(_read_regular_bytes(path, max_bytes=1024 * 1024, label="control.toml").decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise _error("EGH024", "rendered control.toml is invalid") from exc
    if not isinstance(doc, dict):
        raise _error("EGH024", "rendered control.toml is invalid")
    return doc


def _state_profile(state_root: Path) -> str:
    env_path = Path(state_root) / "config" / ".env"
    try:
        text = _read_regular_bytes(env_path, max_bytes=256 * 1024, label="rendered .env").decode("utf-8")
    except UnicodeDecodeError as exc:
        raise _error("EGH024", "rendered .env is not UTF-8") from exc
    profile: str | None = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            raise _error("EGH024", "rendered .env has a malformed line")
        key, value = line.split("=", 1)
        if key == "MESH_PROFILE":
            if profile is not None:
                raise _error("EGH024", "rendered .env has duplicate MESH_PROFILE")
            profile = value
    if profile not in ("single-host", "control", "egress"):
        raise _error("EGH024", "rendered .env has an unsupported profile")
    return profile


def _control_service_token(state_root: Path) -> str:
    path = Path(state_root) / "secrets" / "control" / "egress.service_token"
    return _read_token_file(path, label="control egress.service_token")


def _headscale_base_url_and_key(state_root: Path) -> tuple[str, str]:
    control = _load_control_toml(state_root)
    headscale = control.get("headscale") if isinstance(control.get("headscale"), dict) else {}
    base = headscale.get("base_url")
    if not isinstance(base, str):
        raise _error("EGH026", "control.toml does not contain a local Headscale base_url")
    parsed = urlsplit(base)
    try:
        port = parsed.port
    except ValueError as exc:
        raise _error("EGH026", "Headscale base_url has an invalid port") from exc
    if (
        parsed.scheme not in ("http", "https")
        or parsed.hostname not in ("127.0.0.1", "::1", "localhost")
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path not in ("", "/")
        or parsed.query
        or parsed.fragment
        or (port is not None and not 1 <= port <= 65535)
    ):
        raise _error("EGH026", "Headscale base_url must be loopback http(s)")
    key_raw = _read_private_regular(Path(state_root) / "secrets" / "headscale.api_key", max_bytes=4096, label="headscale.api_key")
    try:
        key = key_raw.decode("ascii").removesuffix("\n")
    except UnicodeDecodeError as exc:
        raise _error("EGH026", "headscale.api_key is not ASCII") from exc
    if "\n" in key or "\r" in key or not _PRINTABLE_RE.fullmatch(key):
        raise _error("EGH026", "headscale.api_key has an invalid shape")
    return base.rstrip("/"), key


class HeadscaleAdmin:
    """Minimal loopback-only Headscale management API client for infrastructure helpers."""

    def __init__(
        self,
        base_url: str,
        api_key: str,
        *,
        transport: httpx.BaseTransport | None = None,
        timeout: float = 10.0,
    ) -> None:
        parsed = urlsplit(base_url)
        if (
            parsed.scheme not in ("http", "https")
            or parsed.hostname not in ("127.0.0.1", "::1", "localhost")
            or parsed.username is not None
            or parsed.password is not None
            or parsed.path not in ("", "/")
            or parsed.query
            or parsed.fragment
        ):
            raise _error("EGH026", "Headscale admin endpoint must be loopback http(s)")
        if not isinstance(api_key, str) or not _PRINTABLE_RE.fullmatch(api_key):
            raise _error("EGH026", "Headscale API key has an invalid shape")
        self.base_url = base_url.rstrip("/")
        self._key = api_key
        self._transport = transport
        self._timeout = timeout

    def _request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, str] | None = None,
        json_body: dict[str, Any] | None = None,
    ) -> tuple[int, Any]:
        headers = {"Authorization": f"Bearer {self._key}", "Accept": "application/json"}
        if json_body is not None:
            headers["Content-Type"] = "application/json"
        try:
            with httpx.Client(
                base_url=self.base_url,
                headers=headers,
                timeout=self._timeout,
                trust_env=False,
                follow_redirects=False,
                transport=self._transport,
            ) as client:
                response = client.request(method, path, params=params, json=json_body)
        except (httpx.HTTPError, OSError, ValueError) as exc:
            raise _error("EGH027", "local Headscale API request failed", hint="verify Headscale is healthy on loopback") from exc
        data: Any = None
        if response.content:
            try:
                data = response.json()
            except ValueError:
                data = None
        return response.status_code, data

    def _validate_user(self, user: Any, expected_name: str) -> str:
        if not isinstance(user, dict):
            raise _error("EGH027", "Headscale user response is malformed")
        if user.get("name") != expected_name or user.get("providerId") or user.get("provider") == "oidc":
            raise _error("EGH028", "Headscale user conflicts with the deterministic infrastructure identity")
        uid = user.get("id")
        if not _NODE_ID_RE.fullmatch(str(uid)) or isinstance(uid, bool) or not isinstance(uid, (str, int)):
            raise _error("EGH027", "Headscale user response has an invalid identifier")
        return str(uid)

    def get_user(self, name: str) -> str | None:
        status, data = self._request("GET", "/api/v1/user", params={"name": name})
        if status != 200 or not isinstance(data, dict) or not isinstance(data.get("users"), list):
            raise _error("EGH027", "local Headscale API returned an invalid user response")
        users = data["users"]
        if len(users) > 1:
            raise _error("EGH028", "Headscale has ambiguous users for the infrastructure identity")
        if not users:
            return None
        return self._validate_user(users[0], name)

    def ensure_user(self, name: str) -> str:
        existing = self.get_user(name)
        if existing is not None:
            return existing
        status, data = self._request("POST", "/api/v1/user", json_body={"name": name})
        if status not in (200, 201) or not isinstance(data, dict):
            raise _error("EGH027", "local Headscale API could not create the infrastructure user")
        return self._validate_user(data.get("user"), name)

    def create_preauth_key(self, user_id: str, user_name: str, *, ttl_s: int = 900, now: datetime | None = None) -> str:
        if ttl_s < 60 or ttl_s > 900:
            raise _error("EGH026", "preauth TTL must be 60-900 seconds", exit_code=2)
        now = (now or datetime.now(UTC)).astimezone(UTC).replace(microsecond=0)
        expiration = now + timedelta(seconds=ttl_s)
        expected_iso = expiration.strftime("%Y-%m-%dT%H:%M:%SZ")
        expected_ts = int(expiration.timestamp())
        status, data = self._request(
            "POST",
            "/api/v1/preauthkey",
            json_body={"user": user_id, "reusable": False, "ephemeral": False, "expiration": expected_iso},
        )
        if status not in (200, 201) or not isinstance(data, dict):
            raise _error("EGH027", "local Headscale API could not create a one-time preauth key")
        key_obj = data.get("preAuthKey")
        if not isinstance(key_obj, dict):
            raise _error("EGH027", "local Headscale API returned a malformed preauth key")
        owner = key_obj.get("user")
        if not isinstance(owner, dict) or owner.get("name") != user_name or str(owner.get("id")) != user_id:
            raise _error("EGH028", "Headscale preauth key owner mismatch")
        value = key_obj.get("key")
        expiration_raw = key_obj.get("expiration")
        try:
            expiration_ok = (
                isinstance(expiration_raw, str)
                and int(datetime.fromisoformat(expiration_raw).timestamp()) == expected_ts
            )
        except (TypeError, ValueError):
            expiration_ok = False
        if (
            not isinstance(value, str)
            or not _PREAUTH_RE.fullmatch(value)
            or key_obj.get("reusable", False) is not False
            or key_obj.get("ephemeral", False) is not False
            or key_obj.get("used", False) is not False
            or key_obj.get("aclTags")
            or not expiration_ok
        ):
            raise _error("EGH027", "local Headscale API returned an unusable preauth key")
        return value

    def _validate_node(
        self,
        raw: Any,
        *,
        expected_user: str,
        networks: Sequence[ipaddress.IPv4Network | ipaddress.IPv6Network],
        now: datetime | None = None,
    ) -> dict[str, Any]:
        if not isinstance(raw, dict):
            raise _error("EGH029", "Headscale node response is malformed")
        node_id = _validate_node_id(raw.get("id"), label="Headscale node id")
        owner = raw.get("user")
        if not isinstance(owner, dict) or owner.get("name") != expected_user:
            raise _error("EGH029", "Headscale node does not belong to the expected infrastructure identity")
        if owner.get("providerId") or owner.get("provider") == "oidc":
            raise _error("EGH029", "Headscale node user provider is unsupported")
        raw_addresses = raw.get("ipAddresses")
        if not isinstance(raw_addresses, list) or not raw_addresses or any(not isinstance(a, str) for a in raw_addresses):
            raise _error("EGH029", "Headscale node has invalid addresses")
        v4: list[str] = []
        v6: list[str] = []
        for item in raw_addresses:
            try:
                parsed = ipaddress.ip_address(item)
            except ValueError as exc:
                raise _error("EGH029", "Headscale node address is invalid") from exc
            canonical = str(parsed)
            _validate_ip_in_mesh(canonical, networks)
            if isinstance(parsed, ipaddress.IPv4Address):
                v4.append(canonical)
            else:
                v6.append(canonical)
        if len(v4) != 1 or len(v6) > 1:
            raise _error("EGH029", "Headscale node address family shape is invalid")
        expiry = raw.get("expiry")
        if expiry and expiry != "0001-01-01T00:00:00Z":
            try:
                exp = datetime.fromisoformat(str(expiry))
                if exp.tzinfo is None:
                    exp = exp.replace(tzinfo=UTC)
                if exp <= (now or datetime.now(UTC)):
                    raise _error("EGH029", "Headscale node is expired")
            except (TypeError, ValueError) as exc:
                if isinstance(exc, MeshctlError):
                    raise
                raise _error("EGH029", "Headscale node expiry is invalid") from exc
        return {
            "node_id": node_id,
            "ipv4": v4[0],
            "ipv6": v6[0] if v6 else None,
            "headscale_user": expected_user,
        }

    def find_node(
        self,
        role: str,
        *,
        node_id: str | None = None,
        networks: Sequence[ipaddress.IPv4Network | ipaddress.IPv6Network],
        now: datetime | None = None,
    ) -> dict[str, Any]:
        device_id, expected_user = ROLE_SPECS[role]
        del device_id
        if node_id is not None:
            node_id = _validate_node_id(node_id)
            status, data = self._request("GET", f"/api/v1/node/{node_id}")
            if status == 404:
                raise _error("EGH029", "Headscale node does not exist")
            if status != 200 or not isinstance(data, dict):
                raise _error("EGH027", "local Headscale API returned an invalid node response")
            node = self._validate_node(data.get("node"), expected_user=expected_user, networks=networks, now=now)
            if node["node_id"] != node_id:
                raise _error("EGH028", "Headscale returned a different node identifier")
            return node
        status, data = self._request("GET", "/api/v1/node", params={"user": expected_user})
        if status != 200 or not isinstance(data, dict) or not isinstance(data.get("nodes"), list):
            raise _error("EGH027", "local Headscale API returned an invalid node list")
        matched = []
        for raw in data["nodes"]:
            if isinstance(raw, dict) and isinstance(raw.get("user"), dict) and raw["user"].get("name") == expected_user:
                matched.append(raw)
        if len(matched) > 1:
            raise _error("EGH028", "Headscale has ambiguous nodes for the infrastructure identity")
        if not matched:
            raise _error("EGH029", "Headscale has no adopted node for the infrastructure identity", hint="join the overlay client and retry")
        return self._validate_node(matched[0], expected_user=expected_user, networks=networks, now=now)


def _validate_existing_target(path: Path, *, label: str) -> os.stat_result | None:
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise _error("EGH030", f"{label} could not be inspected") from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise _error("EGH030", f"{label} must be a regular file, not a symlink or special file")
    return info


def _write_secret_file(path: Path, data: bytes, *, mode: int, uid: int, gid: int, label: str) -> bool:
    existing = _validate_existing_target(path, label=label)
    if existing is not None and existing.st_size <= 1_000_000:
        try:
            if path.read_bytes() == data:
                if not IS_WINDOWS and stat.S_IMODE(existing.st_mode) != mode:
                    try_chmod(path, mode)
                return False
        except OSError as exc:
            raise _error("EGH030", f"{label} could not be read") from exc
    ensure_dir(path.parent, mode=0o700, uid=uid if os.name != "nt" and os.geteuid() == 0 else None, gid=gid if os.name != "nt" and os.geteuid() == 0 else None)
    atomic_write_bytes(path, data, mode=mode, uid=uid if os.name != "nt" and os.geteuid() == 0 else None, gid=gid if os.name != "nt" and os.geteuid() == 0 else None)
    return True


def _validate_active_state_allows_secret_change(state_root: Path) -> bool:
    path = Path(state_root) / "volumes" / "egress-state" / "state.json"
    try:
        info = path.lstat()
    except FileNotFoundError:
        return True
    except OSError as exc:
        raise _error("EGH031", "egress state could not be inspected") from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode) or info.st_size > 1024 * 1024:
        raise _error("EGH031", "egress state is unsafe")
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise _error("EGH031", "egress state is invalid; refusing to replace credentials") from exc
    registration = doc.get("registration") if isinstance(doc, dict) else None
    if not isinstance(registration, dict):
        raise _error("EGH031", "egress state has no registration object")
    return registration.get("active") is not True


def build_bundle(
    *,
    state_root: Path,
    bundle_dir: Path,
    join_token: str,
    ttl_s: int | None = None,
    control_ca_file: Path | None = None,
    transport: httpx.BaseTransport | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Create a fresh 0700 directory with only the egress-ctl/overlay handoff files."""
    join_token = _validate_token_text(join_token, label="join.token")
    state_root = Path(state_root)
    service_token = _read_token_file(state_root / "secrets" / "control" / "egress.service_token", label="control egress.service_token")
    metrics_token = _read_token_file(state_root / "secrets" / "control" / "egress.metrics_token", label="control egress.metrics_token")
    if service_token == metrics_token:
        raise _error("EGH032", "egress service and metrics tokens must be distinct")
    if join_token in (service_token, metrics_token):
        raise _error("EGH032", "join token must be distinct from egress service/metrics tokens")
    _mesh_prefixes(state_root)
    ca_data: bytes | None = None
    if control_ca_file is not None:
        ca_data = _validate_public_ca(_read_regular_bytes(Path(control_ca_file), max_bytes=1024 * 1024, label="control CA"))
    else:
        # first-boot copies the public Caddy internal root CA here when needed;
        # a public-ACME deployment simply omits control.ca.crt.
        for candidate in (
            state_root / "secrets" / "overlay" / "ca.crt",
            state_root / "volumes" / "caddy-data" / "pki" / "authorities" / "local" / "root.crt",
        ):
            if candidate.exists() or candidate.is_symlink():
                ca_data = _validate_public_ca(_read_regular_bytes(candidate, max_bytes=1024 * 1024, label="control CA"))
                break
    base_url, api_key = _headscale_base_url_and_key(state_root)
    admin = HeadscaleAdmin(base_url, api_key, transport=transport)
    egress_user = ROLE_SPECS["egress"][1]
    user_id = admin.ensure_user(egress_user)
    preauth_ttl = 900 if ttl_s is None else max(60, min(900, int(ttl_s)))
    preauth = admin.create_preauth_key(user_id, egress_user, ttl_s=preauth_ttl, now=now)
    _validate_preauth_text(preauth)

    bundle_dir = Path(bundle_dir)
    if os.path.lexists(bundle_dir):
        raise _error("EGH033", "bundle directory already exists; choose a fresh path", exit_code=2)
    parent = bundle_dir.parent
    if not parent.exists() or parent.is_symlink() or not parent.is_dir():
        raise _error("EGH033", "bundle parent directory must already exist and be a real directory", exit_code=2)
    tmp: Path | None = Path(tempfile.mkdtemp(prefix=".ownmesh-egress-handoff-", dir=parent))
    try:
        try_chmod(tmp, 0o700)
        files: dict[str, bytes] = {
            "join.token": (join_token + "\n").encode("ascii"),
            "overlay.auth_key": (preauth + "\n").encode("ascii"),
            "egress.service_token": (service_token + "\n").encode("ascii"),
            "egress.metrics_token": (metrics_token + "\n").encode("ascii"),
        }
        if ca_data is not None:
            files[BUNDLE_CA_FILE] = ca_data
        for name, data in files.items():
            target = tmp / name
            fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                with os.fdopen(fd, "wb") as handle:
                    fd = -1
                    handle.write(data)
                    handle.flush()
                    os.fsync(handle.fileno())
            finally:
                if fd >= 0:
                    os.close(fd)
            try_chmod(target, 0o400)
        if not IS_WINDOWS:
            # fsync the directory before the atomic rename.
            dir_fd = os.open(tmp, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        if os.path.lexists(bundle_dir):
            raise _error("EGH033", "bundle directory already exists; choose a fresh path", exit_code=2)
        os.rename(tmp, bundle_dir)
        tmp = None
        return {
            "bundle_dir": str(bundle_dir),
            "files": sorted(files),
            "egress_headscale_user": egress_user,
            "preauth_ttl_s": preauth_ttl,
            "ca_included": ca_data is not None,
        }
    finally:
        if tmp is not None and tmp.exists():
            for child in sorted(tmp.iterdir()):
                try:
                    child.unlink()
                except OSError:
                    pass
            try:
                tmp.rmdir()
            except OSError:
                pass


def install_bundle(*, bundle_dir: Path, state_root: Path) -> dict[str, Any]:
    """Validate and atomically install a handoff bundle into an egress state tree."""
    bundle_dir = Path(bundle_dir)
    state_root = Path(state_root)
    try:
        info = bundle_dir.lstat()
    except FileNotFoundError as exc:
        raise _error("EGH034", "handoff bundle directory is missing", exit_code=2) from exc
    except OSError as exc:
        raise _error("EGH034", "handoff bundle directory could not be inspected") from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise _error("EGH034", "handoff bundle must be a real directory, not a symlink")
    if not IS_WINDOWS and stat.S_IMODE(info.st_mode) & 0o077:
        raise _error("EGH034", "handoff bundle directory must be mode 0700")
    try:
        entries = list(bundle_dir.iterdir())
    except OSError as exc:
        raise _error("EGH034", "handoff bundle directory could not be listed") from exc
    names = {entry.name for entry in entries}
    if not set(BUNDLE_REQUIRED) <= names or not names <= BUNDLE_ALLOWED:
        raise _error("EGH034", "handoff bundle must contain only the minimal egress files")
    raw: dict[str, bytes] = {}
    for entry in sorted(entries):
        child_info = entry.lstat()
        if stat.S_ISLNK(child_info.st_mode) or not stat.S_ISREG(child_info.st_mode):
            raise _error("EGH034", "handoff bundle entries must be regular files")
        if not IS_WINDOWS and stat.S_IMODE(child_info.st_mode) & 0o077:
            raise _error("EGH034", "handoff bundle files must be mode 0400")
        if child_info.st_size <= 0 or child_info.st_size > 1024 * 1024:
            raise _error("EGH034", "handoff bundle file has an invalid size")
        try:
            raw[entry.name] = entry.read_bytes()
        except OSError as exc:
            raise _error("EGH034", "handoff bundle file could not be read") from exc

    def parse_token(name: str) -> str:
        try:
            text = raw[name].decode("ascii").removesuffix("\n")
        except UnicodeDecodeError as exc:
            raise _error("EGH034", f"bundle {name} is not ASCII") from exc
        if "\n" in text or "\r" in text or not _TOKEN_RE.fullmatch(text):
            raise _error("EGH034", f"bundle {name} is malformed")
        return text

    join_token = parse_token("join.token")
    service_token = parse_token("egress.service_token")
    metrics_token = parse_token("egress.metrics_token")
    try:
        preauth = raw["overlay.auth_key"].decode("ascii").removesuffix("\n")
    except UnicodeDecodeError as exc:
        raise _error("EGH034", "bundle overlay.auth_key is not ASCII") from exc
    _validate_preauth_text(preauth)
    if "\n" in preauth or "\r" in preauth:
        raise _error("EGH034", "bundle overlay.auth_key is malformed")
    if service_token == metrics_token or join_token in (service_token, metrics_token):
        raise _error("EGH034", "bundle tokens must be independent")
    ca_data = _validate_public_ca(raw[BUNDLE_CA_FILE]) if BUNDLE_CA_FILE in raw else None

    secrets_dir = state_root / "secrets"
    egress_dir = secrets_dir / "egress"
    overlay_dir = secrets_dir / "overlay"
    for directory, uid, gid in (
        (egress_dir, EGRESS_UID, EGRESS_GID),
        (overlay_dir, OVERLAY_UID, OVERLAY_GID),
    ):
        if directory.exists() and (directory.is_symlink() or not directory.is_dir()):
            raise _error("EGH034", "secret target directory is unsafe")
    active = not _validate_active_state_allows_secret_change(state_root)
    if active:
        for name, value in (("egress.service_token", service_token), ("egress.metrics_token", metrics_token)):
            target = egress_dir / name
            if target.exists() or target.is_symlink():
                info_t = _validate_existing_target(target, label=f"existing {name}")
                assert info_t is not None
                try:
                    existing = target.read_bytes().decode("ascii").removesuffix("\n")
                except (OSError, UnicodeDecodeError) as exc:
                    raise _error("EGH031", f"existing {name} is unsafe") from exc
                if existing != value:
                    raise _error("EGH031", f"refusing to replace active {name}; issue a fresh credential rotation")
    changed: list[str] = []

    def install(path: Path, data: bytes, *, uid: int, gid: int, label: str) -> None:
        if _write_secret_file(path, data, mode=0o400, uid=uid, gid=gid, label=label):
            changed.append(label)

    # Dependencies first; join.token is written last so a partially installed
    # egress node is never able to submit a registration with stale credentials.
    install(egress_dir / "egress.service_token", (service_token + "\n").encode("ascii"), uid=EGRESS_UID, gid=EGRESS_GID, label="egress.service_token")
    install(egress_dir / "egress.metrics_token", (metrics_token + "\n").encode("ascii"), uid=EGRESS_UID, gid=EGRESS_GID, label="egress.metrics_token")
    if ca_data is not None:
        install(egress_dir / "control.ca.crt", ca_data, uid=EGRESS_UID, gid=EGRESS_GID, label="egress/control.ca.crt")
        install(overlay_dir / "ca.crt", ca_data, uid=OVERLAY_UID, gid=OVERLAY_GID, label="overlay/ca.crt")
    install(overlay_dir / "auth_key", (preauth + "\n").encode("ascii"), uid=OVERLAY_UID, gid=OVERLAY_GID, label="overlay.auth_key")
    install(overlay_dir / "hostname", (OVERLAY_HOSTNAME + "\n").encode("ascii"), uid=OVERLAY_UID, gid=OVERLAY_GID, label="overlay.hostname")
    install(egress_dir / "join.token", (join_token + "\n").encode("ascii"), uid=EGRESS_UID, gid=EGRESS_GID, label="join.token")
    return {
        "bundle_dir": str(bundle_dir),
        "installed": changed,
        "ca_included": ca_data is not None,
        "overlay_hostname": OVERLAY_HOSTNAME,
    }


# ---------------------------------------------------------------------------
# Identity documents (non-secret, HMAC-tamper-evident with the egress token)
# ---------------------------------------------------------------------------

def _canonical_json(payload: dict[str, Any]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def _identity_payload(doc: dict[str, Any]) -> dict[str, Any]:
    return {key: doc[key] for key in (
        "schema", "kind", "role", "device_id", "headscale_user", "node_id", "ipv4", "ipv6", "control",
    )}


def _identity_mac(payload: dict[str, Any], service_token: str) -> str:
    _validate_token_text(service_token, label="egress.service_token")
    return hmac.new(
        service_token.encode("ascii"),
        b"ownmesh-infrastructure-identity-v1\n" + _canonical_json(payload),
        hashlib.sha256,
    ).hexdigest()


def build_identity_document(
    *,
    role: str,
    target: dict[str, Any],
    control: dict[str, Any],
    service_token: str,
) -> dict[str, Any]:
    if role not in ROLE_SPECS:
        raise _error("EGH035", "identity role must be control or egress", exit_code=2)
    device_id, user = ROLE_SPECS[role]

    def clean(node: dict[str, Any], expected_user: str) -> dict[str, Any]:
        return {
            "node_id": _validate_node_id(node.get("node_id")),
            "ipv4": _validate_canonical_ipv4(node.get("ipv4"), label="identity ipv4"),
            "ipv6": _validate_canonical_ipv6(node.get("ipv6"), label="identity ipv6"),
            "headscale_user": expected_user,
        }

    target_clean = clean(target, user)
    control_clean = clean(control, ROLE_SPECS["control"][1])
    if target_clean["node_id"] == control_clean["node_id"] and role == "egress":
        raise _error("EGH035", "egress and control identities must be distinct")
    payload: dict[str, Any] = {
        "schema": IDENTITY_SCHEMA,
        "kind": IDENTITY_KIND,
        "role": role,
        "device_id": device_id,
        "headscale_user": user,
        "node_id": target_clean["node_id"],
        "ipv4": target_clean["ipv4"],
        "ipv6": target_clean["ipv6"],
        "control": {
            "device_id": ROLE_SPECS["control"][0],
            "headscale_user": ROLE_SPECS["control"][1],
            "node_id": control_clean["node_id"],
            "ipv4": control_clean["ipv4"],
            "ipv6": control_clean["ipv6"],
        },
    }
    mac = _identity_mac(payload, service_token)
    payload["integrity"] = {"alg": "hmac-sha256", "key": "egress.service_token", "value": mac}
    return payload


def write_identity_file(*, path: Path, document: dict[str, Any]) -> None:
    target = Path(path)
    existing = _validate_existing_target(target, label="identity file")
    del existing
    parent = target.parent
    if parent.exists() and (parent.is_symlink() or not parent.is_dir()):
        raise _error("EGH036", "identity output directory is unsafe")
    ensure_dir(parent, mode=0o700)
    atomic_write_bytes(target, (json.dumps(document, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8"), mode=0o600)


def _strict_json_load(raw: bytes, *, label: str, max_bytes: int = IDENTITY_MAX_BYTES) -> dict[str, Any]:
    if not raw or len(raw) > max_bytes:
        raise _error("EGH036", f"{label} has an invalid size")
    def reject_dupes(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate key")
            result[key] = value
        return result

    def reject_constant(value: str) -> Any:
        raise ValueError("non-finite number")

    try:
        doc = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=reject_dupes,
            parse_constant=reject_constant,
        )
    except (UnicodeDecodeError, ValueError, json.JSONDecodeError) as exc:
        raise _error("EGH036", f"{label} is not strict JSON") from exc
    if not isinstance(doc, dict):
        raise _error("EGH036", f"{label} must be a JSON object")
    return doc


def verify_identity_document(
    document: Any,
    *,
    service_token: str,
    expected_role: str,
    networks: Sequence[ipaddress.IPv4Network | ipaddress.IPv6Network] | None = None,
) -> dict[str, Any]:
    expected_keys = {"schema", "kind", "role", "device_id", "headscale_user", "node_id", "ipv4", "ipv6", "control", "integrity"}
    if not isinstance(document, dict) or set(document) != expected_keys:
        raise _error("EGH037", "identity document has an unexpected schema shape")
    if document.get("schema") != IDENTITY_SCHEMA or document.get("kind") != IDENTITY_KIND:
        raise _error("EGH037", "identity document schema is unsupported")
    if expected_role not in ROLE_SPECS or document.get("role") != expected_role:
        raise _error("EGH037", "identity document role does not match this deployment")
    device_id, expected_user = ROLE_SPECS[expected_role]
    if document.get("device_id") != device_id or document.get("headscale_user") != expected_user:
        raise _error("EGH037", "identity document device/user does not match the role")
    node_id = _validate_node_id(document.get("node_id"), label="identity node_id")
    ipv4 = _validate_canonical_ipv4(document.get("ipv4"), label="identity ipv4")
    ipv6 = _validate_canonical_ipv6(document.get("ipv6"), label="identity ipv6")
    control = document.get("control")
    control_keys = {"device_id", "headscale_user", "node_id", "ipv4", "ipv6"}
    if not isinstance(control, dict) or set(control) != control_keys:
        raise _error("EGH037", "identity control object has an unexpected shape")
    if control.get("device_id") != ROLE_SPECS["control"][0] or control.get("headscale_user") != ROLE_SPECS["control"][1]:
        raise _error("EGH037", "identity control device/user is invalid")
    control_node = _validate_node_id(control.get("node_id"), label="control node_id")
    control_v4 = _validate_canonical_ipv4(control.get("ipv4"), label="control ipv4")
    control_v6 = _validate_canonical_ipv6(control.get("ipv6"), label="control ipv6")
    if expected_role == "control":
        if (node_id, ipv4, ipv6) != (control_node, control_v4, control_v6):
            raise _error("EGH037", "control identity is internally inconsistent")
    else:
        if node_id == control_node or (ipv4 == control_v4):
            raise _error("EGH037", "egress identity must be distinct from control")
    if networks is not None:
        _validate_ip_in_mesh(ipv4, networks)
        if ipv6 is not None:
            _validate_ip_in_mesh(ipv6, networks)
        _validate_ip_in_mesh(control_v4, networks)
        if control_v6 is not None:
            _validate_ip_in_mesh(control_v6, networks)
    integrity = document.get("integrity")
    if not isinstance(integrity, dict) or set(integrity) != {"alg", "key", "value"}:
        raise _error("EGH037", "identity integrity object is malformed")
    if integrity.get("alg") != "hmac-sha256" or integrity.get("key") != "egress.service_token":
        raise _error("EGH037", "identity integrity algorithm is unsupported")
    value = integrity.get("value")
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value):
        raise _error("EGH037", "identity integrity value is malformed")
    payload = _identity_payload(document)
    expected = _identity_mac(payload, service_token)
    if not hmac.compare_digest(value, expected):
        raise _error("EGH037", "identity document failed integrity verification", hint="regenerate it on the control host with egress adopt")
    return {
        "role": expected_role,
        "device_id": device_id,
        "headscale_user": expected_user,
        "node_id": node_id,
        "ipv4": ipv4,
        "ipv6": ipv6,
        "control": {
            "device_id": ROLE_SPECS["control"][0],
            "headscale_user": ROLE_SPECS["control"][1],
            "node_id": control_node,
            "ipv4": control_v4,
            "ipv6": control_v6,
        },
    }


def read_identity_file(
    path: Path,
    *,
    service_token: str,
    expected_role: str,
    networks: Sequence[ipaddress.IPv4Network | ipaddress.IPv6Network] | None = None,
) -> dict[str, Any]:
    raw = _read_regular_bytes(Path(path), max_bytes=IDENTITY_MAX_BYTES, label="identity file")
    document = _strict_json_load(raw, label="identity file")
    return verify_identity_document(document, service_token=service_token, expected_role=expected_role, networks=networks)


# ---------------------------------------------------------------------------
# Local control-plane adoption CLI wrapper
# ---------------------------------------------------------------------------

def _compose_file_for_profile(config_dir: Path, profile: str) -> tuple[Path, Path]:
    name = {
        "single-host": "compose.single-host.yml",
        "control": "compose.split-control.yml",
    }.get(profile)
    if name is None:
        raise _error("EGH040", "infrastructure adoption must run on a single-host or split control host", exit_code=2)
    compose_file = config_dir / "compose" / name
    env_file = config_dir / ".env"
    if not compose_file.is_file() or not env_file.is_file():
        raise _error("EGH040", "rendered control Compose project is missing", hint="run bootstrap/render on the control host first", exit_code=2)
    return compose_file, env_file


def _parse_adopt_stdout(stdout: str, *, expected_role: str, expected_node_id: str) -> str:
    if not isinstance(stdout, str) or not stdout or len(stdout) > 4096:
        raise _error("EGH041", "adopt_infrastructure returned no valid result")
    text = stdout.strip()
    if "\n" in text or "\r" in text:
        raise _error("EGH041", "adopt_infrastructure stdout must be one JSON object")
    try:
        doc = json.loads(text, object_pairs_hook=lambda pairs: _reject_dup_pairs(pairs), parse_constant=lambda _: (_ for _ in ()).throw(ValueError("constant")))
    except (ValueError, json.JSONDecodeError) as exc:
        raise _error("EGH041", "adopt_infrastructure returned malformed JSON") from exc
    device_id = ROLE_SPECS[expected_role][0]
    if not isinstance(doc, dict) or set(doc) != {"status", "device_id", "node_id"}:
        raise _error("EGH041", "adopt_infrastructure result has an unexpected shape")
    if doc.get("status") not in ("adopted", "unchanged"):
        raise _error("EGH041", "adopt_infrastructure returned an unsupported status")
    if doc.get("device_id") != device_id or doc.get("node_id") != expected_node_id:
        raise _error("EGH041", "adopt_infrastructure result does not match the requested role/node")
    return str(doc["status"])


def _reject_dup_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


def invoke_adopt_infrastructure(
    *,
    state_root: Path,
    profile: str,
    role: str,
    node_id: str,
    ipv4: str,
    ipv6: str | None,
    timeout_s: int = 30,
    runner: Callable[..., CommandResult] | None = None,
) -> str:
    if role not in ROLE_SPECS:
        raise _error("EGH040", "role must be control or egress", exit_code=2)
    if profile not in ("single-host", "control"):
        raise _error("EGH040", "adoption requires a control-host deployment", exit_code=2)
    if profile == "single-host" and role != "control":
        raise _error("EGH040", "single-host supports only the control infrastructure row", exit_code=2)
    config_dir = Path(state_root) / "config"
    compose_file, env_file = _compose_file_for_profile(config_dir, profile)
    node_id = _validate_node_id(node_id)
    ipv4 = _validate_canonical_ipv4(ipv4, label="ipv4")
    ipv6 = _validate_canonical_ipv6(ipv6, label="ipv6")
    argv = [
        "docker", "compose",
        "--project-directory", str(config_dir),
        "--env-file", str(env_file),
        "-f", str(compose_file),
        "exec", "-T", "control-plane",
        "python", "-m", "app.adopt_infrastructure",
        "--config", "/etc/ownmesh/control.toml",
        "--role", role,
        "--node-id", node_id,
        "--ipv4", ipv4,
    ]
    if ipv6 is not None:
        argv.extend(["--ipv6", ipv6])
    active_runner = runner or _default_runner
    try:
        result = active_runner(argv, timeout_s=float(timeout_s), env=_compose_env(Path(state_root)))
    except MeshctlError:
        raise
    except Exception as exc:
        raise _error("EGH041", "infrastructure adoption command failed to run") from exc
    if result.returncode != 0:
        stderr = (result.stderr or "").strip().splitlines()
        code = stderr[-1].strip() if stderr else ""
        if not _ERROR_CODE_RE.fullmatch(code):
            code = "unclassified"
        raise _error("EGH041", f"adopt_infrastructure failed ({code})", hint="verify the control-plane container is healthy and the Headscale node/addresses match")
    if (result.stderr or "").strip():
        raise _error("EGH041", "adopt_infrastructure wrote unexpected stderr on success")
    return _parse_adopt_stdout(result.stdout or "", expected_role=role, expected_node_id=node_id)


def _identity_default_path(state_root: Path, role: str) -> Path:
    return Path(state_root) / "identity" / f"{role}-identity.json"


def adopt_and_export_identity(
    *,
    state_root: Path,
    role: str,
    node_id: str | None = None,
    ipv4: str | None = None,
    ipv6: str | None = None,
    identity_out: Path | None = None,
    timeout_s: int = 30,
    runner: Callable[..., CommandResult] | None = None,
    transport: httpx.BaseTransport | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Verify Headscale nodes/addresses, invoke local adoption CLI, emit non-secret identity."""
    state_root = Path(state_root)
    if role not in ROLE_SPECS:
        raise _error("EGH040", "role must be control or egress", exit_code=2)
    profile = _state_profile(state_root)
    if profile not in ("single-host", "control"):
        raise _error("EGH040", "egress adopt must run on the control host", exit_code=2)
    if profile == "single-host" and role != "control":
        raise _error("EGH040", "single-host supports only the control infrastructure row", exit_code=2)
    networks = _mesh_prefixes(state_root)
    base_url, api_key = _headscale_base_url_and_key(state_root)
    admin = HeadscaleAdmin(base_url, api_key, transport=transport)
    target = admin.find_node(role, node_id=node_id, networks=networks, now=now)
    if ipv4 is not None:
        supplied_v4 = _validate_canonical_ipv4(ipv4, label="ipv4")
        if supplied_v4 != target["ipv4"]:
            raise _error("EGH042", "declared ipv4 does not match the Headscale node")
    if ipv6 is not None:
        supplied_v6 = _validate_canonical_ipv6(ipv6, label="ipv6")
        if supplied_v6 != target["ipv6"]:
            raise _error("EGH042", "declared ipv6 does not match the Headscale node")
    if role == "control":
        control_node = target
    else:
        control_node = admin.find_node("control", networks=networks, now=now)
        if control_node["node_id"] == target["node_id"] or control_node["ipv4"] == target["ipv4"]:
            raise _error("EGH042", "control and egress Headscale identities must be distinct")

    statuses: dict[str, str] = {}
    if role == "egress":
        # Both infrastructure rows are validated/adopted on the split control host.
        statuses["control"] = invoke_adopt_infrastructure(
            state_root=state_root, profile=profile, role="control",
            node_id=control_node["node_id"], ipv4=control_node["ipv4"], ipv6=control_node["ipv6"],
            timeout_s=timeout_s, runner=runner,
        )
    statuses[role] = invoke_adopt_infrastructure(
        state_root=state_root, profile=profile, role=role,
        node_id=target["node_id"], ipv4=target["ipv4"], ipv6=target["ipv6"],
        timeout_s=timeout_s, runner=runner,
    )
    service_token = _control_service_token(state_root)
    document = build_identity_document(role=role, target=target, control=control_node, service_token=service_token)
    out_path = Path(identity_out) if identity_out is not None else _identity_default_path(state_root, role)
    write_identity_file(path=out_path, document=document)
    return {
        "status": "adopted",
        "profile": profile,
        "role": role,
        "device_id": ROLE_SPECS[role][0],
        "headscale_user": ROLE_SPECS[role][1],
        "node_id": target["node_id"],
        "ipv4": target["ipv4"],
        "ipv6": target["ipv6"],
        "control": {
            "device_id": ROLE_SPECS["control"][0],
            "headscale_user": ROLE_SPECS["control"][1],
            "node_id": control_node["node_id"],
            "ipv4": control_node["ipv4"],
            "ipv6": control_node["ipv6"],
        },
        "adoption": statuses,
        "identity_file": str(out_path),
    }


__all__ = [
    "BUNDLE_ALLOWED",
    "BUNDLE_CA_FILE",
    "BUNDLE_REQUIRED",
    "HeadscaleAdmin",
    "adopt_and_export_identity",
    "build_bundle",
    "build_identity_document",
    "install_bundle",
    "invoke_adopt_infrastructure",
    "read_identity_file",
    "verify_identity_document",
    "write_identity_file",
]
