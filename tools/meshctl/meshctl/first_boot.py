"""Single-host and split-control first-boot plan/apply helper.

This module reuses the state tree and rendered Compose/configuration produced by
``meshctl bootstrap --apply``.  Default mode is read-only planning; ``--apply`` is
required to start the explicitly configured local stack, replace a placeholder
Headscale API key with a verified key from the pinned Headscale container, join
the control overlay-client, adopt the Headscale-assigned identity, register the
unique control node as the infrastructure ``dev_control`` device, and re-render
the actual-address configuration idempotently.

No secret is placed in a subprocess argument, report, error message, or log.
All writes to credential files use same-directory temp + fsync + atomic rename.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import stat
import subprocess
import time
import tomllib
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx
import yaml
from cryptography import x509

from .caddy import HEADSCALE_PIN
from .compose_render import OVERLAY_TS_SOCKET, check_compose_project
from .config import load_deployment, validate_deployment_data
from .keys import CONTROL_GID, CONTROL_UID
from .render import IMAGE_ENV_KEYS, render_all, repair_render_permissions, write_render
from .util import (
    IS_WINDOWS,
    MeshctlError,
    atomic_write_bytes,
    atomic_write_text,
    ensure_dir,
    is_root,
    posix_mode,
)

DEFAULT_TIMEOUT_S = 180
MIN_TIMEOUT_S = 5
MAX_TIMEOUT_S = 3600
DEFAULT_POLL_INTERVAL_S = 0.5
CONTROL_DEVICE_ID = "dev_control"
CONTROL_HEADSCALE_USER = "om-dev-control"
CONTROL_OVERLAY_HOSTNAME = "ownmesh-control"
HEADSCALE_API_KEY_EXPIRY = "2160h"  # 90 days for the control-plane service only.
PREAUTH_TTL_S = 900
OVERLAY_UID = 20003
OVERLAY_GID = 20003
TUN_DEVICE_PATH = Path("/dev/net/tun")
UNPRIVILEGED_PORT_START_PATH = Path("/proc/sys/net/ipv4/ip_unprivileged_port_start")
CADDY_MIN_BIND_PORT = 80
PENDING_RELOAD_FILE = ".first-boot-reload.json"
HEADSCALE_KEY_RELOAD_FILE = "secrets/headscale.api_key"
CORE_RELOAD_SERVICES = ("control-plane", "caddy")
SERVICES_BY_RENDERED_FILE = {
    "control.toml": ("control-plane",),
    "caddy/caddy.json": ("caddy",),
    ".env": ("control-plane", "caddy"),
}
UNRELOADABLE_RENDER_PREFIXES = ("headscale/", "overlay/", "compose/")
SINGLE_HOST_SERVICES = {
    "migrate",
    "headscale",
    "control-plane",
    "caddy",
    "overlay-client",
    "egress-ctl",
    "egress-proxy",
}
CONTROL_SERVICES = {"migrate", "headscale", "control-plane", "caddy", "overlay-client"}
SUPPORTED_PROFILES = ("single-host", "control")
PROFILE_COMPOSE_FILES = {
    "single-host": "compose.single-host.yml",
    "control": "compose.split-control.yml",
}
PROFILE_COMPOSE_PROJECTS = {
    "single-host": "ownmesh-single-host",
    "control": "ownmesh-split-control",
}
PROFILE_SERVICES = {
    "single-host": SINGLE_HOST_SERVICES,
    "control": CONTROL_SERVICES,
}
PROFILE_LABELS = {
    "single-host": "single-host",
    "control": "split-control",
}
_ADOPT_STDOUT_LIMIT = 4096
_PRINTABLE_SECRET_RE = re.compile(r"^[!-~]{16,1000}$")
_PREAUTH_RE = re.compile(r"^[!-~]{16,512}$")
_NODE_ID_RE = re.compile(r"^[1-9][0-9]{0,19}$")
_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_ENV_KEY_RE = re.compile(r"^[A-Z0-9_]+$")
_PEM_BLOCK_RE = re.compile(r"-----BEGIN ([A-Z0-9 ]+)-----.*?-----END \1-----", re.DOTALL)
_ENV_KEYS_TO_PASS = (
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "TMPDIR",
    "TMP",
    "TEMP",
    "DOCKER_HOST",
    "DOCKER_CONFIG",
    "DOCKER_CONTEXT",
    "XDG_RUNTIME_DIR",
    "LANG",
    "LC_ALL",
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
)


@dataclass(frozen=True)
class CommandResult:
    returncode: int
    stdout: str
    stderr: str


class SubprocessRunner:
    """Bounded, non-shell command runner; never logs output or uses shell interpolation."""

    def __call__(self, argv: list[str], *, timeout_s: float, env: dict[str, str]) -> CommandResult:
        if timeout_s <= 0:
            raise MeshctlError("first-boot command budget exhausted", code="FB009", exit_code=1)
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
        except FileNotFoundError as exc:
            raise MeshctlError(
                "required local command is unavailable",
                code="FB010",
                hint="install Docker Engine with Compose v2 on the configured Linux host",
                exit_code=1,
            ) from exc
        except subprocess.TimeoutExpired as exc:
            raise MeshctlError("first-boot command timed out", code="FB009", exit_code=1) from exc
        except OSError as exc:
            raise MeshctlError("local command could not be executed", code="FB010", exit_code=1) from exc
        return CommandResult(proc.returncode, proc.stdout, proc.stderr)


def _error(code: str, message: str, *, hint: str = "", exit_code: int = 1) -> MeshctlError:
    return MeshctlError(message, code=code, hint=hint, exit_code=exit_code)


def _read_regular_text(path: Path, *, max_bytes: int = 2 * 1024 * 1024, missing_code: str = "FB003") -> str:
    try:
        info = path.lstat()
    except FileNotFoundError as exc:
        raise _error(
            missing_code,
            f"required first-boot file is missing: {path}",
            hint="run `meshctl bootstrap --apply --config <deployment.toml>` first",
        ) from exc
    except OSError as exc:
        raise _error("FB004", f"cannot inspect state file: {path}") from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise _error("FB004", f"state path must be a regular file, not a symlink: {path}")
    if info.st_size > max_bytes:
        raise _error("FB004", f"state file exceeds size limit: {path}")
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise _error("FB004", f"cannot read state file: {path}") from exc


def _parse_env(text: str) -> dict[str, str]:
    values: dict[str, str] = {}
    for line_no, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            raise _error("FB004", f"rendered .env has malformed line {line_no}")
        key, value = line.split("=", 1)
        if not _ENV_KEY_RE.fullmatch(key):
            raise _error("FB004", f"rendered .env has invalid key on line {line_no}")
        if key in values:
            raise _error("FB004", f"rendered .env has duplicate key {key}")
        values[key] = value
    return values


def _compose_env(state_root: Path) -> dict[str, str]:
    env = {key: os.environ[key] for key in _ENV_KEYS_TO_PASS if key in os.environ}
    env["MESH_STATE_ROOT"] = str(state_root)
    return env


def _pending_reload_path(ctx: _Context) -> Path:
    return ctx.state_root / PENDING_RELOAD_FILE


def _read_pending_reload(ctx: _Context) -> dict[str, Any] | None:
    path = _pending_reload_path(ctx)
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise _error("FB004", "cannot inspect pending first-boot reload marker") from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode) or info.st_size > 65536:
        raise _error("FB004", "pending first-boot reload marker is unsafe")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise _error("FB004", "pending first-boot reload marker is invalid") from exc
    if not isinstance(data, dict) or data.get("schema") != 1:
        raise _error("FB004", "pending first-boot reload marker has an unsupported schema")
    services = data.get("services")
    files = data.get("files", [])
    if (
        not isinstance(services, list)
        or not services
        or any(service not in CORE_RELOAD_SERVICES for service in services)
        or len(set(services)) != len(services)
        or not isinstance(files, list)
        or any(not isinstance(rel, str) or not rel for rel in files)
    ):
        raise _error("FB004", "pending first-boot reload marker has invalid services or files")
    return {
        "services": [service for service in CORE_RELOAD_SERVICES if service in services],
        "files": sorted(set(files)),
    }


def _write_pending_reload(ctx: _Context, services: set[str] | list[str], files: list[str] | set[str]) -> list[str]:
    if not ctx.apply:
        raise RuntimeError("pending reload marker write is forbidden in read-only plan mode")
    ordered = [service for service in CORE_RELOAD_SERVICES if service in set(services)]
    if not ordered:
        raise _error("FB013", "pending reload requires at least one allowed core service")
    if any(service not in CORE_RELOAD_SERVICES for service in services):
        raise _error("FB013", "pending reload refused disallowed service identities")
    path = _pending_reload_path(ctx)
    if path.is_symlink():
        raise _error("FB008", "pending reload marker path must not be a symlink")
    payload = {
        "schema": 1,
        "services": ordered,
        "files": sorted(set(files)),
    }
    try:
        atomic_write_text(path, json.dumps(payload, sort_keys=True, indent=2) + "\n", mode=0o600, create_parents=False)
    except OSError as exc:
        raise _error("FB008", "pending reload marker could not be persisted") from exc
    return ordered


def _clear_pending_reload(ctx: _Context) -> None:
    path = _pending_reload_path(ctx)
    if path.is_symlink():
        raise _error("FB008", "pending reload marker path must not be a symlink")
    try:
        path.unlink()
    except FileNotFoundError:
        return
    except OSError as exc:
        raise _error("FB008", "pending reload marker could not be cleared") from exc


class _Context:
    def __init__(
        self,
        *,
        dep: dict[str, Any],
        config_path: Path,
        state_root: Path,
        profile: str,
        apply: bool,
        timeout_s: int,
        runner: Callable[..., CommandResult],
        headscale_transport: httpx.BaseTransport | None,
        clock: Callable[[], float],
        sleep: Callable[[float], None],
        poll_interval_s: float,
        host_preflight: Callable[[], None],
    ) -> None:
        self.dep = dep
        self.config_path = config_path
        self.state_root = state_root
        self.config_dir = state_root / "config"
        self.secrets_dir = state_root / "secrets"
        self.profile = profile
        self.apply = apply
        self.runner = runner
        self.headscale_transport = headscale_transport
        self.clock = clock
        self.sleep = sleep
        self.poll_interval_s = poll_interval_s
        self.host_preflight = host_preflight
        self.deadline = clock() + timeout_s
        self.root_uid = CONTROL_UID if (not IS_WINDOWS and is_root()) else None
        self.root_gid = CONTROL_GID if self.root_uid is not None else None
        self.overlay_uid = OVERLAY_UID if self.root_uid is not None else None
        self.overlay_gid = OVERLAY_GID if self.root_uid is not None else None

    def remaining(self) -> float:
        return self.deadline - self.clock()

    def require_budget(self, minimum: float = 0.5) -> float:
        remaining = self.remaining()
        if remaining <= minimum:
            raise _error("FB009", "first-boot timed out before completing")
        return remaining

    @property
    def compose_file(self) -> Path:
        filename = PROFILE_COMPOSE_FILES.get(self.profile)
        if filename is None:
            raise _error("FB002", "first-boot supports only the single-host and control profiles", exit_code=2)
        return self.config_dir / "compose" / filename

    @property
    def env_file(self) -> Path:
        return self.config_dir / ".env"

    def compose_argv(self, args: list[str]) -> list[str]:
        return [
            "docker",
            "compose",
            "--project-directory",
            str(self.config_dir),
            "--env-file",
            str(self.env_file),
            "-f",
            str(self.compose_file),
            *args,
        ]

    def compose_command(self, args: list[str], *, cap_s: float = 70.0) -> CommandResult:
        remaining = self.require_budget()
        timeout_s = max(0.5, min(cap_s, remaining))
        return self.runner(
            self.compose_argv(args),
            timeout_s=timeout_s,
            env=_compose_env(self.state_root),
        )

    def run_compose(self, args: list[str], *, stage: str, cap_s: float = 70.0) -> CommandResult:
        result = self.compose_command(args, cap_s=cap_s)
        if result.returncode != 0:
            raise _error(
                "FB010",
                f"first-boot stage {stage} failed with exit code {result.returncode}",
                hint="inspect the explicitly configured local Docker stack; raw command output is withheld to avoid credential leakage",
            )
        return result

    def wait_timeout_arg(self, cap_s: int = 60) -> str:
        remaining = self.require_budget()
        if remaining < 2:
            raise _error("FB009", "first-boot timed out before starting Compose services")
        return str(max(1, min(cap_s, int(remaining - 1))))


def _image_lock_from_rendered(ctx: _Context) -> tuple[dict[str, Any], dict[str, str]]:
    env = _parse_env(_read_regular_text(ctx.env_file))
    try:
        lock_doc = json.loads(_read_regular_text(ctx.config_dir / "deployment.lock.json"))
    except json.JSONDecodeError as exc:
        raise _error("FB004", "rendered deployment.lock.json is invalid JSON") from exc
    if not isinstance(lock_doc, dict):
        raise _error("FB004", "rendered deployment.lock.json is invalid")
    embedded = lock_doc.get("image_lock")
    if not isinstance(embedded, dict):
        raise _error("FB004", "rendered deployment.lock.json has no image_lock metadata")
    images: dict[str, dict[str, str]] = {}
    for key, env_key in IMAGE_ENV_KEYS.items():
        value = env.get(env_key)
        if not isinstance(value, str) or "@" not in value:
            raise _error("FB004", f"rendered .env lacks a digest-pinned {env_key}")
        ref, _, digest = value.rpartition("@")
        if not ref or ":" in ref.rsplit("/", 1)[-1] or " " in ref or not _DIGEST_RE.fullmatch(digest):
            raise _error("FB004", f"rendered .env has an unsafe image reference in {env_key}")
        images[key] = {"ref": ref, "digest": digest}
    status = embedded.get("status")
    resolved = embedded.get("resolved")
    if not isinstance(status, str) or not isinstance(resolved, bool):
        raise _error("FB004", "rendered image_lock metadata is incomplete")
    lock: dict[str, Any] = {
        "schema": 1,
        "status": status,
        "resolved": resolved,
        "_path": embedded.get("path") or "<rendered>",
        "images": images,
    }
    return lock, env


def _permission_bits_for_uid_gid(
    st_mode: int, st_uid: int, st_gid: int, *, uid: int, gid: int
) -> int:
    if st_uid == uid:
        return (st_mode >> 6) & 0o7
    if st_gid == gid:
        return (st_mode >> 3) & 0o7
    return st_mode & 0o7


def _check_host_prerequisites(
    *,
    tun_path: Path = TUN_DEVICE_PATH,
    port_start_path: Path = UNPRIVILEGED_PORT_START_PATH,
    stat_func: Callable[[Path], os.stat_result] = os.stat,
) -> None:
    """Fail before starting Compose when the host cannot support the stack.

    The overlay-client process runs as UID/GID 20003 and opens ``/dev/net/tun``
    after dropping privileges; Caddy runs as UID 20001 without relying on a
    non-root bind capability, so ports 80/443 require the host sysctl to allow
    unprivileged binding there.
    """

    try:
        tun_stat = stat_func(tun_path)
    except OSError as exc:
        raise _error(
            "FB015",
            "host /dev/net/tun is unavailable for the overlay client",
            hint="expose /dev/net/tun to overlay-client UID/GID 20003 before first-boot",
        ) from exc
    tun_mode = int(tun_stat.st_mode)
    if not stat.S_ISCHR(tun_mode):
        raise _error(
            "FB015",
            "host /dev/net/tun must be a character device",
            hint="create or expose the TUN device for the overlay client",
        )
    tun_bits = _permission_bits_for_uid_gid(
        tun_mode,
        int(tun_stat.st_uid),
        int(tun_stat.st_gid),
        uid=OVERLAY_UID,
        gid=OVERLAY_GID,
    )
    if (tun_bits & 0o6) != 0o6:
        raise _error(
            "FB015",
            "host /dev/net/tun is not readable and writable by overlay-client UID/GID 20003",
            hint="grant read/write access on /dev/net/tun to UID/GID 20003 (for example chmod 0666 /dev/net/tun) before first-boot",
        )

    try:
        raw = port_start_path.read_text(encoding="ascii").strip()
    except (OSError, UnicodeError) as exc:
        raise _error(
            "FB016",
            "host net.ipv4.ip_unprivileged_port_start is unavailable",
            hint="set net.ipv4.ip_unprivileged_port_start to 0 (or at most 80) so Caddy can bind 80/443 as UID 20001",
        ) from exc
    if not re.fullmatch(r"[0-9]+", raw):
        raise _error(
            "FB016",
            "host net.ipv4.ip_unprivileged_port_start is not a valid integer",
            hint="set net.ipv4.ip_unprivileged_port_start to 0 (or at most 80) before first-boot",
        )
    port_start = int(raw, 10)
    if port_start > CADDY_MIN_BIND_PORT:
        raise _error(
            "FB016",
            f"host net.ipv4.ip_unprivileged_port_start={port_start} prevents non-root Caddy from binding 80/443",
            hint="set net.ipv4.ip_unprivileged_port_start to 0 (or at most 80) before first-boot",
        )


def _validate_bootstrapped_state(ctx: _Context) -> dict[str, Any]:
    if ctx.profile not in SUPPORTED_PROFILES:
        raise _error(
            "FB002",
            "first-boot supports only the single-host and control profiles",
            hint="split egress nodes use the separate egress workflow",
            exit_code=2,
        )
    profile_label = PROFILE_LABELS[ctx.profile]
    compose_file_name = PROFILE_COMPOSE_FILES[ctx.profile]
    if not ctx.state_root.is_dir():
        raise _error(
            "FB003",
            "bootstrap state root does not exist",
            hint="run `meshctl bootstrap --apply --config <deployment.toml>` first",
        )
    required = (
        "config/control.toml",
        "config/.env",
        "config/deployment.lock.json",
        "config/headscale/config.yaml",
        f"config/compose/{compose_file_name}",
        "secrets/overlay/control_url",
    )
    paths: dict[str, Path] = {}
    for rel in required:
        path = ctx.state_root / rel
        resolved = path.resolve() if path.exists() else path
        if not resolved.is_relative_to(ctx.state_root):
            raise _error("FB004", f"state path escapes the configured state root: {rel}")
        paths[rel] = path
        _read_regular_text(path)

    try:
        control = tomllib.loads(paths["config/control.toml"].read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as exc:
        raise _error("FB004", "rendered control.toml is invalid TOML") from exc
    server = control.get("server") if isinstance(control.get("server"), dict) else {}
    headscale_cfg = control.get("headscale") if isinstance(control.get("headscale"), dict) else {}
    base_url = headscale_cfg.get("base_url")
    if not isinstance(base_url, str):
        raise _error("FB004", "rendered control.toml does not target the local loopback Headscale API")
    parsed_url = urlsplit(base_url)
    try:
        port = parsed_url.port
    except ValueError as exc:
        raise _error("FB004", "rendered control.toml has an invalid Headscale URL port") from exc
    if (
        parsed_url.scheme != "http" or parsed_url.hostname not in ("127.0.0.1", "::1", "localhost")
        or parsed_url.username is not None or parsed_url.password is not None
        or parsed_url.path not in ("", "/") or parsed_url.query or parsed_url.fragment
        or port is not None and not 1 <= port <= 65535
    ):
        raise _error("FB004", "rendered control.toml does not target the local loopback Headscale API")
    headscale_host = ctx.dep.get("instance", {}).get("headscale_host")
    if not isinstance(headscale_host, str) or server.get("headscale_url") != f"https://{headscale_host}":
        raise _error("FB004", "rendered control.toml headscale_url does not match deployment.toml")

    headscale_text = paths["config/headscale/config.yaml"].read_text(encoding="utf-8")
    if f"pinned Headscale v{HEADSCALE_PIN}" not in headscale_text:
        raise _error("FB004", "rendered Headscale configuration is not pinned to the supported version")
    try:
        headscale_yaml = yaml.safe_load(headscale_text)
    except yaml.YAMLError as exc:
        raise _error("FB004", "rendered Headscale configuration is invalid YAML") from exc
    if not isinstance(headscale_yaml, dict) or headscale_yaml.get("server_url") != f"https://{headscale_host}":
        raise _error("FB004", "rendered Headscale server_url does not match deployment.toml")

    lock, env = _image_lock_from_rendered(ctx)
    if env.get("MESH_PROFILE") != ctx.profile:
        raise _error("FB004", f"rendered .env profile is not {ctx.profile}")
    headscale_image = env.get("MESH_IMAGE_HEADSCALE", "")
    if "@sha256:" not in headscale_image or ":latest" in headscale_image:
        raise _error("FB004", "rendered Headscale image is not digest-pinned")

    try:
        compose = yaml.safe_load(_read_regular_text(ctx.compose_file))
    except yaml.YAMLError as exc:
        raise _error("FB004", f"rendered {profile_label} Compose file is invalid YAML") from exc
    if not isinstance(compose, dict):
        raise _error("FB004", f"rendered {profile_label} Compose file is invalid")
    problems = check_compose_project(compose, expected_services=PROFILE_SERVICES[ctx.profile])
    if problems:
        raise _error("FB004", f"rendered {profile_label} Compose file violates host-network/UID invariants")
    expected_project = PROFILE_COMPOSE_PROJECTS[ctx.profile]
    if compose.get("name") != expected_project:
        raise _error("FB004", f"rendered Compose project is not {expected_project}")

    control_url_raw = _read_regular_text(paths["secrets/overlay/control_url"])
    control_url = control_url_raw.removesuffix("\n")
    if (
        "\n" in control_url
        or "\r" in control_url
        or any(ch.isspace() for ch in control_url)
        or control_url != control_url.strip()
        or control_url != f"https://{headscale_host}"
    ):
        raise _error("FB004", "rendered overlay control_url does not match deployment.toml")
    key_state = _inspect_headscale_api_key(ctx)
    rendered_identity = _inspect_rendered_identity(ctx)
    warnings: list[str] = []
    if env.get("MESH_STATE_ROOT") != str(ctx.state_root):
        warnings.append("compose_env_state_root_override")
    tls = ctx.dep.get("tls") if isinstance(ctx.dep.get("tls"), dict) else {}
    provider = tls.get("provider", "acme")
    if provider == "acme":
        acme_path = ctx.secrets_dir / "caddy" / "acme-dns.env"
        try:
            acme_text = _read_regular_text(acme_path)
        except MeshctlError:
            acme_text = ""
        populated = any(
            line.strip() and not line.strip().startswith("#") and "=" in line
            for line in acme_text.splitlines()
        )
        if not populated:
            warnings.append("acme_dns_secret_placeholder")
    overlay_ca_path = ctx.secrets_dir / "overlay" / "ca.crt"
    if overlay_ca_path.is_symlink():
        raise _error("FB004", "overlay ca.crt must not be a symlink")
    if overlay_ca_path.exists() and not overlay_ca_path.is_file():
        raise _error("FB004", "overlay ca.crt must be a regular file")
    pending_reload = _read_pending_reload(ctx)
    return {
        "control": control,
        "env": env,
        "image_lock": lock,
        "headscale_api_key": key_state,
        "rendered_identity": rendered_identity,
        "overlay_ca": {
            "provider": provider,
            "required": provider == "internal-ca",
            "target_present": overlay_ca_path.is_file(),
        },
        "pending_reload": pending_reload,
        "warnings": warnings,
        "base_url": base_url.rstrip("/"),
    }


def _inspect_headscale_api_key(ctx: _Context) -> dict[str, Any]:
    path = ctx.secrets_dir / "headscale.api_key"
    result: dict[str, Any] = {
        "path": path.as_posix(),
        "present": False,
        "shape_valid": False,
        "placeholder_suspected": False,
        "status": "missing",
        "verified": False,
        "configured": False,
    }
    try:
        info = path.lstat()
    except FileNotFoundError:
        return result
    except OSError:
        result["status"] = "invalid"
        return result
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode) or info.st_size > 4096:
        result["status"] = "invalid_path"
        return result
    result["present"] = True
    try:
        raw = path.read_text(encoding="ascii")
    except (OSError, UnicodeDecodeError):
        result["status"] = "invalid"
        return result
    value = raw.removesuffix("\n")
    if "\n" in value or "\r" in value or not _PRINTABLE_SECRET_RE.fullmatch(value):
        result["status"] = "invalid"
        return result
    result["shape_valid"] = True
    result["placeholder_suspected"] = bool(re.fullmatch(r"[A-Za-z0-9_-]{43}", value))
    result["status"] = "present_unverified"
    result["configured"] = False
    return result


def _inspect_rendered_identity(ctx: _Context) -> dict[str, Any]:
    path = ctx.config_dir / "egress" / "egress-ctl.toml"
    try:
        doc = tomllib.loads(_read_regular_text(path))
    except (MeshctlError, tomllib.TOMLDecodeError):
        return {"present": False, "adopted": False}
    egress = doc.get("egress") if isinstance(doc.get("egress"), dict) else {}
    node_id = egress.get("node_id")
    ipv4 = egress.get("overlay_ipv4")
    ipv6 = egress.get("overlay_ipv6")
    adopted = (
        isinstance(node_id, str)
        and bool(_NODE_ID_RE.fullmatch(node_id))
        and isinstance(ipv4, str)
        and not ipv4.startswith("${")
    )
    return {
        "present": True,
        "adopted": adopted,
        "node_id": node_id if adopted else None,
        "ipv4": ipv4 if adopted else None,
        "ipv6": ipv6 if adopted and isinstance(ipv6, str) and not ipv6.startswith("${") else None,
    }


def _write_secret(
    ctx: _Context,
    path: Path,
    value: str,
    *,
    uid: int | None,
    gid: int | None,
) -> None:
    if not ctx.apply:
        raise RuntimeError("secret write is forbidden in read-only plan mode")
    if path.exists() and (path.is_symlink() or not path.is_file()):
        raise _error("FB008", f"refusing to replace non-regular credential path: {path.name}")
    try:
        if not path.parent.exists() or not path.parent.is_dir():
            raise _error("FB008", f"credential directory is missing: {path.parent.name}")
        if path.parent.is_symlink():
            raise _error("FB008", f"credential directory must not be a symlink: {path.parent.name}")
        ensure_dir(path.parent, mode=0o700, uid=uid, gid=gid)
        atomic_write_text(
            path,
            value if value.endswith("\n") else value + "\n",
            mode=0o400,
            uid=uid,
            gid=gid,
            create_parents=False,
        )
    except MeshctlError:
        raise
    except OSError as exc:
        raise _error("FB008", "credential file could not be written atomically") from exc
    if not IS_WINDOWS:
        mode = posix_mode(path)
        if mode != 0o400:
            raise _error("FB008", "credential file permissions are not 0400")
        if posix_mode(path.parent) != 0o700:
            raise _error("FB008", "credential directory permissions are not 0700")
        if uid is not None:
            try:
                info = path.stat()
                parent_info = path.parent.stat()
            except OSError as exc:
                raise _error("FB008", "credential file could not be verified") from exc
            if info.st_uid != uid or info.st_gid != gid:
                raise _error("FB008", "credential file ownership does not match the service identity")
            if parent_info.st_uid != uid or parent_info.st_gid != gid:
                raise _error("FB008", "credential directory ownership does not match the service identity")


def _credential_permissions_ok(path: Path, *, uid: int | None, gid: int | None) -> bool:
    try:
        info = path.lstat()
    except OSError:
        return False
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        return False
    if not IS_WINDOWS:
        if stat.S_IMODE(info.st_mode) != 0o400:
            return False
        if uid is not None and (info.st_uid != uid or info.st_gid != gid):
            return False
    return True


def _secret_read_value(path: Path) -> str | None:
    try:
        info = path.lstat()
    except OSError:
        return None
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode) or info.st_size > 4096:
        return None
    try:
        raw = path.read_text(encoding="ascii")
    except (OSError, UnicodeDecodeError):
        return None
    value = raw.removesuffix("\n")
    if "\n" in value or "\r" in value or not _PRINTABLE_SECRET_RE.fullmatch(value):
        return None
    return value


class _HeadscaleApi:
    def __init__(self, base_url: str, key: str, ctx: _Context) -> None:
        self.base_url = base_url
        self.key = key
        self.ctx = ctx

    def _request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, str] | None = None,
        json_body: dict[str, Any] | None = None,
    ) -> tuple[int, Any]:
        remaining = self.ctx.require_budget(0.2)
        timeout = max(0.2, min(5.0, remaining))
        try:
            with httpx.Client(
                base_url=self.base_url,
                headers={"Authorization": f"Bearer {self.key}", "Accept": "application/json"},
                timeout=timeout,
                trust_env=False,
                follow_redirects=False,
                transport=self.ctx.headscale_transport,
            ) as client:
                response = client.request(method, path, params=params, json=json_body)
        except MeshctlError:
            raise
        except (httpx.HTTPError, OSError, ValueError) as exc:
            raise _error(
                "FB006",
                "local Headscale API request failed",
                hint="verify the configured Headscale service is healthy on loopback",
            ) from exc
        data: Any = None
        if response.content:
            try:
                data = response.json()
            except ValueError:
                data = None
        return response.status_code, data

    def verify_key(self) -> bool:
        status, data = self._request("GET", "/api/v1/node")
        if status in (401, 403):
            return False
        if status != 200 or not isinstance(data, dict) or not isinstance(data.get("nodes"), list):
            raise _error("FB006", "local Headscale API returned an invalid response")
        return True

    def _validate_user(self, user: Any, *, expected_name: str) -> str:
        if not isinstance(user, dict):
            raise _error("FB006", "Headscale user response is malformed")
        name = user.get("name")
        uid = user.get("id")
        if name != expected_name or user.get("providerId") or user.get("provider") == "oidc":
            raise _error("FB007", "Headscale user conflicts with the first-boot control identity")
        if not isinstance(uid, (str, int)) or isinstance(uid, bool) or not _NODE_ID_RE.fullmatch(str(uid)):
            raise _error("FB006", "Headscale user response has invalid identifier")
        return str(uid)

    def get_user(self) -> str | None:
        status, data = self._request("GET", "/api/v1/user", params={"name": CONTROL_HEADSCALE_USER})
        if status != 200 or not isinstance(data, dict) or not isinstance(data.get("users"), list):
            raise _error("FB006", "local Headscale API returned an invalid user response")
        users = data["users"]
        if len(users) > 1:
            raise _error("FB007", "Headscale has ambiguous users for the first-boot control identity")
        if not users:
            return None
        return self._validate_user(users[0], expected_name=CONTROL_HEADSCALE_USER)

    def ensure_user(self) -> str:
        existing = self.get_user()
        if existing is not None:
            return existing
        status, data = self._request("POST", "/api/v1/user", json_body={"name": CONTROL_HEADSCALE_USER})
        if status not in (200, 201) or not isinstance(data, dict):
            raise _error("FB006", "local Headscale API could not create the control user")
        return self._validate_user(data.get("user"), expected_name=CONTROL_HEADSCALE_USER)

    def create_preauth_key(self, user_id: str) -> str:
        now = datetime.now(UTC).replace(microsecond=0)
        expiration = now + timedelta(seconds=PREAUTH_TTL_S)
        expected_iso = expiration.strftime("%Y-%m-%dT%H:%M:%SZ")
        expected_timestamp = int(expiration.timestamp())
        status, data = self._request(
            "POST",
            "/api/v1/preauthkey",
            json_body={
                "user": user_id,
                "reusable": False,
                "ephemeral": False,
                "expiration": expected_iso,
            },
        )
        if status not in (200, 201) or not isinstance(data, dict):
            raise _error("FB006", "local Headscale API could not create an overlay preauth key")
        key_obj = data.get("preAuthKey")
        if not isinstance(key_obj, dict):
            raise _error("FB006", "local Headscale API returned a malformed preauth key")
        owner = key_obj.get("user")
        if not isinstance(owner, dict) or owner.get("name") != CONTROL_HEADSCALE_USER or str(owner.get("id")) != user_id:
            raise _error("FB007", "Headscale preauth key owner mismatch")
        value = key_obj.get("key")
        expiration = key_obj.get("expiration")
        try:
            expiration_ok = (
                isinstance(expiration, str)
                and int(datetime.fromisoformat(expiration).timestamp())
                == expected_timestamp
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
            raise _error("FB006", "local Headscale API returned an unusable preauth key")
        return value

    def _nodes(self) -> list[dict[str, Any]]:
        status, data = self._request("GET", "/api/v1/node", params={"user": CONTROL_HEADSCALE_USER})
        if status != 200 or not isinstance(data, dict) or not isinstance(data.get("nodes"), list):
            raise _error("FB006", "local Headscale API returned an invalid node response")
        nodes = []
        for row in data["nodes"]:
            if not isinstance(row, dict):
                raise _error("FB006", "local Headscale API returned a malformed node")
            nodes.append(row)
        return nodes

    def find_node(self, user_id: str, ctx: _Context) -> dict[str, Any] | None:
        nodes = self._nodes()
        matched: list[dict[str, Any]] = []
        for row in nodes:
            owner = row.get("user")
            if isinstance(owner, dict) and owner.get("name") == CONTROL_HEADSCALE_USER:
                if str(owner.get("id")) != user_id:
                    raise _error("FB007", "Headscale node owner identifier mismatch")
                matched.append(row)
        if len(matched) > 1:
            raise _error("FB007", "Headscale has ambiguous nodes for the first-boot control identity")
        if not matched:
            return None
        return _validate_node_addresses(matched[0], ctx)


def _validate_node_addresses(node: dict[str, Any], ctx: _Context) -> dict[str, Any]:
    node_id = node.get("id")
    if not isinstance(node_id, (str, int)) or isinstance(node_id, bool) or not _NODE_ID_RE.fullmatch(str(node_id)):
        raise _error("FB007", "Headscale node identifier is invalid")
    raw_addresses = node.get("ipAddresses")
    if not isinstance(raw_addresses, list) or not raw_addresses or any(not isinstance(a, str) for a in raw_addresses):
        raise _error("FB007", "Headscale node has invalid addresses")
    v4_net = ipaddress.ip_network(ctx.dep.get("overlay", {}).get("ipv4_cidr", "100.64.0.0/16"), strict=True)
    v6_text = ctx.dep.get("overlay", {}).get("ipv6_cidr", "fd7a:115c:a1e0::/48")
    v6_net = ipaddress.ip_network(v6_text, strict=True)
    v4: list[str] = []
    v6: list[str] = []
    for raw in raw_addresses:
        try:
            parsed = ipaddress.ip_address(raw)
        except ValueError as exc:
            raise _error("FB007", "Headscale node address is not valid") from exc
        if isinstance(parsed, ipaddress.IPv4Address):
            if parsed not in v4_net:
                raise _error("FB007", "Headscale-assigned IPv4 is outside the configured overlay prefix")
            v4.append(str(parsed))
        else:
            if parsed not in v6_net:
                raise _error("FB007", "Headscale-assigned IPv6 is outside the configured overlay prefix")
            v6.append(str(parsed))
    if len(v4) != 1 or len(v6) > 1:
        raise _error("FB007", "Headscale node address family shape is invalid")
    return {"node_id": str(node_id), "ipv4": v4[0], "ipv6": v6[0] if v6 else None}


def _poll_node(api: _HeadscaleApi, user_id: str, ctx: _Context) -> dict[str, Any]:
    while True:
        node = api.find_node(user_id, ctx)
        if node is not None:
            return node
        remaining = ctx.remaining()
        if remaining <= 0.5:
            raise _error(
                "FB007",
                "timed out waiting for the overlay-client node to join Headscale",
                hint="inspect the local overlay-client container and Caddy hs route",
            )
        ctx.sleep(min(ctx.poll_interval_s, max(0.05, remaining - 0.1)))


def _headscale_api(ctx: _Context, base_url: str, key: str) -> _HeadscaleApi:
    return _HeadscaleApi(base_url, key, ctx)


def _tls_provider(ctx: _Context) -> str:
    tls = ctx.dep.get("tls") if isinstance(ctx.dep.get("tls"), dict) else {}
    return str(tls.get("provider", "acme"))


def _read_caddy_public_root_ca(ctx: _Context) -> str:
    caddy_root = ctx.state_root / "volumes" / "caddy-data"
    if caddy_root.is_symlink() or not caddy_root.is_dir():
        raise _error(
            "FB012",
            "Caddy data volume is not available for internal CA adoption",
            hint="verify the configured Caddy volume under the state root",
        )
    source = caddy_root / "caddy" / "pki" / "authorities" / "local" / "root.crt"
    try:
        info = source.lstat()
    except FileNotFoundError as exc:
        raise _error(
            "FB012",
            "Caddy internal root CA is not available after Caddy became healthy",
            hint="verify the caddy service generated its local root certificate",
        ) from exc
    except OSError as exc:
        raise _error("FB008", "cannot inspect Caddy internal root CA") from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode) or info.st_size > 1_000_000:
        raise _error("FB008", "refusing to copy unsafe Caddy internal CA material")
    try:
        resolved = source.resolve(strict=True)
    except OSError as exc:
        raise _error("FB008", "cannot resolve Caddy internal root CA") from exc
    if not resolved.is_relative_to(caddy_root.resolve()):
        raise _error("FB008", "Caddy internal root CA escapes the Caddy data volume")
    text = _read_regular_text(source, max_bytes=1_000_000, missing_code="FB012")
    if "PRIVATE KEY" in text:
        raise _error("FB008", "refusing to copy private key material from Caddy data")
    labels = [match.group(1) for match in _PEM_BLOCK_RE.finditer(text)]
    if labels != ["CERTIFICATE"] or _PEM_BLOCK_RE.sub("", text).strip():
        raise _error("FB008", "Caddy internal root CA must be a single public PEM certificate")
    try:
        cert = x509.load_pem_x509_certificate(text.encode("ascii"))
        constraints = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
    except (ValueError, UnicodeEncodeError, x509.ExtensionNotFound) as exc:
        raise _error("FB008", "Caddy internal root CA is not a valid public CA certificate") from exc
    if not constraints.ca:
        raise _error("FB008", "Caddy internal root certificate is not a CA certificate")
    return text


def _sync_overlay_ca(ctx: _Context) -> dict[str, Any]:
    target = ctx.secrets_dir / "overlay" / "ca.crt"
    if target.is_symlink() or (target.exists() and not target.is_file()):
        raise _error("FB008", "overlay ca.crt must be a regular non-symlink file")
    if _tls_provider(ctx) == "internal-ca":
        public_ca = _read_caddy_public_root_ca(ctx)
        normalized = public_ca if public_ca.endswith("\n") else public_ca + "\n"
        same = False
        if _credential_permissions_ok(target, uid=ctx.overlay_uid, gid=ctx.overlay_gid):
            try:
                same = target.read_text(encoding="ascii") == normalized
            except (OSError, UnicodeDecodeError):
                same = False
        if same:
            return {
                "id": "overlay-ca",
                "status": "reused",
                "path": "secrets/overlay/ca.crt",
                "public_root_only": True,
            }
        _write_secret(
            ctx,
            target,
            normalized,
            uid=ctx.overlay_uid,
            gid=ctx.overlay_gid,
        )
        return {
            "id": "overlay-ca",
            "status": "copied",
            "path": "secrets/overlay/ca.crt",
            "public_root_only": True,
        }
    action: dict[str, Any] = {
        "id": "overlay-ca",
        "status": "not_required",
        "path": "secrets/overlay/ca.crt",
    }
    if target.exists():
        try:
            target.unlink()
        except OSError as exc:
            raise _error("FB008", "stale overlay ca.crt could not be removed for external ACME") from exc
        action["status"] = "removed"
        action["description"] = "removed stale internal CA for external ACME"
    return action


def _local_overlay_status(ctx: _Context) -> dict[str, Any]:
    result = ctx.run_compose(
        [
            "exec",
            "-T",
            "--user=20003:20003",
            "overlay-client",
            "tailscale",
            f"--socket={OVERLAY_TS_SOCKET}",
            "status",
            "--json",
        ],
        stage="overlay-status",
        cap_s=15,
    )
    if len(result.stdout) > 512 * 1024:
        raise _error("FB007", "local overlay status response exceeds the bounded size")
    try:
        data = json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise _error("FB007", "local overlay-client status is not valid JSON") from exc
    if not isinstance(data, dict):
        raise _error("FB007", "local overlay-client status is malformed")
    if data.get("BackendState") != "Running":
        raise _error("FB007", "local overlay-client is not in the Running state")
    self_info = data.get("Self")
    if not isinstance(self_info, dict):
        raise _error("FB007", "local overlay-client status has no Self node")
    online = self_info.get("Online", True)
    if online is not True:
        raise _error("FB007", "local overlay-client node is not online")
    raw_ips = self_info.get("TailscaleIPs")
    if not isinstance(raw_ips, list) or not raw_ips or any(not isinstance(ip, str) for ip in raw_ips):
        raise _error("FB007", "local overlay-client state has invalid overlay addresses")
    canonical_ips: list[str] = []
    for raw in raw_ips:
        try:
            parsed = ipaddress.ip_address(raw)
        except ValueError as exc:
            raise _error("FB007", "local overlay-client state has an invalid overlay address") from exc
        canonical_ips.append(str(parsed))
    if len(set(canonical_ips)) != len(canonical_ips):
        raise _error("FB007", "local overlay-client state has duplicate overlay addresses")
    return {
        "backend_state": "Running",
        "online": True,
        "ips": sorted(canonical_ips),
    }


def _verify_local_overlay_matches(ctx: _Context, node: dict[str, Any]) -> dict[str, Any]:
    local = _local_overlay_status(ctx)
    expected = {node["ipv4"]}
    if node.get("ipv6") is not None:
        expected.add(node["ipv6"])
    if set(local["ips"]) != expected:
        raise _error(
            "FB007",
            "local overlay state does not match the Headscale node candidate; refusing adoption",
        )
    return local


def _adoption_error() -> MeshctlError:
    return _error(
        "FB014",
        "control-plane infrastructure adoption failed",
        hint=(
            "verify the local control-plane is healthy and retry; an existing overlay identity "
            "is reused without issuing a new pre-auth key"
        ),
    )


def _validate_adopted_node_identity(node: dict[str, Any]) -> tuple[str, str, str | None]:
    node_id = node.get("node_id")
    ipv4 = node.get("ipv4")
    ipv6 = node.get("ipv6")
    if not isinstance(node_id, str) or not _NODE_ID_RE.fullmatch(node_id) or int(node_id) >= 2**64:
        raise _error("FB007", "Headscale node identifier is invalid")
    if not isinstance(ipv4, str):
        raise _error("FB007", "Headscale-assigned IPv4 is invalid")
    try:
        parsed_v4 = ipaddress.IPv4Address(ipv4)
    except ValueError as exc:
        raise _error("FB007", "Headscale-assigned IPv4 is invalid") from exc
    if str(parsed_v4) != ipv4:
        raise _error("FB007", "Headscale-assigned IPv4 is not canonical")
    if ipv6 is not None:
        if not isinstance(ipv6, str):
            raise _error("FB007", "Headscale-assigned IPv6 is invalid")
        try:
            parsed_v6 = ipaddress.IPv6Address(ipv6)
        except ValueError as exc:
            raise _error("FB007", "Headscale-assigned IPv6 is invalid") from exc
        if str(parsed_v6) != ipv6:
            raise _error("FB007", "Headscale-assigned IPv6 is not canonical")
    return node_id, ipv4, ipv6


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _verify_adoption_stdout(result: CommandResult, *, node_id: str) -> str:
    if result.returncode != 0:
        raise _adoption_error()
    stdout = result.stdout
    if not isinstance(stdout, str):
        raise _adoption_error()
    try:
        raw_bytes = stdout.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise _adoption_error() from exc
    if len(raw_bytes) > _ADOPT_STDOUT_LIMIT:
        raise _adoption_error()
    body = stdout.removesuffix("\n")
    if not body or body != body.strip() or "\n" in body or "\r" in body:
        raise _adoption_error()
    try:
        parsed = json.loads(body, object_pairs_hook=_reject_duplicate_json_keys)
    except (ValueError, TypeError) as exc:
        raise _adoption_error() from exc
    if not isinstance(parsed, dict) or set(parsed) != {"status", "device_id", "node_id"}:
        raise _adoption_error()
    status = parsed.get("status")
    device_id = parsed.get("device_id")
    returned_node_id = parsed.get("node_id")
    if (
        not isinstance(status, str)
        or status not in ("adopted", "unchanged")
        or not isinstance(device_id, str)
        or device_id != CONTROL_DEVICE_ID
        or not isinstance(returned_node_id, str)
        or returned_node_id != node_id
    ):
        raise _adoption_error()
    return status


def _adopt_control_infrastructure(ctx: _Context, node: dict[str, Any]) -> dict[str, Any]:
    node_id, ipv4, ipv6 = _validate_adopted_node_identity(node)
    args = [
        "exec",
        "-T",
        "control-plane",
        "python",
        "-m",
        "app.adopt_infrastructure",
        "--config",
        "/etc/ownmesh/control.toml",
        "--role",
        "control",
        "--node-id",
        node_id,
        "--ipv4",
        ipv4,
    ]
    if ipv6 is not None:
        args.extend(["--ipv6", ipv6])
    result = ctx.compose_command(args, cap_s=30.0)
    status = _verify_adoption_stdout(result, node_id=node_id)
    return {
        "role": "control",
        "status": status,
        "device_id": CONTROL_DEVICE_ID,
        "node_id": node_id,
    }


def _services_for_changed_files(changed: list[str]) -> set[str]:
    services: set[str] = set()
    unhandled: list[str] = []
    for rel in changed:
        if rel.startswith("caddy/"):
            services.add("caddy")
        elif rel in SERVICES_BY_RENDERED_FILE:
            services.update(SERVICES_BY_RENDERED_FILE[rel])
        elif rel.startswith(UNRELOADABLE_RENDER_PREFIXES):
            unhandled.append(rel)
    if unhandled:
        raise _error(
            "FB013",
            "rendered update would require refreshing protected headscale/overlay/compose identity; refusing partial reload",
        )
    return services


def _reload_core_services(
    ctx: _Context, pending: set[str], files: set[str], *, before_adoption: bool = False
) -> list[str]:
    """Consume successful reloads, leaving unrelated work and failed attempts pending."""
    completed: list[str] = []
    for service in CORE_RELOAD_SERVICES:
        if service not in pending:
            continue
        if before_adoption and (service != "control-plane" or HEADSCALE_KEY_RELOAD_FILE not in files):
            continue
        ctx.run_compose(
            [
                "up",
                "-d",
                "--pull",
                "never",
                "--no-deps",
                "--force-recreate",
                "--wait",
                "--wait-timeout",
                ctx.wait_timeout_arg(45),
                service,
            ],
            stage=f"core-reload-{service}",
            cap_s=60,
        )
        completed.append(service)
        pending.remove(service)
        if service == "control-plane":
            files.discard(HEADSCALE_KEY_RELOAD_FILE)
        if pending:
            _write_pending_reload(ctx, pending, files)
        else:
            _clear_pending_reload(ctx)
    return completed


def _inspect_state_for_plan(ctx: _Context) -> dict[str, Any]:
    state = _validate_bootstrapped_state(ctx)
    key_info = dict(state["headscale_api_key"])
    key_info["verified"] = False
    ca_state = state["overlay_ca"]
    pending_reload = state["pending_reload"]
    if ca_state["provider"] == "internal-ca":
        ca_action = {
            "id": "overlay-ca",
            "status": "planned",
            "description": "copy only the public Caddy internal root CA to secrets/overlay/ca.crt",
        }
    elif ca_state["target_present"]:
        ca_action = {
            "id": "overlay-ca",
            "status": "planned",
            "description": "remove stale secrets/overlay/ca.crt for external ACME",
        }
    else:
        ca_action = {
            "id": "overlay-ca",
            "status": "not_required",
            "description": "external ACME keeps the system trust store",
        }
    actions = [
        {"id": "headscale-start", "status": "planned", "description": "start pinned Headscale service"},
        {
            "id": "headscale-api-key",
            "status": "planned",
            "description": "verify the service key against loopback Headscale and replace a placeholder or rejected key",
        },
        {"id": "core-start", "status": "planned", "description": "wait for migrate/control-plane/caddy/headscale health"},
        ca_action,
        {
            "id": "overlay",
            "status": "planned",
            "description": f"reuse or join deterministic {CONTROL_HEADSCALE_USER} overlay identity",
        },
        {"id": "adopt-addresses", "status": "planned", "description": "adopt Headscale node id and overlay addresses"},
        {
            "id": "adopt-infrastructure",
            "status": "planned",
            "description": "adopt the unique control node as the fixed dev_control infrastructure device",
        },
        {"id": "render", "status": "planned", "description": "re-render actual-address config idempotently"},
        {
            "id": "core-reload",
            "status": "planned",
            "description": (
                "resume pending bounded core reload for "
                + ", ".join(pending_reload["services"])
                if pending_reload
                else "recreate only affected core services after adoption, config changes or service key replacement"
            ),
        },
    ]
    return {
        "schema": 1,
        "kind": "first-boot",
        "mode": "plan",
        "profile": ctx.profile,
        "config": ctx.config_path.as_posix(),
        "state_root": ctx.state_root.as_posix(),
        "target": {
            "compose_project": PROFILE_COMPOSE_PROJECTS[ctx.profile],
            "compose_file": ctx.compose_file.as_posix(),
            "services": ["migrate", "headscale", "control-plane", "caddy", "overlay-client"],
        },
        "pinned": {
            "headscale_version": HEADSCALE_PIN,
            "headscale_image_digest_pinned": True,
        },
        "current": {
            "bootstrap_present": True,
            "headscale_api_key": key_info,
            "rendered_identity": state["rendered_identity"],
            "overlay_ca": ca_state,
            "pending_reload": pending_reload,
            "live_check": "not_performed_in_plan",
        },
        "identity": {
            "device_id": CONTROL_DEVICE_ID,
            "headscale_user": CONTROL_HEADSCALE_USER,
            "hostname": CONTROL_OVERLAY_HOSTNAME,
        },
        "actions": actions,
        "adopted": None,
        "infrastructure": None,
        "warnings": state["warnings"],
        "limitations": [
            "plan mode does not contact Docker or Headscale and does not validate live node state",
            "exists headscale.api_key is never reported as configured until verified by --apply",
        ],
    }


def first_boot(
    *,
    config_path: Path,
    state_root: Path | None = None,
    profile: str = "single-host",
    apply: bool = False,
    timeout_s: int = DEFAULT_TIMEOUT_S,
    runner: Callable[..., CommandResult] | None = None,
    headscale_transport: httpx.BaseTransport | None = None,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
    poll_interval_s: float = DEFAULT_POLL_INTERVAL_S,
    host_preflight: Callable[[], None] | None = None,
) -> dict[str, Any]:
    """Plan (default) or apply single-host / split-control first boot for an existing bootstrap state tree."""

    ctx = _boot_context(
        config_path=config_path, state_root=state_root, profile=profile, apply=apply,
        timeout_s=timeout_s, runner=runner, headscale_transport=headscale_transport,
        clock=clock, sleep=sleep, poll_interval_s=poll_interval_s, host_preflight=host_preflight,
    )
    return _apply(ctx) if apply else _inspect_state_for_plan(ctx)


def _boot_context(
    *,
    config_path: Path,
    state_root: Path | None = None,
    profile: str = "single-host",
    apply: bool = False,
    timeout_s: int = DEFAULT_TIMEOUT_S,
    runner: Callable[..., CommandResult] | None = None,
    headscale_transport: httpx.BaseTransport | None = None,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
    poll_interval_s: float = DEFAULT_POLL_INTERVAL_S,
    host_preflight: Callable[[], None] | None = None,
) -> _Context:
    if profile not in SUPPORTED_PROFILES:
        raise _error(
            "FB002",
            "first-boot supports only the single-host and control profiles",
            hint="split egress nodes use the separate egress workflow",
            exit_code=2,
        )
    if isinstance(timeout_s, bool) or not isinstance(timeout_s, int) or not MIN_TIMEOUT_S <= timeout_s <= MAX_TIMEOUT_S:
        raise _error(
            "FB001",
            f"timeout must be an integer between {MIN_TIMEOUT_S} and {MAX_TIMEOUT_S} seconds",
            exit_code=2,
        )
    if poll_interval_s <= 0:
        raise _error("FB001", "poll interval must be positive", exit_code=2)
    config_path = Path(config_path)
    dep = load_deployment(config_path)
    issues = validate_deployment_data(dep, strict=True, profile=profile)
    errors = [issue for issue in issues if issue.severity == "error"]
    if errors:
        raise _error(
            "FB001",
            "deployment configuration is invalid: " + "; ".join(issue.format_text() for issue in errors[:4]),
            exit_code=2,
        )
    root = Path(state_root) if state_root is not None else Path(dep.get("paths", {}).get("state_root", "/srv/ownmesh"))
    root = root.expanduser().resolve()
    active_runner = runner if runner is not None else SubprocessRunner()
    active_host_preflight = host_preflight if host_preflight is not None else _check_host_prerequisites
    return _Context(
        dep=dep,
        config_path=config_path.resolve(),
        state_root=root,
        profile=profile,
        apply=apply,
        timeout_s=timeout_s,
        runner=active_runner,
        headscale_transport=headscale_transport,
        clock=clock,
        sleep=sleep,
        poll_interval_s=poll_interval_s,
        host_preflight=active_host_preflight,
    )


def _require_local_docker() -> None:
    docker_host = os.environ.get("DOCKER_HOST")
    if docker_host and not docker_host.startswith("unix://"):
        raise _error(
            "FB004",
            "DOCKER_HOST must reference a local Unix Docker socket for first-boot",
            exit_code=2,
        )
    docker_context = os.environ.get("DOCKER_CONTEXT")
    if docker_context and docker_context != "default":
        raise _error(
            "FB004",
            "explicit Docker contexts are not allowed for first-boot",
            exit_code=2,
        )


def first_device(
    *, config_path: Path, state_root: Path | None, profile: str, name: str, platform: str, bundle_out: Path,
) -> dict[str, Any]:
    """Transfer the first client's sealed enrollment over the local Compose pipe."""
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{1,31}", name) or not re.fullmatch(r"[a-z0-9-]{1,32}", platform):
        raise _error("FB012", "invalid device name or platform", exit_code=2)
    if (str(bundle_out) == "-" or not bundle_out.parent.is_dir()
            or bundle_out.exists() or bundle_out.is_symlink()):
        raise _error("FB012", "--bundle-out must be a new file in an existing private directory", exit_code=2)
    _require_local_docker()
    ctx = _boot_context(config_path=config_path, state_root=state_root, profile=profile)
    _validate_bootstrapped_state(ctx)
    args = ["exec", "-T", "control-plane", "python", "-m", "app.cli",
            "--config", "/etc/ownmesh/control.toml", "first-device", "--name", name, "--platform", platform]
    argv = ctx.compose_argv(args)
    # A previously selected remote Docker context must not receive credentials.
    argv[1:1] = ["--host", os.environ.get("DOCKER_HOST") or "unix:///var/run/docker.sock"]
    try:
        result = ctx.runner(argv, timeout_s=20, env=_compose_env(ctx.state_root))
        if result.returncode:
            hints = {
                "conflict": "use the same pending device or enroll additional devices from the console",
                "device_state_invalid": "verify control adoption and check whether the first device is already joining",
                "restore_quarantined": "complete restore reconciliation first",
                "maintenance_in_progress": "retry after maintenance",
                "headscale_unavailable": "check Headscale and its control API key",
            }
            raise _error("FB013", "local first-device issuance failed",
                         hint=hints.get(result.stderr.strip(), "check the local control stack and image version"))
        raw = result.stdout.encode("utf-8")
        if not 0 < len(raw) <= 8192:
            raise ValueError
        bundle = json.loads(raw)
        instance = ctx.dep["instance"]
        if (bundle["purpose"] != "enroll" or bundle["device"]["name"] != name
                or bundle["device"]["kind"] != "client" or not bundle["signature"]
                or not bundle["token"] or not bundle["membership_key"]
                or bundle["origin"] != "https://" + instance["admin_host"]
                or bundle["portal_origin"] != "https://" + instance["portal_host"]):
            raise ValueError
    except (KeyError, ValueError, TypeError, RecursionError):
        raise _error("FB013", "invalid first-device reply from local control service") from None
    try:
        atomic_write_bytes(bundle_out, raw, mode=0o600, strict_permissions=True, create_parents=False, exclusive=True)
    except OSError:
        raise _error("FB014", "cannot create private bundle file", hint="retry with a fresh path and the same device") from None
    return {"ok": True, "admin_url": bundle["origin"], "bundle_out": str(bundle_out),
            "fingerprint": hashlib.sha256(b"OwnMesh bootstrap v1\n" + raw).hexdigest()}


def _apply(ctx: _Context) -> dict[str, Any]:
    _require_local_docker()
    state = _validate_bootstrapped_state(ctx)
    ctx.host_preflight()
    try:
        repair_render_permissions(ctx.config_dir, state_root=ctx.state_root)
    except MeshctlError as exc:
        raise _error(
            "FB004",
            "rendered configuration permissions are unsafe or could not be repaired",
            hint=exc.message,
        ) from exc
    key_state = state["headscale_api_key"]
    base_url = state["base_url"]
    actions: list[dict[str, Any]] = []
    warnings: list[str] = list(state["warnings"])

    ctx.run_compose(
        [
            "up",
            "-d",
            "--pull",
            "never",
            "--wait",
            "--wait-timeout",
            ctx.wait_timeout_arg(35),
            "headscale",
        ],
        stage="headscale-start",
        cap_s=50,
    )
    actions.append({"id": "headscale-start", "status": "completed"})

    stored_key = _secret_read_value(ctx.secrets_dir / "headscale.api_key")
    existing_verified = False
    if stored_key is not None and key_state.get("shape_valid"):
        if _headscale_api(ctx, base_url, stored_key).verify_key():
            key = stored_key
            existing_verified = True
        else:
            key = ""
    else:
        key = ""
    rendered_identity = state["rendered_identity"]
    pending = state["pending_reload"] or {}
    services_to_reload = set(pending.get("services", ()))
    files_to_reload = set(pending.get("files", ()))
    rotated = False
    if not existing_verified:
        result = ctx.run_compose(
            [
                "exec",
                "-T",
                "headscale",
                "/ko-app/headscale",
                "apikeys",
                "create",
                "--expiration",
                HEADSCALE_API_KEY_EXPIRY,
            ],
            stage="headscale-api-key",
            cap_s=30,
        )
        raw = result.stdout.strip()
        if "\n" in raw or "\r" in raw or not _PRINTABLE_SECRET_RE.fullmatch(raw):
            raise _error("FB005", "pinned Headscale did not return a valid API key")
        if not _headscale_api(ctx, base_url, raw).verify_key():
            raise _error("FB005", "generated Headscale API key did not authenticate to local Headscale")
        key = raw
        rotated = True
        if rendered_identity.get("adopted"):
            # Atomic replacement leaves a running container bound to the old file.
            # Checkpoint before writing so a retry with a valid key still rebinds it.
            # Initial adoption already schedules both core services below.
            services_to_reload.add("control-plane")
            files_to_reload.add(HEADSCALE_KEY_RELOAD_FILE)
            _write_pending_reload(ctx, services_to_reload, files_to_reload)
    if rotated or not _credential_permissions_ok(
        ctx.secrets_dir / "headscale.api_key", uid=ctx.root_uid, gid=ctx.root_gid
    ):
        _write_secret(
            ctx,
            ctx.secrets_dir / "headscale.api_key",
            key,
            uid=ctx.root_uid,
            gid=ctx.root_gid,
        )
    actions.append(
        {
            "id": "headscale-api-key",
            "status": "completed",
            "verified": True,
            "configured": True,
            "rotated": rotated,
            "placeholder_rejected": bool(key_state.get("placeholder_suspected") and rotated),
        }
    )

    ctx.run_compose(
        [
            "up",
            "-d",
            "--pull",
            "never",
            "--wait",
            "--wait-timeout",
            ctx.wait_timeout_arg(60),
            "migrate",
            "control-plane",
            "caddy",
            "headscale",
        ],
        stage="core-start",
        cap_s=75,
    )
    actions.append({"id": "core-start", "status": "completed"})
    actions.append(_sync_overlay_ca(ctx))

    api = _headscale_api(ctx, base_url, key)
    user_id = api.get_user()
    existing_node: dict[str, Any] | None = None
    if user_id is not None:
        existing_node = api.find_node(user_id, ctx)
    if existing_node is not None:
        ctx.run_compose(
            [
                "up",
                "-d",
                "--pull",
                "never",
                "--no-deps",
                "--wait",
                "--wait-timeout",
                ctx.wait_timeout_arg(30),
                "overlay-client",
            ],
            stage="overlay-start",
            cap_s=45,
        )
        _verify_local_overlay_matches(ctx, existing_node)
        actions.append(
            {
                "id": "overlay",
                "status": "reused",
                "node_id": existing_node["node_id"],
            }
        )
        actions.append(
            {
                "id": "adopt-addresses",
                "status": "reused",
                "node_id": existing_node["node_id"],
                "ipv4": existing_node["ipv4"],
                "ipv6": existing_node["ipv6"],
            }
        )
        adopted = existing_node
        new_identity = False
    else:
        if user_id is None:
            user_id = api.ensure_user()
        preauth = api.create_preauth_key(user_id)
        overlay_dir = ctx.secrets_dir / "overlay"
        _write_secret(
            ctx,
            overlay_dir / "auth_key",
            preauth,
            uid=ctx.overlay_uid,
            gid=ctx.overlay_gid,
        )
        _write_secret(
            ctx,
            overlay_dir / "hostname",
            CONTROL_OVERLAY_HOSTNAME,
            uid=ctx.overlay_uid,
            gid=ctx.overlay_gid,
        )
        actions.append(
            {
                "id": "overlay",
                "status": "created",
                "headscale_user": CONTROL_HEADSCALE_USER,
            }
        )
        ctx.run_compose(
            [
                "up",
                "-d",
                "--pull",
                "never",
                "--no-deps",
                "--force-recreate",
                "--wait",
                "--wait-timeout",
                ctx.wait_timeout_arg(30),
                "overlay-client",
            ],
            stage="overlay-start",
            cap_s=45,
        )
        adopted = _poll_node(api, user_id, ctx)
        _verify_local_overlay_matches(ctx, adopted)
        actions.append(
            {
                "id": "adopt-addresses",
                "status": "completed",
                "node_id": adopted["node_id"],
                "ipv4": adopted["ipv4"],
                "ipv6": adopted["ipv6"],
            }
        )
        new_identity = True

    # Even an unchanged adoption verifies the node using the container's mounted key.
    reloaded = _reload_core_services(ctx, services_to_reload, files_to_reload, before_adoption=True)
    infrastructure = _adopt_control_infrastructure(ctx, adopted)
    actions.append(
        {
            "id": "adopt-infrastructure",
            "status": infrastructure["status"],
            "role": infrastructure["role"],
            "device_id": infrastructure["device_id"],
            "node_id": infrastructure["node_id"],
        }
    )

    lock = state["image_lock"]
    rendered = render_all(
        ctx.dep,
        profile=ctx.profile,
        image_lock=lock,
        out_dir=ctx.config_dir,
        egress_node_id=adopted["node_id"],
        adopted_overlay_ipv4=adopted["ipv4"],
        adopted_overlay_ipv6=adopted["ipv6"],
    )
    render_errors = [issue for issue in rendered.issues if issue.severity == "error"]
    if render_errors:
        raise _error(
            "FB011",
            "actual-address configuration render failed: " + "; ".join(issue.format_text() for issue in render_errors[:4]),
        )
    identity_transition = (
        not rendered_identity.get("adopted")
        or rendered_identity.get("node_id") != adopted["node_id"]
        or rendered_identity.get("ipv4") != adopted["ipv4"]
        or rendered_identity.get("ipv6") != adopted["ipv6"]
    )
    preview_changed = _preview_render_changes(rendered, ctx.config_dir)
    if identity_transition:
        services_to_reload.update(CORE_RELOAD_SERVICES)
    services_to_reload.update(_services_for_changed_files(preview_changed))
    files_to_reload.update(preview_changed)
    if services_to_reload:
        _write_pending_reload(ctx, services_to_reload, files_to_reload)
    try:
        changed = _write_render_if_changed(rendered, ctx.config_dir, preview_changed)
    except OSError as exc:
        raise _error("FB011", "rendered configuration could not be written") from exc
    actions.append({"id": "render", "status": "completed", "changed": changed})
    reloaded.extend(_reload_core_services(ctx, services_to_reload, files_to_reload))
    reload_action = {
        "id": "core-reload",
        "status": "completed" if reloaded else "not_required",
        "services": reloaded,
        **({"files": sorted(files_to_reload)} if reloaded else {}),
    }
    actions.append(reload_action)
    warnings.extend(issue.message for issue in rendered.warnings if issue.code not in {"CFG092"})
    warnings.extend(
        [
            "egress_firewall_remains_blocked_until_egress_setup",
            "systemd_firewall_unit_not_installed_by_first_boot",
        ]
    )
    limitations = [
        "egress registration, firewall installation and meshctl device add for the first client are separate steps",
        "plan mode does not start services or contact Headscale",
    ]
    if ctx.profile == "control":
        limitations.insert(1, "split-control first boot does not start egress services; the egress node is configured separately")
    if not IS_WINDOWS and not is_root():
        limitations.append("non-root run: POSIX ownership was not applied")
        warnings.append("ownership_not_applied_non_root")
    report = {
        "schema": 1,
        "kind": "first-boot",
        "mode": "applied",
        "profile": ctx.profile,
        "config": ctx.config_path.as_posix(),
        "state_root": ctx.state_root.as_posix(),
        "target": {
            "compose_project": PROFILE_COMPOSE_PROJECTS[ctx.profile],
            "compose_file": ctx.compose_file.as_posix(),
            "services": ["migrate", "headscale", "control-plane", "caddy", "overlay-client"],
        },
        "pinned": {
            "headscale_version": HEADSCALE_PIN,
            "headscale_image_digest_pinned": True,
        },
        "identity": {
            "device_id": CONTROL_DEVICE_ID,
            "headscale_user": CONTROL_HEADSCALE_USER,
            "hostname": CONTROL_OVERLAY_HOSTNAME,
        },
        "headscale_api_key": {
            "status": "verified",
            "verified": True,
            "configured": True,
            "placeholder_suspected": bool(key_state.get("placeholder_suspected")),
            "rotated": rotated,
            **({"issued_ttl": HEADSCALE_API_KEY_EXPIRY} if rotated else {}),
            "placeholder_rejected": bool(key_state.get("placeholder_suspected") and rotated),
        },
        "adopted": {
            "node_id": adopted["node_id"],
            "ipv4": adopted["ipv4"],
            "ipv6": adopted["ipv6"],
            "new_identity": new_identity,
            "reused_existing": not new_identity,
        },
        "infrastructure": infrastructure,
        "actions": actions,
        "core_reload": reload_action,
        "rendered_changed": changed,
        "warnings": warnings,
        "limitations": limitations,
    }
    return report


def _preview_render_changes(rendered: Any, out_dir: Path) -> list[str]:
    changed: list[str] = []
    for rel, text in sorted(rendered.files.items()):
        target = out_dir / rel
        try:
            current = target.read_bytes()
        except OSError:
            current = None
        if current != text.encode("utf-8"):
            changed.append(rel)
    return changed


def _write_render_if_changed(rendered: Any, out_dir: Path, changed: list[str] | None = None) -> list[str]:
    if changed is None:
        changed = _preview_render_changes(rendered, out_dir)
    if changed:
        write_render(rendered, out_dir)
    return changed
