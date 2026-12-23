"""Minimal executable single-host / split egress join orchestration.

Security invariants:
* no secret is ever placed in argv, environment copies, rendered config, logs,
  reports, or exception text;
* firewall proof is a strict pre-start check and this module never installs or
  edits host nftables/systemd policy;
* existing adopted overlay identities are preserved; conflicting identities
  fail closed instead of creating a second node;
* the only registration actor is egress-ctl.
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import os
import re
import stat
import subprocess
import time
import tomllib
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from . import firewall_check
from .config import validate_deployment_data
from .egress_handoff import (
    OVERLAY_GID,
    OVERLAY_UID,
    install_bundle,
    read_identity_file,
)
from .render import (
    IMAGE_ENV_KEYS,
    SPLIT_FIREWALL_DROPIN_REL,
    render_all,
    repair_render_permissions,
    write_render,
)
from .services import NODE_ID_PLACEHOLDER
from .util import IS_WINDOWS, MeshctlError, atomic_write_bytes, ensure_dir, redact

EGRESS_UID = 10003
EGRESS_GID = 10003
PROXY_UID = 10002
OVERLAY_HOSTNAME = "ownmesh-egress"
DEFAULT_EGRESS_CTL_BIN = Path("/usr/local/libexec/ownmesh/egress-ctl")
DEFAULT_RUNTIME_ROOT = Path("/run/ownmesh")
DEFAULT_OPS_URL = "http://127.0.0.1:8003"
_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{43}$")
_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_NODE_ID_RE = re.compile(r"^[1-9][0-9]{0,19}$")
_PRINTABLE_RE = re.compile(r"^[!-~]{16,1000}$")
_ENV_KEYS_TO_PASS = (
    "PATH", "HOME", "USER", "LOGNAME", "TMPDIR", "TMP", "TEMP",
    "SystemRoot", "SystemDrive", "ComSpec", "WINDIR", "PATHEXT",
)
_PROFILES = {"single-host": "compose.single-host.yml", "egress": "compose.split-egress.yml"}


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
        raise _error("EGJ009", "egress join local command timed out") from exc
    except FileNotFoundError as exc:
        raise _error("EGJ010", "required local Docker Compose command is unavailable") from exc
    except OSError as exc:
        raise _error("EGJ010", "local command could not be executed") from exc
    return CommandResult(int(proc.returncode), proc.stdout or "", proc.stderr or "")


def _read_regular_bytes(path: Path, *, max_bytes: int, label: str) -> bytes:
    try:
        info = path.lstat()
    except FileNotFoundError as exc:
        raise _error("EGJ001", f"{label} is missing", exit_code=2) from exc
    except OSError as exc:
        raise _error("EGJ001", f"{label} could not be inspected") from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise _error("EGJ001", f"{label} must be a regular file, not a symlink or special file")
    if info.st_size <= 0 or info.st_size > max_bytes:
        raise _error("EGJ001", f"{label} has an invalid size")
    try:
        return path.read_bytes()
    except OSError as exc:
        raise _error("EGJ001", f"{label} could not be read") from exc


def _parse_env(path: Path) -> dict[str, str]:
    try:
        text = _read_regular_bytes(path, max_bytes=256 * 1024, label="rendered .env").decode("utf-8")
    except UnicodeDecodeError as exc:
        raise _error("EGJ001", "rendered .env is not UTF-8") from exc
    env: dict[str, str] = {}
    for line_no, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            raise _error("EGJ001", f"rendered .env has a malformed line {line_no}")
        key, value = line.split("=", 1)
        if key in env:
            raise _error("EGJ001", f"rendered .env has duplicate key {key}")
        env[key] = value
    return env


def _load_image_lock(config_dir: Path, env: dict[str, str]) -> dict[str, Any]:
    raw = _read_regular_bytes(config_dir / "deployment.lock.json", max_bytes=2 * 1024 * 1024, label="deployment.lock.json")
    try:
        lock_doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise _error("EGJ001", "rendered deployment.lock.json is invalid JSON") from exc
    if not isinstance(lock_doc, dict):
        raise _error("EGJ001", "rendered deployment.lock.json is invalid")
    embedded = lock_doc.get("image_lock")
    if not isinstance(embedded, dict):
        raise _error("EGJ001", "rendered deployment.lock.json has no image_lock metadata")
    images: dict[str, dict[str, str]] = {}
    for key, env_key in IMAGE_ENV_KEYS.items():
        value = env.get(env_key)
        if not isinstance(value, str) or "@" not in value:
            raise _error("EGJ001", f"rendered .env lacks a digest-pinned {env_key}")
        ref, _, digest = value.rpartition("@")
        if not ref or ":" in ref.rsplit("/", 1)[-1] or " " in ref or not _DIGEST_RE.fullmatch(digest):
            raise _error("EGJ001", f"rendered .env has an unsafe image reference in {env_key}")
        images[key] = {"ref": ref, "digest": digest}
    status = embedded.get("status")
    resolved = embedded.get("resolved")
    if not isinstance(status, str) or not isinstance(resolved, bool):
        raise _error("EGJ001", "rendered image_lock metadata is incomplete")
    return {
        "schema": 1,
        "status": status,
        "resolved": resolved,
        "_path": embedded.get("path") or "<rendered>",
        "images": images,
    }


def _load_state(state_root: Path) -> dict[str, Any]:
    root = Path(state_root)
    if not root.exists() or root.is_symlink() or not root.is_dir():
        raise _error("EGJ001", "bootstrap state root is missing or unsafe", hint="run `meshctl bootstrap --config <deployment.toml> --state-root <root> --profile single-host|egress --with-egress --apply` first", exit_code=2)
    config_dir = root / "config"
    env = _parse_env(config_dir / ".env")
    profile = env.get("MESH_PROFILE")
    if profile not in _PROFILES:
        raise _error("EGJ001", "egress join requires a single-host or egress rendered profile", exit_code=2)
    compose_file = config_dir / "compose" / _PROFILES[profile]
    if not compose_file.is_file() or compose_file.is_symlink():
        raise _error("EGJ001", "rendered Compose project is missing", hint="run bootstrap --apply with the matching profile first", exit_code=2)
    dep_raw = _read_regular_bytes(config_dir / "deployment.toml", max_bytes=2 * 1024 * 1024, label="rendered deployment.toml")
    try:
        dep = tomllib.loads(dep_raw.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise _error("EGJ001", "rendered deployment.toml is invalid") from exc
    issues = validate_deployment_data(dep, strict=True, profile=profile)
    if any(item.severity == "error" for item in issues):
        raise _error("EGJ001", "rendered deployment.toml fails strict validation", exit_code=2)
    lock = _load_image_lock(config_dir, env)
    control_path = config_dir / "control.toml"
    try:
        control = tomllib.loads(_read_regular_bytes(control_path, max_bytes=1024 * 1024, label="control.toml").decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise _error("EGJ001", "rendered control.toml is invalid") from exc
    mesh = control.get("mesh") if isinstance(control.get("mesh"), dict) else {}
    cidrs = mesh.get("cidrs")
    if not isinstance(cidrs, list) or len(cidrs) not in (1, 2):
        raise _error("EGJ001", "rendered control.toml has invalid mesh.cidrs")
    try:
        networks = [ipaddress.ip_network(str(c), strict=True) for c in cidrs]
    except (TypeError, ValueError) as exc:
        raise _error("EGJ001", "rendered control.toml has invalid mesh.cidrs") from exc
    for secret_dir in (root / "secrets" / "egress", root / "secrets" / "overlay", root / "egress-tls"):
        if secret_dir.exists() and (secret_dir.is_symlink() or not secret_dir.is_dir()):
            raise _error("EGJ001", "secret/tls directory is unsafe")
    for volume in ("egress-state", "overlay-state"):
        vol = root / "volumes" / volume
        if not vol.exists() or vol.is_symlink() or not vol.is_dir():
            raise _error("EGJ001", f"volume directory is missing: volumes/{volume}", hint="run bootstrap --apply first")
    control_url_path = root / "secrets" / "overlay" / "control_url"
    try:
        control_url_raw = _read_regular_bytes(control_url_path, max_bytes=4096, label="secrets/overlay/control_url").decode("ascii").removesuffix("\n")
    except UnicodeDecodeError as exc:
        raise _error("EGJ001", "secrets/overlay/control_url is not ASCII") from exc
    inst = dep.get("instance") if isinstance(dep.get("instance"), dict) else {}
    hs_host = inst.get("headscale_host", f"hs.{inst.get('domain', 'example.test')}")
    if "\n" in control_url_raw or "\r" in control_url_raw or control_url_raw != f"https://{hs_host}":
        raise _error("EGJ001", "rendered overlay control_url does not match deployment.toml")
    return {
        "root": root,
        "config_dir": config_dir,
        "env": env,
        "profile": profile,
        "compose_file": compose_file,
        "env_file": config_dir / ".env",
        "dep": dep,
        "networks": networks,
        "lock": lock,
        "control_url": control_url_raw,
    }


def _compose_argv(state: dict[str, Any], args: Sequence[str], *, include_egress_profile: bool = False) -> list[str]:
    argv = [
        "docker", "compose",
        "--project-directory", str(state["config_dir"]),
        "--env-file", str(state["env_file"]),
        "-f", str(state["compose_file"]),
    ]
    if include_egress_profile and state["profile"] == "single-host":
        argv.extend(["--profile", "egress"])
    argv.extend(args)
    return argv


def _run_compose(
    state: dict[str, Any],
    args: Sequence[str],
    *,
    runner: Callable[..., CommandResult],
    timeout_s: float,
    include_egress_profile: bool = False,
    stage: str,
) -> CommandResult:
    argv = _compose_argv(state, args, include_egress_profile=include_egress_profile)
    try:
        result = runner(argv, timeout_s=max(1.0, float(timeout_s)), env=_compose_env(state["root"]))
    except MeshctlError:
        raise
    except Exception as exc:
        raise _error("EGJ010", f"compose stage {stage} failed to run") from exc
    if result.returncode != 0:
        raise _error(
            "EGJ010",
            f"compose stage {stage} failed with exit code {result.returncode}",
            hint="inspect the local Compose services directly; raw command output is withheld",
        )
    return result


def _local_overlay_status(state: dict[str, Any], *, runner: Callable[..., CommandResult]) -> dict[str, Any]:
    result = _run_compose(
        state,
        [
            "exec", "-T", "--user=20003:20003", "overlay-client",
            "tailscale", "--socket=/tmp/tailscaled.sock", "status", "--json",
        ],
        runner=runner,
        timeout_s=15.0,
        stage="overlay-status",
    )
    if len(result.stdout) > 512 * 1024:
        raise _error("EGJ011", "local overlay status response exceeds the bounded size")
    try:
        data = json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise _error("EGJ011", "local overlay status is not valid JSON") from exc
    if not isinstance(data, dict) or data.get("BackendState") != "Running":
        raise _error("EGJ011", "local overlay-client is not Running")
    self_info = data.get("Self")
    if not isinstance(self_info, dict) or self_info.get("Online") is not True:
        raise _error("EGJ011", "local overlay-client has no online Self node")
    raw_ips = self_info.get("TailscaleIPs")
    if not isinstance(raw_ips, list) or not raw_ips or any(not isinstance(x, str) for x in raw_ips):
        raise _error("EGJ011", "local overlay-client has invalid overlay addresses")
    ips: list[str] = []
    for raw in raw_ips:
        try:
            parsed = ipaddress.ip_address(raw)
        except ValueError as exc:
            raise _error("EGJ011", "local overlay-client has an invalid overlay address") from exc
        ips.append(str(parsed))
    if len(set(ips)) != len(ips):
        raise _error("EGJ011", "local overlay-client has duplicate overlay addresses")
    return {"backend_state": "Running", "ips": sorted(ips)}


def _ensure_overlay_secrets(state: dict[str, Any], *, profile: str) -> None:
    overlay_dir = state["root"] / "secrets" / "overlay"
    auth = overlay_dir / "auth_key"
    if not auth.exists():
        raise _error("EGJ012", "overlay preauth key is missing", hint="install the control-issued handoff bundle first", exit_code=2)
    info = auth.lstat()
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise _error("EGJ012", "overlay preauth key path is unsafe")
    if not IS_WINDOWS:
        if stat.S_IMODE(info.st_mode) & 0o077:
            raise _error("EGJ012", "overlay preauth key must be private (0400)")
        if os.geteuid() == 0 and (info.st_uid, info.st_gid) != (OVERLAY_UID, OVERLAY_GID):
            raise _error("EGJ012", "overlay preauth key ownership must be 20003:20003")
    try:
        raw = _read_regular_bytes(auth, max_bytes=4096, label="secrets/overlay/auth_key").decode("ascii").removesuffix("\n")
    except UnicodeDecodeError as exc:
        raise _error("EGJ012", "overlay preauth key is not ASCII") from exc
    if "\n" in raw or "\r" in raw or not _PRINTABLE_RE.fullmatch(raw):
        raise _error("EGJ012", "overlay preauth key has an invalid shape")
    if profile == "egress":
        hostname_path = overlay_dir / "hostname"
        if not hostname_path.exists():
            if hostname_path.is_symlink():
                raise _error("EGJ012", "overlay hostname path is unsafe")
            atomic_write_bytes(
                hostname_path,
                (OVERLAY_HOSTNAME + "\n").encode("ascii"),
                mode=0o400,
                uid=OVERLAY_UID if os.name != "nt" and os.geteuid() == 0 else None,
                gid=OVERLAY_GID if os.name != "nt" and os.geteuid() == 0 else None,
            )
        try:
            host_raw = _read_regular_bytes(hostname_path, max_bytes=256, label="secrets/overlay/hostname").decode("ascii").removesuffix("\n")
        except UnicodeDecodeError as exc:
            raise _error("EGJ012", "overlay hostname is not ASCII") from exc
        if host_raw != OVERLAY_HOSTNAME:
            raise _error("EGJ012", "overlay hostname does not match the deterministic egress identity")


def _start_overlay(
    state: dict[str, Any],
    *,
    runner: Callable[..., CommandResult],
    timeout_s: float,
) -> dict[str, Any]:
    _ensure_overlay_secrets(state, profile=state["profile"])
    wait_n = max(1, min(60, int(timeout_s - 1)))
    _run_compose(
        state,
        [
            "up", "-d", "--pull", "never", "--no-deps",
            "--wait", "--wait-timeout", str(wait_n), "overlay-client",
        ],
        runner=runner,
        timeout_s=min(90.0, float(timeout_s)),
        stage="overlay-start",
    )
    return _local_overlay_status(state, runner=runner)


def _read_token_file(path: Path, *, label: str) -> str:
    raw = _read_regular_bytes(path, max_bytes=4096, label=label)
    if not IS_WINDOWS:
        info = path.lstat()
        if stat.S_IMODE(info.st_mode) & 0o077:
            raise _error("EGJ013", f"{label} must be private (0400)")
    try:
        text = raw.decode("ascii").removesuffix("\n")
    except UnicodeDecodeError as exc:
        raise _error("EGJ013", f"{label} is not ASCII") from exc
    if "\n" in text or "\r" in text or not _TOKEN_RE.fullmatch(text):
        raise _error("EGJ013", f"{label} is not a 43-character base64url token")
    return text


def _load_state_json(state_root: Path) -> dict[str, Any] | None:
    path = state_root / "volumes" / "egress-state" / "state.json"
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise _error("EGJ014", "egress state could not be inspected") from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode) or info.st_size > 1024 * 1024:
        raise _error("EGJ014", "egress state is unsafe")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise _error("EGJ014", "egress state is invalid") from exc
    if not isinstance(data, dict) or data.get("schema") != 1:
        raise _error("EGJ014", "egress state schema is unsupported")
    return data


def _metrics_cert_pin(state_root: Path) -> str | None:
    path = state_root / "egress-tls" / "metrics" / "cert.pem"
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise _error("EGJ014", "metrics certificate could not be inspected") from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode) or info.st_size > 1024 * 1024:
        raise _error("EGJ014", "metrics certificate is unsafe")
    try:
        cert = x509.load_pem_x509_certificate(path.read_bytes())
        der = cert.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    except (OSError, ValueError) as exc:
        raise _error("EGJ014", "metrics certificate is invalid") from exc
    return base64.urlsafe_b64encode(hashlib.sha256(der).digest()).decode("ascii").rstrip("=")


def _registration_matches_state(doc: dict[str, Any] | None, identity: dict[str, Any], *, metrics_port: int, pin: str | None) -> bool:
    if doc is None:
        return False
    reg = doc.get("registration")
    tls = doc.get("tls")
    if not isinstance(reg, dict) or not isinstance(tls, dict):
        return False
    return (
        reg.get("active") is True
        and reg.get("phase") == "registered"
        and reg.get("node_id") == identity["node_id"]
        and reg.get("overlay_ipv4") == identity["ipv4"]
        and (reg.get("overlay_ipv6") or None) == identity.get("ipv6")
        and reg.get("metrics_port") == metrics_port
        and pin is not None
        and reg.get("metrics_pin") == pin
        and tls.get("metrics_pin") == pin
    )


def _metrics_port_from_rendered(state: dict[str, Any]) -> int:
    path = state["config_dir"] / "egress" / "egress-ctl.toml"
    try:
        doc = tomllib.loads(_read_regular_bytes(path, max_bytes=1024 * 1024, label="egress-ctl.toml").decode("utf-8"))
        egress = doc.get("egress") if isinstance(doc, dict) else None
        port = egress.get("metrics_port") if isinstance(egress, dict) else None
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise _error("EGJ014", "rendered egress-ctl.toml is invalid") from exc
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise _error("EGJ014", "rendered egress-ctl.toml has an invalid metrics_port")
    return port


def _secret_content(path: Path, *, label: str) -> str:
    return _read_token_file(path, label=label)


def _ensure_egress_tokens(
    state: dict[str, Any],
    *,
    identity: dict[str, Any],
    join_token_provider: Callable[[], dict[str, Any]] | None,
    ops_url: str = DEFAULT_OPS_URL,
) -> None:
    root = state["root"]
    profile = state["profile"]
    egress_dir = root / "secrets" / "egress"
    if not egress_dir.exists():
        ensure_dir(egress_dir, mode=0o700, uid=EGRESS_UID if os.name != "nt" and os.geteuid() == 0 else None, gid=EGRESS_GID if os.name != "nt" and os.geteuid() == 0 else None)
    service = _secret_content(egress_dir / "egress.service_token", label="secrets/egress/egress.service_token")
    metrics = _secret_content(egress_dir / "egress.metrics_token", label="secrets/egress/egress.metrics_token")
    if service == metrics:
        raise _error("EGJ013", "egress service and metrics tokens must be distinct")
    if profile == "single-host":
        control_dir = root / "secrets" / "control"
        control_service = _secret_content(control_dir / "egress.service_token", label="secrets/control/egress.service_token")
        control_metrics = _secret_content(control_dir / "egress.metrics_token", label="secrets/control/egress.metrics_token")
        if (service, metrics) != (control_service, control_metrics):
            raise _error("EGJ013", "single-host egress token copies do not match control-plane validation copies")
    metrics_port = _metrics_port_from_rendered(state)
    pin = _metrics_cert_pin(root)
    local_state = _load_state_json(root)
    already_active = _registration_matches_state(local_state, identity, metrics_port=metrics_port, pin=pin)
    join_path = egress_dir / "join.token"
    if already_active:
        return
    if profile == "egress":
        # The bundle already installed the control-issued one-time token.
        if not join_path.exists():
            raise _error("EGJ013", "one-time join.token is missing", hint="install a fresh control-issued handoff bundle and rerun egress join", exit_code=2)
        _secret_content(join_path, label="secrets/egress/join.token")
        return
    provider = join_token_provider or _default_join_token_provider(state, ops_url)
    try:
        response = provider()
    except MeshctlError:
        raise
    except Exception as exc:
        raise _error("EGJ015", "control join-token request failed") from exc
    token = response.get("token") if isinstance(response, dict) else None
    if not isinstance(token, str) or not _TOKEN_RE.fullmatch(token):
        raise _error("EGJ015", "control returned a malformed one-time join token")
    atomic_write_bytes(
        join_path,
        (token + "\n").encode("ascii"),
        mode=0o400,
        uid=EGRESS_UID if os.name != "nt" and os.geteuid() == 0 else None,
        gid=EGRESS_GID if os.name != "nt" and os.geteuid() == 0 else None,
    )


def _default_join_token_provider(state: dict[str, Any], ops_url: str) -> Callable[[], dict[str, Any]]:
    def provider() -> dict[str, Any]:
        from .backup import MaintenanceClient

        token_file = state["root"] / "secrets" / "ops.token"
        if not token_file.is_file() or token_file.is_symlink():
            raise _error("EGJ015", "control ops.token is missing", hint="run egress join on the single-host control host or use the split bundle", exit_code=2)
        client = MaintenanceClient(base_url=ops_url, token_file=token_file)
        return client.join_token(None)

    return provider


def _validate_runtime_layout(state: dict[str, Any], runtime_root: Path) -> None:
    root = Path(runtime_root)
    egress_dir = root / "egress"
    proxy_dir = egress_dir / "proxy"
    for path, label in ((root, "runtime root"), (egress_dir, "egress runtime dir"), (proxy_dir, "proxy runtime dir")):
        try:
            info = path.lstat()
        except FileNotFoundError as exc:
            raise _error("EGJ016", f"{label} is missing", hint="run bootstrap --apply to create the runtime UDS directories", exit_code=2) from exc
        except OSError as exc:
            raise _error("EGJ016", f"{label} could not be inspected") from exc
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise _error("EGJ016", f"{label} must be a real directory")
    if IS_WINDOWS:
        return
    try:
        env_gid = int(state["env"].get("MESH_EGRESS_GID", "21002"))
    except ValueError as exc:
        raise _error("EGJ016", "rendered MESH_EGRESS_GID is invalid") from exc
    checks = [
        (egress_dir, 0o750, EGRESS_UID, env_gid, "egress runtime dir"),
        (proxy_dir, 0o750, PROXY_UID, env_gid, "proxy runtime dir"),
    ]
    for path, mode, uid, gid, label in checks:
        st = path.lstat()
        if stat.S_IMODE(st.st_mode) != mode:
            raise _error("EGJ016", f"{label} mode must be {mode:04o}")
        if os.geteuid() == 0 and (st.st_uid != uid or st.st_gid != gid):
            raise _error("EGJ016", f"{label} ownership must be {uid}:{gid}")
    # Files already installed by handoff/bootstrap must remain private.
    egress_secrets = state["root"] / "secrets" / "egress"
    for name in ("egress.service_token", "egress.metrics_token"):
        path = egress_secrets / name
        st = path.lstat()
        if stat.S_IMODE(st.st_mode) & 0o077:
            raise _error("EGJ016", f"secret {name} must be private (0400)")
        if os.geteuid() == 0 and (st.st_uid, st.st_gid) != (EGRESS_UID, EGRESS_GID):
            raise _error("EGJ016", f"secret {name} ownership must be {EGRESS_UID}:{EGRESS_GID}")


def _read_existing_adopted_identity(state: dict[str, Any]) -> dict[str, Any] | None:
    path = state["config_dir"] / "egress" / "egress-ctl.toml"
    if not path.exists():
        return None
    try:
        doc = tomllib.loads(_read_regular_bytes(path, max_bytes=1024 * 1024, label="egress-ctl.toml").decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise _error("EGJ017", "existing rendered egress-ctl.toml is invalid") from exc
    egress = doc.get("egress") if isinstance(doc, dict) else None
    if not isinstance(egress, dict):
        return None
    node_id = egress.get("node_id")
    ipv4 = egress.get("overlay_ipv4")
    ipv6 = egress.get("overlay_ipv6")
    if not isinstance(node_id, str) or node_id == NODE_ID_PLACEHOLDER or not _NODE_ID_RE.fullmatch(node_id):
        return None
    if not isinstance(ipv4, str) or not isinstance(ipv6, (str, type(None))):
        raise _error("EGJ017", "existing rendered egress identity is malformed")
    return {"node_id": node_id, "ipv4": ipv4, "ipv6": ipv6}


def _render_actual_config(
    state: dict[str, Any],
    identity: dict[str, Any],
    *,
    egress_ctl_bin: Path,
    dns_resolvers: Sequence[str],
    renderer: Callable[..., Any],
    writer: Callable[..., Any],
) -> dict[str, Any]:
    existing = _read_existing_adopted_identity(state)
    expected = {"node_id": identity["node_id"], "ipv4": identity["ipv4"], "ipv6": identity.get("ipv6")}
    if existing is not None and existing != expected:
        raise _error(
            "EGJ017",
            "rendered egress identity differs from the adopted overlay identity; refusing to create a second identity",
            hint="reuse the original node identity or perform an explicit re-enrollment",
        )
    binary = Path(egress_ctl_bin)
    if not binary.is_absolute() or not binary.is_file() or binary.is_symlink() or binary.suffix.lower() in (".cmd", ".bat"):
        raise _error("EGJ018", "egress-ctl binary must be an absolute trusted regular file", exit_code=2)
    resolvers = tuple(str(item) for item in dns_resolvers)
    if state["profile"] == "egress" and not resolvers:
        raise _error("EGJ018", "split egress requires at least one --dns-resolver ip:53", exit_code=2)
    control_ips: tuple[str, ...] = ()
    if state["profile"] == "egress":
        control = identity["control"]
        control_ips = (control["ipv4"],) + ((control["ipv6"],) if control.get("ipv6") else ())
    rendered = renderer(
        state["dep"],
        profile=state["profile"],
        image_lock=state["lock"],
        out_dir=state["config_dir"],
        egress_node_id=identity["node_id"],
        adopted_overlay_ipv4=identity["ipv4"],
        adopted_overlay_ipv6=identity.get("ipv6"),
        egress_ctl_bin=binary,
        dns_resolvers=resolvers,
        control_ips=control_ips,
    )
    errors = [issue for issue in getattr(rendered, "issues", []) if getattr(issue, "severity", None) == "error"]
    if errors:
        messages_list: list[str] = []
        for issue in errors[:4]:
            formatter = getattr(issue, "format_text", None)
            messages_list.append(formatter() if callable(formatter) else str(issue))
        messages = "; ".join(messages_list)
        raise _error("EGJ018", f"actual-address render failed: {messages}")
    firewall = getattr(rendered, "firewall", {})
    if not isinstance(firewall, dict) or firewall.get("plan") != "rendered":
        raise _error("EGJ018", "egress firewall plan is blocked; egress services must stay stopped", hint="verify --egress-ctl-bin, adopted identity, --dns-resolver and control overlay IP inputs")
    if "egress/firewall.nft" not in getattr(rendered, "files", {}):
        raise _error("EGJ018", "rendered output has no egress/firewall.nft")
    try:
        writer(rendered, state["config_dir"])
        repair_render_permissions(state["config_dir"], state_root=state["root"])
    except MeshctlError:
        raise
    except Exception as exc:
        raise _error("EGJ018", "rendered configuration could not be written") from exc
    report: dict[str, Any] = {"changed": True, "firewall": dict(firewall)}
    if state["profile"] == "egress" and SPLIT_FIREWALL_DROPIN_REL in getattr(rendered, "files", {}):
        report["firewall_dropin"] = str(state["config_dir"] / SPLIT_FIREWALL_DROPIN_REL)
    return report


def _wait_registered(
    state: dict[str, Any],
    identity: dict[str, Any],
    *,
    metrics_port: int,
    timeout_s: float,
    clock: Callable[[], float],
    sleep: Callable[[float], None],
    poll_interval_s: float,
) -> dict[str, Any]:
    deadline = clock() + timeout_s
    last_phase = "unknown"
    last_attempts = 0
    last_error = ""
    while True:
        doc = _load_state_json(state["root"])
        if doc is not None:
            reg = doc.get("registration")
            tls = doc.get("tls")
            if isinstance(reg, dict):
                last_phase = str(reg.get("phase", "unknown"))
                last_attempts = int(reg.get("attempts", 0)) if isinstance(reg.get("attempts"), int) and not isinstance(reg.get("attempts"), bool) else 0
                last_error = str(reg.get("last_error", ""))[:256]
                if reg.get("active") is True and reg.get("phase") == "registered":
                    pin = _metrics_cert_pin(state["root"])
                    if not _registration_matches_state(doc, identity, metrics_port=metrics_port, pin=pin):
                        raise _error("EGJ019", "local egress state is active but does not match the rendered identity/metrics pin")
                    if reg.get("hy2_pin_staged") is not True:
                        raise _error("EGJ019", "local egress registration is active but HY2 pin staging is not complete")
                    expected_url = f"https://{identity['ipv4']}:{metrics_port}/traffic"
                    if reg.get("metrics_url") != expected_url:
                        raise _error("EGJ019", "local egress metrics_url does not match the adopted identity")
                    if not isinstance(tls, dict) or tls.get("metrics_pin") != pin:
                        raise _error("EGJ019", "local egress TLS metrics pin does not match the active certificate")
                    return {
                        "status": "active",
                        "node_id": reg.get("node_id"),
                        "ipv4": reg.get("overlay_ipv4"),
                        "ipv6": reg.get("overlay_ipv6"),
                        "metrics_port": metrics_port,
                        "metrics_pin": pin,
                        "metrics_url": expected_url,
                        "subscription_rev": reg.get("subscription_rev"),
                        "hy2_pin_staged": True,
                    }
                error_lower = last_error.lower()
                if "join_token_invalid" in error_lower or "already used" in error_lower or "expired" in error_lower:
                    raise _error(
                        "EGJ019",
                        "egress-ctl rejected the one-time join token",
                        hint="generate a fresh join token/bundle on the control host, replace secrets/egress/join.token, and rerun egress join",
                    )
        remaining = deadline - clock()
        if remaining <= 0:
            detail = f"phase={last_phase} attempts={last_attempts}"
            if last_error:
                detail += f" last_error={redact(last_error)}"
            raise _error("EGJ019", f"timed out waiting for egress registration ({detail})", hint="inspect control-plane/egress-ctl logs and retry; pending state is safe to resume")
        sleep(min(max(0.05, poll_interval_s), remaining))


def _verify_identity_matches_local_overlay(identity: dict[str, Any], local_overlay: dict[str, Any]) -> None:
    expected = {identity["ipv4"]}
    if identity.get("ipv6"):
        expected.add(identity["ipv6"])
    if set(local_overlay["ips"]) != expected:
        raise _error("EGJ020", "identity file addresses do not match the local overlay-client node")


def _verify_identity_prefixes(identity: dict[str, Any], state: dict[str, Any]) -> None:
    networks: list[Any] = state["networks"]
    def check(value: str | None) -> None:
        if value is None:
            return
        parsed = ipaddress.ip_address(value)
        for network in networks:
            if parsed.version == network.version and parsed in network:
                return
        raise _error("EGJ020", "identity address is outside the configured overlay prefixes")
    check(identity["ipv4"])
    check(identity.get("ipv6"))
    control = identity["control"]
    check(control["ipv4"])
    check(control.get("ipv6"))


def _ensure_single_host_tokens(state: dict[str, Any]) -> None:
    # bootstrap normally creates both copies from the same random values; if the
    # egress copy is missing, derive it from the control validation copy only.
    root = state["root"]
    egress_dir = root / "secrets" / "egress"
    control_dir = root / "secrets" / "control"
    if not egress_dir.exists():
        ensure_dir(egress_dir, mode=0o700, uid=EGRESS_UID if os.name != "nt" and os.geteuid() == 0 else None, gid=EGRESS_GID if os.name != "nt" and os.geteuid() == 0 else None)
    for name in ("egress.service_token", "egress.metrics_token"):
        ctl_target = control_dir / name
        egress_target = egress_dir / name
        if not egress_target.exists() and not egress_target.is_symlink() and ctl_target.exists():
            value = _secret_content(ctl_target, label=f"secrets/control/{name}")
            atomic_write_bytes(
                egress_target,
                (value + "\n").encode("ascii"),
                mode=0o400,
                uid=EGRESS_UID if os.name != "nt" and os.geteuid() == 0 else None,
                gid=EGRESS_GID if os.name != "nt" and os.geteuid() == 0 else None,
            )


def egress_join(
    *,
    state_root: Path,
    bundle_dir: Path | None = None,
    identity_file: Path | None = None,
    join_token: Path | None = None,
    egress_ctl_bin: Path = DEFAULT_EGRESS_CTL_BIN,
    dns_resolvers: Sequence[str] = (),
    runtime_root: Path = DEFAULT_RUNTIME_ROOT,
    timeout_s: int = 180,
    ops_url: str = DEFAULT_OPS_URL,
    runner: Callable[..., CommandResult] | None = None,
    renderer: Callable[..., Any] | None = None,
    writer: Callable[..., Any] | None = None,
    firewall_verifier: Callable[..., tuple[str, str]] | None = None,
    join_token_provider: Callable[[], dict[str, Any]] | None = None,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
    poll_interval_s: float = 0.5,
) -> dict[str, Any]:
    """Run local overlay/bootstrap phase and/or complete egress join."""
    state = _load_state(Path(state_root))
    profile = state["profile"]
    active_runner = runner or _default_runner
    active_renderer = renderer or render_all
    active_writer = writer or write_render
    active_firewall_verifier = firewall_verifier or firewall_check.verify
    recreate_egress_ctl = False
    if bundle_dir is not None:
        if profile != "egress":
            raise _error("EGJ002", "--bundle-dir is only valid for the split egress profile", exit_code=2)
        if identity_file is None:
            bundle_report = install_bundle(bundle_dir=Path(bundle_dir), state_root=state["root"])
            overlay = _start_overlay(state, runner=active_runner, timeout_s=float(timeout_s))
            return {
                "status": "overlay_ready",
                "profile": profile,
                "overlay": overlay,
                "bundle": bundle_report,
                "next": "run `meshctl egress adopt --role egress --identity-out <file>` on the control host, copy the non-secret identity file here, then run `meshctl egress join --identity-file <file>`",
            }
        install_bundle(bundle_dir=Path(bundle_dir), state_root=state["root"])
    elif identity_file is None:
        raise _error("EGJ002", "egress join requires --identity-file (and --bundle-dir on a new split egress node)", exit_code=2)

    if join_token is not None:
        recreate_egress_ctl = True
        if profile != "egress":
            raise _error("EGJ002", "--join-token is only an explicit compatibility path for split egress; single-host generates its token via loopback ops", exit_code=2)
        try:
            raw_token = _read_regular_bytes(Path(join_token), max_bytes=4096, label="--join-token file").decode("ascii", errors="strict").removesuffix("\n")
        except UnicodeDecodeError as exc:
            raise _error("EGJ002", "--join-token file is not ASCII", exit_code=2) from exc
        if "\n" in raw_token or "\r" in raw_token or not _TOKEN_RE.fullmatch(raw_token):
            raise _error("EGJ002", "--join-token file is not a 43-character base64url token", exit_code=2)
        egress_dir = state["root"] / "secrets" / "egress"
        ensure_dir(egress_dir, mode=0o700, uid=EGRESS_UID if os.name != "nt" and os.geteuid() == 0 else None, gid=EGRESS_GID if os.name != "nt" and os.geteuid() == 0 else None)
        atomic_write_bytes(
            egress_dir / "join.token",
            (raw_token + "\n").encode("ascii"),
            mode=0o400,
            uid=EGRESS_UID if os.name != "nt" and os.geteuid() == 0 else None,
            gid=EGRESS_GID if os.name != "nt" and os.geteuid() == 0 else None,
        )

    if profile == "single-host":
        _ensure_single_host_tokens(state)
    # The identity is authenticated with the local egress-ctl service-token copy.
    service_token = _secret_content(state["root"] / "secrets" / "egress" / "egress.service_token", label="secrets/egress/egress.service_token")
    expected_role = "control" if profile == "single-host" else "egress"
    assert identity_file is not None
    identity = read_identity_file(Path(identity_file), service_token=service_token, expected_role=expected_role, networks=state["networks"])
    _verify_identity_prefixes(identity, state)
    overlay = _start_overlay(state, runner=active_runner, timeout_s=float(timeout_s))
    _verify_identity_matches_local_overlay(identity, overlay)
    _ensure_egress_tokens(state, identity=identity, join_token_provider=join_token_provider, ops_url=ops_url)
    _validate_runtime_layout(state, runtime_root)
    render_report = _render_actual_config(
        state, identity,
        egress_ctl_bin=Path(egress_ctl_bin),
        dns_resolvers=dns_resolvers,
        renderer=active_renderer,
        writer=active_writer,
    )
    # Strict firewall proof preflight: never install or edit host policy here.
    dropin_hint = ""
    if profile == "egress":
        dropin_path = render_report.get("firewall_dropin") or str(state["config_dir"] / SPLIT_FIREWALL_DROPIN_REL)
        dropin_hint = f" and emitted drop-in {dropin_path}"
    try:
        verdict = active_firewall_verifier(state["root"], Path(runtime_root), profile)
    except Exception as exc:
        raise _error("EGJ021", "egress firewall proof verification failed to run", hint=f"install the reviewed nft plan/systemd verifier{dropin_hint} and retry; meshctl will not modify the host") from exc
    if not isinstance(verdict, tuple) or len(verdict) != 2 or verdict[0] != "ok":
        detail = verdict[1] if isinstance(verdict, tuple) and len(verdict) == 2 else "invalid verifier response"
        raise _error("EGJ021", f"egress firewall proof is not ok: {detail}", hint=f"install/review the rendered nft plan{dropin_hint} and enable ownmesh-firewall.socket, then rerun; meshctl does not modify host firewall state")
    metrics_port = _metrics_port_from_rendered(state)
    wait_n = max(1, min(120, int(timeout_s - 1)))
    if recreate_egress_ctl:
        # A running container can retain the previous token view across an
        # atomic token replacement (notably single-file bind-mount shapes), and
        # `compose up` does not recreate an unchanged service. Recreate only
        # egress-ctl before the normal start/wait sequence so it reads the fresh
        # token on its next registration attempt.
        _run_compose(
            state,
            [
                "up", "-d", "--pull", "never",
                "--no-deps", "--force-recreate", "egress-ctl",
            ],
            runner=active_runner,
            timeout_s=min(60.0, float(timeout_s)),
            include_egress_profile=True,
            stage="egress-ctl-recreate",
        )
    _run_compose(
        state,
        [
            "up", "-d", "--pull", "never",
            "--wait", "--wait-timeout", str(wait_n), "egress-ctl", "egress-proxy",
        ],
        runner=active_runner,
        timeout_s=min(150.0, float(timeout_s)),
        include_egress_profile=True,
        stage="egress-start",
    )
    registration = _wait_registered(
        state, identity,
        metrics_port=metrics_port,
        timeout_s=max(1.0, float(timeout_s)),
        clock=clock,
        sleep=sleep,
        poll_interval_s=poll_interval_s,
    )
    return {
        "status": "active",
        "profile": profile,
        "role": expected_role,
        "device_id": identity["device_id"],
        "headscale_user": identity["headscale_user"],
        "node_id": identity["node_id"],
        "ipv4": identity["ipv4"],
        "ipv6": identity.get("ipv6"),
        "control": identity["control"],
        "overlay": overlay,
        "render": render_report,
        "registration": registration,
    }


__all__ = ["DEFAULT_EGRESS_CTL_BIN", "DEFAULT_RUNTIME_ROOT", "CommandResult", "egress_join"]
