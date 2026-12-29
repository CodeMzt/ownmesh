"""Host-agent auxiliary helpers: Go-compatible config + installation pin material."""

from __future__ import annotations

import ipaddress
import json
import ntpath
import posixpath
import re
from pathlib import Path
from typing import Any

from .config import INTERNAL_URL_RE, deployment_lock_digest, validate_ipv4_cidr
from .keys import load_manifest
from .util import (
    MeshctlError,
    atomic_write_text,
    b64u_decode,
    isoformat_z,
    json_dumps_pretty,
    now_utc,
    parse_iso8601,
    sha256_hex,
)

PIN_PURPOSES = ("host-policy", "password-ticket")
KNOWN_PIN_PURPOSES = {"host-policy", "password-ticket"}
DEFAULT_LISTEN_PORT = 22380
DEFAULT_VNC_BACKEND = "tcp://127.0.0.1:5900"
PLATFORM_STATE_DIRS = {
    "linux": "/var/lib/ownmesh/host-agent",
    "windows": r"C:\ProgramData\OwnMesh\host-agent",
}
PLATFORM_PATHS = {
    "linux": "/var/lib/ownmesh/host-agent/policy-keys.json",
    "windows": r"C:\ProgramData\OwnMesh\host-agent\policy-keys.json",
}
FORBIDDEN_KEY_FIELDS = {"seed", "seed_hex", "private_key", "secret", "password", "token", "grants", "lease"}
WIN_ABS_RE = re.compile(r"^[A-Za-z]:[\\/]")
PIN_FIELDS = ("kid", "purpose", "public_key", "not_before", "not_after")


def _format_listen(dep: dict[str, Any], listen_address: str) -> str:
    try:
        ip = ipaddress.ip_address(listen_address.strip())
    except (AttributeError, ValueError) as exc:
        raise MeshctlError(f"listen_address {listen_address!r} must be an adopted overlay IPv4 or IPv6 address", code="HA001", exit_code=2) from exc
    overlay = dep.get("overlay", {}) if isinstance(dep.get("overlay"), dict) else {}
    cidr = overlay.get("ipv4_cidr" if ip.version == 4 else "ipv6_cidr") or (
        "100.64.0.0/16" if ip.version == 4 else "fd7a:115c:a1e0::/48"
    )
    try:
        net = ipaddress.ip_network(cidr, strict=True)
    except ValueError as exc:
        raise MeshctlError("invalid deployment overlay CIDR", code="HA001", exit_code=2) from exc
    if ip not in net or ip == net.network_address or (ip.version == 4 and ip == net.broadcast_address):
        raise MeshctlError(f"listen_address {ip} must be inside overlay CIDR {net}", code="HA001", exit_code=2)
    return f"[{ip}]:{DEFAULT_LISTEN_PORT}" if ip.version == 6 else f"{ip}:{DEFAULT_LISTEN_PORT}"


def _internal_origin(dep: dict[str, Any]) -> str:
    control = dep.get("control", {}) if isinstance(dep.get("control"), dict) else {}
    inst = dep.get("instance", {}) if isinstance(dep.get("instance"), dict) else {}
    raw = control.get("internal_url") or (
        f"https://{inst['internal_host']}" if inst.get("internal_host") else f"https://internal.{inst.get('domain', 'example.test')}"
    )
    return str(raw).strip().rstrip("/")


def _check_files_root(files_root: str, platform: str) -> str:
    val = files_root.strip() if isinstance(files_root, str) else ""
    if not val or any(c in val for c in ("\x00", "\r", "\n")):
        raise MeshctlError("files_root must be a non-empty absolute path", code="HA001", exit_code=2)
    ok = val.startswith("/") if platform == "linux" else bool(WIN_ABS_RE.match(val))
    if not ok:
        raise MeshctlError(f"files_root must be an absolute {platform} path: {files_root!r}", code="HA001", exit_code=2)
    return posixpath.normpath(val) if platform == "linux" else ntpath.normpath(val)


def _go_initial_pins(initial_pins: dict[str, Any]) -> dict[str, list[dict[str, str]]]:
    if not isinstance(initial_pins, dict) or not isinstance(initial_pins.get("keys"), list):
        raise MeshctlError("expected installation pins from build_initial_pins", code="HA002", exit_code=2)

    hp: list[dict[str, str]] = []
    pt: list[dict[str, str]] = []
    for entry in initial_pins["keys"]:
        if not isinstance(entry, dict) or entry.get("purpose") not in PIN_PURPOSES:
            raise MeshctlError("invalid initial pin entry", code="HA002", exit_code=2)
        if any(not entry.get(f) for f in PIN_FIELDS):
            raise MeshctlError(f"initial pin {entry.get('kid')!r} missing required fields", code="HA002", exit_code=2)
        obj = {f: entry[f] for f in PIN_FIELDS}
        (hp if obj["purpose"] == "host-policy" else pt).append(obj)
    if not hp:
        raise MeshctlError("no active host-policy signing key in initial_pins", code="HA002")
    return {"host_policy_keys": hp, "password_ticket_keys": pt}


def _check_output(path: Path) -> None:
    # Enforce the same boundary for --out and --pins-out, including --force.
    name = path.name.replace("\\", "/").rsplit("/", 1)[-1].lower()
    if name in {"policy-keys.json", "policy-keys.initialized"} or path.is_symlink():
        raise MeshctlError("refusing to replace host-agent state or symlink", code="HA005", exit_code=2)

def build_initial_pins(secrets_dir: Path, *, now=None) -> dict[str, Any]:
    """Derive first-boot installation pin material from active host-policy/password-ticket keys in the manifest."""
    now = now or now_utc()
    manifest = load_manifest(Path(secrets_dir))
    keys: list[dict[str, Any]] = []
    for entry in manifest.get("keys", []):
        if not isinstance(entry, dict):
            continue
        purpose = entry.get("purpose")
        if purpose not in PIN_PURPOSES or entry.get("status") != "active":
            continue
        not_before, not_after = entry.get("not_before"), entry.get("not_after")
        if not not_before or not not_after or parse_iso8601(str(not_before)) >= parse_iso8601(str(not_after)):
            raise MeshctlError(f"active pin {entry.get('kid')!r} requires valid not_before < not_after", code="HA002")
        keys.append(
            {
                "kid": entry["kid"],
                "purpose": purpose,
                "public_key": entry["public_key"],
                "not_before": not_before,
                "not_after": not_after,
                "status": "active",
                "fingerprint": entry.get("fingerprint") or key_fp(b64u_decode(entry["public_key"])),
            }
        )
    if not any(k["purpose"] == "host-policy" for k in keys):
        raise MeshctlError("no active host-policy signing key in secrets manifest; run meshctl bootstrap --apply first", code="HA002")
    return {
        "schema": 1,
        "installation_pins": True,
        "policy_revision": None,
        "written_at": isoformat_z(now),
        "note": "Installation pin material only (not persisted policy-keys.json). Embed in host-agent.json initial_pins for genuine first boot only; never overwrite persisted policy-keys.json.",
        "keys": keys,
        "tombstones": [],
    }


def write_policy_keys(pins: dict[str, Any], out_path: Path) -> Path:
    out_path = Path(out_path)
    _check_output(out_path)
    if out_path.exists():
        raise MeshctlError(f"{out_path} already exists; refusing to overwrite persisted host pins (installation pins only apply on genuine first boot)", code="HA003")
    out_path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    atomic_write_text(out_path, json_dumps_pretty(pins), mode=0o600, exclusive=True)
    return out_path


def verify_policy_keys(path: Path) -> dict[str, Any]:
    path = Path(path)
    issues: list[dict[str, str]] = []
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise MeshctlError(f"policy-keys file not found: {path}", code="HA404")
    except (OSError, json.JSONDecodeError) as exc:
        return {"ok": False, "path": path.as_posix(), "issues": [{"code": "HA101", "message": f"corrupt policy-keys.json: {exc}"}], "keys": []}
    if not isinstance(doc, dict):
        return {"ok": False, "path": path.as_posix(), "issues": [{"code": "HA101", "message": "root is not an object"}], "keys": []}
    for field in ("seed", "private_key", "secret", "grants"):
        if field in doc:
            issues.append({"code": "HA102", "message": f"forbidden secret/grant field in pin state: {field}"})
    keys = doc.get("keys")
    if not isinstance(keys, list) or not keys:
        issues.append({"code": "HA103", "message": "keys must be a non-empty list"})
        keys = []
    seen: set[str] = set()
    out_keys: list[dict[str, Any]] = []
    for i, entry in enumerate(keys):
        if not isinstance(entry, dict):
            issues.append({"code": "HA104", "message": f"keys[{i}] is not an object"})
            continue
        for forbidden in FORBIDDEN_KEY_FIELDS & set(entry):
            issues.append({"code": "HA102", "message": f"keys[{i}] contains forbidden field {forbidden}"})
        kid = entry.get("kid")
        purpose = entry.get("purpose")
        pub = entry.get("public_key")
        if not isinstance(kid, str) or not kid:
            issues.append({"code": "HA105", "message": f"keys[{i}] missing kid"})
            continue
        if kid in seen:
            issues.append({"code": "HA106", "message": f"duplicate kid {kid}"})
        seen.add(kid)
        if purpose not in KNOWN_PIN_PURPOSES:
            issues.append({"code": "HA107", "message": f"keys[{i}] unknown purpose {purpose!r}"})
        try:
            raw = b64u_decode(pub) if isinstance(pub, str) else b""
            if len(raw) != 32:
                raise ValueError("public key is not 32 bytes")
        except ValueError as exc:
            issues.append({"code": "HA108", "message": f"keys[{i}] invalid public_key: {exc}"})
            raw = b""
        status = entry.get("status", "active")
        if status not in ("active", "retiring", "verify_only", "retired", "next"):
            issues.append({"code": "HA109", "message": f"keys[{i}] invalid status {status!r}"})
        for tf in ("not_before", "not_after"):
            if tf in entry:
                try:
                    parse_iso8601(str(entry[tf]))
                except ValueError:
                    issues.append({"code": "HA110", "message": f"keys[{i}].{tf} is not RFC3339"})
        out_keys.append({"kid": kid, "purpose": purpose, "status": status, "fingerprint": key_fp(raw) if raw else None})
    return {"ok": not issues, "path": path.as_posix(), "issues": issues, "keys": out_keys, "policy_revision": doc.get("policy_revision"), "installation_pins": doc.get("installation_pins", False)}


def key_fp(raw: bytes) -> str:
    return "sha256:" + sha256_hex(raw)


def host_agent_config(
    dep: dict[str, Any],
    *,
    platform: str = "linux",
    listen_address: str,
    target_id: str,
    target_name: str,
    files_root: str,
    initial_pins: dict[str, Any],
) -> dict[str, Any]:
    """Build a host-agent config matching Go `services/host-agent` strict decoding."""
    if platform not in PLATFORM_PATHS:
        raise MeshctlError("platform must be linux or windows", code="HA001", exit_code=2)
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", target_id) or not re.fullmatch(r"[a-z0-9][a-z0-9-]{1,31}", target_name):
        raise MeshctlError("invalid target ID or name", code="HA001", exit_code=2)
    state_dir = PLATFORM_STATE_DIRS[platform]
    host_key_path = posixpath.join(state_dir, "host_key") if platform == "linux" else ntpath.join(state_dir, "host_key")
    return {
        "listen": _format_listen(dep, listen_address),
        "host_key_path": host_key_path,
        "state_dir": state_dir,
        "policy_keys_file": PLATFORM_PATHS[platform],
        "internal_origin": _internal_origin(dep),
        "target_id": target_id,
        "target_name": target_name,
        "vnc_backend": DEFAULT_VNC_BACKEND,
        "files_root": _check_files_root(files_root, platform),
        "initial_pins": _go_initial_pins(initial_pins),
    }


def _control_address(dep: dict[str, Any], origin: str, listen_address: str) -> str:
    from .first_boot import _validate_adopted_node_identity
    from .render import _existing_egress_identity

    # Only single-host first boot renders the control node as the local egress identity.
    directory = Path(dep.get("paths", {}).get("state_root", "/srv/ownmesh")) / "config"
    node_id, v4, v6 = _existing_egress_identity(directory, "single-host", deployment_lock_digest(dep))
    try:
        _, v4, v6 = _validate_adopted_node_identity({"node_id": node_id, "ipv4": v4, "ipv6": v6})
        net = validate_ipv4_cidr(dep.get("overlay", {}).get("ipv4_cidr", "100.64.0.0/16"))
        address = ipaddress.IPv4Address(v4)
        if (
            INTERNAL_URL_RE.fullmatch(origin)
            and address in net
            and address not in (net.network_address, net.broadcast_address)
            and str(ipaddress.ip_address(listen_address.strip())) not in (v4, v6)
        ):
            return v4
    except (MeshctlError, ValueError):
        pass
    raise MeshctlError(
        "cannot verify a distinct, adopted single-host control address for this HTTPS deployment",
        code="HA001", exit_code=2,
        hint="check the deployment and first-boot render, or download the host config from the admin console",
    )


def write_host_agent_artifacts(
    dep: dict[str, Any],
    *,
    secrets_dir: Path,
    config_out: Path,
    pins_out: Path | None,
    platform: str = "linux",
    listen_address: str,
    target_id: str,
    target_name: str,
    files_root: str,
    resolve_internal: bool = False,
    force: bool = False,
) -> dict[str, Any]:
    pins = build_initial_pins(secrets_dir)
    config = host_agent_config(
        dep,
        platform=platform,
        listen_address=listen_address,
        target_id=target_id,
        target_name=target_name,
        files_root=files_root,
        initial_pins=pins,
    )
    if resolve_internal:
        config["internal_address"] = _control_address(dep, config["internal_origin"], listen_address)
    config_out = Path(config_out)
    _check_output(config_out)
    if config_out.name.lower() in {"host_key", "host_key.pub"}:
        raise MeshctlError("refusing to replace a host key", code="HA005", exit_code=2)
    target_pins = Path(pins_out) if pins_out is not None else None
    if target_pins is not None:
        _check_output(target_pins)
        if target_pins.resolve() == config_out.resolve() or (target_pins.parent / "policy-keys.initialized").exists():
            raise MeshctlError("use a separate installation pin export outside the live store", code="HA005", exit_code=2)
        if target_pins.exists():
            raise MeshctlError("installation pin export already exists", code="HA003")

    if config_out.exists() and not force:
        raise MeshctlError(f"{config_out} already exists; pass --force to overwrite non-secret host-agent config", code="HA004")
    config_out.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    atomic_write_text(config_out, json_dumps_pretty(config), mode=0o644, exclusive=not force)
    result: dict[str, Any] = {"config": config_out.as_posix(), "pins": None}
    if target_pins is not None:
        write_policy_keys(pins, target_pins)
        result["pins"] = target_pins.as_posix()
        result["initial_pins"] = [{"kid": k["kid"], "purpose": k["purpose"], "fingerprint": k["fingerprint"]} for k in pins["keys"]]
    return result
