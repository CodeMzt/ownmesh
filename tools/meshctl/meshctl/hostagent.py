"""Host-agent auxiliary helpers: non-secret config + initial durable policy-key pins."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from .keys import PURPOSE_ALIASES, load_manifest
from .util import (
    MeshctlError,
    atomic_write_text,
    b64u_decode,
    ensure_dir,
    isoformat_z,
    json_dumps_pretty,
    now_utc,
    parse_iso8601,
    sha256_hex,
)

PIN_PURPOSES = ("host-policy", "password-ticket")
KNOWN_PIN_PURPOSES = {"host-policy", "password-ticket"}
PLATFORM_PATHS = {
    "linux": "/var/lib/ownmesh/host-agent/policy-keys.json",
    "windows": r"%ProgramData%\OwnMesh\host-agent\policy-keys.json",
}
FORBIDDEN_KEY_FIELDS = {"seed", "seed_hex", "private_key", "secret", "password", "token", "grants", "lease"}


def build_initial_pins(secrets_dir: Path, *, now=None) -> dict[str, Any]:
    """Derive first-boot installation pins from active host-policy/password-ticket keys in the manifest."""
    now = now or now_utc()
    manifest = load_manifest(Path(secrets_dir))
    keys: list[dict[str, Any]] = []
    for entry in manifest.get("keys", []):
        if not isinstance(entry, dict):
            continue
        purpose = entry.get("purpose")
        if purpose not in PIN_PURPOSES or entry.get("status") != "active":
            continue
        keys.append(
            {
                "kid": entry["kid"],
                "purpose": purpose,
                "public_key": entry["public_key"],
                "not_before": entry.get("not_before") or isoformat_z(now),
                "not_after": entry.get("not_after") or isoformat_z(now),
                "status": "active",
                "fingerprint": entry.get("fingerprint") or "sha256:" + sha256_hex(b64u_decode(entry["public_key"])),
            }
        )
    if not any(k["purpose"] == "host-policy" for k in keys):
        raise MeshctlError("no active host-policy signing key in secrets manifest; run meshctl bootstrap --apply first", code="HA002")
    return {
        "schema": 1,
        "installation_pins": True,
        "policy_revision": None,
        "written_at": isoformat_z(now),
        "note": "Installation pins apply only when no persisted policy-keys.json exists (first boot). After learning and persisting keys, restart MUST use persisted state and fail closed on corruption.",
        "keys": keys,
        "tombstones": [],
    }


def write_policy_keys(pins: dict[str, Any], out_path: Path, *, force: bool = False) -> Path:
    out_path = Path(out_path)
    if out_path.exists() and not force:
        raise MeshctlError(f"{out_path} already exists; refusing to overwrite persisted host pins (installation pins only apply on genuine first boot)", code="HA003")
    ensure_dir(out_path.parent, mode=0o700)
    atomic_write_text(out_path, json_dumps_pretty(pins), mode=0o600)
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


def host_agent_config(dep: dict[str, Any], *, platform: str = "linux") -> dict[str, Any]:
    inst = dep.get("instance", {})
    domain = inst.get("domain", "example.test")
    internal_host = inst.get("internal_host", f"internal.{domain}")
    if platform not in PLATFORM_PATHS:
        raise MeshctlError("platform must be linux or windows", code="HA001", exit_code=2)
    return {
        "schema": 1,
        "platform": platform,
        "listen": {"address": "adopted-overlay-address", "port": 22380, "scope": "overlay-only", "public": False},
        "policy_url": f"https://{internal_host}/internal/v1/host-policy",
        "policy_poll_interval_s": 15,
        "policy_poll_max_interval_s": 30,
        "policy_lease_default_s": 120,
        "policy_lease_max_s": 300,
        "pin_state_path": PLATFORM_PATHS[platform],
        "policy_keys_file": PLATFORM_PATHS[platform],
        "grants": "memory-only; never persisted; fresh nonce-bearing lease required after every restart",
        "initial_pins": "installation config supplies initial pins ONLY when no persisted policy-keys.json exists",
        "ssh": {
            "subsystems": ["sftp", "ownmesh-transfer", "ownmesh-rfb"],
            "exec_channels": ["file-op", "clipboard", "password-rotation"],
            "denied": ["direct-tcpip", "shell", "arbitrary-exec", "agent-forwarding", "x11-forwarding", "remote-forwarding"],
            "auth": "publickey-only with keys delivered by signed host policy",
        },
        "raw_vnc": {"bind": "127.0.0.1:5900", "reachable_by": "host-agent service identity only"},
        "transfer": {"temp_prefix": ".ownmesh-part-", "temp_mode": "0600", "host_allocated_transfer_ids": True},
        "secrets": "none stored on host; policy-keys.json holds public pins/tombstones only",
    }


def write_host_agent_artifacts(
    dep: dict[str, Any],
    *,
    secrets_dir: Path,
    config_out: Path,
    pins_out: Path | None,
    platform: str = "linux",
    force: bool = False,
) -> dict[str, Any]:
    config = host_agent_config(dep, platform=platform)
    config_out = Path(config_out)
    if config_out.exists() and not force:
        raise MeshctlError(f"{config_out} already exists; pass --force to overwrite non-secret host-agent config", code="HA004")
    ensure_dir(config_out.parent, mode=0o700)
    atomic_write_text(config_out, json_dumps_pretty(config), mode=0o644)
    result: dict[str, Any] = {"config": config_out.as_posix(), "pins": None}
    if pins_out is not None:
        pins = build_initial_pins(secrets_dir)
        write_policy_keys(pins, Path(pins_out), force=force)
        result["pins"] = Path(pins_out).as_posix()
        result["initial_pins"] = [{"kid": k["kid"], "purpose": k["purpose"], "fingerprint": k["fingerprint"]} for k in pins["keys"]]
    return result
