"""Render a host-agent configuration that `services/host-agent` loads as is.

The document mirrors `meshctl host-agent init-config`: the adopted overlay address on
port 22380, loopback VNC, the internal origin and the active host-policy and
password-ticket public keys as first-boot pins. It contains no secrets.
"""

from __future__ import annotations

import ipaddress
import ntpath
import posixpath
import re
from pathlib import PurePosixPath, PureWindowsPath
from typing import Any
from urllib.parse import urlsplit

from app.errors import ProblemError
from app.services import bundles, devices

LISTEN_PORT = 22380
VNC_BACKEND = "tcp://127.0.0.1:5900"
PLATFORM_STATE_DIRS = {
    "linux": "/var/lib/ownmesh/host-agent",
    "windows": "C:\\ProgramData\\OwnMesh\\host-agent",
}
FILES_ROOT_MAX = 512
_WINDOWS_ABS = re.compile(r"^[A-Za-z]:[\\/]")
_PIN_PURPOSES = (("host_policy", "host_policy_keys"), ("password_ticket", "password_ticket_keys"))


def _platform(device: dict[str, Any], requested: str | None) -> str:
    value = requested if requested is not None else (device.get("platform") or "").lower()
    if value not in PLATFORM_STATE_DIRS:
        raise ProblemError("validation_failed", "platform must be linux or windows")
    return value


def _files_root(raw: str | None, platform: str) -> str:
    value = raw.strip() if isinstance(raw, str) else ""
    if not value or len(value) > FILES_ROOT_MAX or any(ord(c) < 0x20 or ord(c) == 0x7F for c in value):
        raise ProblemError("validation_failed", "files_root must be an absolute folder on the host")
    if platform == "linux":
        if not value.startswith("/") or value.startswith("//"):
            raise ProblemError("validation_failed", "files_root must be an absolute Linux path")
        path = PurePosixPath
        root = path(posixpath.normpath(value))
        installed = (path("/etc/ownmesh/host-agent.json"), path("/usr/local/bin/ownmesh-host-agent"))
    else:
        if not _WINDOWS_ABS.match(value):
            raise ProblemError("validation_failed", "files_root must be an absolute Windows path")
        path = PureWindowsPath
        root = path(ntpath.normpath(value))
        installed = (path(r"C:\ProgramData\OwnMesh\host-agent.json"), path(r"C:\Program Files\OwnMesh\host-agent"))
    # The host also checks its actual install location and redirected folders.
    state = path(PLATFORM_STATE_DIRS[platform])
    if not root.name or state in root.parents or any(root == item or root in item.parents for item in (state, *installed)):
        raise ProblemError("validation_failed", "choose a dedicated folder separate from the host agent")
    return str(root)


def _listen(device: dict[str, Any]) -> str:
    if device.get("ipv4"):
        return f"{device['ipv4']}:{LISTEN_PORT}"
    if device.get("ipv6"):
        return f"[{device['ipv6']}]:{LISTEN_PORT}"
    raise ProblemError("device_state_invalid", "the device has no network address yet; finish joining first")


def render(
    runtime, conn, device: dict[str, Any], *, platform: str | None, files_root: str | None,
    resolve_internal: bool = False,
) -> dict[str, Any]:
    if device["status"] != "active" or device["kind"] not in devices.TARGET_KINDS:
        raise ProblemError("device_state_invalid", "host setup requires an active computer")
    if device.get("address_conflict"):
        raise ProblemError("device_state_invalid", "the device address is in conflict")
    listen = _listen(device)
    resolved = _platform(device, platform)
    root = _files_root(files_root, resolved)
    pins: dict[str, list[dict[str, str]]] = {}
    for purpose, field in _PIN_PURPOSES:
        pins[field] = runtime.keys.active_key_objects(conn, purpose)
    if not pins["host_policy_keys"]:
        raise ProblemError("signing_unavailable", "no active host-policy key")
    state_dir = PLATFORM_STATE_DIRS[resolved]
    join = posixpath.join if resolved == "linux" else ntpath.join
    config = {
        "listen": listen,
        "host_key_path": join(state_dir, "host_key"),
        "state_dir": state_dir,
        "policy_keys_file": join(state_dir, "policy-keys.json"),
        "internal_origin": runtime.settings.server.internal_origin,
        "target_id": device["id"],
        "target_name": device["name"],
        "vnc_backend": VNC_BACKEND,
        "files_root": root,
        "initial_pins": pins,
    }
    # The agent rejects the entire lease if its signed lifetime exceeds
    # the configured maximum. Keep the original shape at the shared default.
    ttl = runtime.settings.security.host_policy_ttl_s
    if ttl != 120:
        config["max_policy_ttl"] = f"{ttl}s"
    # Older host agents reject unknown fields. Only new callers request this mapping.
    if resolve_internal:
        host = urlsplit(runtime.settings.server.internal_origin).hostname
        for rule in bundles.dns_rules(runtime, conn):
            if rule["name"] == host:
                try:
                    config["internal_address"] = str(ipaddress.IPv4Address(rule["address"]))
                except ValueError as exc:
                    raise ProblemError("device_state_invalid", "invalid control node address") from exc
                break
    return config
