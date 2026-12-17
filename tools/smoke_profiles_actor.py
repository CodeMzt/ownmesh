"""Isolated portal join/final profile actor for the opt-in smoke.

The actor runs inside an existing isolated client namespace (through the
client container), performs the public Caddy portal ceremony with synthetic
data, validates the signed bundle and both profile phases, uses the one-time
join credential only for verification against the bundle membership key, and
keeps the simulated client profile state atomic and persistent without storing
any credential.  It returns only fixed, secret-free result objects over
stdin/stdout; raw responses, tokens, credentials, CSRF values, addresses and
etags never leave the process.
"""

# ruff: noqa: BLE001, S110

from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import os
import re
import socket
import ssl
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

import httpx
from app.domain.crypto import parse_bootstrap_locator
from app.domain.trust import verify_bootstrap_bundle

PORTAL_ORIGIN = "https://mesh.example.test"
ADMIN_ORIGIN = "https://admin.example.test"
PORTAL_HOST = "mesh.example.test"
ADMIN_HOST = "admin.example.test"
HEADSCALE_HOST = "hs.example.test"
CA_FILE = "/ca.crt"
DEFAULT_STATE_ROOT = "/tmp/ownmesh-profiles"

MESH_CIDR_V4 = "100.64.0.0/16"
MESH_CIDR_V6 = "fd7a:115c:a1e0::/48"
MESH_NET_V4 = ipaddress.IPv4Network(MESH_CIDR_V4)
MESH_NET_V6 = ipaddress.IPv6Network(MESH_CIDR_V6)
SUPPORTED_NET_V4 = ipaddress.IPv4Network("100.64.0.0/10")
SUPPORTED_NET_V6 = ipaddress.IPv6Network("fd7a:115c:a1e0::/48")
LINK_NET_V4 = ipaddress.IPv4Network("169.254.0.0/16")
DEVICE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
B64URL43_RE = re.compile(r"^[A-Za-z0-9_-]{43}$")
HEX32_RE = re.compile(r"^[0-9a-f]{32}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

MAX_LINE_BYTES = 8192
MAX_BODY_BYTES = 64 * 1024
REQUEST_TIMEOUT_S = 10.0
FINAL_POLL_INTERVAL_S = 0.5

SAFE_ERROR_CODES = frozenset(
    {
        "bad_protocol",
        "unsafe_environment",
        "http_error",
        "http_redirect",
        "http_4xx",
        "http_5xx",
        "portal_route_invalid",
        "well_known_invalid",
        "bootstrap_lookup_invalid",
        "bootstrap_required_missing",
        "bootstrap_invalid_expected",
        "bootstrap_lookup_not_erased",
        "bundle_invalid",
        "bundle_binding_invalid",
        "join_profile_invalid",
        "link_only_invalid",
        "auth_key_invalid",
        "auth_file_failed",
        "bootstrap_replay_not_rejected",
        "profile_state_invalid",
        "final_profile_invalid",
        "address_pairing_invalid",
        "prefix_invalid",
        "etag_invalid",
        "etag_unstable",
        "egress_profile_invalid",
        "admin_underlay_exposed",
        "admin_not_overlay",
        "auth_failed",
        "internal_error",
    }
)

_JOIN_KEYS = {
    "phase",
    "profile_version",
    "type",
    "device",
    "control_url",
    "state_directory",
    "link_address",
    "inbounds",
    "outbounds",
    "route",
    "routes",
    "egress_available",
    "egress",
    "dns_rules",
    "pins",
}
_FINAL_KEYS = {
    "phase",
    "profile_version",
    "type",
    "device",
    "control_url",
    "state_directory",
    "addresses",
    "routes",
    "inbounds",
    "outbounds",
    "route",
    "egress_available",
    "egress",
    "dns_rules",
    "pins",
}


class ActorError(Exception):
    def __init__(self, code: str) -> None:
        self.code = code if code in SAFE_ERROR_CODES else "internal_error"
        super().__init__(self.code)


def _require(condition: bool, code: str) -> None:
    if not condition:
        raise ActorError(code)


def _header(response: Any, name: str) -> str | None:
    headers = getattr(response, "headers", None)
    if headers is None:
        raise ActorError("http_error")
    value = headers.get(name)
    return value if value is None else str(value)


def _status_error(response: Any, fallback: str) -> str:
    status = int(getattr(response, "status_code", 0))
    if 300 <= status < 400:
        return "http_redirect"
    if 500 <= status < 600:
        return "http_5xx"
    if 400 <= status < 500:
        return fallback
    return fallback


def _require_status(response: Any, expected: int, fallback: str) -> None:
    _require(int(getattr(response, "status_code", 0)) == expected, _status_error(response, fallback))


def _json_body(response: Any, fallback: str) -> dict[str, Any]:
    try:
        content = response.content
        _require(isinstance(content, (bytes, bytearray)) and len(content) <= MAX_BODY_BYTES, fallback)
        data = response.json()
    except ActorError:
        raise
    except Exception:
        raise ActorError(fallback) from None
    _require(isinstance(data, dict), fallback)
    return data


def _problem_code(response: Any, fallback: str) -> None:
    body = _json_body(response, fallback)
    _require(isinstance(body.get("code"), str), fallback)


def _strong_etag(body: bytes) -> str:
    digest = base64.urlsafe_b64encode(hashlib.sha256(body).digest()).rstrip(b"=").decode("ascii")
    return f'"{digest}"'


def _check_no_default_route(proc_net: Path = Path("/proc/net")) -> None:
    try:
        v4_lines = (proc_net / "route").read_text(encoding="ascii").splitlines()
    except (OSError, UnicodeError):
        raise ActorError("unsafe_environment") from None
    _require(bool(v4_lines) and v4_lines[0].startswith("Iface"), "unsafe_environment")
    for line in v4_lines[1:]:
        fields = line.split()
        if not fields:
            continue
        _require(
            len(fields) >= 3 and re.fullmatch(r"[0-9a-fA-F]{8}", fields[1]) is not None,
            "unsafe_environment",
        )
        if fields[1].lower() == "00000000":
            raise ActorError("unsafe_environment")
    try:
        v6_lines = (proc_net / "ipv6_route").read_text(encoding="ascii").splitlines()
    except (OSError, UnicodeError):
        raise ActorError("unsafe_environment") from None
    routes = [fields for line in v6_lines if (fields := line.split())]
    _require(bool(routes), "unsafe_environment")
    for fields in routes:
        _require(
            len(fields) == 10
            and re.fullmatch(r"[0-9a-fA-F]{32}", fields[0]) is not None
            and re.fullmatch(r"[0-9a-fA-F]{2}", fields[1]) is not None
            and re.fullmatch(r"[0-9a-fA-F]{32}", fields[2]) is not None
            and re.fullmatch(r"[0-9a-fA-F]{2}", fields[3]) is not None
            and re.fullmatch(r"[0-9a-fA-F]{32}", fields[4]) is not None
            and all(re.fullmatch(r"[0-9a-fA-F]{8}", field) is not None for field in fields[5:9])
            and bool(fields[9]),
            "unsafe_environment",
        )
        if fields[0].lower() == "0" * 32 and fields[1].lower() == "00":
            _require(
                fields[2].lower() == "0" * 32
                and fields[3].lower() == "00"
                and fields[4].lower() == "0" * 32
                and fields[8].lower() == "00200200"
                and fields[9] == "lo",
                "unsafe_environment",
            )


def _host_addresses(hosts_path: Path, host: str) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    try:
        lines = hosts_path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeError):
        raise ActorError("unsafe_environment") from None
    matches: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    for line in lines:
        fields = line.split("#", 1)[0].split()
        if not fields:
            continue
        _require(len(fields) >= 2 and fields[0].lower() != host.lower(), "unsafe_environment")
        try:
            address = ipaddress.ip_address(fields[0])
        except ValueError:
            raise ActorError("unsafe_environment") from None
        for token in fields[1:]:
            if token.lower() == host.lower():
                matches.append(address)
    return matches


def _preflight(
    proc_net: Path = Path("/proc/net"),
    hosts_path: Path = Path("/etc/hosts"),
    ca_path: Path = Path(CA_FILE),
) -> str:
    _check_no_default_route(proc_net)
    try:
        _require(ca_path.is_file(), "unsafe_environment")
    except OSError:
        raise ActorError("unsafe_environment") from None
    portal = _host_addresses(hosts_path, PORTAL_HOST)
    hs = _host_addresses(hosts_path, HEADSCALE_HOST)
    _require(
        len(portal) == 1
        and len(hs) == 1
        and isinstance(portal[0], ipaddress.IPv4Address)
        and isinstance(hs[0], ipaddress.IPv4Address)
        and portal[0] == hs[0],
        "unsafe_environment",
    )
    underlay = portal[0]
    _require(
        not underlay.is_loopback
        and not underlay.is_unspecified
        and not underlay.is_multicast
        and not underlay.is_link_local
        and underlay not in SUPPORTED_NET_V4,
        "unsafe_environment",
    )
    admin = _host_addresses(hosts_path, ADMIN_HOST)
    if admin:
        _require(
            len(admin) == 1
            and isinstance(admin[0], ipaddress.IPv4Address)
            and admin[0] in MESH_NET_V4
            and admin[0] != underlay,
            "unsafe_environment",
        )
    return str(underlay)


def _probe_admin_underlay(
    underlay: str,
    *,
    host: str = ADMIN_HOST,
    ca_file: Path = Path(CA_FILE),
    timeout: float = 5.0,
) -> int:
    """Prove Caddy denies admin on the non-overlay underlay source."""
    context = ssl.create_default_context(cafile=str(ca_file))
    try:
        with socket.create_connection((underlay, 443), timeout=timeout) as raw, context.wrap_socket(
            raw, server_hostname=host
        ) as tls:
            request = (
                f"GET /api/v1/restore/status HTTP/1.1\r\n"
                f"Host: {host}\r\nConnection: close\r\n\r\n"
            ).encode("ascii")
            tls.sendall(request)
            head = b""
            while b"\r\n" not in head and len(head) < 4096:
                chunk = tls.recv(1024)
                if not chunk:
                    break
                head += chunk
    except (OSError, ssl.SSLError):
        raise ActorError("http_error") from None
    line = head.split(b"\r\n", 1)[0].decode("ascii", "replace")
    fields = line.split()
    _require(len(fields) >= 2 and fields[0].startswith("HTTP/") and fields[1].isdigit(), "http_error")
    return int(fields[1])


def _parse_ip(value: Any, code: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    _require(isinstance(value, str), code)
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        raise ActorError(code) from None
    _require(str(address) == value, code)
    return address


def _validate_ipv4_overlay(value: Any, code: str = "prefix_invalid") -> str:
    address = _parse_ip(value, code)
    _require(isinstance(address, ipaddress.IPv4Address), code)
    _require(address in MESH_NET_V4, code)
    return str(address)


def _validate_ipv6_overlay(value: Any, code: str = "prefix_invalid") -> str:
    address = _parse_ip(value, code)
    _require(isinstance(address, ipaddress.IPv6Address), code)
    _require(address in MESH_NET_V6, code)
    return str(address)


class ProfileStateStore:
    """Atomic persistent simulated client profile state (never stores auth_key)."""

    def __init__(self, root: Path | str = DEFAULT_STATE_ROOT) -> None:
        self.root = Path(root)

    def _device_dir(self, device_id: str) -> Path:
        _require(isinstance(device_id, str) and DEVICE_ID_RE.fullmatch(device_id) is not None, "profile_state_invalid")
        return self.root / device_id

    def _profile_path(self, device_id: str) -> Path:
        return self._device_dir(device_id) / "profile.json"

    def load(self, device_id: str) -> dict[str, Any] | None:
        path = self._profile_path(device_id)
        if not path.exists():
            return None
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError, UnicodeError):
            raise ActorError("profile_state_invalid") from None
        _require(
            isinstance(data, dict)
            and isinstance(data.get("profile"), dict)
            and isinstance(data.get("etag"), str),
            "profile_state_invalid",
        )
        return data

    @staticmethod
    def _atomic_write(path: Path, data: bytes, mode: int = 0o600) -> None:
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            path.parent.chmod(0o700)
        except OSError:
            pass
        fd, temp_name = tempfile.mkstemp(prefix=".profile-", dir=str(path.parent))
        try:
            if hasattr(os, "fchmod"):
                os.fchmod(fd, mode)
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temp_name, path)
            os.chmod(path, mode)
            if os.name != "nt":
                dir_fd = os.open(path.parent, os.O_RDONLY)
                try:
                    os.fsync(dir_fd)
                finally:
                    os.close(dir_fd)
        except ActorError:
            raise
        except Exception:
            try:
                os.unlink(temp_name)
            except OSError:
                pass
            raise ActorError("profile_state_invalid") from None

    def persist(self, profile: dict[str, Any], *, etag: str) -> dict[str, Any]:
        device = profile.get("device")
        _require(isinstance(device, dict) and isinstance(device.get("id"), str), "profile_state_invalid")
        device_id = device["id"]
        state_directory = profile.get("state_directory")
        _require(
            state_directory == f"/var/lib/ownmesh/client/{device_id}",
            "profile_state_invalid",
        )
        _require(isinstance(etag, str) and etag.startswith('"') and etag.endswith('"'), "profile_state_invalid")
        phase = profile.get("phase")
        _require(phase in ("join", "final"), "profile_state_invalid")
        stored = {key: value for key, value in profile.items() if key != "auth_key"}
        existing = self.load(device_id)
        previous_phase: str | None = None
        if existing is not None:
            previous = existing["profile"]
            previous_phase = previous.get("phase")
            _require(
                previous_phase in ("join", "final")
                and previous.get("state_directory") == state_directory
                and previous.get("device") == device,
                "profile_state_invalid",
            )
            _require(previous_phase != "final" or phase == "final", "profile_state_invalid")
        path = self._profile_path(device_id)
        if existing is not None:
            old_bytes = json.dumps(existing, sort_keys=True, separators=(",", ":")).encode("utf-8")
            self._atomic_write(path.parent / "previous.json", old_bytes, 0o600)
        payload = json.dumps(
            {"profile": stored, "etag": etag}, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ).encode("utf-8")
        self._atomic_write(path, payload, 0o600)
        return {"previous_phase": previous_phase, "phase": phase}


def validate_join_profile(
    profile: Any,
    *,
    bundle: dict[str, Any],
    state_directory: str | None = None,
    expect_auth_key: bool,
) -> dict[str, Any]:
    _require(isinstance(profile, dict), "join_profile_invalid")
    keys = set(profile)
    expected = _JOIN_KEYS | ({"auth_key"} if expect_auth_key else set())
    _require(keys == expected, "join_profile_invalid")
    _require(profile.get("phase") == "join", "join_profile_invalid")
    _require(profile.get("profile_version") == 1, "join_profile_invalid")
    _require(profile.get("type") == "ownmesh-profile", "join_profile_invalid")
    device = bundle.get("device")
    _require(isinstance(device, dict) and profile.get("device") == device, "join_profile_invalid")
    device_id = device.get("id")
    _require(isinstance(device_id, str) and DEVICE_ID_RE.fullmatch(device_id) is not None, "join_profile_invalid")
    expected_dir = f"/var/lib/ownmesh/client/{device_id}"
    _require(profile.get("state_directory") == expected_dir, "join_profile_invalid")
    if state_directory is not None:
        _require(state_directory == expected_dir, "join_profile_invalid")
    _require(profile.get("control_url") == bundle.get("headscale_url"), "join_profile_invalid")
    _require(isinstance(bundle.get("headscale_url"), str) and bundle["headscale_url"] == "https://hs.example.test",
             "join_profile_invalid")
    link = profile.get("link_address")
    link_address = _parse_ip(link, "link_only_invalid")
    _require(isinstance(link_address, ipaddress.IPv4Address) and link_address in LINK_NET_V4, "link_only_invalid")
    _require(link_address not in (LINK_NET_V4.network_address, LINK_NET_V4.broadcast_address), "link_only_invalid")
    _require(
        profile.get("inbounds")
        == [
            {
                "type": "tun",
                "tag": "bootstrap-tun",
                "address": [f"{link}/32"],
                "auto_route": False,
                "strict_route": False,
            }
        ],
        "link_only_invalid",
    )
    _require(profile.get("outbounds") == [{"type": "direct", "tag": "direct"}], "link_only_invalid")
    _require(
        profile.get("route") == {"rules": [], "final": "direct", "auto_detect_interface": False},
        "link_only_invalid",
    )
    _require(profile.get("routes") == [], "link_only_invalid")
    _require(profile.get("egress_available") is False and profile.get("egress") is None, "join_profile_invalid")
    _require(profile.get("dns_rules") == [] and profile.get("pins") == [], "link_only_invalid")
    textual = json.dumps(profile, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    for forbidden in (
        "100.64.",
        "fd7a:115c:a1e0",
        "0.0.0.0/0",
        "::/0",
        ADMIN_HOST,
        "internal.example.test",
    ):
        _require(forbidden not in textual, "link_only_invalid")
    if expect_auth_key:
        auth_key = profile.get("auth_key")
        membership_key = bundle.get("membership_key")
        equal = False
        if isinstance(auth_key, str) and isinstance(membership_key, str) and auth_key and membership_key:
            try:
                equal = hmac.compare_digest(auth_key.encode("ascii"), membership_key.encode("ascii"))
            except UnicodeError:
                equal = False
        _require(equal, "auth_key_invalid")
    else:
        _require("auth_key" not in profile, "join_profile_invalid")
    return {"state_directory": expected_dir, "link_address": link}


def _valid_pins(value: Any) -> list[str]:
    _require(isinstance(value, list) and 1 <= len(value) <= 2, "egress_profile_invalid")
    _require(all(isinstance(pin, str) and B64URL43_RE.fullmatch(pin) is not None for pin in value),
             "egress_profile_invalid")
    _require(len(set(value)) == len(value), "egress_profile_invalid")
    return value


def validate_final_profile(
    profile: Any,
    *,
    bundle: dict[str, Any],
    state_directory: str,
    ipv4: str,
    ipv6: str,
    control_address: str,
    egress_available: bool,
) -> dict[str, Any]:
    _require(isinstance(profile, dict) and set(profile) == _FINAL_KEYS, "final_profile_invalid")
    _require(profile.get("phase") == "final", "final_profile_invalid")
    _require(profile.get("profile_version") == 1, "final_profile_invalid")
    _require(profile.get("type") == "ownmesh-profile", "final_profile_invalid")
    _require("auth_key" not in profile, "final_profile_invalid")
    device = bundle.get("device")
    _require(isinstance(device, dict) and profile.get("device") == device, "final_profile_invalid")
    device_id = device.get("id")
    _require(isinstance(device_id, str) and DEVICE_ID_RE.fullmatch(device_id) is not None, "final_profile_invalid")
    expected_dir = f"/var/lib/ownmesh/client/{device_id}"
    _require(state_directory == expected_dir and profile.get("state_directory") == expected_dir,
             "final_profile_invalid")
    _require(profile.get("control_url") == bundle.get("headscale_url"), "final_profile_invalid")

    expected_v4 = _validate_ipv4_overlay(ipv4)
    expected_v6 = _validate_ipv6_overlay(ipv6)
    _require(isinstance(ipv4, str) and ipv4 == expected_v4, "prefix_invalid")
    _require(isinstance(ipv6, str) and ipv6 == expected_v6, "prefix_invalid")
    control = _validate_ipv4_overlay(control_address)
    addresses = profile.get("addresses")
    _require(isinstance(addresses, list) and len(addresses) == 2, "address_pairing_invalid")
    profile_v4 = _parse_ip(addresses[0], "prefix_invalid")
    profile_v6 = _parse_ip(addresses[1], "prefix_invalid")
    _require(
        isinstance(profile_v4, ipaddress.IPv4Address) and profile_v4 in MESH_NET_V4,
        "prefix_invalid",
    )
    _require(
        isinstance(profile_v6, ipaddress.IPv6Address) and profile_v6 in MESH_NET_V6,
        "prefix_invalid",
    )
    _require(
        addresses[0] == expected_v4
        and addresses[1] == expected_v6,
        "address_pairing_invalid",
    )
    _require(control != expected_v4, "address_pairing_invalid")
    _require(
        profile.get("inbounds")
        == [
            {
                "type": "tun",
                "tag": "overlay-tun",
                "address": [f"{expected_v4}/32", f"{expected_v6}/128"],
                "auto_route": True,
                "strict_route": False,
            }
        ],
        "final_profile_invalid",
    )
    _require(
        profile.get("route") == {"rules": [], "final": "direct", "auto_detect_interface": True},
        "final_profile_invalid",
    )
    _require(
        profile.get("dns_rules")
        == [
            {"name": ADMIN_HOST, "address": control},
            {"name": "internal.example.test", "address": control},
        ],
        "final_profile_invalid",
    )
    _require(profile.get("egress_available") is egress_available, "egress_profile_invalid")
    if egress_available is False:
        _require(profile.get("routes") == [MESH_CIDR_V4, MESH_CIDR_V6], "egress_profile_invalid")
        _require(profile.get("outbounds") == [{"type": "direct", "tag": "direct"}], "egress_profile_invalid")
        _require(profile.get("egress") is None and profile.get("pins") == [], "egress_profile_invalid")
    else:
        _require(
            profile.get("routes") == [MESH_CIDR_V4, MESH_CIDR_V6, "0.0.0.0/0", "::/0"],
            "egress_profile_invalid",
        )
        pins = _valid_pins(profile.get("pins"))
        egress = profile.get("egress")
        _require(
            isinstance(egress, dict)
            and set(egress) == {"phase", "type", "server", "port", "available", "pins"}
            and egress.get("phase") in ("active", "degraded")
            and egress.get("available") is True
            and egress.get("pins") == pins,
            "egress_profile_invalid",
        )
        kind = egress.get("type")
        _require(kind in ("hy2", "mesh-socks"), "egress_profile_invalid")
        server = _parse_ip(egress.get("server"), "egress_profile_invalid")
        _require(
            (isinstance(server, ipaddress.IPv4Address) and server in MESH_NET_V4)
            or (isinstance(server, ipaddress.IPv6Address) and server in MESH_NET_V6),
            "prefix_invalid",
        )
        _require(server != ipaddress.ip_address(ipv4) and server != ipaddress.ip_address(ipv6),
                 "egress_profile_invalid")
        port = egress.get("port")
        _require(port == (443 if kind == "hy2" else 21080), "egress_profile_invalid")
        _require(
            profile.get("outbounds")
            == [
                {"type": "direct", "tag": "direct"},
                {
                    "type": kind,
                    "tag": "egress",
                    "server": str(server),
                    "server_port": port,
                    "pin_set": pins,
                },
            ],
            "egress_profile_invalid",
        )
    return {"addresses": [expected_v4, expected_v6], "control_address": control}


class ProfilesActor:
    def __init__(
        self,
        *,
        client: Any,
        admin_client_factory: Any,
        underlay: str,
        locator: str,
        device_id: str,
        state_root: Path | str = DEFAULT_STATE_ROOT,
        underlay_probe: Any = None,
        clock: Any = time.time,
        hosts_path: Path | str = "/etc/hosts",
    ) -> None:
        _require(isinstance(device_id, str) and DEVICE_ID_RE.fullmatch(device_id) is not None, "bad_protocol")
        self.client = client
        self.admin_client_factory = admin_client_factory
        self.underlay = underlay
        self.locator = locator
        self.device_id = device_id
        self.store = ProfileStateStore(state_root)
        self.underlay_probe = underlay_probe or _probe_admin_underlay
        self.clock = clock
        self.hosts_path = Path(hosts_path)
        self.locator_info: Any = None
        self.bundle: dict[str, Any] | None = None
        self.subscription_path: str | None = None
        self.token: str | None = None
        self.state_directory: str | None = None
        self.link_address: str | None = None
        self.etag: str | None = None
        self.expected_ipv4: str | None = None
        self.expected_ipv6: str | None = None
        self.control_address: str | None = None
        self.joined = False
        self.final_applied = False

    def close(self) -> None:
        try:
            self.client.close()
        except Exception:
            pass

    def _request(
        self,
        method: str,
        path: str,
        *,
        headers: dict[str, str] | None = None,
        client: Any = None,
    ) -> Any:
        if not isinstance(path, str) or not path.startswith("/"):
            raise ActorError("bad_protocol")
        try:
            response = (client or self.client).request(method, path, headers=headers)
        except Exception:
            raise ActorError("http_error") from None
        status = int(getattr(response, "status_code", 0))
        if status != 304 and (300 <= status < 400 or getattr(response, "is_redirect", False)):
            raise ActorError("http_redirect")
        try:
            content = response.content
        except Exception:
            raise ActorError("http_error") from None
        _require(isinstance(content, (bytes, bytearray)) and len(content) <= MAX_BODY_BYTES, "http_error")
        return response

    def _well_known(self) -> dict[str, Any]:
        response = self._request("GET", "/api/v1/well-known/mesh")
        _require_status(response, 200, "well_known_invalid")
        _require(_header(response, "Cache-Control") == "public, max-age=300", "well_known_invalid")
        etag = _header(response, "ETag")
        _require(isinstance(etag, str) and etag.startswith('"') and etag.endswith('"') and len(etag) > 2,
                 "well_known_invalid")
        data = _json_body(response, "well_known_invalid")
        _require(
            data.get("origin") == ADMIN_ORIGIN
            and data.get("portal_origin") == PORTAL_ORIGIN
            and data.get("internal_origin") == "https://internal.example.test"
            and data.get("headscale_url") == "https://hs.example.test"
            and data.get("api_base") == f"{ADMIN_ORIGIN}/api/v1"
            and data.get("contract_version") == "1"
            and isinstance(data.get("authority_keys"), list)
            and data.get("endpoints")
            == {"admin": ADMIN_ORIGIN, "portal": PORTAL_ORIGIN, "internal": "https://internal.example.test"},
            "well_known_invalid",
        )
        _require(all(isinstance(key, dict) for key in data["authority_keys"]), "well_known_invalid")
        return data

    def _portal_route_checks(self) -> None:
        for path in ("/", "/api/v1/users", f"/api/v1/bootstrap/{'0' * 31}"):
            response = self._request("GET", path)
            _require_status(response, 404, "portal_route_invalid")

    def _bootstrap_lookup(self) -> dict[str, Any]:
        assert self.locator_info is not None
        path = f"/api/v1/bootstrap/{self.locator_info.bootstrap_id}"
        response = self._request("GET", path)
        _require_status(response, 200, "bootstrap_lookup_invalid")
        _require(_header(response, "Cache-Control") == "no-store", "bootstrap_lookup_invalid")
        for forbidden_header in ("ETag", "Last-Modified", "Set-Cookie", "Access-Control-Allow-Origin"):
            _require(_header(response, forbidden_header) is None, "bootstrap_lookup_invalid")
        content = response.content
        _require(isinstance(content, (bytes, bytearray)) and len(content) <= 8192, "bootstrap_lookup_invalid")
        try:
            bundle = json.loads(content.decode("utf-8"))
        except (UnicodeError, ValueError):
            raise ActorError("bootstrap_lookup_invalid") from None
        _require(isinstance(bundle, dict), "bootstrap_lookup_invalid")
        verdict = verify_bootstrap_bundle(bundle, now=self.clock(), require_unexpired=True)
        _require(verdict.get("valid") is True, "bundle_invalid")
        canonical = verdict.get("canonical_signed_bundle")
        _require(isinstance(canonical, str) and canonical.encode("utf-8") == bytes(content), "bundle_invalid")
        _require(
            verdict.get("locator") == self.locator
            and verdict.get("fingerprint") == self.locator_info.fingerprint,
            "bundle_binding_invalid",
        )
        _require(
            bundle.get("bootstrap_id") == self.locator_info.bootstrap_id
            and bundle.get("portal_origin") == PORTAL_ORIGIN
            and bundle.get("origin") == ADMIN_ORIGIN
            and bundle.get("internal_origin") == "https://internal.example.test"
            and bundle.get("headscale_url") == "https://hs.example.test"
            and bundle.get("purpose") == "enroll"
            and isinstance(bundle.get("device"), dict)
            and bundle["device"].get("id") == self.device_id
            and bundle["device"].get("kind") == "client"
            and isinstance(bundle.get("membership_key"), str)
            and bool(bundle["membership_key"]),
            "bundle_binding_invalid",
        )
        token = bundle.get("token")
        _require(isinstance(token, str) and B64URL43_RE.fullmatch(token) is not None, "bundle_binding_invalid")
        _require(
            bundle.get("subscription_url") == f"{PORTAL_ORIGIN}/sub/{token}",
            "bundle_binding_invalid",
        )
        return bundle

    def _subscription_get(self, headers: dict[str, str] | None = None) -> Any:
        _require(self.subscription_path is not None, "bad_protocol")
        return self._request("GET", self.subscription_path, headers=headers)

    def _validate_join_refresh(self, response: Any) -> tuple[str, dict[str, Any]]:
        _require_status(response, 200, "join_profile_invalid")
        _require(_header(response, "Cache-Control") == "private, no-cache", "join_profile_invalid")
        _require(_header(response, "Referrer-Policy") == "no-referrer", "join_profile_invalid")
        content = bytes(response.content)
        etag = _header(response, "ETag")
        _require(etag == _strong_etag(content), "etag_invalid")
        profile = _json_body(response, "join_profile_invalid")
        metadata = validate_join_profile(
            profile,
            bundle=self._bundle(),
            state_directory=self.state_directory,
            expect_auth_key=False,
        )
        _require(metadata["link_address"] == self.link_address, "join_profile_invalid")
        return etag, profile

    def _bundle(self) -> dict[str, Any]:
        _require(self.bundle is not None, "bad_protocol")
        assert self.bundle is not None
        return self.bundle

    def join(self) -> dict[str, Any]:
        _require(not self.joined, "bad_protocol")
        try:
            self.locator_info = parse_bootstrap_locator(self.locator)
        except Exception:
            raise ActorError("bootstrap_lookup_invalid") from None
        _require(
            self.locator_info.portal_origin == PORTAL_ORIGIN
            and HEX32_RE.fullmatch(self.locator_info.bootstrap_id) is not None
            and HEX64_RE.fullmatch(self.locator_info.fingerprint) is not None,
            "bootstrap_lookup_invalid",
        )
        underlay_status = self.underlay_probe(self.underlay)
        _require(underlay_status == 404, "admin_underlay_exposed")
        well_known = self._well_known()
        _require(well_known["portal_origin"] == self.locator_info.portal_origin, "well_known_invalid")
        self._portal_route_checks()
        bundle = self._bootstrap_lookup()
        self.bundle = bundle
        token = bundle["token"]
        self.token = token
        self.subscription_path = f"/sub/{token}"

        # Caddy/backend must require the one-time header and reject a wrong id
        # without consuming the bundle.
        head = self._request("HEAD", self.subscription_path)
        _require_status(head, 403, "bootstrap_required_missing")
        _require(_header(head, "Cache-Control") == "no-store", "bootstrap_required_missing")
        missing = self._subscription_get()
        _require_status(missing, 403, "bootstrap_required_missing")
        _problem_code(missing, "bootstrap_required_missing")
        wrong = self._subscription_get({"X-OwnMesh-Bootstrap": "0" * 32})
        _require_status(wrong, 403, "bootstrap_invalid_expected")
        _problem_code(wrong, "bootstrap_invalid_expected")

        join_response = self._subscription_get(
            {"X-OwnMesh-Bootstrap": self.locator_info.bootstrap_id}
        )
        _require_status(join_response, 200, "join_profile_invalid")
        _require(_header(join_response, "Cache-Control") == "private, no-cache", "join_profile_invalid")
        _require(_header(join_response, "Referrer-Policy") == "no-referrer", "join_profile_invalid")
        join_content = bytes(join_response.content)
        join_etag = _header(join_response, "ETag")
        _require(join_etag == _strong_etag(join_content), "etag_invalid")
        join_profile = _json_body(join_response, "join_profile_invalid")
        metadata = validate_join_profile(
            join_profile,
            bundle=bundle,
            expect_auth_key=True,
        )
        self.state_directory = metadata["state_directory"]
        self.link_address = metadata["link_address"]
        # Consume/erase the membership key from actor memory after validating
        # it against the one-time join profile response.
        bundle.pop("membership_key", None)

        replay = self._subscription_get(
            {"X-OwnMesh-Bootstrap": self.locator_info.bootstrap_id}
        )
        _require_status(replay, 409, "bootstrap_replay_not_rejected")
        _problem_code(replay, "bootstrap_replay_not_rejected")
        _require(_header(replay, "Cache-Control") == "no-store", "bootstrap_replay_not_rejected")
        erased = self._request("GET", f"/api/v1/bootstrap/{self.locator_info.bootstrap_id}")
        _require_status(erased, 404, "bootstrap_lookup_not_erased")
        _problem_code(erased, "bootstrap_lookup_not_erased")
        _require(_header(erased, "Cache-Control") == "no-store", "bootstrap_lookup_not_erased")

        pending = self._subscription_get()
        refresh_etag, refresh_profile = self._validate_join_refresh(pending)
        stable = self._subscription_get({"If-None-Match": refresh_etag})
        _require_status(stable, 304, "etag_unstable")
        _require(_header(stable, "ETag") == refresh_etag, "etag_unstable")
        _require(_header(stable, "Cache-Control") == "private, no-cache", "etag_unstable")
        _require(_header(stable, "Referrer-Policy") == "no-referrer", "etag_unstable")
        _require(len(bytes(stable.content)) == 0, "etag_unstable")
        self.etag = refresh_etag
        self.store.persist(refresh_profile, etag=refresh_etag)
        self.joined = True
        return {"ok": True, "phase": "join"}

    def final(self, *, ipv4: str, ipv6: str, control_address: str, egress_available: bool) -> dict[str, Any]:
        _require(self.joined and self.etag is not None, "bad_protocol")
        _require(isinstance(egress_available, bool), "bad_protocol")
        expected_v4 = _validate_ipv4_overlay(ipv4)
        expected_v6 = _validate_ipv6_overlay(ipv6)
        control = _validate_ipv4_overlay(control_address)
        if self.expected_ipv4 is None:
            self.expected_ipv4 = expected_v4
            self.expected_ipv6 = expected_v6
        _require(
            self.expected_ipv4 == expected_v4
            and self.expected_ipv6 == expected_v6
            and self.control_address in (None, control),
            "address_pairing_invalid",
        )
        response = self._subscription_get({"If-None-Match": self.etag})
        if response.status_code == 304:
            _require(_header(response, "ETag") == self.etag, "etag_unstable")
            _require(_header(response, "Cache-Control") == "private, no-cache", "etag_unstable")
            _require(_header(response, "Referrer-Policy") == "no-referrer", "etag_unstable")
            _require(len(bytes(response.content)) == 0, "etag_unstable")
            return {"ok": True, "phase": "pending", "egress_available": False}
        _require_status(response, 200, "final_profile_invalid")
        _require(_header(response, "Cache-Control") == "private, no-cache", "final_profile_invalid")
        _require(_header(response, "Referrer-Policy") == "no-referrer", "final_profile_invalid")
        content = bytes(response.content)
        etag = _header(response, "ETag")
        _require(etag == _strong_etag(content), "etag_invalid")
        _require(etag != self.etag, "etag_unstable")
        profile = _json_body(response, "final_profile_invalid")
        if profile.get("phase") == "join":
            metadata = validate_join_profile(
                profile,
                bundle=self._bundle(),
                state_directory=self.state_directory,
                expect_auth_key=False,
            )
            _require(metadata["link_address"] == self.link_address, "join_profile_invalid")
            self.store.persist(profile, etag=etag)
            self.etag = etag
            return {"ok": True, "phase": "join", "egress_available": False}
        _require(profile.get("phase") == "final", "final_profile_invalid")
        assert self.state_directory is not None
        metadata = validate_final_profile(
            profile,
            bundle=self._bundle(),
            state_directory=self.state_directory,
            ipv4=expected_v4,
            ipv6=expected_v6,
            control_address=control,
            egress_available=egress_available,
        )
        self.store.persist(profile, etag=etag)
        self.control_address = metadata["control_address"]
        self.etag = etag
        self.final_applied = True
        return {"ok": True, "phase": "final", "egress_available": egress_available}

    def stable(self) -> dict[str, Any]:
        _require(self.joined and self.etag is not None, "bad_protocol")
        response = self._subscription_get({"If-None-Match": self.etag})
        _require_status(response, 304, "etag_unstable")
        _require(_header(response, "ETag") == self.etag, "etag_unstable")
        _require(_header(response, "Cache-Control") == "private, no-cache", "etag_unstable")
        _require(_header(response, "Referrer-Policy") == "no-referrer", "etag_unstable")
        _require(len(bytes(response.content)) == 0, "etag_unstable")
        return {"ok": True, "status": 304}

    def admin(self, admin_password: str) -> dict[str, Any]:
        _require(self.final_applied and self.control_address is not None, "bad_protocol")
        _require(isinstance(admin_password, str) and bool(admin_password), "bad_protocol")
        # The actor runs inside the client container; the host mapping is
        # updated in-place by the orchestrator after control adoption.
        if self.hosts_path.exists():
            mapped = _host_addresses(self.hosts_path, ADMIN_HOST)
        else:
            mapped = []
        if mapped:
            _require(
                len(mapped) == 1
                and isinstance(mapped[0], ipaddress.IPv4Address)
                and str(mapped[0]) == self.control_address
                and mapped[0] in MESH_NET_V4,
                "admin_not_overlay",
            )
        else:
            raise ActorError("admin_not_overlay")
        admin_client = None
        try:
            # Use the admin client with the one-shot password sent via stdin.
            admin_client = self.admin_client_factory()
            response = admin_client.post(
                "/api/v1/session",
                json={"password": admin_password},
                headers={"Origin": ADMIN_ORIGIN},
            )
            _require_status(response, 200, "auth_failed")
            body = _json_body(response, "auth_failed")
            _require(
                body.get("authenticated") is True
                and body.get("fresh") is True
                and isinstance(body.get("csrf"), str)
                and bool(body["csrf"]),
                "auth_failed",
            )
            session = admin_client.get("/api/v1/session")
            _require_status(session, 200, "auth_failed")
            session_body = _json_body(session, "auth_failed")
            _require(
                session_body.get("authenticated") is True
                and isinstance(session_body.get("device"), dict)
                and session_body["device"].get("id") == self.device_id,
                "auth_failed",
            )
        except ActorError:
            raise
        except Exception:
            raise ActorError("auth_failed") from None
        finally:
            if admin_client is not None:
                try:
                    admin_client.close()
                except Exception:
                    pass
        return {"ok": True, "admin_overlay": True}


def _emit(stream: Any, payload: dict[str, Any]) -> None:
    line = json.dumps(payload, separators=(",", ":"), ensure_ascii=True) + "\n"
    stream.write(line)
    stream.flush()


def _expect_keys(message: Any, keys: set[str]) -> dict[str, Any]:
    _require(isinstance(message, dict), "bad_protocol")
    _require(set(message) == keys, "bad_protocol")
    return message


def _make_client(base_url: str = PORTAL_ORIGIN) -> httpx.Client:
    return httpx.Client(
        base_url=base_url,
        verify=ssl.create_default_context(cafile=CA_FILE),
        timeout=REQUEST_TIMEOUT_S,
        trust_env=False,
        follow_redirects=False,
    )


def serve(
    inp: Any,
    out: Any,
    *,
    client_factory: Any = None,
    admin_client_factory: Any = None,
    preflight: Any = None,
    underlay_probe: Any = None,
    state_root: Path | str = DEFAULT_STATE_ROOT,
    clock: Any = time.time,
    hosts_path: Path | str = "/etc/hosts",
) -> int:
    actor: ProfilesActor | None = None

    def fail(code: str) -> int:
        _emit(out, {"ok": False, "error": code if code in SAFE_ERROR_CODES else "internal_error"})
        return 1

    try:
        while True:
            try:
                raw = inp.readline(MAX_LINE_BYTES + 1)
                if raw == "" or raw == b"":
                    raise ActorError("bad_protocol")
                if isinstance(raw, bytes):
                    try:
                        text = raw.decode("utf-8", "strict")
                    except UnicodeError:
                        raise ActorError("bad_protocol") from None
                else:
                    text = raw
                if len(text) > MAX_LINE_BYTES or not text.endswith("\n"):
                    raise ActorError("bad_protocol")
                message = json.loads(text)
                op = message.get("op") if isinstance(message, dict) else None
                if actor is None:
                    _expect_keys(message, {"op", "locator", "device"})
                    _require(op == "init", "bad_protocol")
                    locator = message.get("locator")
                    device = message.get("device")
                    _require(isinstance(locator, str) and bool(locator), "bad_protocol")
                    _require(isinstance(device, str) and DEVICE_ID_RE.fullmatch(device) is not None, "bad_protocol")
                    underlay = (preflight or _preflight)()
                    _require(isinstance(underlay, str), "unsafe_environment")
                    try:
                        portal_client = (client_factory or _make_client)()
                    except Exception:
                        raise ActorError("http_error") from None
                    actor = ProfilesActor(
                        client=portal_client,
                        admin_client_factory=admin_client_factory or (lambda: _make_client(ADMIN_ORIGIN)),
                        underlay=underlay,
                        locator=locator,
                        device_id=device,
                        state_root=state_root,
                        underlay_probe=underlay_probe,
                        clock=clock,
                        hosts_path=hosts_path,
                    )
                    _emit(out, {"ok": True})
                    continue
                _require(op != "init", "bad_protocol")
                if op == "join":
                    _expect_keys(message, {"op"})
                    result = actor.join()
                elif op == "final":
                    _expect_keys(message, {"op", "ipv4", "ipv6", "control", "egress_available"})
                    result = actor.final(
                        ipv4=message.get("ipv4"),
                        ipv6=message.get("ipv6"),
                        control_address=message.get("control"),
                        egress_available=message.get("egress_available"),
                    )
                elif op == "stable":
                    _expect_keys(message, {"op"})
                    result = actor.stable()
                elif op == "admin":
                    _expect_keys(message, {"op", "admin"})
                    result = actor.admin(message.get("admin"))
                elif op == "finish":
                    _expect_keys(message, {"op"})
                    _emit(out, {"ok": True})
                    return 0
                else:
                    raise ActorError("bad_protocol")
                _emit(out, result)
            except ActorError as exc:
                return fail(exc.code)
            except Exception:
                return fail("internal_error")
    finally:
        if actor is not None:
            actor.close()


def main(argv: list[str] | None = None) -> int:
    del argv
    try:
        sys.stdin.reconfigure(encoding="utf-8", errors="strict")
        sys.stdout.reconfigure(encoding="utf-8", errors="strict")
    except Exception:
        pass
    return serve(sys.stdin, sys.stdout)


if __name__ == "__main__":
    raise SystemExit(main())
