"""Opt-in portal join/final profile acceptance orchestrator for the isolated smoke.

The profile actor runs inside each real isolated TUN client container and is
driven over a fixed JSON-lines stdin/stdout protocol.  Credentials (locator,
admin password) travel only through stdin pipes; the one-time join credential
is verified by the actor against the signed bundle and delivered to the
existing Tailscale ``file:`` entrypoint only through the existing docker-exec
stdin helper.  No secret, raw response, address or etag is printed or placed
in a Docker argument; persisted simulated profile state omits the auth key.
"""

# Ruff broad-catch warnings are intentional: every worker failure is converted
# to a fixed privacy-safe error and cleanup runs in a best-effort finally.
# ruff: noqa: BLE001, S110

from __future__ import annotations

import ipaddress
import json
import os
import queue
import re
import shutil
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

POLL_INTERVAL_S = 0.5
REQUEST_TIMEOUT_S = 45.0
FINAL_DEADLINE_S = 60.0
MAX_REQUEST_LINE = 8192
MAX_WORKER_LINE = 8192
PROFILES_DIR = "smoke-profiles"
ACTOR_REMOTE = "/smoke-profiles/smoke_profiles_actor.py"

MESH_CIDR_V4 = "100.64.0.0/16"
MESH_CIDR_V6 = "fd7a:115c:a1e0::/48"
MESH_NET_V4 = ipaddress.IPv4Network(MESH_CIDR_V4)
MESH_NET_V6 = ipaddress.IPv6Network(MESH_CIDR_V6)
SUPPORTED_NET_V4 = ipaddress.IPv4Network("100.64.0.0/10")
SUPPORTED_NET_V6 = ipaddress.IPv6Network("fd7a:115c:a1e0::/48")
CLIENT_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
DEVICE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")

PROFILE_ERROR_CODES = frozenset(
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

REQUIRED_APP_FILES = (
    "__init__.py",
    "domain/__init__.py",
    "domain/canonical.py",
    "domain/crypto.py",
    "domain/trust.py",
)


class ProfilesSmokeError(RuntimeError):
    """Fixed, privacy-safe failure for the profile smoke."""


def _fail(message: str) -> None:
    raise ProfilesSmokeError(message)


def _public_copy(source: Path, destination: Path) -> None:
    try:
        destination.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
        destination.parent.chmod(0o755)
        shutil.copyfile(source, destination)
        destination.chmod(0o644)
    except OSError:
        _fail("profile actor assets unavailable")


def prepare_actor_assets(
    work: Path | str,
    *,
    actor_source: Path | str | None = None,
    control_app_dir: Path | str | None = None,
) -> Path:
    """Copy only public actor and verification modules into the work tree."""
    work_path = Path(work)
    actor = Path(actor_source) if actor_source is not None else Path(__file__).with_name("smoke_profiles_actor.py")
    app_root = (
        Path(control_app_dir)
        if control_app_dir is not None
        else Path(__file__).resolve().parents[1] / "services" / "control-plane" / "app"
    )
    if not work_path.is_dir():
        _fail("profile work directory unavailable")
    assets = work_path / PROFILES_DIR
    try:
        if assets.exists():
            if assets.is_symlink() or not assets.is_dir():
                _fail("profile actor assets unavailable")
            shutil.rmtree(assets)
        assets.mkdir(mode=0o755)
        assets.chmod(0o755)
    except ProfilesSmokeError:
        raise
    except OSError:
        _fail("profile actor assets unavailable")
    if not actor.is_file():
        _fail("profile actor assets unavailable")
    _public_copy(actor, assets / "smoke_profiles_actor.py")
    app_destination = assets / "app"
    try:
        app_destination.mkdir(parents=True, exist_ok=True, mode=0o755)
    except OSError:
        _fail("profile actor assets unavailable")
    for directory in (app_destination, app_destination / "domain"):
        try:
            directory.mkdir(parents=True, exist_ok=True, mode=0o755)
            directory.chmod(0o755)
        except OSError:
            _fail("profile actor assets unavailable")
    for relative in REQUIRED_APP_FILES:
        source = app_root / relative
        if not source.is_file():
            _fail("profile actor assets unavailable")
        _public_copy(source, app_destination / relative)
    return assets


def client_mount_args(assets: Path | str) -> list[str]:
    return [
        "-v",
        f"{Path(assets)}:/smoke-profiles:ro",
        "-e",
        "PYTHONPATH=/smoke-profiles",
    ]


def profile_worker_command(client_name: str) -> list[str]:
    if not isinstance(client_name, str) or CLIENT_NAME_RE.fullmatch(client_name) is None:
        _fail("profile client name invalid")
    return ["docker", "exec", "-i", client_name, "python", "-Bu", ACTOR_REMOTE]


def _validate_ipv4(value: str) -> ipaddress.IPv4Address:
    if not isinstance(value, str):
        _fail("profile address invalid")
    try:
        address = ipaddress.IPv4Address(value)
    except ValueError:
        _fail("profile address invalid")
    if str(address) != value:
        _fail("profile address invalid")
    return address


def _validate_ipv6(value: str) -> ipaddress.IPv6Address:
    if not isinstance(value, str):
        _fail("profile address invalid")
    try:
        address = ipaddress.IPv6Address(value)
    except ValueError:
        _fail("profile address invalid")
    if str(address) != value:
        _fail("profile address invalid")
    return address


def initial_client_hosts(underlay: str) -> str:
    address = _validate_ipv4(underlay)
    if (
        address.is_loopback
        or address.is_unspecified
        or address.is_multicast
        or address.is_link_local
        or address in SUPPORTED_NET_V4
    ):
        _fail("profile underlay invalid")
    return f"127.0.0.1 localhost\n{underlay} hs.example.test\n{underlay} mesh.example.test\n"


def update_admin_hosts(hosts_path: Path | str, control_ipv4: str) -> None:
    """Update the existing /etc/hosts mount in place with overlay-only admin."""
    path = Path(hosts_path)
    try:
        control = _validate_ipv4(control_ipv4)
    except ProfilesSmokeError:
        _fail("profile admin address invalid")
    if control not in MESH_NET_V4:
        _fail("profile admin address invalid")
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        _fail("profile hosts update failed")
    kept: list[str] = []
    for line in lines:
        stripped = line.split("#", 1)[0].split()
        if any(token.lower() in ("admin.example.test", "internal.example.test") for token in stripped[1:]):
            continue
        if line.strip():
            kept.append(line)
    kept.append(f"{control_ipv4} admin.example.test")
    kept.append(f"{control_ipv4} internal.example.test")
    try:
        with path.open("w", encoding="utf-8", newline="\n") as handle:
            handle.write("\n".join(kept) + "\n")
            handle.flush()
            os.fsync(handle.fileno())
        path.chmod(0o644)
    except OSError:
        _fail("profile hosts update failed")


class ProfileWorker:
    """Bounded JSON-lines subprocess for one in-namespace profile actor."""

    def __init__(
        self,
        *,
        role: str,
        command: list[str],
        popen_factory: Any = None,
        request_timeout: float = REQUEST_TIMEOUT_S,
    ) -> None:
        self.role = role
        self.command = command
        self._popen_factory = popen_factory
        self.request_timeout = request_timeout
        self._proc: Any = None
        self._queue: queue.Queue[Any] = queue.Queue()
        self._reader: threading.Thread | None = None

    def start(self) -> None:
        factory = self._popen_factory or subprocess.Popen
        try:
            self._proc = factory(
                self.command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
            )
        except Exception:
            _fail("profile worker start failed")
        if self._proc is None or self._proc.stdin is None or self._proc.stdout is None:
            self.abort()
            _fail("profile worker start failed")
        try:
            self._reader = threading.Thread(
                target=self._read_stdout,
                args=(self._proc.stdout,),
                name=f"profile-{self.role}",
                daemon=True,
            )
            self._reader.start()
        except Exception:
            self.abort()
            _fail("profile worker start failed")

    def _read_stdout(self, stream: Any) -> None:
        try:
            while True:
                try:
                    line = stream.readline(MAX_WORKER_LINE + 1)
                except Exception:
                    self._queue.put("protocol")
                    return
                if not line:
                    self._queue.put(None)
                    return
                if len(line) > MAX_WORKER_LINE or not line.endswith(b"\n"):
                    self._queue.put("protocol")
                    return
                self._queue.put(line)
        except Exception:
            self._queue.put(None)

    def request(self, message: dict[str, Any], timeout: float | None = None) -> dict[str, Any]:
        if self._proc is None or self._proc.stdin is None:
            _fail("profile worker unavailable")
        limit = self.request_timeout if timeout is None else timeout
        try:
            line = json.dumps(message, separators=(",", ":"), ensure_ascii=True).encode("ascii") + b"\n"
        except Exception:
            _fail("profile request failed")
        if len(line) > MAX_REQUEST_LINE:
            _fail("profile request too large")
        try:
            self._proc.stdin.write(line)
            self._proc.stdin.flush()
        except Exception:
            _fail("profile worker write failed")
        try:
            response = self._queue.get(timeout=limit)
        except queue.Empty:
            _fail("profile worker timeout")
        if response is None:
            _fail("profile worker exited")
        if response == "protocol":
            _fail("profile worker protocol error")
        try:
            value = json.loads(response.decode("utf-8"))
        except Exception:
            _fail("profile worker protocol error")
        if not isinstance(value, dict):
            _fail("profile worker protocol error")
        return value

    def close_after_finish(self, timeout: float | None = None) -> None:
        proc = self._proc
        if proc is None:
            _fail("profile worker unavailable")
        limit = self.request_timeout if timeout is None else timeout
        try:
            if proc.stdin is not None:
                proc.stdin.close()
        except Exception:
            pass
        try:
            code = proc.wait(timeout=limit)
        except subprocess.TimeoutExpired:
            self.abort()
            _fail("profile worker exit timeout")
        except Exception:
            self.abort()
            _fail("profile worker exit failed")
        if self._reader is not None:
            self._reader.join(timeout=2.0)
        try:
            if proc.stdout is not None:
                proc.stdout.close()
        except Exception:
            pass
        if code != 0:
            _fail("profile worker exited with error")
        self._proc = None

    def abort(self) -> None:
        proc = self._proc
        self._proc = None
        if proc is not None:
            try:
                if proc.stdin is not None:
                    proc.stdin.close()
            except Exception:
                pass
            try:
                if proc.poll() is None:
                    proc.kill()
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
            try:
                proc.wait(timeout=2.0)
            except Exception:
                try:
                    proc.kill()
                    proc.wait(timeout=1.0)
                except Exception:
                    pass
            try:
                if proc.stdout is not None:
                    proc.stdout.close()
            except Exception:
                pass
        reader = self._reader
        if reader is not None and reader is not threading.current_thread():
            reader.join(timeout=1.0)


class ProfileSession:
    def __init__(self, *, role: str, worker: ProfileWorker) -> None:
        self.role = role
        self.worker = worker
        self._finished = False

    @staticmethod
    def _error(response: dict[str, Any]) -> None:
        if response.get("ok") is False:
            code = response.get("error")
            if (
                set(response) == {"ok", "error"}
                and isinstance(code, str)
                and code in PROFILE_ERROR_CODES
            ):
                raise ProfilesSmokeError(f"profile {code}")
            _fail("profile protocol error")
        if response.get("ok") is not True:
            _fail("profile protocol error")

    def init(self, *, locator: str, device_id: str) -> None:
        response = self.worker.request({"op": "init", "locator": locator, "device": device_id})
        self._error(response)
        if set(response) != {"ok"}:
            _fail("profile protocol error")

    def join(self) -> None:
        response = self.worker.request({"op": "join"})
        self._error(response)
        if set(response) != {"ok", "phase"} or response.get("phase") != "join":
            _fail("profile protocol error")

    def final(
        self,
        *,
        ipv4: str,
        ipv6: str,
        control_address: str,
        egress_available: bool,
    ) -> dict[str, Any]:
        response = self.worker.request(
            {
                "op": "final",
                "ipv4": ipv4,
                "ipv6": ipv6,
                "control": control_address,
                "egress_available": egress_available,
            }
        )
        self._error(response)
        if (
            set(response) != {"ok", "phase", "egress_available"}
            or response.get("phase") not in ("join", "final", "pending")
            or not isinstance(response.get("egress_available"), bool)
        ):
            _fail("profile protocol error")
        return response

    def stable(self) -> None:
        response = self.worker.request({"op": "stable"})
        self._error(response)
        if set(response) != {"ok", "status"} or response.get("status") != 304:
            _fail("profile protocol error")

    def admin(self, admin_password: str) -> None:
        response = self.worker.request({"op": "admin", "admin": admin_password})
        self._error(response)
        if set(response) != {"ok", "admin_overlay"} or response.get("admin_overlay") is not True:
            _fail("profile protocol error")

    def finish(self) -> None:
        if self._finished:
            return
        response = self.worker.request({"op": "finish"})
        self._error(response)
        if set(response) != {"ok"}:
            _fail("profile protocol error")
        self.worker.close_after_finish()
        self._finished = True

    def close_quietly(self) -> None:
        if self._finished:
            return
        try:
            response = self.worker.request({"op": "finish"}, timeout=2.0)
            if response.get("ok") is True and set(response) == {"ok"}:
                self.worker.close_after_finish(timeout=2.0)
        except Exception:
            pass
        if not self._finished:
            self.worker.abort()
        self._finished = True

    def abort(self) -> None:
        self.worker.abort()
        self._finished = True


class ProfilesRuntime:
    def __init__(
        self,
        *,
        work: Path | str,
        actor_source: Path | str | None = None,
        control_app_dir: Path | str | None = None,
        popen_factory: Any = None,
        clock: Any = time.monotonic,
        sleep: Any = time.sleep,
        request_timeout: float = REQUEST_TIMEOUT_S,
        poll_interval_s: float = POLL_INTERVAL_S,
    ) -> None:
        self.work = Path(work)
        self.assets = prepare_actor_assets(
            self.work, actor_source=actor_source, control_app_dir=control_app_dir
        )
        self._popen_factory = popen_factory
        self.clock = clock
        self.sleep = sleep
        self.request_timeout = request_timeout
        self.poll_interval_s = poll_interval_s
        self._sessions: list[ProfileSession] = []
        self._closed = False

    def mount_args(self) -> list[str]:
        return client_mount_args(self.assets)

    def start(self, *, client_name: str, device_id: str, locator: str, role: str) -> ProfileSession:
        if self._closed:
            _fail("profile runtime closed")
        if not isinstance(device_id, str) or DEVICE_ID_RE.fullmatch(device_id) is None:
            _fail("profile device invalid")
        if not isinstance(locator, str) or not locator:
            _fail("profile locator invalid")
        worker = ProfileWorker(
            role=role,
            command=profile_worker_command(client_name),
            popen_factory=self._popen_factory,
            request_timeout=self.request_timeout,
        )
        worker.start()
        session = ProfileSession(role=role, worker=worker)
        try:
            session.init(locator=locator, device_id=device_id)
        except Exception:
            session.abort()
            raise
        self._sessions.append(session)
        return session

    def finalize_until(
        self,
        session: ProfileSession,
        *,
        ipv4: str,
        ipv6: str,
        control_address: str,
        egress_available: bool,
        deadline: float,
        timeout_message: str = "profile final deadline exceeded",
    ) -> None:
        poll_final_profile(
            session,
            ipv4=ipv4,
            ipv6=ipv6,
            control_address=control_address,
            egress_available=egress_available,
            deadline=deadline,
            clock=self.clock,
            sleep=self.sleep,
            interval=self.poll_interval_s,
            timeout_message=timeout_message,
        )

    def close(self) -> None:
        if self._closed:
            return
        for session in reversed(self._sessions):
            session.close_quietly()
        self._closed = True
        try:
            if self.assets.is_dir() and not self.assets.is_symlink():
                shutil.rmtree(self.assets)
        except OSError:
            pass


def poll_final_profile(
    session: ProfileSession,
    *,
    ipv4: str,
    ipv6: str,
    control_address: str,
    egress_available: bool,
    deadline: float,
    clock: Any,
    sleep: Any,
    interval: float = POLL_INTERVAL_S,
    timeout_message: str = "profile final deadline exceeded",
) -> None:
    if not isinstance(egress_available, bool):
        _fail("profile protocol error")
    while True:
        result = session.final(
            ipv4=ipv4,
            ipv6=ipv6,
            control_address=control_address,
            egress_available=egress_available,
        )
        if result["phase"] == "final" and result["egress_available"] is egress_available:
            if clock() > deadline:
                _fail(timeout_message)
            return
        now = clock()
        if now >= deadline:
            _fail(timeout_message)
        sleep(min(max(interval, 0.05), deadline - now))


def _api_json(raw: Any, message: str) -> dict[str, Any]:
    if isinstance(raw, bytes):
        try:
            text = raw.decode("utf-8")
        except UnicodeError:
            _fail(message)
    elif isinstance(raw, str):
        text = raw
    else:
        _fail(message)
    try:
        data = json.loads(text)
    except ValueError:
        _fail(message)
    if not isinstance(data, dict):
        _fail(message)
    return data


def create_profile_device(api: Any, index: int) -> dict[str, str]:
    if isinstance(index, bool) or not isinstance(index, int) or not 0 <= index <= 999:
        _fail("profile device invalid")
    source = f"""from app.runtime import Runtime
from app.services import devices
from app.services.store import now_s
import json
rt = Runtime.open(cfg)
with rt.db.write() as conn:
    created = devices.create_device(rt, conn, dict(name='smoke-{index}',kind='client'), now_s(), 'smoke')
    device = devices.get_device_row(conn, created['id'])
async with devices.prepare_action(rt, device, 'enroll', now_s()) as prep:
    with rt.db.write() as conn:
        out = devices.action_enroll(rt, conn, device, {{}}, now_s(), 'smoke', **prep)
        print(json.dumps(dict(device=created['id'], locator=out['locator'], key=out['bundle']['membership_key'], user=prep['preauth']['user'], preauth_id=prep['preauth']['id'])))
rt.close()"""
    try:
        raw = api(source)
    except Exception:
        _fail("profile control setup failed")
    data = _api_json(raw, "profile control setup failed")
    if (
        set(data) != {"device", "locator", "key", "user", "preauth_id"}
        or not isinstance(data.get("device"), str)
        or DEVICE_ID_RE.fullmatch(data["device"]) is None
        or not isinstance(data.get("locator"), str)
        or not data["locator"].startswith("ownmesh://join/v1?")
        or not isinstance(data.get("key"), str)
        or not data["key"]
        or not isinstance(data.get("user"), str)
        or not data["user"]
        or not isinstance(data.get("preauth_id"), str)
        or not data["preauth_id"]
    ):
        _fail("profile control setup failed")
    return {key: data[key] for key in ("device", "locator", "key", "user", "preauth_id")}


def recheck_profile_device(api: Any, device_id: str) -> dict[str, Any]:
    if not isinstance(device_id, str) or DEVICE_ID_RE.fullmatch(device_id) is None:
        _fail("profile device invalid")
    source = f"""from app.runtime import Runtime
from app.services import devices
from app.services.store import now_s
import json
rt = Runtime.open(cfg)
with rt.db.read() as conn:
    device = devices.get_device_row(conn, '{device_id}')
async with devices.prepare_action(rt, device, 'recheck', now_s()) as prep:
    with rt.db.write() as conn:
        out = devices.action_recheck(rt, conn, device, {{}}, now_s(), 'smoke', **prep)
        print(json.dumps(dict(device=out['device'])))
rt.close()"""
    try:
        raw = api(source)
    except Exception:
        _fail("profile adoption failed")
    data = _api_json(raw, "profile adoption failed")
    device = data.get("device")
    if not isinstance(device, dict) or device.get("status") != "active":
        _fail("profile adoption failed")
    return device


def query_profile_node(api: Any, device_id: str) -> dict[str, Any]:
    if not isinstance(device_id, str) or DEVICE_ID_RE.fullmatch(device_id) is None:
        _fail("profile device invalid")
    source = f"""import json
print(json.dumps(await client.node_for_device('{device_id}')))"""
    try:
        raw = api(source)
    except Exception:
        _fail("profile headscale node failed")
    data = _api_json(raw, "profile headscale node failed")
    if (
        not isinstance(data.get("id"), str)
        or not data["id"]
        or not isinstance(data.get("addresses"), list)
        or not all(isinstance(item, str) for item in data["addresses"])
    ):
        _fail("profile headscale node failed")
    return data


def validate_overlay_pair(
    ipv4: str,
    ipv6: str,
    *,
    node_addresses: list[str] | None = None,
    adopted: dict[str, Any] | None = None,
) -> tuple[str, str]:
    address4 = _validate_ipv4(ipv4)
    address6 = _validate_ipv6(ipv6)
    if address4 not in MESH_NET_V4 or address6 not in MESH_NET_V6:
        _fail("profile address pairing invalid")
    if node_addresses is not None and (len(node_addresses) != 2 or set(node_addresses) != {ipv4, ipv6}):
        _fail("profile address pairing invalid")
    if adopted is not None and (adopted.get("ipv4") != ipv4 or adopted.get("ipv6") != ipv6):
        _fail("profile address pairing invalid")
    return ipv4, ipv6


def require_same_single_node(before: dict[str, Any], after: dict[str, Any]) -> None:
    if (
        not isinstance(before, dict)
        or not isinstance(after, dict)
        or before.get("id") != after.get("id")
        or set(before.get("addresses") or []) != set(after.get("addresses") or [])
    ):
        _fail("profile node identity changed")


def verify_bad_prefix_rejected(api: Any, device_id: str) -> None:
    if not isinstance(device_id, str) or DEVICE_ID_RE.fullmatch(device_id) is None:
        _fail("profile device invalid")
    source = f"""from app.runtime import Runtime
from app.services import devices
import json
rt = Runtime.open(cfg)
with rt.db.read() as conn:
    device = devices.get_device_row(conn, '{device_id}')
    checks = []
    if device.get('ipv4') and device.get('ipv6'):
        for addresses in (['100.128.0.1', device['ipv6']], [device['ipv4'], 'fd00:64::1']):
            node = {{'id': 'synthetic', 'addresses': addresses, 'user': device.get('headscale_user'), 'preauth_id': None}}
            ok, _v4, _v6, reason = devices.validate_node_addresses(rt, conn, device, node)
            checks.append(ok is False and reason == 'outside_prefix')
    print(json.dumps({{'rejected': bool(checks) and all(checks)}}))
rt.close()"""
    try:
        raw = api(source)
    except Exception:
        _fail("profile prefix rejection failed")
    data = _api_json(raw, "profile prefix rejection failed")
    if set(data) != {"rejected"} or data.get("rejected") is not True:
        _fail("profile prefix rejection failed")
