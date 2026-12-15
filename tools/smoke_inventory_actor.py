"""Isolated-container HTTP actor for the two-TUN signed-inventory smoke test.

This process is only an HTTP client over the fixed internal admin origin.  It
never starts networks, devices, listeners, commands, or temporary files.  It
exposes a synchronous JSON-lines stdin/stdout protocol; failures emit one
fixed, privacy-safe error code and exit.
"""

# ruff: noqa: BLE001, S110

from __future__ import annotations

import base64
import ipaddress
import json
import os
import re
import secrets
import ssl
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

if os.path.isdir("/app/app") and "/app" not in sys.path:
    sys.path.insert(0, "/app")

import httpx
from app.domain.trust import verify_bootstrap_bundle, verify_inventory

ADMIN_ORIGIN = "https://admin.example.test"
CA_FILE = "/ca.crt"
SESSION_COOKIE = "mesh_admin_session"
ROLE_NAMES = {"a": "smoke-0", "b": "smoke-2"}
TARGET_NAME = "smoke-2"
DEVICE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
CERT_ID_RE = re.compile(r"^[0-9a-f]{32}$")
MAX_LINE_BYTES = 65536
PHASE_ORDER = {"stable": 0, "grant": 1, "revoke": 2}
GRANT_DENY = {"remote": "deny", "files": "deny", "clipboard": False}
GRANT_VIEW = {"remote": "view", "files": "read", "clipboard": False}
SAFE_ERROR_CODES = {
    "bad_protocol",
    "unsafe_environment",
    "auth_failed",
    "init_failed",
    "http_error",
    "http_redirect",
    "http_4xx",
    "http_5xx",
    "session_changed",
    "step_up_failed",
    "trust_error",
    "etag_mismatch",
    "inventory_mismatch",
    "inventory_expired",
    "setup_failed",
    "grant_failed",
    "revoke_failed",
    "action_failed",
    "internal_error",
}


class ActorError(Exception):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def _require(condition: Any, code: str) -> None:
    if not condition:
        raise ActorError(code)


def _now() -> int:
    return int(time.time())


def _make_client() -> httpx.Client:
    return httpx.Client(
        base_url=ADMIN_ORIGIN,
        verify=ssl.create_default_context(cafile=CA_FILE),
        timeout=8,
        trust_env=False,
        follow_redirects=False,
    )


def _check_no_default_route(proc_net: Path) -> None:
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


def _preflight(
    proc_net: Path = Path("/proc/net"),
    hosts_path: Path = Path("/etc/hosts"),
    ca_path: Path = Path(CA_FILE),
) -> None:
    _check_no_default_route(proc_net)
    try:
        _require(ca_path.is_file(), "unsafe_environment")
        hosts_lines = hosts_path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeError):
        raise ActorError("unsafe_environment") from None
    matches: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    for line in hosts_lines:
        fields = line.split("#", 1)[0].split()
        if not any(token.lower() == "admin.example.test" for token in fields):
            continue
        _require(len(fields) >= 2 and fields[0].lower() != "admin.example.test", "unsafe_environment")
        try:
            address = ipaddress.ip_address(fields[0])
        except ValueError:
            raise ActorError("unsafe_environment") from None
        for token in fields[1:]:
            if token.lower() == "admin.example.test":
                matches.append(address)
    _require(len(matches) == 1, "unsafe_environment")
    _require(
        isinstance(matches[0], ipaddress.IPv4Address)
        and matches[0] in ipaddress.IPv4Network("100.64.0.0/10"),
        "unsafe_environment",
    )


def _synthetic_fingerprint() -> str:
    return "SHA256:" + base64.b64encode(secrets.token_bytes(32)).decode("ascii")


def _header(response: Any, name: str) -> str | None:
    headers = getattr(response, "headers", None)
    if headers is None:
        raise ActorError("http_error")
    value = headers.get(name)
    return value if value is None else str(value)


def _response_json(response: Any, code: str = "http_error") -> dict[str, Any]:
    try:
        data = response.json()
    except Exception:
        raise ActorError(code) from None
    _require(isinstance(data, dict), code)
    return data


def _cookie_value(client: Any) -> str:
    try:
        value = client.cookies.get(SESSION_COOKIE)
    except Exception:
        raise ActorError("session_changed") from None
    _require(isinstance(value, str) and bool(value), "session_changed")
    return value


def _iso_to_epoch(value: Any) -> int:
    _require(isinstance(value, str), "trust_error")
    try:
        parsed = datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
    except ValueError:
        raise ActorError("trust_error") from None
    return int(parsed.timestamp())


def _status_error(response: Any, fallback: str) -> str:
    status = response.status_code
    if 300 <= status < 400:
        return "http_redirect"
    if 500 <= status < 600:
        return "http_5xx"
    if 400 <= status < 500:
        return fallback
    return "http_error"


def _require_status(response: Any, expected: int, fallback: str) -> None:
    if response.status_code != expected:
        raise ActorError(_status_error(response, fallback))


def _expect_keys(message: Any, keys: set[str]) -> dict[str, Any]:
    _require(isinstance(message, dict), "bad_protocol")
    _require(set(message) == keys, "bad_protocol")
    return message


class InventoryActor:
    def __init__(
        self,
        *,
        client: Any,
        role: str,
        expected_name: str,
        device_id: str,
        target_id: str,
        admin_password: str,
    ) -> None:
        self.client = client
        self.role = role
        self.expected_name = expected_name
        self.device_id = device_id
        self.target_id = target_id
        self.admin_password = admin_password
        self.csrf = ""
        self.session_id = ""
        self.cookie = ""
        self.trust_state: dict[str, Any] = {}
        self.etag: str | None = None
        self.revision: int | None = None
        self.sequence: int | None = None
        self.expires_at: int | None = None
        self.phase_revision: dict[str, int] = {}
        self.last_phase: str | None = None
        self.max_revision: int = -1
        self.setup_done = False
        self.grant_done = False
        self.revoke_done = False
        self.finished = False

    # -- HTTP / session helpers -------------------------------------------------
    def _request(
        self,
        method: str,
        path: str,
        *,
        headers: dict[str, str] | None = None,
        body: dict[str, Any] | None = None,
    ) -> Any:
        kwargs: dict[str, Any] = {}
        if headers is not None:
            kwargs["headers"] = headers
        if body is not None:
            kwargs["json"] = body
        try:
            response = self.client.request(method, path, **kwargs)
        except Exception:
            raise ActorError("http_error") from None
        _require(response is not None and isinstance(getattr(response, "status_code", None), int), "http_error")
        return response

    def _write_headers(self, extra: dict[str, str] | None = None) -> dict[str, str]:
        headers = {
            "Origin": ADMIN_ORIGIN,
            "X-CSRF-Token": self.csrf,
            "Content-Type": "application/json",
        }
        if extra:
            headers.update(extra)
        return headers

    def _no_set_cookie(self, response: Any) -> None:
        _require(_header(response, "set-cookie") is None, "session_changed")
        _require(_cookie_value(self.client) == self.cookie, "session_changed")

    def _assert_session(
        self, *, expected_fresh: bool | None = None, bind_initial: bool = False
    ) -> dict[str, Any]:
        response = self._request("GET", "/api/v1/session")
        _require_status(response, 200, "session_changed")
        _require(_header(response, "set-cookie") is None, "session_changed")
        body = _response_json(response, "session_changed")
        _require(body.get("authenticated") is True, "session_changed")
        session = body.get("session")
        _require(isinstance(session, dict), "session_changed")
        if bind_initial:
            _require(isinstance(session.get("id"), str) and bool(session["id"]), "session_changed")
            self.session_id = session["id"]
        else:
            _require(session.get("id") == self.session_id, "session_changed")
        device = body.get("device")
        _require(
            isinstance(device, dict)
            and device.get("id") == self.device_id
            and device.get("name") == self.expected_name,
            "session_changed",
        )
        _require(body.get("csrf") == self.csrf, "session_changed")
        _require(_cookie_value(self.client) == self.cookie, "session_changed")
        if expected_fresh is not None:
            _require(body.get("fresh") is expected_fresh, "step_up_failed")
        return body

    def _login(self) -> None:
        response = self._request("POST", "/api/v1/session", body={"password": self.admin_password})
        _require_status(response, 200, "auth_failed")
        body = _response_json(response, "auth_failed")
        _require(body.get("authenticated") is True and body.get("fresh") is True, "auth_failed")
        device = body.get("device")
        _require(
            isinstance(device, dict)
            and device.get("id") == self.device_id
            and device.get("name") == self.expected_name
            and device.get("kind") == "client",
            "auth_failed",
        )
        csrf = body.get("csrf")
        _require(isinstance(csrf, str) and bool(csrf), "auth_failed")
        self.csrf = csrf
        self.cookie = _cookie_value(self.client)
        self._assert_session(expected_fresh=True, bind_initial=True)

    def _step_up(self) -> None:
        response = self._request(
            "POST",
            "/api/v1/session/step-up",
            headers=self._write_headers(),
            body={"password": self.admin_password},
        )
        _require_status(response, 200, "step_up_failed")
        _require(_header(response, "set-cookie") is None, "session_changed")
        _require(_cookie_value(self.client) == self.cookie, "session_changed")
        body = _response_json(response, "step_up_failed")
        _require(body.get("fresh") is True, "step_up_failed")

    def _action(
        self, action: str, payload: dict[str, Any] | None = None, *, error_code: str = "init_failed"
    ) -> dict[str, Any]:
        body = {"action": action}
        if payload:
            body.update(payload)
        response = self._request(
            "POST",
            f"/api/v1/devices/{self.device_id}/actions",
            headers=self._write_headers({"Idempotency-Key": secrets.token_hex(16)}),
            body=body,
        )
        _require_status(response, 200, error_code)
        _require(_header(response, "set-cookie") is None, "session_changed")
        _require(_cookie_value(self.client) == self.cookie, "session_changed")
        return _response_json(response, error_code)

    def initialize(self) -> None:
        self._login()
        self._step_up()
        result = self._action("rotate-token")
        bundle = result.get("bundle")
        _require(isinstance(bundle, dict), "trust_error")
        _require(bundle.get("purpose") == "reauth", "trust_error")
        device = bundle.get("device")
        _require(
            isinstance(device, dict)
            and device.get("id") == self.device_id
            and device.get("name") == self.expected_name
            and device.get("kind") == "client",
            "trust_error",
        )
        try:
            verdict = verify_bootstrap_bundle(bundle, now=_now(), require_unexpired=True)
        except Exception:
            raise ActorError("trust_error") from None
        _require(isinstance(verdict, dict) and verdict.get("valid") is True, "trust_error")
        keys = []
        authority_keys = bundle.get("authority_keys")
        _require(isinstance(authority_keys, list), "trust_error")
        for key in authority_keys:
            if isinstance(key, dict) and key.get("status") in ("active", "retiring", "next"):
                keys.append(dict(key))
        _require(any(key.get("status") in ("active", "retiring") for key in keys), "trust_error")
        self.trust_state = {
            "content_digest": None,
            "highest_revision": 0,
            "highest_sequence": 0,
            "keys": keys,
        }
        self._assert_session(expected_fresh=True)

    # -- protocol operations ----------------------------------------------------
    def setup(self) -> dict[str, Any]:
        _require(self.role == "b" and not self.setup_done, "bad_protocol")
        self._step_up()
        fingerprint = _synthetic_fingerprint()
        result = self._action(
            "enroll-target",
            {"transport": "exchange", "ssh_host_fingerprint": fingerprint},
            error_code="setup_failed",
        )
        _require(result.get("ok") is True, "setup_failed")
        target = result.get("target")
        certificate = result.get("certificate")
        _require(isinstance(target, dict) and target.get("device_id") == self.device_id, "setup_failed")
        _require(
            target.get("transport") == "exchange"
            and target.get("ssh_host_fingerprint") == fingerprint,
            "setup_failed",
        )
        _require(
            isinstance(certificate, dict)
            and certificate.get("target_id") == self.device_id
            and type(certificate.get("revision")) is int
            and certificate.get("revision") >= 1
            and isinstance(certificate.get("document"), dict)
            and certificate["document"].get("target_id") == self.device_id,
            "setup_failed",
        )
        self._assert_session(expected_fresh=True)
        self.setup_done = True
        return {"ok": True}

    def _validate_payload(
        self, payload: dict[str, Any], verdict: dict[str, Any], phase: str
    ) -> None:
        targets = payload.get("targets")
        revoked = payload.get("revoked_targets")
        _require(isinstance(targets, list) and isinstance(revoked, list), "inventory_mismatch")
        if self.role == "b":
            _require(targets == [] and revoked == [], "inventory_mismatch")
            _require(verdict.get("certificate_verified") is None, "inventory_mismatch")
            return
        _require(len(targets) == 1 and revoked == [], "inventory_mismatch")
        entry = targets[0]
        _require(isinstance(entry, dict), "inventory_mismatch")
        _require(
            entry.get("target_id") == self.target_id and entry.get("name") == TARGET_NAME,
            "inventory_mismatch",
        )
        expected_grant = GRANT_VIEW if phase == "grant" else GRANT_DENY
        _require(entry.get("grant") == expected_grant, "inventory_mismatch")
        certificate = entry.get("certificate")
        _require(isinstance(certificate, dict), "inventory_mismatch")
        document = certificate.get("document")
        _require(isinstance(document, dict), "inventory_mismatch")
        _require(
            document.get("v") == 1
            and document.get("target_id") == self.target_id
            and document.get("addresses") == entry.get("addresses")
            and document.get("transport") == entry.get("transport")
            and document.get("ssh_host_fingerprint") == entry.get("ssh_host_fingerprint"),
            "inventory_mismatch",
        )
        cert_revision = document.get("revision")
        cert_id = document.get("certificate_id")
        _require(type(cert_revision) is int and cert_revision >= 1, "inventory_mismatch")
        _require(isinstance(cert_id, str) and CERT_ID_RE.fullmatch(cert_id), "inventory_mismatch")
        verified = verdict.get("certificate_verified")
        _require(
            isinstance(verified, dict)
            and verified.get("target_id") == self.target_id
            and verified.get("revision") == cert_revision,
            "inventory_mismatch",
        )

    def poll(self, phase: str) -> dict[str, Any]:
        _require(phase in PHASE_ORDER, "bad_protocol")
        _require(not self.finished, "bad_protocol")
        headers: dict[str, str] | None = None
        if self.etag is not None:
            headers = {"If-None-Match": self.etag}
        response = self._request("GET", "/api/v1/inventory", headers=headers)
        _require(_header(response, "set-cookie") is None, "session_changed")
        _require(_cookie_value(self.client) == self.cookie, "session_changed")
        status = response.status_code
        if status not in (200, 304):
            if 400 <= status < 500:
                raise ActorError("http_4xx")
            raise ActorError(_status_error(response, "http_error"))
        _require(_header(response, "cache-control") == "private, no-cache", "inventory_mismatch")

        if status == 304:
            _require(
                self.etag is not None and self.revision is not None and self.sequence is not None,
                "inventory_mismatch",
            )
            _require(self.last_phase == phase, "inventory_mismatch")
            _require(response.content == b"", "inventory_mismatch")
            _require(_header(response, "etag") == self.etag, "etag_mismatch")
            _require(
                self.expires_at is not None and _now() < self.expires_at,
                "inventory_expired",
            )
            return {
                "ok": True,
                "status": 304,
                "revision": self.revision,
                "sequence": self.sequence,
            }

        etag = _header(response, "etag")
        envelope = _response_json(response, "http_error")
        _require(set(envelope) == {"payload", "signatures"}, "trust_error")
        try:
            verdict = verify_inventory(
                envelope,
                self.trust_state,
                subject_device_id=self.device_id,
                now=_now(),
            )
        except Exception:
            raise ActorError("trust_error") from None
        _require(
            isinstance(verdict, dict)
            and verdict.get("accepted") is True
            and verdict.get("subject_device_id") == self.device_id,
            "trust_error",
        )
        payload = envelope.get("payload")
        _require(isinstance(payload, dict), "trust_error")
        revision = payload.get("revision")
        sequence = payload.get("sequence")
        _require(type(revision) is int and revision >= 0, "trust_error")
        _require(type(sequence) is int and sequence >= 1, "trust_error")
        _require(verdict.get("revision") == revision and verdict.get("sequence") == sequence, "trust_error")
        expected_etag = f'"rev-{revision}-seq-{sequence}"'
        _require(etag == expected_etag, "etag_mismatch")
        expires_at = _iso_to_epoch(payload.get("expires"))
        _require(expires_at > _now(), "trust_error")

        if self.last_phase is None:
            _require(phase == "stable", "inventory_mismatch")
        elif phase != self.last_phase:
            _require(
                PHASE_ORDER[phase] > PHASE_ORDER[self.last_phase] and revision > self.max_revision,
                "inventory_mismatch",
            )
        if phase in self.phase_revision:
            _require(revision == self.phase_revision[phase], "inventory_mismatch")
        else:
            self.phase_revision[phase] = revision

        self._validate_payload(payload, verdict, phase)
        self.trust_state = verdict["trust_state"]
        self.etag = expected_etag
        self.revision = revision
        self.sequence = sequence
        self.expires_at = expires_at
        self.last_phase = phase
        self.max_revision = max(self.max_revision, revision)
        return {
            "ok": True,
            "status": 200,
            "revision": revision,
            "sequence": sequence,
        }

    def grant(self) -> dict[str, Any]:
        _require(self.role == "a" and not self.grant_done, "bad_protocol")
        self._step_up()
        response = self._request(
            "PUT",
            "/api/v1/access/rules/smoke-0/smoke-2",
            headers=self._write_headers(),
            body=GRANT_VIEW,
        )
        _require_status(response, 200, "grant_failed")
        _require(_header(response, "set-cookie") is None, "session_changed")
        _require(_cookie_value(self.client) == self.cookie, "session_changed")
        body = _response_json(response, "grant_failed")
        rule = body.get("rule")
        _require(
            isinstance(rule, dict)
            and rule.get("source") == "smoke-0"
            and rule.get("target") == "smoke-2"
            and rule.get("remote") == "view"
            and rule.get("files") == "read"
            and rule.get("clipboard") is False,
            "grant_failed",
        )
        new_revision = body.get("inventory_revision")
        _require(type(new_revision) is int, "grant_failed")
        if self.revision is not None:
            _require(new_revision > self.revision, "grant_failed")
        self._assert_session(expected_fresh=True)
        self.grant_done = True
        return {"ok": True}

    def revoke(self) -> dict[str, Any]:
        _require(self.role == "a" and self.grant_done and not self.revoke_done, "bad_protocol")
        self._step_up()
        response = self._request(
            "DELETE",
            "/api/v1/access/rules/smoke-0/smoke-2",
            headers=self._write_headers(),
        )
        _require_status(response, 204, "revoke_failed")
        _require(_header(response, "set-cookie") is None, "session_changed")
        _require(_cookie_value(self.client) == self.cookie, "session_changed")
        self._assert_session(expected_fresh=True)
        self.revoke_done = True
        return {"ok": True}

    def finish(self) -> dict[str, Any]:
        _require(not self.finished, "bad_protocol")
        self._assert_session()
        self.finished = True
        return {"ok": True}

    def close(self) -> None:
        try:
            self.client.close()
        except Exception:
            pass


def _emit(stream: Any, payload: dict[str, Any]) -> None:
    line = json.dumps(payload, separators=(",", ":"), ensure_ascii=True) + "\n"
    stream.write(line)
    stream.flush()


def serve(
    inp: Any,
    out: Any,
    *,
    client_factory: Any = _make_client,
    preflight: Any = _preflight,
) -> int:
    actor: InventoryActor | None = None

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
                    _require(len(raw) <= MAX_LINE_BYTES, "bad_protocol")
                    try:
                        text = raw.decode("utf-8")
                    except UnicodeDecodeError:
                        raise ActorError("bad_protocol") from None
                else:
                    _require(isinstance(raw, str), "bad_protocol")
                    try:
                        encoded = raw.encode("utf-8")
                    except UnicodeEncodeError:
                        raise ActorError("bad_protocol") from None
                    _require(len(encoded) <= MAX_LINE_BYTES, "bad_protocol")
                    text = raw
                try:
                    message = json.loads(text)
                except Exception:
                    raise ActorError("bad_protocol") from None
                _require(isinstance(message, dict), "bad_protocol")
                op = message.get("op")
                _require(isinstance(op, str), "bad_protocol")

                if actor is None:
                    _expect_keys(message, {"op", "role", "admin", "device", "target"})
                    _require(op == "init", "bad_protocol")
                    role = message.get("role")
                    _require(role in ROLE_NAMES, "bad_protocol")
                    admin = message.get("admin")
                    device = message.get("device")
                    target = message.get("target")
                    _require(isinstance(admin, str) and bool(admin), "bad_protocol")
                    _require(
                        isinstance(device, str)
                        and isinstance(target, str)
                        and DEVICE_ID_RE.fullmatch(device) is not None
                        and DEVICE_ID_RE.fullmatch(target) is not None,
                        "bad_protocol",
                    )
                    if role == "a":
                        _require(device != target, "bad_protocol")
                    else:
                        _require(device == target, "bad_protocol")
                    preflight()
                    try:
                        client = client_factory()
                    except Exception:
                        raise ActorError("http_error") from None
                    actor = InventoryActor(
                        client=client,
                        role=role,
                        expected_name=ROLE_NAMES[role],
                        device_id=device,
                        target_id=target,
                        admin_password=admin,
                    )
                    actor.initialize()
                    _emit(out, {"ok": True})
                    continue

                _require(op != "init", "bad_protocol")
                if op == "setup":
                    _expect_keys(message, {"op"})
                    result = actor.setup()
                elif op == "poll":
                    _expect_keys(message, {"op", "phase"})
                    phase = message.get("phase")
                    _require(isinstance(phase, str) and phase in PHASE_ORDER, "bad_protocol")
                    result = actor.poll(phase)
                elif op == "grant":
                    _expect_keys(message, {"op"})
                    result = actor.grant()
                elif op == "revoke":
                    _expect_keys(message, {"op"})
                    result = actor.revoke()
                elif op == "finish":
                    _expect_keys(message, {"op"})
                    result = actor.finish()
                    _emit(out, result)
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
    return serve(sys.stdin, sys.stdout, client_factory=_make_client, preflight=_preflight)


if __name__ == "__main__":
    raise SystemExit(main())
