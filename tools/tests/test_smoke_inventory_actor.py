"""Offline, in-memory protocol and trust tests for tools/smoke_inventory_actor.py."""

from __future__ import annotations

import io
import json
import re
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
SERVICE_ROOT = REPO_ROOT / "services" / "control-plane"
TOOLS_ROOT = REPO_ROOT / "tools"
for _path in (SERVICE_ROOT, TOOLS_ROOT):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

import smoke_inventory_actor as actor
from app.domain.crypto import (
    INVENTORY_PREFIX,
    TARGET_CERTIFICATE_PREFIX,
    Signer,
    b64url_encode,
    ed25519_private_from_seed,
    ed25519_public_raw,
    iso_utc,
    sign_bootstrap_bundle,
    sign_envelope,
    sign_payload,
)

ADMIN_PASSWORD = "synthetic-test-password"
A_ID = "dev_smoke0_test"
B_ID = "dev_smoke2_test"
NOW_TS = int(datetime(2026, 1, 1, 0, 5, tzinfo=UTC).timestamp())
FP_RE = re.compile(r"^SHA256:[A-Za-z0-9+/]{43}=$")
IDEMPOTENCY_RE = re.compile(r"^[A-Za-z0-9_-]{8,128}$")

TA = ed25519_private_from_seed(bytes.fromhex("10" * 32))
HP = ed25519_private_from_seed(bytes.fromhex("20" * 32))
PT = ed25519_private_from_seed(bytes.fromhex("30" * 32))
TA_PUB = b64url_encode(ed25519_public_raw(TA))
HP_PUB = b64url_encode(ed25519_public_raw(HP))
PT_PUB = b64url_encode(ed25519_public_raw(PT))
TARGET_FP = "SHA256:" + "A" * 43 + "="
TARGET_ADDRESS = "100.64.0.22"
CERT_ID = "0123456789abcdef0123456789abcdef"


def _header(headers: dict[str, Any], name: str) -> Any:
    for key, value in headers.items():
        if key.lower() == name.lower():
            return value
    return None


def _bundle(device_id: str, name: str) -> dict[str, Any]:
    token = b64url_encode(b"\x01" * 32)
    unsigned = {
        "v": 1,
        "purpose": "reauth",
        "instance_id": "inst_test",
        "origin": actor.ADMIN_ORIGIN,
        "portal_origin": "https://mesh.example.test",
        "internal_origin": "https://internal.example.test",
        "headscale_url": "https://hs.example.test",
        "subscription_url": f"https://mesh.example.test/sub/{token}",
        "token": token,
        "device": {"id": device_id, "name": name, "kind": "client"},
        "authority_keys": [
            {
                "kid": "ta_k0",
                "purpose": "target-authority",
                "public_key": TA_PUB,
                "not_before": iso_utc(NOW_TS - 3600),
                "not_after": iso_utc(NOW_TS + 86400 * 365),
                "status": "active",
            }
        ],
        "host_policy_keys": [
            {
                "kid": "hp_k0",
                "purpose": "host-policy",
                "public_key": HP_PUB,
                "not_before": iso_utc(NOW_TS - 3600),
                "not_after": iso_utc(NOW_TS + 86400 * 365),
            }
        ],
        "password_ticket_keys": [
            {
                "kid": "pt_k0",
                "purpose": "password-ticket",
                "public_key": PT_PUB,
                "not_before": iso_utc(NOW_TS - 3600),
                "not_after": iso_utc(NOW_TS + 86400 * 365),
            }
        ],
        "bootstrap_id": "0123456789abcdef0123456789abcdef",
        "issued_at": iso_utc(NOW_TS),
        "expires": iso_utc(NOW_TS + 900),
    }
    return sign_bootstrap_bundle(unsigned, TA)


def _target_certificate() -> dict[str, Any]:
    document = {
        "v": 1,
        "target_id": B_ID,
        "addresses": [TARGET_ADDRESS],
        "transport": "exchange",
        "ssh_host_fingerprint": TARGET_FP,
        "not_before": iso_utc(NOW_TS - 3600),
        "not_after": iso_utc(NOW_TS + 86400 * 30),
        "revision": 1,
        "certificate_id": CERT_ID,
    }
    signature = b64url_encode(sign_payload(TARGET_CERTIFICATE_PREFIX, document, TA))
    return {
        "document": document,
        "signature": signature,
        "kid": "ta_k0",
        "target_id": B_ID,
        "revision": 1,
        "certificate_id": CERT_ID,
        "addresses": [TARGET_ADDRESS],
        "transport": "exchange",
        "ssh_host_fingerprint": TARGET_FP,
        "not_before": document["not_before"],
        "not_after": document["not_after"],
    }


def _inventory_envelope(
    subject: str,
    revision: int,
    sequence: int,
    *,
    include_target: bool,
    grant: dict[str, Any],
    tamper: bool = False,
) -> dict[str, Any]:
    targets = []
    if include_target:
        certificate = _target_certificate()
        targets.append(
            {
                "target_id": B_ID,
                "name": "smoke-2",
                "addresses": [TARGET_ADDRESS],
                "transport": "exchange",
                "ssh_host_fingerprint": TARGET_FP,
                "certificate": {
                    "document": certificate["document"],
                    "signature": certificate["signature"],
                    "kid": certificate["kid"],
                },
                "grant": dict(grant),
            }
        )
    payload = {
        "v": 1,
        "revision": revision,
        "sequence": sequence,
        "issued_at": iso_utc(NOW_TS),
        "expires": iso_utc(NOW_TS + 900),
        "subject_device_id": subject,
        "targets": targets,
        "revoked_targets": [],
        "authority_keys": [
            {
                "kid": "ta_k0",
                "purpose": "target-authority",
                "public_key": TA_PUB,
                "not_before": iso_utc(NOW_TS - 3600),
                "not_after": iso_utc(NOW_TS + 86400 * 365),
                "status": "active",
            }
        ],
        "host_policy_keys": [
            {
                "kid": "hp_k0",
                "purpose": "host-policy",
                "public_key": HP_PUB,
                "not_before": iso_utc(NOW_TS - 3600),
                "not_after": iso_utc(NOW_TS + 86400 * 365),
            }
        ],
        "password_ticket_keys": [
            {
                "kid": "pt_k0",
                "purpose": "password-ticket",
                "public_key": PT_PUB,
                "not_before": iso_utc(NOW_TS - 3600),
                "not_after": iso_utc(NOW_TS + 86400 * 365),
            }
        ],
    }
    envelope = sign_envelope(INVENTORY_PREFIX, payload, [Signer("ta_k0", TA)])
    if tamper:
        sig = envelope["signatures"][0]["signature"]
        envelope["signatures"][0]["signature"] = ("A" if sig[0] != "A" else "B") + sig[1:]
    return envelope


class FakeCookies:
    def __init__(self) -> None:
        self.values: dict[str, str] = {}

    def get(self, name: str, default: Any = None) -> Any:
        return self.values.get(name, default)

    def set(self, name: str, value: str) -> None:
        self.values[name] = value


class FakeControlServer:
    def __init__(self) -> None:
        self.revision = 1
        self.target_enrolled = False
        self.certificate: dict[str, Any] | None = None
        self.access_granted = False
        self.sequence = {A_ID: 0, B_ID: 0}
        self.cached: dict[str, dict[str, Any]] = {}
        self.sessions = {
            A_ID: {"token": None, "session_id": "sess-a", "csrf": "csrf-a", "fresh": True, "logins": 0, "step_ups": 0},
            B_ID: {"token": None, "session_id": "sess-b", "csrf": "csrf-b", "fresh": True, "logins": 0, "step_ups": 0},
        }
        self.devices = {
            A_ID: {"id": A_ID, "name": "smoke-0", "kind": "client"},
            B_ID: {"id": B_ID, "name": "smoke-2", "kind": "client"},
        }
        self.calls: list[dict[str, Any]] = []
        self.login_error = False
        self.redirect_login = False
        self.reject_rotate = False
        self.reject_step_up = False
        self.inventory_error_body = False
        self.inventory_tamper = False
        self.rotate_cookie_on_step_up = False
        self.last_enroll_body: dict[str, Any] | None = None
        self.prepare_target()

    def prepare_target(self) -> None:
        self.target_enrolled = True
        self.certificate = _target_certificate()
        self.revision = 2

    def set_access(self, granted: bool) -> None:
        self.access_granted = granted
        self.revision += 1

    def _session_for(self, device_id: str) -> dict[str, Any]:
        return self.sessions[device_id]

    def _check_auth(self, client: Any) -> bool:
        sess = self._session_for(client.device_id)
        return client.cookies.get(actor.SESSION_COOKIE) == sess["token"] and sess["token"] is not None

    def _check_write(self, device_id: str, headers: dict[str, Any]) -> bool:
        sess = self._session_for(device_id)
        return (
            _header(headers, "Origin") == actor.ADMIN_ORIGIN
            and _header(headers, "X-CSRF-Token") == sess["csrf"]
            and str(_header(headers, "Content-Type") or "").lower().startswith("application/json")
        )

    def _json(self, status: int, data: dict[str, Any], headers: dict[str, str] | None = None) -> httpx.Response:
        hdrs = {"Cache-Control": "no-store"}
        if headers:
            hdrs.update(headers)
        return httpx.Response(status, headers=hdrs, json=data)

    def handle(
        self, client: Any, method: str, path: str, headers: dict[str, Any], body: Any
    ) -> httpx.Response:
        self.calls.append(
            {
                "device": client.device_id,
                "method": method,
                "path": path,
                "headers": dict(headers),
                "json": body,
            }
        )
        if method == "POST" and path == "/api/v1/session":
            if self.redirect_login:
                return httpx.Response(
                    302,
                    headers={"Location": "https://admin.example.test/elsewhere"},
                    json={"detail": "SECRET_RESPONSE_BODY"},
                )
            if self.login_error:
                return self._json(401, {"detail": "SECRET_RESPONSE_BODY"})
            if not isinstance(body, dict) or body.get("password") != ADMIN_PASSWORD:
                return self._json(401, {"detail": "SECRET_RESPONSE_BODY"})
            sess = self._session_for(client.device_id)
            sess["token"] = f"token-{client.device_id}"
            sess["fresh"] = True
            sess["logins"] += 1
            client.cookies.set(actor.SESSION_COOKIE, sess["token"])
            device = self.devices[client.device_id]
            resp = self._json(
                200,
                {
                    "authenticated": True,
                    "csrf": sess["csrf"],
                    "device": device,
                    "expires_at": iso_utc(NOW_TS + 28800),
                    "fresh": True,
                    "fresh_until": iso_utc(NOW_TS + 300),
                },
                {"Set-Cookie": f"{actor.SESSION_COOKIE}={sess['token']}; Path=/"},
            )
            return resp

        if not self._check_auth(client):
            return self._json(401, {"detail": "SECRET_RESPONSE_BODY"})
        sess = self._session_for(client.device_id)
        device = self.devices[client.device_id]

        if method == "GET" and path == "/api/v1/session":
            return self._json(
                200,
                {
                    "authenticated": True,
                    "csrf": sess["csrf"],
                    "device": {**device, "status": "active"},
                    "fresh": bool(sess["fresh"]),
                    "fresh_until": iso_utc(NOW_TS + 300),
                    "session": {"id": sess["session_id"], "expires_at": iso_utc(NOW_TS + 28800)},
                },
            )

        if method == "POST" and path == "/api/v1/session/step-up":
            if self.reject_step_up:
                return self._json(403, {"detail": "SECRET_RESPONSE_BODY"})
            if not self._check_write(client.device_id, headers):
                return self._json(403, {"detail": "SECRET_RESPONSE_BODY"})
            if not isinstance(body, dict) or body.get("password") != ADMIN_PASSWORD:
                return self._json(401, {"detail": "SECRET_RESPONSE_BODY"})
            sess["fresh"] = True
            sess["step_ups"] += 1
            if self.rotate_cookie_on_step_up:
                sess["token"] = f"rotated-{client.device_id}"
                client.cookies.set(actor.SESSION_COOKIE, sess["token"])
                return self._json(
                    200,
                    {"fresh": True, "fresh_until": iso_utc(NOW_TS + 300)},
                    {"Set-Cookie": f"{actor.SESSION_COOKIE}={sess['token']}; Path=/"},
                )
            return self._json(200, {"fresh": True, "fresh_until": iso_utc(NOW_TS + 300)})

        if method == "POST" and path.startswith("/api/v1/devices/") and path.endswith("/actions"):
            if not self._check_write(client.device_id, headers):
                return self._json(403, {"detail": "SECRET_RESPONSE_BODY"})
            key = _header(headers, "Idempotency-Key")
            if not isinstance(key, str) or IDEMPOTENCY_RE.fullmatch(key) is None:
                return self._json(400, {"detail": "SECRET_RESPONSE_BODY"})
            if not sess["fresh"]:
                return self._json(403, {"detail": "SECRET_RESPONSE_BODY"})
            action = body.get("action") if isinstance(body, dict) else None
            if action == "rotate-token":
                if self.reject_rotate:
                    return self._json(403, {"detail": "SECRET_RESPONSE_BODY"})
                return self._json(200, {"ok": True, "bundle": _bundle(client.device_id, device["name"])})
            if action == "enroll-target":
                if client.device_id != B_ID or not isinstance(body, dict) or body.get("transport") != "exchange":
                    return self._json(422, {"detail": "SECRET_RESPONSE_BODY"})
                fp = body.get("ssh_host_fingerprint")
                if not isinstance(fp, str) or FP_RE.fullmatch(fp) is None:
                    return self._json(422, {"detail": "SECRET_RESPONSE_BODY"})
                self.last_enroll_body = dict(body)
                self.target_enrolled = True
                self.certificate = _target_certificate()
                self.certificate["ssh_host_fingerprint"] = fp
                self.certificate["document"]["ssh_host_fingerprint"] = fp
                self.revision += 1
                return self._json(
                    200,
                    {
                        "ok": True,
                        "target": {
                            "device_id": B_ID,
                            "transport": "exchange",
                            "ssh_host_fingerprint": fp,
                        },
                        "certificate": self.certificate,
                    },
                )
            return self._json(400, {"detail": "SECRET_RESPONSE_BODY"})

        if method == "GET" and path == "/api/v1/inventory":
            sess["fresh"] = False
            if self.inventory_error_body:
                return self._json(500, {"detail": "SECRET_RESPONSE_BODY"})
            include_target = client.device_id == A_ID and self.target_enrolled
            grant = actor.GRANT_VIEW if self.access_granted else actor.GRANT_DENY
            content_key = (self.revision, include_target, tuple(sorted(grant.items())) if include_target else ())
            cached = self.cached.get(client.device_id)
            if cached is not None and cached["content_key"] == content_key:
                if _header(headers, "If-None-Match") == cached["etag"]:
                    return httpx.Response(
                        304,
                        headers={"Cache-Control": "private, no-cache", "ETag": cached["etag"]},
                    )
                return httpx.Response(
                    200,
                    headers={"Cache-Control": "private, no-cache", "ETag": cached["etag"]},
                    json=cached["envelope"],
                )
            self.sequence[client.device_id] += 1
            seq = self.sequence[client.device_id]
            env = _inventory_envelope(
                client.device_id,
                self.revision,
                seq,
                include_target=include_target,
                grant=grant,
                tamper=self.inventory_tamper,
            )
            etag = f'"rev-{self.revision}-seq-{seq}"'
            self.cached[client.device_id] = {
                "content_key": content_key,
                "etag": etag,
                "envelope": env,
            }
            return httpx.Response(
                200,
                headers={"Cache-Control": "private, no-cache", "ETag": etag},
                json=env,
            )

        if path == "/api/v1/access/rules/smoke-0/smoke-2" and method in ("PUT", "DELETE"):
            if client.device_id != A_ID or not self._check_write(client.device_id, headers):
                return self._json(403, {"detail": "SECRET_RESPONSE_BODY"})
            if not sess["fresh"]:
                return self._json(403, {"detail": "SECRET_RESPONSE_BODY"})
            if method == "PUT":
                if body != actor.GRANT_VIEW:
                    return self._json(422, {"detail": "SECRET_RESPONSE_BODY"})
                self.access_granted = True
                self.revision += 1
                return self._json(
                    200,
                    {
                        "rule": {
                            "source": "smoke-0",
                            "target": "smoke-2",
                            "source_id": A_ID,
                            "target_id": B_ID,
                            "remote": "view",
                            "files": "read",
                            "clipboard": False,
                        },
                        "policy_revision": self.revision,
                        "inventory_revision": self.revision,
                    },
                )
            self.access_granted = False
            self.revision += 1
            return httpx.Response(204, headers={"Cache-Control": "no-store"})

        return self._json(404, {"detail": "SECRET_RESPONSE_BODY"})


class FakeClient:
    def __init__(self, server: FakeControlServer, device_id: str) -> None:
        self.server = server
        self.device_id = device_id
        self.cookies = FakeCookies()
        self.closed = False

    def request(
        self, method: str, path: str, *, headers: dict[str, str] | None = None, json: Any = None
    ) -> httpx.Response:
        return self.server.handle(self, method, path, dict(headers or {}), json)

    def close(self) -> None:
        self.closed = True


def _run_serve(
    server: FakeControlServer,
    device_id: str,
    messages: list[dict[str, Any]],
) -> tuple[int, list[dict[str, Any]], str]:
    client = FakeClient(server, device_id)
    stream_in = io.StringIO("".join(json.dumps(msg) + "\n" for msg in messages))
    stream_out = io.StringIO()
    rc = actor.serve(
        stream_in,
        stream_out,
        client_factory=lambda: client,
        preflight=lambda: None,
    )
    raw = stream_out.getvalue()
    return rc, [json.loads(line) for line in raw.splitlines()], raw


def test_preflight_rejects_default_routes_and_requires_internal_mapping(tmp_path: Path) -> None:
    proc = tmp_path / "proc"
    proc.mkdir()
    hosts = tmp_path / "hosts"
    hosts.write_text("127.0.0.1 localhost\n100.64.0.10 admin.example.test\n", encoding="utf-8")
    ca = tmp_path / "ca.crt"
    ca.write_text("synthetic", encoding="utf-8")
    ipv6_unreachable_sentinel = (
        "00000000000000000000000000000000 00 "
        "00000000000000000000000000000000 00 "
        "00000000000000000000000000000000 "
        "00000000 00000000 00000000 00200200 lo\n"
    )
    (proc / "route").write_text(
        "Iface\tDestination\tGateway\tFlags\neth0\t0064A8C0\t00000000\t0001\n",
        encoding="ascii",
    )
    (proc / "ipv6_route").write_text(ipv6_unreachable_sentinel, encoding="ascii")
    actor._preflight(proc, hosts, ca)

    (proc / "route").write_text(
        "Iface\tDestination\tGateway\tFlags\neth0\t00000000\t00000000\t0001\n",
        encoding="ascii",
    )
    with pytest.raises(actor.ActorError) as exc:
        actor._preflight(proc, hosts, ca)
    assert exc.value.code == "unsafe_environment"

    (proc / "route").write_text(
        "Iface\tDestination\tGateway\tFlags\neth0\t0064A8C0\t00000000\t0001\n",
        encoding="ascii",
    )
    (proc / "ipv6_route").write_text(
        "00000000000000000000000000000000 00 00000000000000000000000000000000 00 "
        "00000000000000000000000000000000 00000000 00000000 00000000 00000003 eth0\n",
        encoding="ascii",
    )
    with pytest.raises(actor.ActorError) as exc:
        actor._preflight(proc, hosts, ca)
    assert exc.value.code == "unsafe_environment"

    # Sentinel-looking flags/interface mismatch, non-zero gateway, malformed,
    # and an empty IPv6 route table are all rejected.
    bad_v6_rows = [
        ipv6_unreachable_sentinel.replace("00200200 lo", "00200200 eth0"),
        ipv6_unreachable_sentinel.replace(" 00000000000000000000000000000000 00000000", " fe800000000000000000000000000000 00000000", 1),
        "00000000000000000000000000000000 00 00000000000000000000000000000000 lo\n",
        "",
    ]
    for row in bad_v6_rows:
        (proc / "ipv6_route").write_text(row, encoding="ascii")
        with pytest.raises(actor.ActorError) as exc:
            actor._preflight(proc, hosts, ca)
        assert exc.value.code == "unsafe_environment"

    (proc / "ipv6_route").write_text(ipv6_unreachable_sentinel, encoding="ascii")
    bad_hosts = [
        "10.0.0.1 admin.example.test\n",
        "127.0.0.1 admin.example.test\n",
        "fd7a:115c:a1e0::10 admin.example.test\n",
        "not-an-ip admin.example.test\n",
        "admin.example.test 100.64.0.10\n",
        "100.64.0.10 admin.example.test\n100.64.0.11 admin.example.test\n",
        "100.64.0.10 admin.example.test admin.example.test\n",
    ]
    for hosts_text in bad_hosts:
        hosts.write_text(hosts_text, encoding="utf-8")
        with pytest.raises(actor.ActorError) as exc:
            actor._preflight(proc, hosts, ca)
        assert exc.value.code == "unsafe_environment"

    hosts.write_text("127.0.0.1 localhost\n", encoding="utf-8")
    with pytest.raises(actor.ActorError) as exc:
        actor._preflight(proc, hosts, ca)
    assert exc.value.code == "unsafe_environment"


def test_http_client_configuration_is_fixed_and_offline_safe(monkeypatch: pytest.MonkeyPatch) -> None:
    sentinel = object()
    captured: dict[str, Any] = {}

    class FakeHttpxClient:
        def __init__(self, **kwargs: Any) -> None:
            captured.update(kwargs)

        def close(self) -> None:
            pass

    monkeypatch.setattr(actor.ssl, "create_default_context", lambda *, cafile: sentinel)
    monkeypatch.setattr(actor.httpx, "Client", FakeHttpxClient)
    client = actor._make_client()
    assert isinstance(client, FakeHttpxClient)
    assert captured == {
        "base_url": actor.ADMIN_ORIGIN,
        "verify": sentinel,
        "timeout": 8,
        "trust_env": False,
        "follow_redirects": False,
    }


def test_actor_a_protocol_grants_revocation_fresh_step_up_and_session(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(actor, "_now", lambda: NOW_TS)
    server = FakeControlServer()
    messages = [
        {"op": "init", "role": "a", "admin": ADMIN_PASSWORD, "device": A_ID, "target": B_ID},
        {"op": "poll", "phase": "stable"},
        {"op": "poll", "phase": "stable"},
        {"op": "grant"},
        {"op": "poll", "phase": "grant"},
        {"op": "poll", "phase": "grant"},
        {"op": "revoke"},
        {"op": "poll", "phase": "revoke"},
        {"op": "poll", "phase": "revoke"},
        {"op": "finish"},
    ]
    rc, outputs, raw = _run_serve(server, A_ID, messages)
    assert rc == 0
    assert outputs == [
        {"ok": True},
        {"ok": True, "status": 200, "revision": 2, "sequence": 1},
        {"ok": True, "status": 304, "revision": 2, "sequence": 1},
        {"ok": True},
        {"ok": True, "status": 200, "revision": 3, "sequence": 2},
        {"ok": True, "status": 304, "revision": 3, "sequence": 2},
        {"ok": True},
        {"ok": True, "status": 200, "revision": 4, "sequence": 3},
        {"ok": True, "status": 304, "revision": 4, "sequence": 3},
        {"ok": True},
    ]
    assert ADMIN_PASSWORD not in raw
    for call in server.calls:
        assert call["device"] == A_ID
    # Fresh expired after stable polling; A had to step up before grant and revoke.
    assert server.sessions[A_ID]["logins"] == 1
    assert server.sessions[A_ID]["step_ups"] == 3
    actions = [c for c in server.calls if c["method"] == "POST" and c["path"].endswith("/actions")]
    assert len(actions) == 1 and actions[0]["json"] == {"action": "rotate-token"}
    assert IDEMPOTENCY_RE.fullmatch(_header(actions[0]["headers"], "Idempotency-Key")) is not None
    writes = [c for c in server.calls if c["path"] == "/api/v1/access/rules/smoke-0/smoke-2"]
    assert [(c["method"], c["json"]) for c in writes] == [
        ("PUT", actor.GRANT_VIEW),
        ("DELETE", None),
    ]
    for write in writes:
        assert _header(write["headers"], "Origin") == actor.ADMIN_ORIGIN
        assert _header(write["headers"], "X-CSRF-Token") == "csrf-a"
    polls = [c for c in server.calls if c["path"] == "/api/v1/inventory"]
    assert len(polls) == 6
    conditional = [c for c in polls if _header(c["headers"], "If-None-Match") is not None]
    assert len(conditional) == 5
    session_gets = [
        c
        for c in server.calls
        if c["method"] == "GET" and c["path"] == "/api/v1/session"
    ]
    # Two during init, one after grant, one after revoke, one at finish; none in poll loop.
    assert len(session_gets) == 5
    assert len([c for c in server.calls if c["path"] == "/api/v1/inventory"]) == 6


def test_actor_b_setup_and_visibility_and_phase_revision_changes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(actor, "_now", lambda: NOW_TS)
    server = FakeControlServer()
    server.revision = 1
    server.target_enrolled = False
    client = FakeClient(server, B_ID)
    b = actor.InventoryActor(
        client=client,
        role="b",
        expected_name="smoke-2",
        device_id=B_ID,
        target_id=B_ID,
        admin_password=ADMIN_PASSWORD,
    )
    b.initialize()
    assert server.revision == 1
    assert b.setup() == {"ok": True}
    assert server.revision == 2
    assert server.sessions[B_ID]["step_ups"] == 2
    assert server.last_enroll_body is not None
    assert set(server.last_enroll_body) == {
        "action",
        "transport",
        "ssh_host_fingerprint",
    }
    assert server.last_enroll_body["action"] == "enroll-target"
    assert server.last_enroll_body["transport"] == "exchange"
    assert FP_RE.fullmatch(server.last_enroll_body["ssh_host_fingerprint"]) is not None
    assert b.poll("stable") == {"ok": True, "status": 200, "revision": 2, "sequence": 1}
    assert b.poll("stable") == {"ok": True, "status": 304, "revision": 2, "sequence": 1}
    assert server.sessions[B_ID]["fresh"] is False
    server.set_access(True)
    assert b.poll("grant") == {"ok": True, "status": 200, "revision": 3, "sequence": 2}
    server.set_access(False)
    assert b.poll("revoke") == {"ok": True, "status": 200, "revision": 4, "sequence": 3}
    assert b.finish() == {"ok": True}
    assert client.cookies.get(actor.SESSION_COOKIE) == server.sessions[B_ID]["token"]
    session_gets = [
        c
        for c in server.calls
        if c["method"] == "GET" and c["path"] == "/api/v1/session"
    ]
    assert len(session_gets) == 4  # login, post-init, post-setup, finish
    b.close()
    assert client.closed is True


def test_poll_304_loop_never_calls_session_and_rejects_locally_expired_cache(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clock = [NOW_TS]
    monkeypatch.setattr(actor, "_now", lambda: clock[0])
    server = FakeControlServer()
    server.revision = 1
    server.target_enrolled = False
    client = FakeClient(server, B_ID)
    b = actor.InventoryActor(
        client=client,
        role="b",
        expected_name="smoke-2",
        device_id=B_ID,
        target_id=B_ID,
        admin_password=ADMIN_PASSWORD,
    )
    b.initialize()
    b.setup()
    baseline_sessions = len(
        [c for c in server.calls if c["method"] == "GET" and c["path"] == "/api/v1/session"]
    )
    assert b.poll("stable") == {"ok": True, "status": 200, "revision": 2, "sequence": 1}
    for _ in range(4):
        clock[0] += 15
        assert b.poll("stable") == {
            "ok": True,
            "status": 304,
            "revision": 2,
            "sequence": 1,
        }
    assert (
        len(
            [c for c in server.calls if c["method"] == "GET" and c["path"] == "/api/v1/session"]
        )
        == baseline_sessions
    )
    # The cached accepted payload expires at NOW_TS + 900; a later 304 is rejected.
    clock[0] = NOW_TS + 900
    with pytest.raises(actor.ActorError) as exc:
        b.poll("stable")
    assert exc.value.code == "inventory_expired"
    assert (
        len(
            [c for c in server.calls if c["method"] == "GET" and c["path"] == "/api/v1/session"]
        )
        == baseline_sessions
    )
    b.close()


def test_failures_use_fixed_codes_without_echoing_input_or_response_body() -> None:
    # Invalid protocol input carrying a synthetic secret must not be echoed.
    inp = io.StringIO('{"op":"init","admin":"SECRET-INPUT-ADMIN","device":"SECRET-DEVICE"}\n')
    out = io.StringIO()
    rc = actor.serve(inp, out, preflight=lambda: None)  # type: ignore[arg-type]
    assert rc == 1
    assert json.loads(out.getvalue()) == {"ok": False, "error": "bad_protocol"}
    assert "SECRET-INPUT-ADMIN" not in out.getvalue()
    assert "SECRET-DEVICE" not in out.getvalue()

    # A server error response body (and any token) must not appear in stdout.
    server = FakeControlServer()
    server.inventory_error_body = True
    old_now = actor._now
    actor._now = lambda: NOW_TS
    try:
        inp = io.StringIO(
            "\n".join(
                json.dumps(m)
                for m in (
                    {"op": "init", "role": "a", "admin": ADMIN_PASSWORD, "device": A_ID, "target": B_ID},
                    {"op": "poll", "phase": "stable"},
                )
            )
            + "\n"
        )
        out = io.StringIO()
        client = FakeClient(server, A_ID)
        rc = actor.serve(inp, out, client_factory=lambda: client, preflight=lambda: None)
        assert rc == 1
        lines = [json.loads(line) for line in out.getvalue().splitlines()]
        assert lines == [{"ok": True}, {"ok": False, "error": "http_5xx"}]
        assert "SECRET_RESPONSE_BODY" not in out.getvalue()
        assert ADMIN_PASSWORD not in out.getvalue()

        # Cookie rotation on step-up is rejected without printing the cookie.
        server2 = FakeControlServer()
        server2.rotate_cookie_on_step_up = True
        inp = io.StringIO(
            json.dumps({"op": "init", "role": "a", "admin": ADMIN_PASSWORD, "device": A_ID, "target": B_ID})
            + "\n"
        )
        out = io.StringIO()
        client2 = FakeClient(server2, A_ID)
        rc = actor.serve(inp, out, client_factory=lambda: client2, preflight=lambda: None)
        assert rc == 1
        assert json.loads(out.getvalue()) == {"ok": False, "error": "session_changed"}
        assert "token-" not in out.getvalue()
        assert "rotated-" not in out.getvalue()

        # Distinct fixed codes for redirect, init/action, trust, and step-up failures.
        server3 = FakeControlServer()
        server3.redirect_login = True
        inp = io.StringIO(
            json.dumps({"op": "init", "role": "a", "admin": ADMIN_PASSWORD, "device": A_ID, "target": B_ID})
            + "\n"
        )
        out = io.StringIO()
        rc = actor.serve(inp, out, client_factory=lambda: FakeClient(server3, A_ID), preflight=lambda: None)
        assert rc == 1
        assert json.loads(out.getvalue()) == {"ok": False, "error": "http_redirect"}
        assert "SECRET_RESPONSE_BODY" not in out.getvalue()

        server4 = FakeControlServer()
        server4.reject_rotate = True
        inp = io.StringIO(
            json.dumps({"op": "init", "role": "a", "admin": ADMIN_PASSWORD, "device": A_ID, "target": B_ID})
            + "\n"
        )
        out = io.StringIO()
        rc = actor.serve(inp, out, client_factory=lambda: FakeClient(server4, A_ID), preflight=lambda: None)
        assert rc == 1
        assert json.loads(out.getvalue()) == {"ok": False, "error": "init_failed"}
        assert "SECRET_RESPONSE_BODY" not in out.getvalue()

        server5 = FakeControlServer()
        server5.inventory_tamper = True
        inp = io.StringIO(
            "\n".join(
                json.dumps(m)
                for m in (
                    {"op": "init", "role": "a", "admin": ADMIN_PASSWORD, "device": A_ID, "target": B_ID},
                    {"op": "poll", "phase": "stable"},
                )
            )
            + "\n"
        )
        out = io.StringIO()
        rc = actor.serve(inp, out, client_factory=lambda: FakeClient(server5, A_ID), preflight=lambda: None)
        assert rc == 1
        lines = [json.loads(line) for line in out.getvalue().splitlines()]
        assert lines == [{"ok": True}, {"ok": False, "error": "trust_error"}]

        server6 = FakeControlServer()
        server6.reject_step_up = True
        inp = io.StringIO(
            json.dumps({"op": "init", "role": "a", "admin": ADMIN_PASSWORD, "device": A_ID, "target": B_ID})
            + "\n"
        )
        out = io.StringIO()
        rc = actor.serve(inp, out, client_factory=lambda: FakeClient(server6, A_ID), preflight=lambda: None)
        assert rc == 1
        assert json.loads(out.getvalue()) == {"ok": False, "error": "step_up_failed"}
        assert "SECRET_RESPONSE_BODY" not in out.getvalue()
    finally:
        actor._now = old_now
