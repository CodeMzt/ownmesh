"""Offline, in-memory protocol and trust tests for tools/smoke_profiles_actor.py."""

from __future__ import annotations

import hashlib
import io
import json
import os
import stat
import sys
import time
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

import smoke_profiles_actor as actor
from app.domain.canonical import canonical_bytes
from app.domain.crypto import (
    b64url_encode,
    bootstrap_fingerprint,
    build_bootstrap_locator,
    ed25519_private_from_seed,
    ed25519_public_raw,
    iso_utc,
    sign_bootstrap_bundle,
)

ADMIN_PASSWORD = "synthetic-profile-admin-marker"
DEVICE_ID = "dev_profile0"
TOKEN = b64url_encode(b"\x11" * 32)
MEMBERSHIP_KEY = b64url_encode(b"\x12" * 32)
AUTH_KEY = MEMBERSHIP_KEY
PIN = b64url_encode(b"\x13" * 32)
CONTROL_V4 = "100.64.0.2"
CLIENT_V4 = "100.64.0.11"
CLIENT_V6 = "fd7a:115c:a1e0::11"
EGRESS_SERVER = "100.64.0.2"
TA = ed25519_private_from_seed(bytes.fromhex("10" * 32))
HP = ed25519_private_from_seed(bytes.fromhex("20" * 32))
PT = ed25519_private_from_seed(bytes.fromhex("30" * 32))
TA_PUB = b64url_encode(ed25519_public_raw(TA))
HP_PUB = b64url_encode(ed25519_public_raw(HP))
PT_PUB = b64url_encode(ed25519_public_raw(PT))
BOOTSTRAP_ID = "0123456789abcdef0123456789abcdef"


def _now() -> int:
    return int(time.time())


def _link_address(device_id: str) -> str:
    digest = hashlib.sha256(("OwnMesh link-only v1\n" + device_id).encode()).digest()
    return f"169.254.{digest[0] % 254 + 1}.{digest[1] % 254 + 1}"


def _bundle(now: int, *, membership_key: str | None = MEMBERSHIP_KEY) -> dict[str, Any]:
    unsigned = {
        "v": 1,
        "purpose": "enroll",
        "instance_id": "inst_profile_test",
        "origin": actor.ADMIN_ORIGIN,
        "portal_origin": actor.PORTAL_ORIGIN,
        "internal_origin": "https://internal.example.test",
        "headscale_url": "https://hs.example.test",
        "subscription_url": f"{actor.PORTAL_ORIGIN}/sub/{TOKEN}",
        "token": TOKEN,
        "device": {"id": DEVICE_ID, "name": "smoke-0", "kind": "client"},
        "authority_keys": [
            {
                "kid": "ta_k0",
                "purpose": "target-authority",
                "public_key": TA_PUB,
                "not_before": iso_utc(now - 3600),
                "not_after": iso_utc(now + 86400 * 365),
                "status": "active",
            }
        ],
        "host_policy_keys": [
            {
                "kid": "hp_k0",
                "purpose": "host-policy",
                "public_key": HP_PUB,
                "not_before": iso_utc(now - 3600),
                "not_after": iso_utc(now + 86400 * 365),
            }
        ],
        "password_ticket_keys": [
            {
                "kid": "pt_k0",
                "purpose": "password-ticket",
                "public_key": PT_PUB,
                "not_before": iso_utc(now - 3600),
                "not_after": iso_utc(now + 86400 * 365),
            }
        ],
        "bootstrap_id": BOOTSTRAP_ID,
        "issued_at": iso_utc(now),
        "expires": iso_utc(now + 900),
    }
    if membership_key is not None:
        unsigned["membership_key"] = membership_key
    return sign_bootstrap_bundle(unsigned, TA)


def _locator(bundle: dict[str, Any]) -> str:
    return build_bootstrap_locator(
        bundle["portal_origin"], bundle["bootstrap_id"], bootstrap_fingerprint(bundle)
    )


def _join_profile(bundle: dict[str, Any], *, auth_key: str | None = AUTH_KEY) -> dict[str, Any]:
    link = _link_address(DEVICE_ID)
    profile: dict[str, Any] = {
        "phase": "join",
        "profile_version": 1,
        "type": "ownmesh-profile",
        "device": dict(bundle["device"]),
        "control_url": bundle["headscale_url"],
        "state_directory": f"/var/lib/ownmesh/client/{DEVICE_ID}",
        "link_address": link,
        "inbounds": [
            {
                "type": "tun",
                "tag": "bootstrap-tun",
                "address": [f"{link}/32"],
                "auto_route": False,
                "strict_route": False,
            }
        ],
        "outbounds": [{"type": "direct", "tag": "direct"}],
        "route": {"rules": [], "final": "direct", "auto_detect_interface": False},
        "routes": [],
        "egress_available": False,
        "egress": None,
        "dns_rules": [],
        "pins": [],
    }
    if auth_key is not None:
        profile["auth_key"] = auth_key
    return profile


def _final_profile(bundle: dict[str, Any], *, egress: bool) -> dict[str, Any]:
    routes = [actor.MESH_CIDR_V4, actor.MESH_CIDR_V6]
    outbounds = [{"type": "direct", "tag": "direct"}]
    profile: dict[str, Any] = {
        "phase": "final",
        "profile_version": 1,
        "type": "ownmesh-profile",
        "device": dict(bundle["device"]),
        "control_url": bundle["headscale_url"],
        "state_directory": f"/var/lib/ownmesh/client/{DEVICE_ID}",
        "addresses": [CLIENT_V4, CLIENT_V6],
        "routes": routes,
        "inbounds": [
            {
                "type": "tun",
                "tag": "overlay-tun",
                "address": [f"{CLIENT_V4}/32", f"{CLIENT_V6}/128"],
                "auto_route": True,
                "strict_route": False,
            }
        ],
        "outbounds": outbounds,
        "route": {"rules": [], "final": "direct", "auto_detect_interface": True},
        "egress_available": False,
        "egress": None,
        "dns_rules": [
            {"name": actor.ADMIN_HOST, "address": CONTROL_V4},
            {"name": "internal.example.test", "address": CONTROL_V4},
        ],
        "pins": [],
    }
    if egress:
        profile["routes"] = routes + ["0.0.0.0/0", "::/0"]
        profile["egress_available"] = True
        profile["pins"] = [PIN]
        profile["egress"] = {
            "phase": "active",
            "type": "hy2",
            "server": EGRESS_SERVER,
            "port": 443,
            "available": True,
            "pins": [PIN],
        }
        profile["outbounds"] = [
            {"type": "direct", "tag": "direct"},
            {
                "type": "hy2",
                "tag": "egress",
                "server": EGRESS_SERVER,
                "server_port": 443,
                "pin_set": [PIN],
            },
        ]
    return profile


def _problem(status: int, code: str) -> httpx.Response:
    return httpx.Response(
        status,
        json={"code": code},
        headers={"Content-Type": "application/problem+json", "Cache-Control": "no-store"},
    )


class FakePortal:
    def __init__(self, bundle: dict[str, Any]) -> None:
        self.bundle = bundle
        self.join = _join_profile(bundle)
        self.join_poll = _join_profile(bundle, auth_key=None)
        self.pending = _final_profile(bundle, egress=False)
        self.active = _final_profile(bundle, egress=True)
        self.state = "issued"
        self.requests: list[tuple[str, str, dict[str, str]]] = []
        self.replay_mode = "reject"
        self.lookup_after_consume = "erase"
        self.fail_route: str | None = None
        self.etag_same_after_final = False
        self.final_pending_override: dict[str, Any] | None = None
        self.final_active_override: dict[str, Any] | None = None
        self.tamper_bundle = False

    def _profile_response(self, profile: dict[str, Any], request: httpx.Request) -> httpx.Response:
        content = json.dumps(profile, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
        etag = actor._strong_etag(content)
        headers = {
            "Content-Type": "application/json",
            "Cache-Control": "private, no-cache",
            "Referrer-Policy": "no-referrer",
            "ETag": etag,
        }
        if request.headers.get("if-none-match") == etag:
            return httpx.Response(304, headers=headers)
        return httpx.Response(200, content=content, headers=headers)

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append((request.method, request.url.path, dict(request.headers)))
        path = request.url.path
        if request.method == "GET" and path == "/api/v1/well-known/mesh":
            if self.fail_route == "well-known":
                return httpx.Response(500, content=b"synthetic-SECRET-response")
            return httpx.Response(
                200,
                json={
                    "origin": actor.ADMIN_ORIGIN,
                    "portal_origin": actor.PORTAL_ORIGIN,
                    "internal_origin": "https://internal.example.test",
                    "headscale_url": "https://hs.example.test",
                    "api_base": f"{actor.ADMIN_ORIGIN}/api/v1",
                    "authority_keys": [],
                    "endpoints": {
                        "admin": actor.ADMIN_ORIGIN,
                        "portal": actor.PORTAL_ORIGIN,
                        "internal": "https://internal.example.test",
                    },
                    "contract_version": "1",
                },
                headers={"Cache-Control": "public, max-age=300", "ETag": '"wk-1"'},
            )
        if request.method == "GET" and path in ("/", "/api/v1/users") or path.endswith("0" * 31):
            if self.fail_route == "portal-route":
                return httpx.Response(200, content=b"SECRET-ROUTE-BODY")
            return httpx.Response(404, content=b"not found")
        if path.startswith("/api/v1/bootstrap/"):
            if self.fail_route == "lookup-secret":
                return httpx.Response(
                    200,
                    content=b'{"token":"SECRET-LOOKUP-BODY"}',
                    headers={"Cache-Control": "no-store", "ETag": '"bad"'},
                )
            bid = path.rsplit("/", 1)[-1]
            if len(bid) != 32 or bid != self.bundle["bootstrap_id"] or self.state != "issued":
                if self.state != "issued" and self.lookup_after_consume == "leak":
                    return httpx.Response(
                        200,
                        content=b'{"membership_key":"SECRET-ERASED-BUNDLE"}',
                        headers={"Cache-Control": "no-store"},
                    )
                return _problem(404, "not_found")
            body = canonical_bytes(self.bundle)
            if self.tamper_bundle:
                mutated = json.loads(body)
                mutated["device"]["name"] = "tampered-device"
                body = canonical_bytes(mutated)
            return httpx.Response(
                200,
                content=body,
                headers={"Content-Type": "application/json", "Cache-Control": "no-store"},
            )
        if path == f"/sub/{TOKEN}" or path == "/sub/" + "A" * 43:
            if self.fail_route == "route-secret":
                return httpx.Response(500, content=b"SECRET-SUB-BODY")
            header = request.headers.get("x-ownmesh-bootstrap")
            if request.method == "HEAD":
                if self.state == "issued":
                    return _problem(403, "bootstrap_required")
                return httpx.Response(200, headers={"Cache-Control": "private, no-cache"})
            if request.method != "GET":
                return httpx.Response(404, content=b"not found")
            if self.state == "issued":
                if header is None:
                    return _problem(403, "bootstrap_required")
                if header != self.bundle["bootstrap_id"]:
                    return _problem(403, "bootstrap_invalid")
                self.state = "consumed"
                return self._profile_response(self.join, request)
            if header is not None:
                if self.replay_mode == "accept":
                    return self._profile_response(self.join, request)
                return _problem(409, "bootstrap_consumed")
            if self.state == "consumed":
                return self._profile_response(self.join_poll, request)
            if self.state == "final_pending":
                profile = self.final_pending_override or self.pending
                return self._profile_response(profile, request)
            if self.state == "final_active":
                profile = self.final_active_override or self.active
                return self._profile_response(profile, request)
            return _problem(404, "not_found")
        return _problem(404, "not_found")


class FakeAdmin:
    def __init__(self, device_id: str, password: str) -> None:
        self.device_id = device_id
        self.password = password
        self.calls: list[tuple[str, str, dict[str, str]]] = []
        self.fail_login = False
        self.session_cookie = "synthetic-profile-session-cookie"

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.calls.append((request.method, request.url.path, dict(request.headers)))
        if request.method == "POST" and request.url.path == "/api/v1/session":
            if self.fail_login:
                return _problem(401, "invalid_credentials")
            if request.headers.get("origin") != actor.ADMIN_ORIGIN:
                return _problem(403, "origin_mismatch")
            body = json.loads(request.content)
            if body.get("password") != self.password:
                return _problem(401, "invalid_credentials")
            return httpx.Response(
                200,
                json={"authenticated": True, "fresh": True, "csrf": "synthetic-csrf-marker"},
                headers={
                    "Content-Type": "application/json",
                    "Cache-Control": "no-store",
                    "Set-Cookie": f"mesh_admin_session={self.session_cookie}; Path=/; HttpOnly",
                },
            )
        if request.method == "GET" and request.url.path == "/api/v1/session":
            if f"mesh_admin_session={self.session_cookie}" not in request.headers.get("cookie", ""):
                return _problem(401, "session_invalid")
            return httpx.Response(
                200,
                json={"authenticated": True, "device": {"id": self.device_id}},
                headers={"Cache-Control": "no-store"},
            )
        return _problem(404, "not_found")


def _write_hosts(path: Path, *, admin: str | None = None) -> None:
    lines = ["127.0.0.1 localhost", "172.18.0.2 hs.example.test", "172.18.0.2 mesh.example.test"]
    if admin:
        lines.append(f"{admin} admin.example.test")
        lines.append(f"{admin} internal.example.test")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _actor(tmp_path: Path, portal: FakePortal, *, probe_status: int = 404, admin: FakeAdmin | None = None):
    now = _now()
    bundle = portal.bundle
    locator = _locator(bundle)
    portal_client = httpx.Client(
        transport=httpx.MockTransport(portal.handler),
        base_url=actor.PORTAL_ORIGIN,
    )
    admin_fake = admin or FakeAdmin(DEVICE_ID, ADMIN_PASSWORD)
    hosts = tmp_path / "hosts"
    _write_hosts(hosts)
    instance = actor.ProfilesActor(
        client=portal_client,
        admin_client_factory=lambda: httpx.Client(
            transport=httpx.MockTransport(admin_fake.handler), base_url=actor.ADMIN_ORIGIN
        ),
        underlay="172.18.0.2",
        locator=locator,
        device_id=DEVICE_ID,
        state_root=tmp_path / "state",
        underlay_probe=lambda _underlay: probe_status,
        clock=lambda: now,
        hosts_path=hosts,
    )
    return instance, portal, admin_fake, hosts, now


def test_actor_join_final_egress_and_admin_flow_is_secret_safe(tmp_path: Path) -> None:
    portal = FakePortal(_bundle(_now()))
    instance, portal, admin, hosts, _now_ts = _actor(tmp_path, portal)
    try:
        assert instance.join() == {"ok": True, "phase": "join"}
        assert not (tmp_path / "auth").exists()
        state_file = tmp_path / "state" / DEVICE_ID / "profile.json"
        stored = json.loads(state_file.read_text(encoding="utf-8"))
        assert stored["profile"]["phase"] == "join"
        assert "auth_key" not in stored["profile"]
        if os.name != "nt":
            assert stat.S_IMODE(state_file.stat().st_mode) == 0o600
        assert "membership_key" not in json.dumps(stored)
        assert "token" not in stored["profile"]

        portal.state = "final_pending"
        _write_hosts(hosts, admin=CONTROL_V4)
        assert instance.final(
            ipv4=CLIENT_V4, ipv6=CLIENT_V6, control_address=CONTROL_V4, egress_available=False
        ) == {"ok": True, "phase": "final", "egress_available": False}
        assert instance.stable() == {"ok": True, "status": 304}
        assert stored_phase(state_file) == "final"
        assert instance.admin(ADMIN_PASSWORD) == {"ok": True, "admin_overlay": True}
        assert any(method == "POST" and path == "/api/v1/session" for method, path, _ in admin.calls)

        portal.state = "final_active"
        assert instance.final(
            ipv4=CLIENT_V4, ipv6=CLIENT_V6, control_address=CONTROL_V4, egress_available=True
        ) == {"ok": True, "phase": "final", "egress_available": True}
        assert instance.stable() == {"ok": True, "status": 304}
        state = json.loads(state_file.read_text(encoding="utf-8"))
        assert state["profile"]["egress_available"] is True
        assert "auth_key" not in state["profile"]
        previous = json.loads((tmp_path / "state" / DEVICE_ID / "previous.json").read_text(encoding="utf-8"))
        assert previous["profile"]["phase"] == "final"
    finally:
        instance.close()


def stored_phase(state_file: Path) -> str:
    return json.loads(state_file.read_text(encoding="utf-8"))["profile"]["phase"]


def test_actor_rejects_exposed_underlay_admin_and_bad_metadata(tmp_path: Path) -> None:
    portal = FakePortal(_bundle(_now()))
    instance, _portal, _admin, _hosts, _ts = _actor(tmp_path, portal, probe_status=200)
    try:
        with pytest.raises(actor.ActorError) as exc:
            instance.join()
        assert exc.value.code == "admin_underlay_exposed"
    finally:
        instance.close()


def test_actor_rejects_replay_200_and_wrong_header_shape(tmp_path: Path) -> None:
    portal = FakePortal(_bundle(_now()))
    portal.replay_mode = "accept"
    instance, _portal, _admin, _hosts, _ts = _actor(tmp_path, portal)
    try:
        with pytest.raises(actor.ActorError) as exc:
            instance.join()
        assert exc.value.code == "bootstrap_replay_not_rejected"
        assert not (tmp_path / "auth").exists()
        assert "SECRET" not in str(exc.value)
    finally:
        instance.close()


def test_actor_rejects_unexpected_server_payload_without_echo(tmp_path: Path) -> None:
    portal = FakePortal(_bundle(_now()))
    portal.fail_route = "lookup-secret"
    instance, _portal, _admin, _hosts, _ts = _actor(tmp_path, portal)
    try:
        with pytest.raises(actor.ActorError) as exc:
            instance.join()
        assert exc.value.code in ("bootstrap_lookup_invalid", "bundle_invalid")
        assert "SECRET" not in str(exc.value)
    finally:
        instance.close()


def test_actor_verifies_bundle_signature_and_rejects_tampering(tmp_path: Path) -> None:
    portal = FakePortal(_bundle(_now()))
    portal.tamper_bundle = True
    instance, _portal, _admin, _hosts, _ts = _actor(tmp_path, portal)
    try:
        with pytest.raises(actor.ActorError) as exc:
            instance.join()
        assert exc.value.code == "bundle_invalid"
        assert not (tmp_path / "auth").exists()
    finally:
        instance.close()


def test_actor_rejects_admin_hosts_not_overlay(tmp_path: Path) -> None:
    portal = FakePortal(_bundle(_now()))
    instance, portal, _admin, hosts, _ts = _actor(tmp_path, portal)
    try:
        instance.join()
        portal.state = "final_pending"
        _write_hosts(hosts, admin="172.18.0.2")
        assert instance.final(
            ipv4=CLIENT_V4, ipv6=CLIENT_V6, control_address=CONTROL_V4, egress_available=False
        )["phase"] == "final"
        with pytest.raises(actor.ActorError) as exc:
            instance.admin(ADMIN_PASSWORD)
        assert exc.value.code == "admin_not_overlay"
    finally:
        instance.close()


@pytest.mark.parametrize(
    ("mutate", "code"),
    [
        (lambda p: p["inbounds"][0].update(address=["100.64.0.11/32"]), "link_only_invalid"),
        (lambda p: p.update(routes=["0.0.0.0/0"]), "link_only_invalid"),
        (lambda p: p.update(auth_key="wrong-auth-key"), "auth_key_invalid"),
        (lambda p: p.update(egress_available=True), "join_profile_invalid"),
        (lambda p: p["inbounds"][0].update(auto_route=True), "link_only_invalid"),
    ],
)
def test_join_profile_validation_is_strict(tmp_path: Path, mutate, code: str) -> None:
    now = _now()
    bundle = _bundle(now)
    profile = _join_profile(bundle)
    mutate(profile)
    with pytest.raises(actor.ActorError) as exc:
        actor.validate_join_profile(profile, bundle=bundle, expect_auth_key=True)
    assert exc.value.code == code


def test_final_profile_validation_dual_stack_prefix_and_egress() -> None:
    now = _now()
    bundle = _bundle(now)
    pending = _final_profile(bundle, egress=False)
    active = _final_profile(bundle, egress=True)
    state_dir = f"/var/lib/ownmesh/client/{DEVICE_ID}"
    actor.validate_final_profile(
        pending, bundle=bundle, state_directory=state_dir,
        ipv4=CLIENT_V4, ipv6=CLIENT_V6, control_address=CONTROL_V4, egress_available=False,
    )
    actor.validate_final_profile(
        active, bundle=bundle, state_directory=state_dir,
        ipv4=CLIENT_V4, ipv6=CLIENT_V6, control_address=CONTROL_V4, egress_available=True,
    )
    for mutate, expected in [
        (lambda p: p.update(addresses=[CLIENT_V4, "fd00:64::11"]), "prefix_invalid"),
        (lambda p: p.update(addresses=["100.65.0.11", CLIENT_V6]), "prefix_invalid"),
        (lambda p: p.update(addresses=[CLIENT_V4]), "address_pairing_invalid"),
        (lambda p: p.update(addresses=["100.128.0.11", CLIENT_V6]), "prefix_invalid"),
        (lambda p: p["outbounds"].append({"type": "egress", "tag": "egress"}), "egress_profile_invalid"),
        (lambda p: p.update(egress=None), "egress_profile_invalid"),
        (lambda p: p.update(pins=[]), "egress_profile_invalid"),
        (lambda p: p.update(dns_rules=[]), "final_profile_invalid"),
    ]:
        profile = _final_profile(bundle, egress=True)
        mutate(profile)
        with pytest.raises(actor.ActorError) as exc:
            actor.validate_final_profile(
                profile, bundle=bundle, state_directory=state_dir,
                ipv4=CLIENT_V4, ipv6=CLIENT_V6, control_address=CONTROL_V4, egress_available=True,
            )
        assert exc.value.code == expected
    with pytest.raises(actor.ActorError) as exc:
        actor.validate_final_profile(
            pending, bundle=bundle, state_directory=state_dir,
            ipv4=CLIENT_V4, ipv6=CLIENT_V6, control_address=CONTROL_V4, egress_available=True,
        )
    assert exc.value.code == "egress_profile_invalid"


def test_profile_state_store_is_atomic_private_and_rejects_cross_generation(tmp_path: Path) -> None:
    bundle = _bundle(_now())
    store = actor.ProfileStateStore(tmp_path / "store")
    join = _join_profile(bundle)
    final = _final_profile(bundle, egress=False)
    active = _final_profile(bundle, egress=True)
    assert store.persist(join, etag='"join"')["previous_phase"] is None
    stored = store.load(DEVICE_ID)
    assert stored is not None and stored["profile"]["phase"] == "join"
    assert "auth_key" not in stored["profile"]
    if os.name != "nt":
        assert stat.S_IMODE(store._profile_path(DEVICE_ID).stat().st_mode) == 0o600
    assert store.persist(final, etag='"pending"')["previous_phase"] == "join"
    previous = json.loads((tmp_path / "store" / DEVICE_ID / "previous.json").read_text(encoding="utf-8"))
    assert previous["profile"]["phase"] == "join"
    assert store.persist(active, etag='"active"')["previous_phase"] == "final"
    assert store.load(DEVICE_ID)["profile"]["egress_available"] is True
    bad = json.loads(json.dumps(active))
    bad["state_directory"] = "/var/lib/ownmesh/client/dev_other"
    with pytest.raises(actor.ActorError) as exc:
        store.persist(bad, etag='"bad"')
    assert exc.value.code == "profile_state_invalid"
    store._profile_path(DEVICE_ID).write_text("{not-json", encoding="utf-8")
    with pytest.raises(actor.ActorError) as exc:
        store.load(DEVICE_ID)
    assert exc.value.code == "profile_state_invalid"


def test_preflight_checks_isolated_network_and_hosts(tmp_path: Path) -> None:
    proc = tmp_path / "proc"
    proc.mkdir()
    (proc / "route").write_text(
        "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n"
        "eth0\t00000000\t0100000A\t0003\t0\t0\t0\t00000000\t0\t0\t0\n",
        encoding="ascii",
    )
    hosts = tmp_path / "hosts"
    ca = tmp_path / "ca.crt"
    ca.write_text("synthetic", encoding="utf-8")
    _write_hosts(hosts)
    with pytest.raises(actor.ActorError) as exc:
        actor._preflight(proc, hosts, ca)
    assert exc.value.code == "unsafe_environment"
    (proc / "route").write_text(
        "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n"
        "eth0\t0002A8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n",
        encoding="ascii",
    )
    (proc / "ipv6_route").write_text(
        "0" * 32 + " 00 " + "0" * 32 + " 00 " + "0" * 32 + " 00000000 00000000 00000000 00200200 lo\n",
        encoding="ascii",
    )
    assert actor._preflight(proc, hosts, ca) == "172.18.0.2"
    hosts.write_text("127.0.0.1 localhost\n172.18.0.2 mesh.example.test\n", encoding="utf-8")
    with pytest.raises(actor.ActorError) as exc:
        actor._preflight(proc, hosts, ca)
    assert exc.value.code == "unsafe_environment"
    hosts.write_text(
        "127.0.0.1 localhost\n172.18.0.2 hs.example.test\n172.18.0.2 mesh.example.test\n"
        "172.18.0.2 admin.example.test\n",
        encoding="utf-8",
    )
    with pytest.raises(actor.ActorError) as exc:
        actor._preflight(proc, hosts, ca)
    assert exc.value.code == "unsafe_environment"


def test_serve_protocol_is_secret_free_and_fixed_code(tmp_path: Path) -> None:
    portal = FakePortal(_bundle(_now()))
    admin = FakeAdmin(DEVICE_ID, ADMIN_PASSWORD)
    hosts = tmp_path / "hosts"
    _write_hosts(hosts)
    messages = [
        {"op": "init", "locator": _locator(portal.bundle), "device": DEVICE_ID},
        {"op": "join"},
        {"op": "finish"},
    ]
    inp = io.StringIO("\n".join(json.dumps(m) for m in messages) + "\n")
    out = io.StringIO()
    rc = actor.serve(
        inp, out,
        client_factory=lambda: httpx.Client(
            transport=httpx.MockTransport(portal.handler), base_url=actor.PORTAL_ORIGIN
        ),
        admin_client_factory=lambda: httpx.Client(
            transport=httpx.MockTransport(admin.handler), base_url=actor.ADMIN_ORIGIN
        ),
        preflight=lambda: "172.18.0.2",
        underlay_probe=lambda _u: 404,
        state_root=tmp_path / "state",
        clock=lambda: _now(),
        hosts_path=hosts,
    )
    lines = [json.loads(line) for line in out.getvalue().splitlines()]
    assert rc == 0
    assert lines == [{"ok": True}, {"ok": True, "phase": "join"}, {"ok": True}]
    combined = out.getvalue()
    for secret in (ADMIN_PASSWORD, TOKEN, MEMBERSHIP_KEY, _locator(portal.bundle)):
        assert secret not in combined

    out = io.StringIO()
    secret_input = (
        '{"op":"init","locator":"ownmesh://join/v1?SECRET-LOCATOR","device":"dev_profile0"}\n'
        '{"op":"join"}\n'
    )
    rc = actor.serve(
        io.StringIO(secret_input), out,
        client_factory=lambda: httpx.Client(),
        preflight=lambda: "172.18.0.2",
        underlay_probe=lambda _u: 404,
        state_root=tmp_path / "state2",
        hosts_path=hosts,
    )
    assert rc == 1
    assert "SECRET" not in out.getvalue()
    assert [json.loads(line) for line in out.getvalue().splitlines()] == [
        {"ok": True},
        {"ok": False, "error": "bootstrap_lookup_invalid"},
    ]

    # Unknown/extra fields and secret-bearing actor responses are rejected.
    class BadWorker:
        def request(self, message: dict[str, Any], timeout: float | None = None) -> dict[str, Any]:
            del timeout
            if message["op"] == "init":
                return {"ok": True, "auth_key": "SECRET-ACTOR-OUTPUT"}
            return {"ok": True}

    session = __import__("smoke_profiles").ProfileSession(role="test", worker=BadWorker())
    with pytest.raises(__import__("smoke_profiles").ProfilesSmokeError) as exc:
        session.init(locator="ownmesh://join/v1?x", device_id=DEVICE_ID)
    assert str(exc.value) == "profile protocol error"
    assert "SECRET" not in str(exc.value)
