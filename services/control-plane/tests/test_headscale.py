"""Headscale 0.27 grpc-gateway shapes and failure boundaries, without external traffic."""

from __future__ import annotations

import asyncio
import json
import os
import time
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest
from sqlalchemy import select
from support import make_harness, mutation_headers

from app.adapters.headscale import HeadscaleClient, PreauthSubmission, user_for_device
from app.config import make_test_config
from app.db import schema
from app.errors import ProblemError
from app.first_device import issue_first_device
from app.runtime import Runtime
from app.services import ops
from app.services.headscale_jobs import dispatch_headscale, reconcile_join
from app.services.secrets import SecretsError

REAL = {"development": {"fake_headscale": False}, "headscale": {"base_url": "http://127.0.0.1:8080"}}
DEVICE = "dev_012345abcdef"
USER = {"id": "7", "name": user_for_device(DEVICE)}
NODE = {
    "id": "23",
    "user": USER,
    "ipAddresses": ["100.64.0.42", "fd7a:115c:a1e0::42"],
    "preAuthKey": {"id": "15", "key": "not-for-export"},
    "name": "untrusted-client-name",
}
AUTH = "synthetic-test-only-" + "a" * 32
MEMBERSHIP = "b" * 48


def write_key(root: Path) -> Path:
    path = root / "secrets" / "headscale.api_key"
    path.parent.mkdir(exist_ok=True)
    path.write_text(AUTH + "\n", encoding="ascii")
    path.chmod(0o400)
    return path


def adapter(tmp_path, handler, **config):
    write_key(tmp_path)
    settings = make_test_config(tmp_path, {**REAL, "headscale": {**REAL["headscale"], **config}})
    return HeadscaleClient(settings, transport=httpx.MockTransport(handler))


def test_api_key_required_without_fallback(tmp_path):
    cfg = make_test_config(tmp_path, REAL)
    with pytest.raises(SecretsError):
        HeadscaleClient(cfg)
    path = write_key(tmp_path)
    path.chmod(0o600)
    if os.name == "posix":
        with pytest.raises(SecretsError):
            HeadscaleClient(cfg)
    path.write_bytes(b"test\ninjected-header" * 2)
    path.chmod(0o400)
    with pytest.raises(SecretsError):
        HeadscaleClient(cfg)


def test_explicitly_disabled_is_not_a_fake(tmp_path):
    h = make_harness(tmp_path, overrides={"development": {"fake_headscale": False}})
    with pytest.raises(RuntimeError):
        _ = h.runtime.fake_headscale
    submission = PreauthSubmission()
    with pytest.raises(ProblemError, match="headscale_unavailable") as exc:
        asyncio.run(h.runtime.headscale.create_preauth_key(DEVICE, submission=submission))
    assert exc.value.code == "headscale_unavailable"
    assert not submission.may_have_sent
    assert h.ops.get("/readyz").json()["dependencies"]["headscale"] == "disabled"


def test_pre_send_failure_marker_requires_send_boundary_not_status_code(tmp_path):
    pre_dir = tmp_path / "pre"
    pre_dir.mkdir()
    pre_calls = []

    def pre_handler(request):
        pre_calls.append((request.method, request.url.path))
        return httpx.Response(502, text=AUTH)

    pre = adapter(pre_dir, pre_handler)
    pre_submission = PreauthSubmission()
    with pytest.raises(ProblemError) as pre_exc:
        asyncio.run(pre.create_preauth_key(DEVICE, submission=pre_submission))
    assert pre_exc.value.code == "headscale_unavailable"
    assert not pre_submission.may_have_sent
    assert pre_calls == [("GET", "/api/v1/user")]

    post_dir = tmp_path / "post"
    post_dir.mkdir()
    post_calls = []

    def post_handler(request):
        post_calls.append((request.method, request.url.path))
        if request.method == "GET":
            return httpx.Response(200, json={"users": [USER]})
        return httpx.Response(502, text=AUTH)

    post = adapter(post_dir, post_handler)
    post_submission = PreauthSubmission()
    with pytest.raises(ProblemError) as post_exc:
        asyncio.run(post.create_preauth_key(DEVICE, submission=post_submission))
    assert post_exc.value.code == "headscale_unavailable"
    assert post_submission.may_have_sent
    assert ("POST", "/api/v1/preauthkey") in post_calls

    lost_dir = tmp_path / "lost"
    lost_dir.mkdir()

    def lost_handler(request):
        if request.method == "GET":
            return httpx.Response(200, json={"users": [USER]})
        raise httpx.ReadTimeout("lost response")

    lost = adapter(lost_dir, lost_handler)
    lost_submission = PreauthSubmission()
    with pytest.raises(ProblemError) as lost_exc:
        asyncio.run(lost.create_preauth_key(DEVICE, submission=lost_submission))
    assert lost_exc.value.code == "headscale_timeout"
    assert lost_submission.may_have_sent


class Gateway:
    def __init__(self):
        self.users = []
        self.nodes = []
        self.keys = []
        self.calls = []
        self.drop_create_response = False
        self.down = False

    def __call__(self, request):
        assert request.headers["Authorization"] == "Bearer " + AUTH
        assert request.url.host == "127.0.0.1"
        assert AUTH not in str(request.url) and MEMBERSHIP not in str(request.url)
        url = request.url
        key = (request.method, url.path.removeprefix("/api/v1/"))
        self.calls.append(key)
        if self.down:
            return httpx.Response(502, text=AUTH)
        body = json.loads(request.content) if request.content else None
        match key:
            case "GET", "user":
                assert url.params["name"] == USER["name"]
                return httpx.Response(200, json={"users": self.users})
            case "POST", "user":
                assert body == {"name": USER["name"]} and not self.users
                self.users.append(USER)
                return httpx.Response(200, json={"user": USER})
            case "POST", "preauthkey":
                assert body["user"] == USER["id"] and body["reusable"] is False and body["ephemeral"] is False
                created = {
                    **body, "user": USER, "id": str(15 + len(self.keys)), "key": MEMBERSHIP, "used": False
                }
                self.keys.append(created)
                if self.drop_create_response:
                    raise httpx.ReadTimeout(AUTH)
                return httpx.Response(200, json={"preAuthKey": created})
            case "GET", "preauthkey":
                assert url.params["user"] == USER["id"]
                return httpx.Response(200, json={"preAuthKeys": self.keys})
            case "POST", "preauthkey/expire":
                assert body == {"user": USER["id"], "key": MEMBERSHIP}
                return httpx.Response(200, json={})
            case "GET", "node":
                assert url.params["user"] == USER["name"]
                return httpx.Response(200, json={"nodes": self.nodes})
            case "GET", "node/23":
                if self.nodes:
                    return httpx.Response(200, json={"node": self.nodes[0]})
            case "DELETE", "node/23":
                if self.nodes:
                    self.nodes.clear()
                    return httpx.Response(200, json={})
            case _:
                raise AssertionError(key)
        return httpx.Response(404, json={"code": 5, "message": "node not found"})


def test_user_and_node_identity_are_not_inferred_from_hostnames(tmp_path):
    gateway = Gateway()
    hs = adapter(tmp_path, gateway)

    async def run():
        async with hs:
            assert await hs.node_for_device(DEVICE) is None
            assert gateway.calls == [("GET", "user")]
            await hs.create_preauth_key(DEVICE)
            await hs.create_preauth_key(DEVICE)
            assert gateway.calls.count(("POST", "user")) == 1
            assert await hs.node_for_device(DEVICE) is None
            gateway.nodes = [NODE]
            node = await hs.node_for_device(DEVICE)
            assert node["id"] == "23" and node["preauth_id"] == "15" and "not-for-export" not in str(node)
            assert await hs.get_node("23") == node
            gateway.nodes.append({**NODE, "id": "24"})
            with pytest.raises(ProblemError, match="headscale_conflict"):
                await hs.node_for_device(DEVICE)
            gateway.nodes = [{**NODE, "user": {"id": "8", "name": "someone-else"}}]
            with pytest.raises(ProblemError, match="headscale_conflict"):
                await hs.node_for_device(DEVICE)
            gateway.nodes = [{**NODE, "expiry": "2020-01-01T00:00:00Z"}]
            assert await hs.get_node("23") is None
            await hs.delete_node("23")
            await hs.delete_node("23")
            assert await hs.get_node("23") is None
            gateway.users.append(USER)
            with pytest.raises(ProblemError, match="headscale_conflict"):
                await hs.create_preauth_key(DEVICE)
    asyncio.run(run())


@pytest.mark.parametrize("bad", [403, 500, 302, 200])
def test_fail_closed_no_redirect_and_breaker(tmp_path, bad):
    attempts = []

    def fail(request):
        attempts.append(request.url.host)
        return httpx.Response(bad, headers={"Location": "https://untrusted.example"}, text=AUTH)

    hs = adapter(tmp_path, fail)
    for _ in range(4):
        with pytest.raises(ProblemError) as exc:
            asyncio.run(hs.node_for_device(DEVICE))
        assert exc.value.code == "headscale_unavailable" and AUTH not in str(exc.value)
    assert attempts == ["127.0.0.1"] * 3
    assert hs.status == "degraded"


def test_only_get_retries_connect_failures(tmp_path):
    attempts = []

    def fail(request):
        attempts.append(request.method)
        if len(attempts) == 2:
            return httpx.Response(200, json={"users": [USER]})
        raise httpx.ConnectError("connection failed")

    hs = adapter(tmp_path, fail)
    with pytest.raises(ProblemError, match="headscale_unavailable"):
        asyncio.run(hs.create_preauth_key(DEVICE))
    assert attempts == ["GET", "GET", "POST"]


def test_deadline_applies_across_calls(tmp_path):
    async def slow(request):
        await asyncio.sleep(0.14)
        return httpx.Response(200, json={"users": [USER], "nodes": []})

    hs = adapter(tmp_path, slow, timeout_s=0.2)
    with pytest.raises(ProblemError, match="headscale_timeout"):
        asyncio.run(hs.node_for_device(DEVICE))


def real_harness(tmp_path):
    write_key(tmp_path)
    h = make_harness(tmp_path, overrides=REAL)
    assert isinstance(h.runtime.headscale, HeadscaleClient)
    gateway = Gateway()
    h.runtime.headscale = HeadscaleClient(h.settings, transport=httpx.MockTransport(gateway))
    h.seed_active_admin_source()
    h.seed_device("phone", device_id=DEVICE, kind="client", status="pending", platform="linux")
    csrf = h.admin_login()["csrf"]

    def action(name, *, key=None, **payload):
        headers = mutation_headers(h.admin_headers(csrf))
        if key is not None:
            headers["Idempotency-Key"] = key
        return h.admin.post(
            f"/api/v1/devices/{DEVICE}/actions", headers=headers, json={"action": name, **payload}
        )

    return h, gateway, action


def test_enroll_consume_recheck_revoke_and_dispatch(tmp_path):
    h, gateway, action = real_harness(tmp_path)
    result = action("enroll")
    assert result.status_code == 200
    bundle = result.json()["bundle"]
    assert bundle["membership_key"] == MEMBERSHIP
    sub = "/sub/" + bundle["token"]
    join = h.portal.get(sub, headers={"X-OwnMesh-Bootstrap": bundle["bootstrap_id"]})
    assert join.json()["phase"] == "join"
    gateway.nodes = [{**NODE, "preAuthKey": {"id": "14"}}]
    assert action("recheck").status_code == 409
    gateway.nodes = [NODE]
    assert action("recheck").json()["device"]["status"] == "active"
    final = h.portal.get(sub).json()
    assert final["phase"] == "final" and final["addresses"] == NODE["ipAddresses"]
    assert action("revoke", confirmation="phone").status_code == 200
    assert asyncio.run(dispatch_headscale(h.runtime))
    assert not gateway.nodes
    assert not asyncio.run(dispatch_headscale(h.runtime))


def test_open_circuit_defers_headscale_cleanup_without_consuming_retries(tmp_path, monkeypatch):
    h, gateway, action = real_harness(tmp_path)
    bundle = action("enroll").json()["bundle"]
    h.portal.get("/sub/" + bundle["token"], headers={"X-OwnMesh-Bootstrap": bundle["bootstrap_id"]})
    gateway.nodes = [NODE]
    assert action("recheck").json()["device"]["status"] == "active"

    clock = 100.0
    monkeypatch.setattr("app.adapters.headscale.time", SimpleNamespace(monotonic=lambda: clock, time=time.time))
    gateway.down = True
    for _ in range(3):
        failed = action("recheck")
        assert failed.status_code == 503
    gateway.down = False
    gateway.calls.clear()
    delay = h.settings.headscale.circuit_open_s
    assert int(failed.headers["Retry-After"]) == delay
    clock += 1.25
    assert int(action("recheck").headers["Retry-After"]) == delay - 1
    assert action("revoke", confirmation="phone").json()["device"]["status"] == "revoked"
    assert not asyncio.run(dispatch_headscale(h.runtime))
    jobs = schema.outbox_jobs
    query = select(jobs).where(jobs.c.kind == "headscale_delete_node")
    with h.db.read() as conn:
        job = conn.execute(query).one()
        assert job.state == "pending" and job.attempts == 0
    assert not gateway.calls

    clock = 100.0 + delay
    assert asyncio.run(dispatch_headscale(h.runtime, now=job.next_attempt_at + delay))
    assert gateway.calls == [("GET", "node/23"), ("DELETE", "node/23")]
    with h.db.read() as conn:
        job = conn.execute(query).one()
        assert job.state == "done" and job.attempts == 1


def test_ambiguous_preauth_commit_is_compensated_after_freeze(tmp_path):
    h, gateway, action = real_harness(tmp_path)
    gateway.drop_create_response = True
    r = action("enroll", key="recovery-intent")
    retry = action("enroll", key="recovery-intent")
    assert retry.status_code == 409 and retry.json()["code"] == "idempotency_conflict"
    assert r.status_code == 504 and AUTH not in r.text and MEMBERSHIP not in r.text
    assert gateway.calls.count(("POST", "preauthkey")) == 1
    with h.db.read() as conn:
        assert conn.scalar(select(schema.devices.c.status).where(schema.devices.c.id == DEVICE)) == "pending"
        assert conn.scalar(select(schema.bootstrap_bundles.c.bootstrap_id)) is None
        job = conn.execute(select(schema.outbox_jobs)).one()
        assert MEMBERSHIP not in job.payload_json and AUTH not in job.payload_json
    freeze_id = "1" * 32
    ops.freeze(h.runtime, freeze_id, 90)
    assert not asyncio.run(dispatch_headscale(h.runtime))
    ops.thaw(h.runtime, freeze_id)
    assert asyncio.run(dispatch_headscale(h.runtime))
    assert gateway.calls.count(("POST", "preauthkey/expire")) == 1
    assert h.ops.get("/readyz").status_code == 200


def test_pre_send_headscale_failure_releases_key_for_retry(tmp_path):
    h, gateway, action = real_harness(tmp_path)
    gateway.down = True
    first = action("enroll", key="pre-send-retry")
    assert first.status_code == 503 and first.json()["code"] == "headscale_unavailable"
    assert gateway.calls == [("GET", "user")]
    with h.db.read() as conn:
        assert not conn.execute(select(schema.idempotency_keys)).first()
        assert not conn.execute(select(schema.outbox_jobs)).first()

    gateway.down = False
    retry = action("enroll", key="pre-send-retry")
    assert retry.status_code == 200 and retry.json()["bundle"]
    assert gateway.calls.count(("POST", "preauthkey")) == 1
    with h.db.read() as conn:
        assert len(conn.execute(select(schema.bootstrap_bundles)).all()) == 1


def test_first_device_to_fresh_session_without_preexisting_admin(tmp_path, monkeypatch):
    write_key(tmp_path)
    h = make_harness(tmp_path, overrides=REAL)
    gateway = Gateway()

    def respond(request):
        # The normal device service, not this test, allocates the device ID.
        if request.method == "GET" and not gateway.users and request.url.path == "/api/v1/user":
            monkeypatch.setitem(USER, "name", request.url.params["name"])
        return gateway(request)

    h.runtime.headscale = HeadscaleClient(h.settings, transport=httpx.MockTransport(respond))

    def first(name="work-pc"):
        return asyncio.run(issue_first_device(h.runtime, name, "windows"))

    with pytest.raises(ProblemError, match="device_state_invalid"):
        first()
    h.seed_device("dev-control", device_id="dev_control", kind="infrastructure", ipv4="100.64.0.1")
    raw = first()
    bundle = json.loads(raw)
    assert user_for_device(bundle["device"]["id"]) == USER["name"]
    assert first() == raw and len(gateway.keys) == 1
    assert h.portal.get("/api/v1/bootstrap/" + bundle["bootstrap_id"]).content == raw
    with pytest.raises(ProblemError, match="conflict"):
        first("another-pc")
    assert not asyncio.run(reconcile_join(h.runtime))
    sub = "/sub/" + bundle["token"]
    assert h.portal.get(sub, headers={"X-OwnMesh-Bootstrap": bundle["bootstrap_id"]}).json()["phase"] == "join"
    with pytest.raises(ProblemError, match="device_state_invalid"):
        first()
    gateway.nodes = [{**NODE, "preAuthKey": {"id": "14"}}]
    cursor = asyncio.run(reconcile_join(h.runtime))
    assert cursor == bundle["device"]["id"]
    assert h.portal.get(sub).json()["phase"] == "join"
    gateway.nodes = [NODE]
    asyncio.run(reconcile_join(h.runtime, cursor))
    assert h.portal.get(sub).json()["phase"] == "final"
    with pytest.raises(ProblemError, match="conflict"):
        first()
    address = NODE["ipAddresses"][0]
    csrf = h.admin_login(ipv4=address)["csrf"]
    created = h.admin.post("/api/v1/devices", headers=mutation_headers(h.admin_headers(csrf, ipv4=address)),
                           json={"name": "second", "kind": "client"})
    assert created.status_code == 201


def test_local_operator_cannot_clear_freeze_or_enter_quarantine(tmp_path):
    h = make_harness(tmp_path)
    h.seed_device("dev-control", device_id="dev_control", kind="infrastructure", ipv4="100.64.0.1")
    ops.freeze(h.runtime, "e" * 32, 120)
    helper = Runtime.open(h.settings, service_start=False)
    try:
        with pytest.raises(ProblemError, match="maintenance_in_progress"):
            asyncio.run(issue_first_device(helper, "work-pc", "linux"))
        assert ops.active_freeze(h.runtime)
        ops.thaw(h.runtime, "e" * 32)
        ops.enter_quarantine(h.db, backup_id="backup_first")
        with pytest.raises(ProblemError, match="restore_quarantined"):
            asyncio.run(issue_first_device(helper, "work-pc", "linux"))
    finally:
        helper.close()
