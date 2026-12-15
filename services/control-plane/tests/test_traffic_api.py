"""Admin gate, conditional traffic responses, SSE replay and post-commit semantics."""

import asyncio
import json
import threading
from contextlib import asynccontextmanager, suppress

import pytest
from sqlalchemy import update
from starlette.requests import ClientDisconnect
from support import make_harness

from app.db import schema
from app.runtime import InMemoryRateLimiter
from app.services import auth, ops, traffic
from app.services.events import EventHub
from app.services.store import bump_rev
from app.services.streams import TrafficResponse

PATH = "/api/v1/traffic"
STREAM = PATH + "/stream"


@pytest.fixture
def lab(tmp_path):
    h = make_harness(tmp_path)
    h.login_admin_and_get_csrf()
    with h.db.write() as conn:
        conn.execute(update(schema.egress_registration).values(
            phase="active", addresses_json='["100.64.0.1"]', metrics_url="https://100.64.0.1:9100/traffic",
            metrics_port=9100, node_id="11", registered_at=h.now - 60, transport="both",
            metrics_spki_sha256="M" * 43, spki_sha256="H" * 43, pin_set_json=json.dumps(["H" * 43]),
        ))
    try:
        yield h
    finally:
        h.runtime.close()


def feed(lab):
    now = lab.now // 2 * 2
    for i in range(3):
        at = now - 4 + i * 2
        packet = {
            "at": at, "generation": "gen", "clock": float(at),
            "counters": {"socks": {"100.64.0.10": {"rx": i * 35, "tx": 2 * i}}},
            "cycle": {"start": at - 60, "end": at + 100, "quota_bytes": 0}, "earlier": [],
        }
        assert traffic.ingest(lab.runtime, packet, now=now) == at
        lab.runtime.hub.sample(at, traffic.query(lab.runtime))
    return now


def test_traffic_gate_validation_etags_and_overview(lab):
    for path in [PATH, STREAM]:
        for client in (lab.ops, lab.egress, lab.portal, lab.internal):
            assert client.get(path).status_code == 404
        assert lab.fresh_uds_client("admin.example.test").get(path).status_code == 401
    assert lab.admin.get(PATH).json()["code"] == "traffic_unavailable"
    assert lab.admin.get(PATH + "?range=5m").json()["points"][-1]["upload_bps"] is None
    assert lab.admin.get(PATH + "?range=5m&range=24h").status_code == 400
    assert lab.admin.get(PATH + "?extra=1").status_code == 400
    assert lab.admin.get(PATH + "?source=bad").status_code == 422
    assert lab.admin.get(STREAM, headers={"Last-Event-ID": "-1"}).status_code == 400
    assert lab.admin.get(STREAM + "?device=test").status_code == 400
    assert lab.admin.get("/api/v1/overview").json()["traffic"]["available"] is False
    feed(lab)
    live = lab.admin.get(PATH + "?source=socks")
    assert live.json()["current"]["upload_bps"] == 18
    assert live.headers["cache-control"] == "private, no-cache"
    headers = {"If-None-Match": "W/" + live.headers["etag"]}
    cached = lab.admin.get(PATH + "?source=socks", headers=headers)
    assert cached.status_code == 304 and not cached.content
    assert lab.admin.get(PATH + "?source=hy2", headers=headers).status_code == 200
    assert lab.admin.get("/api/v1/overview").json()["traffic"]["upload_bytes"] == 70
    assert lab.admin.get(PATH + "?range=5m&source=socks").json()["total"]["download_bytes"] == 4


def test_post_commit_only(lab):
    hub = lab.runtime.hub
    count = len(hub.events)
    with pytest.raises(ValueError), lab.db.write() as conn:
        bump_rev(conn, "inventory_rev")
        raise ValueError
    with lab.db.write() as conn:
        bump_rev(conn, "policy_rev")
        rev = bump_rev(conn, "policy_rev")
        assert len(hub.events) == count
    assert len(hub.events) == count + 1
    assert hub.events[-1]["rev"] == {"policy": rev}
    with lab.db.write() as conn:
        bump_rev(conn, "verifier_rev")
    assert len(hub.events) == count + 1


@asynccontextmanager
async def connection(lab, last=None):
    token = lab.admin.cookies.get(auth.SESSION_COOKIE)
    headers = [(b"x-forwarded-for", b"100.64.0.10"), (b"host", b"admin.example.test"), (b"cookie", f"{auth.SESSION_COOKIE}={token}".encode())]
    if last is not None:
        headers.append((b"last-event-id", str(last).encode()))
    scope = {
        "type": "http", "asgi": {"version": "3.0", "spec_version": "2.4"}, "http_version": "1.1",
        "method": "GET", "scheme": "https", "server": ("admin.example.test", 443), "client": ("127.0.0.1", 0),
        "path": STREAM, "query_string": b"", "headers": headers,
    }
    messages = asyncio.Queue(maxsize=1)

    async def recv():
        await asyncio.Future()

    async def read():
        return await asyncio.wait_for(messages.get(), 3)

    task = asyncio.create_task(lab.admin.app(scope, recv, messages.put))
    try:
        yield read
    finally:
        task.cancel()
        with suppress(asyncio.CancelledError):
            await task


def test_stream_replay_invalidation_and_revocation(lab):
    async def check():
        at = feed(lab)
        async with connection(lab, at - 4) as read:
            start = await read()
            assert start["status"] == 200
            headers = dict(start["headers"])
            assert headers[b"content-type"].startswith(b"text/event-stream")
            assert headers[b"cache-control"] == b"no-store" and headers[b"x-accel-buffering"] == b"no"
            assert (await read())["body"] == b"retry: 3000\n\n"
            for epoch in (at - 2, at):
                assert (await read())["body"].startswith(f"id: {epoch}\nevent: traffic\n".encode())
            async with connection(lab) as other:
                error = await other()
                assert error["status"] == 429 and dict(error["headers"])[b"retry-after"] == b"3"
                assert json.loads((await other())["body"])["code"] == "stream_limit_reached"

            def change():
                with lab.db.write() as conn:
                    bump_rev(conn, "inventory_rev")

            await asyncio.to_thread(change)
            message = (await read())["body"]
            assert message.startswith(b"event: invalidate") and b'"inventory"' in message
            with lab.db.write() as conn:
                conn.execute(update(schema.sessions).values(revoked_at=lab.now))
            lab.runtime.hub.publish(["access"], {"access": 1})
            assert b'"session_invalid"' in (await read())["body"]
            assert not (await read())["more_body"]
        assert not lab.runtime.hub.streams
        assert lab.runtime.hub.disconnects["session_invalid"] == 1

    asyncio.run(check())


def test_stream_admission_retries_a_concurrent_publish_off_loop(lab, monkeypatch):
    main_thread = threading.get_ident()
    at = feed(lab)
    original = traffic.query
    reads = []

    async def check():
        loop = asyncio.get_running_loop()

        def delayed_read(runtime):
            assert main_thread != threading.get_ident()
            snapshot = original(runtime)
            reads.append(snapshot)
            if len(reads) == 1:
                loop.call_soon_threadsafe(runtime.hub._reset_traffic)
            return snapshot

        monkeypatch.setattr(traffic, "query", delayed_read)
        async with connection(lab, at - 2) as read:
            assert (await read())["status"] == 200
            assert len(reads) == 2
            assert b"retry:" in (await read())["body"]
            assert (await read())["body"].startswith(b"event: reset")
            assert (await read())["body"].startswith(f"id: {at}\n".encode())

    asyncio.run(check())


def test_endpoint_change_discards_live_replay_only_after_commit(lab):
    async def check():
        at = feed(lab)
        hub = lab.runtime.hub
        async with connection(lab, at) as read:
            assert (await read())["status"] == 200
            assert b"retry:" in (await read())["body"]
            with pytest.raises(ValueError), lab.db.write() as conn:
                conn.info["ownmesh_revisions"]["traffic_reset"] = 1
                raise ValueError("rollback")
            assert len(hub.replay(at - 4, (at, {}))) == 2
            with lab.db.write() as conn:
                conn.execute(schema.traffic_latest.delete())
                conn.info["ownmesh_revisions"]["traffic_reset"] = 1
            assert (await read())["body"].startswith(b"event: reset")
            assert not (await read())["more_body"]
        assert not hub.streams and not hub._history and hub._size == 0
        hub.sample(at + 2, {})
        assert hub.replay(at - 4, (at + 2, {}))[0].startswith(b"event: reset")

    asyncio.run(check())


def test_reset_cancellation_and_slow_consumer(lab):
    async def check():
        at = feed(lab)
        hub = lab.runtime.hub
        async with connection(lab, at - 16) as read:
            assert (await read())["status"] == 200
            assert b"retry:" in (await read())["body"]
            assert (await read())["body"].startswith(b"event: reset")
            assert (await read())["body"].startswith(f"id: {at}\n".encode())
        assert not hub.streams
        async with connection(lab, at) as read:
            assert (await read())["status"] == 200
            assert b"retry:" in (await read())["body"]
            for i in range(5):
                hub.publish(["policy"], {"policy": i})
            assert b'"stream_overflow"' in (await read())["body"]
            assert not (await read())["more_body"]
        assert not hub.streams
        assert hub.disconnects["stream_overflow"] == 1

    asyncio.run(check())
    assert 'ownmesh_sse_disconnects_total{reason="stream_overflow"} 1' in lab.ops.get("/metrics").text


def test_limits_freeze_empty_start_and_shutdown(lab):
    async def check():
        lab.settings.traffic.max_streams = 1
        hub = lab.runtime.hub
        first = hub.reserve("other-session", lab.settings.traffic)
        async with connection(lab) as read:
            assert (await read())["status"] == 429
        hub.release("other-session")
        hub.suspended = True
        async with connection(lab) as read:
            assert (await read())["status"] == 200
            assert b"retry:" in (await read())["body"]
            assert hub.publish(["access"], {"access": 9}) is None
            hub.sample(4, {})
            hub.suspended = False
            hub.shutdown()
            assert not (await read())["more_body"]
        assert not hub.streams
        assert first.queue.empty()

    asyncio.run(check())


def test_bounded_history_and_duplicate_epoch():
    hub = EventHub()
    for epoch in range(34):
        hub.sample(epoch, {"stale": False})
    hub.sample(33, {"stale": False})
    assert hub.replay(1, (33, {}))[0].startswith(b"event: reset")
    assert len(hub.replay(2, (33, {}))) == 31
    assert hub.replay(33, (33, {})) == []
    assert hub.replay(34, (33, {}))[0].startswith(b"event: reset")
    assert hub.replay(2, None)[0].startswith(b"event: reset")
    assert hub.replay(None, None) == []

@pytest.mark.parametrize("route", [STREAM, PATH, "/api/v1/session", "/api/v1/devices"])
def test_cookie_bound_to_rightmost_adopted_source(lab, route):
    lab.seed_device("second", device_id="dev_other", ipv4="100.64.0.21")
    denied = lab.admin.get(PATH, headers={"X-Forwarded-For": "100.64.0.10, 100.64.0.90"})
    assert denied.status_code == 403 and denied.json()["code"] == "source_not_enrolled"
    assert lab.admin.get("/api/v1/session").json()["authenticated"]
    stolen = lab.admin.get(route, headers={"X-Forwarded-For": "100.64.0.10, 100.64.0.21"})
    assert stolen.status_code == 401 and stolen.json()["code"] == "session_invalid"
    assert not lab.runtime.hub.streams
    assert lab.admin.get(PATH).status_code == 401


def test_active_stream_stops_when_address_changes(lab):
    async def check():
        async with connection(lab) as read:
            assert (await read())["status"] == 200
            assert b"retry:" in (await read())["body"]
            with lab.db.write() as conn:
                conn.execute(update(schema.devices).where(
                    schema.devices.c.ipv4 == "100.64.0.10"
                ).values(ipv4="100.64.0.99"))
                bump_rev(conn, "inventory_rev")
            assert b"session_invalid" in (await read())["body"]
            assert not (await read())["more_body"]

    asyncio.run(check())


def test_blocked_transport_releases_slot(lab):
    async def check():
        token = lab.admin.cookies.get(auth.SESSION_COOKIE)
        ctx = auth.bound_session(lab.runtime, token, "100.64.0.10", lab.now)
        response = await TrafficResponse.prepare(lab.runtime, ctx, None)
        response.send_timeout = 0.05

        async def stuck(message):
            if message["type"] == "http.response.body":
                await asyncio.Future()

        with pytest.raises(ClientDisconnect):
            await asyncio.wait_for(response({"type": "http", "asgi": {"spec_version": "2.4"}}, None, stuck), 2)
        assert not lab.runtime.hub.streams
        assert lab.runtime.hub.disconnects["send_timeout"] == 1
    asyncio.run(check())


def test_freeze_renewed_between_expiry_read_and_writer(lab, monkeypatch):
    ts = lab.now
    identifier = "a" * 32
    ops.freeze(lab.runtime, identifier, 60, now=ts - 80)
    real_write = lab.db.write
    renewed = False

    def write(**kwargs):
        nonlocal renewed
        if not renewed:
            renewed = True
            ops.freeze(lab.runtime, identifier, 90, now=ts)
        return real_write(**kwargs)

    monkeypatch.setattr(lab.db, "write", write)
    assert ops.active_freeze(lab.runtime, now=ts)["expires_at"] == ts + 90
    assert lab.runtime.hub.suspended
    assert ops.active_freeze(lab.runtime, now=ts + 91) is None
    assert not lab.runtime.hub.suspended


def test_portal_usage_shares_budget_and_caps_unique_scopes(lab):
    lab.settings.rate_limit.portal_per_token = 2
    token = "b" * 43
    assert lab.portal.get("/usage/" + token).status_code == 404
    assert lab.portal.get("/sub/" + token).status_code == 404
    result = lab.portal.get("/usage/" + token)
    assert result.status_code == 429 and int(result.headers["retry-after"]) > 0
    limiter = InMemoryRateLimiter(capacity=2)
    assert limiter.hit("one", 1, 10, now=1)[0]
    assert limiter.hit("two", 1, 10, now=1)[0]
    assert not limiter.hit("three", 1, 10, now=2)[0]
    assert not limiter.hit("one", 1, 10, now=2)[0]
    assert limiter.hit("three", 1, 10, now=10)[0]
