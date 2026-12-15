"""Device-scoped retry semantics and the one-time credential boundary."""

from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
import json
from threading import Event

import pytest
from sqlalchemy import select, update

from app.db import schema
from app.errors import ProblemError
from app.services import devices, ops
from app.services.idempotency import PENDING_STALE_AFTER_S, RETENTION
from support import make_harness, mutation_headers


def setup(tmp_path):
    harness = make_harness(tmp_path)
    client, login = harness.login_admin_and_get_csrf()
    return harness, client, harness.admin_headers(login["csrf"])


def test_header_is_required_and_unambiguous(tmp_path):
    h, client, base = setup(tmp_path)
    h.seed_device("pending-phone", status="pending")
    for method, endpoint, body in [
        ("POST", "", {"name": "new-phone", "kind": "client"}),
        ("POST", "/pending-phone/actions", {"action": "enroll"}),
        ("DELETE", "/pending-phone", None),
    ]:
        for values in ([], ["short"], ["test+" * 2], ["x" * 129], ["valid-key-1", "valid-key-2"]):
            headers = [*base.items(), *(("Idempotency-Key", value) for value in values)]
            response = client.request(method, "/api/v1/devices" + endpoint, json=body, headers=headers)
            assert response.status_code == 400 and response.json()["code"] == "invalid_request"
    with h.db.read() as c:
        assert not c.execute(select(schema.idempotency_keys)).first()


def test_create_delete_replay_headers_conflict_and_expiration(tmp_path):
    h, client, base = setup(tmp_path)
    headers = mutation_headers(base)
    url = "/api/v1/devices"
    body = {"name": "phone-one", "kind": "client"}
    first = client.post(url, json=body, headers=headers)
    assert first.status_code == 201 and "Idempotent-Replayed" not in first.headers
    next_request = client.post(url, json=dict(reversed(list(body.items()))), headers=headers)
    assert next_request.status_code == 201 and next_request.content == first.content
    for name in ("Location", "ETag"):
        assert first.headers[name] == next_request.headers[name]
    assert next_request.headers["Idempotent-Replayed"] == "true"
    altered = {"name": "phone-two", "kind": "client"}
    conflict = client.post(url, json=altered, headers=headers)
    assert conflict.status_code == 409 and conflict.json()["code"] == "idempotency_conflict"
    path = first.headers["Location"]
    assert client.delete(path, headers=headers).json()["code"] == "idempotency_conflict"
    with h.db.write() as c:
        row = c.execute(select(schema.idempotency_keys)).one()
        assert row.expires_at - row.created_at == RETENTION == 86400
        assert row.key != headers["Idempotency-Key"]
        c.execute(update(schema.idempotency_keys).values(expires_at=h.now - 1))
    assert client.post(url, json=altered, headers=headers).status_code == 201
    delete_key = mutation_headers(base)
    first = client.delete(path, headers=delete_key)
    repeated = client.delete(path, headers=delete_key)
    assert first.status_code == repeated.status_code == 202
    assert first.content == repeated.content and repeated.headers["Idempotent-Replayed"] == "true"
    new_precondition = client.delete(path, headers={**delete_key, "If-Match": '"different"'})
    assert new_precondition.status_code == 409
    assert new_precondition.json()["code"] == "idempotency_conflict"


def test_secret_response_is_allowlisted_and_reauthenticated(tmp_path):
    h, client, base = setup(tmp_path)
    device = h.seed_device("phone-one", status="pending")
    url = f"/api/v1/devices/{device['id']}/actions"
    headers = mutation_headers(base)
    body = {"action": "enroll"}
    first = client.post(url, json=body, headers=headers)
    assert first.status_code == 200
    reply = first.json()
    assert reply["bundle"] and reply["locator"]
    assert client.post(url, json=body, headers={**headers, "X-CSRF-Token": "invalid"}).status_code == 403
    repeated = client.post(url, json=body, headers=headers)
    assert repeated.status_code == 200 and repeated.headers["Idempotent-Replayed"] == "true"
    assert repeated.json() == {"ok": True, "device": reply["device"], "replay_secret_omitted": True}
    with h.db.read() as c:
        row = c.execute(select(schema.idempotency_keys)).one()
        assert json.loads(row.response_json)["body"] == repeated.json()
        assert len(c.execute(select(schema.bootstrap_bundles)).all()) == 1
    # The one-time credential is still delivered only by the original response.
    for value in (reply["locator"], reply["bootstrap_id"], reply["bundle"]["token"], reply["bundle"]["membership_key"]):
        assert value not in row.response_json and value not in repeated.text


def test_failed_local_validation_rolls_back_the_reservation(tmp_path):
    h, client, base = setup(tmp_path)
    headers = mutation_headers(base)
    body = {"kind": "client", "name": "INVALID"}
    url = "/api/v1/devices"
    assert client.post(url, json=body, headers=headers).status_code == 422
    with h.db.read() as c:
        assert not c.execute(select(schema.idempotency_keys)).first()
    assert client.post(url, json={**body, "name": "corrected"}, headers=headers).status_code == 201


def test_receipt_survives_login_but_does_not_cross_source_devices(tmp_path):
    h, client, base = setup(tmp_path)
    url = "/api/v1/devices"
    body = {"name": "desk-one", "kind": "client"}
    key = mutation_headers(base)["Idempotency-Key"]

    def create(headers, payload):
        return client.post(url, json=payload, headers={**headers, "Idempotency-Key": key})

    first = create(base, body)
    assert first.status_code == 201
    refreshed = h.admin_login()
    again = create(h.admin_headers(refreshed["csrf"]), body)
    assert again.status_code == 201 and again.content == first.content
    assert again.headers["Idempotent-Replayed"] == "true"

    other_ip = "100.64.0.11"
    h.seed_active_admin_source(name="phone-b", ipv4=other_ip)
    other = h.admin_login(ipv4=other_ip)
    separate = create(h.admin_headers(other["csrf"], ipv4=other_ip), {**body, "name": "desk-two"})
    assert separate.status_code == 201 and "Idempotent-Replayed" not in separate.headers
    assert separate.json()["id"] != first.json()["id"]
    with h.db.read() as conn:
        rows = conn.execute(select(schema.idempotency_keys)).all()
        assert len(rows) == 2 and rows[0].scope_key != rows[1].scope_key


def test_read_only_headscale_failure_releases_intent(tmp_path, monkeypatch):
    h, client, base = setup(tmp_path)
    device = h.seed_device("read-retry", status="pending")
    url = f"/api/v1/devices/{device['id']}/actions"
    headers = mutation_headers(base)
    body = {"action": "recheck"}
    calls = 0

    async def read(*args, **kwargs):
        nonlocal calls
        calls += 1
        if calls == 1:
            raise ProblemError("headscale_timeout")
        return None

    monkeypatch.setattr(h.runtime.headscale, "node_for_device", read)
    assert client.post(url, json=body, headers=headers).status_code == 504
    with h.db.read() as conn:
        assert conn.execute(select(schema.idempotency_keys)).first() is None
    assert client.post(url, json=body, headers=headers).status_code == 200
    replay = client.post(url, json=body, headers=headers)
    assert replay.headers["Idempotent-Replayed"] == "true" and calls == 2


def test_concurrent_enrollment_cannot_issue_two_preauth_keys(tmp_path, monkeypatch):
    h, client, base = setup(tmp_path)
    device = h.seed_device("pending-client", status="pending")
    url = f"/api/v1/devices/{device['id']}/actions"
    headers = mutation_headers(base)
    started, release = Event(), Event()
    original = h.runtime.headscale.create_preauth_key
    calls = 0

    async def hold(*args, **kwargs):
        nonlocal calls
        calls += 1
        started.set()
        assert await asyncio.to_thread(release.wait, 8)
        return await original(*args, **kwargs)

    monkeypatch.setattr(h.runtime.headscale, "create_preauth_key", hold)
    body = {"action": "enroll"}
    with ThreadPoolExecutor(max_workers=1) as executor:
        future = executor.submit(client.post, url, json=body, headers=headers)
        try:
            assert started.wait(5)
            response = client.post(url, json=body, headers=headers)
            assert response.status_code == 409 and response.json()["code"] == "idempotency_in_progress"
            assert response.headers["Retry-After"] == "1"
        finally:
            release.set()
        assert future.result(timeout=5).status_code == 200
    assert client.post(url, json=body, headers=headers).json()["replay_secret_omitted"] is True
    assert calls == 1


def test_same_key_cannot_cross_target_or_action(tmp_path):
    h, client, base = setup(tmp_path)
    first_device = h.seed_device("target-a", status="pending")
    second_device = h.seed_device("target-b", status="pending")
    headers = mutation_headers(base)
    body = {"action": "enroll"}
    first = client.post(f"/api/v1/devices/{first_device['id']}/actions", json=body, headers=headers)
    assert first.status_code == 200 and first.json()["bundle"]

    other_target = client.post(
        f"/api/v1/devices/{second_device['id']}/actions", json=body, headers=headers
    )
    assert other_target.status_code == 409 and other_target.json()["code"] == "idempotency_conflict"
    other_action = client.post(
        f"/api/v1/devices/{first_device['id']}/actions", json={"action": "recheck"}, headers=headers
    )
    assert other_action.status_code == 409 and other_action.json()["code"] == "idempotency_conflict"

    assert len(h.runtime.headscale.preauth) == 1
    with h.db.read() as conn:
        assert len(conn.execute(select(schema.idempotency_keys)).all()) == 1
        assert len(conn.execute(select(schema.bootstrap_bundles)).all()) == 1
        assert conn.scalar(
            select(schema.devices.c.status).where(schema.devices.c.id == second_device["id"])
        ) == "pending"
        assert not conn.execute(
            select(schema.bootstrap_bundles).where(
                schema.bootstrap_bundles.c.device_id == second_device["id"]
            )
        ).first()


def test_rotate_token_secret_replay_is_omitted_and_not_stored(tmp_path):
    h, client, base = setup(tmp_path)
    device = h.seed_device("rotate-phone", status="active")
    url = f"/api/v1/devices/{device['id']}/actions"
    headers = mutation_headers(base)
    body = {"action": "rotate-token"}
    first = client.post(url, json=body, headers=headers)
    assert first.status_code == 200
    reply = first.json()
    assert reply["bundle"] and reply["locator"]

    repeated = client.post(url, json=body, headers=headers)
    assert repeated.status_code == 200 and repeated.headers["Idempotent-Replayed"] == "true"
    assert repeated.json() == {"ok": True, "device": reply["device"], "replay_secret_omitted": True}
    with h.db.read() as conn:
        row = conn.execute(select(schema.idempotency_keys)).one()
        assert json.loads(row.response_json)["body"] == repeated.json()
        assert len(conn.execute(select(schema.bootstrap_bundles)).all()) == 1
    for secret in (
        reply["locator"],
        reply["bootstrap_id"],
        reply["bundle"]["token"],
    ):
        assert secret not in row.response_json and secret not in repeated.text


def test_retention_uses_current_config_and_preserves_existing_expiry(tmp_path):
    h = make_harness(tmp_path, overrides={"retention": {"idempotency_hours": 2}})
    client, login = h.login_admin_and_get_csrf()
    base = h.admin_headers(login["csrf"])
    url = "/api/v1/devices"
    first_headers = mutation_headers(base)
    first_body = {"name": "retention-one", "kind": "client"}
    assert client.post(url, json=first_body, headers=first_headers).status_code == 201
    with h.db.read() as conn:
        first_row = conn.execute(select(schema.idempotency_keys)).mappings().one()
    assert first_row["expires_at"] - first_row["created_at"] == 2 * 3600

    preserved_expiry = first_row["expires_at"] + 7200
    with h.db.write() as conn:
        conn.execute(update(schema.idempotency_keys).values(expires_at=preserved_expiry))
    h.runtime.settings.retention.idempotency_hours = 5

    replay = client.post(url, json=first_body, headers=first_headers)
    assert replay.status_code == 201 and replay.headers["Idempotent-Replayed"] == "true"
    with h.db.read() as conn:
        row = conn.execute(select(schema.idempotency_keys)).mappings().one()
        assert row["expires_at"] == preserved_expiry

    assert client.post(
        url, json={"name": "retention-two", "kind": "client"}, headers=mutation_headers(base)
    ).status_code == 201
    with h.db.read() as conn:
        rows = conn.execute(select(schema.idempotency_keys)).mappings().all()
    assert len(rows) == 2
    new_row = next(row for row in rows if row["expires_at"] != preserved_expiry)
    assert new_row["expires_at"] - new_row["created_at"] == 5 * 3600


def test_receipt_expiry_boundary_is_exclusive(tmp_path, monkeypatch):
    h = make_harness(tmp_path, overrides={"retention": {"idempotency_hours": 1}})
    client, login = h.login_admin_and_get_csrf()
    base = h.admin_headers(login["csrf"])
    device = h.seed_device("boundary-phone", status="pending")
    url = f"/api/v1/devices/{device['id']}/actions"
    headers = mutation_headers(base)
    body = {"action": "recheck"}
    clock = [h.now]
    monkeypatch.setattr("app.app._now", lambda: clock[0])

    first = client.post(url, json=body, headers=headers)
    assert first.status_code == 200 and "Idempotent-Replayed" not in first.headers
    with h.db.read() as conn:
        row = conn.execute(select(schema.idempotency_keys)).one()
    assert row.expires_at - row.created_at == 3600

    clock[0] = row.expires_at - 1
    replay = client.post(url, json=body, headers=headers)
    assert replay.status_code == 200 and replay.headers["Idempotent-Replayed"] == "true"
    conflict = client.post(url, json={"action": "recheck", "changed": True}, headers=headers)
    assert conflict.status_code == 409 and conflict.json()["code"] == "idempotency_conflict"

    clock[0] = row.expires_at
    fresh = client.post(url, json=body, headers=headers)
    assert fresh.status_code == 200 and "Idempotent-Replayed" not in fresh.headers
    with h.db.read() as conn:
        updated = conn.execute(select(schema.idempotency_keys)).one()
    assert updated.created_at == row.expires_at and updated.expires_at == row.expires_at + 3600


def test_auth_change_and_freshness_guard_replay_without_secret(tmp_path):
    h, client, base = setup(tmp_path)
    device = h.seed_device("auth-change", status="pending")
    url = f"/api/v1/devices/{device['id']}/actions"
    headers = mutation_headers(base)
    body = {"action": "enroll"}
    first = client.post(url, json=body, headers=headers)
    assert first.status_code == 200
    reply = first.json()
    preauth_count = len(h.runtime.headscale.preauth)

    with h.db.write() as conn:
        conn.execute(update(schema.sessions).values(fresh_until=h.now - 1))
    stale = client.post(url, json=body, headers=headers)
    assert stale.status_code == 403 and stale.json()["code"] == "fresh_login_required"

    with h.db.write() as conn:
        conn.execute(update(schema.sessions).values(revoked_at=h.now))
    revoked = client.post(url, json=body, headers=headers)
    assert revoked.status_code == 401 and revoked.json()["code"] == "session_invalid"

    refreshed = h.admin_login()
    replay_headers = {
        **h.admin_headers(refreshed["csrf"]),
        "Idempotency-Key": headers["Idempotency-Key"],
    }
    replay = client.post(url, json=body, headers=replay_headers)
    assert replay.status_code == 200 and replay.headers["Idempotent-Replayed"] == "true"
    assert replay.json() == {"ok": True, "device": reply["device"], "replay_secret_omitted": True}
    assert len(h.runtime.headscale.preauth) == preauth_count
    with h.db.read() as conn:
        row = conn.execute(select(schema.idempotency_keys)).one()
        assert json.loads(row.response_json)["body"] == replay.json()
        assert len(conn.execute(select(schema.bootstrap_bundles)).all()) == 1
    for secret in (
        reply["locator"],
        reply["bootstrap_id"],
        reply["bundle"]["token"],
        reply["bundle"]["membership_key"],
    ):
        assert secret not in row.response_json and secret not in replay.text


def test_stale_pending_from_crash_conflicts_until_expiry_without_reissue(tmp_path):
    h, client, base = setup(tmp_path)
    device = h.seed_device("crash-phone", status="pending")
    url = f"/api/v1/devices/{device['id']}/actions"
    headers = mutation_headers(base)
    body = {"action": "enroll"}
    first = client.post(url, json=body, headers=headers)
    assert first.status_code == 200
    preauth_count = len(h.runtime.headscale.preauth)
    with h.db.read() as conn:
        bundles = len(conn.execute(select(schema.bootstrap_bundles)).all())
        tokens = len(conn.execute(select(schema.subscription_tokens)).all())

    # Simulate a process crash after the reservation committed but before the
    # outcome was written, then retry while the in-flight grace is active.
    expires_at = h.now + 3600
    with h.db.write() as conn:
        conn.execute(
            update(schema.idempotency_keys).values(
                state="pending",
                status_code=None,
                response_json=None,
                created_at=h.now - 5,
                expires_at=expires_at,
            )
        )
    in_flight = client.post(url, json=body, headers=headers)
    assert in_flight.status_code == 409
    assert in_flight.json()["code"] == "idempotency_in_progress"
    assert in_flight.headers["Retry-After"] == "1"

    stale_created_at = h.now - PENDING_STALE_AFTER_S - 5
    with h.db.write() as conn:
        conn.execute(update(schema.idempotency_keys).values(created_at=stale_created_at))
    stale = client.post(url, json=body, headers=headers)
    assert stale.status_code == 409 and stale.json()["code"] == "idempotency_conflict"
    assert len(h.runtime.headscale.preauth) == preauth_count

    with h.db.read() as conn:
        row = conn.execute(select(schema.idempotency_keys)).mappings().one()
        assert row["state"] == "pending" and row["response_json"] is None
        assert row["created_at"] == stale_created_at and row["expires_at"] == expires_at
        assert len(conn.execute(select(schema.bootstrap_bundles)).all()) == bundles
        assert len(conn.execute(select(schema.subscription_tokens)).all()) == tokens


def test_freeze_during_preparation_leaves_pending_for_stale_conflict(tmp_path, monkeypatch):
    h, client, base = setup(tmp_path)
    device = h.seed_device("frozen-phone", status="pending")
    url = f"/api/v1/devices/{device['id']}/actions"
    headers = mutation_headers(base)
    body = {"action": "enroll"}
    original = h.runtime.headscale.create_preauth_key
    freeze_id = "a" * 32
    calls = 0

    async def during(*args, **kwargs):
        nonlocal calls
        calls += 1
        ts = h.now
        with h.db.write() as conn:
            conn.execute(
                update(schema.maintenance)
                .where(schema.maintenance.c.id == 1)
                .values(freeze_id=freeze_id, expires_at=ts + 600, created_at=ts, updated_at=ts)
            )
        return await original(*args, **kwargs)

    monkeypatch.setattr(h.runtime.headscale, "create_preauth_key", during)
    response = client.post(url, json=body, headers=headers)
    assert response.status_code == 503 and response.json()["code"] == "maintenance_in_progress"
    with h.db.read() as conn:
        row = conn.execute(select(schema.idempotency_keys)).mappings().one()
        assert row["state"] == "pending" and row["response_json"] is None
        assert not conn.execute(select(schema.bootstrap_bundles)).first()
        assert not conn.execute(select(schema.subscription_tokens)).first()
    expires_at = row["expires_at"]

    ops.thaw(h.runtime, freeze_id)
    still_pending = client.post(url, json=body, headers=headers)
    assert still_pending.status_code == 409
    assert still_pending.json()["code"] == "idempotency_in_progress"
    with h.db.write() as conn:
        conn.execute(
            update(schema.idempotency_keys).values(created_at=h.now - PENDING_STALE_AFTER_S - 5)
        )
    stale = client.post(url, json=body, headers=headers)
    assert stale.status_code == 409 and stale.json()["code"] == "idempotency_conflict"
    with h.db.read() as conn:
        row = conn.execute(select(schema.idempotency_keys)).mappings().one()
        assert row["state"] == "pending" and row["expires_at"] == expires_at
        assert not conn.execute(select(schema.bootstrap_bundles)).first()
        assert not conn.execute(select(schema.subscription_tokens)).first()
    assert calls == 1


def test_quarantine_during_preparation_leaves_pending_for_stale_conflict(tmp_path, monkeypatch):
    h, client, base = setup(tmp_path)
    device = h.seed_device("quarantine-phone", status="pending")
    url = f"/api/v1/devices/{device['id']}/actions"
    headers = mutation_headers(base)
    body = {"action": "enroll"}
    original = h.runtime.headscale.create_preauth_key
    calls = 0

    async def during(*args, **kwargs):
        nonlocal calls
        calls += 1
        h.runtime.restore_env = True
        return await original(*args, **kwargs)

    monkeypatch.setattr(h.runtime.headscale, "create_preauth_key", during)
    response = client.post(url, json=body, headers=headers)
    assert response.status_code == 503 and response.json()["code"] == "restore_quarantined"
    with h.db.read() as conn:
        row = conn.execute(select(schema.idempotency_keys)).mappings().one()
        assert row["state"] == "pending" and row["response_json"] is None
        assert not conn.execute(select(schema.bootstrap_bundles)).first()
        assert not conn.execute(select(schema.subscription_tokens)).first()
    expires_at = row["expires_at"]

    h.runtime.restore_env = False
    with h.db.write() as conn:
        conn.execute(
            update(schema.idempotency_keys).values(created_at=h.now - PENDING_STALE_AFTER_S - 5)
        )
    stale = client.post(url, json=body, headers=headers)
    assert stale.status_code == 409 and stale.json()["code"] == "idempotency_conflict"
    with h.db.read() as conn:
        row = conn.execute(select(schema.idempotency_keys)).mappings().one()
        assert row["state"] == "pending" and row["expires_at"] == expires_at
        assert not conn.execute(select(schema.bootstrap_bundles)).first()
        assert not conn.execute(select(schema.subscription_tokens)).first()
    assert calls == 1


def test_unconfigured_base_url_failure_is_not_uncertain(tmp_path):
    h = make_harness(tmp_path, overrides={"development": {"fake_headscale": False}})
    client, login = h.login_admin_and_get_csrf()
    base = h.admin_headers(login["csrf"])
    device = h.seed_device("prep-fail", status="pending")
    url = f"/api/v1/devices/{device['id']}/actions"
    headers = mutation_headers(base)
    body = {"action": "enroll"}
    for _ in range(2):
        response = client.post(url, json=body, headers=headers)
        assert response.status_code == 503 and response.json()["code"] == "headscale_unavailable"
        with h.db.read() as conn:
            assert not conn.execute(select(schema.idempotency_keys)).first()


def test_enroll_local_preflight_failure_releases_reservation(tmp_path):
    h, client, base = setup(tmp_path)
    device = h.seed_device("already-active", status="active")
    url = f"/api/v1/devices/{device['id']}/actions"
    headers = mutation_headers(base)
    body = {"action": "enroll"}
    for _ in range(2):
        response = client.post(url, json=body, headers=headers)
        assert response.status_code == 409 and response.json()["code"] == "device_state_invalid"
    with h.db.read() as conn:
        assert not conn.execute(select(schema.idempotency_keys)).first()


def test_prepare_action_accepts_legacy_four_argument_calls(tmp_path):
    h = make_harness(tmp_path)
    pending = h.seed_device("legacy-prep", status="pending")
    active = h.seed_device("legacy-recheck", status="active")

    async def run():
        with h.db.read() as conn:
            pending_row = devices.get_device_row(conn, pending["id"])
            active_row = devices.get_device_row(conn, active["id"])
        async with devices.prepare_action(h.runtime, pending_row, "enroll", h.now) as prep:
            assert prep["preauth"]["key"]
        async with devices.prepare_action(h.runtime, active_row, "recheck", h.now) as prep:
            assert prep == {"node": None}

    asyncio.run(run())


def test_delete_rejects_body_streaming_and_reports_payload_too_large(tmp_path):
    h, client, base = setup(tmp_path)
    device = h.seed_device("delete-body", status="active")
    url = f"/api/v1/devices/{device['id']}"
    headers = mutation_headers(base)
    small = client.request("DELETE", url, content=b" ", headers=headers)
    assert small.status_code == 400 and small.json()["code"] == "invalid_request"

    max_body = int(h.runtime.settings.server.max_body_bytes)
    big = client.request("DELETE", url, content=b"x" * (max_body + 1), headers=headers)
    assert big.status_code == 413 and big.json()["code"] == "payload_too_large"
    chunks = (b"x" * 1024 for _ in range(max_body // 1024 + 2))
    streamed = client.request("DELETE", url, content=chunks, headers=headers)
    assert streamed.status_code == 413 and streamed.json()["code"] == "payload_too_large"

    with h.db.read() as conn:
        assert not conn.execute(select(schema.idempotency_keys)).first()
        assert conn.scalar(
            select(schema.devices.c.status).where(schema.devices.c.id == device["id"])
        ) == "active"


def test_actions_validate_idempotency_key_before_action_after_auth(tmp_path):
    h, client, base = setup(tmp_path)
    device = h.seed_device("bad-action", status="active")
    url = f"/api/v1/devices/{device['id']}/actions"
    invalid_action = {"action": "not-a-real-action"}
    missing = {k: v for k, v in base.items() if k.lower() != "idempotency-key"}
    response = client.post(url, json=invalid_action, headers=missing)
    assert response.status_code == 400 and response.json()["code"] == "invalid_request"
    malformed = client.post(
        url, json=invalid_action, headers={**base, "Idempotency-Key": "short"}
    )
    assert malformed.status_code == 400 and malformed.json()["code"] == "invalid_request"

    anonymous = h.fresh_uds_client("admin.example.test")
    unauth = anonymous.post(url, json=invalid_action, headers=missing)
    assert unauth.status_code == 401 and unauth.json()["code"] == "unauthenticated"

    valid_key = client.post(url, json=invalid_action, headers=mutation_headers(base))
    assert valid_key.status_code == 403 and valid_key.json()["code"] == "action_not_allowed"
    with h.db.read() as conn:
        assert not conn.execute(select(schema.idempotency_keys)).first()
