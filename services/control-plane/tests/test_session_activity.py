"""Session activity refresh: bounded, source-bound, and safe on read-only/error paths."""

from __future__ import annotations

import hashlib

import pytest
from sqlalchemy import func, select, update
from sqlalchemy.exc import IntegrityError
from support import Harness, make_harness, mutation_headers

from app.db import schema
from app.services import auth as auth_service
from app.services import ops, streams
from app.services.store import get_revisions

XFF_A = "100.64.0.10"
XFF_B = "100.64.0.11"
START = 1_900_000_000


def _clock(monkeypatch, start: int = START) -> list[int]:
    clock = [start]
    monkeypatch.setattr("app.app._now", lambda: clock[0])
    monkeypatch.setattr(auth_service, "now_s", lambda: clock[0])
    return clock


def _login(h: Harness, *, client=None, ipv4: str = XFF_A):
    client = client or h.admin
    data = h.admin_login(client=client, ipv4=ipv4)
    return client, data


def _session_by_token(h: Harness, token: str) -> dict:
    assert token
    digest = hashlib.sha256(token.encode("ascii")).digest()
    with h.db.read() as conn:
        row = conn.execute(select(schema.sessions).where(schema.sessions.c.token_hash == digest)).first()
    assert row is not None
    return dict(row._mapping)


def _session_for(h: Harness, client) -> dict:
    token = client.cookies.get(auth_service.SESSION_COOKIE)
    assert token
    return _session_by_token(h, token)


def _count(h: Harness, table) -> int:
    with h.db.read() as conn:
        return int(conn.execute(select(func.count()).select_from(table)).scalar())


def test_conditional_inventory_polling_keeps_min_idle_session_alive(tmp_path, monkeypatch):
    # 60 s is the minimum legal session_idle_s. Conditional polling must keep the
    # session alive across more than two idle windows without touching trust state.
    h = make_harness(tmp_path, overrides={"security": {"session_idle_s": 60, "session_ttl_s": 3600}})
    clock = _clock(monkeypatch)
    h.seed_active_admin_source()
    client, _ = _login(h)
    initial = _session_for(h, client)
    assert initial["last_used_at"] == START
    assert initial["expires_at"] == START + 3600

    first = client.get("/api/v1/inventory", headers={"X-Forwarded-For": XFF_A})
    assert first.status_code == 200, first.text
    etag = first.headers["etag"]
    with h.db.read() as conn:
        revisions = get_revisions(conn)
    audits = _count(h, schema.audit_log)
    documents = _count(h, schema.inventory_documents)
    events = len(h.runtime.hub.events)

    for offset in range(15, 196, 15):
        clock[0] = START + offset
        response = client.get(
            "/api/v1/inventory",
            headers={"X-Forwarded-For": XFF_A, "If-None-Match": etag},
        )
        assert response.status_code == 304, (offset, response.status_code, response.text)
        current = _session_for(h, client)
        # Normal cap is 60 s; the minimum legal 60 s idle window uses half-idle
        # (30 s) so a 15 s poll cadence survives even at the boundary.
        assert current["last_used_at"] == START + (offset // 30) * 30, offset
        assert current["expires_at"] == START + 3600
        assert current["fresh_until"] == initial["fresh_until"]

    # The final poll is at +195 s, beyond two 60 s idle windows, and remains 304.
    assert _session_for(h, client)["last_used_at"] == START + 180
    with h.db.read() as conn:
        assert get_revisions(conn) == revisions
    assert _count(h, schema.audit_log) == audits
    assert _count(h, schema.inventory_documents) == documents
    assert len(h.runtime.hub.events) == events


def test_session_activity_persist_rate_limited_to_normal_60s(tmp_path, monkeypatch):
    h = make_harness(tmp_path, overrides={"security": {"session_idle_s": 120, "session_ttl_s": 3600}})
    clock = _clock(monkeypatch)
    h.seed_active_admin_source()
    client, _ = _login(h)
    initial = _session_for(h, client)
    assert initial["last_used_at"] == START

    cases = (
        (0, START),
        (1, START),
        (15, START),
        (59, START),
        (60, START + 60),
        (61, START + 60),
        (75, START + 60),
        (119, START + 60),
        (120, START + 120),
        (121, START + 120),
        (179, START + 120),
        (180, START + 180),
        (181, START + 180),
    )
    for offset, expected in cases:
        clock[0] = START + offset
        response = client.get("/api/v1/session", headers={"X-Forwarded-For": XFF_A})
        assert response.status_code == 200
        assert response.json()["authenticated"] is True
        current = _session_for(h, client)
        assert current["last_used_at"] == expected, (offset, current["last_used_at"] - START)
        assert current["expires_at"] == START + 3600
        assert current["fresh_until"] == initial["fresh_until"]


def test_absolute_expiry_and_step_up_freshness_unchanged_by_activity(tmp_path, monkeypatch):
    h = make_harness(tmp_path, overrides={"security": {"session_idle_s": 120, "session_ttl_s": 180}})
    clock = _clock(monkeypatch)
    h.seed_active_admin_source()
    client, login = _login(h)
    initial = _session_for(h, client)
    assert initial["expires_at"] == START + 180
    assert initial["fresh_until"] > START + 179

    for offset in (60, 120, 179):
        clock[0] = START + offset
        response = client.get("/api/v1/session", headers={"X-Forwarded-For": XFF_A})
        assert response.status_code == 200
        body = response.json()
        assert body["authenticated"] is True and body["fresh"] is True
        assert body["fresh_until"] == login["fresh_until"]
        current = _session_for(h, client)
        assert current["expires_at"] == START + 180
        assert current["fresh_until"] == initial["fresh_until"]
    # Touches at +60 and +120; +179 is inside the 60 s throttle window.
    assert _session_for(h, client)["last_used_at"] == START + 120

    # At the absolute expiry boundary the request fails before any touch.
    clock[0] = START + 180
    response = client.get("/api/v1/devices", headers={"X-Forwarded-For": XFF_A})
    assert response.status_code == 401 and response.json()["code"] == "session_invalid"
    assert _session_for(h, client)["last_used_at"] == START + 120
    # GET /session remains public and reports the expired session as unauthenticated.
    response = client.get("/api/v1/session", headers={"X-Forwarded-For": XFF_A})
    assert response.status_code == 200 and response.json()["authenticated"] is False
    assert _session_for(h, client)["last_used_at"] == START + 120


def test_unauthenticated_revoked_expired_cross_device_and_disabled_do_not_touch(tmp_path, monkeypatch):
    h = make_harness(tmp_path, overrides={"security": {"session_idle_s": 600, "session_ttl_s": 3600}})
    clock = _clock(monkeypatch)
    h.seed_active_admin_source()
    h.seed_device("phone-b", kind="client", ipv4=XFF_B)
    clock[0] = START
    client, _ = _login(h)
    assert _session_for(h, client)["last_used_at"] == START

    # No cookie / invalid cookie cannot refresh an existing session.
    clock[0] = START + 120
    anon = h.fresh_uds_client("admin.example.test")
    assert anon.get("/api/v1/session").json()["authenticated"] is False
    response = anon.get(
        "/api/v1/devices",
        cookies={auth_service.SESSION_COOKIE: "A" * 43},
        headers={"X-Forwarded-For": XFF_A},
    )
    assert response.status_code == 401 and response.json()["code"] == "session_invalid"
    assert _session_for(h, client)["last_used_at"] == START

    # Revoked session.
    clock[0] = START
    revoked_client = h.fresh_uds_client("admin.example.test")
    h.admin_login(client=revoked_client)
    revoked_row = _session_for(h, revoked_client)
    with h.db.write() as conn:
        conn.execute(
            update(schema.sessions)
            .where(schema.sessions.c.id == revoked_row["id"])
            .values(revoked_at=START + 1)
        )
    clock[0] = START + 120
    response = revoked_client.get("/api/v1/devices", headers={"X-Forwarded-For": XFF_A})
    assert response.status_code == 401 and response.json()["code"] == "session_invalid"
    assert _session_for(h, revoked_client)["last_used_at"] == START

    # Expired session.
    clock[0] = START
    expired_client = h.fresh_uds_client("admin.example.test")
    h.admin_login(client=expired_client)
    expired_row = _session_for(h, expired_client)
    with h.db.write() as conn:
        conn.execute(
            update(schema.sessions)
            .where(schema.sessions.c.id == expired_row["id"])
            .values(expires_at=START + 30)
        )
    clock[0] = START + 120
    response = expired_client.get("/api/v1/devices", headers={"X-Forwarded-For": XFF_A})
    assert response.status_code == 401 and response.json()["code"] == "session_invalid"
    assert _session_for(h, expired_client)["last_used_at"] == START

    # Unknown source is rejected without touching; an enrolled wrong source revokes
    # the cookie without refreshing its activity timestamp.
    clock[0] = START
    cross_client = h.fresh_uds_client("admin.example.test")
    h.admin_login(client=cross_client)
    _session_for(h, cross_client)
    clock[0] = START + 120
    response = cross_client.get("/api/v1/devices", headers={"X-Forwarded-For": "100.64.0.99"})
    assert response.status_code == 403 and response.json()["code"] == "source_not_enrolled"
    unchanged = _session_for(h, cross_client)
    assert unchanged["last_used_at"] == START and unchanged["revoked_at"] is None
    response = cross_client.get("/api/v1/devices", headers={"X-Forwarded-For": XFF_B})
    assert response.status_code == 401 and response.json()["code"] == "session_invalid"
    revoked = _session_for(h, cross_client)
    assert revoked["last_used_at"] == START and revoked["revoked_at"] == START + 120

    # Disabled device invalidates the session and cannot be kept alive by activity.
    clock[0] = START
    disabled_client = h.fresh_uds_client("admin.example.test")
    h.admin_login(client=disabled_client)
    disabled_row = _session_for(h, disabled_client)
    with h.db.write() as conn:
        conn.execute(
            update(schema.devices)
            .where(schema.devices.c.id == disabled_row["device_id"])
            .values(status="disabled")
        )
    clock[0] = START + 120
    response = disabled_client.get("/api/v1/devices", headers={"X-Forwarded-For": XFF_A})
    assert response.status_code == 401 and response.json()["code"] == "session_invalid"
    assert _session_for(h, disabled_client)["last_used_at"] == START


def test_sse_background_revalidation_does_not_touch_activity(tmp_path, monkeypatch):
    h = make_harness(tmp_path, overrides={"security": {"session_idle_s": 120, "session_ttl_s": 3600}})
    clock = _clock(monkeypatch)
    h.seed_active_admin_source()
    client, _ = _login(h)
    token = client.cookies.get(auth_service.SESSION_COOKIE)
    assert token
    initial = _session_for(h, client)
    assert initial["last_used_at"] == START
    with h.db.read() as conn:
        revisions = get_revisions(conn)
    audits = _count(h, schema.audit_log)

    assert streams._valid(h.runtime, token, XFF_A) is True
    assert _session_for(h, client)["last_used_at"] == START
    # Past the normal 60 s touch threshold but still within idle: revalidation
    # must not write last_used_at.
    clock[0] = START + 70
    assert streams._valid(h.runtime, token, XFF_A) is True
    assert _session_for(h, client)["last_used_at"] == START
    # Once idle expires, background revalidation fails closed without reviving it.
    clock[0] = START + 121
    assert streams._valid(h.runtime, token, XFF_A) is False
    current = _session_for(h, client)
    assert current["last_used_at"] == START
    assert current["expires_at"] == initial["expires_at"]
    with h.db.read() as conn:
        assert get_revisions(conn) == revisions
    assert _count(h, schema.audit_log) == audits


def test_maintenance_freeze_and_restore_quarantine_block_activity_persist(tmp_path, monkeypatch):
    h = make_harness(tmp_path, overrides={"security": {"session_idle_s": 120, "session_ttl_s": 3600}})
    clock = _clock(monkeypatch)
    h.seed_active_admin_source()
    client, _ = _login(h)
    token = client.cookies.get(auth_service.SESSION_COOKIE)
    assert token
    initial = _session_for(h, client)
    assert initial["last_used_at"] == START

    freeze_id = "a" * 32
    ops.freeze(h.runtime, freeze_id, 300, now=START)
    with h.db.read() as conn:
        revisions = get_revisions(conn)
    audits = _count(h, schema.audit_log)
    events = len(h.runtime.hub.events)
    clock[0] = START + 120
    response = client.get("/api/v1/devices", headers={"X-Forwarded-For": XFF_A})
    assert response.status_code == 200
    assert _session_for(h, client)["last_used_at"] == START
    with h.db.read() as conn:
        assert get_revisions(conn) == revisions
    assert _count(h, schema.audit_log) == audits
    assert len(h.runtime.hub.events) == events

    ops.thaw(h.runtime, freeze_id, now=START + 120)
    response = client.get("/api/v1/session", headers={"X-Forwarded-For": XFF_A})
    assert response.status_code == 200 and response.json()["authenticated"] is True
    assert _session_for(h, client)["last_used_at"] == START + 120

    # Restore quarantine is read-only even when reached directly without the
    # middleware gate; it must not extend session activity.
    with h.db.write() as conn:
        conn.execute(
            schema.restore_state.insert().values(
                id=1,
                restore_id="restore-test",
                backup_id="b" * 32,
                manifest_json="{}",
                schema_version="0004_authority_overlap",
                inventory_rev=0,
                quarantined=1,
                restored_at=START,
                reconciled_at=None,
                reconciliation_json=None,
            )
        )
    clock[0] = START + 200
    ctx = auth_service.bound_session(h.runtime, token, XFF_A, START + 200)
    assert ctx is not None
    auth_service.record_session_activity(h.runtime, ctx, START + 200)
    assert _session_for(h, client)["last_used_at"] == START + 120
    with h.db.write() as conn:
        conn.execute(schema.restore_state.delete())
    # After quarantine clears, a valid due request persists once again.
    ctx = auth_service.bound_session(h.runtime, token, XFF_A, START + 200)
    assert ctx is not None
    auth_service.record_session_activity(h.runtime, ctx, START + 200)
    assert _session_for(h, client)["last_used_at"] == START + 200


def test_bad_write_headers_fresh_and_logout_do_not_touch(tmp_path, monkeypatch):
    h = make_harness(tmp_path, overrides={"security": {"session_idle_s": 120, "session_ttl_s": 3600}})
    clock = _clock(monkeypatch)
    h.seed_active_admin_source()
    client, login = _login(h)
    csrf = login["csrf"]
    initial = _session_for(h, client)
    assert initial["last_used_at"] == START

    clock[0] = START + 70
    body = {"name": "blocked-dev", "kind": "client"}
    bad_origin = mutation_headers({**h.admin_headers(csrf), "Origin": "https://evil.example.test"})
    response = client.post("/api/v1/devices", json=body, headers=bad_origin)
    assert response.status_code == 403 and response.json()["code"] == "origin_mismatch"
    assert _session_for(h, client)["last_used_at"] == START

    bad_csrf = mutation_headers({**h.admin_headers(csrf), "X-CSRF-Token": "wrong"})
    response = client.post("/api/v1/devices", json=body, headers=bad_csrf)
    assert response.status_code == 403 and response.json()["code"] == "csrf_failed"
    assert _session_for(h, client)["last_used_at"] == START

    # The direct bound_session path on step-up also writes only after its write
    # headers and credential check; failed step-up must not refresh activity.
    bad_step_up_csrf = {**h.admin_headers(csrf), "X-CSRF-Token": "wrong"}
    response = client.post(
        "/api/v1/session/step-up", json={"password": h.admin_password}, headers=bad_step_up_csrf
    )
    assert response.status_code == 403 and response.json()["code"] == "csrf_failed"
    assert _session_for(h, client)["last_used_at"] == START
    response = client.post(
        "/api/v1/session/step-up", json={"password": "wrong"}, headers=h.admin_headers(csrf)
    )
    assert response.status_code == 403 and response.json()["code"] == "step_up_failed"
    assert _session_for(h, client)["last_used_at"] == START

    # Fresh validation happens after write headers and before activity persistence.
    with h.db.write() as conn:
        conn.execute(
            update(schema.sessions)
            .where(schema.sessions.c.id == initial["id"])
            .values(fresh_until=START + 60)
        )
    response = client.post(
        "/api/v1/devices", json=body, headers=mutation_headers(h.admin_headers(csrf))
    )
    assert response.status_code == 403 and response.json()["code"] == "fresh_login_required"
    assert _session_for(h, client)["last_used_at"] == START
    with h.db.read() as conn:
        assert conn.execute(select(schema.devices).where(schema.devices.c.name == "blocked-dev")).first() is None

    # Ordinary valid GET /session still updates activity (even with stale Fresh).
    response = client.get("/api/v1/session", headers={"X-Forwarded-For": XFF_A})
    assert response.status_code == 200
    assert response.json()["authenticated"] is True and response.json()["fresh"] is False
    assert _session_for(h, client)["last_used_at"] == START + 70

    # A successful Fresh write after Origin/CSRF/fresh checks also updates activity.
    client2 = h.fresh_uds_client("admin.example.test")
    _, login2 = _login(h, client=client2)
    csrf2 = login2["csrf"]
    assert _session_for(h, client2)["last_used_at"] == START + 70
    clock[0] = START + 140
    response = client2.post(
        "/api/v1/devices",
        json={"name": "allowed-dev", "kind": "client"},
        headers=mutation_headers(h.admin_headers(csrf2)),
    )
    assert response.status_code == 201, response.text
    assert _session_for(h, client2)["last_used_at"] == START + 140

    # Logout is terminal and must not refresh the last-used timestamp.
    token2 = client2.cookies.get(auth_service.SESSION_COOKIE)
    assert token2
    clock[0] = START + 210
    response = client2.delete("/api/v1/session", headers=h.admin_headers(csrf2))
    assert response.status_code == 204
    after = _session_by_token(h, token2)
    assert after["last_used_at"] == START + 140
    assert after["revoked_at"] == START + 210


def test_dynamic_action_fresh_rejection_and_non_fresh_action_activity(tmp_path, monkeypatch):
    h = make_harness(
        tmp_path,
        overrides={
            "security": {
                "session_idle_s": 600,
                "session_ttl_s": 3600,
                "session_fresh_s": 60,
            }
        },
    )
    clock = _clock(monkeypatch)
    h.seed_active_admin_source()
    client, login = _login(h)
    csrf = login["csrf"]
    initial = _session_for(h, client)
    assert initial["last_used_at"] == START
    assert initial["fresh_until"] == START + 60

    # A valid Fresh action with expired Fresh is rejected after action parsing
    # but before activity persistence.
    clock[0] = START + 70
    response = client.post(
        "/api/v1/devices/phone-a/actions",
        json={"action": "disable"},
        headers=mutation_headers(h.admin_headers(csrf)),
    )
    assert response.status_code == 403 and response.json()["code"] == "fresh_login_required"
    assert _session_for(h, client)["last_used_at"] == START

    # An invalid action also fails before activity persistence.
    response = client.post(
        "/api/v1/devices/phone-a/actions",
        json={"action": "not-an-action"},
        headers=mutation_headers(h.admin_headers(csrf)),
    )
    assert response.status_code == 403 and response.json()["code"] == "action_not_allowed"
    assert _session_for(h, client)["last_used_at"] == START

    # An ordinary non-Fresh action still succeeds and records activity after checks.
    response = client.post(
        "/api/v1/devices/phone-a/actions",
        json={"action": "rename", "display_title": "Phone A"},
        headers=mutation_headers(h.admin_headers(csrf)),
    )
    assert response.status_code == 200, response.text
    assert response.json()["device"]["presentation"]["title"] == "Phone A"
    assert _session_for(h, client)["last_used_at"] == START + 70


def test_idle_boundary_clock_rollback_and_stale_request_do_not_rewind(tmp_path, monkeypatch):
    h = make_harness(tmp_path, overrides={"security": {"session_idle_s": 120, "session_ttl_s": 3600}})
    _clock(monkeypatch)
    h.seed_active_admin_source()
    client, _ = _login(h)
    token = client.cookies.get(auth_service.SESSION_COOKIE)
    assert token
    initial = _session_for(h, client)
    assert initial["last_used_at"] == START

    # Idle check is inclusive at the boundary and invalid immediately after.
    assert auth_service.resolve_session(h.runtime, token, START + 120) is not None
    assert auth_service.resolve_session(h.runtime, token, START + 121) is None
    assert _session_for(h, client)["last_used_at"] == START

    ctx = auth_service.bound_session(h.runtime, token, XFF_A, START + 70)
    assert ctx is not None
    auth_service.record_session_activity(h.runtime, ctx, START + 70)
    assert _session_for(h, client)["last_used_at"] == START + 70

    # A slower request holding the old session snapshot must not write the older
    # timestamp back after the newer one committed.
    stale = {"session": dict(initial), "source_ip": XFF_A}
    auth_service.record_session_activity(h.runtime, stale, START + 60)
    assert _session_for(h, client)["last_used_at"] == START + 70

    # A wall-clock rollback is valid for absolute expiry checking here, but must
    # not move last_used_at backwards.
    ctx = auth_service.bound_session(h.runtime, token, XFF_A, START + 30)
    assert ctx is not None
    auth_service.record_session_activity(h.runtime, ctx, START + 30)
    assert _session_for(h, client)["last_used_at"] == START + 70
    current = _session_for(h, client)
    assert current["expires_at"] == initial["expires_at"]
    assert current["fresh_until"] == initial["fresh_until"]

    # Once the clock recovers past the throttle interval, activity advances again.
    ctx = auth_service.bound_session(h.runtime, token, XFF_A, START + 130)
    assert ctx is not None
    auth_service.record_session_activity(h.runtime, ctx, START + 130)
    assert _session_for(h, client)["last_used_at"] == START + 130


def test_session_activity_does_not_swallow_integrity_errors(tmp_path, monkeypatch):
    h = make_harness(tmp_path, overrides={"security": {"session_idle_s": 120, "session_ttl_s": 3600}})
    _clock(monkeypatch)
    h.seed_active_admin_source()
    client, _ = _login(h)
    token = client.cookies.get(auth_service.SESSION_COOKIE)
    assert token
    ctx = auth_service.bound_session(h.runtime, token, XFF_A, START + 70)
    assert ctx is not None

    def fail_write(*args, **kwargs):
        raise IntegrityError("UPDATE sessions", {}, Exception("integrity failure"))

    monkeypatch.setattr(h.runtime.db, "write", fail_write)
    with pytest.raises(IntegrityError):
        auth_service.record_session_activity(h.runtime, ctx, START + 70)
