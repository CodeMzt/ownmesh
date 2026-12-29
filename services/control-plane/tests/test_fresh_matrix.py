"""M0.5 #5 / M1 E4 Fresh authorization matrix against the real app fixture."""

from __future__ import annotations

import copy

import pytest
from sqlalchemy import select, update
from support import (
    ADMIN_PASSWORD,
    Harness,
    make_harness,
    make_p256,
    mutation_headers,
    totp_now,
)

from app.db import schema
from app.services import devices as devices_service
from app.services.auth import SESSION_COOKIE

XFF_A = "100.64.0.10"
FP_TARGET = "SHA256:" + "A" * 43 + "="

DESIGN_FRESH_ACTIONS = {
    "enroll",
    "disable",
    "enable",
    "revoke",
    "reset-enrollment",
    "rotate-token",
    "rotate-credential",
    "enroll-target",
    "rotate-host-key",
    "issue-certificate",
}

CASE_IDS = (
    "create_device",
    "delete_device",
    *sorted(f"action:{name}" for name in DESIGN_FRESH_ACTIONS),
    "access_put",
    "access_delete",
    "access_legacy_post",
    "pairing_challenge_register",
    "pairing_register",
    "trusted_key_delete",
    "trusted_key_delete_alias",
)


def _db_snapshot(h: Harness) -> dict:
    snapshot = {}
    with h.db.read() as conn:
        for name in sorted(schema.metadata.tables):
            table = schema.metadata.tables[name]
            order = list(table.primary_key.columns) or list(table.columns)
            rows = conn.execute(select(table).order_by(*order)).all()
            snapshot[name] = [tuple(row) for row in rows]
    return snapshot


def _headscale_snapshot(h: Harness) -> tuple:
    fake = h.runtime.headscale
    return copy.deepcopy(fake.nodes), copy.deepcopy(fake.preauth)


def _login_trusted(h: Harness, admin_pub: str, sign) -> tuple:
    client = h.fresh_uds_client("admin.example.test")
    base = {"X-Forwarded-For": XFF_A, "Content-Type": "application/json"}
    challenge = client.post("/api/v1/pairing/challenge", json={"purpose": "login"}, headers=base)
    assert challenge.status_code == 200, challenge.text
    ch = challenge.json()
    response = client.post(
        "/api/v1/pairing",
        json={
            "purpose": "login",
            "nonce": ch["nonce"],
            "public": admin_pub,
            "signature": sign(ch["message"]),
        },
        headers=base,
    )
    assert response.status_code == 200, response.text
    login = response.json()
    assert login["fresh"] is False and login["fresh_until"] is None
    return client, login


def _build_env(tmp_path):
    h = make_harness(tmp_path, totp=True, overrides={"egress": {"enabled": True}})
    source = h.seed_active_admin_source("phone-a", XFF_A)
    target = h.seed_device(
        "work-pc",
        kind="target",
        status="active",
        ipv4="100.64.0.20",
        transport="exchange",
        fingerprint=FP_TARGET,
    )
    pending = h.seed_device("matrix-pending", kind="client", status="pending")
    proxy_disabled = h.seed_device("matrix-proxy-disabled", kind="proxy_only", status="disabled")
    reset_device = h.seed_device("matrix-reset", kind="client", status="disabled")
    with h.db.write() as conn:
        conn.execute(
            schema.access_rules.insert().values(
                source_id=source["id"],
                target_id=target["id"],
                remote="control",
                files="read",
                clipboard=1,
                updated_at=h.now,
                updated_by="fresh-matrix",
            )
        )
        conn.execute(
            update(schema.egress_registration)
            .where(schema.egress_registration.c.id == 1)
            .values(
                phase="active",
                node_id="node_fresh_matrix_egress",
                metrics_url="https://100.64.0.5:9100/traffic",
                metrics_spki_sha256="A" * 43,
                transport="socks5",
                addresses_json='["100.64.0.5"]',
                spki_sha256="B" * 42 + "A",
                pin_set_json='["' + "B" * 42 + 'A"]',
            )
        )

    code0 = totp_now(h, offset_steps=0)
    password_client = h.admin
    password_login = h.admin_login(client=password_client, code=code0)
    password_csrf = password_login["csrf"]
    admin_pub, sign, _ = make_p256()
    challenge = password_client.post(
        "/api/v1/pairing/challenge",
        json={"purpose": "register"},
        headers=h.admin_headers(password_csrf),
    )
    assert challenge.status_code == 200, challenge.text
    ch = challenge.json()
    registered = password_client.post(
        "/api/v1/pairing",
        json={
            "purpose": "register",
            "nonce": ch["nonce"],
            "public": admin_pub,
            "signature": sign(ch["message"]),
            "label": "fresh-matrix",
        },
        headers=h.admin_headers(password_csrf),
    )
    assert registered.status_code == 201, registered.text
    key_id = registered.json()["id"]
    trusted_client, trusted_login = _login_trusted(h, admin_pub, sign)
    trusted_csrf = trusted_login["csrf"]

    with h.db.write() as conn:
        conn.execute(
            update(schema.sessions)
            .where(
                schema.sessions.c.device_id == source["id"],
                schema.sessions.c.auth_method == "password_totp",
            )
            .values(fresh_until=h.now - 1)
        )
    return {
        "h": h,
        "source": source,
        "target": target,
        "pending": pending,
        "proxy_disabled": proxy_disabled,
        "reset": reset_device,
        "password_client": password_client,
        "password_csrf": password_csrf,
        "trusted_client": trusted_client,
        "trusted_csrf": trusted_csrf,
        "admin_pub": admin_pub,
        "sign": sign,
        "key_id": key_id,
    }


@pytest.fixture(scope="module")
def matrix_env(tmp_path_factory):
    env = _build_env(tmp_path_factory.mktemp("fresh_matrix"))
    env["db_snapshot"] = _db_snapshot(env["h"])
    env["headscale_snapshot"] = _headscale_snapshot(env["h"])
    env["hub_events"] = len(env["h"].runtime.hub.events)
    return env


def _case_request(env: dict, case_id: str):
    if case_id == "create_device":
        return "POST", "/api/v1/devices", {"name": "fresh-blocked-create", "kind": "client"}
    if case_id == "delete_device":
        return "DELETE", f"/api/v1/devices/{env['target']['id']}", None
    if case_id.startswith("action:"):
        action = case_id.split(":", 1)[1]
        if action == "enroll":
            device_id, payload = env["pending"]["id"], {}
        elif action == "enable":
            device_id, payload = env["proxy_disabled"]["id"], {}
        elif action == "reset-enrollment":
            device_id, payload = env["reset"]["id"], {}
        elif action == "revoke":
            device_id, payload = env["target"]["id"], {"confirmation": "work-pc"}
        elif action in ("enroll-target", "rotate-host-key"):
            device_id, payload = env["target"]["id"], {
                "transport": "exchange",
                "ssh_host_fingerprint": FP_TARGET,
            }
        else:
            device_id, payload = env["target"]["id"], {}
        return (
            "POST",
            f"/api/v1/devices/{device_id}/actions",
            {"action": action, **payload},
        )
    if case_id == "access_put":
        return (
            "PUT",
            "/api/v1/access/rules/phone-a/work-pc",
            {"remote": "view", "files": "read"},
        )
    if case_id == "access_delete":
        return "DELETE", "/api/v1/access/rules/phone-a/work-pc", None
    if case_id == "access_legacy_post":
        return (
            "POST",
            "/api/v1/access",
            {"source": "phone-a", "target": "work-pc", "remote": "view", "files": "read"},
        )
    if case_id == "pairing_challenge_register":
        return "POST", "/api/v1/pairing/challenge", {"purpose": "register"}
    if case_id == "pairing_register":
        return (
            "POST",
            "/api/v1/pairing",
            {
                "purpose": "register",
                "nonce": "0" * 43,
                "public": env["admin_pub"],
                "signature": "A" * 86,
            },
        )
    if case_id == "trusted_key_delete":
        return "DELETE", f"/api/v1/trusted-devices/{env['key_id']}", None
    if case_id == "trusted_key_delete_alias":
        return "DELETE", f"/api/v1/pairing/{env['key_id']}", None
    raise AssertionError(case_id)


def test_fresh_matrix_table_covers_design_and_production_actions():
    assert set(devices_service.FRESH_ACTIONS) == DESIGN_FRESH_ACTIONS
    action_cases = {
        case_id.split(":", 1)[1]
        for case_id in CASE_IDS
        if case_id.startswith("action:")
    }
    assert action_cases == DESIGN_FRESH_ACTIONS


@pytest.mark.parametrize("session_kind", ["trusted_key_only", "expired_password"])
@pytest.mark.parametrize("case_id", CASE_IDS)
def test_fresh_required_rejects_without_side_effects(matrix_env, session_kind, case_id):
    env = matrix_env
    h = env["h"]
    if session_kind == "trusted_key_only":
        client = env["trusted_client"]
        csrf = env["trusted_csrf"]
    else:
        client = env["password_client"]
        csrf = env["password_csrf"]

    method, path, body = _case_request(env, case_id)
    headers = mutation_headers(h.admin_headers(csrf))
    if body is None:
        response = client.request(method, path, headers=headers)
    else:
        response = client.request(method, path, json=body, headers=headers)
    assert response.status_code == 403, (session_kind, case_id, response.text)
    assert response.json()["code"] == "fresh_login_required", (session_kind, case_id, response.text)
    assert _db_snapshot(h) == env["db_snapshot"], (session_kind, case_id)
    assert _headscale_snapshot(h) == env["headscale_snapshot"], (session_kind, case_id)
    assert len(h.runtime.hub.events) == env["hub_events"], (session_kind, case_id)


@pytest.mark.parametrize("session_kind", ["trusted_key_only", "expired_password"])
def test_non_fresh_writes_and_logout_still_succeed(tmp_path, session_kind):
    env = _build_env(tmp_path)
    h = env["h"]
    if session_kind == "trusted_key_only":
        client = env["trusted_client"]
        csrf = env["trusted_csrf"]
    else:
        client = env["password_client"]
        csrf = env["password_csrf"]
    headers = h.admin_headers(csrf)
    device_id = env["target"]["id"]

    current = client.get("/api/v1/session", headers={"X-Forwarded-For": XFF_A}).json()
    assert current["authenticated"] is True and current["fresh"] is False
    assert client.get("/api/v1/devices", headers={"X-Forwarded-For": XFF_A}).status_code == 200

    renamed = client.post(
        f"/api/v1/devices/{device_id}/actions",
        json={"action": "rename", "display_title": "Matrix Write"},
        headers=mutation_headers(headers),
    )
    assert renamed.status_code == 200, renamed.text
    assert renamed.json()["device"]["presentation"]["title"] == "Matrix Write"

    rechecked = client.post(
        f"/api/v1/devices/{device_id}/actions",
        json={"action": "recheck"},
        headers=mutation_headers(headers),
    )
    assert rechecked.status_code == 200, rechecked.text

    egress = client.post(
        f"/api/v1/devices/{device_id}/actions",
        json={"action": "set-egress", "egress_pref": "mesh-socks"},
        headers=mutation_headers(headers),
    )
    assert egress.status_code == 200, egress.text

    patched = client.patch(
        f"/api/v1/devices/{device_id}",
        json={"display_title": "Matrix Patched"},
        headers=headers,
    )
    assert patched.status_code == 200, patched.text
    assert patched.json()["presentation"]["title"] == "Matrix Patched"
    assert client.get("/api/v1/session", headers={"X-Forwarded-For": XFF_A}).json()["fresh"] is False

    # Non-Fresh session can revoke another session and itself via both logout routes.
    if session_kind == "trusted_key_only":
        second_client, _ = _login_trusted(h, env["admin_pub"], env["sign"])
    else:
        second_client = h.fresh_uds_client("admin.example.test")
        code = totp_now(h, offset_steps=1)
        h.admin_login(client=second_client, code=code)
    second_session = second_client.get(
        "/api/v1/session", headers={"X-Forwarded-For": XFF_A}
    ).json()["session"]["id"]
    revoked_other = client.delete(
        f"/api/v1/sessions/{second_session}", headers=headers
    )
    assert revoked_other.status_code == 204, revoked_other.text
    assert second_client.get(
        "/api/v1/session", headers={"X-Forwarded-For": XFF_A}
    ).json()["authenticated"] is False
    assert client.get(
        "/api/v1/session", headers={"X-Forwarded-For": XFF_A}
    ).json()["authenticated"] is True
    logout = client.delete("/api/v1/session", headers=headers)
    assert logout.status_code == 204, logout.text
    assert client.get(
        "/api/v1/session", headers={"X-Forwarded-For": XFF_A}
    ).json()["authenticated"] is False


def test_password_totp_step_up_preserves_session_cookie_csrf_and_allows_retry(tmp_path):
    env = _build_env(tmp_path)
    h = env["h"]
    client = env["trusted_client"]
    csrf = env["trusted_csrf"]
    cookie_before = client.cookies.get(SESSION_COOKIE)
    assert cookie_before
    before = client.get("/api/v1/session", headers={"X-Forwarded-For": XFF_A}).json()
    assert before["authenticated"] is True and before["fresh"] is False
    session_id = before["session"]["id"]
    assert before["csrf"] == csrf

    # Failed attempt is retryable and does not rotate cookie/CSRF/session id.
    failed = client.post(
        "/api/v1/session/step-up",
        json={"password": ADMIN_PASSWORD},
        headers=h.admin_headers(csrf),
    )
    assert failed.status_code == 403 and failed.json()["code"] == "step_up_failed"
    assert "set-cookie" not in {key.lower() for key in failed.headers}
    assert client.cookies.get(SESSION_COOKIE) == cookie_before
    after_failed = client.get("/api/v1/session", headers={"X-Forwarded-For": XFF_A}).json()
    assert after_failed["session"]["id"] == session_id
    assert after_failed["csrf"] == csrf and after_failed["fresh"] is False

    code = totp_now(h, offset_steps=1)
    stepped = client.post(
        "/api/v1/session/step-up",
        json={"password": ADMIN_PASSWORD, "code": code},
        headers=h.admin_headers(csrf),
    )
    assert stepped.status_code == 200, stepped.text
    assert stepped.json()["fresh"] is True and stepped.json()["fresh_until"]
    assert "set-cookie" not in {key.lower() for key in stepped.headers}
    assert client.cookies.get(SESSION_COOKIE) == cookie_before
    after = client.get("/api/v1/session", headers={"X-Forwarded-For": XFF_A}).json()
    assert after["session"]["id"] == session_id
    assert after["csrf"] == csrf and after["fresh"] is True
    with h.db.read() as conn:
        row = conn.execute(
            select(schema.sessions).where(schema.sessions.c.id == session_id)
        ).first()._mapping
        assert row["auth_method"] == "trusted_key"
        assert row["fresh_until"] is not None and row["fresh_until"] > h.now

    created = client.post(
        "/api/v1/devices",
        json={"name": "fresh-after-stepup", "kind": "client"},
        headers=mutation_headers(h.admin_headers(csrf)),
    )
    assert created.status_code == 201, created.text
