"""Authentication, Fresh/step-up, TOTP, trusted-device pairing and rate limits."""

from __future__ import annotations

import asyncio
import hashlib
import threading

import httpx
import pytest
from sqlalchemy import delete, select, update
from support import (
    ADMIN_ORIGIN,
    ADMIN_PASSWORD,
    Harness,
    make_harness,
    make_p256,
    mutation_headers,
    overwrite_secret,
    reopen_harness,
    totp_now,
)

from app import app as app_module
from app.db import schema
from app.domain.crypto import b64url_decode, compute_csrf
from app.domain.password import hash_password, legacy_scrypt_hash
from app.services import auth as auth_service


def _count(table, where=None) -> int:
    from sqlalchemy import func

    def _run(h: Harness) -> int:
        with h.db.read() as conn:
            stmt = select(func.count()).select_from(table)
            if where is not None:
                stmt = stmt.where(where)
            return int(conn.execute(stmt).scalar())

    return _run


def _sessions(h: Harness) -> list[dict]:
    with h.db.read() as conn:
        return [dict(r._mapping) for r in conn.execute(select(schema.sessions).order_by(schema.sessions.c.created_at)).all()]


# ---------------------------------------------------------------------------
# Password login, cookie, CSRF, Origin
# ---------------------------------------------------------------------------


def test_password_login_cookie_flags_csrf_and_session_digest(tmp_path):
    h = make_harness(tmp_path)
    h.seed_device("phone-a", kind="client", ipv4="100.64.0.10")
    client = h.admin
    # Unknown source address is not enrolled.
    r = client.post("/api/v1/session", json={"password": ADMIN_PASSWORD}, headers={"X-Forwarded-For": "100.64.0.99"})
    assert r.status_code == 403 and r.json()["code"] == "source_not_enrolled"
    # Wrong password.
    r = client.post("/api/v1/session", json={"password": "wrong"}, headers={"X-Forwarded-For": "100.64.0.10"})
    assert r.status_code == 401 and r.json()["code"] == "invalid_credentials"
    assert r.headers["content-type"].startswith("application/problem+json")
    assert r.headers["cache-control"] == "no-store"
    # Correct password.
    r = client.post("/api/v1/session", json={"password": ADMIN_PASSWORD}, headers={"X-Forwarded-For": "100.64.0.10"})
    assert r.status_code == 200, r.text
    data = r.json()
    assert data["authenticated"] is True and data["fresh"] is True and data["fresh_until"]
    assert data["device"]["name"] == "phone-a"
    cookie = r.headers["set-cookie"]
    for flag in ("HttpOnly", "Secure", "SameSite=Strict", "Path=/", "mesh_admin_session="):
        assert flag in cookie, cookie
    token = cookie.split("mesh_admin_session=", 1)[1].split(";", 1)[0]
    assert len(token) == 43
    # CSRF = HMAC(HKDF(master, 'csrf-v1'), session_token) and the raw sha256 digest is stored.
    assert data["csrf"] == compute_csrf(h.runtime.master_key(), token)
    sessions = _sessions(h)
    assert len(sessions) == 1
    s = sessions[0]
    assert bytes(s["token_hash"]) == hashlib.sha256(token.encode()).digest()
    assert s["auth_method"] == "password_totp"
    assert s["fresh_until"] is not None and s["fresh_until"] > h.now
    # Session token and CSRF never come back from GET /session; cookie-only transport.
    r = client.get("/api/v1/session", headers={"X-Forwarded-For": "100.64.0.10"})
    body = r.json()
    assert body["authenticated"] is True and body["fresh"] is True
    assert token not in r.text and body["csrf"] == data["csrf"]
    assert r.headers["cache-control"] == "no-store"
    # No cookie -> public view.
    anon = h.fresh_uds_client("admin.example.test")
    r = anon.get("/api/v1/session")
    assert r.status_code == 200 and r.json()["authenticated"] is False
    # A made-up cookie is reported as unauthenticated (not 401) on GET /session.
    r = anon.get("/api/v1/session", cookies={"mesh_admin_session": "A" * 43})
    assert r.status_code == 200 and r.json()["authenticated"] is False


def test_write_guards_origin_csrf_content_type_and_auth(tmp_path):
    h = make_harness(tmp_path)
    client, login = h.login_admin_and_get_csrf()
    csrf = login["csrf"]
    body = {"name": "new-device", "kind": "client", "platform": "test"}
    base = {"X-Forwarded-For": "100.64.0.10", "Content-Type": "application/json"}
    # No session
    anon = h.fresh_uds_client("admin.example.test")
    r = anon.post("/api/v1/devices", json=body, headers=mutation_headers({**base, "Origin": ADMIN_ORIGIN, "X-CSRF-Token": csrf}))
    assert r.status_code == 401 and r.json()["code"] == "unauthenticated"
    # Origin mismatch / missing
    r = client.post("/api/v1/devices", json=body, headers=mutation_headers({**base, "X-CSRF-Token": csrf}))
    assert r.status_code == 403 and r.json()["code"] == "origin_mismatch"
    r = client.post(
        "/api/v1/devices", json=body, headers=mutation_headers({**base, "Origin": "https://evil.example.test", "X-CSRF-Token": csrf})
    )
    assert r.status_code == 403 and r.json()["code"] == "origin_mismatch"
    # CSRF missing / wrong
    r = client.post("/api/v1/devices", json=body, headers=mutation_headers({**base, "Origin": ADMIN_ORIGIN}))
    assert r.status_code == 403 and r.json()["code"] == "csrf_failed"
    r = client.post(
        "/api/v1/devices", json=body, headers=mutation_headers({**base, "Origin": ADMIN_ORIGIN, "X-CSRF-Token": "wrong-token"})
    )
    assert r.status_code == 403 and r.json()["code"] == "csrf_failed"
    # Content-Type must be application/json
    r = client.post(
        "/api/v1/devices",
        content=b'{"name":"x-device","kind":"client"}',
        headers=mutation_headers({**base, "Origin": ADMIN_ORIGIN, "X-CSRF-Token": csrf, "Content-Type": "text/plain"}),
    )
    assert r.status_code == 415 and r.json()["code"] == "unsupported_media_type"
    # Nothing was created by any rejected request.
    with h.db.read() as conn:
        assert conn.execute(select(schema.devices).where(schema.devices.c.name == "new-device")).first() is None
    # All good -> 201 + Location
    r = client.post("/api/v1/devices", json=body, headers=mutation_headers(h.admin_headers(csrf)))
    assert r.status_code == 201, r.text
    assert r.headers["location"].startswith("/api/v1/devices/dev_")
    # Reads need a valid session but not Origin/CSRF.
    r = client.get("/api/v1/devices", headers={"X-Forwarded-For": "100.64.0.10"})
    assert r.status_code == 200 and r.headers["cache-control"] == "private, no-cache"
    assert r.headers["etag"].startswith('"')


def test_get_devices_requires_auth_and_session_expiry_revocation(tmp_path):
    h = make_harness(tmp_path)
    client, login = h.login_admin_and_get_csrf()
    anon = h.fresh_uds_client("admin.example.test")
    r = anon.get("/api/v1/devices", headers={"X-Forwarded-For": "100.64.0.10"})
    assert r.status_code == 401 and r.json()["code"] == "unauthenticated"
    # Expired session cookie -> 401 session_invalid
    with h.db.write() as conn:
        conn.execute(update(schema.sessions).values(expires_at=h.now - 10))
    r = client.get("/api/v1/devices", headers={"X-Forwarded-For": "100.64.0.10"})
    assert r.status_code == 401 and r.json()["code"] == "session_invalid"
    # Logout flow with a fresh login
    client2 = h.fresh_uds_client("admin.example.test")
    login2 = h.admin_login(client=client2)
    r = client2.delete("/api/v1/session", headers={"X-Forwarded-For": "100.64.0.10"})
    assert r.status_code == 403 and r.json()["code"] == "origin_mismatch"
    r = client2.delete("/api/v1/session", headers=h.admin_headers(login2["csrf"]))
    assert r.status_code == 204
    assert "Max-Age=0" in r.headers["set-cookie"]
    r = client2.get("/api/v1/session")
    assert r.json()["authenticated"] is False
    # Idempotent revoke of an already revoked/unknown session id -> still 204 / 404 respectively
    client3 = h.fresh_uds_client("admin.example.test")
    login3 = h.admin_login(client=client3)
    r = client3.get("/api/v1/sessions", headers={"X-Forwarded-For": "100.64.0.10"})
    assert r.status_code == 200
    assert any(s["current"] for s in r.json()["sessions"])
    sid = [s["id"] for s in r.json()["sessions"] if s["current"]][0]
    r = client3.delete(f"/api/v1/sessions/{sid}", headers=h.admin_headers(login3["csrf"]))
    assert r.status_code == 204 and "Max-Age=0" in r.headers["set-cookie"]
    r = client3.get("/api/v1/session")
    assert r.json()["authenticated"] is False
    r = client3.delete("/api/v1/sessions/ses_unknown", headers=h.admin_headers(login3["csrf"]))
    assert r.status_code == 401  # no valid session anymore


def test_disabled_device_sessions_become_invalid(tmp_path):
    h = make_harness(tmp_path)
    client, login = h.login_admin_and_get_csrf()
    with h.db.write() as conn:
        conn.execute(update(schema.devices).where(schema.devices.c.name == "phone-a").values(status="disabled"))
    r = client.get("/api/v1/devices", headers={"X-Forwarded-For": "100.64.0.10"})
    assert r.status_code == 401 and r.json()["code"] == "session_invalid"


# ---------------------------------------------------------------------------
# TOTP
# ---------------------------------------------------------------------------


def test_totp_required_replay_and_restart(tmp_path):
    h = make_harness(tmp_path, totp=True)
    h.seed_active_admin_source()
    client = h.fresh_uds_client("admin.example.test")
    headers = {"X-Forwarded-For": "100.64.0.10"}
    # Missing code / wrong code are rejected without creating a session.
    r = client.post("/api/v1/session", json={"password": ADMIN_PASSWORD}, headers=headers)
    assert r.status_code == 401 and r.json()["code"] == "invalid_credentials"
    r = client.post("/api/v1/session", json={"password": ADMIN_PASSWORD, "code": "000000"}, headers=headers)
    assert r.status_code == 401
    assert len(_sessions(h)) == 0
    # GET /session advertises totp_required
    assert client.get("/api/v1/session").json()["totp_required"] is True
    # Clear the failure budget from the rejected attempts above.
    with h.db.write() as conn:
        conn.execute(delete(schema.rate_limit_counters))
    code = totp_now(h)
    login = h.admin_login(client=client, code=code)
    assert login["fresh"] is True
    assert len(_sessions(h)) == 1
    with h.db.read() as conn:
        last_step = conn.execute(select(schema.settings.c.value).where(schema.settings.c.key == "totp_last_step")).scalar()
    assert last_step is not None
    # Replay of the same code in a new login is rejected (even across a restart).
    client2 = h.fresh_uds_client("admin.example.test")
    r = client2.post("/api/v1/session", json={"password": ADMIN_PASSWORD, "code": code}, headers=headers)
    assert r.status_code == 401 and r.json()["code"] == "invalid_credentials"
    h2 = reopen_harness(h)
    h.runtime.close()
    client3 = h2.fresh_uds_client("admin.example.test")
    r = client3.post("/api/v1/session", json={"password": ADMIN_PASSWORD, "code": code}, headers=headers)
    assert r.status_code == 401 and r.json()["code"] == "invalid_credentials"
    # A fresh code (next step) works after the restart.
    with h2.db.write() as conn:
        conn.execute(delete(schema.rate_limit_counters))
    code2 = totp_now(h2, offset_steps=1)
    login2 = h2.admin_login(client=client3, code=code2)
    assert login2["fresh"] is True


def test_totp_file_rotation_and_verifier_digest_reconciliation(tmp_path):
    h = make_harness(tmp_path, totp=True)
    client, login = h.login_admin_and_get_csrf_with_totp()
    code = totp_now(h, offset_steps=1)
    h.admin_login(client=h.fresh_uds_client("admin.example.test"), code=code)
    # Rotate admin.totp file: startup reconciliation resets totp_last_step and
    # old seeds are rejected; password sessions stay valid unless verifier changes.
    import base64

    new_seed = base64.b32encode(bytes(range(50, 70))).decode("ascii").rstrip("=")
    overwrite_secret(h.runtime.secrets.totp_path, new_seed + "\n")
    h2 = reopen_harness(h)
    h.runtime.close()
    with h2.db.read() as conn:
        last_step = conn.execute(select(schema.settings.c.value).where(schema.settings.c.key == "totp_last_step")).scalar()
    assert last_step is None
    # Same old TOTP code (new seed) is wrong.
    client2 = h2.fresh_uds_client("admin.example.test")
    with h2.db.write() as conn:
        conn.execute(delete(schema.rate_limit_counters))
    old_code = totp_now(h, offset_steps=0)  # old seed's code
    r = client2.post("/api/v1/session", json={"password": ADMIN_PASSWORD, "code": old_code}, headers={"X-Forwarded-For": "100.64.0.10"})
    assert r.status_code == 401
    # Existing password session still valid (verifier unchanged).
    r = client.get("/api/v1/session", headers={"X-Forwarded-For": "100.64.0.10"})
    assert r.json()["authenticated"] is True
    # Replace admin.verifier directly (e.g. meshctl set-password): startup reconciliation
    # bumps verifier_rev and revokes password-minted sessions.
    overwrite_secret(h2.runtime.secrets.verifier_path, hash_password("a-brand-new-password") + "\n")
    h3 = reopen_harness(h2)
    h2.runtime.close()
    with h3.db.read() as conn:
        rev = conn.execute(select(schema.settings.c.value).where(schema.settings.c.key == "verifier_rev")).scalar()
        assert int(rev) >= 2
        srow = conn.execute(select(schema.sessions)).first()._mapping
        assert srow["revoked_at"] is not None
    # Old password rejected, new password works.
    c4 = h3.fresh_uds_client("admin.example.test")
    with h3.db.write() as conn:
        conn.execute(delete(schema.rate_limit_counters))
    r = c4.post("/api/v1/session", json={"password": ADMIN_PASSWORD, "code": totp_now(h3)}, headers={"X-Forwarded-For": "100.64.0.10"})
    assert r.status_code == 401
    with h3.db.write() as conn:
        conn.execute(delete(schema.rate_limit_counters))
    h3.admin_password = "a-brand-new-password"
    h3.totp_secret = new_seed
    login = h3.admin_login(client=c4, code=totp_now(h3))
    assert login["fresh"] is True


# ---------------------------------------------------------------------------
# Legacy scrypt verifier upgrade
# ---------------------------------------------------------------------------


def test_legacy_scrypt_upgrade_on_first_login(tmp_path):
    h = make_harness(tmp_path)
    client = h.admin
    h.seed_device("phone-a", kind="client", ipv4="100.64.0.10")
    legacy = legacy_scrypt_hash(ADMIN_PASSWORD)
    overwrite_secret(h.runtime.secrets.verifier_path, legacy)
    with h.db.read() as conn:
        rev_before = int(conn.execute(select(schema.settings.c.value).where(schema.settings.c.key == "verifier_rev")).scalar())
    login = h.admin_login(client=client)
    assert login["fresh"] is True
    upgraded = h.runtime.secrets.verifier_path.read_text(encoding="utf-8").strip()
    assert upgraded.startswith("$argon2id$")
    with h.db.read() as conn:
        digest = conn.execute(select(schema.settings.c.value).where(schema.settings.c.key == "verifier_digest")).scalar()
        rev_after = int(conn.execute(select(schema.settings.c.value).where(schema.settings.c.key == "verifier_rev")).scalar())
    import json as _json

    assert _json.loads(digest) == h.runtime.secrets.file_sha256(h.runtime.secrets.verifier_path)
    assert rev_after == rev_before + 1
    session = _sessions(h)[0]
    assert session["verifier_rev"] == rev_after
    # Wrong password still fails and does not downgrade/modify the verifier.
    r = h.fresh_uds_client("admin.example.test").post(
        "/api/v1/session", json={"password": "nope"}, headers={"X-Forwarded-For": "100.64.0.10"}
    )
    assert r.status_code == 401
    # Second login uses the Argon2id verifier directly (no legacy path).
    login2 = h.admin_login(client=h.fresh_uds_client("admin.example.test"))
    assert login2["fresh"] is True


def test_legacy_scrypt_upgrade_write_failure_returns_503_without_session(tmp_path, monkeypatch):
    h = make_harness(tmp_path)
    h.seed_active_admin_source()
    legacy = legacy_scrypt_hash(ADMIN_PASSWORD)
    overwrite_secret(h.runtime.secrets.verifier_path, legacy)
    original = h.runtime.secrets.write_verifier

    def broken(content):
        raise OSError("auth-secrets volume is read-only")

    monkeypatch.setattr(h.runtime.secrets, "write_verifier", broken)
    client = h.admin
    r = client.post(
        "/api/v1/session", json={"password": ADMIN_PASSWORD}, headers={"X-Forwarded-For": "100.64.0.10"}
    )
    assert r.status_code == 503 and r.json()["code"] == "verifier_upgrade_failed"
    assert "set-cookie" not in {k.lower() for k in r.headers.keys()}
    assert len(_sessions(h)) == 0
    assert h.runtime.secrets.verifier_path.read_text(encoding="utf-8").strip() == legacy
    # Rejecting an unupgraded verifier when the state volume is unwritable (no fallback).
    r = client.post(
        "/api/v1/session", json={"password": ADMIN_PASSWORD}, headers={"X-Forwarded-For": "100.64.0.10"}
    )
    assert r.status_code == 503 and r.json()["code"] == "verifier_upgrade_failed"
    assert len(_sessions(h)) == 0
    # Once the state volume works again, login succeeds and the upgrade commits atomically.
    monkeypatch.setattr(h.runtime.secrets, "write_verifier", original)
    with h.db.write() as conn:
        conn.execute(delete(schema.rate_limit_counters))
    login = h.admin_login(client=client)
    assert login["fresh"] is True
    assert h.runtime.secrets.verifier_path.read_text(encoding="utf-8").strip().startswith("$argon2id$")
    assert len(_sessions(h)) == 1


def test_legacy_scrypt_upgrade_commit_failure_returns_503_without_session(tmp_path, monkeypatch):
    h = make_harness(tmp_path)
    h.seed_active_admin_source()
    overwrite_secret(h.runtime.secrets.verifier_path, legacy_scrypt_hash(ADMIN_PASSWORD))

    def broken_create(*args, **kwargs):
        raise RuntimeError("simulated commit failure")

    monkeypatch.setattr(auth_service, "_create_session_row", broken_create)
    client = h.admin
    r = client.post("/api/v1/session", json={"password": ADMIN_PASSWORD}, headers={"X-Forwarded-For": "100.64.0.10"})
    assert r.status_code == 503 and r.json()["code"] == "verifier_upgrade_failed"
    assert len(_sessions(h)) == 0


# ---------------------------------------------------------------------------
# Trusted-device pairing (P-256) and key login
# ---------------------------------------------------------------------------


def _register_key(
    h: Harness, client, csrf: str, admin_public: str, sign, *,
    ssh: tuple[str, object] | None = None, label: str = "laptop", expect: int = 201, ipv4: str = "100.64.0.10",
):
    body = {"purpose": "register"}
    if ssh is not None:
        body["sshPublic"] = ssh[0]
    r = client.post("/api/v1/pairing/challenge", json=body, headers=h.admin_headers(csrf, ipv4=ipv4))
    assert r.status_code == 200, r.text
    challenge = r.json()
    signature = sign(challenge["message"])
    payload = {"purpose": "register", "nonce": challenge["nonce"], "public": admin_public, "signature": signature, "label": label}
    if ssh is not None:
        payload["sshPublic"] = ssh[0]
    r = client.post("/api/v1/pairing", json=payload, headers=h.admin_headers(csrf, ipv4=ipv4))
    assert r.status_code == expect, r.text
    return r, challenge


def test_pairing_rejects_shared_or_ambiguous_ssh_points_atomically(tmp_path):
    h = make_harness(tmp_path)
    client, login = h.login_admin_and_get_csrf()
    csrf = login["csrf"]
    admin, sign, _ = make_p256()
    second, sign2, _ = make_p256()
    ssh, ssh_sign, _ = make_p256()
    other, other_sign, _ = make_p256()
    _register_key(h, client, csrf, admin, sign, ssh=(admin, sign), expect=409)
    _register_key(h, client, csrf, admin, sign, ssh=(ssh, ssh_sign))
    _register_key(h, client, csrf, ssh, ssh_sign, expect=409)
    _register_key(h, client, csrf, second, sign2, ssh=(other, other_sign), expect=409)
    # Previous attempt must not leave behind an admin-only key.
    _register_key(h, client, csrf, second, sign2)


def test_pairing_recovery_requires_matching_source_and_key_use(tmp_path):
    h = make_harness(tmp_path)
    client, login = h.login_admin_and_get_csrf()
    admin, sign, _ = make_p256()
    ssh, ssh_sign, _ = make_p256()
    pair, _ = _register_key(h, client, login["csrf"], admin, sign, ssh=(ssh, ssh_sign))
    old = pair.json()["ssh_key_id"]
    assert client.delete(f"/api/v1/trusted-devices/{old}", headers=h.admin_headers(login["csrf"])).status_code == 204

    other = "100.64.0.12"
    h.seed_active_admin_source("phone-b", other)
    csrf = h.admin_login(client=client, ipv4=other)["csrf"]
    fresh, fresh_sign, _ = make_p256()
    for pub, signer, remote in (
        (fresh, fresh_sign, (ssh, ssh_sign)),  # another source's retired SSH key
        (ssh, ssh_sign, None),                # changing its purpose to login
        (admin, sign, None),                  # enrolling an existing login on a different source
        (admin, sign, make_p256()[:2]),       # another source's login cannot repair this pair
    ):
        refused, _ = _register_key(h, client, csrf, pub, signer, ssh=remote, ipv4=other, expect=409)
        assert refused.json()["code"] == "duplicate_key" and "recovery" not in refused.json()
    assert not client.get("/api/v1/trusted-devices", headers=h.admin_headers(csrf, ipv4=other)).json()["keys"]


def test_pairing_repairs_only_the_revoked_key(tmp_path):
    h = make_harness(tmp_path)
    client, login = h.login_admin_and_get_csrf()
    csrf = login["csrf"]
    headers = h.admin_headers(csrf)

    def current():
        return {key["kind"]: key["id"] for key in client.get("/api/v1/trusted-devices", headers=headers).json()["keys"]}

    admin, sign, _ = make_p256()
    ssh = make_p256()[:2]
    first, _ = _register_key(h, client, csrf, admin, sign, ssh=ssh)
    login_id, ssh_id = first.json()["id"], first.json()["ssh_key_id"]
    records = client.get("/api/v1/trusted-devices", headers=headers).json()["keys"]
    assert {key["id"]: key["public_point_sha256"] for key in records} == {
        login_id: hashlib.sha256(b64url_decode(admin, expected_len=65)).hexdigest(),
        ssh_id: hashlib.sha256(b64url_decode(ssh[0], expected_len=65)).hexdigest(),
    }
    assert all("public_point" not in key for key in records)
    # A duplicate pair cannot replace a live key, even with an otherwise valid signature.
    refused, _ = _register_key(h, client, csrf, admin, sign, ssh=make_p256()[:2], expect=409)
    assert refused.json()["code"] == "duplicate_key" and "recovery" not in refused.json()
    assert client.delete(f"/api/v1/trusted-devices/{ssh_id}", headers=headers).status_code == 204
    old, _ = _register_key(h, client, csrf, admin, sign, ssh=ssh, expect=409)
    assert old.json()["recovery"] == "renew-ssh-key"
    assert current() == {"admin_login": login_id}

    new_ssh = make_p256()[:2]
    restored, _ = _register_key(h, client, csrf, admin, sign, ssh=new_ssh)
    new_ssh_id = restored.json()["ssh_key_id"]
    assert new_ssh_id != ssh_id and restored.json()["id"] == login_id
    assert current() == {"admin_login": login_id, "ssh_access": new_ssh_id}
    stale, _ = _register_key(h, client, csrf, admin, sign, ssh=ssh, expect=409)
    assert "recovery" not in stale.json()

    assert client.delete(f"/api/v1/trusted-devices/{login_id}", headers=headers).status_code == 204
    old, _ = _register_key(h, client, csrf, admin, sign, ssh=new_ssh, expect=409)
    assert old.json()["recovery"] == "renew-login-key"
    _register_key(h, client, csrf, admin, sign, expect=409)
    new_admin, new_sign, _ = make_p256()
    resume, _ = _register_key(h, client, csrf, new_admin, new_sign, ssh=new_ssh, expect=409)
    assert resume.json()["recovery"] == "register-login-only"
    assert current() == {"ssh_access": new_ssh_id}
    restored, _ = _register_key(h, client, csrf, new_admin, new_sign)
    assert restored.json()["id"] != login_id and restored.json()["ssh_key_id"] is None
    assert current() == {"admin_login": restored.json()["id"], "ssh_access": new_ssh_id}

    for key_id in current().values():
        assert client.delete(f"/api/v1/trusted-devices/{key_id}", headers=headers).status_code == 204
    old, _ = _register_key(h, client, csrf, new_admin, new_sign, ssh=new_ssh, expect=409)
    assert old.json()["recovery"] == "renew-both-keys" and not current()


def test_trusted_key_register_login_step_up_and_revoke(tmp_path):
    h = make_harness(tmp_path)
    client, login = h.login_admin_and_get_csrf()
    csrf = login["csrf"]
    admin_pub, sign, sign_der = make_p256()
    ssh_pub, ssh_sign, _ = make_p256()
    # register challenge message format, with ssh suffix, TTL 90s
    r, challenge = _register_key(h, client, csrf, admin_pub, sign, ssh=(ssh_pub, ssh_sign))
    assert r.json()["kind"] == "admin_login" and r.json()["ssh_key_id"]
    with h.db.read() as conn:
        source_device_id = conn.execute(
            select(schema.devices.c.id).where(schema.devices.c.ipv4 == "100.64.0.10")
        ).scalar_one()
    expected_register = (
        f"OwnMesh v1\n{ADMIN_ORIGIN}\nregister\n{source_device_id}\n"
        f"{challenge['nonce']}\nssh-p256:{ssh_pub}"
    )
    assert challenge["message"] == expected_register
    assert challenge["message"].encode("ascii") == expected_register.encode("ascii")
    # Keys listed
    r = client.get("/api/v1/trusted-devices", headers={"X-Forwarded-For": "100.64.0.10"})
    assert r.status_code == 200
    kinds = sorted(k["kind"] for k in r.json()["keys"])
    assert kinds == ["admin_login", "ssh_access"]
    assert r.json()["limit"] == 8
    key_id = [k["id"] for k in r.json()["keys"] if k["kind"] == "admin_login"][0]
    # Legacy alias works.
    assert client.get("/api/v1/pairing", headers={"X-Forwarded-For": "100.64.0.10"}).status_code == 200
    # Duplicate key registration rejected
    _, _ = _register_key(h, client, csrf, admin_pub, sign, expect=409)
    # Invalid signature burns the nonce (challenge_used on retry)
    r = client.post("/api/v1/pairing/challenge", json={"purpose": "register"}, headers=h.admin_headers(csrf))
    nonce = r.json()["nonce"]
    bad = {"purpose": "register", "nonce": nonce, "public": admin_pub, "signature": sign("wrong message")}
    r = client.post("/api/v1/pairing", json=bad, headers=h.admin_headers(csrf))
    assert r.status_code == 400 and r.json()["code"] == "challenge_invalid"
    bad2 = dict(bad, signature=sign(challenge["message"]))
    r = client.post("/api/v1/pairing", json=bad2, headers=h.admin_headers(csrf))
    assert r.status_code == 409 and r.json()["code"] == "challenge_used"
    # Der-encoded signature (not raw 64 bytes) is rejected.
    r = client.post("/api/v1/pairing/challenge", json={"purpose": "register"}, headers=h.admin_headers(csrf))
    ch = r.json()
    der_payload = {"purpose": "register", "nonce": ch["nonce"], "public": admin_pub, "signature": sign_der(ch["message"])}
    r = client.post("/api/v1/pairing", json=der_payload, headers=h.admin_headers(csrf))
    assert r.status_code == 400 and r.json()["code"] == "challenge_invalid"

    # --- Trusted-key login yields a non-Fresh session -------------------------------
    trusted = h.fresh_uds_client("admin.example.test")
    r = trusted.post("/api/v1/pairing/challenge", json={"purpose": "login"}, headers={"X-Forwarded-For": "100.64.0.10"})
    assert r.status_code == 200
    ch = r.json()
    assert ch["message"].startswith(f"OwnMesh v1\n{ADMIN_ORIGIN}\nlogin\n")
    # Wrong signature does not create a session and burns the nonce.
    r = trusted.post(
        "/api/v1/pairing",
        json={"purpose": "login", "nonce": ch["nonce"], "public": admin_pub, "signature": sign("bad")},
        headers={"X-Forwarded-For": "100.64.0.10", "Content-Type": "application/json"},
    )
    assert r.status_code == 400 and r.json()["code"] == "challenge_invalid"
    r = trusted.post(
        "/api/v1/pairing",
        json={"purpose": "login", "nonce": ch["nonce"], "public": admin_pub, "signature": sign(ch["message"])},
        headers={"X-Forwarded-For": "100.64.0.10", "Content-Type": "application/json"},
    )
    assert r.status_code == 409 and r.json()["code"] == "challenge_used"
    # Valid proof.
    r = trusted.post("/api/v1/pairing/challenge", json={"purpose": "login"}, headers={"X-Forwarded-For": "100.64.0.10"})
    ch = r.json()
    r = trusted.post(
        "/api/v1/pairing",
        json={"purpose": "login", "nonce": ch["nonce"], "public": admin_pub, "signature": sign(ch["message"])},
        headers={"X-Forwarded-For": "100.64.0.10", "Content-Type": "application/json"},
    )
    assert r.status_code == 200, r.text
    tlogin = r.json()
    assert tlogin["fresh"] is False and tlogin["fresh_until"] is None
    assert "Set-Cookie" in r.headers or "set-cookie" in r.headers
    tcsrf = tlogin["csrf"]
    t_headers = h.admin_headers(tcsrf)
    r = trusted.get("/api/v1/session", headers={"X-Forwarded-For": "100.64.0.10"})
    session_before = r.json()
    assert session_before["fresh"] is False and session_before["fresh_until"] is None
    # Trusted-key session is never Fresh: POST /devices rejected with 403 fresh_login_required.
    r = trusted.post("/api/v1/devices", json={"name": "blocked-device", "kind": "client"}, headers=mutation_headers(t_headers))
    assert r.status_code == 403 and r.json()["code"] == "fresh_login_required"
    with h.db.read() as conn:
        assert conn.execute(select(schema.devices).where(schema.devices.c.name == "blocked-device")).first() is None
    # Registering a trusted key with a non-fresh session requires step-up first.
    r = trusted.post("/api/v1/pairing/challenge", json={"purpose": "register"}, headers=t_headers)
    assert r.status_code == 403 and r.json()["code"] == "fresh_login_required"

    # --- Step-up ---------------------------------------------------------------------
    # Wrong password -> 403 step_up_failed (never 401), session preserved.
    r = trusted.post("/api/v1/session/step-up", json={"password": "wrong"}, headers=t_headers)
    assert r.status_code == 403 and r.json()["code"] == "step_up_failed"
    r = trusted.get("/api/v1/session", headers={"X-Forwarded-For": "100.64.0.10"})
    assert r.json()["authenticated"] is True and r.json()["session"]["id"] == session_before["session"]["id"]
    # Correct password -> fresh true, same session id/csrf/cookie.
    r = trusted.post("/api/v1/session/step-up", json={"password": ADMIN_PASSWORD}, headers=t_headers)
    assert r.status_code == 200, r.text
    assert r.json()["fresh"] is True and r.json()["fresh_until"]
    assert "set-cookie" not in {k.lower() for k in r.headers.keys()}
    r = trusted.get("/api/v1/session", headers={"X-Forwarded-For": "100.64.0.10"})
    after = r.json()
    assert after["fresh"] is True
    assert after["session"]["id"] == session_before["session"]["id"]
    assert after["csrf"] == tcsrf
    with h.db.write() as conn:
        row = conn.execute(select(schema.sessions).where(schema.sessions.c.auth_method == "trusted_key")).first()._mapping
        assert row["fresh_until"] is not None and row["fresh_until"] > h.now
    # Now the Fresh operation succeeds.
    r = trusted.post("/api/v1/devices", json={"name": "allowed-device", "kind": "client"}, headers=mutation_headers(t_headers))
    assert r.status_code == 201, r.text
    # Step-up on a missing session -> 401 session_invalid; invalid cookie -> 401 session_invalid.
    anon = h.fresh_uds_client("admin.example.test")
    r = anon.post("/api/v1/session/step-up", json={"password": ADMIN_PASSWORD}, headers={"X-Forwarded-For": "100.64.0.10", "Origin": ADMIN_ORIGIN, "X-CSRF-Token": "x", "Content-Type": "application/json"})
    assert r.status_code == 401 and r.json()["code"] == "session_invalid"

    # --- Revoke trusted key: requires Fresh and kills bound sessions ---------------------
    r = trusted.delete(f"/api/v1/trusted-devices/{key_id}", headers=t_headers)
    assert r.status_code == 204
    r = trusted.get("/api/v1/session", headers={"X-Forwarded-For": "100.64.0.10"})
    assert r.json()["authenticated"] is False
    # Login with the revoked key fails closed.
    c = h.fresh_uds_client("admin.example.test")
    r = c.post("/api/v1/pairing/challenge", json={"purpose": "login"}, headers={"X-Forwarded-For": "100.64.0.10"})
    ch = r.json()
    r = c.post(
        "/api/v1/pairing",
        json={"purpose": "login", "nonce": ch["nonce"], "public": admin_pub, "signature": sign(ch["message"])},
        headers={"X-Forwarded-For": "100.64.0.10", "Content-Type": "application/json"},
    )
    assert r.status_code == 400 and r.json()["code"] == "challenge_invalid"


def test_trusted_key_limit_and_fresh_expiry(tmp_path):
    h = make_harness(tmp_path)
    client, login = h.login_admin_and_get_csrf()
    csrf = login["csrf"]
    for i in range(8):
        pub, sign, _ = make_p256()
        r, _ = _register_key(h, client, csrf, pub, sign, label=f"k{i}")
        assert r.status_code == 201
    pub, sign, _ = make_p256()
    r = client.post("/api/v1/pairing/challenge", json={"purpose": "register"}, headers=h.admin_headers(csrf))
    ch = r.json()
    r = client.post(
        "/api/v1/pairing",
        json={"purpose": "register", "nonce": ch["nonce"], "public": pub, "signature": sign(ch["message"])},
        headers=h.admin_headers(csrf),
    )
    assert r.status_code == 409 and r.json()["code"] == "key_limit_reached"
    # Fresh expires: password session becomes non-fresh after fresh_until passes.
    with h.db.write() as conn:
        conn.execute(update(schema.sessions).where(schema.sessions.c.auth_method == "password_totp").values(fresh_until=h.now - 1))
    r = client.post("/api/v1/devices", json={"name": "too-late", "kind": "client"}, headers=mutation_headers(h.admin_headers(csrf)))
    assert r.status_code == 403 and r.json()["code"] == "fresh_login_required"
    # Step-up restores Fresh on the same password session (with TOTP not configured).
    r = client.post("/api/v1/session/step-up", json={"password": ADMIN_PASSWORD}, headers=h.admin_headers(csrf))
    assert r.status_code == 200 and r.json()["fresh"] is True
    r = client.post("/api/v1/devices", json={"name": "now-fine", "kind": "client"}, headers=mutation_headers(h.admin_headers(csrf)))
    assert r.status_code == 201


# ---------------------------------------------------------------------------
# Login failure budgets / step-up 429
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("step_up", [False, True], ids=["login", "step-up"])
def test_password_check_allows_revocation_and_rechecks_before_commit(tmp_path, monkeypatch, step_up):
    h = make_harness(tmp_path)
    h.seed_active_admin_source()

    async def run():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=h.admin.app), base_url=ADMIN_ORIGIN) as client:
            path = "/api/v1/session"
            initial = await client.post(path, headers={"X-Forwarded-For": "100.64.0.10"}, json={"password": ADMIN_PASSWORD})
            headers = h.admin_headers(initial.json()["csrf"])
            loop = asyncio.get_running_loop()
            loop_thread = threading.get_ident()
            checking = asyncio.Event()
            resume = threading.Event()
            verify = auth_service.verify_password

            def pause_verification(*args):
                loop.call_soon_threadsafe(checking.set)
                if threading.get_ident() != loop_thread:
                    assert resume.wait(5)
                return verify(*args)

            monkeypatch.setattr(auth_service, "verify_password", pause_verification)
            endpoint = path + "/step-up" if step_up else path
            pending = asyncio.create_task(client.post(endpoint, headers=headers, json={"password": ADMIN_PASSWORD}))
            try:
                await asyncio.wait_for(checking.wait(), 5)
                assert not pending.done()
                if step_up:
                    revoked = await client.delete(path, headers=headers)
                else:
                    revoked = await client.post(
                        "/api/v1/devices/phone-a/actions", headers=mutation_headers(headers), json={"action": "disable"}
                    )
                assert revoked.is_success
            finally:
                resume.set()
            result = await pending
            assert result.status_code == (401 if step_up else 403)
            assert "set-cookie" not in result.headers
            assert all(session["revoked_at"] is not None for session in _sessions(h))

    asyncio.run(run())


@pytest.mark.parametrize("cancel", [False, True], ids=["normal", "cancel-in-flight"])
def test_overlapping_login_and_step_up_share_failure_budget(tmp_path, monkeypatch, cancel):
    monkeypatch.setattr(app_module, "_now", lambda: 1767226050)
    h = make_harness(tmp_path, overrides={"rate_limit": {"login_failures_per_source": 1}})
    h.seed_active_admin_source()

    async def run():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=h.admin.app), base_url=ADMIN_ORIGIN) as client:
            path = "/api/v1/session"
            login = await client.post(path, headers={"X-Forwarded-For": "100.64.0.10"}, json={"password": ADMIN_PASSWORD})
            headers = h.admin_headers(login.json()["csrf"])
            if cancel:
                loop = asyncio.get_running_loop()
                verify = auth_service.verify_password

                def cancel_during_check(*args):
                    loop.call_soon_threadsafe(failed.cancel)
                    return verify(*args)

                monkeypatch.setattr(auth_service, "verify_password", cancel_during_check)
            failed = asyncio.create_task(client.post(path, headers=headers, json={"password": "wrong"}))
            retry = asyncio.create_task(client.post(path + "/step-up", headers=headers, json={"password": ADMIN_PASSWORD}))
            if cancel:
                with pytest.raises(asyncio.CancelledError):
                    await failed
            else:
                assert (await failed).status_code == 401
            blocked = await retry
            assert blocked.status_code == 429 and int(blocked.headers["Retry-After"]) > 0

    asyncio.run(run())


def test_login_failure_budget_429_persists_across_restart(tmp_path, monkeypatch):
    fixed_now = 1767226050
    monkeypatch.setattr(app_module, "_now", lambda: fixed_now)
    h = make_harness(tmp_path)
    h.seed_device("phone-a", kind="client", ipv4="100.64.0.10")
    client = h.admin
    headers = {"X-Forwarded-For": "100.64.0.10"}
    for _ in range(6):
        r = client.post("/api/v1/session", json={"password": "wrong"}, headers=headers)
        assert r.status_code == 401
    r = client.post("/api/v1/session", json={"password": ADMIN_PASSWORD}, headers=headers)
    assert r.status_code == 429 and r.json()["code"] == "rate_limited"
    assert "Retry-After" in r.headers and int(r.headers["Retry-After"]) >= 1
    # Persisted in rate_limit_counters -> still limited after a restart.
    h2 = reopen_harness(h)
    h.runtime.close()
    c2 = h2.admin
    r = c2.post("/api/v1/session", json={"password": ADMIN_PASSWORD}, headers=headers)
    assert r.status_code == 429 and r.json()["code"] == "rate_limited"
    # The audit log recorded the failures without any password material.
    with h2.db.read() as conn:
        rows = conn.execute(select(schema.audit_log).where(schema.audit_log.c.action == "login-failure")).all()
        assert len(rows) >= 6
        assert all("wrong" not in (r._mapping["detail_json"] or "") for r in rows)


def test_step_up_rate_limit_returns_429_and_keeps_session(tmp_path, monkeypatch):
    fixed_now = 1767226050
    monkeypatch.setattr(app_module, "_now", lambda: fixed_now)
    h = make_harness(tmp_path)
    client, login = h.login_admin_and_get_csrf()
    csrf = login["csrf"]
    headers = h.admin_headers(csrf)
    # 6 failures share the login budget (the successful login itself is not a failure).
    for i in range(6):
        r = client.post("/api/v1/session/step-up", json={"password": "wrong"}, headers=headers)
        assert r.status_code == 403 and r.json()["code"] == "step_up_failed", (i, r.text)
    r = client.post("/api/v1/session/step-up", json={"password": ADMIN_PASSWORD}, headers=headers)
    assert r.status_code == 429 and r.json()["code"] == "rate_limited"
    assert "Retry-After" in r.headers
    # Session is still valid after 403/429 step-up responses.
    r = client.get("/api/v1/session", headers={"X-Forwarded-For": "100.64.0.10"})
    assert r.json()["authenticated"] is True
    # Login itself is now also rate limited for this source.
    r = h.fresh_uds_client("admin.example.test").post(
        "/api/v1/session", json={"password": ADMIN_PASSWORD}, headers={"X-Forwarded-For": "100.64.0.10"}
    )
    assert r.status_code == 429
    # Step-up without CSRF is rejected before touching credentials.
    with h.db.write() as conn:
        conn.execute(delete(schema.rate_limit_counters))
    r = client.post(
        "/api/v1/session/step-up", json={"password": ADMIN_PASSWORD}, headers={"X-Forwarded-For": "100.64.0.10", "Origin": ADMIN_ORIGIN, "Content-Type": "application/json"}
    )
    assert r.status_code == 403 and r.json()["code"] == "csrf_failed"


def test_step_up_totp_required_and_replay(tmp_path):
    h = make_harness(tmp_path, totp=True)
    client, login = h.login_admin_and_get_csrf_with_totp()
    csrf = login["csrf"]
    headers = h.admin_headers(csrf)
    # Force the fresh window closed.
    with h.db.write() as conn:
        conn.execute(update(schema.sessions).values(fresh_until=h.now - 1))
    # Missing TOTP code -> step_up_failed (not 401), budget counted.
    r = client.post("/api/v1/session/step-up", json={"password": ADMIN_PASSWORD}, headers=headers)
    assert r.status_code == 403 and r.json()["code"] == "step_up_failed"
    with h.db.write() as conn:
        conn.execute(delete(schema.rate_limit_counters))
    # Current step code was consumed by login, so reuse -> 403 (replay).
    used_code = h._last_totp_code
    r = client.post("/api/v1/session/step-up", json={"password": ADMIN_PASSWORD, "code": used_code}, headers=headers)
    assert r.status_code == 403 and r.json()["code"] == "step_up_failed"
    with h.db.write() as conn:
        conn.execute(delete(schema.rate_limit_counters))
    # Next-step code succeeds and is consumed.
    code = totp_now(h, offset_steps=1)
    r = client.post("/api/v1/session/step-up", json={"password": ADMIN_PASSWORD, "code": code}, headers=headers)
    assert r.status_code == 200 and r.json()["fresh"] is True
    # Fresh operation works after step-up (create device).
    r = client.post("/api/v1/devices", json={"name": "step-up-created", "kind": "client"}, headers=mutation_headers(headers))
    assert r.status_code == 201
    # Replaying the same code for another step-up (after expiring fresh again) fails
    # and leaves the session valid but non-fresh.
    with h.db.write() as conn:
        conn.execute(update(schema.sessions).values(fresh_until=h.now - 1))
    r = client.post("/api/v1/session/step-up", json={"password": ADMIN_PASSWORD, "code": code}, headers=headers)
    assert r.status_code == 403 and r.json()["code"] == "step_up_failed"
    r = client.post("/api/v1/devices", json={"name": "step-up-created-2", "kind": "client"}, headers=mutation_headers(headers))
    assert r.status_code == 403 and r.json()["code"] == "fresh_login_required"


def _login_with_totp(self: Harness):
    if not hasattr(self, "_last_totp_code"):
        self._last_totp_code = None
    self.seed_active_admin_source()
    code = totp_now(self, offset_steps=0)
    self._last_totp_code = code
    client = self.admin
    data = self.admin_login(client=client, code=code)
    return client, data


Harness.login_admin_and_get_csrf_with_totp = _login_with_totp  # type: ignore[attr-defined]
