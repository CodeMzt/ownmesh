"""Host-policy leases, key-overlap multi-signature and desktop password tickets."""

from __future__ import annotations

import copy
import hashlib
import secrets

import pytest
from sqlalchemy import select, update
from support import Harness, make_harness, make_p256, mutation_headers

from app.db import schema
from app.domain.canonical import canonical_bytes
from app.domain.crypto import (
    HOST_POLICY_PREFIX,
    b64url_encode,
    ed25519_private_from_seed,
    generate_ed25519_keypair,
    iso_ts_to_epoch,
    sign_payload,
)
from app.domain.trust import verify_bootstrap_bundle, verify_host_policy, verify_ticket_response
from app.services import ops as ops_service
from app.services.keys import activate_host_key, add_host_key, retire_host_key
from app.services.store import get_rev

FP_B = "SHA256:" + "A" * 43 + "="
XFF_ADMIN = "100.64.0.10"
XFF_TARGET = "100.64.0.20"


def _admin(h: Harness):
    h.seed_active_admin_source("phone-a", XFF_ADMIN)
    data = h.admin_login()
    return h.admin, data["csrf"]


def _action(h: Harness, client, csrf: str, ref: str, action: str, **payload):
    return client.post(
        f"/api/v1/devices/{ref}/actions",
        json={"action": action, **payload},
        headers=mutation_headers(h.admin_headers(csrf)),
    )


def _pins(h: Harness) -> dict:
    r = h.portal.get("/api/v1/well-known/mesh", headers={"X-Forwarded-For": XFF_ADMIN})
    assert r.status_code == 200, r.text
    data = r.json()
    return {"host_policy_keys": data["host_policy_keys"], "password_ticket_keys": data["password_ticket_keys"]}


def _policy(h: Harness, *, source_ip: str = XFF_TARGET, nonce: str | None = None):
    n = nonce or secrets.token_hex(16)
    r = h.internal.get(f"/internal/v1/host-policy?nonce={n}", headers={"X-Forwarded-For": source_ip})
    return r, n


def _register_admin_and_ssh(h: Harness, client, csrf: str, ssh_pub: str | None = None, *, login=None):
    admin_pub, sign = login or make_p256()[:2]
    if ssh_pub is None:
        ssh_pub, _, _ = make_p256()
    r = client.post("/api/v1/pairing/challenge", json={"purpose": "register", "sshPublic": ssh_pub}, headers=h.admin_headers(csrf))
    assert r.status_code == 200, r.text
    ch = r.json()
    r = client.post(
        "/api/v1/pairing",
        json={
            "purpose": "register",
            "nonce": ch["nonce"],
            "public": admin_pub,
            "signature": sign(ch["message"]),
            "sshPublic": ssh_pub,
            "label": "test-laptop",
        },
        headers=h.admin_headers(csrf),
    )
    assert r.status_code == 201, r.text
    return admin_pub, sign, ssh_pub


def _setup(h: Harness, *, grant: bool = True, ssh_pub: str | None = None):
    client, csrf = _admin(h)
    admin_pub, sign, ssh_pub = _register_admin_and_ssh(h, client, csrf, ssh_pub)
    target = h.seed_device("work-pc", kind="target", status="active", ipv4=XFF_TARGET, transport="exchange", fingerprint=FP_B)
    r = _action(h, client, csrf, target["id"], "issue-certificate")
    assert r.status_code == 200, r.text
    if grant:
        r = client.put(
            "/api/v1/access/rules/phone-a/work-pc",
            json={"remote": "control", "files": "read"},
            headers=h.admin_headers(csrf),
        )
        assert r.status_code == 200, r.text
    ctx = {
        "client": client,
        "csrf": csrf,
        "target": target,
        "admin_pub": admin_pub,
        "sign": sign,
        "ssh_pub": ssh_pub,
    }
    return ctx


# ---------------------------------------------------------------------------
# Basic host policy
# ---------------------------------------------------------------------------


def test_files_only_remote_only_and_withdrawal(tmp_path):
    h = make_harness(tmp_path)
    ctx = _setup(h, grant=False)
    client, headers = ctx["client"], h.admin_headers(ctx["csrf"])
    for remote, files in (("deny", "read"), ("deny", "write"), ("deny", "deny"), ("view", "deny")):
        r = client.put(
            "/api/v1/access/rules/phone-a/work-pc",
            json={"remote": remote, "files": files}, headers=headers,
        )
        assert r.status_code == 200
        payload = _policy(h)[0].json()["payload"]
        if remote == files == "deny":
            assert payload["grants"] == payload["peers"] == []
            continue
        grant, = payload["grants"]
        assert grant["public_key"] == ctx["ssh_pub"]
        assert (grant["remote"], grant["files"], grant["clipboard"]) == (remote, files, False)
    keys = client.get("/api/v1/trusted-devices", headers=headers).json()["keys"]
    ssh = next(k for k in keys if k["kind"] == "ssh_access")
    assert client.delete(f"/api/v1/trusted-devices/{ssh['id']}", headers=headers).is_success
    revoked = _policy(h)[0].json()["payload"]
    assert revoked["grants"] == revoked["peers"] == []
    assert revoked["policy_revision"] > payload["policy_revision"]

    # Pair again from the same source. The host must receive exactly the new key
    # and the original directional grant, without claiming additional permissions.
    _, _, replacement = _register_admin_and_ssh(
        h, client, ctx["csrf"], login=(ctx["admin_pub"], ctx["sign"])
    )
    repaired = _policy(h)[0].json()["payload"]
    assert repaired["policy_revision"] == revoked["policy_revision"] + 1
    restored, = repaired["grants"]
    assert restored["public_key"] == replacement != ctx["ssh_pub"]
    assert (restored["remote"], restored["files"], restored["clipboard"]) == ("view", "deny", False)


def test_ambiguous_or_invalid_historical_points_cannot_grant_access(tmp_path):
    h = make_harness(tmp_path)
    ctx = _setup(h)
    with h.db.write() as conn:
        ssh = conn.execute(select(schema.device_keys).where(schema.device_keys.c.kind == "ssh_access")).one()
        conn.execute(schema.device_keys.insert().values(
            id="key_shadow", device_id=ctx["target"]["id"], public_point=ssh.public_point,
            kind="ssh_access", created_at=ssh.created_at,
        ))
    assert _policy(h)[0].json()["payload"]["grants"] == []
    with h.db.write() as conn:
        conn.execute(update(schema.device_keys).where(schema.device_keys.c.id == "key_shadow").values(revoked_at=1))
    assert len(_policy(h)[0].json()["payload"]["grants"]) == 1
    with h.db.write() as conn:
        conn.execute(update(schema.device_keys).where(schema.device_keys.c.id == ssh.id).values(
            public_point=b"\x04" + bytes(64),
        ))
    assert _policy(h)[0].json()["payload"]["grants"] == []


def test_host_policy_auth_content_signature_nonce_and_ttl(tmp_path):
    h = make_harness(tmp_path)
    ctx = _setup(h)
    client, csrf, ssh_pub = ctx["client"], ctx["csrf"], ctx["ssh_pub"]
    # Target auth: unknown source IP, missing/malformed nonce, unknown query params.
    r, _ = _policy(h, source_ip="100.64.0.99")
    assert r.status_code == 403 and r.json()["code"] == "forbidden"
    r = h.internal.get("/internal/v1/host-policy", headers={"X-Forwarded-For": XFF_TARGET})
    assert r.status_code == 400 and r.json()["code"] == "invalid_request"
    for bad in ("ABCDEF" * 5 + "AB", "0" * 31, "z" * 32):
        r = h.internal.get(f"/internal/v1/host-policy?nonce={bad}", headers={"X-Forwarded-For": XFF_TARGET})
        assert r.status_code == 400
    r = h.internal.get(f"/internal/v1/host-policy?nonce={'0' * 32}&extra=1", headers={"X-Forwarded-For": XFF_TARGET})
    assert r.status_code == 400 and r.json()["code"] == "invalid_request"
    # Host policy is only served on the internal vhost.
    for c in (client, h.portal, h.egress, h.ops):
        rr = c.get(f"/internal/v1/host-policy?nonce={'0' * 32}", headers={"X-Forwarded-For": XFF_TARGET})
        assert rr.status_code in (404, 405), rr.status_code
    # Valid fetch.
    r, nonce = _policy(h)
    assert r.status_code == 200, r.text
    assert r.headers["cache-control"] == "no-store" and "etag" not in {k.lower() for k in r.headers.keys()}
    env = r.json()
    assert set(env) == {"payload", "signatures"}
    payload = env["payload"]
    assert set(payload) == {
        "v", "target_id", "target", "nonce", "issued_at", "expires_at", "policy_revision",
        "peers", "grants", "host_policy_keys", "password_ticket_keys",
    }
    assert "kid" not in payload and "kid" not in env
    assert payload["v"] == 1
    assert payload["target_id"] == ctx["target"]["id"] and payload["target"] == "work-pc"
    assert payload["nonce"] == nonce
    issued = iso_ts_to_epoch(payload["issued_at"])
    expires = iso_ts_to_epoch(payload["expires_at"])
    assert expires - issued == 120
    assert expires - issued <= h.settings.security.host_policy_ttl_s <= 300
    with h.db.read() as conn:
        assert payload["policy_revision"] == get_rev(conn, "policy_rev")
    # Content: only active eligible sources with a grant and a registered ssh_access key.
    phone_a_id = client.get("/api/v1/devices/phone-a", headers={"X-Forwarded-For": XFF_ADMIN}).json()["id"]
    assert payload["peers"] == [{"id": phone_a_id, "name": "phone-a", "addresses": [XFF_ADMIN]}]
    assert len(payload["grants"]) == 1
    grant = payload["grants"][0]
    assert set(grant) == {"source_id", "name", "public_key", "remote", "files", "clipboard"}
    assert grant["source_id"] == phone_a_id and grant["name"] == "phone-a"
    assert grant["remote"] == "control" and grant["files"] == "read" and grant["clipboard"] is True
    from app.domain.crypto import b64url_decode

    point = b64url_decode(ssh_pub, expected_len=65)
    assert grant["public_key"] == ssh_pub and point[0] == 4
    # Key announcement arrays have no signer-status field.
    assert payload["host_policy_keys"] == [
        {"kid": "hp_a1", "purpose": "host-policy", "public_key": payload["host_policy_keys"][0]["public_key"],
         "not_before": payload["host_policy_keys"][0]["not_before"], "not_after": payload["host_policy_keys"][0]["not_after"]}
    ]
    assert [k["kid"] for k in payload["password_ticket_keys"]] == ["pt_a1"]
    # Signature under the active host-policy key; payload has no kid.
    assert [s["kid"] for s in env["signatures"]] == ["hp_a1"]
    res = verify_host_policy(env, _pins(h), now=issued)
    assert res["accepted"], res
    assert res["authenticated_kids"] == ["hp_a1"] and res["signed_duration_s"] == 120
    assert res["policy_revision"] == payload["policy_revision"]
    # Nonce single-use: replay -> 409 conflict and no second row.
    r2, _ = _policy(h, nonce=nonce)
    assert r2.status_code == 409 and r2.json()["code"] == "conflict"
    with h.db.read() as conn:
        rows = [dict(x._mapping) for x in conn.execute(select(schema.host_policies)).all()]
    assert len(rows) == 1
    assert bytes(rows[0]["nonce_hash"]) == hashlib.sha256(nonce.encode()).digest()
    assert bytes(rows[0]["grants_digest"]) == hashlib.sha256(canonical_bytes(payload["grants"])).digest()
    assert "hp_a1" in rows[0]["signing_kids"]
    assert rows[0]["expires_at"] == expires
    # Fresh nonce produces a new policy with a new revision.
    r = client.put("/api/v1/access/rules/phone-a/work-pc", json={"remote": "view", "files": "read"}, headers=h.admin_headers(csrf))
    assert r.status_code == 200
    r3, _ = _policy(h)
    env3 = r3.json()
    assert env3["payload"]["policy_revision"] == payload["policy_revision"] + 1
    assert env3["payload"]["grants"][0]["remote"] == "view" and env3["payload"]["grants"][0]["clipboard"] is False
    res3 = verify_host_policy(env3, _pins(h), now=iso_ts_to_epoch(env3["payload"]["issued_at"]))
    assert res3["accepted"] and res3["policy_revision"] == env3["payload"]["policy_revision"]


def test_host_policy_ttl_configuration(tmp_path):
    h = make_harness(tmp_path, overrides={"security": {"host_policy_ttl_s": 300, "password_ticket_ttl_s": 120}})
    _setup(h)
    r, _ = _policy(h)
    payload = r.json()["payload"]
    assert iso_ts_to_epoch(payload["expires_at"]) - iso_ts_to_epoch(payload["issued_at"]) == 300
    res = verify_host_policy(r.json(), _pins(h), now=iso_ts_to_epoch(payload["issued_at"]))
    assert res["accepted"] and res["signed_duration_s"] == 300
    # A 301s lease is rejected by the host verifier.
    bad = copy.deepcopy(r.json())
    from datetime import UTC, datetime, timedelta

    new_exp = datetime.strptime(payload["issued_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC) + timedelta(seconds=301)
    bad["payload"]["expires_at"] = new_exp.strftime("%Y-%m-%dT%H:%M:%SZ")
    res_bad = verify_host_policy(bad, _pins(h), now=iso_ts_to_epoch(payload["issued_at"]))
    assert not res_bad["accepted"] and res_bad["reason"] == "ttl_exceeded"


# ---------------------------------------------------------------------------
# Host-policy key overlap: multi-signing, old-pin verification, rotation
# ---------------------------------------------------------------------------


def test_host_policy_dual_sign_overlap_and_old_host_learns_new_keys(tmp_path):
    h = make_harness(tmp_path)
    ctx = _setup(h)
    client = ctx["client"]
    r, _ = _policy(h)
    assert r.status_code == 200
    pins_before = _pins(h)
    t0 = h.now
    with h.db.read() as conn:
        rev_before = get_rev(conn, "policy_rev")
    # Add pending keys: they are announced (without status) but are not signers yet.
    new_hp = add_host_key(h.db, h.runtime.secrets, "host_policy", now=t0)
    new_pt = add_host_key(h.db, h.runtime.secrets, "password_ticket", now=t0)
    with h.db.read() as conn:
        hp_row = conn.execute(select(schema.signing_keys).where(schema.signing_keys.c.kid == new_hp)).one()._mapping
        pt_row = conn.execute(select(schema.signing_keys).where(schema.signing_keys.c.kid == new_pt)).one()._mapping
        assert hp_row["status"] == "pending" and hp_row["pending_announced_at"] == t0
        assert pt_row["status"] == "pending" and pt_row["pending_announced_at"] == t0
        assert hp_row["retiring_since"] is None and pt_row["retiring_since"] is None
        assert [s.kid for s in h.runtime.keys._signers(conn, "host_policy")] == ["hp_a1"]
        assert [s.kid for s in h.runtime.keys._signers(conn, "password_ticket")] == ["pt_a1"]
    r, _ = _policy(h)
    env_pending = r.json()
    assert [s["kid"] for s in env_pending["signatures"]] == ["hp_a1"]
    assert {k["kid"] for k in env_pending["payload"]["host_policy_keys"]} == {"hp_a1", new_hp}
    assert {k["kid"] for k in env_pending["payload"]["password_ticket_keys"]} == {"pt_a1", new_pt}
    for key in env_pending["payload"]["host_policy_keys"] + env_pending["payload"]["password_ticket_keys"]:
        assert set(key) == {"kid", "purpose", "public_key", "not_before", "not_after"}
    # A host pinned only to pre-existing keys verifies with its old pin, learns the
    # pending announcement keys, and does not accept a pending key as authenticator yet.
    now_pending = iso_ts_to_epoch(env_pending["payload"]["issued_at"])
    res_pending = verify_host_policy(env_pending, pins_before, now=now_pending)
    assert res_pending["accepted"], res_pending
    assert res_pending["authenticated_kids"] == ["hp_a1"]
    assert res_pending["learned_announced_host_policy_keys"] == [new_hp]
    assert res_pending["learned_announced_password_ticket_keys"] == [new_pt]
    pending_sig = b64url_encode(
        sign_payload(HOST_POLICY_PREFIX, env_pending["payload"], h.runtime.keys.private_key("host_policy", new_hp))
    )
    forged = {"payload": env_pending["payload"], "signatures": [{"kid": new_hp, "signature": pending_sig}]}
    res_forged = verify_host_policy(forged, pins_before, now=now_pending)
    assert not res_forged["accepted"] and res_forged["reason"] == "no_pinned_signature"
    # Activation is refused until pending_announced_at + 7 days.
    t_act = t0 + 7 * 86400
    with pytest.raises(ValueError):
        activate_host_key(h.db, h.runtime.secrets, "host_policy", new_hp, now=t_act - 1)
    with pytest.raises(ValueError):
        activate_host_key(h.db, h.runtime.secrets, "password_ticket", new_pt, now=t_act - 1)
    # Activate at exactly 7 days: previous active keys become retiring; both active +
    # retiring sign and are announced.
    activate_host_key(h.db, h.runtime.secrets, "host_policy", new_hp, now=t_act)
    activate_host_key(h.db, h.runtime.secrets, "password_ticket", new_pt, now=t_act)
    with h.db.read() as conn:
        assert get_rev(conn, "policy_rev") == rev_before  # key-set changes never bump policy_rev
        for kid in ("hp_a1", "pt_a1"):
            row = conn.execute(select(schema.signing_keys).where(schema.signing_keys.c.kid == kid)).one()._mapping
            assert row["status"] == "retiring" and row["retiring_since"] == t_act
    r, _ = _policy(h)
    assert r.status_code == 200
    env = r.json()
    payload = env["payload"]
    assert {s["kid"] for s in env["signatures"]} == {"hp_a1", new_hp}
    assert {k["kid"] for k in payload["host_policy_keys"]} == {"hp_a1", new_hp}
    assert {k["kid"] for k in payload["password_ticket_keys"]} == {"pt_a1", new_pt}
    for key in payload["host_policy_keys"] + payload["password_ticket_keys"]:
        assert "status" not in key
    now = iso_ts_to_epoch(payload["issued_at"])
    pins_after = _pins(h)
    assert {k["kid"] for k in pins_after["host_policy_keys"]} == {"hp_a1", new_hp}
    res = verify_host_policy(env, pins_after, now=now)
    assert res["accepted"], res
    assert set(res["authenticated_kids"]) == {"hp_a1", new_hp}
    assert set(res["announced_host_policy_keys"]) == {"hp_a1", new_hp}
    assert res["learned_announced_host_policy_keys"] == [] and res["learned_announced_password_ticket_keys"] == []
    # A host pinned only to the old retiring key verifies with its pre-existing pin and
    # learns the new keys from the signed announcement arrays.
    old_only_pins = {k: [x for x in v if x["kid"] == ("hp_a1" if k == "host_policy_keys" else "pt_a1")] for k, v in pins_before.items()}
    res_old = verify_host_policy(env, old_only_pins, now=now)
    assert res_old["accepted"], res_old
    assert res_old["authenticated_kids"] == ["hp_a1"]
    assert res_old["ignored_unpinned_witness_kids"] == [new_hp]
    assert res_old["learned_announced_host_policy_keys"] == [new_hp]
    assert res_old["learned_announced_password_ticket_keys"] == [new_pt]
    # Unknown witness signature is ignored (not malformed, not authenticating).
    witness_seed, witness_pub = generate_ed25519_keypair()
    witness_sig = b64url_encode(sign_payload(HOST_POLICY_PREFIX, payload, ed25519_private_from_seed(witness_seed)))
    env_w = copy.deepcopy(env)
    env_w["signatures"].append({"kid": "witness_x", "signature": witness_sig})
    res_w = verify_host_policy(env_w, pins_after, now=now)
    assert res_w["accepted"] and res_w["ignored_unpinned_witness_kids"] == ["witness_x"]
    # Pinned key with an invalid signature fails closed; duplicate kid fails closed;
    # payload carrying a kid field is rejected as an unknown field.
    bad = copy.deepcopy(env)
    for s in bad["signatures"]:
        if s["kid"] == new_hp:
            s["signature"] = "A" * 86
    res_bad = verify_host_policy(bad, pins_after, now=now)
    assert not res_bad["accepted"] and res_bad["reason"] == "signature_verification_failed" and res_bad["offending_kid"] == new_hp
    dup = copy.deepcopy(env)
    dup["signatures"].append(dict(dup["signatures"][0]))
    res_dup = verify_host_policy(dup, pins_after, now=now)
    assert not res_dup["accepted"] and res_dup["reason"] == "duplicate_kid"
    unk = copy.deepcopy(env)
    unk["payload"]["kid"] = new_hp
    res_unk = verify_host_policy(unk, pins_after, now=now)
    assert not res_unk["accepted"] and res_unk["reason"] == "unknown_field" and res_unk["field"] == "kid"
    # Retirement is refused until retiring_since + 7 days, then old-only pins fail closed.
    t_ret = t_act + 7 * 86400
    with pytest.raises(ValueError):
        retire_host_key(h.db, h.runtime.secrets, "host_policy", "hp_a1", now=t_ret - 1)
    with pytest.raises(ValueError):
        retire_host_key(h.db, h.runtime.secrets, "password_ticket", "pt_a1", now=t_ret - 1)
    retire_host_key(h.db, h.runtime.secrets, "host_policy", "hp_a1", now=t_ret)
    retire_host_key(h.db, h.runtime.secrets, "password_ticket", "pt_a1", now=t_ret)
    with h.db.read() as conn:
        for kid in ("hp_a1", "pt_a1"):
            row = conn.execute(select(schema.signing_keys).where(schema.signing_keys.c.kid == kid)).one()._mapping
            assert row["status"] == "retired" and row["retired_at"] == t_ret
        assert get_rev(conn, "policy_rev") == rev_before
    r, _ = _policy(h)
    env_after = r.json()
    assert [s["kid"] for s in env_after["signatures"]] == [new_hp]
    assert [k["kid"] for k in env_after["payload"]["host_policy_keys"]] == [new_hp]
    assert [k["kid"] for k in env_after["payload"]["password_ticket_keys"]] == [new_pt]
    res_old_fail = verify_host_policy(env_after, old_only_pins, now=iso_ts_to_epoch(env_after["payload"]["issued_at"]))
    assert not res_old_fail["accepted"] and res_old_fail["reason"] == "no_pinned_signature"
    res_new = verify_host_policy(env_after, pins_after, now=iso_ts_to_epoch(env_after["payload"]["issued_at"]))
    assert res_new["accepted"] and res_new["authenticated_kids"] == [new_hp]
    # The signed inventory also announces the rotated key sets (inventory_rev bumped on changes).
    r = client.get("/api/v1/inventory", headers={"X-Forwarded-For": XFF_ADMIN})
    inv_env = r.json()
    assert [k["kid"] for k in inv_env["payload"]["host_policy_keys"]] == [new_hp]
    assert [k["kid"] for k in inv_env["payload"]["password_ticket_keys"]] == [new_pt]
    with h.db.read() as conn:
        assert get_rev(conn, "policy_rev") == rev_before


@pytest.mark.parametrize(
    ("purpose", "active_kid"),
    [("host_policy", "hp_a1"), ("password_ticket", "pt_a1")],
)
def test_host_key_activation_retirement_boundaries_and_irreversible(tmp_path, purpose, active_kid):
    h = make_harness(tmp_path / purpose)
    t0 = h.now
    with h.db.read() as conn:
        inv_before = get_rev(conn, "inventory_rev")
        policy_before = get_rev(conn, "policy_rev")
    new_kid = add_host_key(h.db, h.runtime.secrets, purpose, now=t0)
    with h.db.read() as conn:
        row = conn.execute(select(schema.signing_keys).where(schema.signing_keys.c.kid == new_kid)).one()._mapping
        assert row["status"] == "pending" and row["pending_announced_at"] == t0 and row["retiring_since"] is None
        assert get_rev(conn, "inventory_rev") == inv_before + 1
        assert get_rev(conn, "policy_rev") == policy_before
    # 6d23h59m59s (7d - 1s) is rejected; exactly 7d is accepted.
    almost_seven_days = t0 + 6 * 86400 + 23 * 3600 + 59 * 60 + 59
    with pytest.raises(ValueError, match="7 days"):
        activate_host_key(h.db, h.runtime.secrets, purpose, new_kid, now=almost_seven_days)
    with h.db.read() as conn:
        assert conn.scalar(
            select(schema.signing_keys.c.status).where(schema.signing_keys.c.kid == new_kid)
        ) == "pending"
        assert conn.scalar(
            select(schema.signing_keys.c.status).where(schema.signing_keys.c.kid == active_kid)
        ) == "active"
        assert get_rev(conn, "inventory_rev") == inv_before + 1
    t_act = t0 + 7 * 86400
    activate_host_key(h.db, h.runtime.secrets, purpose, new_kid, now=t_act)
    with h.db.read() as conn:
        assert conn.scalar(
            select(schema.signing_keys.c.status).where(schema.signing_keys.c.kid == new_kid)
        ) == "active"
        old = conn.execute(select(schema.signing_keys).where(schema.signing_keys.c.kid == active_kid)).one()._mapping
        assert old["status"] == "retiring" and old["retiring_since"] == t_act
        assert get_rev(conn, "inventory_rev") == inv_before + 2
        assert get_rev(conn, "policy_rev") == policy_before
        assert [s.kid for s in h.runtime.keys._signers(conn, purpose)] == [new_kid, active_kid]
    # Pending/retired are irreversible: active cannot be activated/retired, pending
    # cannot be retired directly, and retired cannot be activated/retired again.
    with pytest.raises(ValueError, match="pending"):
        activate_host_key(h.db, h.runtime.secrets, purpose, active_kid, now=t_act)
    with pytest.raises(ValueError, match="retiring"):
        activate_host_key(h.db, h.runtime.secrets, purpose, active_kid, now=t_act + 7 * 86400)
    with pytest.raises(ValueError, match="active"):
        retire_host_key(h.db, h.runtime.secrets, purpose, new_kid, now=t_act + 7 * 86400)
    pending_extra = add_host_key(h.db, h.runtime.secrets, purpose, now=t_act)
    with h.db.read() as conn:
        assert get_rev(conn, "inventory_rev") == inv_before + 3
        assert get_rev(conn, "policy_rev") == policy_before
    with pytest.raises(ValueError, match="pending"):
        retire_host_key(h.db, h.runtime.secrets, purpose, pending_extra, now=t_act + 7 * 86400)
    # A row without explicit timing metadata is rejected (defensive; migration
    # backfills legacy rows conservatively instead of using created_at).
    with h.db.write() as conn:
        conn.execute(
            update(schema.signing_keys)
            .where(schema.signing_keys.c.kid == pending_extra)
            .values(pending_announced_at=None)
        )
    with pytest.raises(ValueError, match="no recorded announcement time"):
        activate_host_key(h.db, h.runtime.secrets, purpose, pending_extra, now=t_act + 7 * 86400)
    with h.db.write() as conn:
        conn.execute(
            update(schema.signing_keys)
            .where(schema.signing_keys.c.kid == active_kid)
            .values(retiring_since=None)
        )
    with pytest.raises(ValueError, match="no recorded retirement-start time"):
        retire_host_key(h.db, h.runtime.secrets, purpose, active_kid, now=t_act + 7 * 86400)
    with h.db.write() as conn:
        conn.execute(
            update(schema.signing_keys)
            .where(schema.signing_keys.c.kid == active_kid)
            .values(retiring_since=t_act)
        )
    # Overlap 6d23h59m59s is rejected; exactly 7d is accepted.
    t_ret = t_act + 7 * 86400
    with pytest.raises(ValueError, match="7 days"):
        retire_host_key(h.db, h.runtime.secrets, purpose, active_kid, now=t_ret - 1)
    with h.db.read() as conn:
        assert conn.scalar(
            select(schema.signing_keys.c.status).where(schema.signing_keys.c.kid == active_kid)
        ) == "retiring"
    retire_host_key(h.db, h.runtime.secrets, purpose, active_kid, now=t_ret)
    with h.db.read() as conn:
        retired = conn.execute(select(schema.signing_keys).where(schema.signing_keys.c.kid == active_kid)).one()._mapping
        assert retired["status"] == "retired" and retired["retired_at"] == t_ret
        assert get_rev(conn, "inventory_rev") == inv_before + 4
        assert get_rev(conn, "policy_rev") == policy_before
        assert [s.kid for s in h.runtime.keys._signers(conn, purpose)] == [new_kid]
        announced = (
            h.runtime.keys.host_policy_key_objects(conn)
            if purpose == "host_policy"
            else h.runtime.keys.password_ticket_key_objects(conn)
        )
        assert {k["kid"] for k in announced} == {new_kid, pending_extra}
    with pytest.raises(ValueError, match="pending"):
        activate_host_key(h.db, h.runtime.secrets, purpose, active_kid, now=t_ret)
    with pytest.raises(ValueError, match="terminal"):
        retire_host_key(h.db, h.runtime.secrets, purpose, active_kid, now=t_ret)


# ---------------------------------------------------------------------------
# Drain (disabled/revoked) and quarantine empty-grant policies
# ---------------------------------------------------------------------------


def test_host_policy_drain_for_disabled_and_revoked_targets(tmp_path):
    h = make_harness(tmp_path)
    ctx = _setup(h)
    client, csrf = ctx["client"], ctx["csrf"]
    target_id = ctx["target"]["id"]
    # Disable via API (Fresh) -> within the bounded drain window only an empty-grant policy is issued.
    r = _action(h, client, csrf, target_id, "disable")
    assert r.status_code == 200
    r, _ = _policy(h)
    assert r.status_code == 200, r.text
    env = r.json()
    assert env["payload"]["grants"] == [] and env["payload"]["peers"] == []
    assert env["payload"]["target_id"] == target_id
    res = verify_host_policy(env, _pins(h), now=iso_ts_to_epoch(env["payload"]["issued_at"]))
    assert res["accepted"], res
    # Outside the drain window (<= host_policy_ttl_s) the target is no longer authenticated.
    with h.db.write() as conn:
        conn.execute(
            update(schema.devices)
            .where(schema.devices.c.id == target_id)
            .values(disabled_at=h.now - 400, updated_at=h.now - 400)
        )
    r, _ = _policy(h)
    assert r.status_code == 403 and r.json()["code"] == "forbidden"
    # Revoked target drains within its window, then stops being served.
    h2 = make_harness(tmp_path / "revoked")
    ctx2 = _setup(h2)
    r = _action(h2, ctx2["client"], ctx2["csrf"], ctx2["target"]["id"], "revoke", confirmation="work-pc")
    assert r.status_code == 200
    r, _ = _policy(h2)
    assert r.status_code == 200
    env2 = r.json()
    assert env2["payload"]["grants"] == [] and env2["payload"]["peers"] == []
    assert verify_host_policy(env2, _pins(h2), now=iso_ts_to_epoch(env2["payload"]["issued_at"]))["accepted"]
    with h2.db.write() as conn:
        conn.execute(
            update(schema.devices)
            .where(schema.devices.c.id == ctx2["target"]["id"])
            .values(revoked_at=h2.now - 400, updated_at=h2.now - 400, disabled_at=None)
        )
    r, _ = _policy(h2)
    assert r.status_code == 403
    # Pending targets and targets without a pinned host key are never served.
    h.seed_device("pending-target", kind="target", status="pending", ipv4="100.64.0.21")
    r, _ = _policy(h, source_ip="100.64.0.21")
    assert r.status_code == 403


def test_host_policy_quarantine_returns_short_empty_lease(tmp_path):
    h = make_harness(tmp_path)
    _setup(h)
    ops_service.enter_quarantine(h.db, backup_id="backup_test")
    r, _ = _policy(h)
    assert r.status_code == 200, r.text
    env = r.json()
    payload = env["payload"]
    duration = iso_ts_to_epoch(payload["expires_at"]) - iso_ts_to_epoch(payload["issued_at"])
    assert 0 < duration <= 60
    assert payload["grants"] == [] and payload["peers"] == []
    res = verify_host_policy(env, _pins(h), now=iso_ts_to_epoch(payload["issued_at"]))
    assert res["accepted"], res
    # After quarantine is cleared, leases are no longer capped at 60 s. (The minimal
    # M0.5 reconciliation revokes device keys, so grants stay empty until keys are
    # re-registered; it does not silently preserve pre-restore authorization.)
    ops_service.clear_quarantine(h.runtime)
    r, _ = _policy(h)
    assert r.status_code == 200
    env2 = r.json()
    assert iso_ts_to_epoch(env2["payload"]["expires_at"]) - iso_ts_to_epoch(env2["payload"]["issued_at"]) == 120
    assert env2["payload"]["grants"] == []
    assert verify_host_policy(env2, _pins(h), now=iso_ts_to_epoch(env2["payload"]["issued_at"]))["accepted"]


# ---------------------------------------------------------------------------
# Desktop password ticket flow
# ---------------------------------------------------------------------------


def _challenge(h: Harness, client, csrf: str, *, purpose: str, target: str | None = None, challenge: str | None = None,
               ipv4: str = XFF_ADMIN, headers: dict | None = None):
    body: dict = {"purpose": purpose}
    if target is not None:
        body["target"] = target
    if challenge is not None:
        body["challenge"] = challenge
    return client.post("/api/v1/pairing/challenge", json=body, headers=headers or h.admin_headers(csrf, ipv4=ipv4))


def test_pending_host_keys_announced_everywhere_but_not_signers(tmp_path):
    h = make_harness(tmp_path)
    ctx = _setup(h)
    client, csrf = ctx["client"], ctx["csrf"]
    pins_before = _pins(h)
    t0 = h.now
    with h.db.read() as conn:
        inv_before = get_rev(conn, "inventory_rev")
        policy_before = get_rev(conn, "policy_rev")
    new_hp = add_host_key(h.db, h.runtime.secrets, "host_policy", now=t0)
    new_pt = add_host_key(h.db, h.runtime.secrets, "password_ticket", now=t0)
    with h.db.read() as conn:
        assert get_rev(conn, "inventory_rev") == inv_before + 2
        assert get_rev(conn, "policy_rev") == policy_before
    expected_hp = {"hp_a1", new_hp}
    expected_pt = {"pt_a1", new_pt}

    def assert_announced(hp_keys, pt_keys, label):
        assert {k["kid"] for k in hp_keys} == expected_hp, label
        assert {k["kid"] for k in pt_keys} == expected_pt, label
        for key in hp_keys + pt_keys:
            assert set(key) == {"kid", "purpose", "public_key", "not_before", "not_after"}, label
            assert "status" not in key, label

    # Host-policy response announces pending keys but only active keys sign.
    r, _ = _policy(h)
    assert r.status_code == 200, r.text
    env = r.json()
    assert [s["kid"] for s in env["signatures"]] == ["hp_a1"]
    assert_announced(env["payload"]["host_policy_keys"], env["payload"]["password_ticket_keys"], "host-policy")
    res = verify_host_policy(env, pins_before, now=iso_ts_to_epoch(env["payload"]["issued_at"]))
    assert res["accepted"] and res["authenticated_kids"] == ["hp_a1"]
    assert res["learned_announced_host_policy_keys"] == [new_hp]
    assert res["learned_announced_password_ticket_keys"] == [new_pt]

    # Password ticket envelope: pending ticket key is not a signer.
    challenge = secrets.token_hex(32)
    ch = _challenge(h, client, csrf, purpose="desktop-password", target="work-pc", challenge=challenge).json()
    r = client.post(
        "/api/v1/desktop-password/authorize",
        json={
            "target": "work-pc",
            "challenge": challenge,
            "proof": {"nonce": ch["nonce"], "public": ctx["admin_pub"], "signature": ctx["sign"](ch["message"])},
        },
        headers=h.admin_headers(csrf),
    )
    assert r.status_code == 200, r.text
    assert [s["kid"] for s in r.json()["ticket"]["signatures"]] == ["pt_a1"]

    # Signed inventory announces pending keys.
    r = client.get("/api/v1/inventory", headers={"X-Forwarded-For": XFF_ADMIN})
    assert r.status_code == 200, r.text
    inv_env = r.json()
    assert_announced(
        inv_env["payload"]["host_policy_keys"],
        inv_env["payload"]["password_ticket_keys"],
        "inventory",
    )

    # Enrollment and reauth bundles share the same announcement arrays.
    r = client.post(
        "/api/v1/devices",
        json={"name": "proxy-ann", "kind": "proxy_only", "platform": "linux"},
        headers=mutation_headers(h.admin_headers(csrf)),
    )
    assert r.status_code == 201, r.text
    dev = r.json()
    r = _action(h, client, csrf, dev["id"], "enroll")
    assert r.status_code == 200, r.text
    enroll_out = r.json()
    enroll_bundle = enroll_out["bundle"]
    assert enroll_bundle["purpose"] == "enroll"
    assert_announced(enroll_bundle["host_policy_keys"], enroll_bundle["password_ticket_keys"], "enroll")
    assert verify_bootstrap_bundle(enroll_bundle, now=h.now)["valid"]
    consumed = h.portal.get(
        f"/sub/{enroll_bundle['token']}",
        headers={"X-Forwarded-For": XFF_ADMIN, "X-OwnMesh-Bootstrap": enroll_out["bootstrap_id"]},
    )
    assert consumed.status_code == 200, consumed.text
    r = _action(h, client, csrf, dev["id"], "rotate-token")
    assert r.status_code == 200, r.text
    reauth_bundle = r.json()["bundle"]
    assert reauth_bundle["purpose"] == "reauth"
    assert_announced(reauth_bundle["host_policy_keys"], reauth_bundle["password_ticket_keys"], "reauth")
    assert verify_bootstrap_bundle(reauth_bundle, now=h.now)["valid"]


def test_desktop_password_ticket_authorize_and_verify(tmp_path):
    h = make_harness(tmp_path)
    ctx = _setup(h)
    client, csrf = ctx["client"], ctx["csrf"]
    admin_pub, sign = ctx["admin_pub"], ctx["sign"]
    target_id = ctx["target"]["id"]
    challenge = secrets.token_hex(32)
    # desktop-password challenges need Write (Origin+CSRF) but not Fresh.
    with h.db.write() as conn:
        conn.execute(update(schema.sessions).values(fresh_until=h.now - 1))
    r = client.post(
        "/api/v1/pairing/challenge",
        json={"purpose": "desktop-password", "target": "work-pc", "challenge": challenge},
        headers={"X-Forwarded-For": XFF_ADMIN, "Content-Type": "application/json"},
    )
    assert r.status_code == 403 and r.json()["code"] == "origin_mismatch"
    r = _challenge(h, client, csrf, purpose="desktop-password", target="work-pc", challenge=challenge)
    assert r.status_code == 200, r.text
    ch = r.json()
    expected_msg = "OwnMesh v1\nhttps://admin.example.test\ndesktop-password\n"
    assert ch["message"].startswith(expected_msg)
    assert ch["message"].endswith(f"\n{target_id}\n{challenge}")
    assert len(ch["nonce"]) == 43
    # Challenge validation
    r = _challenge(h, client, csrf, purpose="desktop-password", target="work-pc", challenge="not-hex")
    assert r.status_code == 422 and r.json()["code"] == "validation_failed"
    r = _challenge(h, client, csrf, purpose="desktop-password", target="missing-target", challenge=challenge)
    assert r.status_code == 403 and r.json()["code"] == "permission_denied"
    r = _challenge(h, client, csrf, purpose="desktop-password", target="phone-a", challenge=challenge)
    assert r.status_code == 403 and r.json()["code"] == "permission_denied"  # not a pinned target
    # Authorize with key proof. The session is non-fresh (Write + key proof is the step-up equivalent).
    proof = {"nonce": ch["nonce"], "public": admin_pub, "signature": sign(ch["message"])}
    r = client.post(
        "/api/v1/desktop-password/authorize",
        json={"target": "work-pc", "challenge": challenge, "proof": proof},
        headers=h.admin_headers(csrf),
    )
    assert r.status_code == 200, r.text
    assert r.headers["cache-control"] == "no-store"
    ticket_resp = r.json()
    assert set(ticket_resp) == {"ticket", "expires_at"}
    ticket = ticket_resp["ticket"]
    assert set(ticket) == {"payload", "signatures"}
    payload = ticket["payload"]
    assert set(payload) == {"v", "source_id", "target_id", "challenge", "expires", "issued_at"}
    assert payload["v"] == 1 and payload["target_id"] == target_id and payload["challenge"] == challenge
    phone_a_id = client.get("/api/v1/devices/phone-a", headers={"X-Forwarded-For": XFF_ADMIN}).json()["id"]
    assert payload["source_id"] == phone_a_id
    assert ticket_resp["expires_at"] == payload["expires"]
    assert iso_ts_to_epoch(payload["expires"]) - iso_ts_to_epoch(payload["issued_at"]) == 45
    assert "kid" not in payload
    assert [s["kid"] for s in ticket["signatures"]] == ["pt_a1"]
    # Host-side verification with pre-existing password-ticket pins.
    res = verify_ticket_response(ticket_resp, _pins(h), now=iso_ts_to_epoch(payload["issued_at"]))
    assert res["accepted"], res
    assert res["authenticated_kids"] == ["pt_a1"] and res["pins_unchanged"] is True and res["ticket_lifetime_s"] == 45
    # Replay of the same host challenge before expiry returns the existing ticket (single row).
    r = _challenge(h, client, csrf, purpose="desktop-password", target="work-pc", challenge=challenge)
    ch2 = r.json()
    proof2 = {"nonce": ch2["nonce"], "public": admin_pub, "signature": sign(ch2["message"])}
    r = client.post(
        "/api/v1/desktop-password/authorize",
        json={"target": "work-pc", "challenge": challenge, "proof": proof2},
        headers=h.admin_headers(csrf),
    )
    assert r.status_code == 200 and r.json() == ticket_resp
    with h.db.read() as conn:
        rows = [dict(x._mapping) for x in conn.execute(select(schema.password_tickets)).all()]
    assert len(rows) == 1 and rows[0]["target_id"] == target_id and rows[0]["expires_at"] > h.now
    assert rows[0]["source_id"] == phone_a_id
    # Nonce replay / bad signature / consumed challenge.
    r = client.post(
        "/api/v1/desktop-password/authorize",
        json={"target": "work-pc", "challenge": challenge, "proof": proof},
        headers=h.admin_headers(csrf),
    )
    assert r.status_code == 409 and r.json()["code"] == "challenge_used"
    r = _challenge(h, client, csrf, purpose="desktop-password", target="work-pc", challenge=challenge)
    ch3 = r.json()
    bad_proof = {"nonce": ch3["nonce"], "public": admin_pub, "signature": sign("wrong")}
    r = client.post(
        "/api/v1/desktop-password/authorize",
        json={"target": "work-pc", "challenge": challenge, "proof": bad_proof},
        headers=h.admin_headers(csrf),
    )
    assert r.status_code == 400 and r.json()["code"] == "challenge_invalid"
    # The nonce was burned before verification (replaying it returns 409 challenge_used).
    good_sig_bad_nonce = dict(bad_proof, signature=sign(ch3["message"]))
    r = client.post(
        "/api/v1/desktop-password/authorize",
        json={"target": "work-pc", "challenge": challenge, "proof": good_sig_bad_nonce},
        headers=h.admin_headers(csrf),
    )
    assert r.status_code == 409 and r.json()["code"] == "challenge_used"
    # Missing Write headers -> origin/csrf failure (no state change).
    r = client.post(
        "/api/v1/desktop-password/authorize",
        json={"target": "work-pc", "challenge": challenge, "proof": bad_proof},
        headers={"X-Forwarded-For": XFF_ADMIN, "Content-Type": "application/json"},
    )
    assert r.status_code == 403 and r.json()["code"] == "origin_mismatch"
    # Authorize requires remote=control grant: downgrade to view -> 403 permission_denied.
    with h.db.write() as conn:
        conn.execute(update(schema.sessions).values(fresh_until=h.now + 300))
    r = client.put("/api/v1/access/rules/phone-a/work-pc", json={"remote": "view", "files": "read"}, headers=h.admin_headers(csrf))
    assert r.status_code == 200
    ch4 = _challenge(h, client, csrf, purpose="desktop-password", target="work-pc", challenge=secrets.token_hex(32)).json()
    r = client.post(
        "/api/v1/desktop-password/authorize",
        json={"target": "work-pc", "challenge": ch4["message"].split("\n")[-1], "proof": {"nonce": ch4["nonce"], "public": admin_pub, "signature": sign(ch4["message"])}},
        headers=h.admin_headers(csrf),
    )
    assert r.status_code == 403 and r.json()["code"] == "permission_denied"
    # Unknown / ineligible target -> 403 permission_denied (proof still required to be well-formed).
    r = client.post(
        "/api/v1/desktop-password/authorize",
        json={"target": "ghost-target", "challenge": "a" * 64, "proof": {"nonce": "x", "public": admin_pub, "signature": "y"}},
        headers=h.admin_headers(csrf),
    )
    assert r.status_code == 403 and r.json()["code"] == "permission_denied"
    # Expired ticket: a new authorization for the same host challenge returns 409 challenge_used.
    r = client.put("/api/v1/access/rules/phone-a/work-pc", json={"remote": "control", "files": "read"}, headers=h.admin_headers(csrf))
    assert r.status_code == 200
    with h.db.write() as conn:
        conn.execute(
            update(schema.password_tickets)
            .where(schema.password_tickets.c.target_id == target_id)
            .values(issued_at=h.now - 100, expires_at=h.now - 10)
        )
    ch5 = _challenge(h, client, csrf, purpose="desktop-password", target="work-pc", challenge=challenge).json()
    r = client.post(
        "/api/v1/desktop-password/authorize",
        json={"target": "work-pc", "challenge": challenge, "proof": {"nonce": ch5["nonce"], "public": admin_pub, "signature": sign(ch5["message"])}},
        headers=h.admin_headers(csrf),
    )
    assert r.status_code == 409 and r.json()["code"] == "challenge_used"
    with h.db.read() as conn:
        assert len(conn.execute(select(schema.password_tickets)).all()) == 1


def test_ticket_dual_sign_overlap_and_ticket_ttl_config(tmp_path):
    h = make_harness(tmp_path, overrides={"security": {"password_ticket_ttl_s": 120}})
    ctx = _setup(h)
    client, csrf = ctx["client"], ctx["csrf"]
    admin_pub, sign = ctx["admin_pub"], ctx["sign"]
    t0 = h.now
    pins_before = _pins(h)
    new_pt = add_host_key(h.db, h.runtime.secrets, "password_ticket", now=t0)

    def get_ticket(challenge: str) -> dict:
        ch = _challenge(h, client, csrf, purpose="desktop-password", target="work-pc", challenge=challenge).json()
        r = client.post(
            "/api/v1/desktop-password/authorize",
            json={"target": "work-pc", "challenge": challenge, "proof": {"nonce": ch["nonce"], "public": admin_pub, "signature": sign(ch["message"])}},
            headers=h.admin_headers(csrf),
        )
        assert r.status_code == 200, r.text
        return r.json()

    # Pending ticket key is announced in the host-policy key arrays but does not sign tickets yet.
    r, _ = _policy(h)
    assert {k["kid"] for k in r.json()["payload"]["password_ticket_keys"]} == {"pt_a1", new_pt}
    pending_ticket = get_ticket(secrets.token_hex(32))
    assert [s["kid"] for s in pending_ticket["ticket"]["signatures"]] == ["pt_a1"]
    t_act = t0 + 7 * 86400
    with pytest.raises(ValueError):
        activate_host_key(h.db, h.runtime.secrets, "password_ticket", new_pt, now=t_act - 1)
    activate_host_key(h.db, h.runtime.secrets, "password_ticket", new_pt, now=t_act)
    with h.db.read() as conn:
        row = conn.execute(select(schema.signing_keys).where(schema.signing_keys.c.kid == "pt_a1")).one()._mapping
        assert row["status"] == "retiring" and row["retiring_since"] == t_act
    pins_after = _pins(h)
    assert {k["kid"] for k in pins_after["password_ticket_keys"]} == {"pt_a1", new_pt}

    ticket = get_ticket(secrets.token_hex(32))
    payload = ticket["ticket"]["payload"]
    assert iso_ts_to_epoch(payload["expires"]) - iso_ts_to_epoch(payload["issued_at"]) == 120
    # MUST include the active and every retiring password-ticket key.
    assert {s["kid"] for s in ticket["ticket"]["signatures"]} == {"pt_a1", new_pt}
    now = iso_ts_to_epoch(payload["issued_at"])
    res = verify_ticket_response(ticket, pins_after, now=now)
    assert res["accepted"], res
    assert set(res["authenticated_kids"]) == {"pt_a1", new_pt}
    # A host pinned only to the old retiring key verifies with its pre-existing pin.
    old_only = {"password_ticket_keys": [k for k in pins_before["password_ticket_keys"] if k["kid"] == "pt_a1"]}
    res_old = verify_ticket_response(ticket, old_only, now=now)
    assert res_old["accepted"], res_old
    assert res_old["authenticated_kids"] == ["pt_a1"]
    assert res_old["ignored_unpinned_witness_kids"] == [new_pt]
    assert res_old["pins_unchanged"] is True
    # Unpinned extra witness ignored; duplicate kid rejected; tampered pinned sig rejected.
    witness_seed, _ = generate_ed25519_keypair()
    from app.domain.crypto import DESKTOP_PASSWORD_PREFIX

    wsig = b64url_encode(sign_payload(DESKTOP_PASSWORD_PREFIX, payload, ed25519_private_from_seed(witness_seed)))
    extra = copy.deepcopy(ticket)
    extra["ticket"]["signatures"].append({"kid": "pt_witness", "signature": wsig})
    res_extra = verify_ticket_response(extra, pins_after, now=now)
    assert res_extra["accepted"] and res_extra["ignored_unpinned_witness_kids"] == ["pt_witness"]
    dup = copy.deepcopy(ticket)
    dup["ticket"]["signatures"].append(dict(dup["ticket"]["signatures"][0]))
    res_dup = verify_ticket_response(dup, pins_after, now=now)
    assert not res_dup["accepted"] and res_dup["reason"] == "duplicate_kid"
    tampered = copy.deepcopy(ticket)
    tampered["ticket"]["payload"]["challenge"] = "0" * 64
    res_t = verify_ticket_response(tampered, pins_after, now=now)
    assert not res_t["accepted"] and res_t["reason"] == "signature_verification_failed"
    # After the old key retires, only the new active key signs; old-only pins fail closed.
    t_ret = t_act + 7 * 86400
    with pytest.raises(ValueError):
        retire_host_key(h.db, h.runtime.secrets, "password_ticket", "pt_a1", now=t_ret - 1)
    retire_host_key(h.db, h.runtime.secrets, "password_ticket", "pt_a1", now=t_ret)
    ticket2 = get_ticket(secrets.token_hex(32))
    assert [s["kid"] for s in ticket2["ticket"]["signatures"]] == [new_pt]
    assert not verify_ticket_response(ticket2, old_only, now=iso_ts_to_epoch(ticket2["ticket"]["payload"]["issued_at"]))["accepted"]
    assert verify_ticket_response(ticket2, pins_after, now=iso_ts_to_epoch(ticket2["ticket"]["payload"]["issued_at"]))["accepted"]
