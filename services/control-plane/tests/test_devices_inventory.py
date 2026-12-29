"""Devices, access grants, target certificates and per-subject signed inventory."""

from __future__ import annotations

import pytest
from sqlalchemy import event, select, update
from support import Harness, make_harness, mutation_headers

from app.db import schema
from app.domain.canonical import canonical_bytes
from app.domain.crypto import iso_ts_to_epoch
from app.domain.trust import inventory_content_digest, verify_inventory, verify_target_certificate
from app.services import inventory as inventory_service
from app.services.keys import (
    announce_next_authority,
    promote_authority,
    transition_authority,
)
from app.services.store import SigningUnavailable, bump_rev, get_rev, iso, verify_audit_chain

XFF_A = "100.64.0.10"
XFF_B = "100.64.0.11"
FP_B = "SHA256:" + "A" * 43 + "="
FP_C = "SHA256:" + "B" * 43 + "="


def _admin(h: Harness):
    h.seed_active_admin_source("phone-a", XFF_A)
    h.seed_device("phone-b", kind="client", status="active", ipv4=XFF_B)
    data = h.admin_login()
    return h.admin, data["csrf"]


def _action(h: Harness, client, csrf: str, ref: str, action: str, **payload):
    return client.post(
        f"/api/v1/devices/{ref}/actions",
        json={"action": action, **payload},
        headers=mutation_headers(h.admin_headers(csrf)),
    )


def _create(h: Harness, client, csrf: str, **body):
    return client.post("/api/v1/devices", json=body, headers=mutation_headers(h.admin_headers(csrf)))


def _trust_state_from(authority_keys, *, statuses=("active", "retiring", "next")):
    return {
        "content_digest": None,
        "highest_revision": 0,
        "highest_sequence": 0,
        "keys": [dict(k) for k in authority_keys if k["status"] in statuses],
    }


def _rows(h: Harness, table, where=None):
    with h.db.read() as conn:
        stmt = select(table)
        if where is not None:
            stmt = stmt.where(where)
        return [dict(r._mapping) for r in conn.execute(stmt).all()]


def _setup_target(h: Harness, client, csrf: str, name: str = "work-pc", ipv4: str = "100.64.0.20") -> dict:
    dev = h.seed_device(name, kind="target", status="active", ipv4=ipv4, transport="exchange", fingerprint=FP_B)
    r = _action(h, client, csrf, dev["id"], "issue-certificate")
    assert r.status_code == 200, r.text
    return dev


# ---------------------------------------------------------------------------
# Devices CRUD / PATCH / action auth classes
# ---------------------------------------------------------------------------


def test_device_create_validation_patch_rename_and_etag(tmp_path):
    h = make_harness(tmp_path)
    client, csrf = _admin(h)
    headers = h.admin_headers(csrf)
    # Invalid creates -> 422 validation_failed
    for bad in (
        {"name": "UPPER", "kind": "client"},
        {"name": "x", "kind": "client"},
        {"name": "bad_name", "kind": "client"},
        {"name": "ok-name", "kind": "router"},
        {"name": "ok-name"},
        {"name": "ok-name", "kind": "client", "unknown": 1},
    ):
        r = client.post("/api/v1/devices", json=bad, headers=mutation_headers(headers))
        assert r.status_code == 422 and r.json()["code"] == "validation_failed", bad
    # Create + Location + defaults
    r = _create(h, client, csrf, name="desk-one", kind="client", platform="windows", display={"title": "My Desk", "order": 3})
    assert r.status_code == 201, r.text
    loc = r.headers["location"]
    dev = r.json()
    assert loc == f"/api/v1/devices/{dev['id']}"
    assert dev["name"] == "desk-one" and dev["kind"] == "client" and dev["platform"] == "windows"
    assert dev["status"] == "pending" and dev["enabled"] is True
    assert dev["presentation"] == {"title": "My Desk", "model": "", "order": 3}
    assert dev["source_eligible"] is False and dev["target_eligible"] is False
    assert "address" not in dev and dev["addresses"] == []
    # Duplicate name -> 409 name_taken
    r = _create(h, client, csrf, name="desk-one", kind="client")
    assert r.status_code == 409 and r.json()["code"] == "name_taken"
    # GET by id or name with ETag/304
    r = client.get(loc, headers={"X-Forwarded-For": XFF_A})
    assert r.status_code == 200 and r.headers["etag"]
    etag = r.headers["etag"]
    r = client.get(loc, headers={"X-Forwarded-For": XFF_A, "If-None-Match": etag})
    assert r.status_code == 304 and r.content == b""
    r = client.get("/api/v1/devices/desk-one", headers={"X-Forwarded-For": XFF_A})
    assert r.status_code == 200 and r.json()["id"] == dev["id"]
    r = client.get("/api/v1/devices/no-such-device", headers={"X-Forwarded-For": XFF_A})
    assert r.status_code == 404 and r.json()["code"] == "not_found"

    # PATCH presentation only; If-Match stale -> 412, current -> 200
    r = client.patch(loc, json={"display_title": "  Renamed Desk  "}, headers=headers)
    assert r.status_code == 200 and r.json()["presentation"]["title"] == "Renamed Desk"
    assert r.json()["name"] == "desk-one"
    etag2 = r.headers["etag"]
    r = client.patch(loc, json={"display_title": "Again"}, headers={**headers, "If-Match": etag})
    assert r.status_code == 412 and r.json()["code"] == "precondition_failed"
    r = client.get(loc, headers={"X-Forwarded-For": XFF_A})
    assert r.json()["presentation"]["title"] == "Renamed Desk"
    r = client.patch(loc, json={"display_order": 7}, headers={**headers, "If-Match": etag2})
    assert r.status_code == 200 and r.json()["presentation"]["order"] == 7
    # PATCH validation: empty, unknown field, bad title (too long / control chars), identity fields
    for bad in ({}, {"name": "x"}, {"kind": "target"}, {"display_title": "   "}, {"display_title": "x" * 49}, {"display_title": "a\x07b"}):
        r = client.patch(loc, json=bad, headers=headers)
        assert r.status_code == 422 and r.json()["code"] == "validation_failed", bad
    # Action rename is Write (not Fresh) and only changes display_title.
    with h.db.write() as conn:
        conn.execute(update(schema.sessions).values(fresh_until=h.now - 1))
    r = _action(h, client, csrf, "desk-one", "rename", display_title="Write Title")
    assert r.status_code == 200 and r.json()["device"]["presentation"]["title"] == "Write Title"
    # recheck is Write as well; other actions are Fresh-only even with a valid session.
    r = _action(h, client, csrf, "desk-one", "recheck")
    assert r.status_code == 200
    for action, extra in (
        ("enroll", {}),
        ("disable", {}),
        ("revoke", {"confirmation": "desk-one"}),
        ("rename", {"display_title": "nope"}),
    ):
        r = _action(h, client, csrf, "desk-one", action, **extra)
        if action == "rename":
            assert r.status_code == 200  # Write action still allowed without Fresh
        else:
            assert r.status_code == 403 and r.json()["code"] == "fresh_login_required", action
    # Unknown action
    r = _action(h, client, csrf, "desk-one", "explode")
    assert r.status_code == 403 and r.json()["code"] == "action_not_allowed"
    # Nonexistent device
    r = _action(h, client, csrf, "nope-device", "recheck")
    assert r.status_code == 404 and r.json()["code"] == "not_found"
    # Name stays immutable in DB
    assert _rows(h, schema.devices, schema.devices.c.id == dev["id"])[0]["name"] == "desk-one"
    # Audit chain remains valid across all operations.
    with h.db.read() as conn:
        assert verify_audit_chain(conn)


# ---------------------------------------------------------------------------
# Access grants
# ---------------------------------------------------------------------------


def test_access_rules_direction_eligibility_and_revisions(tmp_path):
    h = make_harness(tmp_path)
    client, csrf = _admin(h)
    headers = h.admin_headers(csrf)
    target = h.seed_device("work-pc", kind="target", status="active", ipv4="100.64.0.20", transport="exchange", fingerprint=FP_B)
    # ineligible devices: pending client, active client without a targets row, proxy_only, infrastructure
    h.seed_device("pending-pc", kind="client", status="pending", ipv4=None)
    h.seed_device("infra-node", kind="infrastructure", status="active", ipv4="100.64.0.3")
    h.seed_device("proxy-x", kind="proxy_only", status="active", ipv4=None)
    h.seed_device("plain-client", kind="client", status="active", ipv4="100.64.0.31")
    with h.db.read() as conn:
        revs0 = {k: get_rev(conn, k) for k in ("access_rev", "policy_rev", "inventory_rev")}
    # Grant phone-a -> work-pc; clipboard defaults to true for control.
    r = client.put("/api/v1/access/rules/phone-a/work-pc", json={"remote": "control", "files": "read"}, headers=headers)
    assert r.status_code == 200, r.text
    out = r.json()
    assert out["rule"] == {
        "source": "phone-a", "target": "work-pc", "source_id": "phone-a", "target_id": target["id"],
        "remote": "control", "files": "read", "clipboard": True,
    } or out["rule"]["source_id"] == _rows(h, schema.devices, schema.devices.c.name == "phone-a")[0]["id"]
    rule = out["rule"]
    assert rule["source"] == "phone-a" and rule["target"] == "work-pc"
    assert rule["remote"] == "control" and rule["files"] == "read" and rule["clipboard"] is True
    with h.db.read() as conn:
        assert get_rev(conn, "access_rev") == revs0["access_rev"] + 1
        assert get_rev(conn, "policy_rev") == revs0["policy_rev"] + 1
        assert get_rev(conn, "inventory_rev") == revs0["inventory_rev"] + 1
    assert out["policy_revision"] == revs0["policy_rev"] + 1
    assert out["inventory_revision"] == revs0["inventory_rev"] + 1
    # Validation failures.
    for bad in (
        {"remote": "control", "files": "read", "clipboard": True, "extra": 1},
        {"remote": "bogus", "files": "read"},
        {"remote": "control", "files": "bogus"},
        {"remote": "view", "files": "read", "clipboard": True},
        {"remote": "control", "files": "read", "clipboard": "yes"},
    ):
        r = client.put("/api/v1/access/rules/phone-a/work-pc", json=bad, headers=headers)
        assert r.status_code == 422 and r.json()["code"] == "validation_failed", bad
    # Self grant forbidden.
    r = client.put("/api/v1/access/rules/phone-a/phone-a", json={"remote": "control", "files": "read"}, headers=headers)
    assert r.status_code == 422 and r.json()["code"] == "validation_failed"
    # Ineligible source (proxy_only, infrastructure, pending).
    for src in ("proxy-x", "infra-node", "pending-pc"):
        r = client.put(f"/api/v1/access/rules/{src}/work-pc", json={"remote": "control", "files": "read"}, headers=headers)
        assert r.status_code == 403 and r.json()["code"] == "permission_denied", src
    # Ineligible targets: active client without a targets row, pending device, proxy_only, infrastructure.
    for tgt in ("plain-client", "pending-pc", "proxy-x", "infra-node"):
        r = client.put(f"/api/v1/access/rules/phone-a/{tgt}", json={"remote": "control", "files": "read"}, headers=headers)
        assert r.status_code == 403 and r.json()["code"] == "permission_denied", tgt
    # Unknown device -> 404
    r = client.put("/api/v1/access/rules/phone-a/ghost", json={"remote": "view", "files": "read"}, headers=headers)
    assert r.status_code == 404
    # Matrix: only eligible sources/targets and active rules.
    r = client.get("/api/v1/access", headers={"X-Forwarded-For": XFF_A})
    assert r.status_code == 200
    matrix = r.json()
    assert {s["name"] for s in matrix["sources"]} == {"phone-a", "phone-b", "plain-client", "work-pc"}
    assert {t["name"] for t in matrix["targets"]} == {"work-pc"}
    assert len(matrix["rules"]) == 1 and matrix["rules"][0]["remote"] == "control"
    etag = r.headers["etag"]
    r304 = client.get("/api/v1/access", headers={"X-Forwarded-For": XFF_A, "If-None-Match": etag})
    assert r304.status_code == 304
    # Directionality: reverse grant is absent (deny) until explicitly created.
    r = client.get("/api/v1/capabilities", headers={"X-Forwarded-For": XFF_A})
    assert r.status_code == 200 and "work-pc" in r.json()["effective"]
    assert r.json()["effective"]["work-pc"]["remote"] == "control"
    b_client = h.fresh_uds_client("admin.example.test")
    h.admin_login(client=b_client, ipv4=XFF_B)
    r = b_client.get("/api/v1/capabilities", headers={"X-Forwarded-For": XFF_B})
    assert r.status_code == 200 and "work-pc" not in r.json()["effective"]
    # If-Match stale -> 412 with no side effects.
    r = client.put(
        "/api/v1/access/rules/phone-a/work-pc",
        json={"remote": "view", "files": "read"},
        headers={**headers, "If-Match": '"999-old"'},
    )
    assert r.status_code == 412 and r.json()["code"] == "precondition_failed"
    with h.db.read() as conn:
        assert conn.execute(select(schema.access_rules)).first()._mapping["remote"] == "control"
    # Upsert with current If-Match -> clipboard defaults to false for view.
    current = client.get("/api/v1/access", headers={"X-Forwarded-For": XFF_A}).headers["etag"]
    r = client.put(
        "/api/v1/access/rules/phone-a/work-pc",
        json={"remote": "view", "files": "write"},
        headers={**headers, "If-Match": current},
    )
    assert r.status_code == 200 and r.json()["rule"]["clipboard"] is False and r.json()["rule"]["remote"] == "view"
    # Legacy POST /api/v1/access alias upserts the same pair.
    r = client.post(
        "/api/v1/access",
        json={"source": "phone-b", "target": "work-pc", "remote": "control", "files": "read", "clipboard": False},
        headers=headers,
    )
    assert r.status_code == 200 and r.json()["rule"]["source"] == "phone-b" and r.json()["rule"]["clipboard"] is False
    assert len(_rows(h, schema.access_rules)) == 2
    # Fresh required: expire fresh and confirm no state change.
    with h.db.write() as conn:
        conn.execute(update(schema.sessions).values(fresh_until=h.now - 1))
    r = client.put("/api/v1/access/rules/phone-a/work-pc", json={"remote": "control", "files": "write"}, headers=headers)
    assert r.status_code == 403 and r.json()["code"] == "fresh_login_required"
    r = client.delete("/api/v1/access/rules/phone-a/work-pc", headers=headers)
    assert r.status_code == 403 and r.json()["code"] == "fresh_login_required"
    phone_a_id = _rows(h, schema.devices, schema.devices.c.name == "phone-a")[0]["id"]
    with h.db.read() as conn:
        by_source = {r._mapping["source_id"]: r._mapping for r in conn.execute(select(schema.access_rules)).all()}
        assert by_source[phone_a_id]["remote"] == "view" and len(by_source) == 2
    # Restore freshness in DB for the deletion checks.
    with h.db.write() as conn:
        conn.execute(update(schema.sessions).values(fresh_until=h.now + 300))
    r = client.delete("/api/v1/access/rules/phone-a/work-pc", headers=headers)
    assert r.status_code == 204
    with h.db.read() as conn:
        rows = [dict(r._mapping) for r in conn.execute(select(schema.access_rules)).all()]
        assert [row["source_id"] for row in rows] != ["phone-a"]
        assert len(rows) == 1
    with h.db.read() as conn:
        revs_after_delete = {k: get_rev(conn, k) for k in ("access_rev", "policy_rev", "inventory_rev")}
    # Deleting an absent rule is a 204 no-op that does not bump revisions.
    r = client.delete("/api/v1/access/rules/phone-a/work-pc", headers=headers)
    assert r.status_code == 204
    with h.db.read() as conn:
        assert {k: get_rev(conn, k) for k in ("access_rev", "policy_rev", "inventory_rev")} == revs_after_delete
        assert verify_audit_chain(conn)
        actions = [r._mapping["action"] for r in conn.execute(select(schema.audit_log)).all()]
        assert "set-access" in actions


# ---------------------------------------------------------------------------
# Target certificates
# ---------------------------------------------------------------------------


def test_target_certificates_revision_monotonic_and_rotation(tmp_path):
    h = make_harness(tmp_path)
    client, csrf = _admin(h)
    target = _setup_target(h, client, csrf)
    r = client.get(f"/api/v1/devices/{target['id']}", headers={"X-Forwarded-For": XFF_A})
    assert r.status_code == 200
    # Drill into certificates via inventory (signed visibility) and DB.
    r = client.get("/api/v1/inventory", headers={"X-Forwarded-For": XFF_A})
    assert r.status_code == 200
    env = r.json()
    entry = next(t for t in env["payload"]["targets"] if t["target_id"] == target["id"])
    cert = entry["certificate"]
    doc = cert["document"]
    assert set(doc) == {"v", "target_id", "addresses", "transport", "ssh_host_fingerprint", "not_before", "not_after", "revision", "certificate_id"}
    assert doc["v"] == 1 and doc["target_id"] == target["id"] and doc["addresses"] == ["100.64.0.20"]
    assert doc["transport"] == "exchange" and doc["ssh_host_fingerprint"] == FP_B
    assert doc["revision"] == 1 and len(doc["certificate_id"]) == 32 and all(c in "0123456789abcdef" for c in doc["certificate_id"])
    assert iso_ts_to_epoch(doc["not_before"]) < iso_ts_to_epoch(doc["not_after"])
    assert iso_ts_to_epoch(doc["not_after"]) - iso_ts_to_epoch(doc["not_before"]) == 180 * 86400
    # Verify signature using the authority key from the same signed payload.
    res = verify_target_certificate(doc, cert["signature"], cert["kid"], env["payload"]["authority_keys"], now=iso_ts_to_epoch(doc["not_before"]))
    assert res["valid"], res
    # Second issuance: revision increments, old certificate revoked in same transaction.
    r = _action(h, client, csrf, target["id"], "issue-certificate")
    assert r.status_code == 200
    cert2 = r.json()["certificate"]
    assert cert2["revision"] == 2 and cert2["certificate_id"] != doc["certificate_id"]
    certs = _rows(h, schema.target_certificates, schema.target_certificates.c.target_id == target["id"])
    by_rev = {c["revision"]: c for c in certs}
    assert by_rev[1]["revoked_at"] is not None and by_rev[2]["revoked_at"] is None
    assert _rows(h, schema.targets, schema.targets.c.device_id == target["id"])[0]["certificate_revision"] == 2
    # rotate-host-key pins a new fingerprint and issues the next revision.
    r = _action(h, client, csrf, target["id"], "rotate-host-key", ssh_host_fingerprint=FP_C)
    assert r.status_code == 200, r.text
    cert3 = r.json()["certificate"]
    assert cert3["revision"] == 3 and cert3["ssh_host_fingerprint"] == FP_C and cert3["transport"] == "exchange"
    trow = _rows(h, schema.targets, schema.targets.c.device_id == target["id"])[0]
    assert trow["ssh_host_fingerprint"] == FP_C and trow["certificate_revision"] == 3
    certs = _rows(h, schema.target_certificates, schema.target_certificates.c.target_id == target["id"])
    assert sorted(c["revision"] for c in certs) == [1, 2, 3]
    assert [c["revision"] for c in certs if c["revoked_at"] is None] == [3]
    # rotate-host-key validation: missing/bad fingerprint -> 422; non-target -> 409.
    r = _action(h, client, csrf, target["id"], "rotate-host-key", ssh_host_fingerprint="md5:abc")
    assert r.status_code == 422 and r.json()["code"] == "validation_failed"
    r = _action(h, client, csrf, "phone-a", "rotate-host-key", ssh_host_fingerprint=FP_C)
    assert r.status_code == 409 and r.json()["code"] == "device_state_invalid"
    r = _action(h, client, csrf, "phone-a", "issue-certificate")
    assert r.status_code == 409 and r.json()["code"] == "device_state_invalid"

    # Dual-role: an active client can be enrolled as a target without losing source eligibility.
    r = _action(h, client, csrf, "phone-a", "enroll-target", transport="linux-ssh", ssh_host_fingerprint=FP_C)
    assert r.status_code == 200, r.text
    out = r.json()
    assert out["certificate"]["revision"] == 1 and out["certificate"]["transport"] == "linux-ssh"
    assert out["target"]["device_id"] == _rows(h, schema.devices, schema.devices.c.name == "phone-a")[0]["id"]
    d = client.get("/api/v1/devices/phone-a", headers={"X-Forwarded-For": XFF_A}).json()
    assert d["kind"] == "client" and d["source_eligible"] is True and d["target_eligible"] is True
    # enroll-target rejects pending/proxy_only/infrastructure.
    for name in ("pending-x",):
        h.seed_device(name, kind="client", status="pending")
        r = _action(h, client, csrf, name, "enroll-target", transport="exchange", ssh_host_fingerprint=FP_B)
        assert r.status_code == 409
    h.seed_device("proxy-y", kind="proxy_only", status="active")
    r = _action(h, client, csrf, "proxy-y", "enroll-target", transport="exchange", ssh_host_fingerprint=FP_B)
    assert r.status_code == 409
    r = _action(h, client, csrf, "phone-a", "enroll-target", transport="bad", ssh_host_fingerprint=FP_B)
    assert r.status_code == 422


# ---------------------------------------------------------------------------
# Signed inventory: cache, 304, per-subject isolation, revisions
# ---------------------------------------------------------------------------


def test_device_and_access_views_read_each_callers_grants_without_per_device_queries(tmp_path):
    h = make_harness(tmp_path)
    client, csrf = _admin(h)
    other = h.fresh_uds_client("admin.example.test")
    h.admin_login(client=other, ipv4=XFF_B)
    _setup_target(h, client, csrf)
    headers = h.admin_headers(csrf)
    for source, remote in (("phone-a", "control"), ("phone-b", "view")):
        r = client.put(f"/api/v1/access/rules/{source}/work-pc", json={"remote": remote, "files": "read"}, headers=headers)
        assert r.status_code == 200
    _setup_target(h, client, csrf, name="other-pc", ipv4="100.64.0.21")
    allowed = {"remote": "control", "files": "read", "clipboard": True}
    assert client.put("/api/v1/access/rules/phone-b/other-pc", json=allowed, headers=headers).status_code == 200
    denied = {"remote": "deny", "files": "deny", "clipboard": False}

    def count_selects(_conn, _cursor, sql, *_):
        if sql.lstrip().upper().startswith("SELECT"):
            selects.append(sql)

    def read_views(reader, ip, expected):
        selects.clear()
        auth = {"X-Forwarded-For": ip}
        devices = reader.get("/api/v1/devices", headers=auth).json()["devices"]
        inventory = reader.get("/api/v1/inventory", headers=auth).json()["payload"]["targets"]
        matrix = reader.get("/api/v1/access", headers=auth).json()
        capabilities = reader.get("/api/v1/capabilities", headers=auth).json()
        for field in ("sources", "targets", "rules"):
            assert capabilities[field] == matrix[field]
        assert capabilities["effective"] == {name: grant for name, grant in expected.items() if grant["remote"] != "deny"}
        rows = {row["name"]: row for row in devices}
        assert len(rows) == len(devices)
        assert {row["name"]: row["grant"] for row in inventory} == expected
        for name, grant in expected.items():
            assert rows[name]["target_eligible"] and rows[name]["access"] == grant
        return len(selects)

    selects = []
    engines = (h.db._read_engine, h.db._write_engine)
    for engine in engines:
        event.listen(engine, "before_cursor_execute", count_selects)
    try:
        count = read_views(client, XFF_A, {"work-pc": allowed, "other-pc": denied})
        _setup_target(h, client, csrf, name="new-pc", ipv4="100.64.0.22")
        view = {"remote": "view", "files": "read", "clipboard": False}
        files_only = {**denied, "files": "read"}
        assert client.put("/api/v1/access/rules/phone-b/new-pc", json=files_only, headers=headers).status_code == 200
        assert read_views(other, XFF_B, {"work-pc": view, "other-pc": allowed, "new-pc": files_only}) == count
        previous = other.get("/api/v1/capabilities").headers["etag"]
        assert _action(h, client, csrf, "other-pc", "disable").status_code == 200
        changed = other.get("/api/v1/capabilities", headers={"If-None-Match": previous})
        assert changed.status_code == 200 and changed.json()["effective"] == {"work-pc": view}
        assert all(rule["target"] != "other-pc" for rule in changed.json()["rules"])
    finally:
        for engine in engines:
            event.remove(engine, "before_cursor_execute", count_selects)
        h.runtime.close()


def test_inventory_per_subject_cache_304_and_isolation(tmp_path):
    h = make_harness(tmp_path)
    client, csrf = _admin(h)
    target = _setup_target(h, client, csrf)
    r = client.put("/api/v1/access/rules/phone-a/work-pc", json={"remote": "control", "files": "read"}, headers=h.admin_headers(csrf))
    assert r.status_code == 200
    # First issuance for subject phone-a.
    r = client.get("/api/v1/inventory", headers={"X-Forwarded-For": XFF_A})
    assert r.status_code == 200, r.text
    assert r.headers["cache-control"] == "private, no-cache"
    etag_a1 = r.headers["etag"]
    env_a1 = r.json()
    payload = env_a1["payload"]
    assert set(env_a1) == {"payload", "signatures"}
    assert set(payload) == {
        "v", "revision", "sequence", "issued_at", "expires", "subject_device_id", "targets", "revoked_targets",
        "authority_keys", "host_policy_keys", "password_ticket_keys",
    }
    subject_a = _rows(h, schema.devices, schema.devices.c.name == "phone-a")[0]["id"]
    assert payload["subject_device_id"] == subject_a and payload["v"] == 1
    assert payload["sequence"] == 1
    rev0 = payload["revision"]
    assert etag_a1 == f'"rev-{rev0}-seq-1"'
    assert len(payload["targets"]) == 1
    tgt = payload["targets"][0]
    assert tgt["target_id"] == target["id"] and tgt["name"] == "work-pc" and tgt["addresses"] == ["100.64.0.20"]
    assert tgt["grant"] == {"remote": "control", "files": "read", "clipboard": True}
    assert tgt["certificate"]["document"]["revision"] == 1
    assert payload["revoked_targets"] == []
    # Signature: Ed25519("OwnMesh inventory v1\n" || canonical(payload)) under the active authority key.
    assert [s["kid"] for s in env_a1["signatures"]] == ["ta_a1"]
    # Client-side verification with initial trust seeded from authority keys.
    initial_state = _trust_state_from(payload["authority_keys"], statuses=("active",))
    state = initial_state
    res = verify_inventory(env_a1, state, subject_device_id=subject_a, now=iso_ts_to_epoch(payload["issued_at"]))
    assert res["accepted"], res
    assert res["certificate_verified"] == {"kid": "ta_a1", "revision": 1, "target_id": target["id"]}
    assert res["content_digest"] == inventory_content_digest(env_a1["payload"])
    state = res["trust_state"]
    # Cached reuse: identical bytes/ETag/sequence, no new row, no audit, no SSE event.
    hub_before = len(h.runtime.hub.events)
    docs_before = len(_rows(h, schema.inventory_documents))
    audit_before = len(_rows(h, schema.audit_log, schema.audit_log.c.action == "inventory-issue"))
    r = client.get("/api/v1/inventory", headers={"X-Forwarded-For": XFF_A})
    assert r.status_code == 200 and r.content == canonical_bytes(env_a1) and r.headers["etag"] == etag_a1
    assert len(_rows(h, schema.inventory_documents)) == docs_before
    assert len(_rows(h, schema.audit_log, schema.audit_log.c.action == "inventory-issue")) == audit_before
    assert len(h.runtime.hub.events) == hub_before
    # 304 only before the renewal window at the same revision. A stale ETag gets the cached 200.
    r = client.get("/api/v1/inventory", headers={"X-Forwarded-For": XFF_A, "If-None-Match": etag_a1})
    assert r.status_code == 304 and r.content == b"" and r.headers["etag"] == etag_a1
    r = client.get("/api/v1/inventory", headers={"X-Forwarded-For": XFF_A, "If-None-Match": '"rev-0-seq-0"'})
    assert r.status_code == 200 and r.headers["etag"] == etag_a1 and r.json()["payload"]["sequence"] == 1
    # Subject B gets its own document at sequence 1; A's document/state untouched, no SSE event.
    b_client = h.fresh_uds_client("admin.example.test")
    h.admin_login(client=b_client, ipv4=XFF_B)
    r = b_client.get("/api/v1/inventory", headers={"X-Forwarded-For": XFF_B})
    assert r.status_code == 200
    env_b1 = r.json()
    subject_b = _rows(h, schema.devices, schema.devices.c.name == "phone-b")[0]["id"]
    assert env_b1["payload"]["subject_device_id"] == subject_b and env_b1["payload"]["sequence"] == 1
    assert env_b1["payload"]["revision"] == rev0
    assert env_b1["payload"]["targets"][0]["grant"] == {"remote": "deny", "files": "deny", "clipboard": False}
    assert env_b1["payload"]["targets"][0]["certificate"] == tgt["certificate"]
    assert len(h.runtime.hub.events) == hub_before  # issuance never publishes invalidate
    assert _rows(h, schema.inventory_documents, schema.inventory_documents.c.subject_device_id == subject_a)[0]["sequence"] == 1
    # Both documents verify independently.
    res_b = verify_inventory(env_b1, initial_state, subject_device_id=subject_b, now=iso_ts_to_epoch(env_b1["payload"]["issued_at"]))
    assert res_b["accepted"], res_b
    # Content change (grant update) bumps inventory_rev once and publishes invalidate; both become stale.
    r = client.put("/api/v1/access/rules/phone-a/work-pc", json={"remote": "view", "files": "read"}, headers=h.admin_headers(csrf))
    assert r.status_code == 200
    rev1 = r.json()["inventory_revision"]
    assert rev1 == rev0 + 1
    assert h.runtime.hub.events[-1]["type"] == "invalidate"
    assert "inventory" in h.runtime.hub.events[-1]["resources"]
    assert h.runtime.hub.events[-1]["rev"]["inventory"] == rev1
    # A re-issues at sequence 2, revision rev1; B's stored document is untouched.
    r = client.get("/api/v1/inventory", headers={"X-Forwarded-For": XFF_A})
    assert r.status_code == 200
    env_a2 = r.json()
    assert r.headers["etag"] == f'"rev-{rev1}-seq-2"'
    assert env_a2["payload"]["sequence"] == 2 and env_a2["payload"]["revision"] == rev1
    assert env_a2["payload"]["targets"][0]["grant"]["remote"] == "view"
    b_docs_after = _rows(h, schema.inventory_documents, schema.inventory_documents.c.subject_device_id == subject_b)
    assert len(b_docs_after) == 1 and b_docs_after[0]["sequence"] == 1 and b_docs_after[0]["revision"] == rev0
    b_state = _rows(h, schema.subject_inventory_state, schema.subject_inventory_state.c.subject_device_id == subject_b)[0]
    assert b_state["last_sequence"] == 1 and b_state["last_revision"] == rev0
    # Old ETag no longer yields 304; new sequence is returned.
    r = client.get("/api/v1/inventory", headers={"X-Forwarded-For": XFF_A, "If-None-Match": etag_a1})
    assert r.status_code == 200 and r.headers["etag"] == f'"rev-{rev1}-seq-2"'
    # Verify the new document chaining A's trust state (same certificate revision + id is allowed).
    res2 = verify_inventory(env_a2, state, subject_device_id=subject_a, now=iso_ts_to_epoch(env_a2["payload"]["issued_at"]))
    assert res2["accepted"], res2
    assert res2["content_digest"] != res["content_digest"]
    state_a = res2["trust_state"]
    assert state_a["highest_sequence"] == 2 and state_a["highest_revision"] == rev1
    # B refreshes at its own next sequence; A's row is not touched.
    a_rows_before = _rows(h, schema.inventory_documents, schema.inventory_documents.c.subject_device_id == subject_a)
    r = b_client.get("/api/v1/inventory", headers={"X-Forwarded-For": XFF_B})
    env_b2 = r.json()
    assert env_b2["payload"]["sequence"] == 2 and env_b2["payload"]["revision"] == rev1
    assert _rows(h, schema.inventory_documents, schema.inventory_documents.c.subject_device_id == subject_a) == a_rows_before
    # Expiry-only refresh: expire A's latest document, then fetch again.
    with h.db.write() as conn:
        conn.execute(
            update(schema.inventory_documents)
            .where(
                schema.inventory_documents.c.subject_device_id == subject_a,
                schema.inventory_documents.c.sequence == 2,
            )
            .values(issued_at=h.now - 1000, expires_at=h.now - 10)
        )
    hub_before = len(h.runtime.hub.events)
    r = client.get("/api/v1/inventory", headers={"X-Forwarded-For": XFF_A})
    assert r.status_code == 200, r.text
    env_a3 = r.json()
    assert r.headers["etag"] == f'"rev-{rev1}-seq-3"'
    assert env_a3["payload"]["sequence"] == 3 and env_a3["payload"]["revision"] == rev1
    assert env_a3["payload"]["issued_at"] >= env_a2["payload"]["issued_at"]
    assert inventory_content_digest(env_a3["payload"]) == inventory_content_digest(env_a2["payload"])
    assert env_a3["signatures"] != env_a2["signatures"]  # signed bytes changed with timestamps
    assert len(h.runtime.hub.events) == hub_before  # expiry refresh emits no invalidate
    res3 = verify_inventory(env_a3, state_a, subject_device_id=subject_a, now=iso_ts_to_epoch(env_a3["payload"]["issued_at"]))
    assert res3["accepted"], res3
    assert res3["content_digest"] == res2["content_digest"]
    assert res3["trust_state"]["highest_sequence"] == 3 and res3["trust_state"]["highest_revision"] == rev1
    # 304 only for the latest valid ETag.
    r304 = client.get("/api/v1/inventory", headers={"X-Forwarded-For": XFF_A, "If-None-Match": f'"rev-{rev1}-seq-3"'})
    assert r304.status_code == 304
    r = client.get("/api/v1/inventory", headers={"X-Forwarded-For": XFF_A, "If-None-Match": f'"rev-{rev1}-seq-2"'})
    assert r.status_code == 200 and r.json()["payload"]["sequence"] == 3
    # Revoking the target bumps inventory_rev and lists it under revoked_targets.
    r = _action(h, client, csrf, target["id"], "revoke", confirmation="work-pc")
    assert r.status_code == 200
    assert r.json()["device"]["status"] == "revoked"
    assert h.runtime.hub.events[-1]["rev"]["inventory"] == rev1 + 1
    r = b_client.get("/api/v1/inventory", headers={"X-Forwarded-For": XFF_B})
    env_b3 = r.json()
    assert env_b3["payload"]["targets"] == []
    assert [x["target_id"] for x in env_b3["payload"]["revoked_targets"]] == [target["id"]]
    assert "revoked_at" in env_b3["payload"]["revoked_targets"][0]
    res_b3 = verify_inventory(env_b3, res_b["trust_state"], subject_device_id=subject_b, now=iso_ts_to_epoch(env_b3["payload"]["issued_at"]))
    assert res_b3["accepted"], res_b3
    # Audit chain intact and inventory-issue rows carry signer kids.
    with h.db.read() as conn:
        assert verify_audit_chain(conn)
        issues = conn.execute(select(schema.audit_log).where(schema.audit_log.c.action == "inventory-issue")).all()
        assert len(issues) >= 5
        assert "signer_kids" in issues[0]._mapping["detail_json"]


# ---------------------------------------------------------------------------
# Authority overlap: mandatory dual-signing, catch-up, tombstones
# ---------------------------------------------------------------------------


def test_authority_overlap_dual_sign_catch_up_and_tombstones(tmp_path):
    h = make_harness(tmp_path)
    client, csrf = _admin(h)
    target = _setup_target(h, client, csrf)
    subject_a = _rows(h, schema.devices, schema.devices.c.name == "phone-a")[0]["id"]

    def get_inv():
        r = client.get("/api/v1/inventory", headers={"X-Forwarded-For": XFF_A})
        assert r.status_code == 200, r.text
        return r.json(), r.headers["etag"]

    env1, etag1 = get_inv()
    assert env1["payload"]["sequence"] == 1
    assert [s["kid"] for s in env1["signatures"]] == ["ta_a1"]
    # Initial client trust: only ta_a1 active (K0-only client).
    k0_only = {"content_digest": None, "highest_revision": 0, "highest_sequence": 0, "keys": [dict(k) for k in env1["payload"]["authority_keys"] if k["kid"] == "ta_a1"]}
    res1 = verify_inventory(env1, k0_only, subject_device_id=subject_a, now=iso_ts_to_epoch(env1["payload"]["issued_at"]))
    assert res1["accepted"], res1
    chain_state = res1["trust_state"]
    assert {k["kid"]: k["status"] for k in chain_state["keys"]} == {"ta_a1": "active"}

    # Announce next (not a signer) then promote to active, demoting ta_a1 to retiring.
    t_promote = h.now
    next_kid = announce_next_authority(h.db, h.runtime.secrets, now=t_promote)
    env_next, _ = get_inv()
    assert env_next["payload"]["sequence"] == 2
    assert [s["kid"] for s in env_next["signatures"]] == ["ta_a1"]  # next never signs
    assert {k["kid"]: k["status"] for k in env_next["payload"]["authority_keys"]} == {"ta_a1": "active", next_kid: "next"}
    res_next = verify_inventory(env_next, chain_state, subject_device_id=subject_a, now=iso_ts_to_epoch(env_next["payload"]["issued_at"]))
    assert res_next["accepted"], res_next
    assert [k["kid"] for k in res_next["learned_keys"]] == [next_kid] and res_next["learned_keys"][0]["status"] == "next"
    chain_state = res_next["trust_state"]
    assert {k["kid"]: k["status"] for k in chain_state["keys"]} == {"ta_a1": "active", next_kid: "next"}

    promote_authority(h.db, h.runtime.secrets, next_kid, now=t_promote)
    env2, etag2 = get_inv()
    assert env2["payload"]["sequence"] == 3
    statuses = {k["kid"]: k["status"] for k in env2["payload"]["authority_keys"]}
    assert statuses[next_kid] == "active" and statuses["ta_a1"] == "retiring"
    # Mandatory dual-signing during overlap: active + every retiring key.
    assert {s["kid"] for s in env2["signatures"]} == {"ta_a1", next_kid}
    # Certificate still signed by the retiring key (reissue not yet done) and still verifies.
    res2 = verify_inventory(env2, chain_state, subject_device_id=subject_a, now=iso_ts_to_epoch(env2["payload"]["issued_at"]))
    assert res2["accepted"], res2
    assert res2["certificate_verified"] == {"kid": "ta_a1", "revision": 1, "target_id": target["id"]}
    assert {t["kid"]: (t["from"], t["to"]) for t in res2["key_transitions"]} == {
        "ta_a1": ("active", "retiring"),
        next_kid: ("next", "active"),
    }
    chain_state = res2["trust_state"]

    # K0-only client (never saw the next announcement) accepts via authenticated catch-up
    # from its pre-existing eligible signer ta_a1 and learns the active successor.
    env2b, _ = get_inv()
    catchup = verify_inventory(env2b, res1["trust_state"], subject_device_id=subject_a, now=iso_ts_to_epoch(env2b["payload"]["issued_at"]))
    assert catchup["accepted"], catchup
    assert catchup["authenticated_kids"] == ["ta_a1"]
    assert catchup["ignored_witness_kids"] == [next_kid]
    assert catchup["certificate_verified"]["kid"] == "ta_a1"
    learned = {k["kid"]: k["status"] for k in catchup["learned_keys"]}
    assert learned == {next_kid: "active"}
    assert "ta_a1" in catchup["learned_keys"][0]["via"] and catchup["learned_keys"][0]["kid"] == next_kid
    assert {k["kid"]: k["status"] for k in catchup["trust_state"]["keys"]} == {"ta_a1": "retiring", next_kid: "active"}

    # Reissue the certificate under the new active key.
    r = _action(h, client, csrf, target["id"], "issue-certificate")
    assert r.status_code == 200 and r.json()["certificate"]["revision"] == 2 and r.json()["certificate"]["kid"] == next_kid
    env3, _ = get_inv()
    assert env3["payload"]["sequence"] == 4
    assert {s["kid"] for s in env3["signatures"]} == {"ta_a1", next_kid}
    res3 = verify_inventory(env3, chain_state, subject_device_id=subject_a, now=iso_ts_to_epoch(env3["payload"]["issued_at"]))
    assert res3["accepted"], res3
    assert res3["certificate_verified"] == {"kid": next_kid, "revision": 2, "target_id": target["id"]}
    chain_state = res3["trust_state"]

    # ta_a1 retiring -> verify_only: direct retiring -> retired is refused and
    # verify_only requires the full 30-day overlap (and all active certificates
    # reissued/revoked, which happened above).
    with pytest.raises(ValueError):
        transition_authority(h.db, h.runtime.secrets, "ta_a1", "retired", now=t_promote + 30 * 86400)
    with pytest.raises(ValueError):
        transition_authority(h.db, h.runtime.secrets, "ta_a1", "verify_only", now=t_promote + 30 * 86400 - 1)
    transition_authority(h.db, h.runtime.secrets, "ta_a1", "verify_only", now=t_promote + 30 * 86400)
    env4, _ = get_inv()
    statuses = {k["kid"]: k["status"] for k in env4["payload"]["authority_keys"]}
    assert statuses == {"ta_a1": "verify_only", next_kid: "active"}
    assert {s["kid"] for s in env4["signatures"]} == {next_kid}
    res4 = verify_inventory(env4, chain_state, subject_device_id=subject_a, now=iso_ts_to_epoch(env4["payload"]["issued_at"]))
    assert res4["accepted"], res4
    assert {t["kid"]: (t["from"], t["to"]) for t in res4["key_transitions"]} == {"ta_a1": ("retiring", "verify_only")}
    chain_state = res4["trust_state"]

    # An old client that only trusts ta_a1 (verify_only) can no longer authenticate inventory.
    stale_client = {"content_digest": res1["trust_state"]["content_digest"], "highest_revision": 0, "highest_sequence": 0,
                    "keys": [dict(k, status="verify_only") for k in res1["trust_state"]["keys"]]}
    stale = verify_inventory(env4, stale_client, subject_device_id=subject_a, now=iso_ts_to_epoch(env4["payload"]["issued_at"]))
    assert not stale["accepted"] and stale["reason"] == "no_pre_existing_eligible_signer"

    # verify_only -> retired is terminal; it can never sign or come back.
    # Every certificate signed by ta_a1 (including the revoked revision 1)
    # must expire first.
    with h.db.read() as conn:
        k0_not_afters = [
            int(row[0])
            for row in conn.execute(
                select(schema.target_certificates.c.not_after).where(
                    schema.target_certificates.c.kid == "ta_a1"
                )
            ).all()
        ]
    assert k0_not_afters
    k0_expiry = max(k0_not_afters)
    assert k0_expiry > t_promote + 30 * 86400
    with pytest.raises(ValueError):
        transition_authority(h.db, h.runtime.secrets, "ta_a1", "retired", now=k0_expiry - 1)
    transition_authority(h.db, h.runtime.secrets, "ta_a1", "retired", now=k0_expiry)
    env5, _ = get_inv()
    statuses = {k["kid"]: k["status"] for k in env5["payload"]["authority_keys"]}
    assert statuses["ta_a1"] == "retired" and statuses[next_kid] == "active"
    assert {s["kid"] for s in env5["signatures"]} == {next_kid}
    res5 = verify_inventory(env5, chain_state, subject_device_id=subject_a, now=iso_ts_to_epoch(env5["payload"]["issued_at"]))
    assert res5["accepted"], res5
    assert {t["kid"]: (t["from"], t["to"]) for t in res5["key_transitions"]} == {"ta_a1": ("verify_only", "retired")}
    # Forbidden server-side transitions raise; active cannot be retired directly.
    with pytest.raises(ValueError):
        transition_authority(h.db, h.runtime.secrets, "ta_a1", "active")
    with pytest.raises(ValueError):
        transition_authority(h.db, h.runtime.secrets, next_kid, "verify_only")
    with pytest.raises(ValueError):
        transition_authority(h.db, h.runtime.secrets, next_kid, "retired")
    with pytest.raises(ValueError):
        promote_authority(h.db, h.runtime.secrets, "ta_a1")
    # Another successor cycle proves the active key cannot jump directly to retired.
    next2 = announce_next_authority(h.db, h.runtime.secrets)
    with pytest.raises(ValueError):
        transition_authority(h.db, h.runtime.secrets, next2, "verify_only")
    transition_authority(h.db, h.runtime.secrets, next2, "retired")

    # Signing keys in the DB are public-only (32 bytes), private seeds live in 0400 files.
    rows = _rows(h, schema.signing_keys)
    assert all(len(bytes(r["public_key"])) == 32 for r in rows)
    for r in rows:
        path = h.runtime.secrets.signing_key_path(r["purpose"], r["kid"])
        assert path.exists()
    assert len(path.read_text(encoding="utf-8").strip()) == 43


# ---------------------------------------------------------------------------
# Authority transition gates, atomic failures, inventory certificate validity
# ---------------------------------------------------------------------------


def test_authority_transition_gates_time_certificates_and_atomic_failure(tmp_path):
    h = make_harness(tmp_path)
    client, csrf = _admin(h)
    target1 = _setup_target(h, client, csrf, name="work-pc", ipv4="100.64.0.20")
    target2 = _setup_target(h, client, csrf, name="work-pc2", ipv4="100.64.0.21")
    t_promote = h.now
    next_kid = announce_next_authority(h.db, h.runtime.secrets, now=t_promote)
    promote_authority(h.db, h.runtime.secrets, next_kid, now=t_promote)

    def snapshot():
        with h.db.read() as conn:
            rows = {
                row._mapping["kid"]: dict(row._mapping)
                for row in conn.execute(select(schema.signing_keys)).all()
            }
            return (
                rows,
                get_rev(conn, "inventory_rev"),
                get_rev(conn, "policy_rev"),
                [
                    row[0]
                    for row in conn.execute(
                        select(schema.audit_log.c.seq).order_by(schema.audit_log.c.seq)
                    ).all()
                ],
            )

    # 29d23h59m59s and 30d-1 both fail without revision/state/audit changes.
    before = snapshot()
    for now in (t_promote + 2591999, t_promote + 30 * 86400 - 1):
        with pytest.raises(ValueError, match="30 days"):
            transition_authority(h.db, h.runtime.secrets, "ta_a1", "verify_only", now=now)
        assert snapshot() == before
    # At exactly 30 days the two active K0-signed certificates still block.
    with pytest.raises(ValueError, match="active target certificate"):
        transition_authority(h.db, h.runtime.secrets, "ta_a1", "verify_only", now=t_promote + 30 * 86400)
    with pytest.raises(ValueError, match="directly to retired"):
        transition_authority(h.db, h.runtime.secrets, "ta_a1", "retired", now=t_promote + 30 * 86400)
    assert snapshot() == before

    # Reissue target1 under the active successor: old K0 cert is revoked.
    r = _action(h, client, csrf, target1["id"], "issue-certificate")
    assert r.status_code == 200 and r.json()["certificate"]["kid"] == next_kid
    # target2 still has an active K0 certificate -> refused at 30 days.
    after_reissue1 = snapshot()
    with pytest.raises(ValueError, match="active target certificate"):
        transition_authority(h.db, h.runtime.secrets, "ta_a1", "verify_only", now=t_promote + 30 * 86400)
    assert snapshot() == after_reissue1

    # A conservatively "active" (revoked_at NULL) but expired old certificate
    # still blocks leaving signing until it is actually replaced/revoked.
    with h.db.write() as conn:
        conn.execute(
            update(schema.target_certificates)
            .where(
                schema.target_certificates.c.target_id == target2["id"],
                schema.target_certificates.c.revoked_at.is_(None),
            )
            .values(not_before=t_promote - 200, not_after=t_promote + 30 * 86400 - 1)
        )
    after_expire_unreplaced = snapshot()
    with pytest.raises(ValueError, match="active target certificate"):
        transition_authority(h.db, h.runtime.secrets, "ta_a1", "verify_only", now=t_promote + 30 * 86400)
    assert snapshot() == after_expire_unreplaced

    # Reissue/revoke the remaining active K0 certificate -> accepted at 30d.
    r = _action(h, client, csrf, target2["id"], "issue-certificate")
    assert r.status_code == 200 and r.json()["certificate"]["kid"] == next_kid
    before_transition = snapshot()
    transition_authority(h.db, h.runtime.secrets, "ta_a1", "verify_only", now=t_promote + 30 * 86400)
    rows, rev, policy, audits = snapshot()
    assert rows["ta_a1"]["status"] == "verify_only"
    assert rev == before_transition[1] + 1
    assert policy == before_transition[2]
    assert audits == [*before_transition[3], audits[-1]]

    # verify_only -> retired: even revoked K0 certificates block while
    # unexpired; all must be expired (not_after <= now).
    with h.db.read() as conn:
        k0_not_afters = [
            int(row[0])
            for row in conn.execute(
                select(schema.target_certificates.c.not_after).where(
                    schema.target_certificates.c.kid == "ta_a1"
                )
            ).all()
        ]
        revoked_unexpired = conn.execute(
            select(schema.target_certificates.c.id).where(
                schema.target_certificates.c.kid == "ta_a1",
                schema.target_certificates.c.revoked_at.is_not(None),
                schema.target_certificates.c.not_after > t_promote + 30 * 86400,
            )
        ).all()
    assert revoked_unexpired
    k0_expiry = max(k0_not_afters)
    assert k0_expiry > t_promote + 30 * 86400
    before_retire = snapshot()
    for now in (t_promote + 30 * 86400, k0_expiry - 1):
        with pytest.raises(ValueError, match="unexpired target certificate"):
            transition_authority(h.db, h.runtime.secrets, "ta_a1", "retired", now=now)
        assert snapshot() == before_retire
    transition_authority(h.db, h.runtime.secrets, "ta_a1", "retired", now=k0_expiry)
    rows, rev2, policy2, audits2 = snapshot()
    assert rows["ta_a1"]["status"] == "retired" and rows["ta_a1"]["retired_at"] == k0_expiry
    assert rev2 == before_retire[1] + 1 and policy2 == before_retire[2]
    assert audits2 == [*before_retire[3], audits2[-1]]

    # Active cannot jump; next -> active only through promote_authority;
    # next -> retired stays a legal terminal transition.
    before_fail = snapshot()
    with pytest.raises(ValueError):
        transition_authority(h.db, h.runtime.secrets, next_kid, "verify_only", now=k0_expiry)
    with pytest.raises(ValueError):
        transition_authority(h.db, h.runtime.secrets, next_kid, "retired", now=k0_expiry)
    assert snapshot() == before_fail
    next2 = announce_next_authority(h.db, h.runtime.secrets, now=k0_expiry)
    before_next_fail = snapshot()
    with pytest.raises(ValueError):
        transition_authority(h.db, h.runtime.secrets, next2, "active", now=k0_expiry)
    with pytest.raises(ValueError):
        transition_authority(h.db, h.runtime.secrets, next2, "verify_only", now=k0_expiry)
    assert snapshot() == before_next_fail
    transition_authority(h.db, h.runtime.secrets, next2, "retired", now=k0_expiry)
    rows, rev3, _, _ = snapshot()
    assert rows[next2]["status"] == "retired" and rows[next2]["retired_at"] == k0_expiry
    assert rev3 == before_next_fail[1] + 1


@pytest.mark.parametrize("action", ["recheck", "enable"])
def test_changed_address_omits_only_stale_target_until_reissued(tmp_path, action):
    h = make_harness(tmp_path)
    client, csrf = _admin(h)
    other = h.fresh_uds_client("admin.example.test")
    h.admin_login(client=other, ipv4=XFF_B)
    changed = _setup_target(h, client, csrf)
    _setup_target(h, client, csrf, "file-pc", "100.64.0.21")
    read = {"remote": "deny", "files": "read", "clipboard": False}
    assert client.put("/api/v1/access/rules/phone-a/file-pc", headers=h.admin_headers(csrf), json=read).status_code == 200
    path = "/api/v1/inventory"
    before = client.get(path)
    payload = before.json()["payload"]
    state = _trust_state_from(payload["authority_keys"])
    initial = verify_inventory(before.json(), state, subject_device_id=payload["subject_device_id"])
    assert initial["accepted"]

    if action == "enable":
        assert _action(h, client, csrf, changed["id"], "disable").status_code == 200
    h.runtime.fake_headscale.register_node(changed["id"], "100.64.0.29")
    assert _action(h, client, csrf, changed["id"], action).status_code == 200
    moved = client.get(path, headers={"If-None-Match": before.headers["etag"]})
    assert moved.status_code == 200 and moved.headers["etag"] != before.headers["etag"]
    checked = verify_inventory(moved.json(), initial["trust_state"], subject_device_id=payload["subject_device_id"])
    assert checked["accepted"], checked
    assert [(t["name"], t["grant"]) for t in moved.json()["payload"]["targets"]] == [("file-pc", read)]
    targets = other.get(path).json()["payload"]["targets"]
    assert [(t["name"], t["grant"]["files"]) for t in targets] == [("file-pc", "deny")]

    issued = _action(h, client, csrf, changed["id"], "issue-certificate")
    assert issued.status_code == 200 and issued.json()["certificate"]["revision"] == 2
    restored = client.get(path, headers={"If-None-Match": moved.headers["etag"]})
    assert restored.status_code == 200 and restored.headers["etag"] != moved.headers["etag"]
    assert verify_inventory(restored.json(), checked["trust_state"], subject_device_id=payload["subject_device_id"])["accepted"]
    assert {t["name"]: t["addresses"] for t in restored.json()["payload"]["targets"]} == {
        "file-pc": ["100.64.0.21"], "work-pc": ["100.64.0.29"],
    }


def test_inventory_omits_expired_or_not_yet_valid_target_certificates(tmp_path):
    h = make_harness(tmp_path)
    client, csrf = _admin(h)
    target = _setup_target(h, client, csrf)
    subject_id = _rows(h, schema.devices, schema.devices.c.name == "phone-a")[0]["id"]
    with h.db.read() as conn:
        cert = dict(
            conn.execute(
                select(schema.target_certificates).where(schema.target_certificates.c.target_id == target["id"])
            ).one()._mapping
        )
    not_before = int(cert["not_before"])
    not_after = int(cert["not_after"])

    def payload_at(t: int) -> dict:
        with h.db.read() as conn:
            subject = dict(conn.execute(select(schema.devices).where(schema.devices.c.id == subject_id)).one()._mapping)
            return inventory_service.build_inventory_payload(
                h.runtime, conn, subject, revision=1, sequence=1, issued_at=t, expires_at=t + 900
            )

    active = payload_at(not_before + 1)
    assert [t["target_id"] for t in active["targets"]] == [target["id"]]
    assert active["targets"][0]["certificate"]["document"]["revision"] == 1
    # Validity window is half-open [not_before, not_after) at issuance time.
    assert payload_at(not_before - 1)["targets"] == []
    assert [t["target_id"] for t in payload_at(not_after - 1)["targets"]] == [target["id"]]
    assert payload_at(not_after)["targets"] == []
    # Revoked certificates are never published even while unexpired.
    with h.db.write() as conn:
        conn.execute(
            update(schema.target_certificates)
            .where(schema.target_certificates.c.target_id == target["id"])
            .values(revoked_at=not_before + 1)
        )
    assert payload_at(not_before + 1)["targets"] == []
    # The inventory service itself omits an expired target instead of
    # publishing a certificate clients would reject.
    with h.db.write() as conn:
        conn.execute(
            update(schema.target_certificates)
            .where(schema.target_certificates.c.target_id == target["id"])
            .values(revoked_at=None, not_before=not_before - 200, not_after=not_before - 100)
        )
    issued = inventory_service.get_inventory(h.runtime, subject_id, now=not_before)
    assert issued["status"] == 200
    assert issued["envelope"]["payload"]["targets"] == []


def test_client_verify_inventory_accepts_legal_forward_jumps(tmp_path):
    """Client verifier forward transitions stay unchanged (no server timing gate)."""

    h = make_harness(tmp_path)
    subject = h.seed_device("phone-a", kind="client", status="active", ipv4=XFF_A)
    subject_id = subject["id"]
    t0 = h.now
    seq = 0

    def envelope():
        nonlocal seq
        seq += 1
        ts = t0 + seq
        with h.db.read() as conn:
            payload = {
                "v": 1,
                "revision": get_rev(conn, "inventory_rev"),
                "sequence": seq,
                "issued_at": iso(ts),
                "expires": iso(ts + 900),
                "subject_device_id": subject_id,
                "targets": [],
                "revoked_targets": [],
                "authority_keys": h.runtime.keys.authority_key_objects(conn),
                "host_policy_keys": h.runtime.keys.host_policy_key_objects(conn),
                "password_ticket_keys": h.runtime.keys.password_ticket_key_objects(conn),
            }
            signatures = h.runtime.keys.sign_inventory(conn, payload)
        return {"payload": payload, "signatures": signatures}, ts

    def set_status(kid: str, status: str, ts: int) -> None:
        with h.db.write() as conn:
            conn.execute(
                update(schema.signing_keys).where(schema.signing_keys.c.kid == kid).values(status=status)
            )
            bump_rev(conn, "inventory_rev", ts)

    env, now = envelope()
    state = _trust_state_from(env["payload"]["authority_keys"], statuses=("active",))
    res = verify_inventory(env, state, subject_device_id=subject_id, now=now)
    assert res["accepted"], res
    state = res["trust_state"]

    kid1 = announce_next_authority(h.db, h.runtime.secrets, now=t0 + 1)
    env, now = envelope()
    res = verify_inventory(env, state, subject_device_id=subject_id, now=now)
    assert res["accepted"], res
    state = res["trust_state"]
    promote_authority(h.db, h.runtime.secrets, kid1, now=t0 + 2)
    env, now = envelope()
    res = verify_inventory(env, state, subject_device_id=subject_id, now=now)
    assert res["accepted"], res
    assert {t["kid"]: (t["from"], t["to"]) for t in res["key_transitions"]} == {
        "ta_a1": ("active", "retiring"),
        kid1: ("next", "active"),
    }
    state = res["trust_state"]

    # retiring -> verify_only
    set_status("ta_a1", "verify_only", t0 + 3)
    env, now = envelope()
    res = verify_inventory(env, state, subject_device_id=subject_id, now=now)
    assert res["accepted"], res
    assert {t["kid"]: (t["from"], t["to"]) for t in res["key_transitions"]} == {
        "ta_a1": ("retiring", "verify_only")
    }
    state = res["trust_state"]

    # verify_only -> retired
    set_status("ta_a1", "retired", t0 + 4)
    env, now = envelope()
    res = verify_inventory(env, state, subject_device_id=subject_id, now=now)
    assert res["accepted"], res
    assert {t["kid"]: (t["from"], t["to"]) for t in res["key_transitions"]} == {
        "ta_a1": ("verify_only", "retired")
    }
    state = res["trust_state"]

    # Direct retiring -> retired remains a legal forward client transition.
    kid2 = announce_next_authority(h.db, h.runtime.secrets, now=t0 + 5)
    env, now = envelope()
    res = verify_inventory(env, state, subject_device_id=subject_id, now=now)
    assert res["accepted"], res
    state = res["trust_state"]
    promote_authority(h.db, h.runtime.secrets, kid2, now=t0 + 6)
    env, now = envelope()
    res = verify_inventory(env, state, subject_device_id=subject_id, now=now)
    assert res["accepted"], res
    assert {t["kid"]: (t["from"], t["to"]) for t in res["key_transitions"]} == {
        kid1: ("active", "retiring"),
        kid2: ("next", "active"),
    }
    state = res["trust_state"]
    assert {k["kid"]: k["status"] for k in state["keys"]} == {
        "ta_a1": "retired",
        kid1: "retiring",
        kid2: "active",
    }
    set_status(kid1, "retired", t0 + 7)
    env, now = envelope()
    res = verify_inventory(env, state, subject_device_id=subject_id, now=now)
    assert res["accepted"], res
    assert {t["kid"]: (t["from"], t["to"]) for t in res["key_transitions"]} == {
        kid1: ("retiring", "retired")
    }
    assert {k["kid"]: k["status"] for k in res["trust_state"]["keys"]} == {
        "ta_a1": "retired",
        kid1: "retired",
        kid2: "active",
    }


# ---------------------------------------------------------------------------
# Inventory service: explicit `now` expiry refresh (no HTTP/clock tricks)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("elapsed", [840, 901], ids=["renewal-window", "expired"])
def test_inventory_service_expiry_refresh_keeps_digest_and_does_not_touch_others(tmp_path, elapsed):
    h = make_harness(tmp_path)
    client, csrf = _admin(h)
    _setup_target(h, client, csrf)
    subject_a = _rows(h, schema.devices, schema.devices.c.name == "phone-a")[0]["id"]
    subject_b = _rows(h, schema.devices, schema.devices.c.name == "phone-b")[0]["id"]
    start = h.now
    first = inventory_service.get_inventory(h.runtime, subject_a, now=start)
    assert first["status"] == 200 and first["envelope"]["payload"]["sequence"] == 1
    digest1 = inventory_content_digest(first["envelope"]["payload"])
    if elapsed == 840:
        cached = inventory_service.get_inventory(h.runtime, subject_a, if_none_match=first["etag"], now=start + 839)
        assert cached == {"status": 304, "etag": first["etag"], "envelope": None}
    later = start + elapsed
    refreshed = inventory_service.get_inventory(h.runtime, subject_a, if_none_match=first["etag"], now=later)
    assert refreshed["status"] == 200
    env2 = refreshed["envelope"]
    assert env2["payload"]["sequence"] == 2 and env2["payload"]["revision"] == first["envelope"]["payload"]["revision"]
    assert inventory_content_digest(env2["payload"]) == digest1
    assert refreshed["etag"] == f'"rev-{env2["payload"]["revision"]}-seq-2"'
    assert iso_ts_to_epoch(env2["payload"]["expires"]) == later + 900
    # A missed 200 is recoverable with the old ETag, without another issuance.
    retry = inventory_service.get_inventory(h.runtime, subject_a, if_none_match=first["etag"], now=later + 1)
    assert retry == refreshed
    cached = inventory_service.get_inventory(h.runtime, subject_a, if_none_match=refreshed["etag"], now=later + 10)
    assert cached["status"] == 304
    # Subject B was never issued a document and has no state row.
    assert _rows(h, schema.inventory_documents, schema.inventory_documents.c.subject_device_id == subject_b) == []
    assert _rows(h, schema.subject_inventory_state, schema.subject_inventory_state.c.subject_device_id == subject_b) == []
    # Sequence high-water never decreases; only new issuance increments it.
    state = _rows(h, schema.subject_inventory_state, schema.subject_inventory_state.c.subject_device_id == subject_a)[0]
    assert state["last_sequence"] == 2
    # Inventory issuance never bumps inventory_rev.
    with h.db.read() as conn:
        assert get_rev(conn, "inventory_rev") == env2["payload"]["revision"]
    # Verify both documents with the trust chain.
    ts = {"content_digest": None, "highest_revision": 0, "highest_sequence": 0,
          "keys": [dict(k) for k in first["envelope"]["payload"]["authority_keys"] if k["status"] in ("active", "retiring")]}
    r1 = verify_inventory(first["envelope"], ts, subject_device_id=subject_a, now=first["envelope"]["payload"]["issued_at"] and iso_ts_to_epoch(first["envelope"]["payload"]["issued_at"]))
    r2 = verify_inventory(env2, r1["trust_state"], subject_device_id=subject_a, now=iso_ts_to_epoch(env2["payload"]["issued_at"]))
    assert r1["accepted"] and r2["accepted"], (r1, r2)
    assert r1["content_digest"] == r2["content_digest"]
    if elapsed == 840:
        # The old signature is still in time but its sequence is no longer current.
        replay = verify_inventory(first["envelope"], r2["trust_state"], subject_device_id=subject_a, now=later)
        assert not replay["accepted"] and replay["reason"] == "sequence_rollback"


def test_inventory_renewal_respects_authority_rotation(tmp_path, monkeypatch):
    h = make_harness(tmp_path)
    subject = h.seed_active_admin_source()["id"]
    start = h.now
    first = inventory_service.get_inventory(h.runtime, subject, now=start)
    successor = announce_next_authority(h.db, h.runtime.secrets, now=start + 840)
    announced = inventory_service.get_inventory(h.runtime, subject, now=start + 840, if_none_match=first["etag"])
    assert announced["envelope"]["payload"]["revision"] > first["envelope"]["payload"]["revision"]
    assert [s["kid"] for s in announced["envelope"]["signatures"]] == ["ta_a1"]

    # Promotion invalidates even a just-issued document. Both authorities must sign every renewal.
    promote_authority(h.db, h.runtime.secrets, successor, now=start + 841)
    overlap = inventory_service.get_inventory(h.runtime, subject, now=start + 841, if_none_match=announced["etag"])
    assert overlap["envelope"]["payload"]["revision"] > announced["envelope"]["payload"]["revision"]
    load_key = h.runtime.keys.private_key

    def missing_retiring_key(self, purpose, kid):
        if kid == "ta_a1":
            raise SigningUnavailable("test retiring signer offline")
        return load_key(purpose, kid)

    with monkeypatch.context() as patch:
        patch.setattr(type(h.runtime.keys), "private_key", missing_retiring_key)
        with pytest.raises(SigningUnavailable):
            inventory_service.get_inventory(h.runtime, subject, now=start + 1681, if_none_match=overlap["etag"])

    # A failed renewal cannot fall back to a partial signature set or consume a sequence.
    renewed = inventory_service.get_inventory(h.runtime, subject, now=start + 1681)
    assert renewed["envelope"]["payload"]["sequence"] == overlap["envelope"]["payload"]["sequence"] + 1
    assert inventory_content_digest(renewed["envelope"]["payload"]) == inventory_content_digest(overlap["envelope"]["payload"])
    for response in (overlap, renewed):
        assert {s["kid"] for s in response["envelope"]["signatures"]} == {"ta_a1", successor}
