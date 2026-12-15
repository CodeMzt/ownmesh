"""Repeated identical access grants must not churn revisions, SSE or inventory signatures."""

from __future__ import annotations

import json

from sqlalchemy import select, update
from support import Harness, make_harness

from app.db import schema
from app.services.store import get_rev, verify_audit_chain

XFF_A = "100.64.0.10"
XFF_B = "100.64.0.11"
FP_B = "SHA256:" + "A" * 43 + "="
REV_NAMES = ("access_rev", "policy_rev", "inventory_rev")


def _setup(tmp_path):
    h = make_harness(tmp_path)
    source_a = h.seed_active_admin_source("phone-a", XFF_A)
    source_b = h.seed_device("phone-b", kind="client", status="active", ipv4=XFF_B)
    target = h.seed_device(
        "work-pc",
        kind="target",
        status="active",
        ipv4="100.64.0.20",
        transport="exchange",
        fingerprint=FP_B,
    )
    session = h.admin_login()
    headers = h.admin_headers(session["csrf"])
    return h, h.admin, headers, source_a, source_b, target


def _revs(h: Harness) -> dict[str, int]:
    with h.db.read() as conn:
        return {name: get_rev(conn, name) for name in REV_NAMES}


def _rows(h: Harness, table, *conditions):
    with h.db.read() as conn:
        stmt = select(table)
        for condition in conditions:
            stmt = stmt.where(condition)
        return [dict(row._mapping) for row in conn.execute(stmt).all()]


def _rule_row(h: Harness, source_id: str, target_id: str):
    rows = _rows(
        h,
        schema.access_rules,
        schema.access_rules.c.source_id == source_id,
        schema.access_rules.c.target_id == target_id,
    )
    assert len(rows) <= 1
    return rows[0] if rows else None


def _set_access_audits(h: Harness):
    return _rows(h, schema.audit_log, schema.audit_log.c.action == "set-access")


def _mark_rule_updated(h: Harness, source_id: str, target_id: str, ts: int, actor: str) -> None:
    with h.db.write() as conn:
        result = conn.execute(
            update(schema.access_rules)
            .where(
                schema.access_rules.c.source_id == source_id,
                schema.access_rules.c.target_id == target_id,
            )
            .values(updated_at=ts, updated_by=actor)
        )
        assert result.rowcount == 1


def _put_rule(
    client,
    headers: dict[str, str],
    body: dict,
    *,
    source: str = "phone-a",
    target: str = "work-pc",
):
    return client.put(f"/api/v1/access/rules/{source}/{target}", json=body, headers=headers)


def _assert_no_side_effects(
    h: Harness,
    *,
    revs: dict[str, int],
    hub_len: int,
    audit_len: int,
    row: dict | None,
    source_id: str,
    target_id: str,
) -> None:
    assert _revs(h) == revs
    assert len(h.runtime.hub.events) == hub_len
    assert len(_set_access_audits(h)) == audit_len
    assert _rule_row(h, source_id, target_id) == row


def test_repeated_identical_access_write_is_stable_and_audited(tmp_path):
    h, client, headers, source, _, target = _setup(tmp_path)
    body = {"remote": "control", "files": "read"}
    source_id, target_id = source["id"], target["id"]
    expected_rule = {
        "source": "phone-a",
        "target": "work-pc",
        "source_id": source_id,
        "target_id": target_id,
        "remote": "control",
        "files": "read",
        "clipboard": True,
    }
    expected_detail = {"remote": "control", "files": "read", "clipboard": True}

    revs0 = _revs(h)
    hub0 = len(h.runtime.hub.events)
    audits0 = len(_set_access_audits(h))
    r = _put_rule(client, headers, body)
    assert r.status_code == 200, r.text
    first = r.json()
    assert set(first) == {"rule", "policy_revision", "inventory_revision"}
    assert first["rule"] == expected_rule
    revs1 = {name: revs0[name] + 1 for name in REV_NAMES}
    assert _revs(h) == revs1
    assert first["policy_revision"] == revs1["policy_rev"]
    assert first["inventory_revision"] == revs1["inventory_rev"]
    assert len(h.runtime.hub.events) == hub0 + 1
    event = h.runtime.hub.events[-1]
    assert event["type"] == "invalidate"
    assert {"access", "policy", "inventory"} <= set(event["resources"])
    assert event["rev"] == {
        "access": revs1["access_rev"],
        "policy": revs1["policy_rev"],
        "inventory": revs1["inventory_rev"],
    }
    audits = _set_access_audits(h)
    assert len(audits) == audits0 + 1
    audit = audits[-1]
    assert audit["actor_type"] == "admin" and audit["actor_id"] == "admin"
    assert audit["result"] == "ok" and audit["target"] == f"{source_id}->{target_id}"
    assert json.loads(audit["detail_json"]) == expected_detail
    with h.db.read() as conn:
        assert verify_audit_chain(conn)

    # Prove later identical writes leave the persisted row (including timestamps) untouched.
    _mark_rule_updated(h, source_id, target_id, 424242, "sentinel")
    row_before_repeats = _rule_row(h, source_id, target_id)
    assert row_before_repeats is not None
    assert row_before_repeats["updated_at"] == 424242 and row_before_repeats["updated_by"] == "sentinel"

    access_resp = client.get("/api/v1/access", headers={"X-Forwarded-For": XFF_A})
    assert access_resp.status_code == 200, access_resp.text
    access_etag = access_resp.headers["etag"]
    cap_resp = client.get("/api/v1/capabilities", headers={"X-Forwarded-For": XFF_A})
    assert cap_resp.status_code == 200, cap_resp.text
    capability_etag = cap_resp.headers["etag"]
    inventory_resp = client.get("/api/v1/inventory", headers={"X-Forwarded-For": XFF_A})
    assert inventory_resp.status_code == 200, inventory_resp.text
    inventory_etag = inventory_resp.headers["etag"]

    hub_len = len(h.runtime.hub.events)
    audit_len = len(_set_access_audits(h))
    for repeat_body in (body, body, {**body, "clipboard": True}):
        r = _put_rule(client, headers, repeat_body)
        assert r.status_code == 200, r.text
        assert r.json() == first
        assert _revs(h) == revs1
        assert len(h.runtime.hub.events) == hub_len
        assert _rule_row(h, source_id, target_id) == row_before_repeats
        audit_len += 1
        audits = _set_access_audits(h)
        assert len(audits) == audit_len
        assert audits[-1]["actor_type"] == "admin" and audits[-1]["actor_id"] == "admin"
        assert audits[-1]["result"] == "ok" and audits[-1]["target"] == f"{source_id}->{target_id}"
        assert json.loads(audits[-1]["detail_json"]) == expected_detail

    r304 = client.get("/api/v1/access", headers={"X-Forwarded-For": XFF_A, "If-None-Match": access_etag})
    assert r304.status_code == 304 and r304.content == b""
    assert r304.headers["etag"] == access_etag
    r304 = client.get("/api/v1/capabilities", headers={"X-Forwarded-For": XFF_A, "If-None-Match": capability_etag})
    assert r304.status_code == 304 and r304.content == b""
    r304 = client.get("/api/v1/inventory", headers={"X-Forwarded-For": XFF_A, "If-None-Match": inventory_etag})
    assert r304.status_code == 304 and r304.content == b""
    assert len(h.runtime.hub.events) == hub_len
    with h.db.read() as conn:
        assert verify_audit_chain(conn)


def test_first_explicit_deny_and_real_changes_keep_existing_semantics(tmp_path):
    h, client, headers, source_a, source_b, target = _setup(tmp_path)
    target_id = target["id"]

    # A first explicit deny is still a persisted rule with revisions, invalidation and audit.
    deny_body = {"remote": "deny", "files": "deny"}
    revs0 = _revs(h)
    hub0 = len(h.runtime.hub.events)
    audit0 = len(_set_access_audits(h))
    r = _put_rule(client, headers, deny_body, source="phone-b")
    assert r.status_code == 200, r.text
    denied = r.json()
    assert denied["rule"] == {
        "source": "phone-b",
        "target": "work-pc",
        "source_id": source_b["id"],
        "target_id": target_id,
        "remote": "deny",
        "files": "deny",
        "clipboard": False,
    }
    revs1 = {name: revs0[name] + 1 for name in REV_NAMES}
    assert _revs(h) == revs1
    assert denied["policy_revision"] == revs1["policy_rev"]
    assert denied["inventory_revision"] == revs1["inventory_rev"]
    assert len(h.runtime.hub.events) == hub0 + 1
    assert h.runtime.hub.events[-1]["type"] == "invalidate"
    assert {"access", "policy", "inventory"} <= set(h.runtime.hub.events[-1]["resources"])
    row = _rule_row(h, source_b["id"], target_id)
    assert row is not None
    assert (row["remote"], row["files"], row["clipboard"], row["updated_by"]) == ("deny", "deny", 0, "admin")
    audits = _set_access_audits(h)
    assert len(audits) == audit0 + 1
    assert json.loads(audits[-1]["detail_json"]) == {"remote": "deny", "files": "deny", "clipboard": False}
    _mark_rule_updated(h, source_b["id"], target_id, 111111, "sentinel")
    denied_row = _rule_row(h, source_b["id"], target_id)
    hub_deny = len(h.runtime.hub.events)
    audit_deny = len(_set_access_audits(h))
    r = _put_rule(client, headers, deny_body, source="phone-b")
    assert r.status_code == 200 and r.json() == denied
    assert _revs(h) == revs1
    assert len(h.runtime.hub.events) == hub_deny
    assert _rule_row(h, source_b["id"], target_id) == denied_row
    assert len(_set_access_audits(h)) == audit_deny + 1

    # A normal rule write still advances revisions and invalidates once.
    revs_before = _revs(h)
    hub_before = len(h.runtime.hub.events)
    audit_before = len(_set_access_audits(h))
    r = _put_rule(client, headers, {"remote": "control", "files": "read"})
    assert r.status_code == 200, r.text
    base = r.json()
    revs2 = {name: revs_before[name] + 1 for name in REV_NAMES}
    assert _revs(h) == revs2
    assert base["policy_revision"] == revs2["policy_rev"]
    assert base["inventory_revision"] == revs2["inventory_rev"]
    assert len(h.runtime.hub.events) == hub_before + 1
    assert len(_set_access_audits(h)) == audit_before + 1
    _mark_rule_updated(h, source_a["id"], target_id, 111, "sentinel")
    row_base = _rule_row(h, source_a["id"], target_id)
    assert row_base is not None and row_base["updated_at"] == 111

    # Real value changes update the row, bump all revisions, emit SSE and audit.
    r = _put_rule(client, headers, {"remote": "control", "files": "write", "clipboard": True})
    assert r.status_code == 200, r.text
    changed = r.json()
    revs3 = {name: revs2[name] + 1 for name in REV_NAMES}
    assert _revs(h) == revs3
    assert changed["policy_revision"] == revs3["policy_rev"]
    assert changed["inventory_revision"] == revs3["inventory_rev"]
    row_changed = _rule_row(h, source_a["id"], target_id)
    assert row_changed is not None
    assert row_changed["updated_at"] != 111 and row_changed["updated_by"] == "admin"
    assert (row_changed["remote"], row_changed["files"], row_changed["clipboard"]) == ("control", "write", 1)
    assert len(h.runtime.hub.events) == hub_deny + 2
    event = h.runtime.hub.events[-1]
    assert event["type"] == "invalidate"
    assert event["rev"] == {
        "access": revs3["access_rev"],
        "policy": revs3["policy_rev"],
        "inventory": revs3["inventory_rev"],
    }
    audits = _set_access_audits(h)
    assert len(audits) == audit_before + 2
    assert json.loads(audits[-1]["detail_json"]) == {"remote": "control", "files": "write", "clipboard": True}

    # Clipboard is part of the comparison: a clipboard-only change is a real modification.
    etag = client.get("/api/v1/access", headers={"X-Forwarded-For": XFF_A}).headers["etag"]
    _mark_rule_updated(h, source_a["id"], target_id, 222, "sentinel")
    hub_before = len(h.runtime.hub.events)
    audit_before = len(_set_access_audits(h))
    r = _put_rule(
        client,
        {**headers, "If-Match": etag},
        {"remote": "control", "files": "write", "clipboard": False},
    )
    assert r.status_code == 200, r.text
    updated = r.json()
    assert updated["rule"]["clipboard"] is False
    revs4 = {name: revs3[name] + 1 for name in REV_NAMES}
    assert _revs(h) == revs4
    assert updated["policy_revision"] == revs4["policy_rev"]
    assert updated["inventory_revision"] == revs4["inventory_rev"]
    row_updated = _rule_row(h, source_a["id"], target_id)
    assert row_updated is not None
    assert row_updated["updated_at"] != 222 and row_updated["updated_by"] == "admin"
    assert row_updated["clipboard"] == 0
    assert len(h.runtime.hub.events) == hub_before + 1
    audits = _set_access_audits(h)
    assert len(audits) == audit_before + 1
    assert json.loads(audits[-1]["detail_json"]) == {"remote": "control", "files": "write", "clipboard": False}

    # Repeating the new value is a stable no-op with an audit entry.
    hub_final = len(h.runtime.hub.events)
    audit_final = len(_set_access_audits(h))
    r = _put_rule(client, headers, {"remote": "control", "files": "write", "clipboard": False})
    assert r.status_code == 200 and r.json() == updated
    assert _revs(h) == revs4
    assert len(h.runtime.hub.events) == hub_final
    assert _rule_row(h, source_a["id"], target_id) == row_updated
    assert len(_set_access_audits(h)) == audit_final + 1
    with h.db.read() as conn:
        assert verify_audit_chain(conn)


def test_same_value_write_keeps_auth_preconditions_and_cache_guards(tmp_path):
    h, client, headers, source_a, source_b, target = _setup(tmp_path)
    body = {"remote": "control", "files": "read"}
    source_a_id, source_b_id, target_id = source_a["id"], source_b["id"], target["id"]
    assert _put_rule(client, headers, body).status_code == 200
    _mark_rule_updated(h, source_a_id, target_id, 333, "sentinel")
    row = _rule_row(h, source_a_id, target_id)
    assert row is not None and row["updated_at"] == 333
    revs = _revs(h)
    hub_len = len(h.runtime.hub.events)
    audit_len = len(_set_access_audits(h))

    def untouched() -> None:
        _assert_no_side_effects(
            h,
            revs=revs,
            hub_len=hub_len,
            audit_len=audit_len,
            row=row,
            source_id=source_a_id,
            target_id=target_id,
        )

    # Validation still runs before the same-value no-op check.
    r = _put_rule(client, headers, {**body, "clipboard": True, "extra": 1})
    assert r.status_code == 422 and r.json()["code"] == "validation_failed"
    untouched()

    # CSRF, origin/session and fresh guards are not bypassed for an identical grant.
    r = _put_rule(client, {**headers, "X-CSRF-Token": "wrong"}, body)
    assert r.status_code == 403 and r.json()["code"] == "csrf_failed"
    untouched()
    r = _put_rule(client, {**headers, "Origin": "https://evil.example.test"}, body)
    assert r.status_code == 403 and r.json()["code"] == "origin_mismatch"
    untouched()
    anonymous = h.fresh_uds_client("admin.example.test")
    r = anonymous.put("/api/v1/access/rules/phone-a/work-pc", json=body, headers=headers)
    assert r.status_code == 401 and r.json()["code"] == "unauthenticated"
    untouched()
    with h.db.write() as conn:
        conn.execute(update(schema.sessions).values(fresh_until=h.now - 1))
    r = _put_rule(client, headers, body)
    assert r.status_code == 403 and r.json()["code"] == "fresh_login_required"
    untouched()
    with h.db.write() as conn:
        conn.execute(update(schema.sessions).values(fresh_until=h.now + 300))

    # A real change moves the ETag; repeating its values with the stale ETag still fails.
    etag1 = client.get("/api/v1/access", headers={"X-Forwarded-For": XFF_A}).headers["etag"]
    r = _put_rule(client, {**headers, "If-Match": etag1}, {"remote": "control", "files": "write"})
    assert r.status_code == 200, r.text
    assert r.json()["rule"]["files"] == "write"
    revs = _revs(h)
    hub_len = len(h.runtime.hub.events)
    audit_len = len(_set_access_audits(h))
    row = _rule_row(h, source_a_id, target_id)
    assert row is not None
    r = _put_rule(client, {**headers, "If-Match": etag1}, {"remote": "control", "files": "write"})
    assert r.status_code == 412 and r.json()["code"] == "precondition_failed"
    untouched()
    etag2 = client.get("/api/v1/access", headers={"X-Forwarded-For": XFF_A}).headers["etag"]
    assert etag2 != etag1
    r = _put_rule(client, {**headers, "If-Match": etag2}, {"remote": "control", "files": "write"})
    assert r.status_code == 200, r.text
    assert r.json()["policy_revision"] == revs["policy_rev"]
    assert r.json()["inventory_revision"] == revs["inventory_rev"]
    assert _revs(h) == revs
    assert len(h.runtime.hub.events) == hub_len
    assert _rule_row(h, source_a_id, target_id) == row
    assert len(_set_access_audits(h)) == audit_len + 1
    audit_len += 1
    r304 = client.get("/api/v1/access", headers={"X-Forwarded-For": XFF_A, "If-None-Match": etag2})
    assert r304.status_code == 304 and r304.content == b""
    assert r304.headers["etag"] == etag2
    assert len(h.runtime.hub.events) == hub_len

    # Target eligibility is checked before the no-op shortcut.
    with h.db.write() as conn:
        conn.execute(update(schema.devices).where(schema.devices.c.id == target_id).values(status="disabled"))
    r = _put_rule(client, headers, {"remote": "control", "files": "write"})
    assert r.status_code == 403 and r.json()["code"] == "permission_denied"
    untouched()
    with h.db.write() as conn:
        conn.execute(update(schema.devices).where(schema.devices.c.id == target_id).values(status="active"))

    # Source eligibility is checked before the no-op shortcut too.
    r = _put_rule(client, headers, {"remote": "view", "files": "read"}, source="phone-b")
    assert r.status_code == 200, r.text
    revs = _revs(h)
    hub_len = len(h.runtime.hub.events)
    audit_len = len(_set_access_audits(h))
    row_b = _rule_row(h, source_b_id, target_id)
    assert row_b is not None
    with h.db.write() as conn:
        conn.execute(update(schema.devices).where(schema.devices.c.id == source_b_id).values(status="disabled"))
    r = _put_rule(client, headers, {"remote": "view", "files": "read"}, source="phone-b")
    assert r.status_code == 403 and r.json()["code"] == "permission_denied"
    _assert_no_side_effects(
        h,
        revs=revs,
        hub_len=hub_len,
        audit_len=audit_len,
        row=row_b,
        source_id=source_b_id,
        target_id=target_id,
    )
    with h.db.write() as conn:
        conn.execute(update(schema.devices).where(schema.devices.c.id == source_b_id).values(status="active"))
    with h.db.read() as conn:
        assert verify_audit_chain(conn)
