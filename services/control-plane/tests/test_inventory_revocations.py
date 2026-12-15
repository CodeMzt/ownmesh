"""Signed inventory revocation validation and stable legacy timestamps."""

from __future__ import annotations

import copy

from sqlalchemy import update
from support import Harness, make_harness, mutation_headers

from app.db import schema
from app.domain.trust import inventory_content_digest as trust_inventory_content_digest
from app.domain.trust import verify_inventory
from app.services import inventory as inventory_service
from app.services.inventory import INVENTORY_TTL_S
from app.services.store import get_rev, iso

XFF_A = "100.64.0.10"
FP_TARGET = "SHA256:" + "A" * 43 + "="


def _trust_state_from(payload: dict) -> dict:
    return {
        "content_digest": None,
        "highest_revision": 0,
        "highest_sequence": 0,
        "keys": [
            dict(key)
            for key in payload["authority_keys"]
            if key["status"] in ("active", "retiring")
        ],
    }


def _resign(h: Harness, payload: dict) -> dict:
    with h.db.read() as conn:
        signatures = h.runtime.keys.sign_inventory(conn, payload)
    return {"payload": payload, "signatures": signatures}


def test_revoked_target_fallback_is_stable_across_expiry_refresh(tmp_path):
    h = make_harness(tmp_path)
    subject = h.seed_device("phone-a", kind="client", status="active", ipv4=XFF_A)
    target = h.seed_device(
        "work-pc",
        kind="target",
        status="revoked",
        ipv4="100.64.0.20",
        transport="exchange",
        fingerprint=FP_TARGET,
    )
    now = h.now
    created_at = now - 500
    updated_at = now - 120
    with h.db.write() as conn:
        conn.execute(
            update(schema.devices)
            .where(schema.devices.c.id == target["id"])
            .values(revoked_at=None, created_at=created_at, updated_at=updated_at)
        )

    first = inventory_service.get_inventory(h.runtime, subject["id"], now=now)
    assert first["status"] == 200
    env1 = first["envelope"]
    payload1 = env1["payload"]
    expected_revoked = {"target_id": target["id"], "revoked_at": iso(updated_at)}
    assert payload1["revoked_targets"] == [expected_revoked]
    assert payload1["targets"] == []
    assert expected_revoked["revoked_at"] != iso(created_at)

    unchanged = copy.deepcopy(env1)
    state = _trust_state_from(payload1)
    r1 = verify_inventory(env1, state, subject_device_id=subject["id"], now=now)
    assert r1["accepted"], r1
    digest1 = trust_inventory_content_digest(payload1)
    assert r1["content_digest"] == digest1
    assert inventory_service.inventory_content_digest(env1) == digest1
    assert env1 == unchanged

    later = now + INVENTORY_TTL_S + 1
    second = inventory_service.get_inventory(h.runtime, subject["id"], now=later)
    assert second["status"] == 200
    env2 = second["envelope"]
    payload2 = env2["payload"]
    assert payload2["sequence"] == payload1["sequence"] + 1
    assert payload2["revision"] == payload1["revision"]
    assert payload2["revoked_targets"] == [expected_revoked]
    assert trust_inventory_content_digest(payload2) == digest1
    assert inventory_service.inventory_content_digest(env2) == digest1
    r2 = verify_inventory(
        env2, r1["trust_state"], subject_device_id=subject["id"], now=later
    )
    assert r2["accepted"], r2
    assert r2["content_digest"] == digest1
    with h.db.read() as conn:
        assert get_rev(conn, "inventory_rev") == payload2["revision"]


def test_signed_inventory_rejects_malformed_revoked_targets_without_mutation(tmp_path):
    h = make_harness(tmp_path)
    subject = h.seed_device("phone-a", kind="client", status="active", ipv4=XFF_A)
    target = h.seed_device(
        "work-pc",
        kind="target",
        status="revoked",
        ipv4="100.64.0.20",
        transport="exchange",
        fingerprint=FP_TARGET,
    )
    now = h.now
    base = inventory_service.get_inventory(h.runtime, subject["id"], now=now)
    base_env = base["envelope"]
    base_payload = base_env["payload"]
    assert base_payload["revoked_targets"] == [
        {"target_id": target["id"], "revoked_at": iso(now)}
    ]
    state = _trust_state_from(base_payload)
    verified = verify_inventory(
        base_env, state, subject_device_id=subject["id"], now=now
    )
    assert verified["accepted"], verified

    ts = iso(now)
    bad_cases = [
        ("top-level string", target["id"], "invalid_payload"),
        ("top-level object", {"target_id": target["id"], "revoked_at": ts}, "invalid_payload"),
        ("entry string", [target["id"]], "invalid_payload"),
        ("entry array", [[target["id"]]], "invalid_payload"),
        ("entry null", [None], "invalid_payload"),
        ("missing revoked_at", [{"target_id": target["id"]}], "missing_field"),
        ("missing target_id", [{"revoked_at": ts}], "missing_field"),
        (
            "unknown field",
            [{"target_id": target["id"], "revoked_at": ts, "extra": True}],
            "unknown_field",
        ),
        ("empty target_id", [{"target_id": "", "revoked_at": ts}], "invalid_payload"),
        ("bad target_id", [{"target_id": "dev work", "revoked_at": ts}], "invalid_payload"),
        ("long target_id", [{"target_id": "a" * 65, "revoked_at": ts}], "invalid_payload"),
        ("numeric target_id", [{"target_id": 7, "revoked_at": ts}], "invalid_payload"),
        ("null target_id", [{"target_id": None, "revoked_at": ts}], "invalid_payload"),
        ("numeric revoked_at", [{"target_id": target["id"], "revoked_at": 7}], "invalid_timestamp"),
        ("null revoked_at", [{"target_id": target["id"], "revoked_at": None}], "invalid_timestamp"),
        ("date-only revoked_at", [{"target_id": target["id"], "revoked_at": "2026-01-01"}], "invalid_timestamp"),
        (
            "offset revoked_at",
            [{"target_id": target["id"], "revoked_at": "2026-01-01T00:00:00+00:00"}],
            "invalid_timestamp",
        ),
        (
            "fractional revoked_at",
            [{"target_id": target["id"], "revoked_at": "2026-01-01T00:00:00.000Z"}],
            "invalid_timestamp",
        ),
        (
            "invalid date revoked_at",
            [{"target_id": target["id"], "revoked_at": "2026-02-30T00:00:00Z"}],
            "invalid_timestamp",
        ),
        (
            "duplicate revoked id",
            [
                {"target_id": target["id"], "revoked_at": ts},
                {"target_id": target["id"], "revoked_at": ts},
            ],
            "invalid_payload",
        ),
    ]
    for name, revoked_targets, expected_reason in bad_cases:
        payload = copy.deepcopy(base_payload)
        payload["revoked_targets"] = revoked_targets
        envelope = _resign(h, payload)
        snapshot = copy.deepcopy(envelope)
        result = verify_inventory(
            envelope, state, subject_device_id=subject["id"], now=now
        )
        assert result["accepted"] is False, (name, result)
        assert result["reason"] == expected_reason, (name, result)
        assert envelope == snapshot, name


def test_signed_inventory_rejects_target_listed_as_active_and_revoked(tmp_path):
    h = make_harness(tmp_path)
    subject = h.seed_active_admin_source("phone-a", XFF_A)
    h.seed_device("phone-b", kind="client", status="active", ipv4="100.64.0.11")
    csrf = h.admin_login()["csrf"]
    target = h.seed_device(
        "work-pc",
        kind="target",
        status="active",
        ipv4="100.64.0.20",
        transport="exchange",
        fingerprint=FP_TARGET,
    )
    response = h.admin.post(
        f"/api/v1/devices/{target['id']}/actions",
        json={"action": "issue-certificate"},
        headers=mutation_headers(h.admin_headers(csrf)),
    )
    assert response.status_code == 200, response.text
    now = h.now
    base = inventory_service.get_inventory(h.runtime, subject["id"], now=now)
    base_payload = base["envelope"]["payload"]
    assert [entry["target_id"] for entry in base_payload["targets"]] == [target["id"]]
    state = _trust_state_from(base_payload)
    payload = copy.deepcopy(base_payload)
    payload["revoked_targets"] = [{"target_id": target["id"], "revoked_at": iso(now)}]
    envelope = _resign(h, payload)
    snapshot = copy.deepcopy(envelope)
    result = verify_inventory(envelope, state, subject_device_id=subject["id"], now=now)
    assert result["accepted"] is False and result["reason"] == "invalid_payload", result
    assert envelope == snapshot
