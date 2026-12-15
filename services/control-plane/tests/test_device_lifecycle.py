"""M0.5 #7 device lifecycle HTTP acceptance against the real ASGI backend."""

from __future__ import annotations

import json

from sqlalchemy import select
from support import Harness, make_harness, mutation_headers

from app.db import schema
from app.domain.crypto import derive_egress_credential

XFF_A = "100.64.0.10"
FP_TARGET = "SHA256:" + "A" * 43 + "="


def _admin(h: Harness):
    h.seed_active_admin_source("phone-a", XFF_A)
    data = h.admin_login()
    return h.admin, data["csrf"]


def _action(h: Harness, client, csrf: str, ref: str, action: str, *, key: str | None = None, **payload):
    headers = h.admin_headers(csrf)
    if key is None:
        headers = mutation_headers(headers)
    else:
        headers["Idempotency-Key"] = key
    return client.post(
        f"/api/v1/devices/{ref}/actions",
        json={"action": action, **payload},
        headers=headers,
    )


def _create(h: Harness, client, csrf: str, name: str, kind: str, platform: str = "linux") -> dict:
    response = client.post(
        "/api/v1/devices",
        json={"name": name, "kind": kind, "platform": platform},
        headers=mutation_headers(h.admin_headers(csrf)),
    )
    assert response.status_code == 201, response.text
    return response.json()


def _consume(h: Harness, token: str, bootstrap_id: str):
    return h.portal.get(
        f"/sub/{token}",
        headers={"X-Forwarded-For": XFF_A, "X-OwnMesh-Bootstrap": bootstrap_id},
    )


def _profile(h: Harness, token: str):
    return h.portal.get(f"/sub/{token}", headers={"X-Forwarded-For": XFF_A})


def _egress_auth(h: Harness, device_id: str, password: str) -> dict:
    response = h.egress.post(
        "/internal/v1/egress/auth",
        json={"protocol": "hy2", "username": device_id, "password": password},
        headers={
            "Authorization": f"Bearer {h.service_token}",
            "Content-Type": "application/json",
        },
    )
    assert response.status_code == 200, response.text
    return response.json()


def _rows(h: Harness, table, where=None) -> list[dict]:
    with h.db.read() as conn:
        stmt = select(table)
        if where is not None:
            stmt = stmt.where(where)
        return [dict(row._mapping) for row in conn.execute(stmt).all()]


def _device(h: Harness, device_id: str) -> dict:
    return _rows(h, schema.devices, schema.devices.c.id == device_id)[0]


def _bundle_row(h: Harness, bootstrap_id: str) -> dict:
    return _rows(
        h,
        schema.bootstrap_bundles,
        schema.bootstrap_bundles.c.bootstrap_id == bootstrap_id,
    )[0]


def _tokens(h: Harness, device_id: str) -> list[dict]:
    return _rows(
        h,
        schema.subscription_tokens,
        schema.subscription_tokens.c.device_id == device_id,
    )


def _credentials(h: Harness, device_id: str) -> list[tuple[int, str]]:
    rows = _rows(
        h,
        schema.egress_credentials,
        schema.egress_credentials.c.device_id == device_id,
    )
    return [(row["epoch"], row["status"]) for row in sorted(rows, key=lambda row: row["epoch"])]


def _outbox(h: Harness, device_id: str) -> list[dict]:
    return _rows(
        h,
        schema.outbox_jobs,
        schema.outbox_jobs.c.device_id == device_id,
    )


def _bundles(h: Harness, device_id: str) -> list[dict]:
    return _rows(
        h,
        schema.bootstrap_bundles,
        schema.bootstrap_bundles.c.device_id == device_id,
    )


def _audit_count(h: Harness, action: str, target: str) -> int:
    return len(
        _rows(
            h,
            schema.audit_log,
            (schema.audit_log.c.action == action) & (schema.audit_log.c.target == target),
        )
    )


def test_proxy_only_disable_enable_round_trip_http(tmp_path):
    h = make_harness(tmp_path)
    client, csrf = _admin(h)
    dev = _create(h, client, csrf, "proxy-life", "proxy_only")
    assert dev["status"] == "pending" and dev["kind"] == "proxy_only"

    enroll_key = "lifecycle-proxy-enroll-1"
    first = _action(h, client, csrf, dev["id"], "enroll", key=enroll_key)
    assert first.status_code == 200, first.text
    out = first.json()
    token, bid = out["bundle"]["token"], out["bootstrap_id"]
    assert "membership_key" not in out["bundle"] and "headscale_url" not in out["bundle"]
    assert len(_bundles(h, dev["id"])) == 1
    assert len(_tokens(h, dev["id"])) == 1
    assert _tokens(h, dev["id"])[0]["activated_at"] is None
    assert not h.runtime.headscale.preauth
    replay = _action(h, client, csrf, dev["id"], "enroll", key=enroll_key)
    assert replay.status_code == 200 and replay.headers["Idempotent-Replayed"] == "true"
    assert replay.json() == {
        "ok": True,
        "device": out["device"],
        "replay_secret_omitted": True,
    }
    assert len(_bundles(h, dev["id"])) == 1
    assert len(_tokens(h, dev["id"])) == 1
    assert not h.runtime.headscale.preauth

    consumed = _consume(h, token, bid)
    assert consumed.status_code == 200, consumed.text
    assert consumed.headers["content-type"].startswith("application/yaml")
    assert "phase: final" in consumed.text and "mode: proxy_only" in consumed.text
    device = _device(h, dev["id"])
    assert device["status"] == "active"
    assert device["ipv4"] is None and device["ipv6"] is None and device["headscale_node_id"] is None
    assert _tokens(h, dev["id"])[0]["activated_at"] is not None
    assert _tokens(h, dev["id"])[0]["revoked_at"] is None
    bundle = _bundle_row(h, bid)
    assert bundle["status"] == "consumed" and bundle["erased_at"] is not None
    assert bundle["bundle_ciphertext"] is None and bundle["membership_key_enc"] is None
    assert _credentials(h, dev["id"]) == [(1, "active")]
    cred1 = derive_egress_credential(h.runtime.master_key(), dev["id"], 1)
    assert _egress_auth(h, dev["id"], cred1) == {
        "ok": True,
        "device_id": dev["id"],
        "epoch": 1,
    }

    disable_key = "lifecycle-proxy-disable-1"
    disabled = _action(h, client, csrf, dev["id"], "disable", key=disable_key)
    assert disabled.status_code == 200, disabled.text
    assert disabled.json()["device"]["status"] == "disabled"
    device = _device(h, dev["id"])
    assert device["status"] == "disabled" and device["disabled_at"] is not None
    assert _credentials(h, dev["id"]) == [(1, "active")]
    assert len(_tokens(h, dev["id"])) == 1 and _tokens(h, dev["id"])[0]["revoked_at"] is None
    assert len(_bundles(h, dev["id"])) == 1
    outbox = _outbox(h, dev["id"])
    assert sorted(row["kind"] for row in outbox) == ["egress_kick", "host_revoke"]
    assert _egress_auth(h, dev["id"], cred1) == {"ok": False}
    assert _profile(h, token).status_code == 404
    assert h.portal.get(
        f"/api/v1/bootstrap/{bid}", headers={"X-Forwarded-For": XFF_A}
    ).status_code == 404
    outbox_ids = sorted(row["id"] for row in outbox)
    replay_disable = _action(h, client, csrf, dev["id"], "disable", key=disable_key)
    assert replay_disable.status_code == 200
    assert replay_disable.headers["Idempotent-Replayed"] == "true"
    assert replay_disable.content == disabled.content
    assert sorted(row["id"] for row in _outbox(h, dev["id"])) == outbox_ids
    assert _audit_count(h, "disable", dev["id"]) == 1
    assert _device(h, dev["id"])["disabled_at"] == device["disabled_at"]

    enable_key = "lifecycle-proxy-enable-1"
    enabled = _action(h, client, csrf, dev["id"], "enable", key=enable_key)
    assert enabled.status_code == 200, enabled.text
    assert enabled.json()["device"]["status"] == "active"
    device = _device(h, dev["id"])
    assert device["status"] == "active" and device["disabled_at"] is None
    assert device["ipv4"] is None and device["headscale_node_id"] is None
    assert _credentials(h, dev["id"]) == [(1, "active")]
    assert len(_tokens(h, dev["id"])) == 1
    assert _tokens(h, dev["id"])[0]["activated_at"] is not None
    assert _tokens(h, dev["id"])[0]["revoked_at"] is None
    assert len(_bundles(h, dev["id"])) == 1
    assert sorted(row["id"] for row in _outbox(h, dev["id"])) == outbox_ids
    assert _egress_auth(h, dev["id"], cred1) == {
        "ok": True,
        "device_id": dev["id"],
        "epoch": 1,
    }
    profile = _profile(h, token)
    assert profile.status_code == 200 and "phase: final" in profile.text
    replay_enable = _action(h, client, csrf, dev["id"], "enable", key=enable_key)
    assert replay_enable.status_code == 200
    assert replay_enable.headers["Idempotent-Replayed"] == "true"
    assert replay_enable.content == enabled.content
    assert _credentials(h, dev["id"]) == [(1, "active")]
    assert _audit_count(h, "enable", dev["id"]) == 1
    assert len(_tokens(h, dev["id"])) == 1 and len(_bundles(h, dev["id"])) == 1


def test_overlay_valid_node_enable_round_trip_http(tmp_path):
    h = make_harness(tmp_path)
    client, csrf = _admin(h)
    dev = _create(h, client, csrf, "phone-valid", "client", "")
    enroll = _action(h, client, csrf, dev["id"], "enroll", key="lifecycle-valid-enroll-1")
    assert enroll.status_code == 200, enroll.text
    out = enroll.json()
    token, bid = out["bundle"]["token"], out["bootstrap_id"]
    assert len(h.runtime.headscale.preauth) == 1
    replay = _action(h, client, csrf, dev["id"], "enroll", key="lifecycle-valid-enroll-1")
    assert replay.status_code == 200 and replay.headers["Idempotent-Replayed"] == "true"
    assert len(h.runtime.headscale.preauth) == 1
    assert len(_bundles(h, dev["id"])) == 1
    assert len(_tokens(h, dev["id"])) == 1
    joined = _consume(h, token, bid)
    assert joined.status_code == 200 and joined.json()["phase"] == "join"
    node_id = h.runtime.fake_headscale.register_node(dev["id"], "100.64.0.14")
    recheck_key = "lifecycle-valid-recheck-1"
    recheck = _action(h, client, csrf, dev["id"], "recheck", key=recheck_key)
    assert recheck.status_code == 200 and recheck.json()["device"]["status"] == "active"
    device = _device(h, dev["id"])
    assert device["status"] == "active"
    assert device["ipv4"] == "100.64.0.14" and device["headscale_node_id"] == node_id
    assert device["headscale_preauth_id"] is None and device["preauth_expires_at"] is None
    assert h.runtime.fake_headscale.nodes[node_id]["addresses"] == ["100.64.0.14"]
    assert _credentials(h, dev["id"]) == [(1, "active")]
    cred1 = derive_egress_credential(h.runtime.master_key(), dev["id"], 1)
    assert _egress_auth(h, dev["id"], cred1)["ok"] is True
    replay_recheck = _action(h, client, csrf, dev["id"], "recheck", key=recheck_key)
    assert replay_recheck.status_code == 200
    assert replay_recheck.headers["Idempotent-Replayed"] == "true"
    assert _credentials(h, dev["id"]) == [(1, "active")]

    disabled = _action(
        h, client, csrf, dev["id"], "disable", key="lifecycle-valid-disable-1"
    )
    assert disabled.status_code == 200 and disabled.json()["device"]["status"] == "disabled"
    device = _device(h, dev["id"])
    assert device["status"] == "disabled" and device["disabled_at"] is not None
    assert device["ipv4"] == "100.64.0.14" and device["headscale_node_id"] == node_id
    assert node_id in h.runtime.fake_headscale.nodes
    assert _credentials(h, dev["id"]) == [(1, "active")]
    assert _tokens(h, dev["id"])[0]["revoked_at"] is None
    outbox = _outbox(h, dev["id"])
    assert sorted(row["kind"] for row in outbox) == ["egress_kick", "host_revoke"]
    outbox_ids = sorted(row["id"] for row in outbox)
    assert _egress_auth(h, dev["id"], cred1) == {"ok": False}
    assert _profile(h, token).status_code == 404
    replay_disable = _action(
        h, client, csrf, dev["id"], "disable", key="lifecycle-valid-disable-1"
    )
    assert replay_disable.status_code == 200
    assert replay_disable.headers["Idempotent-Replayed"] == "true"
    assert replay_disable.content == disabled.content
    assert sorted(row["id"] for row in _outbox(h, dev["id"])) == outbox_ids
    assert _audit_count(h, "disable", dev["id"]) == 1

    enabled = _action(h, client, csrf, dev["id"], "enable", key="lifecycle-valid-enable-1")
    assert enabled.status_code == 200 and enabled.json()["device"]["status"] == "active"
    device = _device(h, dev["id"])
    assert device["status"] == "active" and device["disabled_at"] is None
    assert device["ipv4"] == "100.64.0.14" and device["headscale_node_id"] == node_id
    assert node_id in h.runtime.fake_headscale.nodes
    assert _credentials(h, dev["id"]) == [(1, "active")]
    assert len(_tokens(h, dev["id"])) == 1
    assert _tokens(h, dev["id"])[0]["activated_at"] is not None
    assert _tokens(h, dev["id"])[0]["revoked_at"] is None
    assert len(_bundles(h, dev["id"])) == 1
    assert len(h.runtime.headscale.preauth) == 1
    assert _egress_auth(h, dev["id"], cred1)["ok"] is True
    final = _profile(h, token)
    assert final.status_code == 200 and final.json()["phase"] == "final"
    replay_enable = _action(
        h, client, csrf, dev["id"], "enable", key="lifecycle-valid-enable-1"
    )
    assert replay_enable.status_code == 200
    assert replay_enable.headers["Idempotent-Replayed"] == "true"
    assert replay_enable.content == enabled.content
    assert _credentials(h, dev["id"]) == [(1, "active")]
    assert _audit_count(h, "enable", dev["id"]) == 1


def test_invalid_node_recovery_reset_enroll_and_rebind_http(tmp_path):
    h = make_harness(tmp_path)
    client, csrf = _admin(h)
    dev = _create(h, client, csrf, "phone-recover", "client", "")
    enroll = _action(h, client, csrf, dev["id"], "enroll", key="lifecycle-rec-enroll-1")
    assert enroll.status_code == 200, enroll.text
    out = enroll.json()
    token1, bid1 = out["bundle"]["token"], out["bootstrap_id"]
    assert len(h.runtime.headscale.preauth) == 1
    replay_enroll = _action(
        h, client, csrf, dev["id"], "enroll", key="lifecycle-rec-enroll-1"
    )
    assert replay_enroll.status_code == 200
    assert replay_enroll.headers["Idempotent-Replayed"] == "true"
    assert len(h.runtime.headscale.preauth) == 1
    assert len(_bundles(h, dev["id"])) == 1
    assert len(_tokens(h, dev["id"])) == 1
    assert _consume(h, token1, bid1).json()["phase"] == "join"
    node_id = h.runtime.fake_headscale.register_node(dev["id"], "100.64.0.15")
    recheck = _action(h, client, csrf, dev["id"], "recheck", key="lifecycle-rec-recheck-1")
    assert recheck.status_code == 200 and recheck.json()["device"]["status"] == "active"
    device = _device(h, dev["id"])
    assert device["headscale_node_id"] == node_id and device["ipv4"] == "100.64.0.15"
    assert _credentials(h, dev["id"]) == [(1, "active")]
    cred1 = derive_egress_credential(h.runtime.master_key(), dev["id"], 1)
    assert _egress_auth(h, dev["id"], cred1)["ok"] is True

    target = _action(
        h,
        client,
        csrf,
        dev["id"],
        "enroll-target",
        transport="exchange",
        ssh_host_fingerprint=FP_TARGET,
    )
    assert target.status_code == 200, target.text
    rule = client.put(
        "/api/v1/access/rules/phone-a/phone-recover",
        json={"remote": "control", "files": "read"},
        headers=h.admin_headers(csrf),
    )
    assert rule.status_code == 200, rule.text
    rotate = _action(h, client, csrf, dev["id"], "rotate-token")
    assert rotate.status_code == 200, rotate.text
    rotated = rotate.json()
    token2, bid2 = rotated["bundle"]["token"], rotated["bootstrap_id"]
    assert token2 != token1 and bid2 != bid1
    assert _bundle_row(h, bid2)["status"] == "issued"
    assert _tokens(h, dev["id"])[0]["revoked_at"] is not None

    disabled = _action(h, client, csrf, dev["id"], "disable", key="lifecycle-rec-disable-1")
    assert disabled.status_code == 200 and disabled.json()["device"]["status"] == "disabled"

    # Missing node -> explicit 409 with recovery hint; retry is safe and mutates nothing.
    h.runtime.fake_headscale.delete_node(node_id)
    outbox_before = sorted(row["id"] for row in _outbox(h, dev["id"]))
    fail_key = "lifecycle-rec-enable-fail-1"
    failed = _action(h, client, csrf, dev["id"], "enable", key=fail_key)
    assert failed.status_code == 409, failed.text
    body = failed.json()
    assert body["code"] == "device_state_invalid"
    assert body["recovery"] == "reset-enrollment"
    retry_failed = _action(h, client, csrf, dev["id"], "enable", key=fail_key)
    assert retry_failed.status_code == 409
    assert retry_failed.json()["code"] == "device_state_invalid"
    assert retry_failed.json()["recovery"] == "reset-enrollment"
    assert _device(h, dev["id"])["status"] == "disabled"
    assert _credentials(h, dev["id"]) == [(1, "active")]
    assert sorted(row["id"] for row in _outbox(h, dev["id"])) == outbox_before

    # Invalid node address (outside mesh prefix) is also rejected with the same recovery hint.
    h.runtime.fake_headscale.register_node(dev["id"], "10.0.0.5", node_id=node_id)
    failed_addr = _action(
        h, client, csrf, dev["id"], "enable", key="lifecycle-rec-enable-fail-2"
    )
    assert failed_addr.status_code == 409, failed_addr.text
    assert failed_addr.json()["code"] == "device_state_invalid"
    assert failed_addr.json()["recovery"] == "reset-enrollment"
    assert _device(h, dev["id"])["status"] == "disabled"
    assert _credentials(h, dev["id"]) == [(1, "active")]
    assert sorted(row["id"] for row in _outbox(h, dev["id"])) == outbox_before

    reset_key = "lifecycle-rec-reset-1"
    reset = _action(h, client, csrf, dev["id"], "reset-enrollment", key=reset_key)
    assert reset.status_code == 200, reset.text
    result = reset.json()
    assert result["ok"] is True
    assert "bundle" not in result and "token" not in result and "locator" not in result
    device = _device(h, dev["id"])
    assert device["status"] == "pending"
    assert device["id"] == dev["id"] and device["name"] == "phone-recover"
    for field in (
        "ipv4",
        "ipv6",
        "address_conflict",
        "headscale_node_id",
        "headscale_preauth_id",
        "preauth_expires_at",
        "disabled_at",
    ):
        assert device[field] is None, field
    assert all(row["revoked_at"] is not None for row in _tokens(h, dev["id"]))
    assert _credentials(h, dev["id"]) == [(1, "revoked")]
    assert _egress_auth(h, dev["id"], cred1) == {"ok": False}
    assert _rows(h, schema.access_rules) == []
    certs = _rows(h, schema.target_certificates, schema.target_certificates.c.target_id == dev["id"])
    assert certs and all(row["revoked_at"] is not None for row in certs)
    assert _bundle_row(h, bid2)["status"] == "superseded"
    assert _bundle_row(h, bid2)["erased_at"] is not None
    assert _bundle_row(h, bid2)["bundle_ciphertext"] is None
    assert h.portal.get(
        f"/api/v1/bootstrap/{bid2}", headers={"X-Forwarded-For": XFF_A}
    ).status_code == 404
    assert _profile(h, token1).status_code == 404
    assert _profile(h, token2).status_code == 404
    outbox_kinds = [row["kind"] for row in _outbox(h, dev["id"])]
    assert {"headscale_delete_node", "egress_kick", "host_revoke"} <= set(outbox_kinds)
    delete_jobs = [row for row in _outbox(h, dev["id"]) if row["kind"] == "headscale_delete_node"]
    assert any(json.loads(row["payload_json"]).get("node_id") == node_id for row in delete_jobs)
    outbox_ids = sorted(row["id"] for row in _outbox(h, dev["id"]))
    replay_reset = _action(h, client, csrf, dev["id"], "reset-enrollment", key=reset_key)
    assert replay_reset.status_code == 200
    assert replay_reset.headers["Idempotent-Replayed"] == "true"
    assert replay_reset.content == reset.content
    assert sorted(row["id"] for row in _outbox(h, dev["id"])) == outbox_ids
    assert _audit_count(h, "reset-enrollment", dev["id"]) == 1

    # The compensation job deletes the old invalid node; emulate its completion locally
    # before the device registers its new binding.
    h.runtime.fake_headscale.delete_node(node_id)
    assert node_id not in h.runtime.fake_headscale.nodes

    enroll_key2 = "lifecycle-rec-enroll-2"
    enrolled2 = _action(h, client, csrf, dev["id"], "enroll", key=enroll_key2)
    assert enrolled2.status_code == 200, enrolled2.text
    out2 = enrolled2.json()
    token3, bid3 = out2["bundle"]["token"], out2["bootstrap_id"]
    assert out2["bundle"]["purpose"] == "enroll"
    assert token3 not in (token1, token2) and bid3 not in (bid1, bid2)
    assert len(h.runtime.headscale.preauth) == 2
    assert _bundle_row(h, bid3)["status"] == "issued"
    assert _device(h, dev["id"])["status"] == "pending"
    assert _credentials(h, dev["id"]) == [(1, "revoked")]
    bundle_count = len(_bundles(h, dev["id"]))
    token_count = len(_tokens(h, dev["id"]))
    replay_enroll2 = _action(h, client, csrf, dev["id"], "enroll", key=enroll_key2)
    assert replay_enroll2.status_code == 200
    assert replay_enroll2.headers["Idempotent-Replayed"] == "true"
    assert replay_enroll2.json()["replay_secret_omitted"] is True
    assert len(h.runtime.headscale.preauth) == 2
    assert len(_bundles(h, dev["id"])) == bundle_count
    assert len(_tokens(h, dev["id"])) == token_count

    assert _consume(h, token3, bid3).json()["phase"] == "join"
    assert _device(h, dev["id"])["status"] == "pending"
    new_node_id = h.runtime.fake_headscale.register_node(
        dev["id"], "100.64.0.16", node_id="node_rebound_phone_recover"
    )
    recheck_key2 = "lifecycle-rec-recheck-2"
    rebound = _action(h, client, csrf, dev["id"], "recheck", key=recheck_key2)
    assert rebound.status_code == 200 and rebound.json()["device"]["status"] == "active"
    device = _device(h, dev["id"])
    assert device["status"] == "active"
    assert device["ipv4"] == "100.64.0.16" and device["headscale_node_id"] == new_node_id
    assert device["headscale_preauth_id"] is None
    assert new_node_id in h.runtime.fake_headscale.nodes
    assert _credentials(h, dev["id"]) == [(1, "revoked"), (2, "active")]
    cred2 = derive_egress_credential(h.runtime.master_key(), dev["id"], 2)
    assert cred2 != cred1
    assert _egress_auth(h, dev["id"], cred1) == {"ok": False}
    assert _egress_auth(h, dev["id"], cred2) == {
        "ok": True,
        "device_id": dev["id"],
        "epoch": 2,
    }
    final = _profile(h, token3)
    assert final.status_code == 200 and final.json()["phase"] == "final"
    assert final.json()["addresses"] == ["100.64.0.16"]
    assert _profile(h, token1).status_code == 404
    assert _profile(h, token2).status_code == 404
    replay_recheck2 = _action(h, client, csrf, dev["id"], "recheck", key=recheck_key2)
    assert replay_recheck2.status_code == 200
    assert replay_recheck2.headers["Idempotent-Replayed"] == "true"
    assert _credentials(h, dev["id"]) == [(1, "revoked"), (2, "active")]
    assert len(h.runtime.headscale.preauth) == 2


def test_revoked_device_never_recovers_http(tmp_path):
    h = make_harness(tmp_path)
    client, csrf = _admin(h)
    dev = _create(h, client, csrf, "phone-terminal", "client", "")
    enroll = _action(h, client, csrf, dev["id"], "enroll")
    assert enroll.status_code == 200, enroll.text
    out = enroll.json()
    token1, bid1 = out["bundle"]["token"], out["bootstrap_id"]
    assert _consume(h, token1, bid1).json()["phase"] == "join"
    node_id = h.runtime.fake_headscale.register_node(dev["id"], "100.64.0.17")
    assert _action(h, client, csrf, dev["id"], "recheck").json()["device"]["status"] == "active"
    assert _credentials(h, dev["id"]) == [(1, "active")]
    cred1 = derive_egress_credential(h.runtime.master_key(), dev["id"], 1)
    assert _egress_auth(h, dev["id"], cred1)["ok"] is True
    target = _action(
        h,
        client,
        csrf,
        dev["id"],
        "enroll-target",
        transport="exchange",
        ssh_host_fingerprint=FP_TARGET,
    )
    assert target.status_code == 200, target.text
    rule = client.put(
        "/api/v1/access/rules/phone-a/phone-terminal",
        json={"remote": "control", "files": "read"},
        headers=h.admin_headers(csrf),
    )
    assert rule.status_code == 200, rule.text
    rotated = _action(h, client, csrf, dev["id"], "rotate-token")
    assert rotated.status_code == 200, rotated.text
    rot = rotated.json()
    token2, bid2 = rot["bundle"]["token"], rot["bootstrap_id"]
    assert _bundle_row(h, bid2)["status"] == "issued"

    revoke_key = "lifecycle-revoke-1"
    revoked = _action(
        h, client, csrf, dev["id"], "revoke", key=revoke_key, confirmation="phone-terminal"
    )
    assert revoked.status_code == 200, revoked.text
    body = revoked.json()
    assert body["device"]["status"] == "revoked" and body["cleanup_pending"] is True
    device = _device(h, dev["id"])
    assert device["status"] == "revoked"
    assert device["revoked_at"] is not None and device["purge_after"] > device["revoked_at"]
    assert node_id in h.runtime.fake_headscale.nodes  # cleanup is outbox-driven, not a state path
    assert all(row["revoked_at"] is not None for row in _tokens(h, dev["id"]))
    assert _credentials(h, dev["id"]) == [(1, "revoked")]
    assert _egress_auth(h, dev["id"], cred1) == {"ok": False}
    certs = _rows(h, schema.target_certificates, schema.target_certificates.c.target_id == dev["id"])
    assert certs and all(row["revoked_at"] is not None for row in certs)
    assert _rows(h, schema.access_rules) == []
    assert _bundle_row(h, bid2)["status"] == "superseded"
    assert _bundle_row(h, bid2)["erased_at"] is not None
    assert _bundle_row(h, bid2)["bundle_ciphertext"] is None
    assert _profile(h, token1).status_code == 404
    assert _profile(h, token2).status_code == 404
    assert h.portal.get(
        f"/api/v1/bootstrap/{bid2}", headers={"X-Forwarded-For": XFF_A}
    ).status_code == 404
    outbox = _outbox(h, dev["id"])
    assert {"headscale_delete_node", "egress_kick", "cert_revoke", "host_revoke"} <= {
        row["kind"] for row in outbox
    }
    outbox_ids = sorted(row["id"] for row in outbox)
    bundle_count = len(_bundles(h, dev["id"]))
    token_count = len(_tokens(h, dev["id"]))
    preauth_count = len(h.runtime.headscale.preauth)
    replay_revoke = _action(
        h, client, csrf, dev["id"], "revoke", key=revoke_key, confirmation="phone-terminal"
    )
    assert replay_revoke.status_code == 200
    assert replay_revoke.headers["Idempotent-Replayed"] == "true"
    assert replay_revoke.content == revoked.content
    assert sorted(row["id"] for row in _outbox(h, dev["id"])) == outbox_ids
    assert _audit_count(h, "revoke", dev["id"]) == 1
    assert _device(h, dev["id"])["revoked_at"] == device["revoked_at"]

    attempts = [
        ("enroll", {}),
        ("disable", {}),
        ("enable", {}),
        ("reset-enrollment", {}),
        ("rotate-token", {}),
        ("rotate-credential", {}),
        ("revoke", {"confirmation": "phone-terminal"}),
        ("recheck", {}),
        ("rename", {"display_title": "revived"}),
        ("set-egress", {"egress_pref": "hy2"}),
        ("enroll-target", {"transport": "exchange", "ssh_host_fingerprint": FP_TARGET}),
        ("issue-certificate", {}),
        ("rotate-host-key", {"transport": "exchange", "ssh_host_fingerprint": FP_TARGET}),
    ]
    for action, payload in attempts:
        response = _action(h, client, csrf, dev["id"], action, **payload)
        assert response.status_code == 409, (action, response.text)
        assert response.json()["code"] == "device_state_invalid", (action, response.text)
    delete_again = client.delete(
        f"/api/v1/devices/{dev['id']}",
        headers=mutation_headers(h.admin_headers(csrf)),
    )
    assert delete_again.status_code == 409
    assert delete_again.json()["code"] == "device_state_invalid"
    final_device = _device(h, dev["id"])
    assert final_device["status"] == "revoked"
    assert final_device["revoked_at"] == device["revoked_at"]
    assert final_device["purge_after"] == device["purge_after"]
    assert all(row["revoked_at"] is not None for row in _tokens(h, dev["id"]))
    assert len(_tokens(h, dev["id"])) == token_count
    assert _credentials(h, dev["id"]) == [(1, "revoked")]
    assert len(_bundles(h, dev["id"])) == bundle_count
    assert _bundle_row(h, bid2)["status"] == "superseded"
    assert node_id in h.runtime.fake_headscale.nodes
    assert sorted(row["id"] for row in _outbox(h, dev["id"])) == outbox_ids
    assert len(h.runtime.headscale.preauth) == preauth_count
    assert _audit_count(h, "revoke", dev["id"]) == 1
    assert _egress_auth(h, dev["id"], cred1) == {"ok": False}
    assert _profile(h, token1).status_code == 404
    assert _profile(h, token2).status_code == 404
