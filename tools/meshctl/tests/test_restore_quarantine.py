"""restore --quarantine reconciliation tests: offline key rotation, DB blob erase, Headscale reconcile, honest failures, resume."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest
from typer.testing import CliRunner

from conftest import ADMIN_PASSWORD, NEW_PASSWORD, FakeHeadscaleServer, make_control_db, make_headscale_db, seed_old_signing_rows
from meshctl.backup import backup_create, backup_restore
from meshctl.bootstrap import verify_admin_password
from meshctl.cli import app
from meshctl.keys import load_manifest
from meshctl.quarantine import _headscale_reconcile, quarantine_reconcile
import httpx
from meshctl.util import b64u_decode, isoformat_z, now_utc

runner = CliRunner()


def prepare_restored(state_env, tmp_path, *, backup_id="b" * 32, db=True, name="restored"):
    """Create (optionally) a synthetic control DB, take a backup, restore it into a quarantined target."""
    info = old_kids = None
    headscale_key = (state_env.secrets / "headscale.api_key").read_text(encoding="ascii").strip()
    if db:
        info = make_control_db(state_env.control_db, inventory_rev=7, master_epoch=1)
        old_kids = seed_old_signing_rows(state_env.control_db, state_env.secrets)
        make_headscale_db(state_env.headscale_db_dir / "state.sqlite")
    backups = tmp_path / f"{name}-backups"
    report = backup_create(backup_dir=backups, backup_key_dir=state_env.backup_key_dir, state_root=state_env.state, skip_freeze=True, backup_id=backup_id, skip_headscale=True)
    pub = next(state_env.backup_key_dir.glob("backup-signing-*.pub.json"))
    target = tmp_path / name
    restored = backup_restore(manifest_path=Path(report["manifest"]), key_file=state_env.backup_key_dir / "backup-encryption.key", target_dir=target, public_key_file=pub)
    assert restored["quarantined"] is True
    return {"target": target, "report": report, "restored": restored, "info": info, "old_kids": old_kids, "headscale_key": headscale_key}


def db_rows(db_path: Path, sql: str, params=()):
    conn = sqlite3.connect(str(db_path))
    try:
        return conn.execute(sql, params).fetchall()
    finally:
        conn.close()


@pytest.mark.parametrize("body,confirmed", [
    ({}, []), ([], []), ({"nodes": [{"id": "1"}, {}]}, []),
    ({"nodes": [{"id": 5}, {"id": "5"}]}, []), ({"nodes": [{"id": "1"}]}, ["2"]),
])
def test_headscale_invalid_snapshot_never_starts_deletion(body, confirmed):
    seen = []

    def handler(request):
        seen.append(request.method)
        return httpx.Response(200, json=body)

    result = _headscale_reconcile(base_url="http://127.0.0.1:8080", api_key="fixture",
                                  confirm_nodes=confirmed, transport=httpx.MockTransport(handler))
    assert not result["ok"] and seen == ["GET"]


def test_headscale_deletion_requires_read_back():
    seen = []

    def handler(request):
        seen.append(request.method)
        return httpx.Response(200, json={"nodes": [{"id": 1}]})

    result = _headscale_reconcile(base_url="http://127.0.0.1:8080", api_key="fixture",
                                  confirm_nodes=[], transport=httpx.MockTransport(handler))
    assert not result["ok"] and seen == ["GET", "DELETE", "GET"]


def test_wrong_restore_marker_cannot_rotate_credentials(state_env, tmp_path):
    target = prepare_restored(state_env, tmp_path)["target"]
    marker = target / ".ownmesh-restore.json"
    body = json.loads(marker.read_text(encoding="utf8"))
    body["restore_id"] = "not-the-database-restore"
    marker.write_text(json.dumps(body), encoding="utf8")
    before = (target / "secrets/master.key").read_bytes()
    result = quarantine_reconcile(target_dir=target, admin_password=NEW_PASSWORD)
    assert result["status"] == "incomplete"
    assert (target / "secrets/master.key").read_bytes() == before
    assert not (target / "quarantine/retired-secrets").exists()


def test_quarantine_full_reconciliation(state_env, tmp_path):
    ctx = prepare_restored(state_env, tmp_path)
    target = ctx["target"]
    db_path = target / "control-data" / "control.db"
    old_kids = ctx["old_kids"]
    # pre-reconciliation snapshots
    pre_master = (target / "secrets" / "master.key").read_text(encoding="ascii").strip()
    pre_verifier = (target / "auth-secrets" / "admin.verifier").read_text().strip()
    pre_totp = (target / "auth-secrets" / "admin.totp").read_text().strip()
    pre_old_signing = sorted(p.name for p in (target / "secrets" / "signing").glob("*.key"))
    pre_svc_token = (target / "secrets" / "control" / "egress.service_token").read_text().strip()
    pre_met_token = (target / "secrets" / "control" / "egress.metrics_token").read_text().strip()
    # Legacy backups used a shared persistent stats secret. Keep rotating
    # this file for those restores even after new bootstrap stopped creating it.
    legacy = target / "secrets" / "egress-proxy" / "stats.secret"
    assert not legacy.exists()
    legacy.parent.mkdir(exist_ok=True)
    pre_stats = "legacy-stats"
    legacy.write_text(pre_stats)
    pre_ops = (target / "secrets" / "ops.token").read_text().strip()
    pre_manifest = load_manifest(target / "secrets")
    assert ctx["restored"]["db_restore_state_set"] is True
    assert db_rows(db_path, "SELECT quarantined FROM restore_state WHERE id=1") == [(1,)]
    # old bundle blobs present before reconciliation
    assert db_rows(db_path, "SELECT COUNT(*) FROM bootstrap_bundles WHERE bundle_ciphertext IS NOT NULL") == [(2,)]

    with FakeHeadscaleServer(nodes=[{"id": 1, "given_name": "old-node"}, {"id": 2, "given_name": "keep-me"}, {"id": 3, "given_name": "stale-node"}], expected_key=ctx["headscale_key"]) as hs:
        res = quarantine_reconcile(target_dir=target, admin_password=NEW_PASSWORD, headscale_url=hs.url, confirm_nodes=["2"], with_totp=False)
        assert hs.requests == [("GET", "/api/v1/node"), ("DELETE", "/api/v1/node/1"), ("DELETE", "/api/v1/node/3"), ("GET", "/api/v1/node")]
        assert [n["id"] for n in hs.nodes] == [2]
    assert res["status"] == "reconciled" and res["quarantined"] is False
    assert res["db_quarantine_lifted"] is True
    assert res["headscale"]["deleted"] == ["1", "3"]
    assert res["headscale"]["confirmed"][0]["id"] == "2"
    assert res["backup_id"] == "b" * 32

    # ---- key rotation ----
    manifest = load_manifest(target / "secrets")
    active = {e["purpose"]: e for e in manifest["keys"] if e["status"] == "active"}
    assert set(active) >= {"host-policy", "password-ticket", "target-authority", "audit-archive"}
    for purpose in ("host-policy", "password-ticket", "target-authority", "audit-archive"):
        assert active[purpose]["kid"] != old_kids[purpose], purpose
        assert active[purpose]["kid"].startswith(purpose + "-")
        assert Path(active[purpose]["file"]).exists()
        assert len(b64u_decode(active[purpose]["public_key"])) == 32
        assert not (target / "secrets" / "signing" / f"{old_kids[purpose]}.key").exists(), "old private key files removed from active tree"
        retired = [e for e in manifest["keys"] if e["kid"] == old_kids[purpose]]
        assert retired and retired[0]["status"] == "retired"
    retired_dir = target / "quarantine" / "retired-secrets"
    for purpose, kid in old_kids.items():
        assert (retired_dir / f"{kid}.key").is_file(), purpose
    assert sorted(p.name for p in (retired_dir).glob("*.key") if p.name in pre_old_signing) == sorted(pre_old_signing)
    # master key rotated
    new_master = (target / "secrets" / "master.key").read_text(encoding="ascii").strip()
    assert new_master != pre_master and len(new_master) == 43
    assert Path(list(retired_dir.glob("master.key.retired-*"))[0]).read_text().strip() == pre_master
    # admin verifier + TOTP re-enrollment
    new_verifier = (target / "auth-secrets" / "admin.verifier").read_text().strip()
    assert new_verifier != pre_verifier
    assert verify_admin_password(new_verifier, NEW_PASSWORD) is True
    assert verify_admin_password(new_verifier, ADMIN_PASSWORD) is False
    new_totp = (target / "auth-secrets" / "admin.totp").read_text().strip()
    assert new_totp != pre_totp
    assert res["totp_provisioning_uri"].startswith("otpauth://totp/") and f"secret={new_totp}" in res["totp_provisioning_uri"]
    # egress tokens, stats secret, ops token rotated and copies consistent
    new_svc = (target / "secrets" / "control" / "egress.service_token").read_text().strip()
    new_met = (target / "secrets" / "control" / "egress.metrics_token").read_text().strip()
    assert new_svc != pre_svc_token and new_met != pre_met_token and new_svc != new_met
    assert (target / "secrets" / "egress" / "egress.service_token").read_text().strip() == new_svc
    assert (target / "secrets" / "egress" / "egress.metrics_token").read_text().strip() == new_met
    assert (target / "secrets" / "egress-proxy" / "stats.secret").read_text().strip() != pre_stats
    assert (target / "secrets" / "ops.token").read_text().strip() != pre_ops

    # ---- DB reconciliation ----
    assert db_rows(db_path, "SELECT value FROM settings WHERE key='master_key_epoch'") == [("2",)]
    assert db_rows(db_path, "SELECT value FROM settings WHERE key='inventory_rev'") == [("7",)]
    bundles = db_rows(db_path, "SELECT bootstrap_id, status, erased_at, bundle_ciphertext, bundle_nonce, membership_key_enc FROM bootstrap_bundles ORDER BY bootstrap_id")
    by_id = {r[0]: r for r in bundles}
    issued = by_id["b" * 32]
    assert issued[1] == "superseded" and issued[2] is not None and issued[3] is None and issued[4] is None and issued[5] is None
    consumed = by_id["c" * 32]
    assert consumed[1] == "consumed" and consumed[2] is not None and consumed[3] is None and consumed[4] is None and consumed[5] is None
    for table in ("sessions", "pairing_challenges", "password_tickets", "idempotency_keys", "device_keys", "subscription_tokens", "egress_credentials", "egress_join_tokens", "host_policies", "target_certificates", "inventory_documents", "targets"):
        assert db_rows(db_path, f"SELECT COUNT(*) FROM {table}") == [(0,)], table
    devices = {r[0]: (r[1], r[2], r[3], r[4]) for r in db_rows(db_path, "SELECT id, status, ipv4, headscale_node_id, revoked_at FROM devices")}
    assert devices["dev-active"] == ("pending", None, None, None)
    assert devices["dev-pending"][0] == "pending"
    assert devices["dev-disabled"] == ("pending", None, None, None)
    assert devices["dev-revoked"][0] == "revoked" and devices["dev-revoked"][3] is not None, "revoked is terminal and never revived"
    assert db_rows(db_path, "SELECT phase, node_id, metrics_url, spki_sha256, pin_set_json FROM egress_registration WHERE id=1") == [("pending", None, None, None, None)]
    assert db_rows(db_path, "SELECT COUNT(*) FROM settings WHERE key='maintenance_freeze'") == [(0,)]
    # signing_keys: old rows retired, new active rows inserted with raw public keys
    sk = {r[0]: (r[1], r[2], r[3]) for r in db_rows(db_path, "SELECT kid, purpose, public_key, status FROM signing_keys")}
    purpose_map = {"host-policy": "host_policy", "password-ticket": "password_ticket", "target-authority": "target_certificate", "audit-archive": "audit_archive"}
    for purpose, old_kid in old_kids.items():
        assert sk[old_kid][2] == "retired"
        new_kid = res["new_keys"][purpose]["kid"]
        assert sk[new_kid][0] == purpose_map[purpose] and sk[new_kid][2] == "active"
        assert len(sk[new_kid][1]) == 32
    # high-water preserved
    assert db_rows(db_path, "SELECT last_sequence FROM subject_inventory_state WHERE subject_device_id='dev-active'") == [(9,)]
    # restore_state lifted with reconciliation metadata
    row = db_rows(db_path, "SELECT quarantined, reconciled_at, reconciliation_json FROM restore_state WHERE id=1")[0]
    assert row[0] == 0 and row[1] is not None
    recon = json.loads(row[2])
    assert recon["restore_id"] == res["restore_id"] and recon["keys_rotated"] is True
    # marker + plan
    marker = json.loads((target / ".ownmesh-restore.json").read_text(encoding="utf-8"))
    assert marker["quarantined"] is False and marker["reconciled_at"] is not None
    assert marker["steps"] == {"keys_rotated": True, "db_reconciled": True, "headscale_reconciled": True}
    plan = json.loads((target / "restore-plan.json").read_text(encoding="utf-8"))
    assert plan["status"] == "reconciled" and plan["completed_at"] is not None
    assert {s["name"] for s in plan["steps"]} >= {"rotate_keys", "db_reconcile", "headscale_reconcile", "lift_quarantine"}
    assert plan["manual_followups"]
    # plan/marker contain no secret values
    blob = json.dumps(plan) + json.dumps(marker) + json.dumps(res)
    for secret in (new_master, new_verifier, new_totp, new_svc, new_met, res["totp_provisioning_uri"], (target / "secrets" / "ops.token").read_text().strip()):
        assert secret not in json.dumps(plan) and secret not in json.dumps(marker)
        assert secret not in json.dumps({k: v for k, v in res.items() if k != "totp_provisioning_uri"})
    # idempotent second call performs nothing
    res2 = quarantine_reconcile(target_dir=target, admin_password="ignored-password-123")
    assert res2["status"] == "already_reconciled"
    assert (target / "secrets" / "master.key").read_text(encoding="ascii").strip() == new_master
    assert db_rows(db_path, "SELECT value FROM settings WHERE key='master_key_epoch'") == [("2",)]


def test_quarantine_missing_marker_missing_db_and_missing_password(state_env, tmp_path):
    with pytest.raises(Exception) as exc:
        quarantine_reconcile(target_dir=tmp_path / "nope", admin_password=NEW_PASSWORD)
    assert getattr(exc.value, "code", "") == "RES001"
    # restored root without a control DB: honest incomplete, exit 4, quarantine stays
    ctx = prepare_restored(state_env, tmp_path, db=False)
    target = ctx["target"]
    pre_master_value = (target / "secrets" / "master.key").read_text(encoding="ascii").strip()
    res = quarantine_reconcile(target_dir=target, admin_password=NEW_PASSWORD, headscale_api_key="k")
    assert res["status"] == "incomplete" and res["exit_code"] == 4 and res["quarantined"] is True
    assert "control database not found" in res["reason"]
    plan = json.loads((target / "restore-plan.json").read_text(encoding="utf-8"))
    assert plan["status"] == "incomplete" and plan["blocked_reason"]
    marker = json.loads((target / ".ownmesh-restore.json").read_text(encoding="utf-8"))
    assert marker["quarantined"] is True
    assert (target / "secrets" / "master.key").read_text(encoding="ascii").strip() == pre_master_value
    assert not (target / "quarantine" / "retired-secrets").exists()

    # missing admin password on a DB-backed restore: exit 2, nothing rotated
    ctx2 = prepare_restored(state_env, tmp_path, name="restored2")
    target2 = ctx2["target"]
    pre_master = (target2 / "secrets" / "master.key").read_text(encoding="ascii").strip()
    res = quarantine_reconcile(target_dir=target2, admin_password=None, headscale_api_key="k")
    assert res["status"] == "incomplete" and res["exit_code"] == 2
    assert "admin password" in res["reason"]
    assert (target2 / "secrets" / "master.key").read_text(encoding="ascii").strip() == pre_master
    assert json.loads((target2 / ".ownmesh-restore.json").read_text(encoding="utf-8"))["quarantined"] is True
    assert db_rows(target2 / "control-data" / "control.db", "SELECT quarantined FROM restore_state WHERE id=1") == [(1,)]


def test_headscale_unreachable_keeps_quarantine_then_resume_completes_once(state_env, tmp_path):
    ctx = prepare_restored(state_env, tmp_path)
    target = ctx["target"]
    db_path = target / "control-data" / "control.db"
    res = quarantine_reconcile(target_dir=target, admin_password=NEW_PASSWORD, headscale_url="http://127.0.0.1:1")
    assert res["status"] == "incomplete" and res["exit_code"] == 4 and res["quarantined"] is True
    assert "Headscale" in res["reason"]
    # keys and DB steps committed, but quarantine is still active everywhere
    marker = json.loads((target / ".ownmesh-restore.json").read_text(encoding="utf-8"))
    assert marker["quarantined"] is True
    assert marker["steps"] == {"keys_rotated": True, "db_reconciled": True, "headscale_reconciled": False}
    assert db_rows(db_path, "SELECT quarantined FROM restore_state WHERE id=1") == [(1,)]
    assert db_rows(db_path, "SELECT value FROM settings WHERE key='master_key_epoch'") == [("2",)]
    assert db_rows(db_path, "SELECT COUNT(*) FROM bootstrap_bundles WHERE erased_at IS NULL") == [(0,)]
    assert db_rows(db_path, "SELECT COUNT(*) FROM sessions") == [(0,)]
    plan = json.loads((target / "restore-plan.json").read_text(encoding="utf-8"))
    assert plan["status"] == "incomplete"
    keys_after_first = {e["kid"] for e in load_manifest(target / "secrets")["keys"] if e["status"] == "active"}
    master_after_first = (target / "secrets" / "master.key").read_text(encoding="ascii").strip()
    # resume with a working Headscale: completes without rotating keys again or bumping the epoch twice
    with FakeHeadscaleServer(nodes=[{"id": 5, "given_name": "only"}], expected_key=ctx["headscale_key"]) as hs:
        res2 = quarantine_reconcile(target_dir=target, admin_password="ignored-password-123", headscale_url=hs.url)
        assert res2["status"] == "reconciled" and res2["quarantined"] is False
        assert hs.requests == [("GET", "/api/v1/node"), ("DELETE", "/api/v1/node/5"), ("GET", "/api/v1/node")]
    keys_after_second = {e["kid"] for e in load_manifest(target / "secrets")["keys"] if e["status"] == "active"}
    assert keys_after_second == keys_after_first
    assert (target / "secrets" / "master.key").read_text(encoding="ascii").strip() == master_after_first
    assert db_rows(db_path, "SELECT value FROM settings WHERE key='master_key_epoch'") == [("2",)]
    assert db_rows(db_path, "SELECT quarantined FROM restore_state WHERE id=1") == [(0,)]
    marker2 = json.loads((target / ".ownmesh-restore.json").read_text(encoding="utf-8"))
    assert marker2["quarantined"] is False and marker2["steps"]["headscale_reconciled"] is True
    plan2 = json.loads((target / "restore-plan.json").read_text(encoding="utf-8"))
    assert plan2["status"] == "reconciled"
    assert any(s["status"] == "already_done_from_resume_marker" for s in plan2["steps"])


def test_headscale_delete_failure_keeps_quarantine(state_env, tmp_path):
    ctx = prepare_restored(state_env, tmp_path)
    target = ctx["target"]
    with FakeHeadscaleServer(nodes=[{"id": 1, "given_name": "a"}], expected_key=ctx["headscale_key"], delete_status=500) as hs:
        res = quarantine_reconcile(target_dir=target, admin_password=NEW_PASSWORD, headscale_url=hs.url)
        assert res["status"] == "incomplete" and res["exit_code"] == 4 and res["quarantined"] is True
        assert hs.requests == [("GET", "/api/v1/node"), ("DELETE", "/api/v1/node/1")]
    assert "Headscale node reconciliation failed" in res["reason"]
    marker = json.loads((target / ".ownmesh-restore.json").read_text(encoding="utf-8"))
    assert marker["quarantined"] is True and marker["steps"]["headscale_reconciled"] is False
    assert db_rows(target / "control-data" / "control.db", "SELECT quarantined FROM restore_state WHERE id=1") == [(1,)]
    # wrong API key is also a failure, not a silent deletion
    with FakeHeadscaleServer(nodes=[{"id": 1, "given_name": "a"}], expected_key="a-different-key") as hs:
        res2 = quarantine_reconcile(target_dir=target, admin_password="ignored-password-123", headscale_url=hs.url, headscale_api_key="wrong-key")
        assert res2["status"] == "incomplete"
        assert hs.requests == [("GET", "/api/v1/node")]


def test_quarantine_cli_end_to_end_and_failure_exit_code(state_env, tmp_path):
    ctx = prepare_restored(state_env, tmp_path, name="cli-ok")
    target = ctx["target"]
    env = {"NEW_ADMIN_PASSWORD": NEW_PASSWORD}
    with FakeHeadscaleServer(nodes=[{"id": 1, "given_name": "a"}, {"id": 2, "given_name": "b"}], expected_key=ctx["headscale_key"]) as hs:
        res = runner.invoke(
            app,
            ["restore", "--quarantine", "--target-dir", str(target), "--admin-password-env", "NEW_ADMIN_PASSWORD", "--headscale-url", hs.url, "--confirm-node", "2", "--json"],
            env=env,
        )
        assert res.exit_code == 0, res.output
        payload = json.loads(res.stdout)
        assert payload["status"] == "reconciled" and payload["quarantined"] is False
        assert hs.requests == [("GET", "/api/v1/node"), ("DELETE", "/api/v1/node/1"), ("GET", "/api/v1/node")]
    # missing marker -> exit 2
    res = runner.invoke(app, ["restore", "--quarantine", "--target-dir", str(tmp_path / "missing"), "--admin-password", NEW_PASSWORD])
    assert res.exit_code == 2 and "RES001" in res.output
    # unreachable Headscale -> exit 4, quarantine retained
    ctx2 = prepare_restored(state_env, tmp_path, name="cli-fail")
    target2 = ctx2["target"]
    res = runner.invoke(app, ["restore", "--quarantine", "--target-dir", str(target2), "--admin-password", NEW_PASSWORD, "--headscale-url", "http://127.0.0.1:1"])
    assert res.exit_code == 4, res.output
    assert json.loads((target2 / ".ownmesh-restore.json").read_text(encoding="utf-8"))["quarantined"] is True
    # no password and no TTY -> exit 2
    ctx3 = prepare_restored(state_env, tmp_path, name="cli-nopw")
    res = runner.invoke(app, ["restore", "--quarantine", "--target-dir", str(ctx3["target"])])
    assert res.exit_code == 2
    assert "admin password" in res.output


def test_composite_quarantine_reconciles_control_and_egress_markers(state_env, tmp_path):
    # Build a composite restore from a control archive (with DB) and an egress archive
    info = make_control_db(state_env.control_db, inventory_rev=7, master_epoch=1)
    old_kids = seed_old_signing_rows(state_env.control_db, state_env.secrets)
    make_headscale_db(state_env.headscale_db_dir / "state.sqlite")
    headscale_key = (state_env.secrets / "headscale.api_key").read_text(encoding="ascii").strip()
    backups = tmp_path / "comp-backups"
    shared = "e" * 32
    creport = backup_create(backup_dir=backups, backup_key_dir=state_env.backup_key_dir, state_root=state_env.state, node="control", skip_freeze=True, backup_id=shared, skip_headscale=True)
    egress_root = tmp_path / "egress-root"
    (egress_root / "egress-tls" / "hy2").mkdir(parents=True)
    (egress_root / "egress-tls" / "hy2" / "egress-tls.key").write_text("old-tls-key")
    (egress_root / "volumes" / "egress-state").mkdir(parents=True)
    (egress_root / "config").mkdir(parents=True)
    (egress_root / "secrets" / "egress").mkdir(parents=True)
    ereport = backup_create(backup_dir=backups, backup_key_dir=state_env.backup_key_dir, state_root=egress_root, node="egress", backup_id=shared)
    pub = next(state_env.backup_key_dir.glob("backup-signing-*.pub.json"))
    from meshctl.backup import backup_combine

    comp = backup_combine(manifests=[Path(creport["manifest"]), Path(ereport["manifest"])], out_dir=backups, backup_key_dir=state_env.backup_key_dir, public_key_file=pub)
    target = tmp_path / "comp-restored"
    backup_restore(manifest_path=Path(comp["manifest"]), key_file=state_env.backup_key_dir / "backup-encryption.key", target_dir=target, public_key_file=pub)
    with FakeHeadscaleServer(nodes=[], expected_key=headscale_key) as hs:
        res = quarantine_reconcile(target_dir=target, admin_password=NEW_PASSWORD, headscale_url=hs.url)
    assert res["status"] == "reconciled"
    root_marker = json.loads((target / ".ownmesh-restore.json").read_text(encoding="utf-8"))
    control_marker = json.loads((target / "nodes" / "control" / ".ownmesh-restore.json").read_text(encoding="utf-8"))
    egress_marker = json.loads((target / "nodes" / "egress" / ".ownmesh-restore.json").read_text(encoding="utf-8"))
    assert control_marker["quarantined"] is False
    assert egress_marker["quarantined"] is False
    assert egress_marker["steps"]["egress_tls_renewal_pending"] is True
    assert root_marker["quarantined"] is False and root_marker["reconciled_at"] is not None
    plan = json.loads((target / "restore-plan.json").read_text(encoding="utf-8"))
    assert plan["egress_node"]["quarantined"] is False and plan["egress_node"]["egress_tls_renewal_pending"] is True
    # rotated egress tokens propagated to the egress node root
    control_tok = (target / "nodes" / "control" / "secrets" / "egress" / "egress.service_token").read_text().strip()
    egress_tok = (target / "nodes" / "egress" / "secrets" / "egress" / "egress.service_token").read_text().strip()
    assert control_tok == egress_tok and len(control_tok) == 43
    assert (target / "nodes" / "egress" / "egress-tls" / "hy2" / "egress-tls.key").read_text() == "old-tls-key"
