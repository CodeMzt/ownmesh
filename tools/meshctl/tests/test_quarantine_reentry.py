"""Crash-reentry and marker-binding tests for quarantine reconciliation."""

from __future__ import annotations

import json
import sqlite3
from contextlib import closing
from pathlib import Path

import pytest

from conftest import NEW_PASSWORD, FakeHeadscaleServer, make_control_db, make_headscale_db, seed_old_signing_rows
from meshctl.backup import backup_combine, backup_create, backup_restore
from meshctl.keys import load_manifest
from meshctl.quarantine import quarantine_reconcile
import meshctl.quarantine as quarantine
from meshctl.util import MeshctlError


class InjectedCrash(RuntimeError):
    pass


def _db_rows(db_path: Path, sql: str, params=()):
    with closing(sqlite3.connect(str(db_path))) as conn:
        return conn.execute(sql, params).fetchall()


def _prepare_single(state_env, tmp_path: Path, name: str = "restored") -> dict:
    make_control_db(state_env.control_db, inventory_rev=7, master_epoch=1)
    seed_old_signing_rows(state_env.control_db, state_env.secrets)
    make_headscale_db(state_env.headscale_db_dir / "state.sqlite")
    backups = tmp_path / f"{name}-backups"
    report = backup_create(
        backup_dir=backups,
        backup_key_dir=state_env.backup_key_dir,
        state_root=state_env.state,
        skip_freeze=True,
        backup_id="b" * 32,
        skip_headscale=True,
    )
    pub = next(state_env.backup_key_dir.glob("backup-signing-*.pub.json"))
    target = tmp_path / name
    backup_restore(
        manifest_path=Path(report["manifest"]),
        key_file=state_env.backup_key_dir / "backup-encryption.key",
        target_dir=target,
        public_key_file=pub,
    )
    return {
        "target": target,
        "headscale_key": (state_env.secrets / "headscale.api_key").read_text(encoding="ascii").strip(),
    }


def _active_kids(target: Path) -> set[str]:
    return {e["kid"] for e in load_manifest(target / "secrets")["keys"] if e["status"] == "active"}


def _build_composite_backup(state_env, tmp_path: Path) -> tuple[Path, str]:
    make_control_db(state_env.control_db, inventory_rev=7, master_epoch=1)
    seed_old_signing_rows(state_env.control_db, state_env.secrets)
    make_headscale_db(state_env.headscale_db_dir / "state.sqlite")
    headscale_key = (state_env.secrets / "headscale.api_key").read_text(encoding="ascii").strip()
    backups = tmp_path / "comp-backups"
    shared = "e" * 32
    creport = backup_create(
        backup_dir=backups,
        backup_key_dir=state_env.backup_key_dir,
        state_root=state_env.state,
        node="control",
        skip_freeze=True,
        backup_id=shared,
        skip_headscale=True,
    )
    egress_root = tmp_path / "egress-root"
    (egress_root / "egress-tls" / "hy2").mkdir(parents=True)
    (egress_root / "egress-tls" / "hy2" / "egress-tls.key").write_text("old-tls-key", encoding="utf-8")
    (egress_root / "volumes" / "egress-state").mkdir(parents=True)
    (egress_root / "config").mkdir(parents=True)
    (egress_root / "secrets" / "egress").mkdir(parents=True)
    ereport = backup_create(
        backup_dir=backups,
        backup_key_dir=state_env.backup_key_dir,
        state_root=egress_root,
        node="egress",
        backup_id=shared,
    )
    pub = next(state_env.backup_key_dir.glob("backup-signing-*.pub.json"))
    combined = backup_combine(
        manifests=[Path(creport["manifest"]), Path(ereport["manifest"])],
        out_dir=backups,
        backup_key_dir=state_env.backup_key_dir,
        public_key_file=pub,
    )
    return Path(combined["manifest"]), headscale_key


def _restore_composite(state_env, tmp_path: Path, manifest: Path, name: str) -> Path:
    pub = next(state_env.backup_key_dir.glob("backup-signing-*.pub.json"))
    target = tmp_path / name
    backup_restore(
        manifest_path=manifest,
        key_file=state_env.backup_key_dir / "backup-encryption.key",
        target_dir=target,
        public_key_file=pub,
    )
    return target


def _marker(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def test_db_commit_before_marker_reopens_without_double_epoch(state_env, tmp_path, monkeypatch):
    ctx = _prepare_single(state_env, tmp_path)
    target = ctx["target"]
    db_path = target / "control-data" / "control.db"
    marker_path = target / ".ownmesh-restore.json"
    real_write = quarantine.atomic_write_text
    crashed = {"value": False}

    def crash_after_db_marker_write(path, text, **kwargs):
        if Path(path) == marker_path and not crashed["value"]:
            try:
                doc = json.loads(text)
            except ValueError:
                doc = {}
            steps = doc.get("steps", {})
            if steps.get("keys_rotated") is True and steps.get("db_reconciled") is True and steps.get("headscale_reconciled") is False:
                crashed["value"] = True
                raise InjectedCrash("crash between DB commit and marker write")
        return real_write(path, text, **kwargs)

    monkeypatch.setattr(quarantine, "atomic_write_text", crash_after_db_marker_write)
    with pytest.raises(InjectedCrash):
        quarantine_reconcile(target_dir=target, admin_password=NEW_PASSWORD, headscale_api_key=ctx["headscale_key"])
    assert crashed["value"]
    assert _db_rows(db_path, "SELECT value FROM settings WHERE key='master_key_epoch'") == [("2",)]
    assert _db_rows(db_path, "SELECT quarantined FROM restore_state WHERE id=1") == [(1,)]
    journal = json.loads(_db_rows(db_path, "SELECT reconciliation_json FROM restore_state WHERE id=1")[0][0])
    assert journal["phase"] == "db_reconciled" and journal["restore_id"] == _marker(marker_path)["restore_id"]
    marker = _marker(marker_path)
    assert marker["quarantined"] is True and marker["steps"]["keys_rotated"] is True
    assert marker["steps"]["db_reconciled"] is False
    kids = _active_kids(target)
    master = (target / "secrets" / "master.key").read_text(encoding="ascii").strip()

    monkeypatch.setattr(quarantine, "atomic_write_text", real_write)
    with FakeHeadscaleServer(nodes=[], expected_key=ctx["headscale_key"]) as hs:
        result = quarantine_reconcile(target_dir=target, admin_password="ignored-password-123", headscale_url=hs.url)
        assert hs.requests
    assert result["status"] == "reconciled" and result["quarantined"] is False
    assert _db_rows(db_path, "SELECT value FROM settings WHERE key='master_key_epoch'") == [("2",)]
    assert _db_rows(db_path, "SELECT quarantined FROM restore_state WHERE id=1") == [(0,)]
    assert _active_kids(target) == kids
    assert (target / "secrets" / "master.key").read_text(encoding="ascii").strip() == master
    final_marker = _marker(marker_path)
    assert final_marker["quarantined"] is False
    assert final_marker["steps"] == {"keys_rotated": True, "db_reconciled": True, "headscale_reconciled": True}


def test_completed_rotation_before_marker_write_is_not_repeated(state_env, tmp_path, monkeypatch):
    ctx = _prepare_single(state_env, tmp_path)
    target = ctx["target"]
    db_path = target / "control-data" / "control.db"
    marker_path = target / ".ownmesh-restore.json"
    real_rotate = quarantine._rotate_offline_keys

    def crash_after_rotate(*args, **kwargs):
        report = real_rotate(*args, **kwargs)
        raise InjectedCrash("crash before rotated_keys marker write")

    monkeypatch.setattr(quarantine, "_rotate_offline_keys", crash_after_rotate)
    with pytest.raises(InjectedCrash):
        quarantine_reconcile(target_dir=target, admin_password=NEW_PASSWORD)
    marker = _marker(marker_path)
    assert marker["quarantined"] is True and marker["steps"]["keys_rotated"] is False
    journal = marker["rotation_journal"]
    assert journal["restore_id"] == marker["restore_id"]
    marker_text = marker_path.read_text(encoding="utf-8")
    for secret_path in (
        target / "secrets" / "master.key",
        target / "secrets" / "ops.token",
        target / "secrets" / "control" / "egress.service_token",
        target / "secrets" / "control" / "egress.metrics_token",
        target / "auth-secrets" / "admin.verifier",
        target / "auth-secrets" / "admin.totp",
    ):
        assert secret_path.read_text(encoding="ascii").strip() not in marker_text
    kids = _active_kids(target)
    master = (target / "secrets" / "master.key").read_text(encoding="ascii").strip()
    assert _db_rows(db_path, "SELECT value FROM settings WHERE key='master_key_epoch'") == [("1",)]

    rotate_calls = {"count": 0}

    def counting_rotate(*args, **kwargs):
        rotate_calls["count"] += 1
        return real_rotate(*args, **kwargs)

    monkeypatch.setattr(quarantine, "_rotate_offline_keys", counting_rotate)
    with FakeHeadscaleServer(nodes=[], expected_key=ctx["headscale_key"]) as hs:
        result = quarantine_reconcile(target_dir=target, admin_password=NEW_PASSWORD, headscale_url=hs.url)
    assert result["status"] == "reconciled"
    assert rotate_calls["count"] == 0
    assert _active_kids(target) == kids
    assert (target / "secrets" / "master.key").read_text(encoding="ascii").strip() == master
    assert _db_rows(db_path, "SELECT value FROM settings WHERE key='master_key_epoch'") == [("2",)]
    final_marker = _marker(marker_path)
    assert final_marker["quarantined"] is False and "rotation_journal" not in final_marker
    assert _marker(marker_path)["steps"]["keys_rotated"] is True


def test_failed_finalization_rolls_back_db_and_retry_completes_consistently(state_env, tmp_path, monkeypatch):
    manifest, headscale_key = _build_composite_backup(state_env, tmp_path)
    target = _restore_composite(state_env, tmp_path, manifest, "comp-crash")
    db_path = target / "nodes" / "control" / "control-data" / "control.db"
    control_marker = target / "nodes" / "control" / ".ownmesh-restore.json"
    egress_marker = target / "nodes" / "egress" / ".ownmesh-restore.json"
    root_marker = target / ".ownmesh-restore.json"
    real_write = quarantine.atomic_write_text
    crashed = {"value": False}

    def crash_on_egress_release(path, text, **kwargs):
        if Path(path) == egress_marker and not crashed["value"]:
            try:
                doc = json.loads(text)
            except ValueError:
                doc = {}
            if doc.get("quarantined") is False:
                crashed["value"] = True
                raise InjectedCrash("crash before DB commit / root marker")
        return real_write(path, text, **kwargs)

    monkeypatch.setattr(quarantine, "atomic_write_text", crash_on_egress_release)
    with FakeHeadscaleServer(nodes=[], expected_key=headscale_key) as hs:
        with pytest.raises(InjectedCrash):
            quarantine_reconcile(target_dir=target, admin_password=NEW_PASSWORD, headscale_url=hs.url)
    assert crashed["value"]
    assert _db_rows(db_path, "SELECT quarantined FROM restore_state WHERE id=1") == [(1,)]
    for path in (control_marker, egress_marker, root_marker):
        assert _marker(path)["quarantined"] is True
    master_before = (target / "nodes" / "control" / "secrets" / "master.key").read_text(encoding="ascii").strip()
    assert _db_rows(db_path, "SELECT value FROM settings WHERE key='master_key_epoch'") == [("2",)]

    monkeypatch.setattr(quarantine, "atomic_write_text", real_write)
    # Headscale was already committed before the finalization crash; no service call is needed.
    result = quarantine_reconcile(target_dir=target, admin_password=None, headscale_url="http://127.0.0.1:1")
    assert result["status"] == "reconciled" and result["quarantined"] is False
    assert _db_rows(db_path, "SELECT quarantined FROM restore_state WHERE id=1") == [(0,)]
    assert (target / "nodes" / "control" / "secrets" / "master.key").read_text(encoding="ascii").strip() == master_before
    assert _db_rows(db_path, "SELECT value FROM settings WHERE key='master_key_epoch'") == [("2",)]
    assert _marker(control_marker)["quarantined"] is False
    assert _marker(egress_marker)["quarantined"] is False
    assert _marker(egress_marker)["steps"]["egress_tls_renewal_pending"] is True
    assert _marker(root_marker)["quarantined"] is False
    plan = json.loads((target / "restore-plan.json").read_text(encoding="utf-8"))
    assert plan["status"] == "reconciled" and plan["egress_node"]["quarantined"] is False
    assert _marker(control_marker)["reconciled_at"] == _marker(egress_marker)["reconciled_at"] == _marker(root_marker)["reconciled_at"]
    again = quarantine_reconcile(target_dir=target, admin_password=None, headscale_url="http://127.0.0.1:1")
    assert again["status"] == "already_reconciled"
    assert _db_rows(db_path, "SELECT value FROM settings WHERE key='master_key_epoch'") == [("2",)]


@pytest.mark.parametrize("mutation", ["missing", "wrong_kind", "wrong_restore_id", "wrong_backup_id", "wrong_node"])
def test_composite_missing_or_misbound_egress_marker_keeps_quarantine(state_env, tmp_path, mutation):
    manifest, _ = _build_composite_backup(state_env, tmp_path)
    target = _restore_composite(state_env, tmp_path, manifest, f"comp-{mutation}")
    egress_marker = target / "nodes" / "egress" / ".ownmesh-restore.json"
    marker = _marker(egress_marker)
    if mutation == "missing":
        egress_marker.unlink()
    elif mutation == "wrong_kind":
        marker["kind"] = "restore-quarantine-composite"
        egress_marker.write_text(json.dumps(marker), encoding="utf-8")
    elif mutation == "wrong_restore_id":
        marker["restore_id"] = "not-egress-restore"
        egress_marker.write_text(json.dumps(marker), encoding="utf-8")
    elif mutation == "wrong_backup_id":
        marker["backup_id"] = "wrong" * 8
        egress_marker.write_text(json.dumps(marker), encoding="utf-8")
    else:
        marker["node"] = "control"
        egress_marker.write_text(json.dumps(marker), encoding="utf-8")
    control_marker = target / "nodes" / "control" / ".ownmesh-restore.json"
    root_marker = target / ".ownmesh-restore.json"
    db_path = target / "nodes" / "control" / "control-data" / "control.db"
    master_before = (target / "nodes" / "control" / "secrets" / "master.key").read_text(encoding="ascii").strip()
    with pytest.raises(MeshctlError) as exc:
        quarantine_reconcile(target_dir=target, admin_password=NEW_PASSWORD)
    assert exc.value.code == "RES002"
    assert _db_rows(db_path, "SELECT quarantined FROM restore_state WHERE id=1") == [(1,)]
    assert _db_rows(db_path, "SELECT value FROM settings WHERE key='master_key_epoch'") == [("1",)]
    assert _marker(control_marker)["quarantined"] is True and _marker(root_marker)["quarantined"] is True
    assert (target / "nodes" / "control" / "secrets" / "master.key").read_text(encoding="ascii").strip() == master_before
    assert not (target / "nodes" / "control" / "quarantine" / "retired-secrets").exists()


def test_db_already_lifted_with_stale_markers_recovers_files_without_repeating_steps(state_env, tmp_path):
    ctx = _prepare_single(state_env, tmp_path, name="db-first")
    target = ctx["target"]
    db_path = target / "control-data" / "control.db"
    marker_path = target / ".ownmesh-restore.json"
    plan_path = target / "restore-plan.json"
    with FakeHeadscaleServer(nodes=[], expected_key=ctx["headscale_key"]) as hs:
        assert quarantine_reconcile(target_dir=target, admin_password=NEW_PASSWORD, headscale_url=hs.url)["status"] == "reconciled"
    kids = _active_kids(target)
    master = (target / "secrets" / "master.key").read_text(encoding="ascii").strip()
    marker = _marker(marker_path)
    marker["quarantined"] = True
    marker["reconciled_at"] = None
    marker_path.write_text(json.dumps(marker), encoding="utf-8")
    plan_path.unlink()
    result = quarantine_reconcile(target_dir=target, admin_password=None, headscale_url="http://127.0.0.1:1")
    assert result["status"] == "reconciled" and result["quarantined"] is False
    assert _db_rows(db_path, "SELECT quarantined FROM restore_state WHERE id=1") == [(0,)]
    assert _db_rows(db_path, "SELECT value FROM settings WHERE key='master_key_epoch'") == [("2",)]
    assert _active_kids(target) == kids
    assert (target / "secrets" / "master.key").read_text(encoding="ascii").strip() == master
    assert _marker(marker_path)["quarantined"] is False
    assert json.loads(plan_path.read_text(encoding="utf-8"))["status"] == "reconciled"


def test_marker_false_with_db_still_quarantined_does_not_early_return(state_env, tmp_path):
    ctx = _prepare_single(state_env, tmp_path, name="marker-first")
    target = ctx["target"]
    db_path = target / "control-data" / "control.db"
    marker_path = target / ".ownmesh-restore.json"
    with FakeHeadscaleServer(nodes=[], expected_key=ctx["headscale_key"]) as hs:
        assert quarantine_reconcile(target_dir=target, admin_password=NEW_PASSWORD, headscale_url=hs.url)["status"] == "reconciled"
    kids = _active_kids(target)
    master = (target / "secrets" / "master.key").read_text(encoding="ascii").strip()
    # Simulate a crash after final marker writes but before the DB transaction committed.
    with closing(sqlite3.connect(str(db_path))) as conn:
        conn.execute("UPDATE restore_state SET quarantined=1 WHERE id=1")
        conn.commit()
    marker = _marker(marker_path)
    marker["quarantined"] = False
    marker_path.write_text(json.dumps(marker), encoding="utf-8")
    result = quarantine_reconcile(target_dir=target, admin_password=None, headscale_url="http://127.0.0.1:1")
    assert result["status"] == "reconciled"
    assert _db_rows(db_path, "SELECT quarantined FROM restore_state WHERE id=1") == [(0,)]
    assert _db_rows(db_path, "SELECT value FROM settings WHERE key='master_key_epoch'") == [("2",)]
    assert _active_kids(target) == kids
    assert (target / "secrets" / "master.key").read_text(encoding="ascii").strip() == master
    assert _marker(marker_path)["quarantined"] is False
