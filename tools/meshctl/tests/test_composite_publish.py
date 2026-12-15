"""Atomic composite restore publication tests using temporary dirs and synthetic data."""

from __future__ import annotations

import hashlib
import json
import os
import threading
from pathlib import Path

import pytest

from conftest import make_control_db, make_headscale_db, seed_old_signing_rows
from meshctl import backup as backup_module
from meshctl.backup import backup_combine, backup_create, backup_restore, sign_manifest
from meshctl.restore_publish import (
    STAGE_PREFIX,
    RestoreStaging,
    publish_legacy_tree,
    publish_staged_tree,
    validate_restore_marker,
    validate_restore_target,
)
from meshctl.util import MeshctlError, json_dumps_pretty


def _prepare_control(state_env) -> None:
    make_control_db(state_env.control_db, inventory_rev=7, master_epoch=1)
    seed_old_signing_rows(state_env.control_db, state_env.secrets)
    make_headscale_db(state_env.headscale_db_dir / "state.sqlite")


def _pub(state_env) -> Path:
    return next(state_env.backup_key_dir.glob("backup-signing-*.pub.json"))


def _signing_key(state_env) -> Path:
    return next(state_env.backup_key_dir.glob("backup-signing-*.key"))


def _enc_key(state_env) -> Path:
    return state_env.backup_key_dir / "backup-encryption.key"


def _make_composite(state_env, tmp_path: Path, *, name: str = "composite") -> tuple[Path, dict, dict]:
    _prepare_control(state_env)
    backups = tmp_path / f"{name}-backups"
    shared = "a" * 32
    control = backup_create(
        backup_dir=backups,
        backup_key_dir=state_env.backup_key_dir,
        state_root=state_env.state,
        node="control",
        skip_freeze=True,
        backup_id=shared,
        skip_headscale=True,
    )
    egress_root = tmp_path / f"{name}-egress-root"
    (egress_root / "egress-tls" / "hy2").mkdir(parents=True)
    (egress_root / "egress-tls" / "hy2" / "egress-tls.key").write_text("SYNTHETIC HY2 KEY", encoding="utf-8")
    (egress_root / "volumes" / "egress-state").mkdir(parents=True)
    (egress_root / "volumes" / "egress-state" / "state.json").write_text('{"phase":"active"}', encoding="utf-8")
    (egress_root / "secrets" / "egress").mkdir(parents=True)
    (egress_root / "secrets" / "egress" / "egress.service_token").write_text("synthetic-egress-token\n", encoding="utf-8")
    egress = backup_create(
        backup_dir=backups,
        backup_key_dir=state_env.backup_key_dir,
        state_root=egress_root,
        node="egress",
        backup_id=shared,
    )
    combined = backup_combine(
        manifests=[Path(control["manifest"]), Path(egress["manifest"])],
        out_dir=backups,
        backup_key_dir=state_env.backup_key_dir,
        public_key_file=_pub(state_env),
    )
    return Path(combined["manifest"]), control, egress


def _stage_tree(target: Path, files: dict[str, str]):
    stage = RestoreStaging(target)
    stage.__enter__()
    assert stage.tree is not None
    for rel, content in files.items():
        path = stage.tree / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    return stage


def _stage_leftovers(directory: Path) -> list[Path]:
    return [p for p in directory.iterdir() if p.name.startswith(STAGE_PREFIX)]


def test_atomic_publish_missing_and_existing_empty_target_semantics(tmp_path):
    for index, windows in enumerate((False, True)):
        target = tmp_path / f"missing-{index}"
        stage = _stage_tree(target, {"payload.txt": f"missing-{index}"})
        try:
            stage.publish_atomic(windows=windows)
        finally:
            stage.__exit__(None, None, None)
        assert (target / "payload.txt").read_text(encoding="utf-8") == f"missing-{index}"
        assert not _stage_leftovers(tmp_path)

    target_win = tmp_path / "empty-windows"
    target_win.mkdir()
    stage = _stage_tree(target_win, {"payload.txt": "win"})
    try:
        stage.publish_atomic(windows=True)
    finally:
        stage.__exit__(None, None, None)
    assert (target_win / "payload.txt").read_text(encoding="utf-8") == "win"

    if os.name != "nt":
        target_posix = tmp_path / "empty-posix"
        target_posix.mkdir()
        stage = _stage_tree(target_posix, {"payload.txt": "posix"})
        try:
            stage.publish_atomic(windows=False)
        finally:
            stage.__exit__(None, None, None)
        assert (target_posix / "payload.txt").read_text(encoding="utf-8") == "posix"
    assert not _stage_leftovers(tmp_path)


def test_concurrent_atomic_publish_single_winner_and_no_stage_leftovers(tmp_path):
    target = tmp_path / "race-target"
    stages = [_stage_tree(target, {"payload.txt": value}) for value in ("A", "B")]
    barrier = threading.Barrier(len(stages))
    outcomes: list[str] = []
    lock = threading.Lock()

    def worker(stage: RestoreStaging) -> None:
        try:
            barrier.wait()
            stage.publish_atomic()
            with lock:
                outcomes.append("ok")
        except MeshctlError as exc:
            with lock:
                outcomes.append(exc.code)
        finally:
            stage.__exit__(None, None, None)

    threads = [threading.Thread(target=worker, args=(stage,)) for stage in stages]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert sorted(outcomes) == ["BAK076", "ok"]
    assert (target / "payload.txt").read_text(encoding="utf-8") in ("A", "B")
    assert not _stage_leftovers(tmp_path)


def test_staging_failure_preserves_target_parent_and_ignores_lookalikes(tmp_path):
    victim = tmp_path / "victim"
    victim.mkdir()
    (victim / "keep.txt").write_text("keep", encoding="utf-8")
    fake_stage = tmp_path / f"{STAGE_PREFIX}fake"
    fake_stage.mkdir()
    fake_link = tmp_path / f"{STAGE_PREFIX}link"
    can_link = True
    try:
        fake_link.symlink_to(victim, target_is_directory=True)
    except OSError:
        can_link = False

    target = tmp_path / "nested-parent" / "target"
    with pytest.raises(RuntimeError):
        with RestoreStaging(target) as stage:
            if os.name != "nt":
                assert stage.root is not None
                assert stage.root.stat().st_mode & 0o777 == 0o700
            assert stage.root is not None and stage.root.parent == target.parent
            (stage.tree / "partial.txt").write_text("partial", encoding="utf-8")
            raise RuntimeError("stop before completion")
    assert not target.exists()
    assert not (tmp_path / "nested-parent").exists()
    assert fake_stage.is_dir() and not any(fake_stage.iterdir())
    if can_link:
        assert fake_link.is_symlink() and (victim / "keep.txt").read_text(encoding="utf-8") == "keep"
    assert not [p for p in tmp_path.iterdir() if p.name.startswith(STAGE_PREFIX) and p not in (fake_stage, fake_link)]


def test_existing_path_protection_links_and_legacy_merge_scope(tmp_path):
    target = tmp_path / "nonempty"
    target.mkdir()
    user_file = target / "user.txt"
    user_file.write_text("user", encoding="utf-8")
    with pytest.raises(MeshctlError) as exc:
        validate_restore_target(target, allow_existing=False)
    assert exc.value.code == "BAK076"
    assert user_file.read_text(encoding="utf-8") == "user"
    assert validate_restore_target(target, allow_existing=True) == "nonempty"

    regular_target = tmp_path / "regular-target"
    regular_target.write_text("not a directory", encoding="utf-8")
    with pytest.raises(MeshctlError) as exc:
        validate_restore_target(regular_target)
    assert exc.value.code == "BAK076"
    assert regular_target.read_text(encoding="utf-8") == "not a directory"

    victim = tmp_path / "victim"
    victim.mkdir()
    (victim / "keep.txt").write_text("victim", encoding="utf-8")
    link_target = tmp_path / "target-link"
    try:
        link_target.symlink_to(victim, target_is_directory=True)
    except OSError:
        link_target = None
    if link_target is not None:
        with pytest.raises(MeshctlError) as exc:
            validate_restore_target(link_target, allow_existing=True)
        assert exc.value.code == "BAK076"
        assert link_target.is_symlink() and (victim / "keep.txt").read_text(encoding="utf-8") == "victim"

    legacy = tmp_path / "legacy"
    (legacy / "secrets").mkdir(parents=True)
    (legacy / "user.txt").write_text("preserve", encoding="utf-8")
    (legacy / "secrets" / "master.key").write_text("old", encoding="utf-8")
    stage = _stage_tree(legacy, {"secrets/master.key": "new", ".ownmesh-restore.json": '{"ok":true}'})
    try:
        published = publish_legacy_tree(stage.tree, legacy)
    finally:
        stage.__exit__(None, None, None)
    assert (legacy / "user.txt").read_text(encoding="utf-8") == "preserve"
    assert (legacy / "secrets" / "master.key").read_text(encoding="utf-8") == "new"
    assert published[-1] == ".ownmesh-restore.json"

    sidecar_target = tmp_path / "sidecars"
    (sidecar_target / "control-data").mkdir(parents=True)
    wal = sidecar_target / "control-data" / "control.db-wal"
    wal.write_text("wal", encoding="utf-8")
    stage = _stage_tree(sidecar_target, {"control-data/control.db": "db"})
    try:
        with pytest.raises(MeshctlError) as exc:
            publish_legacy_tree(stage.tree, sidecar_target)
        assert exc.value.code == "BAK076"
    finally:
        stage.__exit__(None, None, None)
    assert wal.read_text(encoding="utf-8") == "wal"
    assert not (sidecar_target / "control-data" / "control.db").exists()

    if link_target is not None:
        link_target.unlink()
        link_target.symlink_to(victim, target_is_directory=True)
        stage = _stage_tree(link_target, {"secrets/master.key": "x"})
        try:
            with pytest.raises(MeshctlError) as exc:
                publish_legacy_tree(stage.tree, link_target)
            assert exc.value.code == "BAK076"
        finally:
            stage.__exit__(None, None, None)
        assert (victim / "keep.txt").read_text(encoding="utf-8") == "victim"

    if link_target is not None:
        inner_link_target = tmp_path / "inner-link-target"
        inner_link_target.mkdir()
        (inner_link_target / "notes.txt").write_text("preserve", encoding="utf-8")
        (inner_link_target / "nodes").symlink_to(victim, target_is_directory=True)
        stage = _stage_tree(inner_link_target, {"nodes/control/payload.txt": "x"})
        try:
            with pytest.raises(MeshctlError) as exc:
                publish_legacy_tree(stage.tree, inner_link_target)
            assert exc.value.code == "BAK076"
        finally:
            stage.__exit__(None, None, None)
        assert (inner_link_target / "notes.txt").read_text(encoding="utf-8") == "preserve"
        assert (victim / "keep.txt").read_text(encoding="utf-8") == "victim"


def test_composite_second_node_failure_is_atomic_and_retryable(state_env, tmp_path, monkeypatch):
    manifest, _, _ = _make_composite(state_env, tmp_path)
    target = tmp_path / "composite-target"
    original_restore = backup_module.backup_restore

    def fail_egress(**kwargs):
        if kwargs.get("node") == "egress":
            raise MeshctlError("simulated second node failure", code="BAK999")
        return original_restore(**kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(backup_module, "backup_restore", fail_egress)
        with pytest.raises(MeshctlError) as exc:
            backup_restore(
                manifest_path=manifest,
                key_file=_enc_key(state_env),
                target_dir=target,
                public_key_file=_pub(state_env),
            )
        assert exc.value.code == "BAK999"
    assert not target.exists()
    assert not _stage_leftovers(tmp_path)

    res = backup_restore(
        manifest_path=manifest,
        key_file=_enc_key(state_env),
        target_dir=target,
        public_key_file=_pub(state_env),
    )
    assert res["ok"] is True and res["composite"] is True and res["quarantined"] is True
    assert res["target_dir"] == target.as_posix()
    assert res["marker"] == (target / ".ownmesh-restore.json").as_posix()
    for node in ("control", "egress"):
        final_sub = target / "nodes" / node
        assert res["nodes"][node]["target_dir"] == final_sub.as_posix()
        assert res["nodes"][node]["marker"] == (final_sub / ".ownmesh-restore.json").as_posix()
        assert Path(res["nodes"][node]["marker"]).is_file()
        assert STAGE_PREFIX not in res["nodes"][node]["target_dir"]
    root_marker = json.loads((target / ".ownmesh-restore.json").read_text(encoding="utf-8"))
    assert set(root_marker["nodes"]) == {"control", "egress"}
    for node in ("control", "egress"):
        assert root_marker["nodes"][node] == {
            "target": (target / "nodes" / node).as_posix(),
            "restore_id": res["nodes"][node]["restore_id"],
        }
    assert not _stage_leftovers(tmp_path)


def test_failure_before_publish_preserves_empty_target_and_retries(state_env, tmp_path, monkeypatch):
    manifest, _, _ = _make_composite(state_env, tmp_path)
    target = tmp_path / "empty-target"
    target.mkdir()
    # Exercise dry-run style failure after all nodes, DB quarantine and root marker validation.
    import meshctl.restore_publish as publish_module

    original_publish = publish_module.publish_staged_tree

    def fail_final(*args, **kwargs):
        if Path(args[1]) == target:
            raise MeshctlError("simulated pre-publish failure", code="BAK998")
        return original_publish(*args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(publish_module, "publish_staged_tree", fail_final)
        with pytest.raises(MeshctlError) as exc:
            backup_restore(
                manifest_path=manifest,
                key_file=_enc_key(state_env),
                target_dir=target,
                public_key_file=_pub(state_env),
            )
        assert exc.value.code == "BAK998"
    assert target.is_dir() and list(target.iterdir()) == []
    assert not _stage_leftovers(tmp_path)

    res = backup_restore(
        manifest_path=manifest,
        key_file=_enc_key(state_env),
        target_dir=target,
        public_key_file=_pub(state_env),
    )
    assert res["ok"] is True
    assert (target / "nodes" / "control" / ".ownmesh-restore.json").is_file()
    assert (target / "nodes" / "egress" / ".ownmesh-restore.json").is_file()
    assert not _stage_leftovers(tmp_path)


def test_composite_existing_path_protection_and_allow_existing(state_env, tmp_path):
    manifest, _, _ = _make_composite(state_env, tmp_path)
    kwargs = dict(manifest_path=manifest, key_file=_enc_key(state_env), public_key_file=_pub(state_env))

    protected = tmp_path / "protected"
    protected.mkdir()
    user_file = protected / "notes.txt"
    user_file.write_text("do not touch", encoding="utf-8")
    with pytest.raises(MeshctlError) as exc:
        backup_restore(target_dir=protected, **kwargs)
    assert exc.value.code == "BAK076"
    assert user_file.read_text(encoding="utf-8") == "do not touch"
    assert not (protected / "nodes").exists()
    assert not _stage_leftovers(tmp_path)

    victim = tmp_path / "victim"
    victim.mkdir()
    (victim / "keep.txt").write_text("victim data", encoding="utf-8")
    link_target = tmp_path / "spoofed-target"
    try:
        link_target.symlink_to(victim, target_is_directory=True)
    except OSError:
        link_target = None
    if link_target is not None:
        with pytest.raises(MeshctlError) as exc:
            backup_restore(target_dir=link_target, **kwargs)
        assert exc.value.code == "BAK076"
        assert link_target.is_symlink()
        assert (victim / "keep.txt").read_text(encoding="utf-8") == "victim data"
        assert not (victim / "nodes").exists()

    legacy = tmp_path / "legacy-drill"
    (legacy / "nodes" / "control" / "secrets").mkdir(parents=True)
    (legacy / "user.txt").write_text("keep", encoding="utf-8")
    old_key = legacy / "nodes" / "control" / "secrets" / "master.key"
    old_key.write_text("old", encoding="utf-8")
    res = backup_restore(target_dir=legacy, allow_existing=True, **kwargs)
    assert res["ok"] is True and res["composite"] is True
    assert (legacy / "user.txt").read_text(encoding="utf-8") == "keep"
    assert old_key.read_text(encoding="utf-8") != "old"
    marker = json.loads((legacy / ".ownmesh-restore.json").read_text(encoding="utf-8"))
    assert marker["kind"] == "restore-quarantine-composite"
    assert marker["nodes"]["control"]["target"] == (legacy / "nodes" / "control").as_posix()
    assert (legacy / "nodes" / "egress" / ".ownmesh-restore.json").is_file()
    assert not _stage_leftovers(tmp_path)

    sidecar = tmp_path / "sidecar-drill"
    (sidecar / "nodes" / "control" / "control-data").mkdir(parents=True)
    wal = sidecar / "nodes" / "control" / "control-data" / "control.db-wal"
    wal.write_text("live wal", encoding="utf-8")
    with pytest.raises(MeshctlError) as exc:
        backup_restore(target_dir=sidecar, allow_existing=True, **kwargs)
    assert exc.value.code == "BAK076"
    assert wal.read_text(encoding="utf-8") == "live wal"
    assert not (sidecar / "nodes" / "control" / "secrets").exists()
    assert not _stage_leftovers(tmp_path)


def test_composite_impersonation_marker_and_node_identity_mismatch(state_env, tmp_path, monkeypatch):
    manifest, _, egress = _make_composite(state_env, tmp_path)
    target = tmp_path / "identity-target"
    kwargs = dict(manifest_path=manifest, key_file=_enc_key(state_env), target_dir=target, public_key_file=_pub(state_env))

    # Node role impersonation in a re-signed composite manifest fails before publishing.
    doc = json.loads(manifest.read_text(encoding="utf-8"))
    egress_manifest = Path(egress["manifest"])
    doc["nodes"]["control"] = dict(doc["nodes"]["egress"])
    doc["nodes"]["control"]["manifest_sha256"] = hashlib.sha256(egress_manifest.read_bytes()).hexdigest()
    spoof = manifest.parent / "spoof.composite.manifest.json"
    spoof.write_text(json_dumps_pretty(doc), encoding="utf-8")
    spoof.with_name(spoof.name + ".sig").write_text(json_dumps_pretty(sign_manifest(doc, _signing_key(state_env))), encoding="utf-8")
    with pytest.raises(MeshctlError) as exc:
        backup_restore(
            manifest_path=spoof,
            key_file=_enc_key(state_env),
            target_dir=target,
            public_key_file=_pub(state_env),
        )
    assert exc.value.code == "BAK072"
    assert not target.exists() and not _stage_leftovers(tmp_path)

    # Marks must carry the expected kind/backup/node/restore_id and final node paths.
    marker = tmp_path / "marker.json"
    valid = {"kind": "restore-quarantine-composite", "quarantined": True, "backup_id": "a" * 32,
             "restore_id": "r" * 16, "nodes": {"control": {"target": "/x/nodes/control", "restore_id": "c" * 16}}}
    marker.write_text(json_dumps_pretty(valid), encoding="utf-8")
    validate_restore_marker(marker, kind="restore-quarantine-composite", backup_id="a" * 32,
                            restore_id="r" * 16, nodes=valid["nodes"])
    for mutate in (
        lambda d: d.update(kind="restore-quarantine"),
        lambda d: d.update(backup_id="b" * 32),
        lambda d: d.update(restore_id="wrong"),
        lambda d: d["nodes"]["control"].update(target="/other"),
        lambda d: d.update(quarantined=False),
    ):
        bad = json.loads(json.dumps(valid))
        mutate(bad)
        marker.write_text(json_dumps_pretty(bad), encoding="utf-8")
        with pytest.raises(MeshctlError) as exc:
            validate_restore_marker(marker, kind="restore-quarantine-composite", backup_id="a" * 32,
                                    restore_id="r" * 16, nodes=valid["nodes"])
        assert exc.value.code == "BAK078"

    # A nested node result claiming another backup_id is rejected without publishing.
    original_restore = backup_module.backup_restore

    def wrong_identity(**kw):
        res = original_restore(**kw)
        if kw.get("node") == "egress":
            res = dict(res, backup_id="f" * 32)
        return res

    with monkeypatch.context() as patch:
        patch.setattr(backup_module, "backup_restore", wrong_identity)
        with pytest.raises(MeshctlError) as exc:
            backup_restore(**kwargs)
        assert exc.value.code == "BAK078"
    assert not target.exists() and not _stage_leftovers(tmp_path)

    res = backup_restore(**kwargs)
    assert res["ok"] is True and (target / ".ownmesh-restore.json").is_file()
