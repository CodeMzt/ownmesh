"""Restore permission-matrix, drill-merge safety, and link-containment regressions."""

from __future__ import annotations

import errno
import json
import os
import socket
import stat
import tempfile
from pathlib import Path

import httpx
import pytest

from conftest import NEW_PASSWORD, make_control_db, make_headscale_db, seed_old_signing_rows
from meshctl.backup import backup_combine, backup_create, backup_restore
from meshctl.quarantine import quarantine_reconcile
from meshctl import restore_publish
from meshctl import render as render_mod
from meshctl.restore_publish import (
    LEGACY_JOURNAL_NAME,
    STAGE_PREFIX,
    RestoreStaging,
    restore_permission_environment,
    validate_restore_target,
    validate_restore_tree_links,
)
from meshctl.util import MeshctlError

MODE = lambda path: stat.S_IMODE(path.stat().st_mode)  # noqa: E731
OWNER = lambda path: (path.stat().st_uid, path.stat().st_gid)  # noqa: E731


def _pub(state_env):
    return next(state_env.backup_key_dir.glob("backup-signing-*.pub.json"))


def _key(state_env):
    return state_env.backup_key_dir / "backup-encryption.key"


def _single_manifest(state_env, tmp_path, *, backup_id="c" * 32):
    make_control_db(state_env.control_db, inventory_rev=7, master_epoch=1)
    seed_old_signing_rows(state_env.control_db, state_env.secrets)
    make_headscale_db(state_env.headscale_db_dir / "state.sqlite")
    # Include a non-empty egress-state tree in the synthetic fixture.
    egress_state = state_env.state / "volumes" / "egress-state"
    egress_state.mkdir(parents=True, exist_ok=True)
    (egress_state / "state.json").write_text('{"phase":"active"}', encoding="utf-8")
    report = backup_create(
        backup_dir=tmp_path / "backups",
        backup_key_dir=state_env.backup_key_dir,
        state_root=state_env.state,
        skip_freeze=True,
        backup_id=backup_id,
        skip_headscale=False,
    )
    return Path(report["manifest"])


def _restore(state_env, manifest: Path, target: Path, *, allow_existing: bool = False):
    return backup_restore(
        manifest_path=manifest,
        key_file=_key(state_env),
        public_key_file=_pub(state_env),
        target_dir=target,
        allow_existing=allow_existing,
    )


def _mock_headscale():
    seen: list[tuple[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append((request.method, request.url.path))
        if request.method == "GET" and request.url.path == "/api/v1/node":
            return httpx.Response(200, json={"nodes": []})
        return httpx.Response(500, json={"code": "unexpected"})

    return httpx.MockTransport(handler), seen


def _reconcile(target: Path):
    transport, seen = _mock_headscale()
    result = quarantine_reconcile(
        target_dir=target,
        admin_password=NEW_PASSWORD,
        headscale_url="http://127.0.0.1:8080",
        headscale_api_key="synthetic-headscale-key",
        transports=transport,
    )
    return result, seen


def _snapshot(paths: list[Path]):
    snap = {}
    for path in paths:
        info = path.lstat()
        snap[path] = (path.read_bytes(), stat.S_IMODE(info.st_mode), info.st_uid, info.st_gid)
    return snap


def _stage_leftovers(directory: Path) -> list[Path]:
    return [
        p
        for p in directory.iterdir()
        if p.name.startswith(STAGE_PREFIX) or p.name.startswith(".ownmesh-restore-rollback-")
    ]


def _permission_bits(info: os.stat_result, uid: int, gids: set[int]) -> int:
    mode = stat.S_IMODE(info.st_mode)
    if uid == info.st_uid:
        return (mode >> 6) & 7
    if info.st_gid in gids:
        return (mode >> 3) & 7
    return mode & 7


def _can_read(path: Path, uid: int, gids: set[int]) -> bool:
    info = path.stat()
    if uid == 0:
        return True
    return bool(_permission_bits(info, uid, gids) & 0o4)


def _can_traverse(path: Path, uid: int, gids: set[int]) -> bool:
    info = path.stat()
    if uid == 0:
        return True
    return bool(_permission_bits(info, uid, gids) & 0o1)


def _can_read_in_mount(target: Path, mount_rel: str, rel_inside: str, uid: int, gids: set[int]) -> bool:
    """Check access from a container bind-mount root, not from host state-root ancestors."""
    current = target / mount_rel
    if not _can_traverse(current, uid, gids):
        return False
    parts = Path(rel_inside).parts
    for part in parts[:-1]:
        current = current / part
        if not _can_traverse(current, uid, gids):
            return False
    return _can_read(current / parts[-1], uid, gids)


def test_restore_enforces_permission_matrix_and_explicit_trial_limitations(state_env, tmp_path):
    manifest = _single_manifest(state_env, tmp_path)
    # Simulate an existing backup whose source permissions are already overly broad.
    if os.name != "nt":
        os.chmod(state_env.secrets, 0o755)
        os.chmod(state_env.secrets / "master.key", 0o644)
        os.chmod(state_env.state / "egress-tls" / "hy2" / "key.pem", 0o644)
        os.chmod(state_env.state / "config" / "control.toml", 0o666)
    target = tmp_path / "restored"
    res = _restore(state_env, manifest, target)
    assert res["ok"] is True and res["quarantined"] is True
    env = restore_permission_environment()
    if os.name == "nt":
        assert res["permission_matrix"] == {"modes_enforced": False, "ownership_enforced": False}
        assert res["permission_limitations"] and "non-POSIX" in res["permission_limitations"][0]
        marker = json.loads((target / ".ownmesh-restore.json").read_text(encoding="utf-8"))
        assert marker["permission_limitations"] == res["permission_limitations"]
        return
    assert res["permission_matrix"]["modes_enforced"] is True
    if os.geteuid() != 0:
        assert res["permission_matrix"]["ownership_enforced"] is False
        assert res["permission_limitations"] and "non-root" in res["permission_limitations"][0]
    else:
        assert res["permission_matrix"]["ownership_enforced"] is True
        assert res["permission_limitations"] == []

    # Directory/file mode matrix.
    for rel, expected in {
        ".": 0o700,
        "metadata.json": 0o600,
        ".ownmesh-restore.json": 0o600,
        "secrets": 0o700,
        "secrets/signing": 0o700,
        "secrets/master.key": 0o400,
        "secrets/ops.token": 0o400,
        "secrets/keys-manifest.json": 0o600,
        "secrets/headscale.api_key": 0o400,
        "secrets/control": 0o700,
        "secrets/control/egress.service_token": 0o400,
        "secrets/control/egress.metrics_token": 0o400,
        "secrets/egress": 0o700,
        "secrets/egress/egress.service_token": 0o400,
        "secrets/caddy": 0o700,
        "secrets/caddy/acme-dns.env": 0o400,
        "secrets/overlay": 0o700,
        "secrets/overlay/control_url": 0o400,
        "secrets/rotation-plans": 0o700,
        "auth-secrets": 0o700,
        "auth-secrets/admin.verifier": 0o400,
        "auth-secrets/admin.totp": 0o400,
        "control-data": 0o700,
        "control-data/control.db": 0o600,
        "headscale": 0o700,
        "headscale/state.sqlite": 0o600,
        "egress-state": 0o700,
        "egress-state/state.json": 0o600,
        "config": 0o750,
        "config/control.toml": 0o640,
        "config/.env": 0o640,
        "config/caddy": 0o750,
        "config/caddy/caddy.json": 0o640,
        "config/headscale": 0o750,
        "config/headscale/config.yaml": 0o640,
        "config/egress": 0o750,
        "config/egress/egress-proxy.toml": 0o640,
        "config/egress/egress-ctl.toml": 0o640,
        "egress-tls": 0o750,
        "egress-tls/hy2": 0o750,
        "egress-tls/hy2/key.pem": 0o440,
        "egress-tls/hy2/cert.pem": 0o644,
        "egress-tls/metrics": 0o700,
        "egress-tls/metrics/key.pem": 0o400,
        "egress-tls/metrics/cert.pem": 0o644,
        "egress-tls/pins.json": 0o600,
    }.items():
        assert MODE(target / rel) == expected, rel
    for kf in (target / "secrets" / "signing").glob("*.key"):
        assert MODE(kf) == 0o400
    for plan in (target / "secrets" / "rotation-plans").glob("*.json"):
        assert MODE(plan) == 0o600

    env_lines = (target / "config" / ".env").read_text(encoding="utf-8").splitlines()
    http_gid = int(next(line.split("=", 1)[1] for line in env_lines if line.startswith("MESH_HTTP_GID=")))
    egress_gid = int(next(line.split("=", 1)[1] for line in env_lines if line.startswith("MESH_EGRESS_GID=")))
    specs = render_mod._render_permission_specs(http_gid, egress_gid)
    for rel, (mode, gid, is_dir) in specs.items():
        path = target / "config" / rel if rel else target / "config"
        if not path.exists():
            continue
        assert stat.S_ISDIR(path.stat().st_mode) == is_dir, rel
        assert MODE(path) == mode, rel
        if os.geteuid() == 0:
            assert OWNER(path) == (0, gid), rel
    if os.geteuid() != 0:
        # Non-root restore cannot chown. It is drill-only: verify the mode matrix,
        # the explicit limitation, and that secrets have no group/world bits even
        # when the test account UID happens to equal a service UID.
        limitation = res["permission_limitations"][0]
        assert "drill-only" in limitation and "cannot chown without root" in limitation
        for rel in (
            "secrets",
            "secrets/signing",
            "secrets/control",
            "secrets/egress",
            "secrets/caddy",
            "secrets/overlay",
            "secrets/rotation-plans",
            "auth-secrets",
            "control-data",
            "headscale",
            "egress-state",
            "secrets/master.key",
            "secrets/ops.token",
            "secrets/headscale.api_key",
            "secrets/keys-manifest.json",
            "secrets/control/egress.service_token",
            "secrets/egress/egress.service_token",
            "secrets/caddy/acme-dns.env",
            "secrets/overlay/control_url",
            "auth-secrets/admin.verifier",
            "auth-secrets/admin.totp",
            "control-data/control.db",
            "headscale/state.sqlite",
        ):
            mode = MODE(target / rel)
            assert mode & 0o077 == 0, (rel, oct(mode))
            if (target / rel).is_file():
                assert mode in (0o400, 0o600), (rel, oct(mode))
            else:
                assert mode == 0o700, (rel, oct(mode))
    else:
        # A container bind-mounts only its own subtree; parent target/config
        # permissions are not part of caddy/headscale/egress mount traversal.
        control_gids = {10001, http_gid}
        assert _can_read_in_mount(target, "config", "control.toml", 10001, control_gids)
        assert not _can_read_in_mount(target, "config", ".env", 10001, control_gids)
        for root_only in (
            "deployment.toml",
            "deployment.lock.json",
            "render-report.json",
            "compose/compose.single-host.yml",
        ):
            if (target / "config" / root_only).exists():
                assert not _can_read(target / "config" / root_only, 10001, control_gids), root_only
        assert not _can_read_in_mount(target, "config", "caddy/caddy.json", 10001, control_gids)
        assert not _can_read_in_mount(target, "config", "headscale/config.yaml", 10001, control_gids)
        assert not _can_read_in_mount(target, "config", "egress/egress-ctl.toml", 10001, control_gids)

        caddy_gids = {20001, http_gid}
        assert _can_read_in_mount(target, "config/caddy", "caddy.json", 20001, caddy_gids)
        assert not _can_read(target / "config" / "control.toml", 20001, caddy_gids)
        assert not _can_read(target / "config" / "headscale" / "config.yaml", 20001, caddy_gids)

        headscale_gids = {20002}
        assert _can_read_in_mount(target, "config/headscale", "config.yaml", 20002, headscale_gids)
        if (target / "config" / "headscale" / "allowlist.json").exists():
            assert _can_read_in_mount(target, "config/headscale", "allowlist.json", 20002, headscale_gids)
        assert not _can_read(target / "config" / "control.toml", 20002, headscale_gids)
        assert not _can_read(target / "config" / "caddy" / "caddy.json", 20002, headscale_gids)

        proxy_gids = {10002, egress_gid}
        assert _can_read_in_mount(target, "config/egress", "egress-proxy.toml", 10002, proxy_gids)
        assert not _can_read_in_mount(target, "config/egress", "egress-ctl.toml", 10002, proxy_gids)
        assert not _can_read(target / "config" / "egress" / "firewall-matrix.json", 10002, proxy_gids)
        ctl_gids = {10003, egress_gid}
        assert _can_read_in_mount(target, "config/egress", "egress-ctl.toml", 10003, ctl_gids)
        assert not _can_read_in_mount(target, "config/egress", "egress-proxy.toml", 10003, ctl_gids)
        assert not _can_read(target / "config" / "egress" / "firewall-matrix.json", 10003, ctl_gids)

        # Secrets remain isolated via strict root ownership and 0400/0700 modes.
        for rel, uid, gids, expected in (
            ("secrets/master.key", 10001, {10001, 21001}, True),
            ("secrets/master.key", 20001, caddy_gids, False),
            ("secrets/master.key", 20003, {20003}, False),
            ("secrets/caddy/acme-dns.env", 20001, caddy_gids, True),
            ("secrets/caddy/acme-dns.env", 10001, control_gids, False),
            ("secrets/caddy/acme-dns.env", 20002, headscale_gids, False),
            ("secrets/egress/egress.service_token", 10003, ctl_gids, True),
            ("secrets/egress/egress.service_token", 10001, control_gids, False),
            ("secrets/egress/egress.service_token", 10002, proxy_gids, False),
            ("secrets/egress/egress.service_token", 20001, caddy_gids, False),
            ("auth-secrets/admin.verifier", 10001, control_gids, True),
            ("auth-secrets/admin.verifier", 20001, caddy_gids, False),
        ):
            assert _can_read(target / rel, uid, gids) is expected, (rel, uid)

    if os.geteuid() == 0:
        for rel, expected in {
            "secrets": (10001, 10001),
            "secrets/master.key": (10001, 10001),
            "secrets/control/egress.service_token": (10001, 10001),
            "secrets/caddy/acme-dns.env": (20001, 20001),
            "secrets/egress/egress.service_token": (10003, 10003),
            "secrets/overlay/control_url": (20003, 20003),
            "auth-secrets": (10001, 10001),
            "auth-secrets/admin.verifier": (10001, 10001),
            "control-data": (10001, 10001),
            "control-data/control.db": (10001, 10001),
            "headscale": (20002, 20002),
            "headscale/state.sqlite": (20002, 20002),
            "egress-state/state.json": (10003, 10003),
            "config": (0, 10001),
            "config/control.toml": (0, 10001),
            "config/.env": (0, 0),
            "config/caddy": (0, 20001),
            "config/caddy/caddy.json": (0, 20001),
            "config/headscale": (0, 20002),
            "config/headscale/config.yaml": (0, 20002),
            "config/egress": (0, egress_gid),
            "config/egress/egress-proxy.toml": (0, 10002),
            "config/egress/egress-ctl.toml": (0, 10003),
            "metadata.json": (0, 0),
            ".ownmesh-restore.json": (0, 0),
            "egress-tls": (10003, egress_gid),
            "egress-tls/hy2/key.pem": (10003, egress_gid),
            "egress-tls/metrics": (10003, 10003),
            "egress-tls/metrics/key.pem": (10003, 10003),
        }.items():
            assert OWNER(target / rel) == expected, rel

    # Quarantine re-entry must keep the matrix intact for active secrets and archived files.
    _reconcile(target)
    for rel, expected in {
        "secrets/master.key": 0o400,
        "secrets/ops.token": 0o400,
        "secrets/control/egress.service_token": 0o400,
        "secrets/egress/egress.metrics_token": 0o400,
        "secrets/signing": 0o700,
        "auth-secrets/admin.verifier": 0o400,
        "auth-secrets/admin.totp": 0o400,
        "control-data/control.db": 0o600,
        "headscale/state.sqlite": 0o600,
    }.items():
        assert MODE(target / rel) == expected, rel
    retired = target / "quarantine" / "retired-secrets"
    assert MODE(retired) == 0o700
    assert all(MODE(p) == 0o400 for p in retired.iterdir() if p.is_file())
    again = quarantine_reconcile(target_dir=target, headscale_url="http://127.0.0.1:1")
    assert again["status"] == "already_reconciled"
    for rel in ("secrets/master.key", "secrets/ops.token", "auth-secrets/admin.verifier"):
        assert MODE(target / rel) == 0o400
        if os.geteuid() == 0:
            assert OWNER(target / rel) == (10001, 10001)


@pytest.mark.skipif(os.name == "nt", reason="POSIX root permission enforcement test")
def test_root_posix_permission_failure_aborts_before_publish(state_env, tmp_path, monkeypatch):
    manifest = _single_manifest(state_env, tmp_path)
    target = tmp_path / "root-failure"
    monkeypatch.setattr(restore_publish.os, "geteuid", lambda: 0)

    def fail_chown(*args, **kwargs):
        raise PermissionError("synthetic chown denial")

    monkeypatch.setattr(restore_publish.os, "chown", fail_chown)
    with pytest.raises(MeshctlError) as exc:
        _restore(state_env, manifest, target)
    assert exc.value.code == "BAK088"
    assert not target.exists()
    assert not _stage_leftovers(tmp_path)


def test_non_root_posix_explicit_limitation(monkeypatch):
    if os.name == "nt":
        return
    monkeypatch.setattr(restore_publish.os, "geteuid", lambda: 1000)
    env = restore_permission_environment()
    assert env["modes_enforced"] is True and env["ownership_enforced"] is False
    assert env["limitations"] and "non-root" in env["limitations"][0]
    assert "drill-only" in env["limitations"][0]
    assert "cannot chown without root" in env["limitations"][0]


def test_restore_config_policy_reuses_render_permission_specs():
    for http_gid, egress_gid in ((21001, 21002), (21001, 23123)):
        specs = render_mod._render_permission_specs(http_gid, egress_gid)
        for rel, (mode, gid, is_dir) in specs.items():
            parts = ("config", *rel.split("/")) if rel else ("config",)
            policy = restore_publish._node_policy(
                parts,
                is_dir,
                egress_gid,
                http_gid=http_gid,
                config_specs=specs,
            )
            assert (policy.mode, policy.uid, policy.gid, policy.apply_metadata) == (mode, 0, gid, True), rel
        # Unknown config entries must fail closed to root-only, never 0755/0644.
        unknown_file = restore_publish._node_policy(
            ("config", "unknown.txt"),
            False,
            egress_gid,
            http_gid=http_gid,
            config_specs=specs,
        )
        unknown_dir = restore_publish._node_policy(
            ("config", "unknown-dir"),
            True,
            egress_gid,
            http_gid=http_gid,
            config_specs=specs,
        )
        assert (unknown_file.mode, unknown_file.uid, unknown_file.gid) == (0o640, 0, 0)
        assert (unknown_dir.mode, unknown_dir.uid, unknown_dir.gid) == (0o750, 0, 0)


def test_legacy_allow_existing_refuses_old_restored_state_without_touching_it(state_env, tmp_path):
    manifest = _single_manifest(state_env, tmp_path)
    restored = tmp_path / "already-restored"
    _restore(state_env, manifest, restored)
    result, _ = _reconcile(restored)
    assert result["status"] == "reconciled"
    # A non-restore unrelated file in the drill directory must also remain untouched.
    notes = restored / "notes.txt"
    notes.write_text("older drill data", encoding="utf-8")
    protected = [
        restored / ".ownmesh-restore.json",
        restored / "restore-plan.json",
        restored / "control-data" / "control.db",
        restored / "secrets" / "master.key",
        notes,
    ]
    before = _snapshot(protected)
    with pytest.raises(MeshctlError) as exc:
        _restore(state_env, manifest, restored, allow_existing=True)
    assert exc.value.code == "BAK076"
    assert _snapshot(protected) == before
    assert not _stage_leftovers(tmp_path)

    cases = {
        "marker": (".ownmesh-restore.json", '{"kind":"restore-quarantine","quarantined":true}'),
        "plan": ("restore-plan.json", '{"status":"reconciled","completed_at":"2026-01-01T00:00:00Z"}'),
        "database": ("control-data/control.db", "synthetic old database"),
        "journal": (LEGACY_JOURNAL_NAME, '{"kind":"restore-publish-in-progress"}'),
        "node-marker": ("nodes/control/.ownmesh-restore.json", '{"kind":"restore-quarantine"}'),
    }
    for name, (rel, content) in cases.items():
        target = tmp_path / f"old-{name}"
        path = target / rel
        path.parent.mkdir(parents=True)
        path.write_text(content, encoding="utf-8")
        snapshot = _snapshot([path])
        with pytest.raises(MeshctlError) as exc:
            _restore(state_env, manifest, target, allow_existing=True)
        assert exc.value.code == "BAK076", name
        assert _snapshot([path]) == snapshot
        assert not (target / "secrets").exists()
        assert not _stage_leftovers(tmp_path)


def test_legacy_drill_merge_preserves_unrelated_and_rolls_back_on_failure(state_env, tmp_path, monkeypatch):
    manifest = _single_manifest(state_env, tmp_path)
    target = tmp_path / "drill"
    (target / "secrets").mkdir(parents=True)
    (target / "auth-secrets").mkdir(parents=True)
    notes = target / "notes.txt"
    notes.write_text("keep me", encoding="utf-8")
    old_key = target / "secrets" / "master.key"
    old_key.write_text("old-master", encoding="utf-8")
    old_verifier = target / "auth-secrets" / "admin.verifier"
    old_verifier.write_text("old-verifier", encoding="utf-8")
    if os.name != "nt":
        os.chmod(notes, 0o640)
        os.chmod(old_key, 0o600)
        os.chmod(old_verifier, 0o600)
    guards = _snapshot([notes, old_key, old_verifier])

    real_replace = os.replace
    failed = {"value": False}

    def fail_mid_publish(src, dst):
        if Path(dst) == target / "config" / "control.toml" and not failed["value"]:
            failed["value"] = True
            raise OSError("synthetic mid-publish failure")
        return real_replace(src, dst)

    monkeypatch.setattr(restore_publish.os, "replace", fail_mid_publish)
    with pytest.raises(MeshctlError):
        _restore(state_env, manifest, target, allow_existing=True)
    assert failed["value"] is True
    assert _snapshot([notes, old_key, old_verifier]) == guards
    assert not (target / "config").exists()
    assert not (target / LEGACY_JOURNAL_NAME).exists()
    assert not _stage_leftovers(tmp_path)

    monkeypatch.setattr(restore_publish.os, "replace", real_replace)
    res = _restore(state_env, manifest, target, allow_existing=True)
    assert res["ok"] is True and res["quarantined"] is True
    assert notes.read_text(encoding="utf-8") == "keep me"
    assert old_key.read_bytes() != b"old-master"
    assert old_verifier.read_bytes() != b"old-verifier"
    assert not (target / LEGACY_JOURNAL_NAME).exists()
    assert not _stage_leftovers(tmp_path)


def test_ancestor_symlink_and_in_tree_symlink_are_rejected(state_env, tmp_path):
    manifest = _single_manifest(state_env, tmp_path)
    victim = tmp_path / "victim"
    (victim / "sub").mkdir(parents=True)
    (victim / "keep.txt").write_text("victim", encoding="utf-8")
    link = tmp_path / "parent-link"
    try:
        link.symlink_to(victim, target_is_directory=True)
    except OSError:
        pytest.skip("symlinks unavailable")
    target = link / "sub" / "restore"
    with pytest.raises(MeshctlError) as exc:
        validate_restore_target(target)
    assert exc.value.code == "BAK076"
    with pytest.raises(MeshctlError) as exc:
        _restore(state_env, manifest, target)
    assert exc.value.code == "BAK076"
    with pytest.raises(MeshctlError):
        with RestoreStaging(target):
            pass
    assert not (victim / "sub" / "restore").exists()
    assert not _stage_leftovers(tmp_path)

    drill = tmp_path / "link-drill"
    drill.mkdir()
    (drill / "notes.txt").write_text("keep", encoding="utf-8")
    (drill / "unrelated").symlink_to(victim, target_is_directory=True)
    before = _snapshot([drill / "notes.txt", victim / "keep.txt"])
    with pytest.raises(MeshctlError) as exc:
        _restore(state_env, manifest, drill, allow_existing=True)
    assert exc.value.code == "BAK076"
    assert _snapshot([drill / "notes.txt", victim / "keep.txt"]) == before
    assert not (drill / "secrets").exists()

    # A link introduced after restore is also refused before quarantine mutates anything.
    restored = tmp_path / "restored-link"
    _restore(state_env, manifest, restored)
    master_before = (restored / "secrets" / "master.key").read_bytes()
    (restored / "config" / "extra-link").symlink_to(victim, target_is_directory=True)
    with pytest.raises(MeshctlError) as exc:
        quarantine_reconcile(target_dir=restored, admin_password=NEW_PASSWORD)
    assert exc.value.code == "BAK076"
    assert (restored / "secrets" / "master.key").read_bytes() == master_before
    assert not (restored / "quarantine").exists()


def test_quarantine_reentry_preserves_composite_ownership_and_modes(state_env, tmp_path):
    make_control_db(state_env.control_db, inventory_rev=7, master_epoch=1)
    seed_old_signing_rows(state_env.control_db, state_env.secrets)
    make_headscale_db(state_env.headscale_db_dir / "state.sqlite")
    backups = tmp_path / "composite-backups"
    shared = "d" * 32
    control_report = backup_create(
        backup_dir=backups,
        backup_key_dir=state_env.backup_key_dir,
        state_root=state_env.state,
        node="control",
        skip_freeze=True,
        backup_id=shared,
        skip_headscale=True,
    )
    egress_root = tmp_path / "egress-source"
    (egress_root / "egress-tls" / "hy2").mkdir(parents=True)
    (egress_root / "egress-tls" / "hy2" / "egress-tls.key").write_text("synthetic-old-key", encoding="utf-8")
    (egress_root / "egress-tls" / "hy2" / "egress-tls.crt").write_text("synthetic-old-cert", encoding="utf-8")
    (egress_root / "egress-tls" / "metrics").mkdir(parents=True)
    (egress_root / "egress-tls" / "metrics" / "key.pem").write_text("synthetic-metrics-key", encoding="utf-8")
    (egress_root / "egress-tls" / "pins.json").write_text("{}\n", encoding="utf-8")
    (egress_root / "config").mkdir(parents=True)
    (egress_root / "config" / ".env").write_text("MESH_EGRESS_GID=23123\n", encoding="utf-8")
    (egress_root / "volumes" / "egress-state").mkdir(parents=True)
    (egress_root / "volumes" / "egress-state" / "state.json").write_text("{}\n", encoding="utf-8")
    (egress_root / "secrets" / "egress").mkdir(parents=True)
    (egress_root / "secrets" / "egress" / "egress.service_token").write_text("old-token\n", encoding="utf-8")
    egress_report = backup_create(
        backup_dir=backups,
        backup_key_dir=state_env.backup_key_dir,
        state_root=egress_root,
        node="egress",
        backup_id=shared,
    )
    combined = backup_combine(
        manifests=[Path(control_report["manifest"]), Path(egress_report["manifest"])],
        out_dir=backups,
        backup_key_dir=state_env.backup_key_dir,
        public_key_file=_pub(state_env),
    )
    target = tmp_path / "composite-restored"
    _restore(state_env, Path(combined["manifest"]), target)
    control_root = target / "nodes" / "control"
    egress_out = target / "nodes" / "egress"
    result, seen = _reconcile(target)
    assert result["status"] == "reconciled"
    assert seen and seen[0] == ("GET", "/api/v1/node")
    if os.name != "nt":
        for node in (control_root, egress_out):
            assert MODE(node) == 0o700
            assert MODE(node / "secrets") == 0o700
        assert MODE(control_root / "secrets" / "master.key") == 0o400
        assert MODE(control_root / "control-data" / "control.db") == 0o600
        assert MODE(egress_out / "secrets" / "egress" / "egress.service_token") == 0o400
        assert MODE(egress_out / "egress-tls" / "hy2" / "egress-tls.key") == 0o440
        assert MODE(egress_out / "egress-tls" / "hy2" / "egress-tls.crt") == 0o644
        assert MODE(egress_out / "egress-tls" / "metrics" / "key.pem") == 0o400
        assert MODE(egress_out / "egress-state" / "state.json") == 0o600
        assert MODE(control_root / "config") == 0o750
        assert MODE(control_root / "config" / "control.toml") == 0o640
        assert MODE(control_root / "config" / ".env") == 0o640
        assert MODE(egress_out / "config") == 0o750
        assert MODE(egress_out / "config" / ".env") == 0o640
    if os.name != "nt" and os.geteuid() == 0:
        assert OWNER(control_root / "secrets" / "master.key") == (10001, 10001)
        assert OWNER(control_root / "control-data" / "control.db") == (10001, 10001)
        assert OWNER(egress_out / "secrets" / "egress" / "egress.service_token") == (10003, 10003)
        assert OWNER(egress_out / "egress-tls") == (10003, 23123)
        assert OWNER(egress_out / "egress-tls" / "hy2" / "egress-tls.key") == (10003, 23123)
        assert OWNER(egress_out / "egress-tls" / "metrics" / "key.pem") == (10003, 10003)
        assert OWNER(egress_out / "egress-state" / "state.json") == (10003, 10003)
        assert OWNER(control_root / "config") == (0, 10001)
        assert OWNER(control_root / "config" / "control.toml") == (0, 10001)
        assert OWNER(control_root / "config" / ".env") == (0, 0)
        assert OWNER(egress_out / "config") == (0, 10001)
        assert OWNER(egress_out / "config" / ".env") == (0, 0)
    again = quarantine_reconcile(target_dir=target, headscale_url="http://127.0.0.1:1")
    assert again["status"] == "already_reconciled"
    if os.name != "nt":
        assert MODE(egress_out / "secrets" / "egress" / "egress.service_token") == 0o400
        assert MODE(egress_out / "egress-tls" / "hy2" / "egress-tls.key") == 0o440
        assert MODE(control_root / "secrets" / "master.key") == 0o400
    if os.name != "nt" and os.geteuid() == 0:
        assert OWNER(egress_out / "secrets" / "egress" / "egress.service_token") == (10003, 10003)
        assert OWNER(egress_out / "egress-tls" / "hy2" / "egress-tls.key") == (10003, 23123)
        archived = list((control_root / "quarantine" / "retired-secrets").glob("*.key"))
        assert archived and all(OWNER(p) == (10001, 10001) for p in archived)
        assert all(MODE(p) == 0o400 for p in archived)


def test_quarantine_refuses_interrupted_publish_journal(state_env, tmp_path):
    manifest = _single_manifest(state_env, tmp_path)
    target = tmp_path / "journal-target"
    _restore(state_env, manifest, target)
    master_before = (target / "secrets" / "master.key").read_bytes()
    journal = target / LEGACY_JOURNAL_NAME
    journal.write_text('{"kind":"restore-publish-in-progress"}', encoding="utf-8")
    with pytest.raises(MeshctlError) as exc:
        quarantine_reconcile(target_dir=target, admin_password=NEW_PASSWORD)
    assert exc.value.code == "RES003"
    assert (target / "secrets" / "master.key").read_bytes() == master_before
    assert not (target / "quarantine").exists()


def test_backup_copy_rejects_symlink_in_state_tree(state_env, tmp_path):
    make_control_db(state_env.control_db, inventory_rev=7, master_epoch=1)
    victim = tmp_path / "outside-secret"
    victim.write_text("do not back up", encoding="utf-8")
    link = state_env.state / "config" / "outside-link"
    try:
        link.symlink_to(victim)
    except OSError:
        pytest.skip("symlinks unavailable")
    with pytest.raises(MeshctlError) as exc:
        backup_create(
            backup_dir=tmp_path / "backups",
            backup_key_dir=state_env.backup_key_dir,
            state_root=state_env.state,
            skip_freeze=True,
            backup_id="e" * 32,
            skip_headscale=True,
        )
    assert exc.value.code == "BAK040"
    assert victim.read_text(encoding="utf-8") == "do not back up"
    assert not list((tmp_path / "backups").glob("backup-*")) if (tmp_path / "backups").exists() else True


def test_quarantine_rejects_legacy_live_headscale_socket_without_weakening_checks(state_env, tmp_path):
    if os.name == "nt":
        pytest.skip("POSIX Unix socket semantics")
    manifest = _single_manifest(state_env, tmp_path)
    if not hasattr(socket, "AF_UNIX"):
        pytest.skip("Unix sockets unavailable")
    if not hasattr(os, "mkfifo"):
        pytest.skip("POSIX FIFO unavailable")
    # Unix socket paths are limited to ~108 bytes; use a short dedicated temp root.
    try:
        short_tmp = tempfile.TemporaryDirectory(prefix="omsock-", dir="/tmp")
    except OSError:
        short_tmp = tempfile.TemporaryDirectory(prefix="omsock-")
    sock = None
    try:
        with short_tmp as short_name:
            target = Path(short_name) / "r"
            _restore(state_env, manifest, target)
            socket_path = target / "headscale" / "headscale.sock"
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                sock.bind(str(socket_path))
            except OSError as exc:
                if exc.errno in (errno.EAFNOSUPPORT, errno.EPROTONOSUPPORT, errno.EOPNOTSUPP):
                    pytest.skip("Unix socket bind unavailable")
                raise
            master_before = (target / "secrets" / "master.key").read_bytes()
            with pytest.raises(MeshctlError) as exc:
                quarantine_reconcile(target_dir=target, admin_password=NEW_PASSWORD)
            assert exc.value.code == "BAK076"
            assert "non-regular" in str(exc.value)
            assert (target / "secrets" / "master.key").read_bytes() == master_before
            assert not (target / "quarantine").exists()
            sock.close()
            sock = None
            socket_path.unlink()

            # Any other non-regular entry remains rejected as well (FIFO probe).
            fifo_path = target / "headscale" / "arbitrary.pipe"
            os.mkfifo(fifo_path)
            try:
                with pytest.raises(MeshctlError) as exc:
                    validate_restore_tree_links(target)
                assert exc.value.code == "BAK076"
                assert "non-regular" in str(exc.value)
                assert (target / "secrets" / "master.key").read_bytes() == master_before
            finally:
                fifo_path.unlink()
    finally:
        if sock is not None:
            sock.close()
        # TemporaryDirectory cleanup may already have removed the target.
        if "socket_path" in locals() and socket_path.exists():
            socket_path.unlink()
