"""Layered tests for deterministic rendered-config permissions, safety and retry behavior."""

from __future__ import annotations

import json
import os
import stat
from contextlib import contextmanager
from pathlib import Path

import pytest
from conftest import ADMIN_PASSWORD

from meshctl import render as render_mod
from meshctl.bootstrap import bootstrap
from meshctl.render import render_all, repair_render_permissions, write_render
from meshctl.util import MeshctlError

POSIX = os.name != "nt"


def _mode(path: Path) -> int:
    return stat.S_IMODE(path.lstat().st_mode)


@contextmanager
def _umask_077():
    old = os.umask(0o077)
    try:
        yield
    finally:
        os.umask(old)


def _temp_files(root: Path) -> list[Path]:
    return [p for p in root.rglob(".*.tmp-*") if p.exists()]


def _service_can(path_mode: int, path_gid: int, *, is_dir: bool, uid: int, gids: set[int]) -> bool:
    if uid == 0:
        return True
    # Production files and directories are root-owned; service processes are never the owner.
    group_bit = 0o010 if is_dir else 0o040
    return path_gid in gids and bool(path_mode & group_bit)


def test_render_all_is_in_memory_and_dry(tmp_path, example_dep):
    out = tmp_path / "not-created"
    result = render_all(example_dep, http_gid=21001, egress_gid=21002, out_dir=out)
    assert result.files
    assert not out.exists()


@pytest.mark.skipif(not POSIX, reason="POSIX ownership/modes are not enforced on Windows")
def test_write_render_umask_077_sets_service_matrix_and_local_usability(tmp_path, example_dep):
    out = tmp_path / "rendered"
    result = render_all(example_dep, http_gid=21001, egress_gid=21002)
    with _umask_077():
        written = write_render(result, out)
    assert {p.relative_to(out).as_posix() for p in written} == set(result.files) | {"render-report.json"}
    specs = render_mod._render_permission_specs(21001, 21002)
    is_root = os.geteuid() == 0
    for rel, (mode, gid, is_dir) in specs.items():
        path = out if not rel else out / rel
        if not path.exists():
            assert rel in {
                "deployment.toml",
                render_mod.SPLIT_FIREWALL_DROPIN_DIR,
                render_mod.SPLIT_FIREWALL_DROPIN_REL,
            }
            continue
        st = path.lstat()
        assert stat.S_ISLNK(st.st_mode) is False
        assert (stat.S_ISDIR(st.st_mode) if is_dir else stat.S_ISREG(st.st_mode)) is True
        assert _mode(path) == mode, rel
        assert _mode(path) & 0o022 == 0, rel
        if is_root:
            assert st.st_uid == 0, rel
            assert st.st_gid == gid, rel
        else:
            assert st.st_uid == os.getuid(), rel
            assert os.access(path, os.R_OK), rel
            if is_dir:
                assert os.access(path, os.X_OK | os.W_OK), rel
            else:
                assert os.access(path, os.R_OK | os.W_OK), rel
    assert _temp_files(out) == []


@pytest.mark.skipif(not POSIX, reason="POSIX permission matrix is not enforced on Windows")
def test_service_readability_layers_use_minimal_groups(example_dep):
    specs = render_mod._render_permission_specs(21001, 21002)
    # Docker resolves each bind source as root on the host; inside the mount, the
    # mounted directory and its files are checked against the service credentials.
    def readable(rel: str, *, uid: int, gids: set[int]) -> bool:
        mode, gid, is_dir = specs[rel]
        return _service_can(mode, gid, is_dir=is_dir, uid=uid, gids=gids)

    control = {"uid": 10001, "gids": {10001, 21001}}
    caddy = {"uid": 20001, "gids": {20001, 21001}}
    headscale = {"uid": 20002, "gids": {20002}}
    proxy = {"uid": 10002, "gids": {10002, 21002}}
    ctl = {"uid": 10003, "gids": {10003, 21002}}
    assert readable("control.toml", **control)
    assert readable("", **control)
    assert not readable("caddy/caddy.json", **control)
    assert not readable("headscale/config.yaml", **control)
    assert not readable("egress/egress-ctl.toml", **control)
    assert not readable(".env", **control)
    assert readable("caddy/caddy.json", **caddy)
    assert not readable("control.toml", **caddy)
    assert readable("headscale/config.yaml", **headscale)
    assert readable("headscale/allowlist.json", **headscale)
    assert not readable("caddy/caddy.json", **headscale)
    assert readable("egress", **proxy)
    assert readable("egress/egress-proxy.toml", **proxy)
    assert not readable("egress/egress-ctl.toml", **proxy)
    assert not readable("egress/firewall.nft", **proxy)
    assert readable("egress", **ctl)
    assert readable("egress/egress-ctl.toml", **ctl)
    assert not readable("egress/egress-proxy.toml", **ctl)
    assert not readable("egress/firewall-matrix.json", **ctl)
    # Host firewall verifier runs as root and requires every parent root-owned/protected.
    for rel in ("", "egress", "egress/egress-ctl.toml", "egress/egress-proxy.toml"):
        mode, _gid, is_dir = specs[rel]
        assert mode & 0o022 == 0
        assert _service_can(mode, _gid, is_dir=is_dir, uid=0, gids={0})


@pytest.mark.skipif(not POSIX, reason="POSIX modes are not enforced on Windows")
def test_write_render_repairs_legacy_umask_modes_and_repair_keeps_secrets(tmp_path, example_dep):
    out = tmp_path / "out"
    result = render_all(example_dep, http_gid=21001, egress_gid=21002)
    write_render(result, out)
    before = {p.relative_to(out).as_posix(): p.read_bytes() for p in out.rglob("*") if p.is_file()}
    for path in [out, *[p for p in out.rglob("*") if p.is_dir()]]:
        os.chmod(path, 0o700)
    for path in [p for p in out.rglob("*") if p.is_file()]:
        os.chmod(path, 0o600)
    with _umask_077():
        write_render(result, out)
    specs = render_mod._render_permission_specs(21001, 21002)
    for rel, (mode, _gid, _is_dir) in specs.items():
        path = out if not rel else out / rel
        if path.exists():
            assert _mode(path) == mode, rel
    assert {p.relative_to(out).as_posix(): p.read_bytes() for p in out.rglob("*") if p.is_file()} == before
    # repair_render_permissions normalizes an existing broken tree in-place without rewriting content
    state = tmp_path / "state"
    state.mkdir()
    config = state / "config"
    config.mkdir()
    (state / "volumes").mkdir()
    (state / "secrets").mkdir()
    os.chmod(state, 0o755)
    os.chmod(config, 0o700)
    for rel, text in result.files.items():
        target = config / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        os.chmod(target.parent, 0o700)
        target.write_bytes(text.encode("utf-8"))
        os.chmod(target, 0o600)
    report = config / "render-report.json"
    report.write_text(json.dumps({"schema": 1}) + "\n", encoding="utf-8")
    os.chmod(report, 0o600)
    secret = state / "secrets" / "overlay" / "control_url"
    secret.parent.mkdir(parents=True, mode=0o700)
    secret.write_text("https://hs.example.test\n", encoding="ascii")
    os.chmod(secret, 0o400)
    payloads = {p.relative_to(config).as_posix(): p.read_bytes() for p in config.rglob("*") if p.is_file()}
    repair_render_permissions(config, state_root=state)
    assert _mode(state) == 0o700
    assert _mode(config) == 0o750
    assert _mode(config / "headscale") == 0o750
    assert _mode(config / "headscale" / "config.yaml") == 0o640
    assert _mode(config / "egress") == 0o750
    assert _mode(config / "egress" / "egress-proxy.toml") == 0o640
    assert _mode(config / "egress" / "egress-ctl.toml") == 0o640
    assert _mode(secret) == 0o400
    assert secret.read_text(encoding="ascii") == "https://hs.example.test\n"
    assert {p.relative_to(config).as_posix(): p.read_bytes() for p in config.rglob("*") if p.is_file()} == payloads


@pytest.mark.skipif(not POSIX, reason="POSIX ownership/modes are not enforced on Windows")
def test_write_render_does_not_chmod_unmanaged_existing_directory_or_hardlink(tmp_path, example_dep, monkeypatch):
    result = render_all(example_dep, http_gid=21001, egress_gid=21002)
    existing = tmp_path / "existing"
    existing.mkdir()
    os.chmod(existing, 0o755)
    before_root = existing.lstat()
    caddy = existing / "caddy"
    caddy.mkdir()
    os.chmod(caddy, 0o701)
    before_caddy = caddy.lstat()
    write_render(result, existing)
    after_root = existing.lstat()
    after_caddy = caddy.lstat()
    assert stat.S_IMODE(after_root.st_mode) == stat.S_IMODE(before_root.st_mode) == 0o755
    assert after_root.st_uid == before_root.st_uid and after_root.st_gid == before_root.st_gid
    assert stat.S_IMODE(after_caddy.st_mode) == 0o701
    assert after_caddy.st_uid == before_caddy.st_uid and after_caddy.st_gid == before_caddy.st_gid
    # Hardlinked targets are rejected before any chmod/chown/write.
    out = tmp_path / "hardlinked"
    write_render(result, out)
    canary = tmp_path / "canary"
    canary.write_text("canary-content\n", encoding="utf-8")
    os.chmod(canary, 0o640)
    canary_before = canary.lstat()
    target = out / "control.toml"
    target.unlink()
    os.link(canary, target)
    with pytest.raises(MeshctlError) as exc:
        write_render(result, out)
    assert exc.value.code == "CFG096"
    assert canary.read_text(encoding="utf-8") == "canary-content\n"
    after_canary = canary.lstat()
    assert stat.S_IMODE(after_canary.st_mode) == stat.S_IMODE(canary_before.st_mode)
    assert after_canary.st_uid == canary_before.st_uid and after_canary.st_gid == canary_before.st_gid
    assert _temp_files(out) == []
    cwd = tmp_path / "cwd"
    cwd.mkdir()
    os.chmod(cwd, 0o755)
    cwd_before = cwd.lstat()
    monkeypatch.chdir(cwd)
    write_render(result, Path("."))
    cwd_after = cwd.lstat()
    assert stat.S_IMODE(cwd_after.st_mode) == stat.S_IMODE(cwd_before.st_mode) == 0o755
    assert cwd_after.st_uid == cwd_before.st_uid and cwd_after.st_gid == cwd_before.st_gid


@pytest.mark.skipif(not POSIX, reason="filesystem root semantics are POSIX-specific")
def test_render_rejects_filesystem_root_and_unmanaged_state_root_chown(tmp_path, example_dep):
    result = render_all(example_dep, http_gid=21001, egress_gid=21002)
    with pytest.raises(MeshctlError) as exc:
        write_render(result, Path("/"))
    assert exc.value.code == "CFG096"
    # A valid render tree under a directory missing the managed state marker/dirs must not chown state root.
    unmanaged = tmp_path / "unmanaged-state"
    config = unmanaged / "config"
    write_render(result, config)
    os.chmod(unmanaged, 0o755)
    before = unmanaged.lstat()
    with pytest.raises(MeshctlError) as exc2:
        repair_render_permissions(config, state_root=unmanaged)
    assert exc2.value.code == "CFG096"
    after = unmanaged.lstat()
    assert stat.S_IMODE(after.st_mode) == stat.S_IMODE(before.st_mode) == 0o755
    assert after.st_uid == before.st_uid and after.st_gid == before.st_gid


@pytest.mark.skipif(not POSIX, reason="symlink semantics differ on Windows")
def test_write_render_rejects_symlinked_dir_file_and_root_before_writes(tmp_path, example_dep):
    result = render_all(example_dep, http_gid=21001, egress_gid=21002)
    outside = tmp_path / "outside"
    outside.mkdir()
    canary = outside / "canary"
    canary.write_text("do-not-touch\n", encoding="utf-8")

    out = tmp_path / "out-file-link"
    write_render(result, out)
    target = out / "headscale" / "config.yaml"
    target.unlink()
    target.symlink_to(canary)
    with pytest.raises(MeshctlError) as exc:
        write_render(result, out)
    assert exc.value.code == "CFG096"
    assert canary.read_text(encoding="utf-8") == "do-not-touch\n"
    assert target.is_symlink()
    assert _temp_files(out) == []

    out_dir_link = tmp_path / "out-dir-link"
    write_render(result, out_dir_link)
    link_target = tmp_path / "linked-dir"
    link_target.mkdir()
    child = out_dir_link / "caddy" / "caddy.json"
    child.unlink()
    child.symlink_to(outside / "canary")
    with pytest.raises(MeshctlError) as exc2:
        repair_render_permissions(out_dir_link)
    assert exc2.value.code == "CFG096"

    linked_root = tmp_path / "root-link"
    linked_root.symlink_to(link_target, target_is_directory=True)
    with pytest.raises(MeshctlError) as exc3:
        write_render(result, linked_root)
    assert exc3.value.code == "CFG096"
    assert not (link_target / "control.toml").exists()


@pytest.mark.skipif(not POSIX, reason="symlink semantics differ on Windows")
def test_write_render_atomic_failure_preserves_old_content_and_cleans_temp(tmp_path, example_dep, monkeypatch):
    result = render_all(example_dep, http_gid=21001, egress_gid=21002)
    out = tmp_path / "atomic"
    write_render(result, out)
    target = out / "control.toml"
    before = target.read_bytes()
    old_mode = _mode(target)
    monkeypatch.setattr(render_mod.os, "replace", lambda *_args, **_kwargs: (_ for _ in ()).throw(OSError("replace failed")))
    with pytest.raises(MeshctlError) as exc:
        write_render(result, out)
    assert exc.value.code == "CFG097"
    assert target.read_bytes() == before
    assert _mode(target) == old_mode
    assert _temp_files(out) == []


def test_bootstrap_umask_077_and_dry_run_retry(tmp_path, repo, example_dep):
    state = tmp_path / "state"
    backup_dir = tmp_path / "etc-ownmesh"
    run_root = tmp_path / "run"
    dep_path = repo / "deploy" / "deployment.example.toml"
    with _umask_077():
        bootstrap(
            deployment_path=dep_path,
            deployment=example_dep,
            state_root=state,
            backup_key_dir=backup_dir,
            runtime_root=run_root,
            apply=True,
            admin_password=ADMIN_PASSWORD,
            with_egress=True,
        )
    if POSIX:
        assert _mode(state) == 0o700
        assert _mode(state / "config") == 0o750
        assert _mode(state / "config" / "headscale") == 0o750
        assert _mode(state / "config" / "headscale" / "config.yaml") == 0o640
        assert _mode(state / "config" / "caddy" / "caddy.json") == 0o640
        assert _mode(state / "config" / "egress" / "egress-ctl.toml") == 0o640
        assert _mode(state / "config" / "egress" / "egress-proxy.toml") == 0o640
        assert _mode(state / "config" / "control.toml") == 0o640
        assert _mode(state / "config" / ".env") == 0o640
        assert _mode(state / "config" / "deployment.toml") == 0o640
        assert _mode(state / "secrets") == 0o700
        assert _mode(state / "secrets" / "master.key") == 0o400
        assert _mode(state / "secrets" / "overlay" / "control_url") == 0o400
        assert _temp_files(state / "config") == []
    secret_before = (state / "secrets" / "headscale.api_key").read_bytes()
    # Dry-run must not repair modes or write anything.
    if POSIX:
        os.chmod(state, 0o755)
        os.chmod(state / "config" / "headscale" / "config.yaml", 0o600)
        os.chmod(state / "config" / "headscale", 0o700)
    before_modes = {p: _mode(p) for p in [state, state / "config" / "headscale", state / "config" / "headscale" / "config.yaml"]}
    with _umask_077():
        dry = bootstrap(
            deployment_path=dep_path,
            deployment=example_dep,
            state_root=state,
            backup_key_dir=backup_dir,
            runtime_root=run_root,
            apply=False,
            admin_password=None,
            with_egress=True,
        )
    assert dry.report["mode"] == "dry-run"
    if POSIX:
        assert {p: _mode(p) for p in before_modes} == before_modes
    # A legal apply retry repairs legacy modes without changing credentials.
    with _umask_077():
        retry = bootstrap(
            deployment_path=dep_path,
            deployment=example_dep,
            state_root=state,
            backup_key_dir=backup_dir,
            runtime_root=run_root,
            apply=True,
            admin_password=None,
            with_egress=True,
        )
    assert retry.report["mode"] == "applied"
    assert (state / "secrets" / "headscale.api_key").read_bytes() == secret_before
    if POSIX:
        assert _mode(state) == 0o700
        assert _mode(state / "config" / "headscale") == 0o750
        assert _mode(state / "config" / "headscale" / "config.yaml") == 0o640
        assert _mode(state / "secrets" / "master.key") == 0o400


@pytest.mark.skipif(not POSIX, reason="POSIX modes/ownership are not enforced on Windows")
def test_bootstrap_root_ownership_matrix_when_running_as_root(tmp_path, repo, example_dep):
    if os.geteuid() != 0:
        pytest.skip("requires root for UID/GID matrix assertions")
    state = tmp_path / "state"
    with _umask_077():
        bootstrap(
            deployment_path=repo / "deploy" / "deployment.example.toml",
            deployment=example_dep,
            state_root=state,
            backup_key_dir=tmp_path / "etc",
            runtime_root=tmp_path / "run",
            apply=True,
            admin_password=ADMIN_PASSWORD,
            with_egress=True,
        )
    expected = {
        "config": (0, 10001),
        "config/control.toml": (0, 10001),
        "config/caddy": (0, 20001),
        "config/caddy/caddy.json": (0, 20001),
        "config/headscale": (0, 20002),
        "config/headscale/config.yaml": (0, 20002),
        "config/egress": (0, 21002),
        "config/egress/egress-proxy.toml": (0, 10002),
        "config/egress/egress-ctl.toml": (0, 10003),
        "config/.env": (0, 0),
        "config/deployment.toml": (0, 0),
    }
    for rel, (uid, gid) in expected.items():
        st = (state / rel).lstat()
        assert st.st_uid == uid, rel
        assert st.st_gid == gid, rel
    assert (state / "secrets" / "master.key").lstat().st_uid == 10001
    assert _mode(state / "secrets" / "master.key") == 0o400
    assert _mode(state) == 0o700
