"""Bootstrap path-safety preflight and compatibility tests.

All filesystem mutation tests use isolated synthetic trees under pytest's
``tmp_path``. Filesystem-root rejection is exercised only through the pure
lexical validation helper; no real root, home or system path is passed to
``bootstrap(apply=True)``.
"""

from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest
from conftest import ADMIN_PASSWORD

from meshctl import bootstrap as bootstrap_mod
from meshctl.bootstrap import bootstrap
from meshctl.util import MeshctlError

POSIX = os.name != "nt"


def _options(tmp_path: Path, state_root: Path, **overrides):
    opts = {
        "state_root": state_root,
        "backup_key_dir": tmp_path / "host-backup",
        "runtime_root": tmp_path / "run",
        "apply": True,
        "admin_password": ADMIN_PASSWORD,
        "with_egress": False,
        "with_totp": False,
        "manage_groups": False,
    }
    opts.update(overrides)
    return opts


def _stat_snapshot(path: Path) -> tuple[int, int, int]:
    st = path.lstat()
    return stat.S_IMODE(st.st_mode), st.st_uid, st.st_gid


def _entry_names(path: Path) -> list[str]:
    return sorted(entry.name for entry in path.iterdir())


def _make_dir_link(link: Path, target: Path) -> bool:
    try:
        link.symlink_to(target, target_is_directory=True)
    except (OSError, NotImplementedError):
        return False
    return link.is_symlink()


def _require_dir_link(link: Path, target: Path) -> None:
    if not _make_dir_link(link, target):
        pytest.skip("directory symlink/junction creation is not available in this test environment")


def test_reserved_root_rejection_is_pure_and_lexical():
    root_text = "Z:/" if os.name == "nt" else "/"
    root = Path(root_text)
    cwd = Path(root_text + "synthetic/cwd")
    home = Path(root_text + "synthetic/home")
    safe = Path(root_text + "synthetic/state")

    assert bootstrap_mod._reserved_root_reason(root, cwd=cwd, home=home) == "filesystem root"
    assert bootstrap_mod._reserved_root_reason(cwd, cwd=cwd, home=home) == "current working directory"
    assert bootstrap_mod._reserved_root_reason(home, cwd=cwd, home=home) == "user home directory"
    assert bootstrap_mod._reserved_root_reason(safe, cwd=cwd, home=home) is None


def test_mocked_root_rejection_blocks_bootstrap_before_side_effects(tmp_path, monkeypatch):
    state = tmp_path / "state"

    def forbidden(*_args, **_kwargs):
        raise AssertionError("side effect reached before mocked root rejection")

    monkeypatch.setattr(bootstrap_mod, "_reserved_root_reason", lambda *_args, **_kwargs: "filesystem root")
    monkeypatch.setattr(bootstrap_mod, "ensure_dir", forbidden)
    monkeypatch.setattr(bootstrap_mod.subprocess, "run", forbidden)
    monkeypatch.setattr(bootstrap_mod, "is_root", lambda: True)
    monkeypatch.setattr(bootstrap_mod, "IS_WINDOWS", False)

    with pytest.raises(MeshctlError) as exc:
        bootstrap(**_options(tmp_path, state))
    assert exc.value.code == "BOOT013"
    assert not state.exists()
    assert not (tmp_path / "run").exists()
    assert not (tmp_path / "host-backup").exists()


def test_unrelated_nonempty_state_root_is_rejected_before_side_effects(tmp_path, monkeypatch):
    state = tmp_path / "unrelated"
    state.mkdir()
    (state / "keep.txt").write_text("operator data\n", encoding="utf-8")
    if POSIX:
        os.chmod(state, 0o755)
    before = _stat_snapshot(state)
    before_entries = _entry_names(state)

    def forbidden(*_args, **_kwargs):
        raise AssertionError("side effect reached before bootstrap path preflight")

    monkeypatch.setattr(bootstrap_mod, "ensure_dir", forbidden)
    monkeypatch.setattr(bootstrap_mod.subprocess, "run", forbidden)
    monkeypatch.setattr(bootstrap_mod, "is_root", lambda: True)
    monkeypatch.setattr(bootstrap_mod, "IS_WINDOWS", False)

    with pytest.raises(MeshctlError) as exc:
        bootstrap(**_options(tmp_path, state, manage_groups=True))
    assert exc.value.code == "BOOT013"
    assert _stat_snapshot(state) == before
    assert _entry_names(state) == before_entries
    assert (state / "keep.txt").read_text(encoding="utf-8") == "operator data\n"
    assert not (tmp_path / "run").exists()
    assert not (tmp_path / "host-backup").exists()


@pytest.mark.parametrize(
    ("layout", "unrelated"),
    [
        ("file", "notes.txt"),
        ("config", "config/random.txt"),
        ("secrets", "secrets/random.txt"),
        ("volumes", "volumes/random.txt"),
        ("egress-tls", "egress-tls/random.txt"),
    ],
)
def test_unrelated_entries_in_expected_state_subtrees_are_rejected(tmp_path, layout, unrelated):
    state = tmp_path / f"state-{layout}"
    state.mkdir()
    target = state / unrelated
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("not ownmesh\n", encoding="utf-8")
    if POSIX:
        os.chmod(state, 0o755)
    before = _stat_snapshot(state)
    before_entries = _entry_names(state)

    with pytest.raises(MeshctlError) as exc:
        bootstrap(**_options(tmp_path / layout, state))
    assert exc.value.code == "BOOT013"
    assert _stat_snapshot(state) == before
    assert _entry_names(state) == before_entries
    assert target.read_text(encoding="utf-8") == "not ownmesh\n"
    assert not (tmp_path / layout / "run").exists()
    assert not (tmp_path / layout / "host-backup").exists()


def test_current_working_directory_is_rejected_without_mutation(tmp_path, monkeypatch):
    state = tmp_path / "cwd-state"
    state.mkdir()
    if POSIX:
        os.chmod(state, 0o755)
    before = _stat_snapshot(state)
    monkeypatch.chdir(state)

    with pytest.raises(MeshctlError) as exc:
        bootstrap(**_options(tmp_path, state))
    assert exc.value.code == "BOOT013"
    assert _stat_snapshot(state) == before
    assert _entry_names(state) == []


def test_symlinked_state_root_and_parent_are_rejected_only_within_tmp(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    if POSIX:
        os.chmod(outside, 0o751)
    outside_before = _stat_snapshot(outside)
    outside_entries = _entry_names(outside)

    root_link = tmp_path / "state-link"
    _require_dir_link(root_link, outside)
    with pytest.raises(MeshctlError) as exc:
        bootstrap(**_options(tmp_path / "root-link", root_link))
    assert exc.value.code == "BOOT013"
    assert root_link.is_symlink()
    assert _stat_snapshot(outside) == outside_before
    assert _entry_names(outside) == outside_entries
    assert not (tmp_path / "root-link" / "run").exists()
    assert not (tmp_path / "root-link" / "host-backup").exists()

    real_parent = tmp_path / "real-parent"
    real_parent.mkdir()
    if POSIX:
        os.chmod(real_parent, 0o751)
    parent_before = _stat_snapshot(real_parent)
    parent_link = tmp_path / "parent-link"
    _require_dir_link(parent_link, real_parent)
    with pytest.raises(MeshctlError) as exc2:
        bootstrap(**_options(tmp_path / "parent-link", parent_link / "state"))
    assert exc2.value.code == "BOOT013"
    assert _stat_snapshot(real_parent) == parent_before
    assert _entry_names(real_parent) == []
    assert not (tmp_path / "parent-link" / "run").exists()
    assert not (tmp_path / "parent-link" / "host-backup").exists()


@pytest.mark.parametrize("child", ["config", "secrets", "volumes"])
def test_pre_existing_managed_child_links_are_rejected_before_any_change(tmp_path, child):
    state = tmp_path / f"state-{child}"
    state.mkdir()
    if POSIX:
        os.chmod(state, 0o755)
    outside = tmp_path / f"outside-{child}"
    outside.mkdir()
    if POSIX:
        os.chmod(outside, 0o751)
    canary = outside / "keep.txt"
    canary.write_text("do not touch\n", encoding="utf-8")
    link = state / child
    _require_dir_link(link, outside)
    state_before = _stat_snapshot(state)
    outside_before = _stat_snapshot(outside)

    with pytest.raises(MeshctlError) as exc:
        bootstrap(**_options(tmp_path / child, state))
    assert exc.value.code == "BOOT013"
    assert link.is_symlink()
    assert _stat_snapshot(state) == state_before
    assert _stat_snapshot(outside) == outside_before
    assert _entry_names(state) == [child]
    assert _entry_names(outside) == ["keep.txt"]
    assert canary.read_text(encoding="utf-8") == "do not touch\n"
    assert not (tmp_path / child / "run").exists()
    assert not (tmp_path / child / "host-backup").exists()


@pytest.mark.parametrize(
    ("parent", "child"),
    [("config", "caddy"), ("secrets", "signing"), ("volumes", "control-data")],
)
def test_pre_existing_nested_managed_links_are_rejected_before_any_change(tmp_path, parent, child):
    state = tmp_path / f"state-{parent}-{child}"
    state.mkdir()
    (state / parent).mkdir()
    if POSIX:
        os.chmod(state, 0o755)
    outside = tmp_path / f"outside-{parent}-{child}"
    outside.mkdir()
    if POSIX:
        os.chmod(outside, 0o751)
    (outside / "keep.txt").write_text("do not touch\n", encoding="utf-8")
    link = state / parent / child
    _require_dir_link(link, outside)
    state_before = _stat_snapshot(state)
    outside_before = _stat_snapshot(outside)

    with pytest.raises(MeshctlError) as exc:
        bootstrap(**_options(tmp_path / f"{parent}-{child}", state))
    assert exc.value.code == "BOOT013"
    assert _stat_snapshot(state) == state_before
    assert _stat_snapshot(outside) == outside_before
    assert _entry_names(state) == [parent]
    assert _entry_names(state / parent) == [child]
    assert _entry_names(outside) == ["keep.txt"]
    assert not (tmp_path / f"{parent}-{child}" / "run").exists()
    assert not (tmp_path / f"{parent}-{child}" / "host-backup").exists()


def test_symlinked_custom_subpath_is_rejected_before_state_root_creation(tmp_path):
    outside = tmp_path / "outside-runtime"
    outside.mkdir()
    if POSIX:
        os.chmod(outside, 0o751)
    outside_before = _stat_snapshot(outside)
    runtime_link = tmp_path / "run-link"
    _require_dir_link(runtime_link, outside)
    state = tmp_path / "state-custom-link"

    with pytest.raises(MeshctlError) as exc:
        bootstrap(**_options(tmp_path / "custom-link", state, runtime_root=runtime_link))
    assert exc.value.code == "BOOT013"
    assert not state.exists()
    assert _stat_snapshot(outside) == outside_before
    assert _entry_names(outside) == []
    assert not (tmp_path / "custom-link" / "host-backup").exists()


def test_custom_subpath_with_unrelated_nonempty_content_is_rejected(tmp_path):
    state = tmp_path / "state-custom-unrelated"
    unrelated = tmp_path / "unrelated-auth"
    unrelated.mkdir()
    (unrelated / "keep.txt").write_text("operator auth data\n", encoding="utf-8")
    if POSIX:
        os.chmod(unrelated, 0o755)
    before = _stat_snapshot(unrelated)

    with pytest.raises(MeshctlError) as exc:
        bootstrap(**_options(tmp_path / "custom-unrelated", state, auth_secrets_dir=unrelated))
    assert exc.value.code == "BOOT013"
    assert not state.exists()
    assert _stat_snapshot(unrelated) == before
    assert _entry_names(unrelated) == ["keep.txt"]
    assert not (tmp_path / "custom-unrelated" / "run").exists()
    assert not (tmp_path / "custom-unrelated" / "host-backup").exists()


def test_existing_empty_state_root_is_allowed(tmp_path):
    state = tmp_path / "empty-state"
    state.mkdir()
    if POSIX:
        os.chmod(state, 0o755)

    rep = bootstrap(**_options(tmp_path, state))
    assert rep.report["mode"] == "applied"
    assert (state / "config").is_dir()
    assert (state / "volumes" / "control-data").is_dir()
    assert (state / "secrets" / "master.key").is_file()
    assert (state / "volumes" / "auth-secrets" / "admin.verifier").is_file()
    if POSIX:
        assert stat.S_IMODE(state.lstat().st_mode) == 0o700
        assert stat.S_IMODE((state / "config").lstat().st_mode) == 0o750
        assert stat.S_IMODE((state / "volumes").lstat().st_mode) == 0o700


def test_idempotent_reentry_and_legacy_layout_are_compatible(tmp_path, repo, example_dep):
    state = tmp_path / "state"
    backup = tmp_path / "host-backup"
    run_root = tmp_path / "run"
    dep_path = repo / "deploy" / "deployment.example.toml"
    common = dict(
        deployment_path=dep_path,
        deployment=example_dep,
        state_root=state,
        backup_key_dir=backup,
        runtime_root=run_root,
        manage_groups=False,
    )
    bootstrap(
        **common,
        apply=True,
        admin_password=ADMIN_PASSWORD,
        with_egress=True,
        with_totp=True,
    )
    tracked = [
        state / "secrets" / "master.key",
        state / "volumes" / "auth-secrets" / "admin.verifier",
        state / "volumes" / "auth-secrets" / "admin.totp",
        *sorted((state / "secrets" / "signing").glob("*.key")),
        *sorted(backup.glob("backup-signing-*.key")),
    ]
    before = {path: path.read_bytes() for path in tracked}

    # Old deployments may already have the firewall runtime directory and the
    # legacy stats token; bootstrap must not reject or remove them.
    (run_root / "firewall").mkdir()
    (run_root / "firewall" / "check.sock").write_text("synthetic\n", encoding="utf-8")
    (state / "secrets" / "egress-proxy").mkdir()
    (state / "secrets" / "egress-proxy" / "stats.secret").write_text("synthetic\n", encoding="utf-8")
    (state / "secrets" / "egress.service_token").write_text("synthetic-legacy-token\n", encoding="utf-8")

    if POSIX:
        os.chmod(state, 0o755)
        os.chmod(state / "config", 0o755)
        os.chmod(state / "secrets", 0o755)
        os.chmod(state / "config" / "headscale", 0o700)
        os.chmod(state / "config" / "headscale" / "config.yaml", 0o600)
        os.chmod(state / "volumes" / "control-data", 0o755)

    second = bootstrap(
        **common,
        apply=True,
        admin_password=None,
        with_egress=True,
        with_totp=False,
    )
    assert second.report["mode"] == "applied"
    for path, content in before.items():
        assert path.read_bytes() == content, path
    assert (run_root / "firewall" / "check.sock").read_text(encoding="utf-8") == "synthetic\n"
    assert (state / "secrets" / "egress-proxy" / "stats.secret").read_text(encoding="utf-8") == "synthetic\n"
    assert (state / "secrets" / "egress.service_token").read_text(encoding="utf-8") == "synthetic-legacy-token\n"
    if POSIX:
        assert stat.S_IMODE(state.lstat().st_mode) == 0o700
        assert stat.S_IMODE((state / "config").lstat().st_mode) == 0o750
        assert stat.S_IMODE((state / "secrets").lstat().st_mode) == 0o700
        assert stat.S_IMODE((state / "config" / "headscale").lstat().st_mode) == 0o750
        assert stat.S_IMODE((state / "config" / "headscale" / "config.yaml").lstat().st_mode) == 0o640
        assert stat.S_IMODE((state / "volumes" / "control-data").lstat().st_mode) == 0o700


def test_custom_subpaths_outside_state_root_work_and_reenter(tmp_path):
    state = tmp_path / "state-custom-out"
    auth = tmp_path / "custom-auth"
    backup = tmp_path / "custom-backup"
    run_root = tmp_path / "custom-run"
    tls = tmp_path / "custom-tls"
    run_root.mkdir()
    tls.mkdir()
    if POSIX:
        os.chmod(run_root, 0o755)
        os.chmod(tls, 0o755)
    common = dict(
        state_root=state,
        auth_secrets_dir=auth,
        backup_key_dir=backup,
        runtime_root=run_root,
        egress_tls_dir=tls,
        manage_groups=False,
    )
    first = bootstrap(
        **common,
        apply=True,
        admin_password=ADMIN_PASSWORD,
        with_egress=True,
        with_totp=True,
    )
    assert first.report["mode"] == "applied"
    assert (auth / "admin.verifier").is_file()
    assert (auth / "admin.totp").is_file()
    assert list(backup.glob("backup-signing-*.key"))
    assert list(backup.glob("backup-signing-*.pub.json"))
    assert (run_root / "control").is_dir()
    assert (run_root / "egress" / "proxy").is_dir()
    assert (tls / "pins.json").is_file()
    assert (tls / "hy2" / "key.pem").is_file()
    assert (tls / "metrics" / "key.pem").is_file()
    assert not (state / "volumes" / "auth-secrets").exists()

    tracked = [
        state / "secrets" / "master.key",
        auth / "admin.verifier",
        *sorted(backup.glob("backup-signing-*.key")),
        tls / "hy2" / "key.pem",
    ]
    before = {path: path.read_bytes() for path in tracked}
    second = bootstrap(**common, apply=True, admin_password=None, with_egress=True, with_totp=False)
    assert second.report["mode"] == "applied"
    for path, content in before.items():
        assert path.read_bytes() == content, path


def test_custom_subpaths_inside_state_root_work_and_reenter(tmp_path):
    state = tmp_path / "state-custom-in"
    auth = state / "custom" / "auth"
    backup = state / "host-backup"
    run_root = state / "custom" / "run"
    tls = state / "custom-tls"
    common = dict(
        state_root=state,
        auth_secrets_dir=auth,
        backup_key_dir=backup,
        runtime_root=run_root,
        egress_tls_dir=tls,
        manage_groups=False,
    )
    first = bootstrap(
        **common,
        apply=True,
        admin_password=ADMIN_PASSWORD,
        with_egress=True,
        with_totp=True,
    )
    assert first.report["mode"] == "applied"
    assert (auth / "admin.verifier").is_file()
    assert (run_root / "egress" / "proxy").is_dir()
    assert list(backup.glob("backup-signing-*.pub.json"))
    assert (tls / "pins.json").is_file()
    assert _entry_names(state / "custom") == ["auth", "run"]
    assert _entry_names(state / "custom" / "run") == ["control", "egress"]

    tracked = state / "secrets" / "master.key"
    before = tracked.read_bytes()
    second = bootstrap(**common, apply=True, admin_password=None, with_egress=True, with_totp=False)
    assert second.report["mode"] == "applied"
    assert tracked.read_bytes() == before
