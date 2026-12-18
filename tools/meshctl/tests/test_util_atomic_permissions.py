"""Hardening tests for secure atomic writes and strict POSIX owner/mode checks."""

from __future__ import annotations

import os
import stat

import pytest

from meshctl import util
from meshctl.util import atomic_write_bytes, ensure_dir


def test_atomic_write_temp_has_target_mode_before_write_completes(tmp_path, monkeypatch):
    target = tmp_path / "secret.txt"
    target.write_bytes(b"old")
    seen: list[tuple[bytes, int | None]] = []
    real_fsync = os.fsync

    def spy_fsync(fd: int) -> None:
        temps = [p for p in tmp_path.iterdir() if p.name.startswith(".secret.txt.tmp-")]
        if temps:
            assert len(temps) == 1
            entry = temps[0]
            mode = None if os.name == "nt" else stat.S_IMODE(entry.lstat().st_mode)
            seen.append((entry.read_bytes(), mode))
        real_fsync(fd)

    monkeypatch.setattr(util.os, "fsync", spy_fsync)
    atomic_write_bytes(target, b"new-secret", mode=0o400)
    assert seen == [(b"new-secret", None if os.name == "nt" else 0o400)]
    assert target.read_bytes() == b"new-secret"
    if os.name != "nt":
        assert stat.S_IMODE(target.stat().st_mode) == 0o400
    assert not list(tmp_path.glob(".secret.txt.tmp-*"))


def test_atomic_write_cleans_temp_on_replace_error_and_preserves_target(tmp_path, monkeypatch):
    target = tmp_path / "secret.txt"
    target.write_bytes(b"old")

    def fail_replace(_src, _dst):
        raise OSError("replace failed")

    monkeypatch.setattr(util.os, "replace", fail_replace)
    with pytest.raises(OSError):
        atomic_write_bytes(target, b"new", mode=0o600, create_parents=False)
    assert target.read_bytes() == b"old"
    assert not list(tmp_path.glob(".secret.txt.tmp-*"))


@pytest.mark.skipif(os.name == "nt", reason="POSIX uid/gid semantics")
def test_atomic_write_strict_permissions_succeeds_for_current_owner(tmp_path):
    target = tmp_path / "secret.txt"
    atomic_write_bytes(
        target,
        b"new",
        mode=0o600,
        uid=os.getuid(),
        gid=os.getgid(),
        create_parents=False,
        strict_permissions=True,
    )
    assert target.read_bytes() == b"new"
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
    assert (target.stat().st_uid, target.stat().st_gid) == (os.getuid(), os.getgid())


@pytest.mark.skipif(os.name == "nt", reason="POSIX uid/gid semantics")
def test_ensure_dir_strict_permissions_succeeds_for_current_owner(tmp_path):
    directory = tmp_path / "caddy"
    ensure_dir(
        directory,
        mode=0o700,
        uid=os.getuid(),
        gid=os.getgid(),
        strict_permissions=True,
    )
    assert stat.S_IMODE(directory.stat().st_mode) == 0o700
    assert (directory.stat().st_uid, directory.stat().st_gid) == (os.getuid(), os.getgid())


@pytest.mark.skipif(
    os.name == "nt" or (hasattr(os, "geteuid") and os.geteuid() == 0),
    reason="requires non-root POSIX to exercise strict owner checks",
)
def test_atomic_write_strict_permissions_fails_without_replacing_old_file(tmp_path):
    target = tmp_path / "secret.txt"
    target.write_bytes(b"old")
    with pytest.raises(PermissionError):
        atomic_write_bytes(
            target,
            b"new",
            mode=0o400,
            uid=20001,
            gid=20001,
            create_parents=False,
            strict_permissions=True,
        )
    assert target.read_bytes() == b"old"
    assert not list(tmp_path.glob(".secret.txt.tmp-*"))


@pytest.mark.skipif(
    os.name == "nt" or (hasattr(os, "geteuid") and os.geteuid() == 0),
    reason="requires non-root POSIX to exercise strict owner checks",
)
def test_ensure_dir_strict_permissions_fails_when_chown_ineffective(tmp_path):
    directory = tmp_path / "caddy"
    with pytest.raises(PermissionError):
        ensure_dir(
            directory,
            mode=0o700,
            uid=20001,
            gid=20001,
            strict_permissions=True,
        )
    assert not directory.exists()
