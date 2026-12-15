"""Focused security regression tests for backup hooks and in-memory packing."""

from __future__ import annotations

import io
import os
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest

from meshctl import backup as backup_module
from meshctl.util import MeshctlError

BACKUP_ID = "a" * 32


def assert_sanitized(exc: MeshctlError, canaries: list[str]) -> None:
    assert exc.code == "BAK010"
    for canary in canaries:
        assert canary not in exc.message
        assert canary not in exc.hint
        assert canary not in str(exc)
    assert exc.__cause__ is None
    assert exc.__context__ is None


def test_pack_and_encrypt_never_writes_visible_plaintext_tar(tmp_path: Path, monkeypatch) -> None:
    root = tmp_path / "backups"
    root.mkdir()
    staging = root / f".staging-{BACKUP_ID}-1234"
    (staging / "secrets").mkdir(parents=True)
    if os.name != "nt":
        staging.chmod(0o700)
    canary = "SYNTHETIC-PACK-PLAINTEXT-7f3a1c"
    (staging / "secrets" / "note.txt").write_text(canary, encoding="utf-8")
    key = bytes(range(32))
    out_path = root / f"backup-{BACKUP_ID}-single-host.tar.gz.enc"

    original_encrypt = backup_module.encrypt_blob
    seen_entries: list[str] = []

    def capture_encrypt(enc_key, plaintext, *, backup_id: str, node: str):
        seen_entries.extend(sorted(path.name for path in root.iterdir()))
        assert plaintext.startswith(b"\x1f\x8b")
        return original_encrypt(enc_key, plaintext, backup_id=backup_id, node=node)

    monkeypatch.setattr(backup_module, "encrypt_blob", capture_encrypt)
    result = backup_module.pack_and_encrypt(staging, out_path, key, backup_id=BACKUP_ID, node="single-host")

    assert seen_entries == [staging.name]
    assert sorted(path.name for path in root.iterdir()) == sorted([staging.name, out_path.name])
    assert not list(root.glob(".payload*"))
    assert canary.encode("utf-8") not in out_path.read_bytes()
    assert result["plaintext_size"] > 0
    plaintext = backup_module.decrypt_blob(
        key,
        out_path.read_bytes(),
        backup_id=BACKUP_ID,
        node="single-host",
    )
    with tarfile.open(fileobj=io.BytesIO(plaintext), mode="r:gz") as tar:
        member = tar.getmember("secrets/note.txt")
        extracted = tar.extractfile(member)
        assert extracted is not None
        assert extracted.read().decode("utf-8") == canary


def test_pack_and_encrypt_failure_leaves_no_plaintext_residue(tmp_path: Path, monkeypatch) -> None:
    root = tmp_path / "backups"
    root.mkdir()
    staging = root / f".staging-{BACKUP_ID}-1234"
    staging.mkdir()
    (staging / "data.txt").write_text("SYNTHETIC-CRASH-CONTENT-22aa", encoding="utf-8")
    out_path = root / f"backup-{BACKUP_ID}-single-host.tar.gz.enc"

    def fail_encrypt(*args, **kwargs):
        raise RuntimeError("SYNTHETIC-RAW-PACK-EXCEPTION-5e6f")

    monkeypatch.setattr(backup_module, "encrypt_blob", fail_encrypt)
    with pytest.raises(RuntimeError):
        backup_module.pack_and_encrypt(staging, out_path, bytes(range(32)), backup_id=BACKUP_ID, node="single-host")
    assert not out_path.exists()
    assert sorted(path.name for path in root.iterdir()) == [staging.name]
    assert not list(root.glob(".payload*"))
    assert not list(root.glob(".*.tmp-*"))


def test_run_hook_discards_child_streams_without_capture(monkeypatch) -> None:
    captured: dict[str, object] = {}

    def fake_run(argv, **kwargs):
        captured["argv"] = argv
        captured.update(kwargs)
        return subprocess.CompletedProcess(argv, 0)

    monkeypatch.setattr(backup_module.subprocess, "run", fake_run)
    backup_module._run_hook('"synthetic-hook"')
    assert captured["stdout"] is subprocess.DEVNULL
    assert captured["stderr"] is subprocess.DEVNULL
    assert captured["stdin"] is subprocess.DEVNULL
    assert "capture_output" not in captured
    assert "text" not in captured


def test_run_hook_nonzero_failure_is_sanitized(tmp_path: Path, capfd) -> None:
    canary_arg = "SYNTHETIC-HOOK-ARG-91cd"
    canary_out = "SYNTHETIC-HOOK-STDOUT-7b2c"
    canary_err = "SYNTHETIC-HOOK-STDERR-4d8e"
    script = tmp_path / "failing_hook.py"
    script.write_text(
        "import sys\n"
        f"print({canary_out!r})\n"
        f"print({canary_err!r}, file=sys.stderr)\n"
        "sys.exit(7)\n",
        encoding="utf-8",
    )
    cmd = f'"{sys.executable}" "{script}" "{canary_arg}"'
    with pytest.raises(MeshctlError) as exc:
        backup_module._run_hook(cmd, timeout=5)
    assert exc.value.exit_code == 1
    assert_sanitized(exc.value, [canary_arg, canary_out, canary_err, str(script), str(sys.executable)])
    out, err = capfd.readouterr()
    assert canary_out not in out + err
    assert canary_err not in out + err
    assert canary_arg not in out + err


def test_run_hook_timeout_is_sanitized(tmp_path: Path, capfd) -> None:
    canary_arg = "SYNTHETIC-HOOK-TIMEOUT-ARG-a8c0"
    script = tmp_path / "slow_hook.py"
    script.write_text(
        "import sys, time\n"
        "print('SYNTHETIC-HOOK-TIMEOUT-OUTPUT', flush=True)\n"
        "print('SYNTHETIC-HOOK-TIMEOUT-ERROR', file=sys.stderr, flush=True)\n"
        "time.sleep(5)\n",
        encoding="utf-8",
    )
    cmd = f'"{sys.executable}" "{script}" "{canary_arg}"'
    with pytest.raises(MeshctlError) as exc:
        backup_module._run_hook(cmd, timeout=0.2)
    assert exc.value.exit_code == 1
    assert_sanitized(
        exc.value,
        [
            canary_arg,
            "SYNTHETIC-HOOK-TIMEOUT-OUTPUT",
            "SYNTHETIC-HOOK-TIMEOUT-ERROR",
            str(script),
            str(sys.executable),
        ],
    )
    out, err = capfd.readouterr()
    assert "SYNTHETIC-HOOK-TIMEOUT-OUTPUT" not in out + err
    assert "SYNTHETIC-HOOK-TIMEOUT-ERROR" not in out + err
    assert canary_arg not in out + err


def test_run_hook_missing_program_is_sanitized(tmp_path: Path) -> None:
    canary = "SYNTHETIC-MISSING-EXECUTABLE-cc41"
    missing = tmp_path / canary
    with pytest.raises(MeshctlError) as exc:
        backup_module._run_hook(f'"{missing}" "arg"', timeout=5)
    assert exc.value.exit_code == 1
    assert_sanitized(exc.value, [canary, str(missing), str(tmp_path)])


def test_run_hook_invalid_and_empty_commands_are_sanitized() -> None:
    canary = "SYNTHETIC-INVALID-HOOK-QUOTE-39ab"
    with pytest.raises(MeshctlError) as exc:
        backup_module._run_hook(f'"{canary}')
    assert exc.value.exit_code == 2
    assert_sanitized(exc.value, [canary])
    with pytest.raises(MeshctlError) as empty:
        backup_module._run_hook("   ")
    assert empty.value.exit_code == 2
    assert empty.value.message == "empty hook command"
    assert empty.value.__cause__ is None
    assert empty.value.__context__ is None


@pytest.mark.parametrize(
    "error",
    [
        subprocess.TimeoutExpired(["SYNTHETIC-RAW-TIMEOUT-CANARY"], timeout=1, output="SYNTHETIC-RAW-OUT", stderr="SYNTHETIC-RAW-ERR"),
        FileNotFoundError("SYNTHETIC-RAW-OS-ERROR-CANARY"),
        OSError("SYNTHETIC-RAW-OTHER-OS-CANARY"),
    ],
)
def test_run_hook_raw_exceptions_are_never_chained_or_exposed(monkeypatch, error: Exception) -> None:
    def raise_error(*args, **kwargs):
        raise error

    monkeypatch.setattr(backup_module.subprocess, "run", raise_error)
    with pytest.raises(MeshctlError) as exc:
        backup_module._run_hook('"SYNTHETIC-CMD-CANARY"')
    assert exc.value.exit_code == 1
    assert_sanitized(
        exc.value,
        [
            "SYNTHETIC-CMD-CANARY",
            "SYNTHETIC-RAW-TIMEOUT-CANARY",
            "SYNTHETIC-RAW-OUT",
            "SYNTHETIC-RAW-ERR",
            "SYNTHETIC-RAW-OS-ERROR-CANARY",
            "SYNTHETIC-RAW-OTHER-OS-CANARY",
        ],
    )
