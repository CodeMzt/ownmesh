"""Offline crash/abort and Headscale quiesce safety tests for backup_create/abort."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import pytest
from conftest import FakeOpsServer, make_control_db, make_headscale_db
from typer.testing import CliRunner

from meshctl import backup as backup_module
from meshctl import backup_session
from meshctl.backup import backup_abort, backup_create
from meshctl.cli import app
from meshctl.util import MeshctlError

runner = CliRunner()
BACKUP_ID = "a" * 32


def prepare_single_host(state_env) -> None:
    make_control_db(state_env.control_db, inventory_rev=7, master_epoch=1)
    make_headscale_db(state_env.headscale_db_dir / "state.sqlite")


def make_hook(
    tmp_path: Path,
    name: str,
    log_path: Path,
    action: str,
    *,
    exit_code: int = 0,
    fail_first: int = 0,
) -> str:
    script = tmp_path / f"{name}.py"
    counter = tmp_path / f"{name}.count"
    script.write_text(
        "import sys\n"
        "from pathlib import Path\n"
        f"log = Path({str(log_path)!r})\n"
        f"counter = Path({str(counter)!r})\n"
        "with log.open('a', encoding='utf-8') as fh:\n"
        f"    fh.write({action!r} + '\\n')\n"
        f"if {fail_first!r}:\n"
        "    n = int(counter.read_text()) if counter.exists() else 0\n"
        "    counter.write_text(str(n + 1))\n"
        f"    if n < {fail_first!r}:\n"
        "        sys.exit(3)\n"
        f"sys.exit({exit_code!r})\n",
        encoding="utf-8",
    )
    return f'"{sys.executable}" "{script}"'


def hook_log(tmp_path: Path) -> list[str]:
    path = tmp_path / "hooks.log"
    return path.read_text(encoding="utf-8").splitlines() if path.exists() else []


def seed_session(
    state_env,
    backup_dir: Path,
    *,
    backup_id: str = BACKUP_ID,
    node: str = "single-host",
    freeze_id: str = "f" * 32,
    ops_url: str,
    start_cmd: str | None = None,
    quiesce_required: bool = True,
    freeze_attempted: bool = True,
    freeze_thawed: bool = False,
    quiesce_attempted: bool = True,
    headscale_started: bool = False,
    phase: str = "needs_abort",
) -> dict:
    backup_dir.mkdir(parents=True, exist_ok=True)
    doc = backup_session.new_session(
        backup_id=backup_id,
        node=node,
        freeze_id=freeze_id,
        state_root=state_env.state,
        ops_url=ops_url,
        start_cmd=start_cmd,
        quiesce_required=quiesce_required,
        freeze_attempted=freeze_attempted,
        phase="started",
    )
    backup_session.write_session(backup_dir, doc)
    backup_session.acquire_lock(backup_dir, backup_id=backup_id, node=node)
    return backup_session.update_session(
        backup_dir,
        doc,
        phase=phase,
        freeze_attempted=freeze_attempted,
        freeze_thawed=freeze_thawed,
        quiesce_attempted=quiesce_attempted,
        headscale_started=headscale_started,
    )


def touch_partial(backup_dir: Path, backup_id: str = BACKUP_ID, node: str = "single-host", pid: int | None = None) -> dict[str, Path]:
    pid = os.getpid() if pid is None else pid
    staging = backup_dir / f".staging-{backup_id}-{pid}"
    staging.mkdir(parents=True, exist_ok=True)
    (staging / "partial").write_text("partial", encoding="utf-8")
    payload = backup_dir / f".payload-{backup_id}.tar.gz"
    payload.write_bytes(b"partial-payload")
    artifact = backup_dir / f"backup-{backup_id}-{node}.tar.gz.enc"
    artifact.write_bytes(b"partial-artifact")
    return {"staging": staging, "payload": payload, "artifact": artifact}


def base_state_args(state_env) -> dict:
    return {
        "backup_dir": state_env.tmp / "backups",
        "state_root": state_env.state,
    }


def create_state_args(state_env) -> dict:
    return {**base_state_args(state_env), "backup_key_dir": state_env.backup_key_dir}


def test_no_hooks_dev_snapshot_is_explicitly_marked(state_env) -> None:
    prepare_single_host(state_env)
    args = create_state_args(state_env)
    report = backup_create(**args, skip_freeze=True, backup_id="1" * 32)
    assert report["steps"]["headscale_db"]["development_only_unquiesced"] is True
    assert report["manifest_doc"]["headscale_snapshot"]["development_only_unquiesced"] is True
    assert report["manifest_doc"]["headscale_snapshot"]["quiesced"] is False
    assert any("DEVELOPMENT ONLY" in warning for warning in report["warnings"])
    assert not (args["backup_dir"] / ".backup-session.json").exists()
    assert not (args["backup_dir"] / ".backup.lock").exists()


def test_quiesce_without_start_rejected_before_stop_and_cleans_session(state_env, tmp_path: Path) -> None:
    prepare_single_host(state_env)
    args = create_state_args(state_env)
    quiesce_cmd = make_hook(tmp_path, "quiesce", tmp_path / "hooks.log", "stop")
    with FakeOpsServer() as server:
        with pytest.raises(MeshctlError) as exc:
            backup_create(
                **args,
                ops_url=server.url,
                ops_token=server.expected_token,
                headscale_quiesce_cmd=quiesce_cmd,
            )
        assert exc.value.code == "BAK010"
        assert server.paths() == ["/ops/v1/maintenance/freeze", "/ops/v1/maintenance/thaw"]
    assert hook_log(tmp_path) == []
    assert not (args["backup_dir"] / ".backup-session.json").exists()
    assert not (args["backup_dir"] / ".backup.lock").exists()
    assert not list(args["backup_dir"].glob(".staging-*"))
    assert not list(args["backup_dir"].glob("backup-*"))


def test_start_without_quiesce_rejected_without_side_effects(state_env, tmp_path: Path) -> None:
    prepare_single_host(state_env)
    args = create_state_args(state_env)
    start_cmd = make_hook(tmp_path, "start", tmp_path / "hooks.log", "start")
    with pytest.raises(MeshctlError) as exc:
        backup_create(**args, skip_freeze=True, backup_id=BACKUP_ID, headscale_start_cmd=start_cmd)
    assert exc.value.code == "BAK010"
    assert hook_log(tmp_path) == []
    assert not (args["backup_dir"] / ".backup-session.json").exists()
    assert not (args["backup_dir"] / ".backup.lock").exists()


def test_stop_failure_restarts_headscale_and_cleans_session(state_env, tmp_path: Path) -> None:
    prepare_single_host(state_env)
    args = create_state_args(state_env)
    quiesce_cmd = make_hook(tmp_path, "quiesce", tmp_path / "hooks.log", "stop", exit_code=3)
    start_cmd = make_hook(tmp_path, "start", tmp_path / "hooks.log", "start")
    with FakeOpsServer() as server:
        with pytest.raises(MeshctlError) as exc:
            backup_create(
                **args,
                ops_url=server.url,
                ops_token=server.expected_token,
                headscale_quiesce_cmd=quiesce_cmd,
                headscale_start_cmd=start_cmd,
            )
        assert exc.value.code == "BAK010"
        assert server.paths() == ["/ops/v1/maintenance/freeze", "/ops/v1/maintenance/thaw"]
    assert hook_log(tmp_path) == ["stop", "start"]
    assert not (args["backup_dir"] / ".backup-session.json").exists()
    assert not (args["backup_dir"] / ".backup.lock").exists()
    assert not list(args["backup_dir"].glob(".staging-*"))
    assert not list(args["backup_dir"].glob("backup-*"))


def test_start_failure_retains_record_then_abort_recovers_idempotently(state_env, tmp_path: Path) -> None:
    prepare_single_host(state_env)
    args = create_state_args(state_env)
    quiesce_cmd = make_hook(tmp_path, "quiesce", tmp_path / "hooks.log", "stop")
    # Fail the immediate and finally restart attempts during backup_create; abort's
    # third start invocation succeeds.
    start_cmd = make_hook(tmp_path, "start", tmp_path / "hooks.log", "start", fail_first=2)
    with FakeOpsServer() as server:
        with pytest.raises(MeshctlError) as exc:
            backup_create(
                **args,
                ops_url=server.url,
                ops_token=server.expected_token,
                headscale_quiesce_cmd=quiesce_cmd,
                headscale_start_cmd=start_cmd,
            )
        assert exc.value.code == "BAK010"
        assert (args["backup_dir"] / ".backup-session.json").is_file()
        assert (args["backup_dir"] / ".backup.lock").is_file()
        session = backup_session.read_session(args["backup_dir"])
        assert session is not None and session["phase"] == "needs_abort"
        assert session["freeze_thawed"] is True
        result = backup_abort(
            **args,
            ops_url=server.url,
            ops_token=server.expected_token,
            headscale_start_cmd=start_cmd,
        )
        assert result["ok"] is True and result["aborted"] is True
        assert result["restarted_headscale"] is True
        assert "restarted_headscale" in result["actions"]
        assert server.paths() == ["/ops/v1/maintenance/freeze", "/ops/v1/maintenance/thaw"]
        # Already thawed before crash is recorded; abort must not call thaw again.
        assert len(server.paths()) == 2
        assert hook_log(tmp_path) == ["stop", "start", "start", "start"]
        again = backup_abort(
            **args,
            ops_url=server.url,
            ops_token=server.expected_token,
            headscale_start_cmd=start_cmd,
        )
        assert again["ok"] is True and again["aborted"] is False and again["already_clean"] is True
        assert server.paths() == ["/ops/v1/maintenance/freeze", "/ops/v1/maintenance/thaw"]
    assert not (args["backup_dir"] / ".backup-session.json").exists()
    assert not (args["backup_dir"] / ".backup.lock").exists()


def test_abort_recovers_crashed_session_thaw_start_cleanup_and_preserves_previous_backups(
    state_env, tmp_path: Path
) -> None:
    args = create_state_args(state_env)
    backup_dir = args["backup_dir"]
    # An unrelated completed backup must remain byte-for-byte untouched.
    previous = backup_create(
        **args,
        skip_freeze=True,
        backup_id="9" * 32,
        skip_headscale=True,
    )
    previous_files = {
        key: Path(previous[key]).read_bytes()
        for key in ("artifact", "manifest", "signature")
    }
    start_cmd = make_hook(tmp_path, "start", tmp_path / "hooks.log", "start")
    with FakeOpsServer() as server:
        seed_session(
            state_env,
            backup_dir,
            backup_id=BACKUP_ID,
            ops_url=server.url,
            start_cmd=start_cmd,
            quiesce_required=True,
            freeze_attempted=True,
            quiesce_attempted=True,
            phase="needs_abort",
        )
        partial = touch_partial(backup_dir)
        result = backup_abort(
            **args,
            ops_url=server.url,
            ops_token=server.expected_token,
            headscale_start_cmd=start_cmd,
        )
        assert result["ok"] is True and result["aborted"] is True
        assert result["thawed"] is True and result["restarted_headscale"] is True
        assert server.paths() == ["/ops/v1/maintenance/thaw"]
        assert hook_log(tmp_path) == ["start"]
    for path in partial.values():
        assert not path.exists()
    assert not (backup_dir / ".backup-session.json").exists()
    assert not (backup_dir / ".backup.lock").exists()
    for key, content in previous_files.items():
        assert Path(previous[key]).read_bytes() == content
    again = backup_abort(
        **args,
        ops_url="http://127.0.0.1:1",
        headscale_start_cmd=start_cmd,
    )
    assert again["ok"] is True and again["aborted"] is False and again["already_clean"] is True


def test_abort_active_session_is_rejected_without_side_effects(state_env, tmp_path: Path) -> None:
    args = base_state_args(state_env)
    start_cmd = make_hook(tmp_path, "start", tmp_path / "hooks.log", "start")
    with FakeOpsServer() as server:
        seed_session(
            state_env,
            args["backup_dir"],
            ops_url=server.url,
            start_cmd=start_cmd,
            phase="quiescing",
            freeze_thawed=False,
        )
        partial = touch_partial(args["backup_dir"])
        with pytest.raises(MeshctlError) as exc:
            backup_abort(
                **args,
                ops_url=server.url,
                ops_token=server.expected_token,
                headscale_start_cmd=start_cmd,
            )
        assert exc.value.code == "BAK084"
        assert server.paths() == []
        assert hook_log(tmp_path) == []
    assert all(path.exists() for path in partial.values())
    assert (args["backup_dir"] / ".backup-session.json").is_file()
    assert (args["backup_dir"] / ".backup.lock").is_file()


def test_abort_rejects_config_mismatch_and_unknown_lock(state_env, tmp_path: Path) -> None:
    args = base_state_args(state_env)
    trusted_start = make_hook(tmp_path, "start", tmp_path / "hooks.log", "start")
    wrong_start = make_hook(tmp_path, "wrong", tmp_path / "wrong.log", "wrong-start")
    with FakeOpsServer() as server:
        seed_session(
            state_env,
            args["backup_dir"],
            ops_url=server.url,
            start_cmd=trusted_start,
            phase="needs_abort",
        )
        partial = touch_partial(args["backup_dir"])
        with pytest.raises(MeshctlError) as exc:
            backup_abort(
                **args,
                ops_url=server.url,
                ops_token=server.expected_token,
                headscale_start_cmd=wrong_start,
            )
        assert exc.value.code == "BAK087"
        assert server.paths() == [] and hook_log(tmp_path) == []
        assert all(path.exists() for path in partial.values())
        for kwargs in (
            {"state_root": tmp_path / "other-state"},
            {"ops_url": "http://127.0.0.1:1"},
        ):
            request = {
                "backup_dir": args["backup_dir"],
                "state_root": args["state_root"],
                "ops_url": server.url,
                "ops_token": server.expected_token,
                "headscale_start_cmd": trusted_start,
                **kwargs,
            }
            with pytest.raises(MeshctlError) as mismatch:
                backup_abort(**request)
            assert mismatch.value.code == "BAK087"
            assert server.paths() == [] and hook_log(tmp_path) == []
    # Unknown/old-format lock without journal is rejected and preserved.
    other = tmp_path / "unknown-lock"
    other.mkdir()
    (other / ".backup.lock").write_text("pid=1 started_at=2026-01-01T00:00:00Z\n", encoding="utf-8")
    with pytest.raises(MeshctlError) as exc2:
        backup_abort(
            backup_dir=other,
            state_root=state_env.state,
            ops_url="http://127.0.0.1:1",
        )
    assert exc2.value.code == "BAK082"
    assert (other / ".backup.lock").read_text(encoding="utf-8").startswith("pid=1 ")


def test_abort_rejects_malicious_journal_fields_without_executing_or_deleting(state_env, tmp_path: Path) -> None:
    args = base_state_args(state_env)
    backup_dir = args["backup_dir"]
    backup_dir.mkdir(parents=True)
    outside = tmp_path / "outside-sentinel"
    outside.write_text("keep", encoding="utf-8")
    hook_calls = tmp_path / "hooks.log"
    malicious = {
        "version": 1,
        "backup_id": BACKUP_ID,
        "node": "single-host",
        "pid": 999999,
        "started_at": "2026-01-01T00:00:00Z",
        "phase": "needs_abort",
        "freeze_id": "f" * 32,
        "freeze_attempted": True,
        "freeze_thawed": False,
        "quiesce_required": True,
        "quiesce_attempted": True,
        "headscale_started": False,
        "start_cmd_sha256": "1" * 64,
        "state_root_sha256": "2" * 64,
        "ops_url_sha256": "3" * 64,
        "config_sha256": "4" * 64,
        "start_cmd": f'"{sys.executable}" -c "open(r\\\'{hook_calls}\\\', \\\'w\\\').write(1)"',
        "ops_url": "http://127.0.0.1:1",
        "paths": ["../outside-sentinel"],
    }
    (backup_dir / ".backup-session.json").write_text(json.dumps(malicious), encoding="utf-8")
    (backup_dir / ".backup.lock").write_text(
        f"pid=999999 backup_id={BACKUP_ID} node=single-host started_at=2026-01-01T00:00:00Z\n",
        encoding="utf-8",
    )
    with pytest.raises(MeshctlError) as exc:
        backup_abort(
            backup_dir=backup_dir,
            state_root=state_env.state,
            ops_url="http://127.0.0.1:1",
            headscale_start_cmd="true",
        )
    assert exc.value.code == "BAK081"
    assert not hook_calls.exists()
    assert outside.read_text(encoding="utf-8") == "keep"
    assert (backup_dir / ".backup-session.json").exists()
    assert (backup_dir / ".backup.lock").exists()


def test_abort_failure_retains_record_until_retry_succeeds(state_env, tmp_path: Path) -> None:
    args = base_state_args(state_env)
    start_cmd = make_hook(tmp_path, "start", tmp_path / "hooks.log", "start")
    with FakeOpsServer() as server:
        server.thaw_status = 503
        seed_session(
            state_env,
            args["backup_dir"],
            ops_url=server.url,
            start_cmd=start_cmd,
            phase="needs_abort",
        )
        partial = touch_partial(args["backup_dir"])
        with pytest.raises(MeshctlError) as exc:
            backup_abort(
                **args,
                ops_url=server.url,
                ops_token=server.expected_token,
                headscale_start_cmd=start_cmd,
            )
        assert exc.value.code == "OPS503"
        assert hook_log(tmp_path) == []
        assert all(path.exists() for path in partial.values())
        assert (args["backup_dir"] / ".backup-session.json").is_file()
        assert (args["backup_dir"] / ".backup.lock").is_file()
        server.thaw_status = 200
        result = backup_abort(
            **args,
            ops_url=server.url,
            ops_token=server.expected_token,
            headscale_start_cmd=start_cmd,
        )
        assert result["ok"] is True and result["aborted"] is True
        assert result["thawed"] is True and result["restarted_headscale"] is True
        assert server.paths() == ["/ops/v1/maintenance/thaw", "/ops/v1/maintenance/thaw"]
        assert hook_log(tmp_path) == ["start"]
        assert all(not path.exists() for path in partial.values())
        assert not (args["backup_dir"] / ".backup-session.json").exists()
        assert not (args["backup_dir"] / ".backup.lock").exists()


def test_abort_and_create_protect_published_signed_backups(state_env) -> None:
    args = create_state_args(state_env)
    backup_dir = args["backup_dir"]
    report = backup_create(
        **args,
        skip_freeze=True,
        backup_id=BACKUP_ID,
        skip_headscale=True,
    )
    existing = {key: Path(report[key]).read_bytes() for key in ("artifact", "manifest", "signature")}
    # A journal/lock left around a published backup must not cause its deletion.
    seed_session(
        state_env,
        backup_dir,
        backup_id=BACKUP_ID,
        ops_url="http://127.0.0.1:1",
        quiesce_required=False,
        start_cmd=None,
        freeze_attempted=False,
        quiesce_attempted=False,
        phase="needs_abort",
    )
    with pytest.raises(MeshctlError) as exc:
        backup_abort(
            backup_dir=backup_dir,
            state_root=state_env.state,
            ops_url="http://127.0.0.1:1",
        )
    assert exc.value.code == "BAK086"
    for key, content in existing.items():
        assert Path(report[key]).read_bytes() == content
    # Starting a new backup with the same identity must never overwrite old signed files.
    backup_session.remove_session(backup_dir)
    backup_session.release_lock(backup_dir, expected={"pid": os.getpid(), "backup_id": BACKUP_ID, "node": "single-host"})
    with pytest.raises(MeshctlError) as exc2:
        backup_create(
            **args,
            skip_freeze=True,
            backup_id=BACKUP_ID,
            skip_headscale=True,
        )
    assert exc2.value.code == "BAK086"
    for key, content in existing.items():
        assert Path(report[key]).read_bytes() == content
    assert not (backup_dir / ".backup-session.json").exists()
    assert not (backup_dir / ".backup.lock").exists()


def test_abort_cleans_partial_manifest_from_interrupted_publish(state_env, monkeypatch) -> None:
    args = base_state_args(state_env)
    backup_dir = args["backup_dir"]
    seed_session(
        state_env,
        backup_dir,
        ops_url="http://127.0.0.1:1",
        quiesce_required=False,
        start_cmd=None,
        freeze_attempted=False,
        quiesce_attempted=False,
        phase="manifest_written",
    )
    paths = backup_session.output_paths(backup_dir, BACKUP_ID, "single-host")
    paths["artifact"].write_bytes(b"partial-artifact")
    paths["manifest"].write_text("{}", encoding="utf-8")
    monkeypatch.setattr(backup_session, "pid_alive", lambda pid: False)
    result = backup_abort(
        backup_dir=backup_dir,
        state_root=state_env.state,
        ops_url="http://127.0.0.1:1",
    )
    assert result["ok"] is True and result["aborted"] is True
    assert not paths["artifact"].exists() and not paths["manifest"].exists()
    assert not (backup_dir / ".backup-session.json").exists()
    assert not (backup_dir / ".backup.lock").exists()


def test_abort_rejects_symlinked_staging_path(state_env, tmp_path: Path) -> None:
    args = base_state_args(state_env)
    backup_dir = args["backup_dir"]
    outside = tmp_path / "outside-dir"
    outside.mkdir()
    sentinel = outside / "sentinel.txt"
    sentinel.write_text("keep", encoding="utf-8")
    seed_session(
        state_env,
        backup_dir,
        ops_url="http://127.0.0.1:1",
        quiesce_required=False,
        start_cmd=None,
        freeze_attempted=False,
        quiesce_attempted=False,
        phase="needs_abort",
    )
    staging = backup_dir / f".staging-{BACKUP_ID}-{os.getpid()}"
    try:
        staging.symlink_to(outside, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlink creation is unavailable on this platform/account")
    with pytest.raises(MeshctlError) as exc:
        backup_abort(
            backup_dir=backup_dir,
            state_root=state_env.state,
            ops_url="http://127.0.0.1:1",
        )
    assert exc.value.code == "BAK083"
    assert sentinel.read_text(encoding="utf-8") == "keep"
    assert (backup_dir / ".backup-session.json").is_file()
    assert (backup_dir / ".backup.lock").is_file()


def test_abort_cleans_only_exact_session_outputs_and_preserves_similar_entries(
    state_env, tmp_path: Path, monkeypatch
) -> None:
    args = base_state_args(state_env)
    backup_dir = args["backup_dir"]
    session = seed_session(
        state_env,
        backup_dir,
        ops_url="http://127.0.0.1:1",
        quiesce_required=False,
        start_cmd=None,
        freeze_attempted=False,
        quiesce_attempted=False,
        phase="needs_abort",
    )
    pid = session["pid"]
    paths = backup_session.output_paths(backup_dir, BACKUP_ID, "single-host")

    expected_removals = [
        backup_dir / f".staging-{BACKUP_ID}-{pid}",
        paths["payload"],
        paths["artifact"],
        backup_dir / f".{paths['artifact'].name}.tmp-0123456789ab",
        backup_dir / f".{paths['manifest'].name}.tmp-ba9876543210",
        backup_dir / f".{paths['signature'].name}.tmp-abcdef012345",
    ]
    (expected_removals[0] / "nested").mkdir(parents=True)
    (expected_removals[0] / "nested" / "partial.txt").write_text("partial", encoding="utf-8")
    for path in expected_removals[1:]:
        path.write_bytes(b"session-owned")

    protected_files = [
        backup_dir / f".{paths['artifact'].name}.tmp-ABCDEF012345",
        backup_dir / f".{paths['artifact'].name}.tmp-0123456789a",
        backup_dir / f".{paths['artifact'].name}.tmp-0123456789abc",
        backup_dir / f".{paths['artifact'].name}.tmp-0123456789ag",
        backup_dir / f".{paths['artifact'].name}.tmp-0123456789ab.keep",
        backup_dir / f".{paths['artifact'].name}.USER.tmp-0123456789ab",
        backup_dir / f".payload-{BACKUP_ID}.tar.gz.tmp-0123456789ab",
        backup_dir / f".backup-{BACKUP_ID}-control.manifest.json.tmp-0123456789ab",
        backup_dir / f".backup-{BACKUP_ID}-single-host.manifest.json.USER.tmp-0123456789ab",
        backup_dir / f"backup-{BACKUP_ID}-egress.tar.gz.enc",
        backup_dir / f".payload-{BACKUP_ID}.tar.gz.keep",
    ]
    for index, path in enumerate(protected_files):
        path.write_text(f"keep-{index}", encoding="utf-8")

    protected_dirs = [
        backup_dir / f".staging-{BACKUP_ID}-{pid + 1}",
        backup_dir / f".staging-{BACKUP_ID}-{pid}-user",
        backup_dir / f".payload-{BACKUP_ID}.tar.gz.USER",
    ]
    for index, path in enumerate(protected_dirs):
        path.mkdir(parents=True)
        (path / "sentinel.txt").write_text(f"keep-dir-{index}", encoding="utf-8")

    result = backup_abort(**args, ops_url="http://127.0.0.1:1")
    assert result["ok"] is True and result["aborted"] is True
    for path in expected_removals:
        assert not path.exists()
    for index, path in enumerate(protected_files):
        assert path.read_text(encoding="utf-8") == f"keep-{index}"
    for index, path in enumerate(protected_dirs):
        assert (path / "sentinel.txt").read_text(encoding="utf-8") == f"keep-dir-{index}"
    assert not (backup_dir / ".backup-session.json").exists()
    assert not (backup_dir / ".backup.lock").exists()


def test_abort_rejects_disguised_outputs_and_non_directory_staging_without_rmtree(
    state_env, tmp_path: Path, monkeypatch
) -> None:
    def fail_rmtree(path, *args, **kwargs):
        raise AssertionError(f"rmtree must not be called for {path}")

    monkeypatch.setattr(backup_session.shutil, "rmtree", fail_rmtree)
    cases = (
        "staging-file",
        "payload-dir",
        "artifact-dir",
        "temp-dir",
        "manifest-dir",
        "signature-dir",
    )
    for case in cases:
        backup_dir = tmp_path / case
        session = seed_session(
            state_env,
            backup_dir,
            ops_url="http://127.0.0.1:1",
            quiesce_required=False,
            start_cmd=None,
            freeze_attempted=False,
            quiesce_attempted=False,
            phase="needs_abort",
        )
        paths = backup_session.output_paths(backup_dir, BACKUP_ID, "single-host")
        if case == "staging-file":
            target = backup_dir / f".staging-{BACKUP_ID}-{session['pid']}"
            target.write_text("keep-staging-file", encoding="utf-8")
        elif case == "payload-dir":
            target = paths["payload"]
            target.mkdir()
            (target / "sentinel.txt").write_text("keep-payload-dir", encoding="utf-8")
        elif case == "artifact-dir":
            target = paths["artifact"]
            target.mkdir()
            (target / "sentinel.txt").write_text("keep-artifact-dir", encoding="utf-8")
        elif case == "temp-dir":
            target = backup_dir / f".{paths['manifest'].name}.tmp-0123456789ab"
            target.mkdir()
            (target / "sentinel.txt").write_text("keep-temp-dir", encoding="utf-8")
        elif case == "manifest-dir":
            target = paths["manifest"]
            target.mkdir()
            (target / "sentinel.txt").write_text("keep-manifest-dir", encoding="utf-8")
        else:
            target = paths["signature"]
            target.mkdir()
            (target / "sentinel.txt").write_text("keep-signature-dir", encoding="utf-8")

        with pytest.raises(MeshctlError) as exc:
            backup_abort(backup_dir=backup_dir, state_root=state_env.state, ops_url="http://127.0.0.1:1")
        assert exc.value.code == "BAK085", case
        if target.is_dir():
            assert (target / "sentinel.txt").is_file(), case
        else:
            assert target.read_text(encoding="utf-8") == "keep-staging-file"
        assert (backup_dir / ".backup-session.json").is_file(), case
        assert (backup_dir / ".backup.lock").is_file(), case


def test_abort_rejects_mismatched_lock_without_cleaning_session_paths(state_env, tmp_path: Path) -> None:
    backup_dir = tmp_path / "locked"
    seed_session(
        state_env,
        backup_dir,
        ops_url="http://127.0.0.1:1",
        quiesce_required=False,
        start_cmd=None,
        freeze_attempted=False,
        quiesce_attempted=False,
        phase="needs_abort",
    )
    partial = touch_partial(backup_dir)
    other_pid = int(partial["staging"].name.rsplit("-", 1)[1]) + 1
    (backup_dir / ".backup.lock").write_text(
        f"pid={other_pid} backup_id={BACKUP_ID} node=single-host started_at=2026-01-01T00:00:00Z\n",
        encoding="utf-8",
    )
    with pytest.raises(MeshctlError) as exc:
        backup_abort(
            backup_dir=backup_dir,
            state_root=state_env.state,
            ops_url="http://127.0.0.1:1",
        )
    assert exc.value.code == "BAK082"
    assert all(path.exists() for path in partial.values())
    assert (backup_dir / ".backup-session.json").is_file()
    assert (backup_dir / ".backup.lock").is_file()


def test_backup_create_does_not_rmtree_non_directory_staging(state_env, monkeypatch) -> None:
    prepare_single_host(state_env)
    args = create_state_args(state_env)
    backup_dir = args["backup_dir"]
    backup_dir.mkdir(parents=True)
    staging = backup_dir / f".staging-{BACKUP_ID}-{os.getpid()}"
    staging.write_text("keep-user-file", encoding="utf-8")
    calls = []

    def fail_rmtree(path, *a, **kwargs):
        calls.append(path)
        raise AssertionError(f"rmtree must not be called for {path}")

    monkeypatch.setattr(backup_module.shutil, "rmtree", fail_rmtree)
    with pytest.raises(FileExistsError):
        backup_create(
            **args,
            skip_freeze=True,
            backup_id=BACKUP_ID,
            skip_headscale=True,
        )
    assert calls == []
    assert staging.read_text(encoding="utf-8") == "keep-user-file"
    assert (backup_dir / ".backup-session.json").is_file()
    assert (backup_dir / ".backup.lock").is_file()


def test_backup_create_encrypts_in_memory_without_plaintext_payload_and_keeps_0700_staging(
    state_env, monkeypatch
) -> None:
    prepare_single_host(state_env)
    args = create_state_args(state_env)
    backup_dir = args["backup_dir"]
    seen: dict[str, object] = {}
    original_encrypt = backup_module.encrypt_blob

    def capture_encrypt(key, plaintext, *, backup_id, node):
        entries = sorted(path.name for path in backup_dir.iterdir())
        staging_dirs = [path for path in backup_dir.iterdir() if path.name.startswith(".staging-")]
        assert len(staging_dirs) == 1
        seen["entries"] = entries
        if os.name != "nt":
            seen["staging_mode"] = staging_dirs[0].stat().st_mode & 0o777
        seen["plaintext_size"] = len(plaintext)
        return original_encrypt(key, plaintext, backup_id=backup_id, node=node)

    monkeypatch.setattr(backup_module, "encrypt_blob", capture_encrypt)
    report = backup_create(
        **args,
        skip_freeze=True,
        backup_id=BACKUP_ID,
        skip_headscale=True,
    )
    assert not any(name.startswith(".payload") for name in seen["entries"])
    if os.name != "nt":
        assert seen["staging_mode"] == 0o700
    assert int(seen["plaintext_size"]) > 0
    assert not list(backup_dir.glob(".payload*"))
    assert not list(backup_dir.glob(".staging-*"))
    assert Path(report["artifact"]).is_file()


def test_hook_failures_sanitize_command_output_and_exceptions_in_create_warnings_and_cli(
    state_env, tmp_path: Path
) -> None:
    prepare_single_host(state_env)
    canary_arg = "SYNTHETIC-HOOK-CMD-CANARY-5a7c"
    canary_out = "SYNTHETIC-HOOK-STDOUT-CANARY-2f4d"
    canary_err = "SYNTHETIC-HOOK-STDERR-CANARY-8e1b"
    script = tmp_path / "sensitive_fail_hook.py"
    script.write_text(
        "import sys\n"
        f"print({canary_out!r})\n"
        f"print({canary_err!r}, file=sys.stderr)\n"
        "sys.exit(7)\n",
        encoding="utf-8",
    )
    hook_cmd = f'"{sys.executable}" "{script}" "{canary_arg}"'
    canaries = [canary_arg, canary_out, canary_err, str(script), str(sys.executable)]

    args = create_state_args(state_env)
    with pytest.raises(MeshctlError) as exc:
        backup_create(
            **args,
            skip_freeze=True,
            backup_id=BACKUP_ID,
            headscale_quiesce_cmd=hook_cmd,
            headscale_start_cmd=hook_cmd,
        )
    assert exc.value.code == "BAK010"
    assert exc.value.exit_code == 1
    for canary in canaries:
        assert canary not in exc.value.message
        assert canary not in exc.value.hint
        assert canary not in str(exc.value)
    report = getattr(exc.value, "backup_report", {})
    warnings = " ".join(report.get("warnings", [])) if isinstance(report, dict) else ""
    for canary in canaries:
        assert canary not in warnings
    assert "Headscale start hook failed" in warnings
    assert exc.value.__cause__ is None
    assert exc.value.__context__ is None

    cli_backups = tmp_path / "cli-backups"
    cli_args = [
        "backup", "create",
        "--backup-dir", str(cli_backups),
        "--backup-key-dir", str(state_env.backup_key_dir),
        "--state-root", str(state_env.state),
        "--skip-freeze",
        "--backup-id", BACKUP_ID,
        "--headscale-quiesce-cmd", hook_cmd,
        "--headscale-start-cmd", hook_cmd,
    ]
    res = runner.invoke(app, cli_args)
    assert res.exit_code == 1
    assert "BAK010" in res.output
    for canary in canaries:
        assert canary not in res.output


def test_cli_backup_abort_recovers_and_is_idempotent(state_env, tmp_path: Path) -> None:
    args = base_state_args(state_env)
    start_cmd = make_hook(tmp_path, "start", tmp_path / "hooks.log", "start")
    token_file = tmp_path / "ops.token"
    with FakeOpsServer() as server:
        token_file.write_text(server.expected_token + "\n", encoding="utf-8")
        seed_session(
            state_env,
            args["backup_dir"],
            ops_url=server.url,
            start_cmd=start_cmd,
            phase="needs_abort",
        )
        touch_partial(args["backup_dir"])
        cli_args = [
            "backup", "abort",
            "--backup-dir", str(args["backup_dir"]),
            "--state-root", str(args["state_root"]),
            "--ops-url", server.url,
            "--ops-token-file", str(token_file),
            "--headscale-start-cmd", start_cmd,
            "--backup-id", BACKUP_ID,
            "--json",
        ]
        res = runner.invoke(app, cli_args)
        assert res.exit_code == 0, res.output
        payload = json.loads(res.stdout)
        assert payload["ok"] is True and payload["aborted"] is True
        assert payload["thawed"] is True and payload["restarted_headscale"] is True
        assert server.paths() == ["/ops/v1/maintenance/thaw"]
        assert hook_log(tmp_path) == ["start"]
        res2 = runner.invoke(app, cli_args)
        assert res2.exit_code == 0, res2.output
        payload2 = json.loads(res2.stdout)
        assert payload2["ok"] is True and payload2["aborted"] is False
        assert server.paths() == ["/ops/v1/maintenance/thaw"]
        assert hook_log(tmp_path) == ["start"]
