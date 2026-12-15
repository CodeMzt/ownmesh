"""Offline tests for the Linux guard CLI operation lock (no nft/conntrack/network)."""

from __future__ import annotations

import contextlib
import json
import os
import stat
import subprocess
import sys
import time
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest
from conftest import NOW, base_policy_dict

from ownmesh_guards import cli
from ownmesh_guards.errors import (
    NFT_APPLY_FAILED,
    NONCE_LOCK_TIMEOUT,
    NONCE_REPLAYED,
    WFP_NATIVE_APPLY_UNVERIFIED,
    GuardError,
)
from ownmesh_guards.filelock import LOCK_PATH_UNSAFE
from ownmesh_guards.grants import verify_grant
from ownmesh_guards.models import RecoveryWindow
from ownmesh_guards.nonce_store import (
    OPERATION_LOCK_NAME,
    RecoveryStateStore,
    guard_operation_lock,
    operation_lock_path,
)
from ownmesh_guards.planner import build_cleanup_plan
from ownmesh_guards.recovery import make_recovery_window

SRC_DIR = Path(__file__).resolve().parents[1] / "src"


def _env() -> dict[str, str]:
    env = os.environ.copy()
    env["PYTHONPATH"] = str(SRC_DIR) + os.pathsep + env.get("PYTHONPATH", "")
    return env


def _policy_file(tmp_path: Path, platform: str, recovery_key: str) -> Path:
    path = tmp_path / f"{platform}-policy.json"
    path.write_text(json.dumps(base_policy_dict(platform, recovery_key), indent=2), encoding="utf-8")
    return path


def _grant_file(tmp_path: Path, grant: dict) -> Path:
    path = tmp_path / "grant.json"
    path.write_text(json.dumps(grant, indent=2), encoding="utf-8")
    return path


def _sysfs(tmp_path: Path, interfaces=("ownmesh0", "tun0")) -> Path:
    root = tmp_path / "sysfs"
    for name in interfaces:
        (root / name).mkdir(parents=True, exist_ok=True)
    return root


def _lock_probe(lock_path: Path) -> str:
    """Attempt the lock from a separate Python process and report its state."""

    script = (
        "import sys\n"
        "from ownmesh_guards.errors import GuardError\n"
        "from ownmesh_guards.filelock import exclusive_file_lock\n"
        "try:\n"
        "    with exclusive_file_lock(sys.argv[1], timeout=0.0):\n"
        "        print('ACQUIRED')\n"
        "except GuardError as exc:\n"
        "    print('BUSY:' + exc.code)\n"
    )
    result = subprocess.run(
        [sys.executable, "-c", script, str(lock_path)],
        capture_output=True,
        text=True,
        env=_env(),
        timeout=30,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    return result.stdout.strip()


@contextlib.contextmanager
def _held_lock_in_child(lock_path: Path, tmp_path: Path):
    ready = tmp_path / f"ready-{time.time_ns()}"
    release = tmp_path / f"release-{time.time_ns()}"
    script = (
        "import os, sys, time\n"
        "from ownmesh_guards.filelock import exclusive_file_lock\n"
        "with exclusive_file_lock(sys.argv[1], timeout=5.0):\n"
        "    open(sys.argv[2], 'w').write('locked')\n"
        "    deadline = time.time() + 30\n"
        "    while not os.path.exists(sys.argv[3]) and time.time() < deadline:\n"
        "        time.sleep(0.02)\n"
    )
    proc = subprocess.Popen(
        [sys.executable, "-c", script, str(lock_path), str(ready), str(release)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=_env(),
    )
    try:
        deadline = time.monotonic() + 10
        while not ready.exists() and proc.poll() is None and time.monotonic() < deadline:
            time.sleep(0.02)
        if not ready.exists():
            out, err = proc.communicate(timeout=5)
            raise AssertionError(f"lock holder failed: rc={proc.returncode} out={out!r} err={err!r}")
        yield
    finally:
        release.write_text("release", encoding="utf-8")
        try:
            proc.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.communicate(timeout=10)


def _call(capsys, argv: list[str]) -> tuple[int, dict | None]:
    capsys.readouterr()
    code = cli.main(argv)
    captured = capsys.readouterr()
    payload = json.loads(captured.out) if "--json" in argv and captured.out.strip() else None
    return code, payload


def _recover_window(linux_policy, grant_factory) -> RecoveryWindow:
    grant = grant_factory(linux_policy, nonce="11" * 16)
    return make_recovery_window(verify_grant(grant, linux_policy, now=NOW))


def test_operation_lock_is_separate_from_nonce_lock_and_scoped_by_state_dir(tmp_path: Path) -> None:
    state_a = tmp_path / "state-a" / "recovery-state.json"
    state_b = tmp_path / "state-b" / "recovery-state.json"
    assert operation_lock_path(state_a) == state_a.parent / OPERATION_LOCK_NAME
    assert operation_lock_path(state_a) != state_a.with_name(state_a.name + ".lock")
    with guard_operation_lock(state_a):
        # The nonce-store lock is a different file and can be taken under the operation lock.
        store = RecoveryStateStore(state_a)
        store.consume_and_activate(
            nonce="11" * 16,
            now=NOW,
            issued_at=NOW - timedelta(seconds=10),
            expires_at=NOW + timedelta(seconds=120),
            grant_sha256="a" * 64,
            key_id="kid",
            subject=1000,
            endpoint="100.64.0.10:22",
            policy_sha256="b" * 64,
        )
        assert store.snapshot(NOW)["active_recovery"]["nonce"] == "11" * 16
        with pytest.raises(GuardError) as replay:
            store.consume_and_activate(
                nonce="11" * 16,
                now=NOW + timedelta(seconds=1),
                issued_at=NOW - timedelta(seconds=10),
                expires_at=NOW + timedelta(seconds=120),
                grant_sha256="a" * 64,
                key_id="kid",
                subject=1000,
                endpoint="100.64.0.10:22",
                policy_sha256="b" * 64,
            )
        assert replay.value.code == NONCE_REPLAYED
        # The lock domain is one state directory; another state directory is not excluded.
        with guard_operation_lock(state_b):
            pass
    assert operation_lock_path(state_a).exists()
    assert _lock_probe(operation_lock_path(state_a)) == "ACQUIRED"
    if os.name != "nt":
        assert (state_a.parent.stat().st_mode & 0o777) == 0o700


@pytest.mark.skipif(os.name != "posix", reason="POSIX permission semantics")
def test_existing_state_directory_mode_is_preserved_and_new_dirs_are_private(tmp_path: Path) -> None:
    existing = tmp_path / "existing-state"
    existing.mkdir()
    os.chmod(existing, 0o750)
    state_file = existing / "recovery-state.json"
    with guard_operation_lock(state_file):
        pass
    assert stat.S_IMODE(existing.stat().st_mode) == 0o750
    assert stat.S_IMODE(operation_lock_path(state_file).stat().st_mode) == 0o600

    store = RecoveryStateStore(state_file)
    store.consume_and_activate(
        nonce="11" * 16,
        now=NOW,
        issued_at=NOW - timedelta(seconds=10),
        expires_at=NOW + timedelta(seconds=120),
        grant_sha256="a" * 64,
        key_id="kid",
        subject=1000,
        endpoint="100.64.0.10:22",
        policy_sha256="b" * 64,
    )
    assert stat.S_IMODE(existing.stat().st_mode) == 0o750
    assert stat.S_IMODE(store.lock_path.stat().st_mode) == 0o600
    assert stat.S_IMODE(store.path.stat().st_mode) == 0o600

    fresh = tmp_path / "fresh" / "nested" / "recovery-state.json"
    with guard_operation_lock(fresh):
        pass
    assert stat.S_IMODE(fresh.parent.stat().st_mode) == 0o700
    assert stat.S_IMODE(fresh.parent.parent.stat().st_mode) == 0o700
    assert stat.S_IMODE(operation_lock_path(fresh).stat().st_mode) == 0o600


@pytest.mark.skipif(os.name != "posix", reason="POSIX symlink and no-follow semantics")
def test_symlink_lock_file_is_refused_without_touching_target(tmp_path: Path) -> None:
    target = tmp_path / "external-target.txt"
    target.write_text("sentinel", encoding="utf-8")
    target_mode = stat.S_IMODE(target.stat().st_mode)
    state_dir = tmp_path / "state"
    state_dir.mkdir()
    os.chmod(state_dir, 0o750)
    state_file = state_dir / "recovery-state.json"
    operation_lock = operation_lock_path(state_file)
    operation_lock.symlink_to(target)

    with pytest.raises(GuardError) as operation_exc:
        with guard_operation_lock(state_file):
            pass
    assert operation_exc.value.code == LOCK_PATH_UNSAFE
    assert target.read_text(encoding="utf-8") == "sentinel"
    assert stat.S_IMODE(target.stat().st_mode) == target_mode
    assert operation_lock.is_symlink()
    assert stat.S_IMODE(state_dir.stat().st_mode) == 0o750
    assert not state_file.exists()

    store_dir = tmp_path / "store-state"
    store_dir.mkdir()
    os.chmod(store_dir, 0o750)
    store_file = store_dir / "recovery-state.json"
    store = RecoveryStateStore(store_file)
    store.lock_path.symlink_to(target)
    with pytest.raises(GuardError) as store_exc:
        store.consume_and_activate(
            nonce="11" * 16,
            now=NOW,
            issued_at=NOW - timedelta(seconds=10),
            expires_at=NOW + timedelta(seconds=120),
            grant_sha256="a" * 64,
            key_id="kid",
            subject=1000,
            endpoint="100.64.0.10:22",
            policy_sha256="b" * 64,
        )
    assert store_exc.value.code == LOCK_PATH_UNSAFE
    assert target.read_text(encoding="utf-8") == "sentinel"
    assert stat.S_IMODE(target.stat().st_mode) == target_mode
    assert store.lock_path.is_symlink()
    assert stat.S_IMODE(store_dir.stat().st_mode) == 0o750
    assert not store_file.exists()


@pytest.mark.skipif(os.name != "posix", reason="POSIX symlink and no-follow semantics")
def test_symlink_parent_directory_is_refused_without_outside_writes(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    os.chmod(outside, 0o750)
    linked = tmp_path / "linked-state"
    linked.symlink_to(outside, target_is_directory=True)

    with pytest.raises(GuardError) as exc:
        with guard_operation_lock(linked / "recovery-state.json"):
            pass
    assert exc.value.code == LOCK_PATH_UNSAFE
    assert list(outside.iterdir()) == []
    assert stat.S_IMODE(outside.stat().st_mode) == 0o750
    assert linked.is_symlink()


@pytest.mark.skipif(os.name != "posix", reason="POSIX hard-link semantics")
def test_hardlinked_lock_file_is_refused_without_touching_target(tmp_path: Path) -> None:
    outside = tmp_path / "outside.lock"
    outside.write_text("", encoding="utf-8")
    outside_mode = stat.S_IMODE(outside.stat().st_mode)
    state_dir = tmp_path / "state"
    state_dir.mkdir()
    os.chmod(state_dir, 0o750)
    state_file = state_dir / "recovery-state.json"
    lock_path = operation_lock_path(state_file)
    os.link(outside, lock_path)

    with pytest.raises(GuardError) as exc:
        with guard_operation_lock(state_file):
            pass
    assert exc.value.code == LOCK_PATH_UNSAFE
    assert outside.exists() and lock_path.exists()
    assert stat.S_IMODE(outside.stat().st_mode) == outside_mode
    assert outside.read_text(encoding="utf-8") == ""
    assert stat.S_IMODE(state_dir.stat().st_mode) == 0o750


def test_linux_mutations_refuse_contested_operation_lock(
    tmp_path: Path, monkeypatch, capsys, linux_policy, grant_factory, recovery_pub_hex: str
) -> None:
    policy_path = _policy_file(tmp_path, "linux", recovery_pub_hex)
    grant = grant_factory(linux_policy, nonce="22" * 16)
    grant_path = _grant_file(tmp_path, grant)
    state_dir = tmp_path / "state"
    state_file = state_dir / "recovery-state.json"
    sysfs = _sysfs(tmp_path)
    store = RecoveryStateStore(state_file)
    store.consume_and_activate(
        nonce="11" * 16,
        now=NOW,
        issued_at=NOW - timedelta(seconds=10),
        expires_at=NOW + timedelta(seconds=120),
        grant_sha256="a" * 64,
        key_id="kid",
        subject=1000,
        endpoint="100.64.0.10:22",
        policy_sha256="b" * 64,
    )
    monkeypatch.setattr("ownmesh_guards.privileges.is_admin", lambda: True)
    monkeypatch.setattr(cli, "now_utc", lambda: NOW)
    applied: list[str] = []

    def unexpected_apply(*args, **kwargs):
        applied.append("called")
        raise AssertionError("guarded mutation ran while operation lock was held")

    def unexpected_prepare(*args, **kwargs):
        applied.append("prepare")
        raise AssertionError("recover preparation ran while operation lock was held")

    monkeypatch.setattr(cli, "apply_ruleset_atomic", unexpected_apply)
    monkeypatch.setattr(cli, "prepare_recovery_apply", unexpected_prepare)
    lock_path = operation_lock_path(state_file)
    with _held_lock_in_child(lock_path, tmp_path):
        for argv in (
            ["apply", str(policy_path), "--apply", "--state-dir", str(state_dir), "--sysfs-root", str(sysfs), "--json"],
            ["cleanup", str(policy_path), "--apply", "--state-dir", str(state_dir), "--json"],
            ["recover", str(grant_path), str(policy_path), "--apply", "--state-dir", str(state_dir), "--json"],
        ):
            code, payload = _call(capsys, argv)
            assert code == 1
            assert payload is not None
            error = payload["error"]
            assert error["code"] == NONCE_LOCK_TIMEOUT
            assert "operation lock" in error["message"].lower()
            assert error["details"]["lock_file"] == str(lock_path)
    assert applied == []
    # Neither cleanup nor apply was allowed to alter the active recording marker.
    assert RecoveryStateStore(state_file).snapshot(NOW)["active_recovery"]["nonce"] == "11" * 16
    assert not (state_dir / "audit.jsonl").exists()


def test_recover_holds_lock_through_supervisor_and_releases_after_exception(
    tmp_path: Path, monkeypatch, capsys, linux_policy, grant_factory, recovery_pub_hex: str
) -> None:
    policy_path = _policy_file(tmp_path, "linux", recovery_pub_hex)
    grant = grant_factory(linux_policy, nonce="33" * 16)
    grant_path = _grant_file(tmp_path, grant)
    state_dir = tmp_path / "state"
    state_file = state_dir / "recovery-state.json"
    lock_path = operation_lock_path(state_file)
    window = _recover_window(linux_policy, grant_factory)
    monkeypatch.setattr("ownmesh_guards.privileges.is_admin", lambda: True)
    monkeypatch.setattr(cli, "now_utc", lambda: NOW)

    observed: list[str] = []

    class Supervisor:
        def __init__(self, *, fail: bool = False):
            self.fail = fail
            self.calls = 0

        def run(self, *, now_fn=None, sleep_fn=None):
            self.calls += 1
            observed.append(_lock_probe(lock_path))
            if self.fail:
                raise RuntimeError("injected supervisor failure")
            return {"ok": True, "reason": "expired", "tracked_count": 0}

    supervisors: list[Supervisor] = []

    def fake_prepare(*args, **kwargs):
        supervisor = Supervisor()
        supervisors.append(supervisor)
        return SimpleNamespace(window=window, supervisor=supervisor)

    monkeypatch.setattr(cli, "prepare_recovery_apply", fake_prepare)
    argv = ["recover", str(grant_path), str(policy_path), "--apply", "--state-dir", str(state_dir), "--json"]
    code, payload = _call(capsys, argv)
    assert code == 0 and payload is not None and payload["ok"] is True
    assert supervisors[0].calls == 1
    assert observed == [f"BUSY:{NONCE_LOCK_TIMEOUT}"]
    assert _lock_probe(lock_path) == "ACQUIRED"
    events = [json.loads(line)["event"] for line in (state_dir / "audit.jsonl").read_text(encoding="utf-8").splitlines()]
    assert "recover_requested" in events

    # An exception inside the supervisor still releases the operation lock.
    class FailingSupervisor(Supervisor):
        def __init__(self):
            super().__init__(fail=True)

    def failing_prepare(*args, **kwargs):
        supervisor = FailingSupervisor()
        supervisors.append(supervisor)
        return SimpleNamespace(window=window, supervisor=supervisor)

    monkeypatch.setattr(cli, "prepare_recovery_apply", failing_prepare)
    capsys.readouterr()
    with pytest.raises(RuntimeError, match="injected supervisor failure"):
        cli.main(["recover", str(grant_path), str(policy_path), "--apply", "--state-dir", str(state_dir)])
    assert supervisors[-1].calls == 1
    assert _lock_probe(lock_path) == "ACQUIRED"


@pytest.mark.parametrize("command", ["apply", "cleanup"])
def test_apply_and_cleanup_release_lock_after_failure(
    command: str, tmp_path: Path, monkeypatch, capsys, linux_policy, recovery_pub_hex: str
) -> None:
    policy_path = _policy_file(tmp_path, "linux", recovery_pub_hex)
    state_dir = tmp_path / "state"
    state_file = state_dir / "recovery-state.json"
    sysfs = _sysfs(tmp_path)
    monkeypatch.setattr("ownmesh_guards.privileges.is_admin", lambda: True)

    def failing_apply(*args, **kwargs):
        raise GuardError(NFT_APPLY_FAILED, "injected apply failure")

    monkeypatch.setattr(cli, "apply_ruleset_atomic", failing_apply)
    argv = [command, str(policy_path), "--apply", "--state-dir", str(state_dir), "--json"]
    if command == "apply":
        argv.extend(["--sysfs-root", str(sysfs)])
    code, payload = _call(capsys, argv)
    assert code == 1 and payload is not None
    assert payload["error"]["code"] == NFT_APPLY_FAILED
    assert _lock_probe(operation_lock_path(state_file)) == "ACQUIRED"


def test_dry_runs_are_read_only_and_do_not_take_operation_lock(
    tmp_path: Path, monkeypatch, capsys, linux_policy, grant_factory, recovery_pub_hex: str
) -> None:
    policy_path = _policy_file(tmp_path, "linux", recovery_pub_hex)
    grant_path = _grant_file(tmp_path, grant_factory(linux_policy))
    state_dir = tmp_path / "state"
    state_file = state_dir / "recovery-state.json"
    sysfs = _sysfs(tmp_path)

    def failing_apply(*args, **kwargs):
        raise AssertionError("dry-run must not apply rules")

    monkeypatch.setattr(cli, "apply_ruleset_atomic", failing_apply)
    commands = [
        ["apply", str(policy_path), "--state-dir", str(state_dir), "--sysfs-root", str(sysfs), "--json"],
        ["cleanup", str(policy_path), "--state-dir", str(state_dir), "--json"],
        ["recover", str(grant_path), str(policy_path), "--state-dir", str(state_dir), "--now", "2026-06-01T00:01:00Z", "--json"],
    ]
    with guard_operation_lock(state_file):
        for argv in commands:
            code, payload = _call(capsys, argv)
            assert code == 0, payload
    # Even with no prior lock, dry-run does not create the operation lock file.
    fresh = tmp_path / "fresh-state"
    fresh_file = fresh / "recovery-state.json"
    monkeypatch.setenv("OWNMESH_GUARDS_STATE_DIR", str(fresh))
    code, _ = _call(capsys, ["apply", str(policy_path), "--json"])
    assert code == 0
    assert not operation_lock_path(fresh_file).exists()


def test_admin_and_windows_checks_precede_operation_lock(
    tmp_path: Path, monkeypatch, capsys, linux_policy, grant_factory, windows_policy, recovery_pub_hex: str
) -> None:
    linux_policy_path = _policy_file(tmp_path, "linux", recovery_pub_hex)
    windows_policy_path = _policy_file(tmp_path, "windows", recovery_pub_hex)
    grant_path = _grant_file(tmp_path, grant_factory(linux_policy))
    state_dir = tmp_path / "state"
    state_file = state_dir / "recovery-state.json"
    sysfs = _sysfs(tmp_path)
    monkeypatch.setattr("ownmesh_guards.privileges.is_admin", lambda: False)
    with guard_operation_lock(state_file):
        for argv in (
            ["apply", str(linux_policy_path), "--apply", "--state-dir", str(state_dir), "--sysfs-root", str(sysfs), "--json"],
            ["cleanup", str(linux_policy_path), "--apply", "--state-dir", str(state_dir), "--json"],
            ["recover", str(grant_path), str(linux_policy_path), "--apply", "--state-dir", str(state_dir), "--json"],
        ):
            code, payload = _call(capsys, argv)
            assert code == 3 and payload is not None and payload["error"]["code"] == "privilege_required"

    monkeypatch.setattr("ownmesh_guards.privileges.is_admin", lambda: True)
    win_state = tmp_path / "win-state"
    code, payload = _call(
        capsys,
        ["apply", str(windows_policy_path), "--apply", "--state-dir", str(win_state), "--json"],
    )
    assert code == 1 and payload is not None and payload["error"]["code"] == WFP_NATIVE_APPLY_UNVERIFIED
    assert not (win_state / OPERATION_LOCK_NAME).exists()


def test_operation_lock_follows_state_env_and_is_not_cross_directory(
    tmp_path: Path, monkeypatch, capsys, linux_policy, recovery_pub_hex: str
) -> None:
    policy_path = _policy_file(tmp_path, "linux", recovery_pub_hex)
    sysfs = _sysfs(tmp_path)
    env_state = tmp_path / "env-state"
    env_file = env_state / "recovery-state.json"
    monkeypatch.setenv("OWNMESH_GUARDS_STATE_DIR", str(env_state))
    monkeypatch.setattr("ownmesh_guards.privileges.is_admin", lambda: True)
    monkeypatch.setattr(
        cli,
        "apply_ruleset_atomic",
        lambda ruleset, **kwargs: [["nft", "--check", "--file", "-"], ["nft", "-f", "-"]],
    )
    with guard_operation_lock(env_file):
        code, payload = _call(
            capsys,
            ["apply", str(policy_path), "--apply", "--sysfs-root", str(sysfs), "--json"],
        )
        assert code == 1 and payload is not None and payload["error"]["code"] == NONCE_LOCK_TIMEOUT

    # A different state directory is a different advisory-lock domain; callers must keep
    # --state-dir / OWNMESH_GUARDS_STATE_DIR aligned with the installer/systemd unit.
    other = tmp_path / "other-state"
    with guard_operation_lock(env_file):
        code, payload = _call(
            capsys,
            ["apply", str(policy_path), "--apply", "--state-dir", str(other), "--sysfs-root", str(sysfs), "--json"],
        )
    assert code == 0 and payload is not None and payload["applied"] is True
    events = [
        json.loads(line)["event"]
        for line in (other / "audit.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    assert "apply_installed" in events


def test_cleanup_plan_wording_does_not_claim_supervisor_reacts_immediately(linux_policy) -> None:
    plan = build_cleanup_plan(linux_policy, dry_run=True)
    note = plan["state_cleanup"]["note"]
    assert "operation lock" in note
    assert "refused without changing" in note
    assert "does not observe or reinstall" in note
    assert "supervisor observes failure/reinstall" not in note
    assert any("operation lock" in line for line in plan["summary"])
