"""Offline orchestration tests for tools/smoke_inventory.py (no Docker/network)."""

from __future__ import annotations

import io
import json
import os
import re
import stat
import subprocess
import sys
import types
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
TOOLS_ROOT = REPO_ROOT / "tools"
if str(TOOLS_ROOT) not in sys.path:
    sys.path.insert(0, str(TOOLS_ROOT))

import smoke_inventory

ADMIN_PASSWORD = "synthetic-admin-marker"
PROJECT = "om-smoke-test000000"
CLIENTS = [
    {"role": "a", "name": f"{PROJECT}-client-0", "device": "dev_a00000000001"},
    {"role": "b", "name": f"{PROJECT}-client-2", "device": "dev_b00000000002"},
]
TARGET = CLIENTS[1]["device"]
CONTROL_IMAGE = "ownmesh-ci/control-plane:test"
LABEL_RE = re.compile(r"^[0-9a-f]{32}$")
ZERO_ID = "0" * 64
ONE_ID = "1" * 64


FAKE_ACTOR = r'''
import json
import sys
import time
from pathlib import Path

MODE = __MODE__
LOG = Path(__file__).with_suffix(".log")
ROLE = None
STABLE_COUNT = 0
PHASE_COUNT = {"grant": 0, "revoke": 0}
SEQ = {"a": 0, "b": 0}


def log(entry):
    with LOG.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(entry, separators=(",", ":")) + "\n")


def emit(payload):
    sys.stdout.write(json.dumps(payload, separators=(",", ":")) + "\n")
    sys.stdout.flush()


for raw in sys.stdin:
    message = json.loads(raw)
    op = message.get("op")
    if op == "init":
        ROLE = message["role"]
        log({"op": "init", "role": ROLE, "device": message["device"], "target": message["target"]})
        emit({"ok": True})
    elif op == "setup":
        log({"op": "setup", "role": ROLE})
        emit({"ok": True})
    elif op == "grant":
        log({"op": "grant", "role": ROLE})
        emit({"ok": True})
    elif op == "revoke":
        log({"op": "revoke", "role": ROLE})
        emit({"ok": True})
    elif op == "finish":
        log({"op": "finish", "role": ROLE})
        emit({"ok": True})
        break
    elif op == "poll":
        phase = message["phase"]
        log({"op": "poll", "role": ROLE, "phase": phase})
        if MODE == "hang":
            time.sleep(30)
        if MODE == "fail_known":
            emit({"ok": False, "error": "trust_error"})
            raise SystemExit(1)
        if MODE == "fail_poll":
            emit({"ok": False, "error": "synthetic-private-error-marker"})
            raise SystemExit(1)
        if MODE == "fail_extra":
            emit({"ok": False, "error": "trust_error", "detail": "synthetic-private-error-marker"})
            raise SystemExit(1)
        if phase == "stable":
            STABLE_COUNT += 1
            if MODE == "always_200":
                SEQ[ROLE] += 1
                emit({"ok": True, "status": 200, "revision": 10, "sequence": SEQ[ROLE]})
            elif STABLE_COUNT == 1 or (STABLE_COUNT - 1) % 60 == 0:
                SEQ[ROLE] = (STABLE_COUNT - 1) // 60 + 1
                emit({"ok": True, "status": 200, "revision": 10, "sequence": SEQ[ROLE]})
            else:
                emit({"ok": True, "status": 304, "revision": 10, "sequence": SEQ[ROLE]})
        elif phase in ("grant", "revoke"):
            PHASE_COUNT[phase] += 1
            revision = 10 + (1 if phase == "grant" else 2)
            if MODE == "bad_revision" and phase == "grant":
                revision = 12
            if PHASE_COUNT[phase] == 1:
                if MODE == "bad_sequence" and phase == "grant":
                    SEQ[ROLE] += 2
                else:
                    SEQ[ROLE] += 1
                emit({"ok": True, "status": 200, "revision": revision, "sequence": SEQ[ROLE]})
            else:
                emit({"ok": True, "status": 304, "revision": revision, "sequence": SEQ[ROLE]})
        else:
            emit({"ok": False, "error": "bad_protocol"})
            raise SystemExit(1)
    else:
        emit({"ok": False, "error": "bad_protocol"})
        raise SystemExit(1)
'''


class FakeClock:
    def __init__(self) -> None:
        self.now = 1000.0
        self.sleeps: list[float] = []

    def monotonic(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        assert seconds >= 0
        self.sleeps.append(seconds)
        self.now += seconds


def _write_actor(tmp_path: Path, mode: str = "normal") -> Path:
    source = tmp_path / f"actor_{mode}.py"
    source.write_text(FAKE_ACTOR.replace("__MODE__", repr(mode)), encoding="utf-8")
    return source


def _write_work(tmp_path: Path) -> Path:
    work = tmp_path / "work"
    work.mkdir()
    (work / "admin.hosts").write_text("127.0.0.1 localhost admin.example.test\n", encoding="utf-8")
    (work / "ca.crt").write_text("SYNTHETIC PUBLIC CA\n", encoding="utf-8")
    return work


def _fake_popen_factory(commands: list[list[str]], processes: list[subprocess.Popen]):
    def fake_popen(command, **kwargs):
        commands.append(list(command))
        script = None
        for token in command:
            if isinstance(token, str) and token.endswith(":/smoke_inventory_actor.py:ro"):
                script = token[: -len(":/smoke_inventory_actor.py:ro")]
                break
        assert script is not None
        process = subprocess.Popen([sys.executable, "-B", script], **kwargs)
        processes.append(process)
        return process

    return fake_popen


def _load_smoke_compose():
    stub = None
    if "yaml" not in sys.modules:
        try:
            import yaml  # noqa: F401
        except ModuleNotFoundError:
            stub = types.ModuleType("yaml")
            sys.modules["yaml"] = stub
    try:
        import smoke_compose

        return smoke_compose
    finally:
        if stub is not None:
            sys.modules.pop("yaml", None)


def _prepare(tmp_path: Path, mode: str):
    work = _write_work(tmp_path)
    actor_source = _write_actor(tmp_path, mode)
    clock = FakeClock()
    commands: list[list[str]] = []
    processes: list[subprocess.Popen] = []
    cleaned: list[tuple[str, str]] = []

    def cleanup(label_key, label_value):
        cleaned.append((label_key, label_value))

    return work, actor_source, clock, commands, processes, cleaned, cleanup


def _run(tmp_path, *, seconds: int, mode: str = "normal", request_timeout: float = 5.0, **extra):
    work, actor_source, clock, commands, processes, cleaned, cleanup = _prepare(tmp_path, mode)
    summary = smoke_inventory.run_inventory(
        project=PROJECT,
        work=work,
        admin_password=ADMIN_PASSWORD,
        control_image=CONTROL_IMAGE,
        clients=CLIENTS,
        target_device=TARGET,
        seconds=seconds,
        actor_source=actor_source,
        popen_factory=_fake_popen_factory(commands, processes),
        cleanup_containers=cleanup,
        clock=clock.monotonic,
        sleep=clock.sleep,
        request_timeout=request_timeout,
        **extra,
    )
    log_path = work / "smoke_inventory_actor.log"
    entries = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()]
    return summary, entries, commands, processes, cleaned, work, clock


def _invoke_error(
    tmp_path,
    *,
    seconds: int = 15,
    mode: str = "normal",
    request_timeout: float = 5.0,
    admin_password: str = ADMIN_PASSWORD,
    **extra,
):
    work, actor_source, clock, commands, processes, cleaned, cleanup = _prepare(tmp_path, mode)
    with pytest.raises(smoke_inventory.InventorySmokeError) as excinfo:
        smoke_inventory.run_inventory(
            project=PROJECT,
            work=work,
            admin_password=admin_password,
            control_image=CONTROL_IMAGE,
            clients=CLIENTS,
            target_device=TARGET,
            seconds=seconds,
            actor_source=actor_source,
            popen_factory=_fake_popen_factory(commands, processes),
            cleanup_containers=cleanup,
            clock=clock.monotonic,
            sleep=clock.sleep,
            request_timeout=request_timeout,
            **extra,
        )
    return excinfo.value, commands, processes, cleaned, work, clock


def _completed(args, returncode=0, stdout=b""):
    return subprocess.CompletedProcess(args, returncode, stdout=stdout, stderr=b"")


def test_parse_inventory_seconds_contract():
    assert smoke_inventory.parse_inventory_seconds(None) == 0
    assert smoke_inventory.parse_inventory_seconds("0") == 0
    assert smoke_inventory.parse_inventory_seconds("15") == 15
    assert smoke_inventory.parse_inventory_seconds("3600") == 3600
    for value in ("", " ", "1", "14", "3601", "-15", "+15", "15.0", "abc", "0x10"):
        with pytest.raises(ValueError, match="OWNMESH_SMOKE_INVENTORY_SECONDS"):
            smoke_inventory.parse_inventory_seconds(value)


def test_inventory_env_requires_isolated_mode_and_rejects_restore():
    smoke_compose = _load_smoke_compose()
    assert smoke_compose.inventory_mode_from_env({}) == 0
    assert smoke_compose.inventory_mode_from_env(
        {"OWNMESH_SMOKE_INVENTORY_SECONDS": "0", "OWNMESH_SMOKE_RESTORE": "1"}
    ) == 0
    valid = {
        "OWNMESH_SMOKE_INVENTORY_SECONDS": "15",
        "OWNMESH_SMOKE_DATAPLANE": "1",
        "TAILSCALE_BIN_DIR": "/opt/tailscale",
    }
    assert smoke_compose.inventory_mode_from_env(valid) == 15
    with pytest.raises(RuntimeError, match="DATAPLANE"):
        smoke_compose.inventory_mode_from_env({**valid, "OWNMESH_SMOKE_DATAPLANE": "0"})
    with pytest.raises(RuntimeError, match="TAILSCALE_BIN_DIR"):
        smoke_compose.inventory_mode_from_env({**valid, "TAILSCALE_BIN_DIR": ""})
    with pytest.raises(RuntimeError, match="RESTORE"):
        smoke_compose.inventory_mode_from_env({**valid, "OWNMESH_SMOKE_RESTORE": "1"})
    with pytest.raises(RuntimeError, match="RESTORE"):
        smoke_compose.inventory_mode_from_env(
            {"OWNMESH_SMOKE_INVENTORY_SECONDS": "15", "OWNMESH_SMOKE_RESTORE": "1"}
        )
    with pytest.raises(ValueError, match="OWNMESH_SMOKE_INVENTORY_SECONDS"):
        smoke_compose.inventory_mode_from_env({**valid, "OWNMESH_SMOKE_INVENTORY_SECONDS": "14"})


def test_check_clients_rejects_restore_or_missing_dataplane_before_docker(monkeypatch):
    smoke_compose = _load_smoke_compose()

    def forbidden_dc(*args, **kwargs):
        raise AssertionError("Docker helper must not be called during validation")

    with pytest.raises(RuntimeError, match="RESTORE"):
        smoke_compose.check_clients(
            forbidden_dc,
            Path("."),
            PROJECT,
            Path("."),
            [],
            ADMIN_PASSWORD,
            restore=lambda: None,
            inventory_seconds=15,
        )
    monkeypatch.setattr(smoke_compose, "WITH_DATA", False)
    with pytest.raises(RuntimeError, match="DATAPLANE"):
        smoke_compose.check_clients(
            forbidden_dc,
            Path("."),
            PROJECT,
            Path("."),
            [],
            ADMIN_PASSWORD,
            restore=None,
            inventory_seconds=15,
        )


def test_copy_actor_script_sets_public_read_only_mode(tmp_path):
    source = tmp_path / "source_actor.py"
    source.write_text("public test script\n", encoding="utf-8")
    work = _write_work(tmp_path)
    copied = smoke_inventory.copy_actor_script(source, work)
    assert copied == work / "smoke_inventory_actor.py"
    assert copied.read_text(encoding="utf-8") == "public test script\n"
    assert source.read_text(encoding="utf-8") == "public test script\n"
    if os.name != "nt":
        assert stat.S_IMODE(copied.stat().st_mode) == 0o644
    with pytest.raises(smoke_inventory.InventorySmokeError, match="unavailable"):
        smoke_inventory.copy_actor_script(tmp_path / "missing.py", work)


def test_run_label_is_random_unique_and_nonsensitive():
    first = smoke_inventory.new_run_label()
    second = smoke_inventory.new_run_label()
    assert LABEL_RE.fullmatch(first) and LABEL_RE.fullmatch(second)
    assert first != second


def test_worker_command_uses_run_label_and_only_public_read_only_mounts(tmp_path):
    work = _write_work(tmp_path)
    actor = work / "smoke_inventory_actor.py"
    actor.write_text("public actor\n", encoding="utf-8")
    label = "a" * 32
    command = smoke_inventory.build_worker_command(
        client_name=f"{PROJECT}-client-0",
        control_image=CONTROL_IMAGE,
        actor_script=actor,
        admin_hosts=work / "admin.hosts",
        ca_cert=work / "ca.crt",
        label_value=label,
    )
    assert command[0:3] == ["docker", "run", "--rm"]
    assert "--name" not in command
    assert command[command.index("--label") + 1] == f"{smoke_inventory.INVENTORY_LABEL_KEY}={label}"
    assert f"--network=container:{PROJECT}-client-0" in command
    assert "--user=10001:10001" in command
    assert "--cap-drop=ALL" in command
    assert not any(item.startswith("--cap-add") for item in command)
    assert "--read-only" in command
    assert "--security-opt=no-new-privileges" in command
    assert "--entrypoint" in command
    entrypoint = command.index("--entrypoint")
    assert command[entrypoint + 1] == "python"
    assert command[command.index(CONTROL_IMAGE) + 1 :] == ["-Bu", "/smoke_inventory_actor.py"]
    mounts = [command[index + 1] for index, item in enumerate(command) if item == "-v"]
    assert mounts == [
        f"{actor}:/smoke_inventory_actor.py:ro",
        f"{work / 'admin.hosts'}:/etc/hosts:ro",
        f"{work / 'ca.crt'}:/ca.crt:ro",
    ]
    assert not any("/var/lib" in item or "/run/secrets" in item or "docker.sock" in item for item in mounts)
    assert ADMIN_PASSWORD not in command
    assert smoke_inventory.MAX_REQUEST_LINE == 4096
    assert smoke_inventory.SAFE_ERROR_CODES == frozenset(
        {
            "bad_protocol",
            "unsafe_environment",
            "auth_failed",
            "init_failed",
            "http_error",
            "http_redirect",
            "http_4xx",
            "http_5xx",
            "session_changed",
            "step_up_failed",
            "trust_error",
            "etag_mismatch",
            "inventory_mismatch",
            "inventory_expired",
            "setup_failed",
            "grant_failed",
            "revoke_failed",
            "action_failed",
            "internal_error",
        }
    )


def test_default_cleanup_lists_by_label_removes_ids_and_verifies_no_residual(monkeypatch):
    calls: list[tuple[list[str], dict]] = []
    ids = [ZERO_ID, ONE_ID]
    responses = [
        _completed(["ps"], stdout=("\n".join(ids) + "\n").encode()),
        _completed(["rm"], 0),
        _completed(["rm"], 0),
        _completed(["ps"], stdout=b""),
    ]

    def fake_run(args, **kwargs):
        calls.append((list(args), kwargs))
        return responses.pop(0)

    monkeypatch.setattr(smoke_inventory.subprocess, "run", fake_run)
    smoke_inventory._default_cleanup(smoke_inventory.INVENTORY_LABEL_KEY, "a" * 32)
    expected_query = [
        "docker",
        "ps",
        "-aq",
        "--no-trunc",
        "--filter",
        f"label={smoke_inventory.INVENTORY_LABEL_KEY}={'a' * 32}",
    ]
    assert [call[0] for call in calls] == [
        expected_query,
        ["docker", "rm", "-f", ZERO_ID],
        ["docker", "rm", "-f", ONE_ID],
        expected_query,
    ]
    assert all(call[1]["timeout"] == smoke_inventory.CLEANUP_TIMEOUT_S for call in calls)
    assert all("--name" not in " ".join(call[0]) for call in calls)
    assert responses == []


@pytest.mark.parametrize(
    ("responses", "expected"),
    [
        ([_completed(["ps"], 1, b"")], "inventory cleanup failed"),
        ([_completed(["ps"], 0, b"not-a-container-id\n")], "inventory cleanup failed"),
        (
            [
                _completed(["ps"], 0, (ZERO_ID + "\n").encode()),
                _completed(["rm"], 1, b""),
            ],
            "inventory cleanup failed",
        ),
        (
            [
                _completed(["ps"], 0, (ZERO_ID + "\n").encode()),
                _completed(["rm"], 0, b""),
                _completed(["ps"], 0, (ZERO_ID + "\n").encode()),
            ],
            "inventory cleanup residual",
        ),
    ],
)
def test_default_cleanup_fails_closed_without_leaking_output(monkeypatch, responses, expected):
    def fake_run(args, **kwargs):
        del args, kwargs
        return responses.pop(0)

    monkeypatch.setattr(smoke_inventory.subprocess, "run", fake_run)
    with pytest.raises(smoke_inventory.InventorySmokeError) as excinfo:
        smoke_inventory._default_cleanup(smoke_inventory.INVENTORY_LABEL_KEY, "b" * 32)
    assert str(excinfo.value) == expected
    assert "not-a-container-id" not in str(excinfo.value)


def test_default_cleanup_timeout_is_bounded_and_not_silent(monkeypatch):
    def fake_run(args, **kwargs):
        raise subprocess.TimeoutExpired(args, kwargs["timeout"])

    monkeypatch.setattr(smoke_inventory.subprocess, "run", fake_run)
    with pytest.raises(smoke_inventory.InventorySmokeError) as excinfo:
        smoke_inventory._default_cleanup(smoke_inventory.INVENTORY_LABEL_KEY, "c" * 32)
    assert str(excinfo.value) == "inventory cleanup failed"


class _FakeStdin:
    def __init__(self) -> None:
        self.writes: list[int] = []
        self.closed = False

    def write(self, data: bytes) -> int:
        self.writes.append(len(data))
        return len(data)

    def flush(self) -> None:
        return None

    def close(self) -> None:
        self.closed = True


class _FakeStdout:
    def __init__(self, response: bytes) -> None:
        self._buffer = io.BytesIO(response)
        self.closed = False

    def readline(self, limit: int = -1) -> bytes:
        return self._buffer.readline(limit)

    def close(self) -> None:
        self.closed = True


class _FakeProc:
    def __init__(self) -> None:
        self.stdin = _FakeStdin()
        self.stdout = _FakeStdout(b'{"ok":true}\n')

    def poll(self):
        return 0

    def wait(self, timeout=None):
        del timeout
        return 0

    def kill(self) -> None:
        return None


def test_actor_worker_caps_single_write_at_4096_and_rejects_oversized_before_write():
    worker = smoke_inventory.ActorWorker(
        role="a",
        command=["docker", "run"],
        popen_factory=lambda *args, **kwargs: _FakeProc(),
    )
    worker.start()
    try:
        assert worker.request({"op": "init", "role": "a", "admin": "short", "device": "d", "target": "t"}) == {
            "ok": True
        }
        assert len(worker._proc.stdin.writes) == 1
        assert 0 < worker._proc.stdin.writes[0] <= smoke_inventory.MAX_REQUEST_LINE
        with pytest.raises(smoke_inventory.InventorySmokeError) as excinfo:
            worker.request({"op": "init", "role": "a", "admin": "X" * 5000})
        assert str(excinfo.value) == "inventory request too large"
        assert len(worker._proc.stdin.writes) == 1
    finally:
        worker.abort()


def test_short_run_orchestrates_both_clients_and_all_phases(tmp_path, capsys):
    summary, entries, commands, processes, cleaned, work, clock = _run(tmp_path, seconds=15)
    out = capsys.readouterr().out
    assert "PASS inventory" in out
    assert "Inventory summary elapsed=15 polls=4 304=2 issuances=2 max_gap=15.0" in out
    assert out.strip().splitlines()[-1] == (
        "Inventory summary elapsed=15 polls=4 304=2 issuances=2 max_gap=15.0"
    )
    assert "Inventory elapsed=" not in out
    assert "seconds=15" in out
    assert "issuances=1/1" in out
    assert ADMIN_PASSWORD not in out
    assert "synthetic-private-error-marker" not in out
    assert CLIENTS[0]["device"] not in out and CLIENTS[1]["device"] not in out
    assert all(process.poll() == 0 for process in processes)
    assert len(cleaned) == 1
    label_key, label_value = cleaned[0]
    assert label_key == smoke_inventory.INVENTORY_LABEL_KEY
    assert LABEL_RE.fullmatch(label_value)
    labels = []
    for command in commands:
        assert "--name" not in command
        assert ADMIN_PASSWORD not in command
        assert not any("docker.sock" in item for item in command)
        label = command[command.index("--label") + 1]
        assert label.startswith(f"{smoke_inventory.INVENTORY_LABEL_KEY}=")
        labels.append(label.split("=", 1)[1])
    assert set(labels) == {label_value}
    assert not (work / "smoke_inventory_actor.py").exists()
    assert len(commands) == 2
    assert summary["seconds"] == 15
    assert summary["elapsed_seconds"] >= 15
    assert summary["max_gap"] == 15.0
    for role in ("a", "b"):
        stable = summary["stable"][role]
        assert stable == {"polls": 2, "conditional": 1, "status_304": 1, "issuances": 1}
        assert summary["grant"][role] == {"polls": 2, "status_200": 1, "status_304": 1}
        assert summary["revoke"][role] == {"polls": 2, "status_200": 1, "status_304": 1}
    assert clock.now - 1000.0 >= 15
    assert all(0 < value <= 15 for value in clock.sleeps)

    op_entries = [entry for entry in entries if entry["op"] != "poll"]
    assert op_entries == [
        {"op": "init", "role": "a", "device": CLIENTS[0]["device"], "target": TARGET},
        {"op": "init", "role": "b", "device": CLIENTS[1]["device"], "target": TARGET},
        {"op": "setup", "role": "b"},
        {"op": "grant", "role": "a"},
        {"op": "revoke", "role": "a"},
        {"op": "finish", "role": "a"},
        {"op": "finish", "role": "b"},
    ]
    assert "admin" not in json.dumps(entries)
    phases = [(entry["role"], entry["phase"]) for entry in entries if entry["op"] == "poll"]
    assert phases.count(("a", "stable")) == 2
    assert phases.count(("b", "stable")) == 2
    assert phases.count(("a", "grant")) == 2
    assert phases.count(("b", "grant")) == 2
    assert phases.count(("a", "revoke")) == 2
    assert phases.count(("b", "revoke")) == 2


def test_full_3600_span_bounds_issuance_gap_and_304_ratio(tmp_path, capsys):
    summary, _entries, _commands, processes, cleaned, _work, clock = _run(tmp_path, seconds=3600)
    out = capsys.readouterr().out
    assert "PASS inventory" in out
    assert clock.now - 1000.0 >= 3600
    assert all(process.poll() == 0 for process in processes)
    assert len(cleaned) == 1
    progress = [line for line in out.splitlines() if line.startswith("Inventory elapsed=")]
    assert len(progress) == 60
    assert progress[0] == "Inventory elapsed=60 polls=10 304=8 issuances=2 max_gap=15.0"
    assert progress[-1] == "Inventory elapsed=3600 polls=482 304=472 issuances=10 max_gap=15.0"
    assert "Inventory summary elapsed=3600 polls=482 304=472 issuances=10 max_gap=15.0" in out
    assert out.strip().splitlines()[-1] == (
        "Inventory summary elapsed=3600 polls=482 304=472 issuances=10 max_gap=15.0"
    )
    assert ADMIN_PASSWORD not in out
    for role in ("a", "b"):
        stable = summary["stable"][role]
        assert stable["polls"] == 241
        assert stable["conditional"] >= 240
        assert stable["conditional"] == 240
        assert stable["issuances"] == 5
        assert stable["status_304"] == 236
        assert stable["status_304"] * 100 >= stable["conditional"] * 95
        assert stable["issuances"] <= 5
    assert summary["max_gap"] == 15.0


def test_poll_gap_limit_fails_evidence_and_cleans(tmp_path):
    excinfo, _commands, processes, cleaned, _work, _clock = _invoke_error(
        tmp_path, seconds=15, max_poll_gap=14.0
    )
    assert str(excinfo) == "inventory stable poll gap exceeded"
    assert all(process.poll() is not None for process in processes)
    assert len(cleaned) == 1


def test_timeout_is_bounded_kills_workers_and_cleans_only_new_probes(tmp_path):
    excinfo, _commands, processes, cleaned, work, _clock = _invoke_error(
        tmp_path, seconds=15, mode="hang", request_timeout=0.2
    )
    assert str(excinfo) == "inventory worker timeout"
    assert ADMIN_PASSWORD not in str(excinfo)
    assert len(processes) == 2
    assert all(process.poll() is not None for process in processes)
    assert len(cleaned) == 1
    assert cleaned[0][0] == smoke_inventory.INVENTORY_LABEL_KEY
    assert LABEL_RE.fullmatch(cleaned[0][1])
    assert not (work / "smoke_inventory_actor.py").exists()


def test_actor_failure_whitelist_includes_safe_context(tmp_path):
    excinfo, _commands, processes, cleaned, _work, _clock = _invoke_error(
        tmp_path, seconds=15, mode="fail_known"
    )
    message = str(excinfo)
    assert message == "inventory actor failed: role=a op=poll phase=stable code=trust_error"
    assert ADMIN_PASSWORD not in message
    assert CLIENTS[0]["device"] not in message and CLIENTS[1]["device"] not in message
    assert all(process.poll() is not None for process in processes)
    assert len(cleaned) == 1


def test_actor_failure_unknown_text_is_replaced_and_redacted(tmp_path, capsys):
    excinfo, _commands, processes, cleaned, _work, _clock = _invoke_error(
        tmp_path, seconds=15, mode="fail_poll"
    )
    message = str(excinfo)
    assert message == "inventory actor failed: role=a op=poll phase=stable code=internal_error"
    assert "synthetic-private-error-marker" not in message
    assert "synthetic-private-error-marker" not in capsys.readouterr().out
    assert ADMIN_PASSWORD not in message
    assert all(process.poll() is not None for process in processes)
    assert len(cleaned) == 1


def test_actor_failure_malformed_response_is_redacted(tmp_path, capsys):
    excinfo, _commands, processes, cleaned, _work, _clock = _invoke_error(
        tmp_path, seconds=15, mode="fail_extra"
    )
    message = str(excinfo)
    assert message == "inventory worker protocol error: role=a op=poll phase=stable"
    assert "synthetic-private-error-marker" not in message
    assert "synthetic-private-error-marker" not in capsys.readouterr().out
    assert ADMIN_PASSWORD not in message
    assert all(process.poll() is not None for process in processes)
    assert len(cleaned) == 1


def test_global_revision_must_change_by_exactly_one(tmp_path):
    excinfo, _commands, processes, cleaned, _work, _clock = _invoke_error(
        tmp_path, seconds=15, mode="bad_revision"
    )
    assert str(excinfo) == "inventory global revision step invalid"
    assert all(process.poll() is not None for process in processes)
    assert len(cleaned) == 1


def test_subject_sequence_must_change_by_exactly_one(tmp_path):
    excinfo, _commands, processes, cleaned, _work, _clock = _invoke_error(
        tmp_path, seconds=15, mode="bad_sequence"
    )
    assert str(excinfo) == "inventory sequence step invalid"
    assert all(process.poll() is not None for process in processes)
    assert len(cleaned) == 1


def test_missing_304_fails_without_relaxing_stable_requirements(tmp_path):
    excinfo, _commands, processes, cleaned, _work, _clock = _invoke_error(
        tmp_path, seconds=15, mode="always_200"
    )
    assert "304" in str(excinfo)
    assert all(process.poll() is not None for process in processes)
    assert len(cleaned) == 1


def test_oversized_request_is_rejected_before_write_and_cleans(tmp_path):
    huge = "X" * 5000
    excinfo, _commands, processes, cleaned, work, _clock = _invoke_error(
        tmp_path, seconds=15, admin_password=huge, request_timeout=2.0
    )
    assert str(excinfo) == "inventory request too large"
    assert "X" * 20 not in str(excinfo)
    assert all(process.poll() is not None for process in processes)
    assert len(cleaned) == 1
    assert not (work / "smoke_inventory_actor.py").exists()


def test_cleanup_failure_is_not_silently_ignored(tmp_path, capsys):
    work, actor_source, clock, commands, processes, _cleaned, _cleanup = _prepare(tmp_path, "normal")

    def bad_cleanup(label_key, label_value):
        raise RuntimeError("synthetic-cleanup-private-marker")

    with pytest.raises(smoke_inventory.InventorySmokeError) as excinfo:
        smoke_inventory.run_inventory(
            project=PROJECT,
            work=work,
            admin_password=ADMIN_PASSWORD,
            control_image=CONTROL_IMAGE,
            clients=CLIENTS,
            target_device=TARGET,
            seconds=15,
            actor_source=actor_source,
            popen_factory=_fake_popen_factory(commands, processes),
            cleanup_containers=bad_cleanup,
            clock=clock.monotonic,
            sleep=clock.sleep,
            request_timeout=2.0,
        )
    assert str(excinfo.value) == "inventory cleanup failed"
    assert "synthetic-cleanup-private-marker" not in str(excinfo.value)
    assert "synthetic-cleanup-private-marker" not in capsys.readouterr().out
    assert all(process.poll() is not None for process in processes)
