"""Offline replay tests for the opt-in split snapshot/restore smoke.

These tests use only temporary directories, synthetic SQLite rows, marker
JSON and in-memory fakes. They never invoke Docker, Compose, network services,
real keys or git writes.
"""

from __future__ import annotations

import copy
import json
import sqlite3
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
TOOLS_ROOT = REPO_ROOT / "tools"
if str(TOOLS_ROOT) not in sys.path:
    sys.path.insert(0, str(TOOLS_ROOT))

import smoke_compose
import smoke_restore

BACKUP_ID = "b" * 32
CONTROL_RESTORE_ID = "1" * 32
EGRESS_RESTORE_ID = "2" * 32
ROOT_RESTORE_ID = "3" * 32
NONCE = "a" * 32
CID = "c" * 64


def _write_json(path: Path, doc: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc, sort_keys=True), encoding="utf-8")


def _set_db(root: Path, *, quarantined: int | None = None, epoch: int | None = None,
            reconciled_at: str | None = None) -> None:
    db = root / "nodes" / "control" / "control-data" / "control.db"
    conn = sqlite3.connect(db)
    try:
        if quarantined is not None:
            conn.execute("UPDATE restore_state SET quarantined=? WHERE id=1", (quarantined,))
        if reconciled_at is not None:
            conn.execute("UPDATE restore_state SET reconciled_at=? WHERE id=1", (reconciled_at,))
        if epoch is not None:
            conn.execute("UPDATE settings SET value=? WHERE key='master_key_epoch'", (str(epoch),))
        conn.commit()
    finally:
        conn.close()


def _make_restored(root: Path, *, backup_id: str = BACKUP_ID) -> dict:
    control = root / "nodes" / "control"
    egress = root / "nodes" / "egress"
    (control / "control-data").mkdir(parents=True)
    db = control / "control-data" / "control.db"
    conn = sqlite3.connect(db)
    try:
        conn.executescript(
            """
            CREATE TABLE restore_state (
              id INTEGER PRIMARY KEY,
              restore_id TEXT,
              backup_id TEXT,
              quarantined INTEGER,
              schema_version TEXT,
              inventory_rev INTEGER,
              restored_at TEXT,
              reconciled_at TEXT
            );
            CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
            """
        )
        conn.execute(
            "INSERT INTO restore_state VALUES (1,?,?,?,?,?,?,NULL)",
            (CONTROL_RESTORE_ID, backup_id, 1, "0004_authority_overlap", 7, "2026-01-01T00:00:00Z"),
        )
        conn.execute("INSERT INTO settings VALUES ('master_key_epoch','1')")
        conn.commit()
    finally:
        conn.close()
    for directory in ("auth-secrets", "secrets/signing", "headscale"):
        path = control / directory
        path.mkdir(parents=True, exist_ok=True)
        (path / "member").write_text("synthetic", encoding="utf-8")
    for name in ("master.key", "headscale.api_key", "ops.token",
                 "control/egress.metrics_token", "control/egress.service_token"):
        path = control / "secrets" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("synthetic", encoding="utf-8")
    (egress / "egress-tls" / "hy2").mkdir(parents=True)
    (egress / "egress-tls" / "hy2" / "cert.pem").write_text("synthetic cert", encoding="utf-8")
    control_marker = {
        "kind": "restore-quarantine",
        "node": "control",
        "backup_id": backup_id,
        "restore_id": CONTROL_RESTORE_ID,
        "quarantined": True,
        "restored_at": "2026-01-01T00:00:00Z",
    }
    egress_marker = {
        "kind": "restore-quarantine",
        "node": "egress",
        "backup_id": backup_id,
        "restore_id": EGRESS_RESTORE_ID,
        "quarantined": True,
        "restored_at": "2026-01-01T00:00:00Z",
    }
    root_marker = {
        "kind": "restore-quarantine-composite",
        "backup_id": backup_id,
        "restore_id": ROOT_RESTORE_ID,
        "quarantined": True,
        "restored_at": "2026-01-01T00:00:00Z",
        "nodes": {
            "control": {"target": control.as_posix(), "restore_id": CONTROL_RESTORE_ID},
            "egress": {"target": egress.as_posix(), "restore_id": EGRESS_RESTORE_ID},
        },
    }
    _write_json(control / ".ownmesh-restore.json", control_marker)
    _write_json(egress / ".ownmesh-restore.json", egress_marker)
    _write_json(root / ".ownmesh-restore.json", root_marker)
    return {
        "ok": True,
        "composite": True,
        "quarantined": True,
        "target_dir": root.as_posix(),
        "nodes": {
            "control": {
                "target_dir": control.as_posix(),
                "marker": (control / ".ownmesh-restore.json").as_posix(),
                "restore_id": CONTROL_RESTORE_ID,
            },
            "egress": {
                "target_dir": egress.as_posix(),
                "marker": (egress / ".ownmesh-restore.json").as_posix(),
                "restore_id": EGRESS_RESTORE_ID,
            },
        },
    }


def test_split_restore_flag_is_opt_in_and_requires_restore():
    assert smoke_compose.split_restore_mode_from_env({}) is False
    assert smoke_compose.split_restore_mode_from_env({"OWNMESH_SMOKE_SPLIT_RESTORE": "0"}) is False
    with pytest.raises(RuntimeError, match="requires OWNMESH_SMOKE_RESTORE=1"):
        smoke_compose.split_restore_mode_from_env({"OWNMESH_SMOKE_SPLIT_RESTORE": "1"})
    with pytest.raises(RuntimeError, match="must be 0 or 1"):
        smoke_compose.split_restore_mode_from_env({
            "OWNMESH_SMOKE_SPLIT_RESTORE": "2",
            "OWNMESH_SMOKE_RESTORE": "1",
        })
    assert smoke_compose.split_restore_mode_from_env({
        "OWNMESH_SMOKE_SPLIT_RESTORE": "1",
        "OWNMESH_SMOKE_RESTORE": "1",
    }) is True
    # Existing inventory validation remains unchanged for default runs.
    assert smoke_compose.inventory_mode_from_env({
        "OWNMESH_SMOKE_INVENTORY_SECONDS": "3600",
        "OWNMESH_SMOKE_DATAPLANE": "1",
        "TAILSCALE_BIN_DIR": "/opt/tailscale",
    }) == 3600
    with pytest.raises(RuntimeError, match="cannot run with OWNMESH_SMOKE_RESTORE=1"):
        smoke_compose.inventory_mode_from_env({
            "OWNMESH_SMOKE_INVENTORY_SECONDS": "60",
            "OWNMESH_SMOKE_DATAPLANE": "1",
            "OWNMESH_SMOKE_RESTORE": "1",
            "TAILSCALE_BIN_DIR": "/opt/tailscale",
        })


def test_split_network_anchor_is_isolated_and_not_privileged():
    base = {
        "services": {
            "headscale": {"network_mode": "host", "volumes": []},
            "control-plane": {"network_mode": "host", "volumes": ["/run/ownmesh/control:/run/ownmesh/control"]},
            "caddy": {"network_mode": "host", "volumes": []},
            "migrate": {"network_mode": "host", "volumes": []},
        }
    }
    doc = copy.deepcopy(base)
    smoke_compose.configure_split_restore_network(doc, with_tailscale=False, python_image="python:test")
    services = doc["services"]
    anchor = services["net-anchor"]
    assert anchor["network_mode"] == "none"
    assert anchor["read_only"] is True
    assert anchor["cap_drop"] == ["ALL"]
    assert anchor["security_opt"] == ["no-new-privileges:true"]
    assert anchor["image"] == "python:test"
    assert services["headscale"]["network_mode"] == "service:net-anchor"
    assert services["control-plane"]["network_mode"] == "service:net-anchor"
    assert services["caddy"]["network_mode"] == "service:net-anchor"
    assert services["migrate"]["network_mode"] == "none"
    assert "networks" not in doc
    for service in services.values():
        assert not service.get("privileged")
        assert not any("docker.sock" in str(volume) for volume in service.get("volumes", []))

    doc_internal = copy.deepcopy(base)
    smoke_compose.configure_split_restore_network(doc_internal, with_tailscale=True, python_image="python:test")
    assert doc_internal["networks"] == {"default": {"internal": True}}
    assert doc_internal["services"]["net-anchor"].get("network_mode") is None
    assert doc_internal["services"]["headscale"]["network_mode"] == "service:net-anchor"

    bad = copy.deepcopy(base)
    bad["services"]["headscale"]["privileged"] = True
    with pytest.raises(RuntimeError, match="privileged"):
        smoke_compose.configure_split_restore_network(bad, with_tailscale=False, python_image="python:test")
    bad_socket = copy.deepcopy(base)
    bad_socket["services"]["headscale"]["volumes"] = ["/var/run/docker.sock:/var/run/docker.sock"]
    with pytest.raises(RuntimeError, match="Docker socket"):
        smoke_compose.configure_split_restore_network(bad_socket, with_tailscale=False, python_image="python:test")


def test_egress_volume_rewrite_skips_absent_services_without_reuse(tmp_path):
    work = tmp_path / "work"
    only_ctl = {
        "egress-ctl": {"volumes": [
            "/run/ownmesh/egress:/run/ownmesh/egress",
            "/run/ownmesh/firewall:/run/ownmesh/firewall",
            "/var/lib/other:/var/lib/other",
        ]},
    }
    smoke_compose.rewrite_egress_runtime_volumes(only_ctl, work)
    assert only_ctl["egress-ctl"]["volumes"][:2] == [
        f"{work}/run/egress:/run/ownmesh/egress",
        f"{work}/run/firewall:/run/ownmesh/firewall",
    ]
    assert only_ctl["egress-ctl"]["volumes"][2] == "/var/lib/other:/var/lib/other"
    assert "egress-proxy" not in only_ctl

    only_proxy = {
        "egress-ctl": {"volumes": []},
        "egress-proxy": {"volumes": ["/run/ownmesh/egress:/run/ownmesh/egress"]},
    }
    smoke_compose.rewrite_egress_runtime_volumes(only_proxy, work)
    assert only_proxy["egress-ctl"]["volumes"] == []
    assert only_proxy["egress-proxy"]["volumes"] == [
        f"{work}/run/egress:/run/ownmesh/egress"
    ]


def _wait_until(predicate, timeout: float = 3.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.01)
    raise AssertionError("condition was not reached")


@pytest.mark.parametrize("action", ["stop", "start"])
def test_hook_request_published_only_after_sync_and_never_replaced(tmp_path, monkeypatch, action):
    directory = tmp_path / ".quiesce-hooks-publish"
    directory.mkdir(mode=0o700)
    monkeypatch.setenv(smoke_restore.QUIESCE_DIR_ENV, str(directory))
    nonce_file = directory / smoke_restore.QUIESCE_NONCE_FILE
    smoke_restore._write_exclusive_json(nonce_file, {"nonce": NONCE})
    request = directory / f"{action}.request"
    sync = smoke_restore.os.fsync
    observations = []

    def observe_sync(fd):
        observations.append(request.exists())
        sync(fd)

    monkeypatch.setattr(smoke_restore.os, "fsync", observe_sync)
    with pytest.raises(TimeoutError):  # no controller to acknowledge the published message
        smoke_restore._hook_request(action, timeout=0, work=tmp_path)
    assert observations == [False]
    smoke_restore._validate_quiesce_request(request, action=action, nonce=NONCE)
    request.write_bytes(b"prior request")
    with pytest.raises(RuntimeError, match="cannot create quiesce message"):
        smoke_restore._hook_request(action, timeout=0, work=tmp_path)
    assert request.read_bytes() == b"prior request"
    assert set(directory.iterdir()) == {nonce_file, request}


def test_hook_handshake_files_actions_nonce_timeout_and_links(tmp_path, monkeypatch):
    directory = tmp_path / ".quiesce-hooks-test"
    directory.mkdir(mode=0o700)
    monkeypatch.setattr(smoke_restore, "WORK", tmp_path)
    monkeypatch.setenv(smoke_restore.QUIESCE_DIR_ENV, str(directory))
    smoke_restore._write_exclusive_json(directory / smoke_restore.QUIESCE_NONCE_FILE, {"nonce": NONCE})

    outcome = []

    def worker():
        try:
            smoke_restore._hook_request("stop", timeout=3, work=tmp_path)
            outcome.append("ok")
        except (OSError, RuntimeError) as exc:
            outcome.append(type(exc).__name__)

    thread = threading.Thread(target=worker)
    thread.start()
    request_path = directory / "stop.request"
    _wait_until(request_path.exists)
    assert json.loads(request_path.read_text(encoding="utf-8")) == {"action": "stop", "nonce": NONCE}
    smoke_restore._write_host_ack(directory, action="stop", nonce=NONCE, status="ok")
    thread.join(timeout=3)
    assert outcome == ["ok"]
    with pytest.raises(ValueError):
        smoke_restore._hook_request("reload", work=tmp_path)

    # Environment nonce override and acknowledgement error both fail closed.
    outcome.clear()
    directory2 = tmp_path / ".quiesce-hooks-error"
    directory2.mkdir(mode=0o700)
    monkeypatch.setenv(smoke_restore.QUIESCE_DIR_ENV, str(directory2))
    smoke_restore._write_exclusive_json(directory2 / smoke_restore.QUIESCE_NONCE_FILE, {"nonce": NONCE})

    def error_worker():
        try:
            smoke_restore._hook_request("start", timeout=3, work=tmp_path)
            outcome.append("unexpected")
        except RuntimeError as exc:
            outcome.append(str(exc))

    thread = threading.Thread(target=error_worker)
    thread.start()
    _wait_until((directory2 / "start.request").exists)
    smoke_restore._write_host_ack(directory2, action="start", nonce=NONCE, status="error")
    thread.join(timeout=3)
    assert outcome and "rejected" in outcome[0]

    # A symlinked acknowledgement must not be followed into a victim file.
    directory3 = tmp_path / ".quiesce-hooks-link"
    directory3.mkdir(mode=0o700)
    monkeypatch.setenv(smoke_restore.QUIESCE_DIR_ENV, str(directory3))
    victim = tmp_path / "victim"
    victim.write_text("keep", encoding="utf-8")
    ack_link = directory3 / "stop.ack"
    try:
        ack_link.symlink_to(victim)
    except OSError:
        ack_link = None
    if ack_link is not None:
        with pytest.raises(RuntimeError):
            smoke_restore._hook_request("stop", timeout=0.2, work=tmp_path)
        assert victim.read_text(encoding="utf-8") == "keep"

    directory4 = tmp_path / ".quiesce-hooks-timeout"
    directory4.mkdir(mode=0o700)
    monkeypatch.setenv(smoke_restore.QUIESCE_DIR_ENV, str(directory4))
    smoke_restore._write_exclusive_json(directory4 / smoke_restore.QUIESCE_NONCE_FILE, {"nonce": NONCE})
    with pytest.raises(TimeoutError):
        smoke_restore._hook_request("stop", timeout=0.01, work=tmp_path)
    assert (directory4 / "stop.request").is_file()


class FakeDc:
    def __init__(self, *, fail_up: bool = False):
        self.calls = []
        self.running = True
        self.cid = CID
        self.fail_up = fail_up
        self.on_stop = None

    def __call__(self, *args, **kwargs):
        self.calls.append(args)
        if args == ("ps", "-q", "headscale"):
            if not self.running:
                return SimpleNamespace(stdout=b"")
            return SimpleNamespace(stdout=(self.cid + "\n").encode())
        if args[:1] == ("stop",):
            self.running = False
            if self.on_stop is not None:
                self.on_stop()
            return SimpleNamespace(stdout=b"")
        if args[:1] == ("up",):
            if self.fail_up:
                raise RuntimeError("synthetic restart failure")
            self.running = True
            return SimpleNamespace(stdout=b"")
        raise AssertionError(f"unexpected fixed dc call: {args!r}")


class FakeProcess:
    def __init__(self, exit_code=None):
        self.exit_code = exit_code

    def poll(self):
        return self.exit_code


def _controller(tmp_path, dc, **kwargs):
    return smoke_restore.QuiesceController(
        dc,
        work=tmp_path,
        inspect_state=lambda cid: {
            "Running": dc.running,
            "Status": "running" if dc.running else "exited",
            "ExitCode": 0,
            "Health": {"Status": "healthy"},
        },
        **kwargs,
    )


def test_controller_handles_fixed_stop_probe_start_and_cleans(tmp_path, monkeypatch):
    dc = FakeDc()
    order = []
    controller = _controller(
        tmp_path,
        dc,
        nonce=NONCE,
        on_frozen=lambda: order.append("frozen" if not dc.running else "bad-frozen"),
        on_resumed=lambda: order.append("resumed" if dc.running else "bad-resumed"),
    )
    controller.prepare()
    assert controller.handshake_dir is not None
    assert json.loads((controller.handshake_dir / smoke_restore.QUIESCE_NONCE_FILE).read_text()) == {"nonce": NONCE}
    monkeypatch.setenv(smoke_restore.QUIESCE_DIR_ENV, str(controller.handshake_dir))
    outcome = []

    def worker():
        try:
            smoke_restore._hook_request("stop", timeout=3, work=tmp_path)
            smoke_restore._hook_request("start", timeout=3, work=tmp_path)
            outcome.append("ok")
        except (OSError, RuntimeError) as exc:
            outcome.append(type(exc).__name__)

    thread = threading.Thread(target=worker)
    thread.start()
    controller.serve(FakeProcess())
    thread.join(timeout=3)
    assert outcome == ["ok"]
    assert order == ["frozen", "resumed"]
    assert dc.calls[0] == ("ps", "-q", "headscale")
    assert dc.calls[1] == ("stop", "--timeout", "10", "headscale")
    assert dc.calls[2][0] == "up"
    assert dc.calls[2][1:6] == ("-d", "--no-deps", "--pull", "never", "--wait")
    assert dc.calls[2][-1] == "headscale"
    assert all(call[-1] == "headscale" for call in dc.calls)
    assert not controller.handshake_dir.exists()
    assert controller.state == "started"


def test_controller_timeout_and_process_exit_recover_headscale(tmp_path):
    dc = FakeDc()
    controller = _controller(tmp_path, dc, nonce=NONCE)
    controller.prepare()
    _write_json(controller.handshake_dir / "stop.request", {"action": "stop", "nonce": NONCE})
    with pytest.raises(smoke_restore.QuiesceError, match="timed out"):
        controller.serve(None, request_timeout=0.01)
    assert dc.running is True
    assert any(call[:1] == ("up",) for call in dc.calls)
    assert not controller.handshake_dir.exists()

    dc2 = FakeDc()
    controller2 = _controller(tmp_path, dc2, nonce=NONCE)
    controller2.prepare()
    _write_json(controller2.handshake_dir / "stop.request", {"action": "stop", "nonce": NONCE})
    process = FakeProcess()
    dc2.on_stop = lambda: setattr(process, "exit_code", 9)
    with pytest.raises(smoke_restore.QuiesceError, match="helper exited"):
        controller2.serve(process, request_timeout=1)
    assert dc2.running is True
    assert not controller2.handshake_dir.exists()


def test_controller_interruption_and_restart_failure_cleanup(tmp_path):
    dc = FakeDc()

    def interrupted():
        raise KeyboardInterrupt()

    controller = _controller(tmp_path, dc, nonce=NONCE, on_frozen=interrupted)
    controller.prepare()
    _write_json(controller.handshake_dir / "stop.request", {"action": "stop", "nonce": NONCE})
    with pytest.raises(KeyboardInterrupt):
        controller.serve(None, request_timeout=1)
    assert dc.running is True
    assert not controller.handshake_dir.exists()

    dc_fail = FakeDc(fail_up=True)
    controller_fail = _controller(tmp_path, dc_fail, nonce=NONCE)
    controller_fail.prepare()
    _write_json(controller_fail.handshake_dir / "stop.request", {"action": "stop", "nonce": NONCE})
    _write_json(controller_fail.handshake_dir / "start.request", {"action": "start", "nonce": NONCE})
    with pytest.raises(smoke_restore.QuiesceError, match="restart or verification failed"):
        controller_fail.serve(None, request_timeout=1)
    assert sum(1 for call in dc_fail.calls if call[:1] == ("up",)) >= 2
    assert not controller_fail.handshake_dir.exists()


def test_split_helper_command_is_fixed_and_isolated(tmp_path):
    helper = ["docker", "run", "--rm", "--pull=never", "--network=none", "--read-only",
              "--user=0:0", "--tmpfs=/tmp", "-v", "/work:/work", "--entrypoint=python"]
    handshake = tmp_path / ".quiesce-hooks-abc"
    command = smoke_restore.build_split_helper_command(
        helper,
        python="meshctl-image",
        repo=Path("/repo"),
        handshake_dir=handshake,
        anchor_cid=CID,
    )
    assert "--network=container:" + CID in command
    assert "--network=none" not in command
    assert "--read-only" in command and "--privileged" not in command
    assert not any("docker.sock" in str(part) for part in command)
    assert f"{smoke_restore.QUIESCE_DIR_ENV}=/work/{handshake.name}" in command
    assert not any("QUIESCE_NONCE" in str(part) for part in command)
    assert command[-3:] == ["meshctl-image", "/repo/tools/smoke_restore.py", "snapshot-split"]
    with pytest.raises(ValueError):
        smoke_restore.build_split_helper_command(
            helper, python="meshctl-image", repo=Path("/repo"), handshake_dir=handshake, anchor_cid="bad"
        )
    bad_helper = list(helper) + ["--privileged"]
    with pytest.raises(ValueError):
        smoke_restore.build_split_helper_command(
            bad_helper, python="meshctl-image", repo=Path("/repo"), handshake_dir=handshake, anchor_cid=CID
        )


def test_split_restore_compose_clone_rewrites_only_control_node_paths(tmp_path):
    work = tmp_path / "work"
    restored = work / "restored"
    doc = {
        "services": {
            "headscale": {
                "network_mode": "service:net-anchor",
                "depends_on": {"net-anchor": {"condition": "service_started"}},
                "volumes": ["headscale-data:/var/lib/headscale",
                            "${MESH_STATE_ROOT}/config/headscale:/etc/headscale:ro"],
            },
            "control-plane": {
                "network_mode": "service:net-anchor",
                "depends_on": {"headscale": {"condition": "service_started"}},
                "volumes": [
                    "control-data:/var/lib/ownmesh",
                    f"{work/'run/control'}:/run/ownmesh/control",
                    "${MESH_STATE_ROOT}/config:/etc/ownmesh:ro",
                ],
            },
        },
        "volumes": {
            "headscale-data": {"driver_opts": {"device": "${MESH_STATE_ROOT}/volumes/headscale-data"}},
            "control-data": {"driver_opts": {"device": "${MESH_STATE_ROOT}/volumes/control-data"}},
            "auth-secrets": {"driver_opts": {"device": "${MESH_STATE_ROOT}/volumes/auth-secrets"}},
        },
        "networks": {"default": {"internal": True}},
    }
    original = copy.deepcopy(doc)
    clone = smoke_restore.build_split_restore_compose(
        doc, name="om-smoke-restore", work=work, restored=restored
    )
    assert doc == original
    assert set(clone["services"]) == {"headscale", "control-plane"}
    assert clone["services"]["headscale"]["network_mode"] == "none"
    assert clone["services"]["control-plane"]["network_mode"] == "service:headscale"
    assert "depends_on" not in clone["services"]["headscale"]
    assert "depends_on" not in clone["services"]["control-plane"]
    assert f"{work/'restore-run/control'}:/run/ownmesh/control" in clone["services"]["control-plane"]["volumes"]
    assert "networks" not in clone
    assert clone["volumes"]["headscale-data"]["driver_opts"]["device"] == (
        str(restored / "nodes" / "control" / "headscale")
    )
    assert clone["volumes"]["control-data"]["driver_opts"]["device"] == (
        str(restored / "nodes" / "control" / "control-data")
    )
    assert clone["volumes"]["auth-secrets"]["driver_opts"]["device"] == (
        str(restored / "nodes" / "control" / "auth-secrets")
    )
    bad = copy.deepcopy(doc)
    bad["services"]["control-plane"]["privileged"] = True
    with pytest.raises(RuntimeError, match="privileged"):
        smoke_restore.build_split_restore_compose(bad, name="om-smoke-restore", work=work, restored=restored)


def test_run_split_clone_checks_quarantine_then_reconciles_then_releases():
    calls = []

    def copy_dc(*args, **kwargs):
        calls.append(("dc", args))

    def command(instance, task):
        calls.append(("command", task))

    smoke_restore.run_split_clone(copy_dc, command)
    assert calls[0][0] == "dc" and calls[0][1][0] == "up"
    assert calls[1][0] == "dc" and calls[1][1][0] == "exec"
    assert calls[1][1][5].startswith("blocked=True\n")
    assert "restore_quarantined" in calls[1][1][5]
    assert calls[2][1][:2] == ("stop", "control-plane")
    assert calls[3] == ("command", "reconcile-split")
    assert calls[4][1][:3] == ("up", "--force-recreate", "--no-deps")
    assert calls[5][1][5].startswith("blocked=False\n")
    assert "restore_quarantined" in calls[5][1][5]


def _fake_snapshot_functions(tmp_path, *, mutate_control=None, mutate_egress=None):
    work = tmp_path / "work"
    restored = work / "restored"
    states = work / "state"
    keys = work / "backup"
    snapshots = work / "snapshots"
    for path in (states, keys, snapshots):
        path.mkdir(parents=True, exist_ok=True)
    (keys / "backup-signing-test.pub.json").write_text("{}", encoding="utf-8")
    (keys / "backup-encryption.key").write_text("synthetic", encoding="utf-8")
    calls = []
    shared = "d" * 32
    freeze = {"freeze_id": "f" * 32, "schema_version": "0004_authority_overlap", "inventory_rev": 7,
              "high_water": {"subjects": {}, "targets": {}}}
    control_manifest = {
        "kind": "node", "node": "control", "backup_id": shared, "schema_version": "0004_authority_overlap",
        "inventory_rev": 7, "high_water": {"subjects": {}, "targets": {}},
        "headscale_snapshot": {
            "format": "sqlite-backup-api", "schema_version": None, "node_count": 2,
            "quiesced": True, "quiesce_hooks_used": True, "start_hook_ran": True,
            "development_only_unquiesced": False,
        },
        "logical_inputs": [{"name": "control-data/control.db"}],
    }
    egress_manifest = {
        "kind": "node", "node": "egress", "backup_id": shared, "schema_version": "0004_authority_overlap",
        "inventory_rev": 7, "high_water": {"subjects": {}, "targets": {}},
        "headscale_snapshot": {"format": "none", "schema_version": None, "node_count": None, "quiesced": False},
        "logical_inputs": [{"name": "egress-tls/hy2/cert.pem"}],
    }
    control_manifest_path = snapshots / "control.manifest.json"
    egress_manifest_path = snapshots / "egress.manifest.json"
    _write_json(control_manifest_path, control_manifest)
    _write_json(egress_manifest_path, egress_manifest)

    def backup_create_fn(**kwargs):
        calls.append(("create", kwargs))
        node = kwargs["node"]
        if node == "control":
            report = {
                "backup_id": shared, "node": "control", "artifact": "control.enc",
                "manifest": control_manifest_path.as_posix(), "signature": "control.sig",
                "manifest_doc": copy.deepcopy(control_manifest), "warnings": [],
                "freeze": copy.deepcopy(freeze), "thaw": {"thawed": True, "was_frozen": True, "freeze_id": "f" * 32},
                "steps": {
                    "freeze": "ok", "thaw": "ok",
                    "control_db": {"integrity": "ok"}, "headscale_db": {
                        "integrity": "ok", "quiesced": True, "development_only_unquiesced": False,
                    },
                },
            }
            if mutate_control:
                mutate_control(report)
            return report
        report = {
            "backup_id": shared, "node": "egress", "artifact": "egress.enc",
            "manifest": egress_manifest_path.as_posix(), "signature": "egress.sig",
            "manifest_doc": copy.deepcopy(egress_manifest), "warnings": [], "freeze": None, "thaw": None,
            "steps": {"freeze": "skipped"},
        }
        if mutate_egress:
            mutate_egress(report)
        return report

    def verify_manifest_fn(path, **kwargs):
        calls.append(("verify", Path(path).name))
        return {"ok": True}

    def combine_fn(**kwargs):
        calls.append(("combine", kwargs))
        composite_path = snapshots / "composite.manifest.json"
        _write_json(composite_path, {"kind": "composite", "backup_id": shared,
                                    "nodes": {"control": {}, "egress": {}}})
        return {"backup_id": shared, "nodes": {"control": {}, "egress": {}},
                "manifest": composite_path.as_posix(), "signature": "composite.sig"}

    def restore_fn(**kwargs):
        calls.append(("restore", kwargs))
        target = Path(kwargs["target_dir"])
        return _make_restored(target, backup_id=shared)

    return {
        "work": work, "restored": restored, "shared": shared, "calls": calls,
        "create": backup_create_fn, "combine": combine_fn,
        "restore": restore_fn, "verify": verify_manifest_fn,
    }


def test_split_snapshot_uses_real_helper_signatures_shared_id_and_quiesce_evidence(tmp_path):
    fake = _fake_snapshot_functions(tmp_path)
    result = smoke_restore.run_split_snapshot(
        work=fake["work"], restored=fake["restored"], shared_id=fake["shared"],
        backup_create_fn=fake["create"], backup_combine_fn=fake["combine"],
        backup_restore_fn=fake["restore"], verify_manifest_fn=fake["verify"],
    )
    creates = [call[1] for call in fake["calls"] if call[0] == "create"]
    assert [call["node"] for call in creates] == ["control", "egress"]
    control, egress = creates
    assert control["backup_id"] == egress["backup_id"] == fake["shared"]
    assert control["headscale_quiesce_cmd"] == smoke_restore.SPLIT_QUIESCE_CMD
    assert control["headscale_start_cmd"] == smoke_restore.SPLIT_START_CMD
    assert control["freeze_ttl_s"] == smoke_restore.SPLIT_FREEZE_TTL_S
    assert "skip_freeze" not in control
    assert "skip_freeze" not in egress and "headscale_quiesce_cmd" not in egress
    assert [call[0] for call in fake["calls"]] == ["create", "create", "verify", "verify", "combine", "verify", "restore"]
    assert fake["calls"][4][1]["manifests"][0].name == "control.manifest.json"
    assert fake["calls"][4][1]["manifests"][1].name == "egress.manifest.json"
    assert fake["calls"][6][1]["manifest_path"].name == "composite.manifest.json"
    assert result["validation"]["markers"]["control"]["quarantined"] is True
    assert result["validation"]["markers"]["egress"]["quarantined"] is True


@pytest.mark.parametrize(
    "mutator",
    [
        lambda report: report["manifest_doc"]["headscale_snapshot"].update(quiesced=False),
        lambda report: report["manifest_doc"]["headscale_snapshot"].update(quiesce_hooks_used=False),
        lambda report: report["manifest_doc"]["headscale_snapshot"].update(start_hook_ran=False),
        lambda report: report["steps"]["headscale_db"].update(development_only_unquiesced=True),
        lambda report: report.update(warnings=["DEVELOPMENT ONLY: no quiesce"]),
        lambda report: report["thaw"].update(was_frozen=False),
        lambda report: report["manifest_doc"].update(inventory_rev=8),
    ],
)
def test_split_snapshot_fails_closed_on_unquiesced_or_mismatched_control(tmp_path, mutator):
    fake = _fake_snapshot_functions(tmp_path, mutate_control=mutator)
    with pytest.raises(RuntimeError):
        smoke_restore.run_split_snapshot(
            work=fake["work"], restored=fake["restored"], shared_id=fake["shared"],
            backup_create_fn=fake["create"], backup_combine_fn=fake["combine"],
            backup_restore_fn=fake["restore"], verify_manifest_fn=fake["verify"],
        )
    assert not any(call[0] in ("combine", "restore") for call in fake["calls"])


def test_split_snapshot_fails_closed_on_egress_freeze_or_control_data(tmp_path):
    bad_cases = [
        lambda report: report["steps"].update(freeze="ok"),
        lambda report: report.update(freeze={"freeze_id": "f" * 32}),
        lambda report: report["manifest_doc"]["headscale_snapshot"].update(format="sqlite-backup-api"),
        lambda report: report["manifest_doc"]["headscale_snapshot"].update(quiesced=True),
        lambda report: report["manifest_doc"].update(logical_inputs=[{"name": "control-data/control.db"}]),
        lambda report: report["manifest_doc"].update(logical_inputs=[]),
    ]
    for index, mutator in enumerate(bad_cases):
        fake = _fake_snapshot_functions(tmp_path / f"case-{index}", mutate_egress=mutator)
        with pytest.raises(RuntimeError):
            smoke_restore.run_split_snapshot(
                work=fake["work"], restored=fake["restored"], shared_id=fake["shared"],
                backup_create_fn=fake["create"], backup_combine_fn=fake["combine"],
                backup_restore_fn=fake["restore"], verify_manifest_fn=fake["verify"],
            )
        assert not any(call[0] in ("combine", "restore") for call in fake["calls"])


@pytest.mark.parametrize(
    "mutation",
    [
        "missing_egress_marker",
        "wrong_egress_marker_node",
        "missing_control_db",
        "db_not_quarantined",
        "missing_egress_payload",
        "wrong_root_target",
        "wrong_backup_id",
        "missing_root_marker",
    ],
)
def test_composite_restore_validation_checks_db_and_both_markers(tmp_path, mutation):
    root = tmp_path / "restored"
    result = _make_restored(root)
    smoke_restore._validate_composite_restore(result, restored_root=root, expected_backup_id=BACKUP_ID)
    if mutation == "missing_egress_marker":
        (root / "nodes" / "egress" / ".ownmesh-restore.json").unlink()
    elif mutation == "wrong_egress_marker_node":
        marker = root / "nodes" / "egress" / ".ownmesh-restore.json"
        doc = json.loads(marker.read_text())
        doc["node"] = "control"
        _write_json(marker, doc)
    elif mutation == "missing_control_db":
        (root / "nodes" / "control" / "control-data" / "control.db").unlink()
    elif mutation == "db_not_quarantined":
        _set_db(root, quarantined=0)
    elif mutation == "missing_egress_payload":
        (root / "nodes" / "egress" / "egress-tls" / "hy2" / "cert.pem").unlink()
    elif mutation == "wrong_root_target":
        marker = root / ".ownmesh-restore.json"
        doc = json.loads(marker.read_text())
        doc["nodes"]["egress"]["target"] = "/wrong"
        _write_json(marker, doc)
    elif mutation == "wrong_backup_id":
        marker = root / ".ownmesh-restore.json"
        doc = json.loads(marker.read_text())
        doc["backup_id"] = "e" * 32
        _write_json(marker, doc)
    else:
        (root / ".ownmesh-restore.json").unlink()
    with pytest.raises(RuntimeError):
        smoke_restore._validate_composite_restore(result, restored_root=root, expected_backup_id=BACKUP_ID)


def test_split_reconcile_fault_reentry_keeps_db_and_both_markers_then_releases(tmp_path):
    root = tmp_path / "restored"
    _make_restored(root)
    calls = []
    namespace_checks = []

    def reconcile(**kwargs):
        calls.append(kwargs)
        if len(calls) == 1:
            assert kwargs["headscale_url"] == "http://127.0.0.1:1"
            assert kwargs["admin_password"]
            _set_db(root, epoch=2)
            marker = root / "nodes" / "control" / ".ownmesh-restore.json"
            doc = json.loads(marker.read_text())
            doc["quarantine_status"] = "incomplete"
            _write_json(marker, doc)
            return {"status": "incomplete", "quarantined": True, "reason": "synthetic unavailable Headscale"}
        if len(calls) == 2:
            assert "headscale_url" not in kwargs
            _set_db(root, quarantined=0, reconciled_at="2026-01-01T00:05:00Z")
            for marker_path, extra in (
                (root / ".ownmesh-restore.json", {}),
                (root / "nodes" / "control" / ".ownmesh-restore.json", {}),
                (root / "nodes" / "egress" / ".ownmesh-restore.json",
                 {"steps": {"egress_tls_renewal_pending": True}}),
            ):
                doc = json.loads(marker_path.read_text())
                doc.update({"quarantined": False, "reconciled_at": "2026-01-01T00:05:00Z"})
                doc.update(extra)
                _write_json(marker_path, doc)
            return {"status": "reconciled", "headscale": {"deleted": ["2", "1"]}}
        return {"status": "already_reconciled"}

    result = smoke_restore.run_split_reconcile(
        root, reconcile=reconcile, check_namespace=lambda: namespace_checks.append(True)
    )
    assert namespace_checks == [True]
    assert result["blocked"]["status"] == "incomplete"
    assert result["completed"]["status"] == "reconciled"
    assert len(calls) == 3
    assert result["after_fault"]["quarantined"] == 1
    assert result["after_fault"]["epoch"] == 2
    assert all(marker["quarantined"] is True for marker in result["after_fault"]["markers"].values())
    assert result["after_release"]["quarantined"] == 0
    assert result["after_release"]["epoch"] == 2
    assert result["after_release"]["root"]["quarantined"] is False
    assert all(marker["quarantined"] is False for marker in result["after_release"]["markers"].values())
    assert result["after_release"]["markers"]["egress"]["steps"]["egress_tls_renewal_pending"] is True
    assert result["after_again"]["epoch"] == 2
    assert result["after_again"]["quarantined"] == 0


def test_split_reconcile_rejects_missing_egress_release_or_fault_mutation(tmp_path):
    root = tmp_path / "restored"
    _make_restored(root)
    calls = []

    def bad_release(**kwargs):
        calls.append(kwargs)
        if len(calls) == 1:
            _set_db(root, epoch=2)
            return {"status": "incomplete", "quarantined": True}
        _set_db(root, quarantined=0, reconciled_at="2026-01-01T00:05:00Z")
        for marker_path in (root / ".ownmesh-restore.json", root / "nodes" / "control" / ".ownmesh-restore.json"):
            doc = json.loads(marker_path.read_text())
            doc.update({"quarantined": False, "reconciled_at": "2026-01-01T00:05:00Z"})
            _write_json(marker_path, doc)
        return {"status": "reconciled", "headscale": {"deleted": ["1", "2"]}}

    with pytest.raises(RuntimeError, match="did not release"):
        smoke_restore.run_split_reconcile(root, reconcile=bad_release)


def test_probe_scripts_compile_and_host_probes_use_fixed_requests():
    for script in (smoke_restore.PROBE_PREPARE_SCRIPT, smoke_restore.PROBE_FROZEN_SCRIPT,
                   smoke_restore.PROBE_THAWED_SCRIPT):
        compile(script, "<smoke-probe>", "exec")

    calls = []

    class ProbeDc:
        def __init__(self):
            self.responses = [
                {"stdout": (json.dumps({"cookie": "s=1", "csrf": "csrf-value",
                                        "source_ip": "100.64.0.11", "device_id": "dev_x"}) + "\n").encode()},
                {"stdout": b"PASS freeze rejects issuance and join while reads stay available\n"},
                {"stdout": b"502\n"},
                {"stdout": b"PASS thaw released device issuance\n"},
                {"stdout": b"200\n"},
            ]

        def __call__(self, *args, **kwargs):
            calls.append((args, kwargs))
            payload = self.responses.pop(0)
            return SimpleNamespace(returncode=0, **payload)

    dc = ProbeDc()
    context = smoke_restore.prepare_freeze_probe(dc, "synthetic-admin-password")
    assert context["device_id"] == "dev_x"
    assert "synthetic-admin-password" not in " ".join(calls[0][0])
    assert calls[0][0][0:3] == ("exec", "-T", "control-plane")
    assert calls[0][0][3] == "python" and calls[0][0][4] == "-c"
    assert calls[0][0][5] == smoke_restore.PROBE_PREPARE_SCRIPT
    assert b"synthetic-admin-password" in calls[0][1]["input"]
    smoke_restore.probe_frozen(dc, context)
    assert calls[-1][0][0:4] == ("exec", "-T", "caddy", "curl")
    assert not any(shell in " ".join(calls[-1][0]).split() for shell in ("sh", "bash"))
    smoke_restore.probe_thawed(dc, context)
    assert calls[-1][1]["stdout"] is smoke_restore.subprocess.PIPE

    bad_dc = ProbeDc()
    bad_dc.responses = [
        {"stdout": b"not-json"},
    ]
    with pytest.raises(RuntimeError):
        smoke_restore.prepare_freeze_probe(bad_dc, "synthetic-admin-password")
