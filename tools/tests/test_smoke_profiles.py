"""Offline orchestration tests for tools/smoke_profiles.py (no Docker/network)."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import types
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
TOOLS_ROOT = REPO_ROOT / "tools"
if str(TOOLS_ROOT) not in sys.path:
    sys.path.insert(0, str(TOOLS_ROOT))

import smoke_profiles

ADMIN_PASSWORD = "synthetic-profile-admin-marker"
PROJECT = "om-profile-test"
DEVICE_ID = "dev_profile0"
LOCATOR = (
    "ownmesh://join/v1?s=https%3A%2F%2Fmesh.example.test"
    "&b=0123456789abcdef0123456789abcdef"
    "&f=" + "a" * 64
)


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


def _write_fake_app(root: Path) -> Path:
    app = root / "app"
    (app / "domain").mkdir(parents=True)
    for relative in smoke_profiles.REQUIRED_APP_FILES:
        (app / relative).write_text(f"# public {relative}\n", encoding="utf-8")
    return app


def test_profiles_flag_is_opt_in_and_requires_exact_environment() -> None:
    smoke_compose = _load_smoke_compose()
    assert smoke_compose.profiles_mode_from_env({}) is False
    assert smoke_compose.profiles_mode_from_env({"OWNMESH_SMOKE_PROFILES": "0"}) is False
    with pytest.raises(RuntimeError, match="must be 0 or 1"):
        smoke_compose.profiles_mode_from_env({"OWNMESH_SMOKE_PROFILES": "2"})
    valid = {
        "OWNMESH_SMOKE_PROFILES": "1",
        "OWNMESH_SMOKE_INVENTORY_SECONDS": "35",
        "OWNMESH_SMOKE_DATAPLANE": "1",
        "TAILSCALE_BIN_DIR": "/opt/tailscale",
    }
    assert smoke_compose.profiles_mode_from_env(valid) is True
    with pytest.raises(RuntimeError, match="OWNMESH_SMOKE_DATAPLANE=1"):
        smoke_compose.profiles_mode_from_env({**valid, "OWNMESH_SMOKE_DATAPLANE": "0"})
    for seconds in ("60", "15", "0", ""):
        with pytest.raises(RuntimeError, match="OWNMESH_SMOKE_INVENTORY_SECONDS"):
            smoke_compose.profiles_mode_from_env({**valid, "OWNMESH_SMOKE_INVENTORY_SECONDS": seconds})
    with pytest.raises(RuntimeError, match="OWNMESH_SMOKE_RESTORE=1"):
        smoke_compose.profiles_mode_from_env({**valid, "OWNMESH_SMOKE_RESTORE": "1"})
    assert smoke_compose.profiles_mode_from_env({
        "OWNMESH_SMOKE_PROFILES": "1",
        "OWNMESH_SMOKE_INVENTORY_SECONDS": "35",
        "OWNMESH_SMOKE_DATAPLANE": "1",
    }) is True
    # Default runs remain untouched by the new switch.
    assert smoke_compose.inventory_mode_from_env({
        "OWNMESH_SMOKE_INVENTORY_SECONDS": "60",
        "OWNMESH_SMOKE_DATAPLANE": "1",
        "TAILSCALE_BIN_DIR": "/opt/tailscale",
    }) == 60


def test_check_clients_rejects_profiles_environment_before_docker(monkeypatch) -> None:
    smoke_compose = _load_smoke_compose()

    def forbidden_dc(*args, **kwargs):
        raise AssertionError("Docker helper must not be called during validation")

    with pytest.raises(RuntimeError, match="RESTORE"):
        smoke_compose.check_clients(
            forbidden_dc, Path("."), PROJECT, Path("."), [], ADMIN_PASSWORD,
            restore=lambda: None, inventory_seconds=35, profiles=True,
        )
    monkeypatch.setattr(smoke_compose, "WITH_DATA", True)
    with pytest.raises(RuntimeError, match="INVENTORY_SECONDS=35"):
        smoke_compose.check_clients(
            forbidden_dc, Path("."), PROJECT, Path("."), [], ADMIN_PASSWORD,
            restore=None, inventory_seconds=15, profiles=True,
        )
    monkeypatch.setattr(smoke_compose, "WITH_DATA", False)
    with pytest.raises(RuntimeError, match="DATAPLANE=1"):
        smoke_compose.check_clients(
            forbidden_dc, Path("."), PROJECT, Path("."), [], ADMIN_PASSWORD,
            restore=None, inventory_seconds=35, profiles=True,
        )


def test_prepare_actor_assets_public_permissions_mounts_and_cleanup(tmp_path: Path) -> None:
    work = tmp_path / "work"
    work.mkdir()
    actor_source = tmp_path / "actor.py"
    actor_source.write_text("print('public actor')\n", encoding="utf-8")
    app = _write_fake_app(tmp_path)
    assets = smoke_profiles.prepare_actor_assets(work, actor_source=actor_source, control_app_dir=app)
    assert assets == work / "smoke-profiles"
    assert (assets / "smoke_profiles_actor.py").read_text(encoding="utf-8") == "print('public actor')\n"
    for relative in smoke_profiles.REQUIRED_APP_FILES:
        copied = assets / "app" / relative
        assert copied.is_file()
        if os.name != "nt":
            assert stat.S_IMODE(copied.stat().st_mode) == 0o644
    if os.name != "nt":
        assert stat.S_IMODE(assets.stat().st_mode) == 0o755
    assert smoke_profiles.client_mount_args(assets) == [
        "-v", f"{assets}:/smoke-profiles:ro", "-e", "PYTHONPATH=/smoke-profiles",
    ]
    assert smoke_profiles.profile_worker_command("proj-client-0") == [
        "docker", "exec", "-i", "proj-client-0", "python", "-Bu", "/smoke-profiles/smoke_profiles_actor.py",
    ]
    with pytest.raises(smoke_profiles.ProfilesSmokeError, match="assets unavailable"):
        smoke_profiles.prepare_actor_assets(work, actor_source=tmp_path / "missing.py", control_app_dir=app)
    runtime = smoke_profiles.ProfilesRuntime(
        work=work, actor_source=actor_source, control_app_dir=app
    )
    assert runtime.assets.is_dir()
    runtime.close()
    assert not runtime.assets.exists()


def test_hosts_helpers_update_in_place_and_only_allow_overlay_admin(tmp_path: Path) -> None:
    assert smoke_profiles.initial_client_hosts("172.18.0.2") == (
        "127.0.0.1 localhost\n172.18.0.2 hs.example.test\n172.18.0.2 mesh.example.test\n"
    )
    for bad in ("127.0.0.1", "169.254.1.1", "100.64.0.2", "not-an-ip"):
        with pytest.raises(smoke_profiles.ProfilesSmokeError):
            smoke_profiles.initial_client_hosts(bad)
    hosts = tmp_path / "hosts"
    hosts.write_text(smoke_profiles.initial_client_hosts("172.18.0.2"), encoding="utf-8")
    inode = hosts.stat().st_ino
    smoke_profiles.update_admin_hosts(hosts, "100.64.0.2")
    text = hosts.read_text(encoding="utf-8")
    assert "100.64.0.2 admin.example.test" in text
    assert "100.64.0.2 internal.example.test" in text
    assert "172.18.0.2 mesh.example.test" in text
    assert hosts.stat().st_ino == inode
    if os.name != "nt":
        assert stat.S_IMODE(hosts.stat().st_mode) == 0o644
    smoke_profiles.update_admin_hosts(hosts, "100.64.0.2")
    assert hosts.read_text(encoding="utf-8").count("admin.example.test") == 1
    for bad in ("172.18.0.2", "100.128.0.2", "fd7a:115c:a1e0::2"):
        with pytest.raises(smoke_profiles.ProfilesSmokeError, match="admin address invalid"):
            smoke_profiles.update_admin_hosts(hosts, bad)


class FakeWorker:
    def __init__(self, responses: list[dict[str, Any]]) -> None:
        self.responses = list(responses)
        self.requests: list[dict[str, Any]] = []
        self.finished = False
        self.aborted = False

    def request(self, message: dict[str, Any], timeout: float | None = None) -> dict[str, Any]:
        del timeout
        self.requests.append(message)
        return self.responses.pop(0)

    def close_after_finish(self, timeout: float | None = None) -> None:
        del timeout
        self.finished = True

    def abort(self) -> None:
        self.aborted = True


def test_profile_session_rejects_unauthorized_output_and_errors() -> None:
    worker = FakeWorker([
        {"ok": True, "auth_key": "SECRET-SHOULD-NOT-LEAVE"},
        {"ok": False, "error": "bootstrap_replay_not_rejected"},
        {"ok": False, "error": "SECRET-PRIVATE-ERROR"},
        {"ok": True, "phase": "join", "egress_available": False},
        {"ok": True, "phase": "final", "egress_available": False},
        {"ok": True},
    ])
    session = smoke_profiles.ProfileSession(role="profile-0", worker=worker)
    with pytest.raises(smoke_profiles.ProfilesSmokeError) as exc:
        session.init(locator=LOCATOR, device_id=DEVICE_ID)
    assert str(exc.value) == "profile protocol error"
    assert "SECRET" not in str(exc.value)
    with pytest.raises(smoke_profiles.ProfilesSmokeError) as exc:
        session.join()
    assert str(exc.value) == "profile bootstrap_replay_not_rejected"
    with pytest.raises(smoke_profiles.ProfilesSmokeError) as exc:
        session.join()
    assert str(exc.value) == "profile protocol error"
    assert "SECRET" not in str(exc.value)
    assert session.final(
        ipv4="100.64.0.11", ipv6="fd7a:115c:a1e0::11", control_address="100.64.0.2", egress_available=False
    )["phase"] == "join"
    assert worker.requests[0] == {"op": "init", "locator": LOCATOR, "device": DEVICE_ID}


def test_profile_worker_uses_popen_pipes_and_never_puts_secrets_in_command(tmp_path: Path) -> None:
    script = tmp_path / "fake_actor.py"
    log = tmp_path / "fake_actor.log"
    script.write_text(
        "import json, sys\n"
        "from pathlib import Path\n"
        f"log = Path({str(log)!r})\n"
        "for raw in sys.stdin:\n"
        "    message = json.loads(raw)\n"
        "    with log.open('a', encoding='utf-8') as h:\n"
        "        h.write(json.dumps(message) + '\\n')\n"
        "    op = message['op']\n"
        "    if op == 'init':\n"
        "        print('{\"ok\":true}', flush=True)\n"
        "    elif op == 'join':\n"
        "        print('{\"ok\":true,\"phase\":\"join\"}', flush=True)\n"
        "    elif op == 'stable':\n"
        "        print('{\"ok\":true,\"status\":304}', flush=True)\n"
        "    elif op == 'finish':\n"
        "        print('{\"ok\":true}', flush=True)\n"
        "        break\n",
        encoding="utf-8",
    )
    actor_source = tmp_path / "actor.py"
    actor_source.write_text("# fake\n", encoding="utf-8")
    app = _write_fake_app(tmp_path)
    recorded: list[list[str]] = []

    def fake_popen(command: list[str], **kwargs: Any):
        recorded.append(list(command))
        return subprocess.Popen([sys.executable, "-B", str(script)], **kwargs)

    work = tmp_path / "work"
    work.mkdir()
    runtime = smoke_profiles.ProfilesRuntime(
        work=work,
        actor_source=actor_source,
        control_app_dir=app,
        popen_factory=fake_popen,
        request_timeout=5.0,
    )
    try:
        session = runtime.start(
            client_name="proj-client-0", device_id=DEVICE_ID, locator=LOCATOR, role="profile-0"
        )
        session.join()
        session.stable()
        session.finish()
        assert recorded == [[
            "docker", "exec", "-i", "proj-client-0", "python", "-Bu", "/smoke-profiles/smoke_profiles_actor.py",
        ]]
        assert not any(LOCATOR in " ".join(command) for command in recorded)
        logged = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
        assert logged[0] == {"op": "init", "locator": LOCATOR, "device": DEVICE_ID}
        assert logged[-1] == {"op": "finish"}
    finally:
        runtime.close()


def test_profile_runtime_cleans_up_on_init_failure(tmp_path: Path) -> None:
    script = tmp_path / "bad_actor.py"
    script.write_text(
        "print('{\"ok\":false,\"error\":\"auth_failed\"}', flush=True)\n",
        encoding="utf-8",
    )
    actor_source = tmp_path / "actor.py"
    actor_source.write_text("# fake\n", encoding="utf-8")
    app = _write_fake_app(tmp_path)
    processes: list[subprocess.Popen[bytes]] = []

    def fake_popen(command: list[str], **kwargs: Any):
        processed = subprocess.Popen([sys.executable, "-B", str(script)], **kwargs)
        processes.append(processed)
        return processed

    work = tmp_path / "work"
    work.mkdir()
    runtime = smoke_profiles.ProfilesRuntime(
        work=work,
        actor_source=actor_source,
        control_app_dir=app,
        popen_factory=fake_popen,
        request_timeout=5.0,
    )
    try:
        with pytest.raises(smoke_profiles.ProfilesSmokeError, match="profile auth_failed"):
            runtime.start(
                client_name="proj-client-0", device_id=DEVICE_ID, locator=LOCATOR, role="profile-0"
            )
        assert len(processes) == 1
        assert processes[0].poll() is not None
    finally:
        runtime.close()


class FakeSession:
    def __init__(self, responses: list[dict[str, Any]]) -> None:
        self.responses = list(responses)
        self.calls = 0

    def final(self, **kwargs: Any) -> dict[str, Any]:
        del kwargs
        self.calls += 1
        return self.responses.pop(0)


def test_poll_final_profile_retries_until_matching_final_and_enforces_deadline() -> None:
    now = [0.0]
    sleeps: list[float] = []

    def clock() -> float:
        return now[0]

    def sleep(seconds: float) -> None:
        sleeps.append(seconds)
        now[0] += seconds

    session = FakeSession([
        {"phase": "pending", "egress_available": False},
        {"phase": "join", "egress_available": False},
        {"phase": "final", "egress_available": False},
    ])
    smoke_profiles.poll_final_profile(
        session,
        ipv4="100.64.0.11",
        ipv6="fd7a:115c:a1e0::11",
        control_address="100.64.0.2",
        egress_available=False,
        deadline=60.0,
        clock=clock,
        sleep=sleep,
        interval=1.0,
    )
    assert session.calls == 3
    assert sleeps == [1.0, 1.0]

    timeout_session = FakeSession([{"phase": "pending", "egress_available": False}] * 10)
    with pytest.raises(smoke_profiles.ProfilesSmokeError, match="profile egress refresh deadline exceeded"):
        smoke_profiles.poll_final_profile(
            timeout_session,
            ipv4="100.64.0.11",
            ipv6="fd7a:115c:a1e0::11",
            control_address="100.64.0.2",
            egress_available=True,
            deadline=1.0,
            clock=clock,
            sleep=sleep,
            interval=1.0,
            timeout_message="profile egress refresh deadline exceeded",
        )

    # A final response after the deadline is rejected even if the flags match.
    now[0] = 10.0
    late = FakeSession([{"phase": "final", "egress_available": False}])
    with pytest.raises(smoke_profiles.ProfilesSmokeError, match="profile final deadline exceeded"):
        smoke_profiles.poll_final_profile(
            late,
            ipv4="100.64.0.11",
            ipv6="fd7a:115c:a1e0::11",
            control_address="100.64.0.2",
            egress_available=False,
            deadline=1.0,
            clock=clock,
            sleep=sleep,
        )


def test_control_helpers_use_enroll_path_and_fixed_failures() -> None:
    bodies: list[str] = []

    def api(body: str) -> bytes:
        bodies.append(body)
        if "create_device" in body:
            return json.dumps({
                "device": DEVICE_ID,
                "locator": LOCATOR,
                "key": "synthetic-membership-key",
                "user": "om_dev_profile0",
                "preauth_id": "preauth-1",
            }).encode()
        if "action_recheck" in body:
            return json.dumps({
                "device": {
                    "id": DEVICE_ID,
                    "status": "active",
                    "ipv4": "100.64.0.11",
                    "ipv6": "fd7a:115c:a1e0::11",
                }
            }).encode()
        if "node_for_device" in body:
            return json.dumps({
                "id": "node-1",
                "addresses": ["100.64.0.11", "fd7a:115c:a1e0::11"],
            }).encode()
        if "validate_node_addresses" in body:
            return b'{"rejected":true}'
        raise AssertionError("unexpected control script")

    created = smoke_profiles.create_profile_device(api, 0)
    assert created == {
        "device": DEVICE_ID,
        "locator": LOCATOR,
        "key": "synthetic-membership-key",
        "user": "om_dev_profile0",
        "preauth_id": "preauth-1",
    }
    create_source = bodies[0]
    assert "prepare_action" in create_source and "action_enroll" in create_source
    assert "membership_key" in create_source
    assert "synthetic-membership-key" not in create_source
    adopted = smoke_profiles.recheck_profile_device(api, DEVICE_ID)
    assert adopted["status"] == "active"
    assert "prepare_action" in bodies[1] and "action_recheck" in bodies[1]
    node = smoke_profiles.query_profile_node(api, DEVICE_ID)
    assert node["id"] == "node-1"
    smoke_profiles.verify_bad_prefix_rejected(api, DEVICE_ID)
    assert "validate_node_addresses" in bodies[3]
    assert "100.128.0.1" in bodies[3] and "fd00:64::1" in bodies[3]

    assert smoke_profiles.validate_overlay_pair(
        "100.64.0.11", "fd7a:115c:a1e0::11",
        node_addresses=["100.64.0.11", "fd7a:115c:a1e0::11"],
        adopted=adopted,
    ) == ("100.64.0.11", "fd7a:115c:a1e0::11")
    for args in (
        ("100.128.0.11", "fd7a:115c:a1e0::11"),
        ("100.65.0.11", "fd7a:115c:a1e0::11"),
        ("100.64.0.11", "fd00:64::11"),
    ):
        with pytest.raises(smoke_profiles.ProfilesSmokeError, match="address pairing invalid"):
            smoke_profiles.validate_overlay_pair(*args)
    with pytest.raises(smoke_profiles.ProfilesSmokeError, match="address pairing invalid"):
        smoke_profiles.validate_overlay_pair(
            "100.64.0.11", "fd7a:115c:a1e0::11", node_addresses=["100.64.0.11"]
        )
    before = {"id": "node-1", "addresses": ["100.64.0.11", "fd7a:115c:a1e0::11"]}
    smoke_profiles.require_same_single_node(before, dict(before))
    for after in (
        {"id": "node-2", "addresses": before["addresses"]},
        {"id": "node-1", "addresses": ["100.64.0.11"]},
    ):
        with pytest.raises(smoke_profiles.ProfilesSmokeError, match="node identity changed"):
            smoke_profiles.require_same_single_node(before, after)

    def bad_api(body: str) -> bytes:
        del body
        return b'{"device":"SECRET-RAW-RESPONSE"}'

    with pytest.raises(smoke_profiles.ProfilesSmokeError) as exc:
        smoke_profiles.create_profile_device(bad_api, 0)
    assert str(exc.value) == "profile control setup failed"
    assert "SECRET" not in str(exc.value)


def test_check_clients_profiles_flow_with_fake_components(monkeypatch, capsys, tmp_path: Path) -> None:
    smoke_compose = _load_smoke_compose()
    import smoke_egress
    import smoke_inventory
    import smoke_profiles as profile_mod

    monkeypatch.setattr(smoke_compose, "WITH_DATA", True)
    monkeypatch.setattr(smoke_compose, "WITH_EGRESS", True)
    events: list[str] = []

    class FakePlane:
        def __init__(self, *args, **kwargs):
            del args, kwargs
            self.underlay = "172.18.0.2"
            self.network = "om-profile-net"

    monkeypatch.setattr(smoke_egress, "DataPlane", FakePlane)

    def fake_create(api, index):
        del api
        events.append(f"create-{index}")
        return {
            "device": f"dev_profile{index}",
            "locator": f"ownmesh://join/v1?role={index}&opaque=LOCATOR-{index}",
            "key": f"KEY-{index}",
            "user": f"user-{index}",
            "preauth_id": f"preauth-{index}",
        }

    def fake_recheck(api, device):
        del api
        events.append(f"recheck-{device}")
        return {
            "id": device,
            "status": "active",
            "ipv4": "100.64.0.11" if device.endswith("0") else "100.64.0.22",
            "ipv6": "fd7a:115c:a1e0::11" if device.endswith("0") else "fd7a:115c:a1e0::22",
        }

    nodes_by_device = {
        "dev_profile0": {
            "id": "node-0",
            "user": "user-0",
            "preauth_id": "preauth-0",
            "addresses": ["100.64.0.11", "fd7a:115c:a1e0::11"],
        },
        "dev_profile2": {
            "id": "node-2",
            "user": "user-2",
            "preauth_id": "preauth-2",
            "addresses": ["100.64.0.22", "fd7a:115c:a1e0::22"],
        },
        "dev_infra": {
            "id": "node-1",
            "user": "user-infra",
            "preauth_id": "preauth-direct",
            "addresses": ["100.64.0.2", "fd7a:115c:a1e0::2"],
        },
    }

    def fake_query(api, device):
        del api
        events.append(f"query-{device}")
        node = nodes_by_device[device]
        if device != "dev_infra":
            return {"id": node["id"], "addresses": list(node["addresses"])}
        return {"id": node["id"], "addresses": list(node["addresses"])}

    def fake_validate_pair(ipv4, ipv6, **kwargs):
        del kwargs
        events.append("validate-pair")
        return (ipv4, ipv6)

    def fake_update_hosts(path, control):
        events.append(f"update-hosts-{path.name}-{control}")

    def fake_bad_prefix(api, device):
        del api, device
        events.append("bad-prefix")

    class FakeProfileSession:
        def __init__(self, role):
            self.role = role
            self.done = False

        def join(self):
            events.append(f"join-{self.role}")

        def stable(self):
            events.append(f"stable-{self.role}")

        def admin(self, password):
            assert password == ADMIN_PASSWORD
            events.append(f"admin-{self.role}")

        def finish(self):
            events.append(f"finish-{self.role}")
            self.done = True

        def close_quietly(self):
            events.append(f"close-{self.role}")

        def abort(self):
            events.append(f"abort-{self.role}")

    class FakeRuntime:
        def __init__(self, *, work):
            self.work = work
            self.clock_value = 0.0
            self.closed = False
            events.append("runtime-start")

        def mount_args(self):
            return ["-v", f"{self.work}/smoke-profiles:/smoke-profiles:ro", "-e", "PYTHONPATH=/smoke-profiles/app"]

        def clock(self):
            return self.clock_value

        def start(self, *, client_name, device_id, locator, role):
            events.append(f"start-{role}")
            assert "LOCATOR" in locator and client_name.endswith(role[-1])
            return FakeProfileSession(role)

        def finalize_until(self, session, **kwargs):
            events.append(f"finalize-{session.role}-{kwargs['egress_available']}")
            assert kwargs["deadline"] > 0

        def close(self):
            self.closed = True
            events.append("runtime-close")

    monkeypatch.setattr(profile_mod, "create_profile_device", fake_create)
    monkeypatch.setattr(profile_mod, "recheck_profile_device", fake_recheck)
    monkeypatch.setattr(profile_mod, "query_profile_node", fake_query)
    monkeypatch.setattr(profile_mod, "validate_overlay_pair", fake_validate_pair)
    monkeypatch.setattr(profile_mod, "update_admin_hosts", fake_update_hosts)
    monkeypatch.setattr(profile_mod, "verify_bad_prefix_rejected", fake_bad_prefix)
    monkeypatch.setattr(profile_mod, "require_same_single_node", lambda before, after: events.append("same-node"))
    monkeypatch.setattr(profile_mod, "ProfilesRuntime", FakeRuntime)

    def fake_check_egress(dc, helper, node, plane, admin):
        del dc, helper, plane, admin
        events.append("check-egress")
        assert node["id"] == "node-1"

    monkeypatch.setattr(smoke_compose, "check_egress", fake_check_egress)

    def fake_inventory(**kwargs):
        events.append("inventory")
        assert kwargs["seconds"] == 35

    monkeypatch.setattr(smoke_inventory, "run_inventory", fake_inventory)

    commands: list[tuple[Any, ...]] = []

    def fake_run(*args, **kwargs):
        commands.append((args, kwargs))
        events.append("run-" + " ".join(str(a) for a in args[:4]))
        if args[-2:] in (("/ts/tailscale", "version"), ("/ts/tailscaled", "--version")):
            contract = json.loads((REPO_ROOT / "contracts/version.json").read_text(encoding="utf-8"))
            version = contract["upstream"]["tailscale"]["version"]
            return subprocess.CompletedProcess(args, 0, f"{version}\n  build info\n".encode())
        return b""

    monkeypatch.setattr(smoke_compose, "run", fake_run)

    def fake_dc(*args, **kwargs):
        def completed(data: bytes):
            return subprocess.CompletedProcess([], 0, data, b"")

        if args[:3] == ("ps", "-q", "headscale"):
            return completed(b"namespace-id")
        if args[:4] == ("exec", "-T", "caddy", "cat"):
            return completed(b"public-ca")
        if args[:5] == ("exec", "-T", "control-plane", "python", "-c"):
            source = args[5]
            if "create_device" in source:
                # Infrastructure client 1 uses the original direct enroll path.
                assert "name='smoke-1'" in source
                return completed(json.dumps({
                    "key": "synthetic-direct-key",
                    "id": "preauth-direct",
                    "user": "user-infra",
                    "device": "dev_infra",
                }).encode())
            for device in ("dev_profile0", "dev_profile2", "dev_infra"):
                if f"node_for_device('{device}')" in source:
                    return completed(json.dumps(nodes_by_device[device]).encode())
            if "prepare_action(rt, dev, 'recheck'" in source:
                return completed(b"")
            if "delete_node" in source:
                return completed(b"")
            raise AssertionError("unexpected api script")
        raise AssertionError(f"unexpected dc arguments: {args[:5]!r}")

    smoke_compose.check_clients(
        fake_dc,
        tmp_path,
        PROJECT,
        Path("."),
        [],
        ADMIN_PASSWORD,
        restore=None,
        inventory_seconds=35,
        profiles=True,
    )

    assert events.count("join-profile-0") == 1
    for probe in (("/ts/tailscale", "version"), ("/ts/tailscaled", "--version")):
        assert len({args[2] for args, _ in commands if args[-2:] == probe}) == 3
    assert events.count("join-profile-2") == 1
    assert events.count("finalize-profile-0-False") == 1
    assert events.count("finalize-profile-2-False") == 1
    assert events.count("finalize-profile-0-True") == 1
    assert events.count("finalize-profile-2-True") == 1
    assert events.count("admin-profile-0") == 1 and events.count("admin-profile-2") == 1
    assert events.count("bad-prefix") == 1
    assert events.count("check-egress") == 1
    assert events.count("inventory") == 1
    assert events.index("finalize-profile-0-False") < events.index("check-egress")
    assert events.index("check-egress") < events.index("finalize-profile-0-True")
    assert events.count("finish-profile-0") == 1 and events.count("finish-profile-2") == 1
    assert "runtime-close" in events
    assert any(event.startswith("run-docker rm -f") for event in events[events.index("runtime-close") + 1:])
    assert not any("LOCATOR" in " ".join(str(part) for part in args) for args, _ in commands)
    auth_calls = [
        (args, kwargs)
        for args, kwargs in commands
        if len(args) >= 6 and args[0:3] == ("docker", "exec", "-i") and args[-2:] == ("-ec", "umask 077; cat >/tmp/auth")
    ]
    assert len(auth_calls) == 3
    auth_inputs = {kwargs["input"] for _args, kwargs in auth_calls}
    assert auth_inputs == {b"KEY-0", b"synthetic-direct-key", b"KEY-2"}
    for secret in ("KEY-0", "KEY-2", "synthetic-direct-key"):
        assert secret not in " ".join(str(part) for args, _ in commands for part in args)
    output = capsys.readouterr()
    assert "PASS" in output.out
    for secret in (
        "LOCATOR", ADMIN_PASSWORD, "100.64.0.11", "100.64.0.2", "preauth-direct",
        "KEY-0", "KEY-2", "synthetic-direct-key",
    ):
        assert secret not in output.out
