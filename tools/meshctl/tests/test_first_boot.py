"""Offline tests for first-boot planning/apply using fake Docker and Headscale replays."""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import shutil
import stat
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from conftest import ADMIN_PASSWORD
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from typer.testing import CliRunner

from meshctl import first_boot as fb
from meshctl.bootstrap import bootstrap
from meshctl.cli import app
from meshctl.config import load_deployment
from meshctl.render import render_all, write_render
from meshctl.util import MeshctlError

API_KEY = "hskey-api-" + "a" * 32
NEW_PREAUTH = "hskey-auth-" + "b" * 32
CONTROL_USER = "om-dev-control"
CONTROL_HOSTNAME = "ownmesh-control"


def tree_snapshot(root: Path) -> dict[str, str]:
    if not root.exists():
        return {}
    return {
        p.relative_to(root).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(root.rglob("*"))
        if p.is_file()
    }


def replace_protected_text(path: Path, text: str, *, encoding: str = "ascii", mode: int = 0o400) -> None:
    """Replace a 0400-owned-by-current-uid test file via a same-directory atomic rename."""
    tmp = path.with_name(f".{path.name}.test-{os.getpid()}-{secrets.token_hex(4)}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as fh:
            fd = -1
            fh.write(text.encode(encoding))
        if os.name != "nt":
            os.chmod(tmp, mode)
        os.replace(tmp, path)
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            if tmp.exists():
                tmp.unlink()
        except OSError:
            pass


class ControlStateEnv:
    """Bootstrapped split-control state using a control-valid deployment config."""

    def __init__(self, tmp_path: Path, repo: Path):
        self.tmp = tmp_path
        self.state = tmp_path / "state"
        self.backup_key_dir = tmp_path / "etc-ownmesh"
        self.runtime = tmp_path / "run"
        raw = (repo / "deploy" / "deployment.example.toml").read_text(encoding="utf-8")
        raw = raw.replace(
            'egress_auth_url = "http://127.0.0.1:8002/internal/v1/egress/auth"',
            'egress_auth_url = "https://internal.example.test/internal/v1/egress/auth"',
        )
        assert 'egress_auth_url = "https://internal.example.test/internal/v1/egress/auth"' in raw
        self.dep_file = tmp_path / "deployment.control.toml"
        self.dep_file.write_text(raw, encoding="utf-8")
        self.dep = load_deployment(self.dep_file)
        self.report = bootstrap(
            deployment_path=self.dep_file,
            deployment=self.dep,
            state_root=self.state,
            backup_key_dir=self.backup_key_dir,
            runtime_root=self.runtime,
            apply=True,
            admin_password=ADMIN_PASSWORD,
            with_egress=False,
            with_totp=False,
            profile="control",
        ).report
        self.secrets = self.state / "secrets"
        self.control_db_dir = self.state / "volumes" / "control-data"
        self.headscale_db_dir = self.state / "volumes" / "headscale-data"
        self.control_db = self.control_db_dir / "control.db"


@pytest.fixture()
def control_state_env(tmp_path: Path, repo: Path) -> ControlStateEnv:
    return ControlStateEnv(tmp_path, repo)


class FakeHeadscale:
    """Loopback API replay with no sockets or network."""

    def __init__(self, *, valid_keys=(), user=None, nodes=None):
        self.valid_keys = set(valid_keys)
        self.user = user
        self.nodes = list(nodes or [])
        self.calls: list[tuple[str, str, str, str]] = []
        self.created_user_calls = 0
        self.preauth_calls = 0
        self.preauth_body: dict[str, Any] | None = None
        self.add_node_on_overlay = False
        self.node_id = "7"
        self.node_ipv4 = "100.64.0.3"
        self.node_ipv6 = "fd7a:115c:a1e0::3"

    def register_new_key(self, key: str) -> None:
        self.valid_keys.add(key)

    def handler(self, request: httpx.Request) -> httpx.Response:
        auth = request.headers.get("authorization", "")
        key = auth[len("Bearer "):] if auth.startswith("Bearer ") else ""
        self.calls.append((request.method, request.url.path, str(request.url.params), key))
        if key not in self.valid_keys:
            return httpx.Response(401, json={"code": 16, "message": "unauthenticated"})
        path = request.url.path
        if request.method == "GET" and path == "/api/v1/node":
            return httpx.Response(200, json={"nodes": list(self.nodes)})
        if request.method == "GET" and path == "/api/v1/user":
            users = [self.user] if self.user is not None and self.user.get("name") == request.url.params.get("name") else []
            return httpx.Response(200, json={"users": users})
        if request.method == "POST" and path == "/api/v1/user":
            self.created_user_calls += 1
            self.user = {"id": "1", "name": json.loads(request.content)["name"]}
            return httpx.Response(200, json={"user": self.user})
        if request.method == "POST" and path == "/api/v1/preauthkey":
            self.preauth_calls += 1
            body = json.loads(request.content)
            self.preauth_body = body
            return httpx.Response(
                200,
                json={
                    "preAuthKey": {
                        "id": "2",
                        "user": {"id": body["user"], "name": CONTROL_USER},
                        "key": NEW_PREAUTH,
                        "reusable": False,
                        "ephemeral": False,
                        "used": False,
                        "expiration": body["expiration"],
                    }
                },
            )
        raise AssertionError(f"unexpected fake Headscale request: {request.method} {path}")


class FakeDocker:
    """Deterministic Docker Compose command replay; records every argv/env without executing it."""

    def __init__(self, headscale: FakeHeadscale | None = None, *, api_key: str = API_KEY):
        self.calls: list[tuple[list[str], float, dict[str, str]]] = []
        self.headscale = headscale
        self.api_key = api_key
        self.key_file: Path | None = None
        self.mounted_key: str | None = None
        self.fail_apikeys = False
        self.malformed_apikeys = False
        self.local_backend_state = "Running"
        self.local_online = True
        self.local_ips: list[str] | None = None
        self.fail_overlay_status = False
        self.fail_reload_service: str | None = None
        self.adopt_stdout: str | None = None
        self.adopt_stderr = ""
        self.adopt_returncode = 0
        self.adopted_control_node: str | None = None
        self.adopt_calls: list[dict[str, str]] = []

    def __call__(self, argv: list[str], *, timeout_s: float, env: dict[str, str]):
        call = list(argv)
        self.calls.append((call, timeout_s, dict(env)))
        if "app.adopt_infrastructure" in call:
            # Adoption verifies the node through the running container's bind mount.
            if self.headscale is not None and self.mounted_key not in self.headscale.valid_keys:
                return fb.CommandResult(1, "", "ADOPT_INFRA_RUNTIME")

            def flag_value(name: str) -> str:
                try:
                    return str(call[call.index(name) + 1])
                except (ValueError, IndexError):
                    return ""

            node_id = flag_value("--node-id")
            ipv4 = flag_value("--ipv4")
            ipv6 = flag_value("--ipv6") if "--ipv6" in call else None
            self.adopt_calls.append(
                {"node_id": node_id, "ipv4": ipv4, "ipv6": ipv6 or "", "role": flag_value("--role")}
            )
            if self.adopt_stdout is not None:
                return fb.CommandResult(self.adopt_returncode, self.adopt_stdout, self.adopt_stderr)
            if self.adopt_returncode != 0:
                return fb.CommandResult(self.adopt_returncode, "", self.adopt_stderr)
            if self.adopted_control_node is None:
                self.adopted_control_node = node_id
                status = "adopted"
            elif self.adopted_control_node == node_id:
                status = "unchanged"
            else:
                return fb.CommandResult(1, "", "ADOPT_INFRA_CONFLICT")
            payload = {"status": status, "device_id": "dev_control", "node_id": node_id}
            return fb.CommandResult(0, json.dumps(payload, separators=(",", ":")) + "\n", "")
        if "apikeys" in call and "create" in call:
            if self.fail_apikeys:
                return fb.CommandResult(23, "", "raw refusal with hskey-secret-canary")
            if self.malformed_apikeys:
                return fb.CommandResult(0, "not-a-key\nsecond-line\n", "")
            return fb.CommandResult(0, self.api_key + "\n", "")
        if (
            "exec" in call
            and "overlay-client" in call
            and "tailscale" in call
            and "status" in call
        ):
            if self.fail_overlay_status:
                return fb.CommandResult(1, "", "status failure canary hskey-secret-canary")
            if self.local_ips is not None:
                ips = list(self.local_ips)
            elif self.headscale is not None and self.headscale.nodes:
                ips = list(self.headscale.nodes[0].get("ipAddresses", []))
            else:
                ips = []
            payload = {
                "BackendState": self.local_backend_state,
                "Self": {"Online": self.local_online, "TailscaleIPs": ips},
            }
            return fb.CommandResult(0, json.dumps(payload), "")
        if (
            self.fail_reload_service is not None
            and call[-1] == self.fail_reload_service
            and "up" in call
            and "--force-recreate" in call
        ):
            return fb.CommandResult(17, "", "reload failure canary hskey-secret-canary")
        if "up" in call and "control-plane" in call and (self.mounted_key is None or "--force-recreate" in call):
            # Plain compose up on an existing container keeps the old inode.
            assert self.key_file is not None
            self.mounted_key = self.key_file.read_text(encoding="ascii").strip()
        if (
            call[-1] == "overlay-client"
            and "up" in call
            and self.headscale is not None
            and self.headscale.add_node_on_overlay
        ):
            if not any(str(n.get("id")) == self.headscale.node_id for n in self.headscale.nodes):
                self.headscale.nodes.append(
                    {
                        "id": self.headscale.node_id,
                        "user": {"id": self.headscale.user["id"], "name": CONTROL_USER},
                        "ipAddresses": [self.headscale.node_ipv4, self.headscale.node_ipv6],
                        "name": CONTROL_HOSTNAME,
                    }
                )
            self.headscale.add_node_on_overlay = False
        return fb.CommandResult(0, "", "")


def _run(
    state_env,
    *,
    apply: bool,
    runner: FakeDocker,
    headscale: FakeHeadscale,
    profile: str = "single-host",
    timeout_s: int = 30,
    clock=None,
    sleep=None,
    config_path: Path | None = None,
    host_preflight=None,
):
    runner.key_file = state_env.state / "secrets" / "headscale.api_key"
    return fb.first_boot(
        config_path=config_path or state_env.dep_file,
        state_root=state_env.state,
        profile=profile,
        apply=apply,
        timeout_s=timeout_s,
        runner=runner,
        headscale_transport=httpx.MockTransport(headscale.handler),
        clock=clock or (lambda: 0.0),
        sleep=sleep or (lambda _s: None),
        host_preflight=host_preflight or (lambda: None),
    )


def _fake_tun_stat(mode: int, *, uid: int = 0, gid: int = 0):
    return SimpleNamespace(st_mode=mode, st_uid=uid, st_gid=gid)


@pytest.mark.parametrize(
    ("mode", "uid", "gid"),
    [
        (stat.S_IFCHR | 0o666, 0, 0),
        (stat.S_IFCHR | 0o600, 20003, 0),
        (stat.S_IFCHR | 0o660, 0, 20003),
    ],
)
def test_first_boot_preflight_accepts_tun_read_write_for_overlay_identity(
    tmp_path, mode, uid, gid
):
    port_start = tmp_path / "ip_unprivileged_port_start"
    port_start.write_text("0\n", encoding="ascii")
    fb._check_host_prerequisites(
        tun_path=tmp_path / "tun",
        port_start_path=port_start,
        stat_func=lambda _path: _fake_tun_stat(mode, uid=uid, gid=gid),
    )


@pytest.mark.parametrize(
    ("mode", "uid", "gid"),
    [
        (stat.S_IFCHR | 0o600, 0, 0),
        (stat.S_IFCHR | 0o440, 20003, 20003),
        (stat.S_IFCHR | 0o200, 20003, 20003),
        (stat.S_IFCHR | 0o660, 0, 0),
        (stat.S_IFREG | 0o666, 0, 0),
    ],
)
def test_first_boot_preflight_rejects_unusable_tun_device(tmp_path, mode, uid, gid):
    port_start = tmp_path / "ip_unprivileged_port_start"
    port_start.write_text("0\n", encoding="ascii")
    with pytest.raises(MeshctlError) as exc:
        fb._check_host_prerequisites(
            tun_path=tmp_path / "tun",
            port_start_path=port_start,
            stat_func=lambda _path: _fake_tun_stat(mode, uid=uid, gid=gid),
        )
    assert exc.value.code == "FB015"


def test_first_boot_preflight_rejects_missing_tun_device(tmp_path):
    port_start = tmp_path / "ip_unprivileged_port_start"
    port_start.write_text("0\n", encoding="ascii")

    def missing(_path):
        raise FileNotFoundError("no tun")

    with pytest.raises(MeshctlError) as exc:
        fb._check_host_prerequisites(
            tun_path=tmp_path / "tun",
            port_start_path=port_start,
            stat_func=missing,
        )
    assert exc.value.code == "FB015"


@pytest.mark.parametrize(
    ("raw", "ok"),
    [("0\n", True), ("80\n", True), ("81\n", False), ("1024\n", False), ("-1\n", False), ("abc\n", False), ("\n", False)],
)
def test_first_boot_preflight_checks_unprivileged_port_start(tmp_path, raw, ok):
    port_start = tmp_path / "ip_unprivileged_port_start"
    port_start.write_text(raw, encoding="ascii")
    def stat_func(_path):
        return _fake_tun_stat(stat.S_IFCHR | 0o666)

    if ok:
        fb._check_host_prerequisites(
            tun_path=tmp_path / "tun",
            port_start_path=port_start,
            stat_func=stat_func,
        )
    else:
        with pytest.raises(MeshctlError) as exc:
            fb._check_host_prerequisites(
                tun_path=tmp_path / "tun",
                port_start_path=port_start,
                stat_func=stat_func,
            )
        assert exc.value.code == "FB016"


def test_first_boot_preflight_rejects_missing_port_start_file(tmp_path):
    def stat_func(_path):
        return _fake_tun_stat(stat.S_IFCHR | 0o666)

    with pytest.raises(MeshctlError) as exc:
        fb._check_host_prerequisites(
            tun_path=tmp_path / "tun",
            port_start_path=tmp_path / "missing_port_start",
            stat_func=stat_func,
        )
    assert exc.value.code == "FB016"


def test_first_boot_apply_runs_host_preflight_before_writes_or_docker(state_env, monkeypatch):
    state = state_env.state
    before = tree_snapshot(state)
    headscale = FakeHeadscale(valid_keys={API_KEY})
    runner = FakeDocker(headscale)

    def fail_preflight():
        raise fb._error("FB015", "host /dev/net/tun is not readable and writable by overlay-client UID/GID 20003")

    monkeypatch.setattr(fb, "_check_host_prerequisites", fail_preflight)
    with pytest.raises(MeshctlError) as exc:
        fb.first_boot(
            config_path=state_env.dep_file,
            state_root=state,
            profile="single-host",
            apply=True,
            timeout_s=30,
            runner=runner,
            headscale_transport=httpx.MockTransport(headscale.handler),
            clock=lambda: 0.0,
            sleep=lambda _s: None,
        )
    assert exc.value.code == "FB015"
    assert runner.calls == []
    assert tree_snapshot(state) == before


def test_first_boot_plan_does_not_require_host_preflight(state_env, monkeypatch):
    def fail_preflight():
        raise AssertionError("plan must not run host preflight")

    monkeypatch.setattr(fb, "_check_host_prerequisites", fail_preflight)
    report = fb.first_boot(
        config_path=state_env.dep_file,
        state_root=state_env.state,
        profile="single-host",
        apply=False,
        timeout_s=30,
    )
    assert report["mode"] == "plan"


def test_plan_is_read_only_and_never_marks_placeholder_configured(state_env):
    state = state_env.state
    placeholder_path = state / "secrets" / "headscale.api_key"
    placeholder = placeholder_path.read_text(encoding="ascii").strip()
    assert placeholder
    before = tree_snapshot(state)

    class NeverRunner:
        def __call__(self, argv, *, timeout_s, env):
            raise AssertionError("plan must not invoke Docker")

    class NeverHeadscale:
        def __call__(self, request):
            raise AssertionError("plan must not contact Headscale")

    report = fb.first_boot(
        config_path=state_env.dep_file,
        state_root=state,
        profile="single-host",
        apply=False,
        timeout_s=30,
        runner=NeverRunner(),
        headscale_transport=httpx.MockTransport(NeverHeadscale()),
    )
    assert report["mode"] == "plan"
    key = report["current"]["headscale_api_key"]
    assert key["present"] is True
    assert key["verified"] is False
    assert key["configured"] is False
    assert key["placeholder_suspected"] is True
    assert key["status"] == "present_unverified"
    assert placeholder not in json.dumps(report)
    assert tree_snapshot(state) == before


def test_plan_rejects_missing_bootstrap_state_without_creating_it(tmp_path, repo):
    state = tmp_path / "missing-state"
    with pytest.raises(MeshctlError) as exc:
        fb.first_boot(config_path=repo / "deploy" / "deployment.example.toml", state_root=state, apply=False)
    assert exc.value.code == "FB003"
    assert not state.exists()


def test_apply_generates_real_headscale_key_joins_overlay_and_adopts_identity(state_env):
    state = state_env.state
    placeholder_path = state / "secrets" / "headscale.api_key"
    placeholder_before = placeholder_path.read_text(encoding="ascii")
    env_before = (state / "config" / ".env").read_bytes()
    assert placeholder_before.strip() != API_KEY
    headscale = FakeHeadscale(valid_keys={API_KEY})
    runner = FakeDocker(headscale)
    headscale.add_node_on_overlay = True

    report = _run(state_env, apply=True, runner=runner, headscale=headscale)
    assert report["mode"] == "applied"
    assert report["headscale_api_key"]["status"] == "verified"
    assert report["headscale_api_key"]["verified"] is True
    assert report["headscale_api_key"]["configured"] is True
    assert report["headscale_api_key"]["rotated"] is True
    assert report["headscale_api_key"]["placeholder_rejected"] is True
    assert report["adopted"]["node_id"] == "7"
    assert report["adopted"]["ipv4"] == "100.64.0.3"
    assert report["adopted"]["ipv6"] == "fd7a:115c:a1e0::3"
    assert report["adopted"]["new_identity"] is True
    assert report["adopted"]["reused_existing"] is False

    assert placeholder_path.read_text(encoding="ascii") == API_KEY + "\n"
    if os.name != "nt":
        assert (placeholder_path.stat().st_mode & 0o777) == 0o400
    auth_key = (state / "secrets" / "overlay" / "auth_key").read_text(encoding="ascii")
    assert auth_key == NEW_PREAUTH + "\n"
    hostname = (state / "secrets" / "overlay" / "hostname").read_text(encoding="ascii")
    assert hostname == CONTROL_HOSTNAME + "\n"
    if os.name != "nt":
        assert ((state / "secrets" / "overlay" / "auth_key").stat().st_mode & 0o777) == 0o400
    assert (state / "config" / ".env").read_bytes() == env_before
    rendered_ctl = (state / "config" / "egress" / "egress-ctl.toml").read_text(encoding="utf-8")
    assert 'node_id = "7"' in rendered_ctl
    assert 'overlay_ipv4 = "100.64.0.3"' in rendered_ctl
    assert 'overlay_ipv6 = "fd7a:115c:a1e0::3"' in rendered_ctl
    assert "egress/egress-ctl.toml" in report["rendered_changed"]
    api_calls = [argv for argv, _, _ in runner.calls if "apikeys" in argv]
    assert len(api_calls) == 1
    assert "/ko-app/headscale" in api_calls[0] and "apikeys" in api_calls[0] and "create" in api_calls[0]
    assert api_calls[0][-2:] == ["--expiration", "2160h"]
    assert report["headscale_api_key"]["issued_ttl"] == "2160h"
    assert all(API_KEY not in " ".join(argv) for argv, _, _ in runner.calls)
    assert all(NEW_PREAUTH not in " ".join(argv) for argv, _, _ in runner.calls)
    assert all(API_KEY not in json.dumps(env) and NEW_PREAUTH not in json.dumps(env) for _, _, env in runner.calls)
    serialized = json.dumps(report)
    assert API_KEY not in serialized
    assert NEW_PREAUTH not in serialized
    assert placeholder_before.strip() not in serialized
    for argv, _, _ in runner.calls:
        assert argv[:2] == ["docker", "compose"]
        if "up" in argv:
            assert "--pull" in argv and "never" in argv
        assert str(state_env.state / "config" / "compose" / "compose.single-host.yml") in argv
    status_calls = [argv for argv, _, _ in runner.calls if "overlay-client" in argv and "status" in argv]
    assert status_calls and all("--user=20003:20003" in argv for argv in status_calls)


def test_apply_second_run_reuses_identity_without_duplicate_user_or_node(state_env):
    state = state_env.state
    headscale = FakeHeadscale(valid_keys={API_KEY})
    runner = FakeDocker(headscale, api_key=API_KEY)
    headscale.add_node_on_overlay = True
    first = _run(state_env, apply=True, runner=runner, headscale=headscale)
    assert first["adopted"]["node_id"] == "7"
    auth_before = (state / "secrets" / "overlay" / "auth_key").read_bytes()
    hostname_before = (state / "secrets" / "overlay" / "hostname").read_bytes()
    key_before = (state / "secrets" / "headscale.api_key").read_bytes()
    render_before = tree_snapshot(state / "config")
    node_count = len(headscale.nodes)
    user_post_count = headscale.created_user_calls
    preauth_count = headscale.preauth_calls
    runner.calls.clear()

    second = _run(state_env, apply=True, runner=runner, headscale=headscale)
    assert second["headscale_api_key"]["verified"] is True
    assert second["headscale_api_key"]["rotated"] is False
    assert "issued_ttl" not in second["headscale_api_key"]
    assert second["adopted"]["node_id"] == first["adopted"]["node_id"]
    assert second["adopted"]["reused_existing"] is True
    assert second["adopted"]["new_identity"] is False
    assert second["rendered_changed"] == []
    assert len(headscale.nodes) == node_count == 1
    assert headscale.created_user_calls == user_post_count
    assert headscale.preauth_calls == preauth_count
    assert not any("apikeys" in argv for argv, _, _ in runner.calls)
    assert not any("--force-recreate" in argv for argv, _, _ in runner.calls)
    assert second["core_reload"]["status"] == "not_required"
    assert (state / "secrets" / "overlay" / "auth_key").read_bytes() == auth_before
    assert (state / "secrets" / "overlay" / "hostname").read_bytes() == hostname_before
    assert (state / "secrets" / "headscale.api_key").read_bytes() == key_before
    assert tree_snapshot(state / "config") == render_before


def _reload_commands(runner: FakeDocker) -> list[list[str]]:
    return [
        argv
        for argv, _, _ in runner.calls
        if "up" in argv and "--force-recreate" in argv and argv[-1] in ("control-plane", "caddy")
    ]


def test_first_apply_boundedly_recreates_only_core_services_after_adoption(state_env):
    state = state_env.state
    headscale = FakeHeadscale(valid_keys={API_KEY})
    headscale.add_node_on_overlay = True
    runner = FakeDocker(headscale)
    report = _run(state_env, apply=True, runner=runner, headscale=headscale)
    assert report["core_reload"]["status"] == "completed"
    assert report["core_reload"]["services"] == ["control-plane", "caddy"]
    reloads = _reload_commands(runner)
    assert [argv[-1] for argv in reloads] == ["control-plane", "caddy"]
    for argv in reloads:
        assert "--no-deps" in argv
        assert "--pull" in argv and "never" in argv
        assert "--wait" in argv and "--wait-timeout" in argv
        assert all(token not in " ".join(argv) for token in ("headscale", "overlay-client", "2019", "curl", "admin"))
    for argv, timeout_s, _ in runner.calls:
        if argv in reloads:
            assert 0 < timeout_s <= 60
    assert not (state / ".first-boot-reload.json").exists()
    assert "BEGIN PRIVATE KEY" not in json.dumps(report)


@pytest.mark.parametrize("interrupted", [False, True])
def test_expired_headscale_key_rebinds_control_plane_without_rejoining(state_env, interrupted):
    headscale = FakeHeadscale(valid_keys={API_KEY})
    headscale.add_node_on_overlay = True
    runner = FakeDocker(headscale)
    _run(state_env, apply=True, runner=runner, headscale=headscale)
    config_before = tree_snapshot(state_env.state / "config")
    marker = state_env.state / ".first-boot-reload.json"
    runner.calls.clear()
    runner.api_key = API_KEY + "-replacement"
    headscale.valid_keys = {runner.api_key}  # The stored key now returns 401.
    expected = ["control-plane"]
    if interrupted:
        # A previous Caddy reload is still outstanding when the key expires.
        files = ["caddy/caddy.json"]
        marker.write_text(json.dumps({"schema": 1, "services": ["caddy"], "files": files}), encoding="utf-8")
        expected.append("caddy")
        runner.fail_reload_service = "control-plane"
        with pytest.raises(MeshctlError) as exc:
            _run(state_env, apply=True, runner=runner, headscale=headscale)
        assert exc.value.code == "FB010"
        assert not _adopt_commands(runner)
        assert json.loads(marker.read_text(encoding="utf-8")) == {
            "schema": 1, "services": expected, "files": [*files, "secrets/headscale.api_key"]
        }
        assert sum("apikeys" in argv for argv, _, _ in runner.calls) == 1
        runner.fail_reload_service = None
        runner.calls.clear()

    result = _run(state_env, apply=True, runner=runner, headscale=headscale)
    assert sum("apikeys" in argv for argv, _, _ in runner.calls) == (0 if interrupted else 1)
    assert [argv[-1] for argv in _reload_commands(runner)] == expected
    assert result["core_reload"]["services"] == expected
    adopt_idx = _call_index(runner, lambda a: "app.adopt_infrastructure" in a)
    assert _call_index(runner, lambda a: "--force-recreate" in a and a[-1] == "control-plane") < adopt_idx
    if interrupted:
        assert _call_index(runner, lambda a: "--force-recreate" in a and a[-1] == "caddy") > adopt_idx
    assert result["rendered_changed"] == []
    assert tree_snapshot(state_env.state / "config") == config_before
    assert headscale.preauth_calls == 1
    assert not marker.exists()


def test_interrupted_core_reload_is_resumed_on_reentry_without_recreating_identity(state_env):
    state = state_env.state
    headscale = FakeHeadscale(valid_keys={API_KEY})
    headscale.add_node_on_overlay = True
    runner = FakeDocker(headscale)
    runner.fail_reload_service = "control-plane"
    with pytest.raises(MeshctlError) as exc:
        _run(state_env, apply=True, runner=runner, headscale=headscale)
    assert exc.value.code == "FB010"
    assert "hskey-secret-canary" not in str(exc.value)
    assert "reload failure canary" not in str(exc.value)
    marker = json.loads((state / ".first-boot-reload.json").read_text(encoding="utf-8"))
    assert marker["services"] == ["control-plane", "caddy"]
    rendered_ctl = (state / "config" / "egress" / "egress-ctl.toml").read_text(encoding="utf-8")
    assert 'node_id = "7"' in rendered_ctl
    node_count = len(headscale.nodes)
    preauth_count = headscale.preauth_calls
    user_count = headscale.created_user_calls
    runner.fail_reload_service = None
    runner.calls.clear()

    second = _run(state_env, apply=True, runner=runner, headscale=headscale)
    assert second["core_reload"]["status"] == "completed"
    assert second["core_reload"]["services"] == ["control-plane", "caddy"]
    assert second["rendered_changed"] == []
    assert second["adopted"]["reused_existing"] is True
    reloads = _reload_commands(runner)
    assert [argv[-1] for argv in reloads] == ["control-plane", "caddy"]
    assert len(headscale.nodes) == node_count == 1
    assert headscale.preauth_calls == preauth_count
    assert headscale.created_user_calls == user_count
    assert not any("apikeys" in argv for argv, _, _ in runner.calls)
    overlay_ups = [argv for argv, _, _ in runner.calls if argv[-1] == "overlay-client" and "up" in argv]
    assert overlay_ups and all("--force-recreate" not in argv for argv in overlay_ups)
    assert not (state / ".first-boot-reload.json").exists()


def test_stale_control_and_caddy_files_recreate_only_affected_service(state_env):
    state = state_env.state
    headscale = FakeHeadscale(valid_keys={API_KEY})
    headscale.add_node_on_overlay = True
    runner = FakeDocker(headscale)
    _run(state_env, apply=True, runner=runner, headscale=headscale)
    node_count = len(headscale.nodes)
    preauth_count = headscale.preauth_calls

    control_path = state / "config" / "control.toml"
    rendered_control = control_path.read_text(encoding="utf-8")
    control_path.write_text(
        rendered_control.replace("https://admin.example.test", "https://admin-stale.example.test"),
        encoding="utf-8",
    )
    runner.calls.clear()
    result = _run(state_env, apply=True, runner=runner, headscale=headscale)
    assert result["core_reload"]["status"] == "completed"
    assert result["core_reload"]["services"] == ["control-plane"]
    assert [argv[-1] for argv in _reload_commands(runner)] == ["control-plane"]
    assert control_path.read_text(encoding="utf-8") == rendered_control
    assert len(headscale.nodes) == node_count == 1
    assert headscale.preauth_calls == preauth_count
    assert not (state / ".first-boot-reload.json").exists()

    caddy_path = state / "config" / "caddy" / "caddy.json"
    rendered_caddy = caddy_path.read_text(encoding="utf-8")
    caddy_path.write_text("{}\n", encoding="utf-8")
    runner.calls.clear()
    result2 = _run(state_env, apply=True, runner=runner, headscale=headscale)
    assert result2["core_reload"]["status"] == "completed"
    assert result2["core_reload"]["services"] == ["caddy"]
    assert [argv[-1] for argv in _reload_commands(runner)] == ["caddy"]
    assert caddy_path.read_text(encoding="utf-8") == rendered_caddy
    assert len(headscale.nodes) == node_count == 1
    assert headscale.preauth_calls == preauth_count
    assert not all("--force-recreate" in argv for argv, _, _ in runner.calls if argv[-1] in ("headscale", "overlay-client"))


@pytest.mark.parametrize(
    ("runner_options", "expected_code", "message_fragment"),
    [
        ({"local_backend_state": "NeedsLogin"}, "FB007", "Running"),
        ({"local_online": False}, "FB007", "online"),
        ({"local_ips": ["100.64.0.99"]}, "FB007", "does not match"),
    ],
)
def test_existing_node_is_adopted_only_when_local_state_matches_and_is_online(
    state_env, runner_options, expected_code, message_fragment
):
    state = state_env.state
    headscale = FakeHeadscale(valid_keys={API_KEY})
    headscale.user = {"id": "1", "name": CONTROL_USER}
    headscale.nodes = [
        {
            "id": "9",
            "user": {"id": "1", "name": CONTROL_USER},
            "ipAddresses": ["100.64.0.9", "fd7a:115c:a1e0::9"],
            "name": CONTROL_HOSTNAME,
        }
    ]
    runner = FakeDocker(headscale)
    for key, value in runner_options.items():
        setattr(runner, key, value)
    rendered_before = tree_snapshot(state / "config")
    with pytest.raises(MeshctlError) as exc:
        _run(state_env, apply=True, runner=runner, headscale=headscale)
    assert exc.value.code == expected_code
    assert message_fragment in exc.value.message
    assert headscale.preauth_calls == 0
    assert tree_snapshot(state / "config") == rendered_before
    assert not (state / ".first-boot-reload.json").exists()
    assert not (state / "secrets" / "overlay" / "auth_key").exists()
    assert not _reload_commands(runner)


def test_new_join_requires_local_state_match_before_adoption(state_env):
    state = state_env.state
    headscale = FakeHeadscale(valid_keys={API_KEY})
    headscale.add_node_on_overlay = True
    runner = FakeDocker(headscale)
    runner.local_ips = ["100.64.0.99"]
    rendered_before = tree_snapshot(state / "config")
    with pytest.raises(MeshctlError) as exc:
        _run(state_env, apply=True, runner=runner, headscale=headscale)
    assert exc.value.code == "FB007"
    assert "does not match" in exc.value.message
    assert tree_snapshot(state / "config") == rendered_before
    assert not (state / ".first-boot-reload.json").exists()
    assert not _reload_commands(runner)


def test_plan_reports_pending_reload_without_writing(state_env):
    state = state_env.state
    marker = state / ".first-boot-reload.json"
    marker.write_text(
        json.dumps({"schema": 1, "services": ["caddy"], "files": ["caddy/caddy.json"]}),
        encoding="utf-8",
    )
    before = tree_snapshot(state)
    report = fb.first_boot(
        config_path=state_env.dep_file,
        state_root=state,
        profile="single-host",
        apply=False,
        timeout_s=30,
    )
    assert report["mode"] == "plan"
    assert report["current"]["pending_reload"]["services"] == ["caddy"]
    actions = {action["id"]: action for action in report["actions"]}
    assert "caddy" in actions["core-reload"]["description"]
    assert tree_snapshot(state) == before


def test_apply_uses_existing_verified_key_without_rotation(state_env):
    state = state_env.state
    key_path = state / "secrets" / "headscale.api_key"
    replace_protected_text(key_path, API_KEY + "\n")
    headscale = FakeHeadscale(valid_keys={API_KEY})
    headscale.user = {"id": "1", "name": CONTROL_USER}
    headscale.nodes = [
        {"id": "9", "user": {"id": "1", "name": CONTROL_USER}, "ipAddresses": ["100.64.0.9", "fd7a:115c:a1e0::9"]}
    ]

    class NoKeyGeneration(FakeDocker):
        def __call__(self, argv, *, timeout_s, env):
            if "apikeys" in argv:
                raise AssertionError("valid existing key must not be rotated")
            return super().__call__(argv, timeout_s=timeout_s, env=env)

    runner = NoKeyGeneration(headscale)
    report = _run(state_env, apply=True, runner=runner, headscale=headscale)
    assert report["headscale_api_key"]["rotated"] is False
    assert report["headscale_api_key"]["verified"] is True
    assert report["adopted"]["node_id"] == "9"
    assert report["adopted"]["reused_existing"] is True
    assert key_path.read_text(encoding="ascii") == API_KEY + "\n"


def test_apply_rejects_malformed_or_failed_key_generation_without_false_success(state_env):
    state = state_env.state
    key_path = state / "secrets" / "headscale.api_key"
    before = key_path.read_bytes()
    for fail, malformed, expected_code in ((True, False, "FB010"), (False, True, "FB005")):
        headscale = FakeHeadscale(valid_keys=set())
        runner = FakeDocker(headscale, api_key=API_KEY)
        runner.fail_apikeys = fail
        runner.malformed_apikeys = malformed
        with pytest.raises(MeshctlError) as exc:
            _run(state_env, apply=True, runner=runner, headscale=headscale)
        assert exc.value.code == expected_code
        assert key_path.read_bytes() == before
        assert API_KEY not in str(exc.value)
        assert "hskey-secret-canary" not in str(exc.value)
        assert not (state / "secrets" / "overlay" / "auth_key").exists()


def test_apply_rejects_generated_key_that_does_not_authenticate(state_env):
    state = state_env.state
    key_path = state / "secrets" / "headscale.api_key"
    before = key_path.read_bytes()
    headscale = FakeHeadscale(valid_keys=set())
    runner = FakeDocker(headscale, api_key=API_KEY)
    with pytest.raises(MeshctlError) as exc:
        _run(state_env, apply=True, runner=runner, headscale=headscale)
    assert exc.value.code == "FB005"
    assert key_path.read_bytes() == before


def test_apply_times_out_waiting_for_overlay_node_without_claiming_success(state_env):
    state = state_env.state
    rendered_before = tree_snapshot(state / "config")
    headscale = FakeHeadscale(valid_keys={API_KEY})
    runner = FakeDocker(headscale)
    tick = [0.0]

    def fake_sleep(seconds: float) -> None:
        tick[0] += seconds

    with pytest.raises(MeshctlError) as exc:
        _run(
            state_env,
            apply=True,
            runner=runner,
            headscale=headscale,
            timeout_s=5,
            clock=lambda: tick[0],
            sleep=fake_sleep,
        )
    assert exc.value.code == "FB007"
    assert "timed out" in exc.value.message
    assert tree_snapshot(state / "config") == rendered_before
    assert tick[0] > 0


@pytest.mark.parametrize(
    ("nodes", "message_fragment"),
    [
        (
            [{"id": "7", "user": {"id": "1", "name": CONTROL_USER}, "ipAddresses": ["100.64.0.3", "fd00::1"]}],
            "outside",
        ),
        (
            [
                {"id": "7", "user": {"id": "1", "name": CONTROL_USER}, "ipAddresses": ["100.64.0.3"]},
                {"id": "8", "user": {"id": "1", "name": CONTROL_USER}, "ipAddresses": ["100.64.0.4"]},
            ],
            "ambiguous",
        ),
    ],
)
def test_apply_rejects_invalid_or_ambiguous_existing_nodes(state_env, nodes, message_fragment):
    state = state_env.state
    rendered_before = tree_snapshot(state / "config")
    headscale = FakeHeadscale(valid_keys={API_KEY})
    headscale.user = {"id": "1", "name": CONTROL_USER}
    headscale.nodes = nodes
    runner = FakeDocker(headscale)
    with pytest.raises(MeshctlError) as exc:
        _run(state_env, apply=True, runner=runner, headscale=headscale)
    assert exc.value.code == "FB007"
    assert message_fragment in exc.value.message
    assert headscale.preauth_calls == 0
    assert tree_snapshot(state / "config") == rendered_before


def test_first_boot_rejects_unsupported_profile_and_invalid_timeout(state_env):
    with pytest.raises(MeshctlError) as exc:
        fb.first_boot(config_path=state_env.dep_file, state_root=state_env.state, profile="control", apply=False)
    assert exc.value.exit_code == 2
    with pytest.raises(MeshctlError) as exc_egress:
        fb.first_boot(config_path=state_env.dep_file, state_root=state_env.state, profile="egress", apply=False)
    assert exc_egress.value.code == "FB002"
    assert exc_egress.value.exit_code == 2
    with pytest.raises(MeshctlError) as exc2:
        fb.first_boot(config_path=state_env.dep_file, state_root=state_env.state, timeout_s=1, apply=False)
    assert exc2.value.code == "FB001"
    assert exc2.value.exit_code == 2


def test_cli_first_boot_plan_is_read_only_and_json_has_no_placeholder(state_env):
    runner = CliRunner()
    before = tree_snapshot(state_env.state)
    res = runner.invoke(
        app,
        [
            "first-boot",
            "--config",
            str(state_env.dep_file),
            "--state-root",
            str(state_env.state),
            "--json",
        ],
    )
    assert res.exit_code == 0, res.output
    payload = json.loads(res.stdout)
    assert payload["mode"] == "plan"
    placeholder = (state_env.secrets / "headscale.api_key").read_text(encoding="ascii").strip()
    assert placeholder not in res.output
    assert payload["current"]["headscale_api_key"]["configured"] is False
    assert tree_snapshot(state_env.state) == before
    help_res = runner.invoke(app, ["first-boot", "--help"])
    assert help_res.exit_code == 0 and ("first-boot" in help_res.output or "Plan or apply" in help_res.output)


def test_cli_first_boot_forwards_apply_and_timeout_without_secret(monkeypatch, state_env):
    calls: list[dict[str, Any]] = []

    def fake_first_boot(**kwargs):
        calls.append(kwargs)
        return {
            "schema": 1,
            "kind": "first-boot",
            "mode": "applied",
            "state_root": str(state_env.state),
            "headscale_api_key": {"status": "verified", "rotated": True, "placeholder_rejected": True},
            "adopted": {"node_id": "7", "ipv4": "100.64.0.3", "ipv6": "fd7a:115c:a1e0::3"},
            "rendered_changed": ["egress/egress-ctl.toml"],
            "warnings": [],
            "limitations": [],
        }

    monkeypatch.setattr(fb, "first_boot", fake_first_boot)
    res = CliRunner().invoke(
        app,
        [
            "first-boot",
            "--config",
            str(state_env.dep_file),
            "--state-root",
            str(state_env.state),
            "--apply",
            "--timeout",
            "42",
            "--json",
        ],
    )
    assert res.exit_code == 0, res.output
    assert calls and calls[0]["apply"] is True and calls[0]["timeout_s"] == 42
    assert "hskey-" not in res.output


def _make_public_ca_pem() -> str:
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(UTC)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "OwnMesh Offline Test Root CA")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM).decode("ascii")


def _internal_ca_config(repo: Path, tmp_path: Path) -> Path:
    text = (repo / "deploy" / "deployment.example.toml").read_text(encoding="utf-8")
    needle = 'provider = "acme"'
    assert needle in text
    target = tmp_path / "deployment.internal-ca.toml"
    target.write_text(text.replace(needle, 'provider = "internal-ca"', 1), encoding="utf-8")
    return target


def _caddy_root_path(state: Path) -> Path:
    return state / "volumes" / "caddy-data" / "caddy" / "pki" / "authorities" / "local" / "root.crt"


def test_apply_internal_ca_copies_only_public_root_for_overlay_and_reuses_it(state_env, repo, tmp_path):
    config = _internal_ca_config(repo, tmp_path)
    public_ca = _make_public_ca_pem()
    source = _caddy_root_path(state_env.state)
    source.parent.mkdir(parents=True, exist_ok=True)
    source.write_text(public_ca, encoding="ascii")
    (source.parent / "root.key").write_text("-----BEGIN PRIVATE KEY-----\nsecret-canary-key\n", encoding="ascii")
    caddy_before = tree_snapshot(state_env.state / "volumes" / "caddy-data")

    headscale = FakeHeadscale(valid_keys={API_KEY})
    headscale.add_node_on_overlay = True
    runner = FakeDocker(headscale)
    report = _run(state_env, apply=True, runner=runner, headscale=headscale, config_path=config)
    target = state_env.secrets / "overlay" / "ca.crt"
    assert target.read_text(encoding="ascii") == public_ca
    assert "PRIVATE KEY" not in target.read_text(encoding="ascii")
    assert "secret-canary-key" not in target.read_text(encoding="ascii")
    if os.name != "nt":
        assert (target.stat().st_mode & 0o777) == 0o400
    ca_actions = [action for action in report["actions"] if action["id"] == "overlay-ca"]
    assert ca_actions and ca_actions[0]["status"] == "copied"
    assert ca_actions[0]["public_root_only"] is True
    assert tree_snapshot(state_env.state / "volumes" / "caddy-data") == caddy_before
    assert "secret-canary-key" not in json.dumps(report)

    runner.calls.clear()
    preauth_count = headscale.preauth_calls
    second = _run(state_env, apply=True, runner=runner, headscale=headscale, config_path=config)
    assert [action["status"] for action in second["actions"] if action["id"] == "overlay-ca"] == ["reused"]
    assert target.read_text(encoding="ascii") == public_ca
    assert headscale.preauth_calls == preauth_count
    assert second["adopted"]["reused_existing"] is True


def test_apply_internal_ca_rejects_private_key_material_without_copy(state_env, repo, tmp_path):
    config = _internal_ca_config(repo, tmp_path)
    source = _caddy_root_path(state_env.state)
    source.parent.mkdir(parents=True, exist_ok=True)
    source.write_text("-----BEGIN PRIVATE KEY-----\nsecret-canary-key\n-----END PRIVATE KEY-----\n", encoding="ascii")
    key_path = state_env.secrets / "headscale.api_key"
    replace_protected_text(key_path, API_KEY + "\n")
    headscale = FakeHeadscale(valid_keys={API_KEY})
    runner = FakeDocker(headscale)
    rendered_before = tree_snapshot(state_env.state / "config")
    with pytest.raises(MeshctlError) as exc:
        _run(state_env, apply=True, runner=runner, headscale=headscale, config_path=config)
    assert exc.value.code == "FB008"
    assert "secret-canary-key" not in str(exc.value)
    assert not (state_env.secrets / "overlay" / "ca.crt").exists()
    assert not (state_env.secrets / "overlay" / "auth_key").exists()
    assert tree_snapshot(state_env.state / "config") == rendered_before


def test_apply_external_acme_removes_stale_overlay_ca_and_never_creates_one(state_env):
    stale = state_env.secrets / "overlay" / "ca.crt"
    stale.write_text(_make_public_ca_pem(), encoding="ascii")
    headscale = FakeHeadscale(valid_keys={API_KEY})
    headscale.add_node_on_overlay = True
    runner = FakeDocker(headscale)
    report = _run(state_env, apply=True, runner=runner, headscale=headscale)
    assert not stale.exists()
    assert [a["status"] for a in report["actions"] if a["id"] == "overlay-ca"] == ["removed"]
    assert "BEGIN CERTIFICATE" not in json.dumps(report)


def test_plan_internal_ca_is_read_only_and_reports_public_ca_action(state_env, repo, tmp_path):
    config = _internal_ca_config(repo, tmp_path)
    before = tree_snapshot(state_env.state)
    report = fb.first_boot(
        config_path=config,
        state_root=state_env.state,
        profile="single-host",
        apply=False,
        timeout_s=30,
    )
    assert report["mode"] == "plan"
    assert report["current"]["overlay_ca"]["required"] is True
    ca_actions = [a for a in report["actions"] if a["id"] == "overlay-ca"]
    assert ca_actions and ca_actions[0]["status"] == "planned"
    assert "public" in ca_actions[0]["description"]
    assert tree_snapshot(state_env.state) == before


def test_plan_rejects_control_url_with_trailing_whitespace_without_writes(state_env):
    control_path = state_env.secrets / "overlay" / "control_url"
    replace_protected_text(control_path, "https://hs.example.test \n")
    before = tree_snapshot(state_env.state)

    class NeverRunner:
        def __call__(self, argv, *, timeout_s, env):
            raise AssertionError("invalid state must fail before Docker")

    with pytest.raises(MeshctlError) as exc:
        fb.first_boot(
            config_path=state_env.dep_file,
            state_root=state_env.state,
            apply=False,
            runner=NeverRunner(),
        )
    assert exc.value.code == "FB004"
    assert tree_snapshot(state_env.state) == before


def _find_posix_sh() -> str | None:
    candidates = [shutil.which("sh")]
    if os.name == "nt":
        candidates.extend(
            [
                r"D:\Program Files\Git\bin\sh.exe",
                r"C:\Program Files\Git\bin\sh.exe",
                r"D:\Program Files\Git\usr\bin\sh.exe",
                r"C:\Program Files\Git\usr\bin\sh.exe",
            ]
        )
    for candidate in candidates:
        if candidate and Path(candidate).is_file():
            return str(candidate)
    return None


def _entrypoint_harness(repo: Path, tmp_path: Path):
    sh = _find_posix_sh()
    if sh is None:
        pytest.skip("POSIX sh is not available for entrypoint replay")
    env_probe = subprocess.run(
        [sh, "-c", "command -v env"], check=False, capture_output=True, text=True, timeout=15
    )
    env_exe = env_probe.stdout.strip()
    if env_probe.returncode != 0 or not env_exe:
        pytest.skip("POSIX env executable is not available")
    source = repo / "deploy" / "images" / "overlay-client" / "ownmesh-overlay-entrypoint"
    text = source.read_text(encoding="utf-8").replace("\r\n", "\n")
    secrets = tmp_path / "secrets"
    secrets.mkdir()
    copied = text.replace('DIR="/run/secrets/overlay"', f'DIR="{secrets.as_posix()}"', 1)
    copied = copied.replace('CONTAINERBOOT="/usr/local/bin/containerboot"', f'CONTAINERBOOT="{env_exe}"', 1)
    assert 'CONTAINERBOOT="/usr/bin/env"' in copied or f'CONTAINERBOOT="{env_exe}"' in copied
    script = tmp_path / "entrypoint-under-test.sh"
    script.write_bytes(copied.encode("utf-8"))
    return sh, script, secrets, env_exe


def _parse_env_output(output: str) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for line in output.splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            if key and key.replace("_", "").isalnum():
                parsed[key] = value
    return parsed


def _run_entrypoint(sh: str, script: Path, env: dict[str, str]):
    return subprocess.run(
        [sh, script.as_posix()], check=False, env=env, capture_output=True, text=True, timeout=20
    )


def _entrypoint_env(state_dir: Path, **extra: str) -> dict[str, str]:
    env = dict(os.environ)
    for key in ("TS_AUTHKEY", "TS_EXTRA_ARGS", "TS_HOSTNAME", "TS_CONTROL_URL", "SSL_CERT_FILE"):
        env.pop(key, None)
    env.pop("TS_AUTH_KEY", None)
    env["TS_STATE_DIR"] = state_dir.as_posix()
    env.update(extra)
    return env


def _write_lf(path: Path, text: str) -> None:
    path.write_bytes(text.encode("utf-8"))


def test_entrypoint_uses_explicit_https_login_server_and_file_authkey(repo, tmp_path):
    sh, script, secrets, _ = _entrypoint_harness(repo, tmp_path)
    state_dir = tmp_path / "overlay-state"
    state_dir.mkdir()
    auth_secret = "hskey-auth-secret-canary-1234567890"
    public_ca = _make_public_ca_pem()
    _write_lf(secrets / "control_url", "https://hs.example.test\n")
    _write_lf(secrets / "auth_key", auth_secret + "\n")
    _write_lf(secrets / "hostname", CONTROL_HOSTNAME + "\n")
    _write_lf(secrets / "ca.crt", public_ca)
    env = _entrypoint_env(
        state_dir,
        TS_CONTROL_URL="https://evil.example.test",
        TS_EXTRA_ARGS="--login-server=https://evil.example.test",
        TS_AUTHKEY="inherited-secret-canary",
        TS_AUTH_KEY="inherited-secret-canary",
        TS_HOSTNAME="inherited-host",
        SSL_CERT_FILE="/evil/ca.crt",
    )
    result = _run_entrypoint(sh, script, env)
    assert result.returncode == 0, result.stderr
    parsed = _parse_env_output(result.stdout)
    assert parsed.get("TS_EXTRA_ARGS") == "--login-server=https://hs.example.test"
    assert parsed.get("TS_AUTHKEY") == f"file:{secrets.as_posix()}/auth_key"
    assert "TS_CONTROL_URL" not in parsed
    assert parsed.get("TS_AUTH_KEY") is None
    assert parsed.get("TS_HOSTNAME") == CONTROL_HOSTNAME
    assert parsed.get("SSL_CERT_FILE") == f"{secrets.as_posix()}/ca.crt"
    assert parsed.get("TS_AUTH_ONCE") == "true"
    combined = result.stdout + result.stderr
    assert auth_secret not in combined
    assert "inherited-secret-canary" not in combined
    assert "evil.example.test" not in combined


def test_entrypoint_always_supplies_protected_authkey_path_for_ts_auth_once(repo, tmp_path):
    sh, script, secrets, _ = _entrypoint_harness(repo, tmp_path)
    state_dir = tmp_path / "overlay-state"
    state_dir.mkdir()
    _write_lf(state_dir / "tailscaled.state", '{"_machinekey":"existing-node"}\n')
    _write_lf(secrets / "control_url", "https://hs.example.test\n")
    auth_secret = "hskey-auth-secret-canary-1234567890"
    _write_lf(secrets / "auth_key", auth_secret + "\n")
    env = _entrypoint_env(state_dir, TS_AUTHKEY="inherited-secret-canary", SSL_CERT_FILE="/evil/ca.crt")
    result = _run_entrypoint(sh, script, env)
    assert result.returncode == 0, result.stderr
    parsed = _parse_env_output(result.stdout)
    assert parsed.get("TS_EXTRA_ARGS") == "--login-server=https://hs.example.test"
    assert parsed.get("TS_AUTHKEY") == f"file:{secrets.as_posix()}/auth_key"
    assert parsed.get("SSL_CERT_FILE") is None
    assert parsed.get("TS_AUTH_ONCE") == "true"
    combined = result.stdout + result.stderr
    assert auth_secret not in combined
    assert "inherited-secret-canary" not in combined
    assert (state_dir / "tailscaled.state").read_bytes() == b'{"_machinekey":"existing-node"}\n'


def test_entrypoint_requires_authkey_even_with_nonempty_state(repo, tmp_path):
    sh, script, secrets, _ = _entrypoint_harness(repo, tmp_path)
    state_dir = tmp_path / "overlay-state"
    state_dir.mkdir()
    _write_lf(state_dir / "tailscaled.state", '{"_machinekey":"pre-login-state"}\n')
    _write_lf(secrets / "control_url", "https://hs.example.test\n")
    result = _run_entrypoint(sh, script, _entrypoint_env(state_dir))
    assert result.returncode != 0
    assert "TS_EXTRA_ARGS=" not in result.stdout
    assert "pre-login-state" not in result.stdout + result.stderr


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://hs.example.test\n",
        " https://hs.example.test\n",
        "https://hs.example.test \n",
        "https://hs.example.test\n\n",
        "https://hs.example.test\nhttps://evil.example.test\n",
        "https://hs.example.test --login-server=https://evil.example.test\n",
        "https://user@hs.example.test\n",
        "https://hs.example.test/path\n",
        "https://hs.example.test?query=1\n",
        "https://hs.example.test#fragment\n",
        "https://hs.example.test:443:80\n",
        "https://hs.example.test:99999\n",
        "https://hs.example.test:0\n",
        "https://hs..example.test\n",
        "https://-bad.example.test\n",
        "https://hs.example.test;touch-x\n",
        "https://hs.example.test\\evil\n",
        'https://hs.example.test"\n',
        "HTTPS://hs.example.test\n",
    ],
)
def test_entrypoint_rejects_unsafe_control_url_without_exec(repo, tmp_path, bad_url):
    sh, script, secrets, _ = _entrypoint_harness(repo, tmp_path)
    state_dir = tmp_path / "overlay-state"
    state_dir.mkdir()
    auth_secret = "hskey-auth-secret-canary-1234567890"
    _write_lf(secrets / "control_url", bad_url)
    _write_lf(secrets / "auth_key", auth_secret + "\n")
    env = _entrypoint_env(state_dir, TS_AUTHKEY="inherited-secret-canary")
    result = _run_entrypoint(sh, script, env)
    combined = result.stdout + result.stderr
    assert result.returncode != 0
    assert "TS_EXTRA_ARGS=" not in result.stdout
    assert auth_secret not in combined
    assert "inherited-secret-canary" not in combined
    assert "evil.example.test" not in combined
    assert "Touch" not in combined


def test_entrypoint_rejects_missing_or_unsafe_auth_and_private_ca(repo, tmp_path):
    sh, script, secrets, _ = _entrypoint_harness(repo, tmp_path)
    state_dir = tmp_path / "overlay-state"
    state_dir.mkdir()
    _write_lf(secrets / "control_url", "https://hs.example.test\n")
    env = _entrypoint_env(state_dir)

    missing_auth = _run_entrypoint(sh, script, env)
    assert missing_auth.returncode != 0
    assert "TS_EXTRA_ARGS=" not in missing_auth.stdout

    auth_secret = "hskey-auth-secret-canary-1234567890"
    _write_lf(secrets / "auth_key", auth_secret + "\n")
    (secrets / "ca.crt").write_text(
        "-----BEGIN PRIVATE KEY-----\nsecret-canary-key\n-----END PRIVATE KEY-----\n", encoding="ascii"
    )
    private_ca = _run_entrypoint(sh, script, env)
    combined = private_ca.stdout + private_ca.stderr
    assert private_ca.returncode != 0
    assert "TS_EXTRA_ARGS=" not in private_ca.stdout
    assert "secret-canary-key" not in combined
    assert auth_secret not in combined


def test_entrypoint_rejects_symlinked_authkey_when_supported(repo, tmp_path):
    sh, script, secrets, _ = _entrypoint_harness(repo, tmp_path)
    state_dir = tmp_path / "overlay-state"
    state_dir.mkdir()
    _write_lf(secrets / "control_url", "https://hs.example.test\n")
    env = _entrypoint_env(state_dir)
    auth_secret = "hskey-auth-secret-canary-1234567890"
    try:
        target = tmp_path / "outside-secret.txt"
        _write_lf(target, auth_secret + "\n")
        (secrets / "auth_key").symlink_to(target)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks are unavailable on this filesystem")
    symlink_auth = _run_entrypoint(sh, script, env)
    combined = symlink_auth.stdout + symlink_auth.stderr
    assert symlink_auth.returncode != 0
    assert "TS_EXTRA_ARGS=" not in symlink_auth.stdout
    assert auth_secret not in combined


def test_overlay_image_and_entrypoint_static_security_contract(repo):
    script = (repo / "deploy" / "images" / "overlay-client" / "ownmesh-overlay-entrypoint").read_text(encoding="utf-8")
    dockerfile = (repo / "deploy" / "images" / "overlay-client" / "Dockerfile").read_text(encoding="utf-8")
    assert "TS_CONTROL_URL=" not in script
    assert 'export TS_EXTRA_ARGS="--login-server=${control_url}"' in script
    assert 'export TS_AUTHKEY="file:${AUTH_FILE}"' in script
    assert 'export SSL_CERT_FILE="$CA_FILE"' in script
    assert "TS_AUTH_ONCE=true" in script
    assert 'exec "$CONTAINERBOOT"' in script
    assert 'unset TS_CONTROL_URL TS_AUTHKEY TS_AUTH_KEY TS_EXTRA_ARGS TS_HOSTNAME SSL_CERT_FILE' in script
    assert "test -x /usr/local/bin/containerboot" in dockerfile
    assert "TS_AUTH_ONCE=true" in dockerfile
    assert "ownmesh-overlay-entrypoint" in dockerfile
    assert "ownmesh-overlay-launcher" in dockerfile
    assert "ownmesh-overlay-health" in dockerfile
    assert "ownmesh-overlay-healthcheck" in dockerfile
    assert "USER 0:0" in dockerfile


def test_apply_repairs_legacy_rendered_config_permissions_before_start(state_env):
    state = state_env.state
    config = state / "config"
    if os.name != "nt":
        os.chmod(state, 0o755)
        for path in [config, *[p for p in config.rglob("*") if p.is_dir()]]:
            os.chmod(path, 0o700)
        for path in [p for p in config.rglob("*") if p.is_file()]:
            os.chmod(path, 0o600)
    headscale = FakeHeadscale(valid_keys={API_KEY})
    headscale.add_node_on_overlay = True
    runner = FakeDocker(headscale)
    report = _run(state_env, apply=True, runner=runner, headscale=headscale)
    assert report["mode"] == "applied"
    if os.name != "nt":
        assert (state.stat().st_mode & 0o777) == 0o700
        assert (config.stat().st_mode & 0o777) == 0o750
        for rel in (
            "control.toml",
            "caddy/caddy.json",
            "headscale/config.yaml",
            "headscale/allowlist.json",
            "egress/egress-proxy.toml",
            "egress/egress-ctl.toml",
            "overlay/join.template.json",
            ".env",
            "deployment.toml",
            "deployment.lock.json",
            "render-report.json",
            "compose/compose.single-host.yml",
        ):
            assert ((config / rel).stat().st_mode & 0o777) == 0o640, rel
        for rel in ("caddy", "headscale", "egress", "compose", "overlay"):
            assert ((config / rel).stat().st_mode & 0o777) == 0o750, rel


def _adopt_commands(runner: FakeDocker) -> list[list[str]]:
    return [argv for argv, _, _ in runner.calls if "app.adopt_infrastructure" in argv]


def _call_index(runner: FakeDocker, predicate) -> int:
    return next(index for index, (argv, _, _) in enumerate(runner.calls) if predicate(argv))


def _write_egress_canary(state_env) -> str:
    canary = "hskey-egress-secret-canary-" + "e" * 20
    target = state_env.secrets / "egress" / "egress.service_token"
    target.parent.mkdir(parents=True, exist_ok=True)
    replace_protected_text(target, canary + "\n")
    return canary


def test_apply_calls_control_adoption_after_health_and_unique_node(state_env):
    headscale = FakeHeadscale(valid_keys={API_KEY})
    headscale.add_node_on_overlay = True
    runner = FakeDocker(headscale)
    egress_canary = _write_egress_canary(state_env)

    report = _run(state_env, apply=True, runner=runner, headscale=headscale)
    adopt_args = _adopt_commands(runner)
    assert len(adopt_args) == 1
    argv = adopt_args[0]
    exec_index = argv.index("exec")
    assert argv[exec_index:] == [
        "exec",
        "-T",
        "control-plane",
        "python",
        "-m",
        "app.adopt_infrastructure",
        "--config",
        "/etc/ownmesh/control.toml",
        "--role",
        "control",
        "--node-id",
        "7",
        "--ipv4",
        "100.64.0.3",
        "--ipv6",
        "fd7a:115c:a1e0::3",
    ]
    # Adoption runs only after control-plane health and local overlay verification.
    core_idx = _call_index(
        runner,
        lambda a: "up" in a and "migrate" in a and "control-plane" in a and "caddy" in a and "headscale" in a,
    )
    overlay_status_idx = _call_index(runner, lambda a: "overlay-client" in a and "status" in a)
    adopt_idx = _call_index(runner, lambda a: "app.adopt_infrastructure" in a)
    assert core_idx < overlay_status_idx < adopt_idx

    assert report["infrastructure"] == {
        "role": "control",
        "status": "adopted",
        "device_id": "dev_control",
        "node_id": "7",
    }
    action = next(action for action in report["actions"] if action["id"] == "adopt-infrastructure")
    assert action["status"] == "adopted"
    assert action["device_id"] == "dev_control"
    assert action["node_id"] == "7"
    serialized = json.dumps(report)
    for secret in (API_KEY, NEW_PREAUTH, egress_canary):
        assert secret not in serialized
        assert all(secret not in " ".join(argv) for argv, _, _ in runner.calls)
        assert all(secret not in json.dumps(env) for _, _, env in runner.calls)
    assert all("MESH_EGRESS" not in key for _, _, env in runner.calls for key in env)


def test_apply_adoption_ipv4_only_omits_ipv6_and_reuses_existing_node(state_env):
    state = state_env.state
    key_path = state / "secrets" / "headscale.api_key"
    replace_protected_text(key_path, API_KEY + "\n")
    headscale = FakeHeadscale(valid_keys={API_KEY})
    headscale.user = {"id": "1", "name": CONTROL_USER}
    headscale.nodes = [
        {
            "id": "9",
            "user": {"id": "1", "name": CONTROL_USER},
            "ipAddresses": ["100.64.0.9"],
            "name": CONTROL_HOSTNAME,
        }
    ]
    runner = FakeDocker(headscale)

    report = _run(state_env, apply=True, runner=runner, headscale=headscale)
    assert headscale.preauth_calls == 0
    assert report["adopted"]["reused_existing"] is True
    assert report["adopted"]["node_id"] == "9"
    assert report["adopted"]["ipv6"] is None
    assert report["infrastructure"]["node_id"] == "9"
    adopt_args = _adopt_commands(runner)
    assert len(adopt_args) == 1
    argv = adopt_args[0]
    assert "--ipv6" not in argv
    exec_index = argv.index("exec")
    assert argv[exec_index:] == [
        "exec",
        "-T",
        "control-plane",
        "python",
        "-m",
        "app.adopt_infrastructure",
        "--config",
        "/etc/ownmesh/control.toml",
        "--role",
        "control",
        "--node-id",
        "9",
        "--ipv4",
        "100.64.0.9",
    ]
    assert not (state / "secrets" / "overlay" / "auth_key").exists()


def test_apply_adoption_retry_returns_unchanged_without_reissue(state_env):
    state = state_env.state
    headscale = FakeHeadscale(valid_keys={API_KEY})
    headscale.add_node_on_overlay = True
    runner = FakeDocker(headscale)
    first = _run(state_env, apply=True, runner=runner, headscale=headscale)
    assert first["infrastructure"]["status"] == "adopted"
    auth_before = (state / "secrets" / "overlay" / "auth_key").read_bytes()
    key_before = (state / "secrets" / "headscale.api_key").read_bytes()
    preauth_count = headscale.preauth_calls
    node_count = len(headscale.nodes)
    config_before = tree_snapshot(state / "config")
    runner.calls.clear()

    second = _run(state_env, apply=True, runner=runner, headscale=headscale)
    assert second["infrastructure"] == {
        "role": "control",
        "status": "unchanged",
        "device_id": "dev_control",
        "node_id": "7",
    }
    assert len(_adopt_commands(runner)) == 1
    assert headscale.preauth_calls == preauth_count
    assert len(headscale.nodes) == node_count == 1
    assert (state / "secrets" / "overlay" / "auth_key").read_bytes() == auth_before
    assert (state / "secrets" / "headscale.api_key").read_bytes() == key_before
    assert tree_snapshot(state / "config") == config_before
    assert not any("apikeys" in argv for argv, _, _ in runner.calls)
    assert not any("--force-recreate" in argv for argv, _, _ in runner.calls)
    assert second["core_reload"]["status"] == "not_required"


@pytest.mark.parametrize(
    "bad_stdout",
    [
        "",
        "\n",
        "not-json\n",
        '{"status":"adopted","device_id":"dev_control","node_id":"9"} trailing\n',
        '{"status":"adopted","device_id":"dev_control","node_id":"9"}\nextra\n',
        '{"status":"adopted","device_id":"dev_control","node_id":"9"}\n\n',
        ' {"status":"adopted","device_id":"dev_control","node_id":"9"}\n',
        '{"status":"adopted","device_id":"dev_control","node_id":"9","extra":true}\n',
        '{"status":"adopted","device_id":"dev_control"}\n',
        '{"status":"adopted","device_id":"dev_egress","node_id":"9"}\n',
        '{"status":"adopted","device_id":"dev_control","node_id":"10"}\n',
        '{"status":"adopted","device_id":"dev_control","node_id":9}\n',
        '{"status":"failed","device_id":"dev_control","node_id":"9"}\n',
        '{"status":"adopted","device_id":"dev_control","node_id":"9","node_id":"9"}\n',
        '{"status":"adopted","device_id":"dev_control","node_id":"9"}\nhskey-egress-secret-canary\n',
    ],
)
def test_apply_adoption_rejects_malformed_stdout_without_false_success(state_env, bad_stdout):
    state = state_env.state
    key_path = state / "secrets" / "headscale.api_key"
    replace_protected_text(key_path, API_KEY + "\n")
    headscale = FakeHeadscale(valid_keys={API_KEY})
    headscale.user = {"id": "1", "name": CONTROL_USER}
    headscale.nodes = [
        {
            "id": "9",
            "user": {"id": "1", "name": CONTROL_USER},
            "ipAddresses": ["100.64.0.9", "fd7a:115c:a1e0::9"],
            "name": CONTROL_HOSTNAME,
        }
    ]
    runner = FakeDocker(headscale)
    runner.adopt_stdout = bad_stdout
    rendered_before = tree_snapshot(state / "config")
    with pytest.raises(MeshctlError) as exc:
        _run(state_env, apply=True, runner=runner, headscale=headscale)
    assert exc.value.code == "FB014"
    assert "hskey-egress-secret-canary" not in str(exc.value)
    assert "dev_control" not in str(exc.value)
    assert tree_snapshot(state / "config") == rendered_before
    assert not (state / ".first-boot-reload.json").exists()
    assert not _reload_commands(runner)
    assert headscale.preauth_calls == 0
    assert not (state / "secrets" / "overlay" / "auth_key").exists()


def test_apply_adoption_rejects_nonzero_exit_even_with_valid_stdout(state_env):
    state = state_env.state
    replace_protected_text(state / "secrets" / "headscale.api_key", API_KEY + "\n")
    headscale = FakeHeadscale(valid_keys={API_KEY})
    headscale.user = {"id": "1", "name": CONTROL_USER}
    headscale.nodes = [
        {
            "id": "9",
            "user": {"id": "1", "name": CONTROL_USER},
            "ipAddresses": ["100.64.0.9", "fd7a:115c:a1e0::9"],
            "name": CONTROL_HOSTNAME,
        }
    ]
    runner = FakeDocker(headscale)
    runner.adopt_stdout = '{"status":"adopted","device_id":"dev_control","node_id":"9"}\n'
    runner.adopt_returncode = 1
    runner.adopt_stderr = "ADOPT_INFRA_CONFLICT hskey-egress-secret-canary\n"
    rendered_before = tree_snapshot(state / "config")
    with pytest.raises(MeshctlError) as exc:
        _run(state_env, apply=True, runner=runner, headscale=headscale)
    assert exc.value.code == "FB014"
    assert "hskey-egress-secret-canary" not in str(exc.value)
    assert "ADOPT_INFRA_CONFLICT" not in str(exc.value)
    assert tree_snapshot(state / "config") == rendered_before
    assert not _reload_commands(runner)
    assert headscale.preauth_calls == 0


def test_apply_adoption_failure_then_retry_does_not_reissue_overlay_key(state_env):
    state = state_env.state
    headscale = FakeHeadscale(valid_keys={API_KEY})
    headscale.add_node_on_overlay = True
    runner = FakeDocker(headscale)
    runner.adopt_returncode = 17
    runner.adopt_stderr = "ADOPT_INFRA_RUNTIME hskey-egress-secret-canary\n"
    rendered_before = tree_snapshot(state / "config")
    egress_canary = _write_egress_canary(state_env)
    with pytest.raises(MeshctlError) as exc:
        _run(state_env, apply=True, runner=runner, headscale=headscale)
    assert exc.value.code == "FB014"
    assert "hskey-egress-secret-canary" not in str(exc.value)
    assert egress_canary not in str(exc.value)
    assert headscale.preauth_calls == 1
    assert len(headscale.nodes) == 1
    auth_before = (state / "secrets" / "overlay" / "auth_key").read_bytes()
    assert tree_snapshot(state / "config") == rendered_before
    assert not (state / ".first-boot-reload.json").exists()
    assert not _reload_commands(runner)
    key_before = (state / "secrets" / "headscale.api_key").read_bytes()

    runner.adopt_returncode = 0
    runner.adopt_stderr = ""
    runner.calls.clear()
    second = _run(state_env, apply=True, runner=runner, headscale=headscale)
    assert second["infrastructure"]["status"] == "adopted"
    assert second["adopted"]["reused_existing"] is True
    assert headscale.preauth_calls == 1
    assert len(headscale.nodes) == 1
    assert (state / "secrets" / "overlay" / "auth_key").read_bytes() == auth_before
    assert (state / "secrets" / "headscale.api_key").read_bytes() == key_before
    assert not any("apikeys" in argv for argv, _, _ in runner.calls)
    serialized = json.dumps(second)
    assert egress_canary not in serialized
    assert all(egress_canary not in " ".join(argv) for argv, _, _ in runner.calls)
    assert all(egress_canary not in json.dumps(env) for _, _, env in runner.calls)


def test_apply_upgrades_sealed_rendered_identity_without_reissuing(state_env):
    state = state_env.state
    replace_protected_text(state / "secrets" / "headscale.api_key", API_KEY + "\n")
    sealed_auth = "hskey-auth-sealed-stage-" + "s" * 12
    replace_protected_text(state / "secrets" / "overlay" / "auth_key", sealed_auth + "\n")
    replace_protected_text(state / "secrets" / "overlay" / "hostname", CONTROL_HOSTNAME + "\n")
    sealed_render = render_all(
        state_env.dep,
        profile="single-host",
        out_dir=state / "config",
        egress_node_id="9",
        adopted_overlay_ipv4="100.64.0.9",
        adopted_overlay_ipv6="fd7a:115c:a1e0::9",
    )
    assert not [issue for issue in sealed_render.issues if issue.severity == "error"]
    write_render(sealed_render, state / "config")
    headscale = FakeHeadscale(valid_keys={API_KEY})
    headscale.user = {"id": "1", "name": CONTROL_USER}
    headscale.nodes = [
        {
            "id": "9",
            "user": {"id": "1", "name": CONTROL_USER},
            "ipAddresses": ["100.64.0.9", "fd7a:115c:a1e0::9"],
            "name": CONTROL_HOSTNAME,
        }
    ]
    runner = FakeDocker(headscale)
    report = _run(state_env, apply=True, runner=runner, headscale=headscale)
    assert report["adopted"]["reused_existing"] is True
    assert report["adopted"]["node_id"] == "9"
    assert report["infrastructure"]["status"] == "adopted"
    assert headscale.preauth_calls == 0
    assert (state / "secrets" / "overlay" / "auth_key").read_text(encoding="ascii") == sealed_auth + "\n"
    assert (state / "secrets" / "overlay" / "hostname").read_text(encoding="ascii") == CONTROL_HOSTNAME + "\n"
    assert len(_adopt_commands(runner)) == 1
    assert not any("apikeys" in argv for argv, _, _ in runner.calls)


def test_split_control_plan_and_apply_use_split_compose_and_adopt_control(control_state_env):
    state = control_state_env.state
    before = tree_snapshot(state)

    class NeverRunner:
        def __call__(self, argv, *, timeout_s, env):
            raise AssertionError("plan must not invoke Docker")

    plan = fb.first_boot(
        config_path=control_state_env.dep_file,
        state_root=state,
        profile="control",
        apply=False,
        timeout_s=30,
        runner=NeverRunner(),
    )
    assert plan["mode"] == "plan"
    assert plan["profile"] == "control"
    assert plan["target"]["compose_project"] == "ownmesh-split-control"
    assert plan["target"]["compose_file"].endswith("compose.split-control.yml")
    actions = {action["id"]: action for action in plan["actions"]}
    assert actions["adopt-infrastructure"]["status"] == "planned"
    assert tree_snapshot(state) == before

    headscale = FakeHeadscale(valid_keys={API_KEY})
    headscale.add_node_on_overlay = True
    runner = FakeDocker(headscale)
    egress_canary = _write_egress_canary(control_state_env)
    report = _run(control_state_env, apply=True, runner=runner, headscale=headscale, profile="control")
    assert report["mode"] == "applied"
    assert report["profile"] == "control"
    assert report["target"]["compose_project"] == "ownmesh-split-control"
    assert report["target"]["compose_file"].endswith("compose.split-control.yml")
    assert report["adopted"]["node_id"] == "7"
    assert report["infrastructure"] == {
        "role": "control",
        "status": "adopted",
        "device_id": "dev_control",
        "node_id": "7",
    }
    compose_path = str(state / "config" / "compose" / "compose.split-control.yml")
    assert all(compose_path in argv for argv, _, _ in runner.calls)
    assert all(str(state / "config" / "compose" / "compose.single-host.yml") not in argv for argv, _, _ in runner.calls)
    adopt_args = _adopt_commands(runner)
    assert len(adopt_args) == 1
    argv = adopt_args[0]
    assert argv[argv.index("exec"):] == [
        "exec",
        "-T",
        "control-plane",
        "python",
        "-m",
        "app.adopt_infrastructure",
        "--config",
        "/etc/ownmesh/control.toml",
        "--role",
        "control",
        "--node-id",
        "7",
        "--ipv4",
        "100.64.0.3",
        "--ipv6",
        "fd7a:115c:a1e0::3",
    ]
    assert not any(
        "egress-ctl" in argv or "egress-proxy" in argv or "--profile" in argv
        for argv, _, _ in runner.calls
    )
    env_text = (state / "config" / ".env").read_text(encoding="utf-8")
    assert "MESH_PROFILE=control" in env_text
    assert 'profile = "split"' in (state / "config" / "egress" / "egress-ctl.toml").read_text(encoding="utf-8")
    serialized = json.dumps(report)
    assert egress_canary not in serialized
    assert all(egress_canary not in " ".join(argv) for argv, _, _ in runner.calls)
    assert all(egress_canary not in json.dumps(env) for _, _, env in runner.calls)

    auth_before = (state / "secrets" / "overlay" / "auth_key").read_bytes()
    config_before = tree_snapshot(state / "config")
    preauth_count = headscale.preauth_calls
    runner.calls.clear()
    second = _run(control_state_env, apply=True, runner=runner, headscale=headscale, profile="control")
    assert second["adopted"]["reused_existing"] is True
    assert second["infrastructure"]["status"] == "unchanged"
    assert headscale.preauth_calls == preauth_count
    assert (state / "secrets" / "overlay" / "auth_key").read_bytes() == auth_before
    assert tree_snapshot(state / "config") == config_before
    assert second["core_reload"]["status"] == "not_required"
    assert not any("--force-recreate" in argv for argv, _, _ in runner.calls)
    assert not any("apikeys" in argv for argv, _, _ in runner.calls)


def test_split_control_rejects_ambiguous_nodes_before_adoption(control_state_env):
    state = control_state_env.state
    replace_protected_text(state / "secrets" / "headscale.api_key", API_KEY + "\n")
    headscale = FakeHeadscale(valid_keys={API_KEY})
    headscale.user = {"id": "1", "name": CONTROL_USER}
    headscale.nodes = [
        {"id": "7", "user": {"id": "1", "name": CONTROL_USER}, "ipAddresses": ["100.64.0.3"]},
        {"id": "8", "user": {"id": "1", "name": CONTROL_USER}, "ipAddresses": ["100.64.0.4"]},
    ]
    runner = FakeDocker(headscale)
    rendered_before = tree_snapshot(state / "config")
    with pytest.raises(MeshctlError) as exc:
        _run(control_state_env, apply=True, runner=runner, headscale=headscale, profile="control")
    assert exc.value.code == "FB007"
    assert "ambiguous" in exc.value.message
    assert headscale.preauth_calls == 0
    assert not _adopt_commands(runner)
    assert tree_snapshot(state / "config") == rendered_before
    assert not _reload_commands(runner)


def test_cli_first_boot_forwards_control_profile_and_reports_infrastructure(monkeypatch, control_state_env):
    calls: list[dict[str, Any]] = []

    def fake_first_boot(**kwargs):
        calls.append(kwargs)
        return {
            "schema": 1,
            "kind": "first-boot",
            "mode": "applied",
            "profile": "control",
            "state_root": str(control_state_env.state),
            "headscale_api_key": {"status": "verified", "rotated": False, "placeholder_rejected": False},
            "adopted": {"node_id": "7", "ipv4": "100.64.0.3", "ipv6": "fd7a:115c:a1e0::3"},
            "infrastructure": {
                "role": "control",
                "status": "unchanged",
                "device_id": "dev_control",
                "node_id": "7",
            },
            "rendered_changed": [],
            "warnings": [],
            "limitations": [],
        }

    monkeypatch.setattr(fb, "first_boot", fake_first_boot)
    res = CliRunner().invoke(
        app,
        [
            "first-boot",
            "--config",
            str(control_state_env.dep_file),
            "--state-root",
            str(control_state_env.state),
            "--profile",
            "control",
            "--apply",
            "--json",
        ],
    )
    assert res.exit_code == 0, res.output
    assert calls and calls[0]["profile"] == "control"
    assert json.loads(res.stdout)["infrastructure"]["status"] == "unchanged"
    assert "hskey-" not in res.output
    help_res = CliRunner().invoke(app, ["first-boot", "--help"])
    assert help_res.exit_code == 0
    assert "first-boot" in help_res.output


@pytest.mark.parametrize("fixture,profile", [("state_env", "single-host"), ("control_state_env", "control")])
def test_first_device_private_delivery(request, fixture, profile, tmp_path, monkeypatch):
    env = request.getfixturevalue(fixture)
    instance = load_deployment(env.dep_file)["instance"]
    out = tmp_path / "first.json"
    args = ["device", "add", "--name", "work-pc", "--platform", "windows", "--json",
            "--state-root", str(env.state), "--profile", profile, "--config", str(env.dep_file),
            "--bundle-out", str(out)]
    raw = json.dumps({
        "origin": "https://" + instance["admin_host"], "portal_origin": "https://" + instance["portal_host"],
        "purpose": "enroll", "device": {"name": "work-pc", "kind": "client"},
        "signature": "test", "token": "private-test-sub", "membership_key": NEW_PREAUTH,
    }, separators=(",", ":"))
    calls = []

    def run(self, argv, **kwargs):
        calls.append(argv)
        assert argv[1] == "--host" and argv[2].startswith("unix://")
        assert fb.PROFILE_COMPOSE_FILES[profile] in " ".join(argv)
        assert argv[-5:] == ["first-device", "--name", "work-pc", "--platform", "windows"]
        return fb.CommandResult(0, raw, "")

    monkeypatch.setattr(fb.SubprocessRunner, "__call__", run)
    result = CliRunner().invoke(app, args)
    assert result.exit_code == 0, result.output
    assert out.read_bytes() == raw.encode()
    if os.name != "nt":
        assert stat.S_IMODE(out.stat().st_mode) == 0o600
    assert json.loads(result.stdout)["fingerprint"] == hashlib.sha256(b"OwnMesh bootstrap v1\n" + raw.encode()).hexdigest()
    assert NEW_PREAUTH not in result.output and "private-test-sub" not in result.output
    assert CliRunner().invoke(app, args).exit_code == 2 and len(calls) == 1
    monkeypatch.setattr(fb.SubprocessRunner, "__call__", lambda *a, **kw: fb.CommandResult(1, raw, raw))
    args[-1] = str(tmp_path / "retry.json")
    failed = CliRunner().invoke(app, args)
    assert failed.exit_code == 1 and NEW_PREAUTH not in failed.output and not Path(args[-1]).exists()
