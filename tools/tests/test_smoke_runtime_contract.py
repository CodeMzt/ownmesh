"""Offline regressions for live locator smoke runtime plumbing."""

from __future__ import annotations

import importlib
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
TOOLS_ROOT = REPO_ROOT / "tools"
if str(TOOLS_ROOT) not in sys.path:
    sys.path.insert(0, str(TOOLS_ROOT))

smoke_compose = importlib.import_module("smoke_compose")
smoke_locator = importlib.import_module("smoke_locator")
smoke_egress = importlib.import_module("smoke_egress")

MODE_KEYS = (
    "OWNMESH_SMOKE_LOCATOR",
    "OWNMESH_SMOKE_LOCATOR_MASTER",
    "OWNMESH_SMOKE_PROFILES",
    "OWNMESH_SMOKE_INVENTORY_SECONDS",
    "OWNMESH_SMOKE_DATAPLANE",
    "OWNMESH_SMOKE_TUN",
    "TAILSCALE_BIN_DIR",
    "OWNMESH_SMOKE_RESTORE",
    "OWNMESH_SMOKE_SPLIT_RESTORE",
)


@pytest.mark.parametrize(
    ("task", "state_mounts"),
    [
        ("issue", "read"),
        ("lookup", "none"),
        ("revoke", "read"),
        ("authority-announce", "signing"),
        ("authority-promote", "read"),
        ("master-rotate", "write"),
    ],
)
def test_helper_actor_keeps_stdin_open(task: str, state_mounts: str, tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    work = tmp_path / "work"
    options: dict[str, Any] = {
        "control_image": "ownmesh-ci/control-plane:test",
        "repo_root": repo,
        "work": work,
        "state_mounts": state_mounts,
    }
    if task == "lookup":
        options["caddy_cid"] = "a" * 64
    command = smoke_locator._helper_command(task, **options)
    image = "ownmesh-ci/control-plane:test"
    assert "-i" in command
    assert command.index("-i") < command.index(image)
    assert command[-4:] == [image, "-B", "/repo/tools/smoke_locator.py", task]


@pytest.mark.parametrize("mismatch", ["/ts/tailscale", "/ts/tailscaled"])
@pytest.mark.parametrize("bad_version", [b"1.88.1", b"", b"1.88.4-dev"])
def test_rejects_wrong_client_or_daemon_version(monkeypatch, mismatch, bad_version):
    contract = json.loads((REPO_ROOT / "contracts/version.json").read_text(encoding="utf-8"))
    expected = contract["upstream"]["tailscale"]["version"].encode()

    def fake_run(*args, **opts):
        assert args[:3] == ("docker", "exec", "test-client")
        version = bad_version if args[3] == mismatch else expected
        return subprocess.CompletedProcess(args, 0, version + b"\n  build info\n")

    monkeypatch.setattr(smoke_compose, "run", fake_run)
    with pytest.raises(RuntimeError, match=mismatch.removeprefix("/ts/") + " does not match"):
        smoke_compose.check_tailscale_pin("test-client")


class _FakeYaml:
    def __init__(self) -> None:
        self.loaded: list[str] = []

    def safe_load(self, text: str) -> dict[str, Any]:
        self.loaded.append(text)
        return {
            "services": {
                "headscale": {"network_mode": "none", "volumes": []},
                "migrate": {"network_mode": "none", "volumes": []},
                "control-plane": {"network_mode": "none", "volumes": [], "environment": {}},
                "caddy": {"network_mode": "none", "volumes": []},
                "overlay-client": {"network_mode": "none", "volumes": []},
                "egress-proxy": {
                    "network_mode": "none",
                    "volumes": [],
                    "profiles": ["egress"],
                    "depends_on": {"control-plane": {}},
                },
                "egress-ctl": {
                    "network_mode": "none",
                    "volumes": [],
                    "profiles": ["egress"],
                    "depends_on": {"control-plane": {}},
                },
            }
        }

    def safe_dump(self, _doc: dict[str, Any]) -> str:
        return "services: {}\n"


def test_smoke_host_config_shadow_is_exported_and_read(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    state_config = tmp_path / "state" / "config"
    (state_config / "compose").mkdir(parents=True)
    (state_config / "compose" / "compose.single-host.yml").write_text("state-original: true\n")
    (state_config / ".env").write_text("MESH_STATE_ROOT=/state\n")
    host_config = tmp_path / "host-config"
    (host_config / "compose").mkdir(parents=True)
    (host_config / "compose" / "compose.single-host.yml").write_text("host-shadow: true\n")
    (host_config / ".env").write_text("MESH_STATE_ROOT=/state\n")
    for key in MODE_KEYS:
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setattr(smoke_compose, "WITH_DATA", False)
    monkeypatch.setattr(smoke_compose, "WITH_EGRESS", False)
    calls: list[tuple[tuple[Any, ...], dict[str, Any]]] = []
    route_codes = {
        "https://mesh.example.test/api/v1/well-known/mesh": "200",
        "https://mesh.example.test/api/v1/users": "404",
        "https://hs.example.test/key?v=100": "200",
        "https://hs.example.test/api/v1/node": "404",
        "https://admin.example.test/api/v1/devices": "404",
        "https://internal.example.test/internal/v1/host-policy": "404",
    }

    def fake_run(*cmd: Any, **opts: Any) -> subprocess.CompletedProcess:
        calls.append((cmd, opts))
        stdout = b""
        if "apikeys" in cmd and "create" in cmd:
            stdout = b"synthetic-headscale-key"
        elif "curl" in cmd:
            url = next((part for part in cmd if isinstance(part, str) and part.startswith("https://")), "")
            stdout = route_codes.get(url, "404").encode("ascii")
        return subprocess.CompletedProcess(["fake"], 0, stdout=stdout, stderr=b"")

    fake_yaml = _FakeYaml()
    monkeypatch.setattr(smoke_compose, "run", fake_run)
    monkeypatch.setattr(smoke_compose, "check_clients", lambda *a, **k: None)
    monkeypatch.setitem(sys.modules, "yaml", fake_yaml)
    smoke_compose.smoke(tmp_path)

    assert any(
        isinstance(part, str) and part == smoke_compose.EXPORT_HOST_CONFIG
        for cmd, _opts in calls
        for part in cmd
    )
    assert fake_yaml.loaded == ["host-shadow: true\n"]
    compose_calls = [
        cmd for cmd, _opts in calls if "--env-file" in cmd and str(tmp_path / "host-config" / ".env") in cmd
    ]
    assert compose_calls
    assert all(str(state_config / ".env") not in cmd for cmd, _opts in calls)
    assert any(
        "--profile" in cmd and str(host_config / "compose" / "compose.single-host.yml") in cmd
        for cmd, _opts in calls
    )


def test_doctor_uses_readonly_shadow_egress_configs_without_touching_state(
    tmp_path: Path,
) -> None:
    calls: list[tuple[tuple[Any, ...], dict[str, Any]]] = []

    def fake_run(*cmd: Any, **opts: Any) -> subprocess.CompletedProcess:
        calls.append((cmd, opts))
        return subprocess.CompletedProcess(cmd, 0, b"", b"")

    plane = smoke_egress.DataPlane.__new__(smoke_egress.DataPlane)
    plane.work = tmp_path
    plane.run = fake_run
    plane.ns = "namespace-id"
    plane.guard = f"{tmp_path}/run/firewall:/run/ownmesh/firewall"
    plane.check_doctor("ownmesh-ci/control-plane:test", "ok")

    assert len(calls) == 2
    export_cmd, _ = calls[0]
    export_text = " ".join(str(part) for part in export_cmd)
    assert "--network=none" in export_cmd
    assert "--user=0:0" in export_cmd
    assert f"{tmp_path}:/work" in export_cmd
    assert "doctor-config" in export_text
    assert "egress-ctl.toml" in export_text and "egress-proxy.toml" in export_text
    assert "chmod(0o644)" in export_text
    assert "chmod(0o640)" not in export_text

    doctor_cmd, _ = calls[1]
    doctor_text = " ".join(str(part) for part in doctor_cmd)
    assert f"{tmp_path}/doctor-config/egress:/state/config/egress:ro" in doctor_cmd
    assert f"{tmp_path}/state/config/egress:/state/config/egress:ro" not in doctor_cmd
    assert "--user=10003:10003" in doctor_cmd and "--group-add=21002" in doctor_cmd
    assert "--network=container:namespace-id" in doctor_cmd
    assert doctor_cmd[-1] == "ok"
    assert doctor_text.count("/state/config/egress") == 1
