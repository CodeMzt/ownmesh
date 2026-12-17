"""Offline orchestration tests for smoke_locator integration in smoke_compose."""

from __future__ import annotations

import copy
import importlib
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

ADMIN_PASSWORD = "synthetic-locator-integration-admin"
CONTROL_IMAGE = "ownmesh-ci/control-plane:test"
PORTAL_HOST = "mesh.example.test"
HTTPS_PORT = 443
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
ROUTE_CODES = {
    f"https://{PORTAL_HOST}/api/v1/well-known/mesh": "200",
    f"https://{PORTAL_HOST}/api/v1/users": "404",
    "https://hs.example.test/key?v=100": "200",
    "https://hs.example.test/api/v1/node": "404",
    "https://admin.example.test/api/v1/devices": "404",
    "https://internal.example.test/internal/v1/host-policy": "404",
}


def _completed(stdout: bytes = b"") -> subprocess.CompletedProcess:
    return subprocess.CompletedProcess(["fake"], 0, stdout=stdout, stderr=b"")


def _compose_document() -> dict[str, Any]:
    return {
        "services": {
            "headscale": {"network_mode": "none", "volumes": []},
            "migrate": {"network_mode": "none", "volumes": []},
            "control-plane": {
                "network_mode": "none",
                "volumes": ["/run/ownmesh/control:/run/ownmesh/control:ro"],
                "environment": {},
            },
            "caddy": {"network_mode": "none", "volumes": []},
            "overlay-client": {"network_mode": "none", "volumes": []},
            "egress-proxy": {
                "network_mode": "none",
                "volumes": ["/run/ownmesh/egress:/run/ownmesh/egress"],
                "profiles": ["egress"],
                "depends_on": {"control-plane": {}},
            },
            "egress-ctl": {
                "network_mode": "none",
                "volumes": [
                    "/run/ownmesh/egress:/run/ownmesh/egress",
                    "/run/ownmesh/firewall:/run/ownmesh/firewall",
                ],
                "profiles": ["egress"],
                "depends_on": {"control-plane": {}},
            },
        }
    }


class FakeYaml:
    def __init__(self, events: list[str]) -> None:
        self.events = events
        self.documents: list[dict[str, Any]] = []

    def safe_load(self, _text: str) -> dict[str, Any]:
        return copy.deepcopy(_compose_document())

    def safe_dump(self, doc: dict[str, Any]) -> str:
        self.documents.append(copy.deepcopy(doc))
        if doc.get("services", {}).get("control-plane", {}).get("environment", {}).get(
            "OWNMESH_RESTORE_QUARANTINE"
        ) == "1":
            self.events.append("quarantine-config")
        return "services: {}\n"


class SmokeHarness:
    """Drive smoke() with synthetic compose/run/client/locator boundaries."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        self.monkeypatch = monkeypatch
        self.work = tmp_path
        self.events: list[str] = []
        self.run_calls: list[tuple[tuple[Any, ...], dict[str, Any]]] = []
        self.check_clients_calls: list[tuple[tuple[Any, ...], dict[str, Any]]] = []
        self.locator_calls: list[dict[str, Any]] = []
        self.locator_error: BaseException | None = None
        self.locator_result: dict[str, Any] = {"master_rotation": "performed", "steps": 7}
        self.fake_yaml = FakeYaml(self.events)
        self._prepare_work()

    def _prepare_work(self) -> None:
        compose = self.work / "state" / "config" / "compose"
        compose.mkdir(parents=True)
        (compose / "compose.single-host.yml").write_text("services: {}\n", encoding="utf-8")
        (self.work / "state" / "config" / ".env").write_text("", encoding="utf-8")

    def set_env(self, updates: dict[str, str]) -> None:
        for key in MODE_KEYS:
            self.monkeypatch.delenv(key, raising=False)
        for key, value in updates.items():
            self.monkeypatch.setenv(key, value)

    def _fake_run(self, *cmd: Any, **opts: Any) -> subprocess.CompletedProcess:
        self.run_calls.append((cmd, dict(opts)))
        if any(isinstance(part, str) and "restore_quarantined" in part for part in cmd):
            self.events.append("quarantine")
        if "apikeys" in cmd and "create" in cmd:
            return _completed(b"synthetic-headscale-key")
        if "curl" in cmd:
            url = next((part for part in cmd if isinstance(part, str) and part.startswith("https://")), "")
            return _completed(ROUTE_CODES.get(url, "404").encode("ascii"))
        return _completed()

    def _fake_check_clients(self, *args: Any, **kwargs: Any) -> None:
        self.events.append("clients")
        self.check_clients_calls.append((args, dict(kwargs)))

    def _fake_locator(self, dc: Any, **kwargs: Any) -> dict[str, Any]:
        self.events.append("locator")
        self.locator_calls.append(
            {
                "dc": dc,
                "dc_callable": callable(dc),
                "run": kwargs.get("run"),
                "run_callable": callable(kwargs.get("run")),
                "control_image": kwargs.get("control_image"),
                "work": kwargs.get("work"),
                "portal_host": kwargs.get("portal_host"),
                "https_port": kwargs.get("https_port"),
                "master_rotation": kwargs.get("master_rotation"),
                "kwargs": dict(kwargs),
            }
        )
        if self.locator_error is not None:
            raise self.locator_error
        return dict(self.locator_result)

    def install(self, *, dataplane: bool = False, egress: bool = False) -> None:
        self.monkeypatch.setattr(smoke_compose, "run", self._fake_run)
        self.monkeypatch.setattr(smoke_compose, "check_clients", self._fake_check_clients)
        self.monkeypatch.setattr(smoke_locator, "run_locator_smoke", self._fake_locator)
        self.monkeypatch.setattr(smoke_compose, "WITH_DATA", dataplane)
        self.monkeypatch.setattr(smoke_compose, "WITH_EGRESS", egress)
        self.monkeypatch.setitem(sys.modules, "yaml", self.fake_yaml)

    def call(self) -> None:
        smoke_compose.smoke(self.work)


def test_locator_env_contract_aligns_with_smoke_locator() -> None:
    assert smoke_compose.locator_mode_from_env({}) is False
    assert smoke_compose.locator_mode_from_env({"OWNMESH_SMOKE_LOCATOR": "0"}) is False
    assert smoke_compose.locator_mode_from_env({"OWNMESH_SMOKE_LOCATOR": "1"}) is True
    # Base Caddy/control stack works without DATAPLANE or Tailscale.
    assert smoke_compose.locator_mode_from_env({
        "OWNMESH_SMOKE_LOCATOR": "1",
        "OWNMESH_SMOKE_LOCATOR_MASTER": "0",
    }) is True
    # Profiles/inventory combination is explicitly allowed; it runs after
    # check_clients, with master rotation optionally skipped.
    assert smoke_compose.locator_mode_from_env({
        "OWNMESH_SMOKE_LOCATOR": "1",
        "OWNMESH_SMOKE_PROFILES": "1",
        "OWNMESH_SMOKE_LOCATOR_MASTER": "0",
    }) is True
    assert smoke_compose.locator_mode_from_env({
        "OWNMESH_SMOKE_LOCATOR": "1",
        "OWNMESH_SMOKE_PROFILES": "1",
    }) is True
    with pytest.raises(RuntimeError, match="OWNMESH_SMOKE_LOCATOR must be 0 or 1"):
        smoke_compose.locator_mode_from_env({"OWNMESH_SMOKE_LOCATOR": "2"})
    with pytest.raises(RuntimeError, match="OWNMESH_SMOKE_RESTORE=1"):
        smoke_compose.locator_mode_from_env({
            "OWNMESH_SMOKE_LOCATOR": "1",
            "OWNMESH_SMOKE_RESTORE": "1",
        })
    with pytest.raises(RuntimeError, match="OWNMESH_SMOKE_LOCATOR_MASTER must be 0 or 1"):
        smoke_compose.locator_mode_from_env({
            "OWNMESH_SMOKE_LOCATOR": "1",
            "OWNMESH_SMOKE_LOCATOR_MASTER": "yes",
        })
    # Disabled locator mode preserves smoke_locator's early-return semantics.
    assert smoke_compose.locator_mode_from_env({
        "OWNMESH_SMOKE_LOCATOR": "0",
        "OWNMESH_SMOKE_LOCATOR_MASTER": "yes",
    }) is False
    assert smoke_compose.locator_master_from_env({}) is True
    assert smoke_compose.locator_master_from_env({"OWNMESH_SMOKE_LOCATOR_MASTER": "1"}) is True
    assert smoke_compose.locator_master_from_env({"OWNMESH_SMOKE_LOCATOR_MASTER": "0"}) is False
    with pytest.raises(RuntimeError, match="OWNMESH_SMOKE_LOCATOR_MASTER must be 0 or 1"):
        smoke_compose.locator_master_from_env({"OWNMESH_SMOKE_LOCATOR_MASTER": "no"})


@pytest.mark.parametrize(
    ("updates", "message"),
    [
        ({"OWNMESH_SMOKE_LOCATOR": "2"}, "OWNMESH_SMOKE_LOCATOR must be 0 or 1"),
        (
            {"OWNMESH_SMOKE_LOCATOR": "1", "OWNMESH_SMOKE_RESTORE": "1"},
            "OWNMESH_SMOKE_RESTORE=1",
        ),
        (
            {"OWNMESH_SMOKE_LOCATOR": "1", "OWNMESH_SMOKE_LOCATOR_MASTER": "yes"},
            "OWNMESH_SMOKE_LOCATOR_MASTER must be 0 or 1",
        ),
    ],
)
def test_smoke_rejects_invalid_locator_env_before_docker(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, updates: dict[str, str], message: str
) -> None:
    harness = SmokeHarness(monkeypatch, tmp_path)
    harness.set_env(updates)
    calls: list[tuple[Any, ...]] = []

    def forbidden_run(*args: Any, **kwargs: Any) -> None:
        del args, kwargs
        calls.append(("run",))
        raise AssertionError("Docker must not run for invalid locator environment")

    monkeypatch.setattr(smoke_compose, "run", forbidden_run)
    with pytest.raises(RuntimeError, match=message):
        smoke_compose.smoke(tmp_path)
    assert calls == []


def test_smoke_base_stack_locator_default_master_runs_before_quarantine(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    harness = SmokeHarness(monkeypatch, tmp_path)
    harness.set_env({"OWNMESH_SMOKE_LOCATOR": "1"})
    harness.install(dataplane=False, egress=False)
    harness.call()
    assert harness.check_clients_calls == []
    assert len(harness.locator_calls) == 1
    call = harness.locator_calls[0]
    assert call["dc_callable"] is True
    assert getattr(call["run"], "__self__", None) is harness
    assert call["run_callable"] is True
    assert call["control_image"] == CONTROL_IMAGE
    assert call["work"] == tmp_path
    assert call["portal_host"] == PORTAL_HOST
    assert call["https_port"] == HTTPS_PORT
    assert call["master_rotation"] is True
    assert set(call["kwargs"]) == {
        "run",
        "control_image",
        "work",
        "portal_host",
        "https_port",
        "master_rotation",
    }
    assert harness.events.index("locator") < harness.events.index("quarantine-config")
    assert harness.events.index("quarantine-config") < harness.events.index("quarantine")
    output = capsys.readouterr()
    assert ADMIN_PASSWORD not in output.out + output.err


@pytest.mark.parametrize(
    ("master_env", "expected"),
    [(None, True), ("1", True), ("0", False)],
)
def test_smoke_passes_locator_master_flag(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    master_env: str | None,
    expected: bool,
) -> None:
    harness = SmokeHarness(monkeypatch, tmp_path)
    updates = {"OWNMESH_SMOKE_LOCATOR": "1"}
    if master_env is not None:
        updates["OWNMESH_SMOKE_LOCATOR_MASTER"] = master_env
    harness.set_env(updates)
    harness.install(dataplane=False, egress=False)
    harness.call()
    assert harness.locator_calls[0]["master_rotation"] is expected


def test_smoke_locator_default_off_does_not_run(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    harness = SmokeHarness(monkeypatch, tmp_path)
    harness.set_env({})
    harness.install(dataplane=False, egress=False)
    harness.call()
    assert harness.locator_calls == []
    assert harness.check_clients_calls == []
    assert "quarantine" in harness.events


def test_smoke_runs_locator_after_profiles_clients_and_propagates_master_zero(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    harness = SmokeHarness(monkeypatch, tmp_path)
    tailscale_dir = tmp_path / "tailscale"
    tailscale_dir.mkdir()
    harness.set_env({
        "OWNMESH_SMOKE_LOCATOR": "1",
        "OWNMESH_SMOKE_LOCATOR_MASTER": "0",
        "OWNMESH_SMOKE_PROFILES": "1",
        "OWNMESH_SMOKE_DATAPLANE": "1",
        "OWNMESH_SMOKE_INVENTORY_SECONDS": "35",
        "TAILSCALE_BIN_DIR": str(tailscale_dir),
    })
    harness.install(dataplane=True, egress=True)
    harness.call()
    assert len(harness.check_clients_calls) == 1
    _args, keywords = harness.check_clients_calls[0]
    assert keywords["profiles"] is True
    assert keywords["inventory_seconds"] == 35
    assert len(harness.locator_calls) == 1
    assert harness.locator_calls[0]["master_rotation"] is False
    assert harness.events.index("clients") < harness.events.index("locator")
    assert harness.events.index("locator") < harness.events.index("quarantine-config")


def test_smoke_propagates_fixed_locator_error_without_secret_output(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    harness = SmokeHarness(monkeypatch, tmp_path)
    harness.set_env({"OWNMESH_SMOKE_LOCATOR": "1", "OWNMESH_SMOKE_LOCATOR_MASTER": "0"})
    harness.install(dataplane=False, egress=False)
    harness.locator_error = smoke_locator.LocatorSmokeError("locator cache behavior invalid")
    with pytest.raises(smoke_locator.LocatorSmokeError, match="locator cache behavior invalid") as excinfo:
        harness.call()
    assert str(excinfo.value) == "locator cache behavior invalid"
    output = capsys.readouterr()
    assert ADMIN_PASSWORD not in output.out + output.err
    assert "LOCATOR-SECRET-MARKER" not in str(excinfo.value)
    assert "quarantine" not in harness.events


def test_smoke_wraps_unexpected_locator_error_as_fixed_error_without_leaking_marker(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    harness = SmokeHarness(monkeypatch, tmp_path)
    harness.set_env({"OWNMESH_SMOKE_LOCATOR": "1"})
    harness.install(dataplane=False, egress=False)
    harness.locator_error = RuntimeError("LOCATOR-SECRET-MARKER")
    with pytest.raises(smoke_locator.LocatorSmokeError) as excinfo:
        harness.call()
    assert str(excinfo.value) == "locator smoke failed"
    assert "LOCATOR-SECRET-MARKER" not in str(excinfo.value)
    output = capsys.readouterr()
    assert "LOCATOR-SECRET-MARKER" not in output.out + output.err
    assert "quarantine" not in harness.events
