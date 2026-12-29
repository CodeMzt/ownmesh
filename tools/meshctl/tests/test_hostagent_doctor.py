"""Host-agent pin helpers and doctor tests."""

from __future__ import annotations

import json
import os
import shutil
import subprocess

import httpx
import pytest
from meshctl.cli import app
from meshctl.config import toml_dumps
from meshctl.doctor import run_doctor
from meshctl.hostagent import (
    build_initial_pins,
    host_agent_config,
    verify_policy_keys,
    write_policy_keys,
)
from meshctl.keys import rotate_key
from meshctl.render import render_all, write_render
from meshctl.util import MeshctlError, json_dumps_pretty
from typer.testing import CliRunner

runner = CliRunner()


def test_build_initial_pins_from_manifest_and_rotation(state_env):
    pins = build_initial_pins(state_env.secrets)
    assert pins["schema"] == 1 and pins["installation_pins"] is True
    purposes = sorted(k["purpose"] for k in pins["keys"])
    assert purposes == ["host-policy", "password-ticket"]
    for key in pins["keys"]:
        assert set(key) >= {"kid", "purpose", "public_key", "not_before", "not_after", "status"}
        assert len(key["public_key"]) == 43 and key["status"] == "active"
        assert "seed" not in key and "private" not in key
    old_hp = next(k["kid"] for k in pins["keys"] if k["purpose"] == "host-policy")
    rot = rotate_key("host-policy", secrets_dir=state_env.secrets)
    pins2 = build_initial_pins(state_env.secrets)
    hp = [k for k in pins2["keys"] if k["purpose"] == "host-policy"]
    assert len(hp) == 1 and hp[0]["kid"] == rot["new_kid"] != old_hp


def test_policy_keys_write_refuses_overwrite_and_verify_catches_problems(tmp_path, state_env):
    out = tmp_path / "host-agent" / "initial-pins.json"
    pins = build_initial_pins(state_env.secrets)
    write_policy_keys(pins, out)
    assert out.is_file()
    assert json.loads(out.read_text())["keys"]
    with pytest.raises(Exception) as exc:
        write_policy_keys(pins, out)
    assert getattr(exc.value, "code", "") == "HA003"
    ok = verify_policy_keys(out)
    assert ok["ok"] is True and len(ok["keys"]) == 2
    for key in ok["keys"]:
        assert key["fingerprint"].startswith("sha256:")
    # corrupt JSON fails closed
    bad = tmp_path / "corrupt.json"
    bad.write_text("{not json", encoding="utf-8")
    res = verify_policy_keys(bad)
    assert res["ok"] is False and res["issues"][0]["code"] == "HA101"
    # secret/private fields forbidden
    doc = json.loads(out.read_text())
    doc["keys"][0]["seed"] = "00" * 32
    doc["grants"] = []
    p = tmp_path / "leaky.json"
    p.write_text(json_dumps_pretty(doc), encoding="utf-8")
    res = verify_policy_keys(p)
    assert res["ok"] is False and any(i["code"] == "HA102" for i in res["issues"])
    # duplicate kid + unknown purpose
    doc = json.loads(out.read_text())
    doc["keys"].append(dict(doc["keys"][0]))
    doc["keys"][1]["purpose"] = "weird-purpose"
    p2 = tmp_path / "dups.json"
    p2.write_text(json_dumps_pretty(doc), encoding="utf-8")
    codes = {i["code"] for i in verify_policy_keys(p2)["issues"]}
    assert "HA106" in codes and "HA107" in codes
    # invalid public key
    doc = json.loads(out.read_text())
    doc["keys"][0]["public_key"] = "AAAA"
    p3 = tmp_path / "badkey.json"
    p3.write_text(json_dumps_pretty(doc), encoding="utf-8")
    assert any(i["code"] == "HA108" for i in verify_policy_keys(p3)["issues"])


def test_host_agent_config_shape(example_dep, state_env, tmp_path):
    pins = build_initial_pins(state_env.secrets)
    cfg = host_agent_config(
        example_dep,
        platform="linux",
        listen_address="100.64.0.42",
        target_id="dev_work_pc",
        target_name="work-pc",
        files_root="/srv/ownmesh-share",
        initial_pins=pins,
    )
    assert "schema" not in cfg

    assert cfg["listen"] == "100.64.0.42:22380"
    assert cfg["internal_origin"] == "https://internal.example.test"
    assert cfg["state_dir"] == "/var/lib/ownmesh/host-agent"
    assert cfg["host_key_path"] == "/var/lib/ownmesh/host-agent/host_key"
    assert cfg["policy_keys_file"] == "/var/lib/ownmesh/host-agent/policy-keys.json"
    assert cfg["vnc_backend"] == "tcp://127.0.0.1:5900"
    for key in cfg["initial_pins"]["host_policy_keys"] + cfg["initial_pins"]["password_ticket_keys"]:
        assert set(key) == {"kid", "purpose", "public_key", "not_before", "not_after"}

    win = host_agent_config(
        example_dep,
        platform="windows",
        listen_address="fd7a:115c:a1e0::42",
        target_id="dev_win_pc",
        target_name="win-pc",
        files_root=r"C:\OwnMesh\Share",
        initial_pins=pins,
    )
    assert win["listen"] == "[fd7a:115c:a1e0::42]:22380"
    assert win["policy_keys_file"] == r"C:\ProgramData\OwnMesh\host-agent\policy-keys.json"

    for bad in (
        {"platform": "solaris"},
        {"listen_address": "adopted-overlay-address"},
        {"listen_address": "127.0.0.1"},
        {"files_root": "relative/path"},
        {"platform": "windows", "files_root": r"%ProgramData%\OwnMesh\Share"},
    ):
        with pytest.raises(MeshctlError) as exc:
            host_agent_config(
                example_dep,
                **{
                    "platform": "linux",
                    "listen_address": "100.64.0.42",
                    "target_id": "dev_pc",
                    "target_name": "pc-1",
                    "files_root": "/srv/share",
                    "initial_pins": pins,
                    **bad,
                },
            )
        assert exc.value.code == "HA001", bad

    # missing/inverted validity window fails closed instead of defaulting not_after=now
    bad_sec = tmp_path / "bad-secrets"
    bad_sec.mkdir()
    bad_manifest = json.loads((state_env.secrets / "keys-manifest.json").read_text(encoding="utf-8"))
    for entry in bad_manifest["keys"]:
        if entry.get("purpose") == "host-policy":
            entry["not_after"] = entry["not_before"]
    (bad_sec / "keys-manifest.json").write_text(json_dumps_pretty(bad_manifest), encoding="utf-8")
    with pytest.raises(MeshctlError) as exc:
        build_initial_pins(bad_sec)
    assert exc.value.code == "HA002"


def test_cli_host_agent_init_and_verify(state_env, repo, tmp_path):
    dep_file = repo / "deploy" / "deployment.example.toml"
    cfg = tmp_path / "agent" / "config.json"
    pins = tmp_path / "agent" / "initial-pins.json"
    common = [
        "host-agent", "init-config", "--config", str(dep_file), "--out", str(cfg),
        "--listen-address", "100.64.0.42", "--target-id", "dev_work_pc", "--target-name", "work-pc",
        "--files-root", "/srv/ownmesh-share", "--secrets-dir", str(state_env.secrets), "--platform", "linux",
    ]

    res = runner.invoke(app, [*common, "--pins-out", str(pins), "--json"])
    assert res.exit_code == 0, res.output
    payload = json.loads(res.stdout)
    assert payload["config"] == cfg.as_posix() and payload["pins"] == pins.as_posix()
    assert len(payload["initial_pins"]) == 2
    pins_text = pins.read_text(encoding="utf-8")
    assert "seed" not in pins_text and "private" not in pins_text
    for kf in (state_env.secrets / "signing").glob("*.key"):
        assert kf.read_bytes().hex() not in pins_text
    # --pins-out refuses policy-keys.json and initialized pin-store dirs without writing config
    cfg_blocked = tmp_path / "blocked" / "config.json"
    live_dir = tmp_path / "live-store"
    live_dir.mkdir()
    (live_dir / "policy-keys.initialized").write_text('{"schema_version":1,"initialized":true}\n', encoding="utf-8")
    for bad_pins in (tmp_path / "blocked" / "policy-keys.json", live_dir / "initial-pins.json"):
        res = runner.invoke(app, [*common[:4], "--out", str(cfg_blocked), *common[6:], "--pins-out", str(bad_pins)])
        assert res.exit_code == 2 and "HA005" in res.output
        assert not cfg_blocked.exists()
    # refuse overwrite of existing config without --force, and never overwrite existing --pins-out
    res = runner.invoke(app, common)
    assert res.exit_code == 1 and "HA004" in res.output
    res = runner.invoke(app, [*common, "--pins-out", str(pins), "--force"])
    assert res.exit_code == 1 and "HA003" in res.output
    res = runner.invoke(app, [*common, "--force", "--json"])
    assert res.exit_code == 0, res.output
    live_pins = live_dir / "policy-keys.json"
    live_pins.write_text("learned pins", encoding="utf-8")
    res = runner.invoke(app, [*common[:4], "--out", str(live_pins), *common[6:], "--force"])
    assert res.exit_code == 2 and live_pins.read_text(encoding="utf-8") == "learned pins"
    # verify CLI
    res = runner.invoke(app, ["host-agent", "verify-pins", str(pins), "--json"])
    assert res.exit_code == 0, res.output
    assert json.loads(res.stdout)["ok"] is True
    pins.write_text('{"keys": [{"kid": "x", "purpose": "host-policy", "public_key": "AAAA"}]}', encoding="utf-8")
    res = runner.invoke(app, ["host-agent", "verify-pins", str(pins)])
    assert res.exit_code == 3


def test_cli_resolve_internal_requires_matching_single_host_render(state_env, tmp_path):
    dep = state_env.dep
    dep["paths"]["state_root"] = state_env.state.as_posix()
    deployment = tmp_path / "deployment.toml"
    deployment.write_text(toml_dumps(dep), encoding="utf-8")
    directory = state_env.state / "config"
    out = tmp_path / "agent.json"
    args = [
        "host-agent", "init-config", "--config", str(deployment), "--out", str(out),
        "--secrets-dir", str(state_env.secrets), "--listen-address", "100.64.0.42",
        "--target-id", "dev_work_pc", "--target-name", "work-pc", "--files-root", "/srv/share",
    ]

    def refuse():
        result = runner.invoke(app, [*args, "--resolve-internal"])
        assert result.exit_code == 2 and "admin console" in result.output
        assert not out.exists()

    def render_identity(address, profile="single-host"):
        render = render_all(dep, profile=profile, egress_node_id="11", adopted_overlay_ipv4=address)
        write_render(render, directory)

    refuse()  # bootstrap has no adopted identity
    render_identity("100.64.0.2", profile="egress")
    refuse()
    render_identity("100.65.0.2")  # outside this deployment's overlay
    refuse()
    render_identity("100.64.0.42")  # the target itself
    refuse()

    render_identity("100.64.0.2")
    assert runner.invoke(app, args).exit_code == 0
    legacy = json.loads(out.read_text(encoding="utf-8"))
    assert "internal_address" not in legacy
    out.unlink()
    assert runner.invoke(app, [*args, "--resolve-internal"]).exit_code == 0
    assert json.loads(out.read_text(encoding="utf-8")) == {**legacy, "internal_address": "100.64.0.2"}
    out.unlink()
    deployment.write_text(toml_dumps({**dep, "instance": {"domain": "other.test"}}), encoding="utf-8")
    refuse()
    deployment.write_text(toml_dumps(dep), encoding="utf-8")
    with (directory / "egress" / "egress-ctl.toml").open("a", encoding="utf-8") as file:
        file.write("# edited\n")
    refuse()


def test_cli_init_config_passes_go_check_config(state_env, repo, tmp_path):
    go_bin = shutil.which("go")
    if go_bin is None:
        pytest.skip("Go toolchain not available")
    windows = os.name == "nt"
    binary = tmp_path / ("host-agent.exe" if windows else "host-agent")
    subprocess.run(
        [go_bin, "build", "-o", str(binary), "./cmd/host-agent"],
        cwd=repo / "services" / "host-agent", env={**os.environ, "GOTOOLCHAIN": "local"},
        check=True, timeout=120,
    )
    for address, listen in (("100.64.0.42", "100.64.0.42:22380"), ("fd7a:115c:a1e0::42", "[fd7a:115c:a1e0::42]:22380")):
        cfg = tmp_path / ("v6.json" if ":" in address else "v4.json")
        res = runner.invoke(app, [
            "host-agent", "init-config", "--config", str(state_env.dep_file), "--out", str(cfg),
            "--secrets-dir", str(state_env.secrets), "--platform", "windows" if windows else "linux",
            "--listen-address", address, "--target-id", "dev_work_pc", "--target-name", "work-pc",
            "--files-root", str(tmp_path / "shared"),
        ])
        assert res.exit_code == 0, res.output
        chk = subprocess.run([str(binary), "-config", str(cfg), "-check-config"], check=False, capture_output=True, text=True, timeout=30)
        assert chk.returncode == 0, chk.stdout + chk.stderr
        assert f"listen={listen}" in chk.stdout

def test_doctor_clean_state_and_detections(state_env, repo, tmp_path):
    dep_file = repo / "deploy" / "deployment.example.toml"
    result = run_doctor(config_path=dep_file, state_root=state_env.state, runtime_root=state_env.runtime, backup_key_dir=state_env.backup_key_dir, security=True)
    fails = [c for c in result["checks"] if c["status"] == "fail"]
    assert result["ok"] is True, fails
    assert result["exit_code"] == 0
    assert any(c["code"] == "RUN001" and c["status"] == "ok" for c in result["checks"])
    assert any(c["code"] == "SEC004" and c["status"] == "ok" for c in result["checks"])
    assert any(c["code"] == "TLS001" and c["status"] == "ok" for c in result["checks"])
    # ops.token leaked into auth-secrets fails
    leaked = state_env.auth / "ops.token"
    leaked.write_text("leaked\n", encoding="utf-8")
    bad = run_doctor(config_path=dep_file, state_root=state_env.state, runtime_root=state_env.runtime, backup_key_dir=state_env.backup_key_dir)
    assert bad["ok"] is False and bad["exit_code"] == 3
    assert any(c["code"] == "SEC004" and c["status"] == "fail" for c in bad["checks"])
    leaked.unlink()
    # missing master key is a failure
    master = state_env.secrets / "master.key"
    master_bytes = master.read_bytes()
    master.unlink()
    bad = run_doctor(config_path=dep_file, state_root=state_env.state, runtime_root=state_env.runtime, backup_key_dir=state_env.backup_key_dir)
    assert bad["ok"] is False and any(c["status"] == "fail" for c in bad["checks"])
    master.write_bytes(master_bytes)
    # unreachable ops URL fails NET001
    bad = run_doctor(config_path=dep_file, state_root=state_env.state, runtime_root=state_env.runtime, backup_key_dir=state_env.backup_key_dir, ops_url="http://127.0.0.1:1")
    assert bad["ok"] is False and any(c["code"] == "NET001" and c["status"] == "fail" for c in bad["checks"])
    # missing config is skipped, not failed
    res = run_doctor(config_path=tmp_path / "missing.toml", state_root=tmp_path / "empty-state")
    assert any(c["code"] == "CFG002" and c["status"] == "skip" for c in res["checks"])


@pytest.mark.parametrize(
    ("http_status", "deps", "expected", "detail"),
    [
        (200, {"headscale": "degraded", "headscale_error": "auth_rejected"}, "fail", "credential"),
        (200, {"headscale": "degraded", "headscale_error": "unreachable"}, "warn", "unreachable"),
        (200, {"headscale": "degraded", "headscale_error": "timeout"}, "warn", "timed out"),
        (200, {"headscale": "degraded", "headscale_error": "upstream"}, "warn", "unexpected response"),
        (200, {"headscale": "degraded"}, "warn", "degraded"),
        (200, {"headscale": "degraded", "headscale_error": "private-upstream-detail"}, "warn", "degraded"),
        (200, {}, "warn", "unknown"),
        (200, {"headscale": "ok"}, "ok", "Headscale"),
        (503, {"headscale": "ok"}, "fail", "503"),
    ],
)
def test_doctor_reports_headscale_after_liveness(monkeypatch, tmp_path, http_status, deps, expected, detail):
    paths = []

    def probe(_client, url):
        paths.append(httpx.URL(url).path)
        if paths[-1] == "/healthz":
            return httpx.Response(200)
        return httpx.Response(http_status, json={"status": "ok", "dependencies": deps})

    monkeypatch.setattr(httpx.Client, "get", probe)
    report = run_doctor(ops_url="http://127.0.0.1:8003/", runtime_root=tmp_path / "runtime")
    assert paths == ["/healthz", "/readyz"]
    check = next(c for c in report["checks"] if c["code"] == "NET004")
    assert check["status"] == expected and detail in check["message"]
    assert report["exit_code"] == (3 if expected == "fail" else 0)
    assert "private-upstream-detail" not in json.dumps(report)


def test_doctor_stops_at_unreachable_ops_and_hides_exception(monkeypatch, tmp_path):
    def probe(_client, url):
        assert url.endswith("/healthz")
        raise httpx.ConnectError("private-upstream-detail")

    monkeypatch.setattr(httpx.Client, "get", probe)
    report = run_doctor(ops_url="http://127.0.0.1:8003", runtime_root=tmp_path / "runtime")
    assert report["exit_code"] == 3
    assert "private-upstream-detail" not in json.dumps(report)


def test_cli_doctor_json_and_exit_codes(state_env, repo):
    dep_file = repo / "deploy" / "deployment.example.toml"
    args = ["doctor", "--config", str(dep_file), "--state-root", str(state_env.state), "--runtime-root", str(state_env.runtime), "--backup-key-dir", str(state_env.backup_key_dir), "--security", "--json"]
    res = runner.invoke(app, args)
    assert res.exit_code == 0, res.output
    payload = json.loads(res.stdout)
    assert payload["ok"] is True
    assert payload["not_verified_here"]
    assert any(c["code"] == "RUN003" for c in payload["checks"])
    # inject failure -> exit 3
    (state_env.auth / "ops.token").write_text("leak\n", encoding="utf-8")
    res = runner.invoke(app, args)
    assert res.exit_code == 3
    assert json.loads(res.stdout)["ok"] is False
