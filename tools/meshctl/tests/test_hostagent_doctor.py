"""Host-agent pin helpers and doctor tests."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest
from typer.testing import CliRunner

from conftest import ADMIN_PASSWORD
from meshctl.cli import app
from meshctl.doctor import run_doctor
from meshctl.hostagent import build_initial_pins, host_agent_config, verify_policy_keys, write_policy_keys
from meshctl.keys import load_manifest, rotate_key
from meshctl.util import b64u_encode, json_dumps_pretty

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
    out = tmp_path / "host-agent" / "policy-keys.json"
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


def test_host_agent_config_shape(example_dep):
    cfg = host_agent_config(example_dep, platform="linux")
    assert cfg["listen"]["port"] == 22380 and cfg["listen"]["public"] is False
    assert cfg["policy_url"] == "https://internal.example.test/internal/v1/host-policy"
    assert cfg["pin_state_path"] == "/var/lib/ownmesh/host-agent/policy-keys.json"
    assert set(cfg["ssh"]["subsystems"]) == {"sftp", "ownmesh-transfer", "ownmesh-rfb"}
    for denied in ("direct-tcpip", "shell", "arbitrary-exec", "agent-forwarding", "remote-forwarding"):
        assert denied in cfg["ssh"]["denied"]
    assert cfg["raw_vnc"]["bind"] == "127.0.0.1:5900"
    win = host_agent_config(example_dep, platform="windows")
    assert win["pin_state_path"] == r"%ProgramData%\OwnMesh\host-agent\policy-keys.json"
    with pytest.raises(Exception) as exc:
        host_agent_config(example_dep, platform="solaris")
    assert getattr(exc.value, "code", "") == "HA001"


def test_cli_host_agent_init_and_verify(state_env, repo, tmp_path):
    dep_file = repo / "deploy" / "deployment.example.toml"
    cfg = tmp_path / "agent" / "config.json"
    pins = tmp_path / "agent" / "policy-keys.json"
    res = runner.invoke(app, ["host-agent", "init-config", "--config", str(dep_file), "--out", str(cfg), "--pins-out", str(pins), "--secrets-dir", str(state_env.secrets), "--platform", "linux", "--json"])
    assert res.exit_code == 0, res.output
    payload = json.loads(res.stdout)
    assert payload["config"] == cfg.as_posix() and payload["pins"] == pins.as_posix()
    assert len(payload["initial_pins"]) == 2
    # no private material written
    pins_text = pins.read_text(encoding="utf-8")
    assert "seed" not in pins_text and "private" not in pins_text
    for kf in (state_env.secrets / "signing").glob("*.key"):
        assert kf.read_bytes().hex() not in pins_text
    # second run without --force refuses to overwrite existing files
    res = runner.invoke(app, ["host-agent", "init-config", "--config", str(dep_file), "--out", str(cfg), "--pins-out", str(pins), "--secrets-dir", str(state_env.secrets)])
    assert res.exit_code == 1 and "HA004" in res.output
    # --force overwrites explicitly (never recommended for persisted pins)
    res = runner.invoke(app, ["host-agent", "init-config", "--config", str(dep_file), "--out", str(cfg), "--pins-out", str(pins), "--secrets-dir", str(state_env.secrets), "--force"])
    assert res.exit_code == 0, res.output
    # config-only overwrite with --force is allowed (pins_out omitted)
    res = runner.invoke(app, ["host-agent", "init-config", "--config", str(dep_file), "--out", str(cfg), "--force", "--json"])
    assert res.exit_code == 0, res.output
    # verify CLI
    res = runner.invoke(app, ["host-agent", "verify-pins", str(pins), "--json"])
    assert res.exit_code == 0, res.output
    assert json.loads(res.stdout)["ok"] is True
    pins.write_text('{"keys": [{"kid": "x", "purpose": "host-policy", "public_key": "AAAA"}]}', encoding="utf-8")
    res = runner.invoke(app, ["host-agent", "verify-pins", str(pins)])
    assert res.exit_code == 3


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
