"""CLI surface tests: config init, help/version, exit codes, explicit placeholders, module entry point."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest
from typer.testing import CliRunner

from meshctl.cli import app

runner = CliRunner()


def test_version_and_help():
    res = runner.invoke(app, ["--version"])
    assert res.exit_code == 0 and res.stdout.strip() == "meshctl 1.0.0"
    res = runner.invoke(app, ["--help"])
    assert res.exit_code == 0
    for word in ("config", "bootstrap", "keys", "backup", "restore", "host-agent", "egress", "doctor"):
        assert word in res.stdout
    for group in ("config", "keys", "backup", "restore", "host-agent", "egress", "device", "target"):
        res = runner.invoke(app, [group, "--help"])
        assert res.exit_code == 0, f"{group} --help failed: {res.output}"
    for sub in (["config", "init"], ["config", "validate"], ["config", "render"], ["keys", "status"], ["keys", "rotate"], ["backup", "create"], ["backup", "verify"], ["backup", "restore"], ["bootstrap"]):
        res = runner.invoke(app, [*sub, "--help"])
        assert res.exit_code == 0, f"{sub} --help failed: {res.output}"
    res = runner.invoke(app, ["definitely-not-a-command"])
    assert res.exit_code == 2


def test_config_init_writes_example_and_refuses_overwrite(tmp_path, repo):
    out = tmp_path / "deployment.example.toml"
    res = runner.invoke(app, ["config", "init", "--out", str(out)])
    assert res.exit_code == 0, res.output
    assert out.read_bytes() == (repo / "deploy" / "deployment.example.toml").read_bytes()
    # refuses overwrite
    out.write_text("# hand edit\n", encoding="utf-8")
    res = runner.invoke(app, ["config", "init", "--out", str(out)])
    assert res.exit_code == 2
    assert out.read_text(encoding="utf-8") == "# hand edit\n"
    # --force overwrites
    res = runner.invoke(app, ["config", "init", "--out", str(out), "--force"])
    assert res.exit_code == 0, res.output
    assert out.read_bytes() == (repo / "deploy" / "deployment.example.toml").read_bytes()
    # existing directory target -> <dir>/deployment.toml
    d = tmp_path / "cfgdir"
    d.mkdir()
    res = runner.invoke(app, ["config", "init", "--out", str(d)])
    assert res.exit_code == 0, res.output
    assert (d / "deployment.toml").is_file()


def test_placeholders_fail_clearly_with_exit_4():
    cases = [
        (["device", "list"], "API001"),
        (["device", "add", "laptop"], "API001"),
        (["device", "revoke", "laptop"], "API001"),
        (["target", "list"], "API001"),
        (["target", "enroll"], "API001"),
        (["egress", "join"], "EGR001"),
        (["egress", "register"], "EGR002"),
        (["egress", "status"], "EGR003"),
    ]
    for args, code in cases:
        res = runner.invoke(app, args)
        assert res.exit_code == 4, (args, res.output)
        assert code in res.output and "not implemented" in res.output.lower() or "performed only by egress-ctl" in res.output or "requires" in res.output, (args, res.output)


def test_restore_requires_explicit_mode(tmp_path):
    res = runner.invoke(app, ["restore"])
    assert res.exit_code == 2
    res = runner.invoke(app, ["restore", "--quarantine", "--target-dir", str(tmp_path / "x"), "--file", str(tmp_path / "a.enc")])
    assert res.exit_code == 2
    res = runner.invoke(app, ["restore", "--file", str(tmp_path / "a.enc")])
    assert res.exit_code == 2


def test_python_meshctl_module_entrypoint(repo):
    env = dict(os.environ)
    env["PYTHONPATH"] = str(repo / "tools" / "meshctl")
    proc = subprocess.run([sys.executable, "-m", "meshctl", "--version"], capture_output=True, text=True, env=env, timeout=60)
    assert proc.returncode == 0, proc.stderr
    assert "meshctl 1.0.0" in proc.stdout
    proc = subprocess.run([sys.executable, "-m", "meshctl", "config", "validate", "--strict", "--no-compose", "--config", str(repo / "deploy" / "deployment.example.toml")], capture_output=True, text=True, env=env, timeout=120)
    assert proc.returncode == 0, proc.stderr
    assert "is valid" in proc.stdout
