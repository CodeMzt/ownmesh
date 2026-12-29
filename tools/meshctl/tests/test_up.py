"""Run the real single-host lifecycle against the existing Docker and Headscale replay."""
from __future__ import annotations

import json
from types import SimpleNamespace

import pytest
from conftest import ADMIN_PASSWORD
from test_first_boot import API_KEY, FakeDocker, FakeHeadscale, _run, tree_snapshot
from test_secret_set_acme_dns import SECRET_VALUE, VALID, _stdin
from typer.testing import CliRunner

from meshctl import secret_set, up
from meshctl.cli import app

BASE = ["up", "--domain", "team.example.org", "--email", "ops@example.org", "--json"]


@pytest.fixture
def install(tmp_path, monkeypatch, repo):
    state = tmp_path / "state"
    monkeypatch.setattr(up, "STATE", state)
    monkeypatch.setattr(up, "TMPFILES", tmp_path / "ownmesh.conf")
    monkeypatch.setattr(up, "sys", SimpleNamespace(platform="linux"))
    if not up.is_root():
        # The replay does not change service UIDs on a non-root developer machine.
        monkeypatch.setattr(secret_set, "_enforce_permissions", lambda: False)
    monkeypatch.setattr(up, "is_root", lambda: True)
    monkeypatch.setattr(up, "_check_host_prerequisites", lambda: None)
    monkeypatch.setattr(up, "_host_groups", lambda: (23001, 23002))
    monkeypatch.delenv("MESHCTL_ADMIN_PASSWORD", raising=False)
    monkeypatch.delenv("DOCKER_CONTEXT", raising=False)
    monkeypatch.delenv("DOCKER_HOST", raising=False)
    calls = []

    def docker(*args, **kwargs):
        calls.append(args)
        if args[0] == "context":
            return "default"
        if args[:2] == ("image", "inspect") and "caddy" in args[-1]:
            return None
        return "ok"

    def bootstrap(**kwargs):
        return original(backup_key_dir=tmp_path / "backup-key", runtime_root=tmp_path / "runtime", **kwargs)

    original = up.bootstrap
    monkeypatch.setattr(up, "bootstrap", bootstrap)
    monkeypatch.setattr(up, "_docker", docker)
    server = FakeHeadscale(valid_keys={API_KEY})
    server.add_node_on_overlay = True
    runner = FakeDocker(server)
    env = SimpleNamespace(state=state, dep_file=state / "config/deployment.toml")
    monkeypatch.setattr(up, "first_boot", lambda **kw: _run(env, runner=runner, headscale=server, **kw))
    lock = tmp_path / "images.lock.toml"
    source = (repo / "deploy/images.lock.example.toml").read_text(encoding="utf-8")
    lock.write_text(source.replace("synthetic-example-unresolved", "release-unsigned").replace(
        "resolved = false", "resolved = true"), encoding="utf-8")
    dns = tmp_path / "dns.env"
    dns.write_text(_stdin(VALID), encoding="ascii")
    args = [*BASE, "--image-lock", str(lock), "--dns-file", str(dns), "--apply", "--admin-password-stdin"]
    return state, calls, args


def test_up_plan_and_preflight_rejection_are_read_only(install):
    state, calls, args = install
    cli = CliRunner()
    plan = cli.invoke(app, BASE)
    assert plan.exit_code == 0, plan.output
    assert json.loads(plan.output)["admin"] == "https://admin.team.example.org"
    for argv, reason in [([*BASE, "--apply"], "resolved"), (args, "--allow-unsigned"),
                         ([*args, "--allow-unsigned"], "at least")]:
        result = cli.invoke(app, argv, input="short\n")
        assert result.exit_code == 2 and reason in result.output, result.output
    assert not state.exists() and not calls and not up.TMPFILES.exists()


def test_up_boots_resumes_and_refuses_changed_state(install):
    state, calls, args = install
    cli = CliRunner()
    argv = [*args, "--allow-unsigned"]
    result = cli.invoke(app, argv, input=ADMIN_PASSWORD + "\n", catch_exceptions=False)
    assert result.exit_code == 0, result.output
    assert not json.loads(result.output)["resumed"]
    assert json.loads(result.output)["address"] == "100.64.0.3"
    assert ADMIN_PASSWORD not in result.output and SECRET_VALUE not in result.output
    pulls = [op for op in calls if op[0] == "pull"]
    assert len(pulls) == 1 and "caddy@sha256:" in pulls[0][1]
    assert "23002" in up.TMPFILES.read_text(encoding="utf-8")
    # The replay performs the real render but does not run the two DB containers.
    for rel in ("control-data/control.db", "headscale-data/state.sqlite"):
        (state / "volumes" / rel).write_bytes(b"database fixture")
    saved = tree_snapshot(state / "secrets")
    result = cli.invoke(app, argv, catch_exceptions=False)
    assert result.exit_code == 0, result.output
    assert json.loads(result.output)["resumed"]
    assert tree_snapshot(state / "secrets") == saved
    before = tree_snapshot(state)
    calls.clear()
    result = cli.invoke(app, [s.replace("team.example.org", "other.example.org") for s in argv])
    assert result.exit_code == 2 and "differs" in result.output
    assert not calls and tree_snapshot(state) == before

    for rel, content in (("volumes/control-data/control.db", b""),
                         ("volumes/headscale-data/state.sqlite", b""),
                         ("config/caddy/caddy.json", b"{}")):
        file = state / rel
        original = file.read_bytes()
        file.write_bytes(content)
        result = cli.invoke(app, argv, catch_exceptions=False)
        assert result.exit_code == 2 and rel in result.output
        assert not calls and file.read_bytes() == content
        file.write_bytes(original)
