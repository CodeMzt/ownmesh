"""Contract tests at the Python renderer / strict Go loader boundary."""

from __future__ import annotations

import os
import shutil
import subprocess
import tomllib

import pytest
from typer.testing import CliRunner

from meshctl.cli import app
from meshctl.render import render_all, write_render


def test_render_cli_adoption_and_regeneration(tmp_path, repo):
    cmd = ["config", "render", "-c", str(repo / "deploy/deployment.example.toml"), "-o", str(tmp_path)]
    runner = CliRunner()
    result = runner.invoke(app, cmd + [
        "--egress-node-id", "17", "--adopted-overlay-ipv4", "100.64.0.5",
        "--adopted-overlay-ipv6", "fd7a:115c:a1e0::5", "--egress-gid", "31234",
    ])
    assert result.exit_code == 0, result.output
    proxy = tmp_path / "egress/egress-proxy.toml"
    ctl = tmp_path / "egress/egress-ctl.toml"
    before = proxy.read_bytes(), ctl.read_bytes()
    assert runner.invoke(app, cmd).exit_code == 0
    assert (proxy.read_bytes(), ctl.read_bytes()) == before
    assert tomllib.loads(proxy.read_text("utf-8"))["listeners"]["overlay_ip"] == "100.64.0.5"
    parsed = tomllib.loads(ctl.read_text("utf-8"))
    assert parsed["egress"]["node_id"] == "17"
    assert parsed["egress"]["overlay_ipv6"] == "fd7a:115c:a1e0::5"
    assert parsed["identity"]["egress_gid"] == 31234
    # Never overwrite a previously valid configuration with a partial identity.
    assert runner.invoke(app, cmd + ["--egress-node-id", "18"]).exit_code == 2
    assert (proxy.read_bytes(), ctl.read_bytes()) == before
    ctl.write_text(ctl.read_text("utf-8").replace("100.64.0.5", "100.64.0.6"), encoding="utf-8")
    assert runner.invoke(app, cmd).exit_code == 0
    assert "${OWNMESH_ADOPTED_OVERLAY_ADDRESS}" in ctl.read_text("utf-8")


@pytest.mark.parametrize(("node_id", "v4", "v6"), [
    (None, "100.64.0.5", None), ("17", None, None), ("17", "0.0.0.0", None),
    ("17", "100.65.1.2", None), ("17", "100.64.0.5", "fd00::5"),
    ("17", "100.64.0.5", "fd7a:115c:a1e0::5%eth0"), ("bad/id", "100.64.0.5", None),
    ("0", "100.64.0.5", None), ("001", "100.64.0.5", None), (str(2**64), "100.64.0.5", None),
    ("17", "100.64.0.5", "fd7a:115c:a1e0::0005"),
])
def test_invalid_adoption_rejected(example_dep, node_id, v4, v6):
    rendered = render_all(example_dep, egress_node_id=node_id, adopted_overlay_ipv4=v4, adopted_overlay_ipv6=v6)
    assert "EGR103" in {i.code for i in rendered.issues}


def test_runtime_limits(dep_copy):
    dep_copy["ports"]["socks_udp_range"] = "21100-22500"
    dep_copy["traffic"]["collector_stale_after"] = "301s"
    dep_copy["egress"]["tls_mode"] = "acme"
    assert {"EGR102", "EGR104", "EGR112"} <= {i.code for i in render_all(dep_copy).issues}


@pytest.mark.skipif(not shutil.which("go"), reason="requires Go for real egress config loaders")
def test_go_loads_rendered_configs(dep_copy, tmp_path, repo):
    # Exercise the real loaders on disk without starting network listeners or reading credentials.
    write_render(render_all(dep_copy), tmp_path / "pending")
    dep_copy["control"].pop("egress_auth_url")
    dep_copy["ports"].update(hy2_udp=1443, socks_tcp=22080, socks_udp_range="22100-22199", egress_metrics=19100)
    dep_copy["traffic"].update(sample_seconds=3, collector_stale_after="12s")
    dep_copy["profiles"]["refresh_interval"] = "2h"
    for profile in ("single-host", "egress"):
        rendered = render_all(
            dep_copy, profile=profile, egress_gid=31234, egress_node_id="17",
            adopted_overlay_ipv4="100.64.0.5", adopted_overlay_ipv6="fd7a:115c:a1e0::5" if profile == "egress" else None,
        )
        assert rendered.issues == []
        assert "EGR111" not in {w.code for w in rendered.warnings}
        write_render(rendered, tmp_path / profile)
    test = subprocess.run(
        ["go", "test", "./internal/config", "-run", "^TestMeshctlRenderedConfigs$", "-count=1", "-v"],
        cwd=repo / "services/egress-agent", env={**os.environ, "OWNMESH_RENDER_TEST_ROOT": str(tmp_path)},
        capture_output=True, text=True, timeout=120,
    )
    assert test.returncode == 0, test.stdout + test.stderr
    assert "--- PASS: TestMeshctlRenderedConfigs " in test.stdout
