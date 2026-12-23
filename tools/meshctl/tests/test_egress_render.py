"""Contract tests at the Python renderer / strict Go loader boundary."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import tomllib
from pathlib import Path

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

def test_firewall_generation_fails_closed(tmp_path, example_dep, monkeypatch):
    from meshctl.render import BLOCKED_NFT

    identity = {"egress_node_id": "17", "adopted_overlay_ipv4": "100.64.0.5"}
    blocked = render_all(example_dep, **identity)
    assert blocked.firewall == {"plan": "blocked", "kernel": "not_checked"}
    assert blocked.files["egress/firewall.nft"] == BLOCKED_NFT
    dummy = tmp_path / "egress-ctl"
    dummy.write_bytes(b"")
    monkeypatch.setattr(subprocess, "run", lambda *args, **kwargs: pytest.fail("should not execute before adoption"))
    assert render_all(example_dep, egress_ctl_bin=dummy).firewall["plan"] == "blocked"
    monkeypatch.setattr(subprocess, "run", lambda *args, **kwargs: subprocess.CompletedProcess([], 0, b"# placeholder"))
    invalid = render_all(example_dep, egress_ctl_bin=dummy, **identity)
    assert invalid.files["egress/firewall.nft"] == BLOCKED_NFT
    assert "EGR115" in {i.code for i in invalid.issues}


@pytest.mark.skipif(not shutil.which("go"), reason="requires Go for the real nft generator")
def test_firewall_plan_uses_agent_output(tmp_path, repo):
    binary = tmp_path / ("egress-ctl.exe" if os.name == "nt" else "egress-ctl")
    subprocess.run(["go", "build", "-o", str(binary), "./cmd/egress-ctl"],
                   cwd=repo / "services/egress-agent", check=True, timeout=180)
    config = tmp_path / "deployment.toml"
    raw = (repo / "deploy/deployment.example.toml").read_text("utf-8")
    config.write_text("\n".join(line for line in raw.splitlines() if not line.startswith("egress_auth_url")), encoding="utf-8")
    runner = CliRunner()
    for profile in ("single-host", "egress"):
        out = tmp_path / profile
        cmd = ["config", "render", "-c", str(config), "-o", str(out), "--profile", profile,
               "--egress-node-id", "17", "--adopted-overlay-ipv4", "100.64.0.5", "--json"]
        generator = ["--egress-ctl-bin", str(binary)]
        extra = []
        if profile == "egress":
            extra = ["--control-overlay-ip", "100.64.0.3", "--control-overlay-ip", "fd7a:115c:a1e0::3",
                     "--dns-resolver", "100.100.100.100:53"]
            assert runner.invoke(app, cmd + generator).exit_code == 2
            assert not out.exists()
        result = runner.invoke(app, cmd + generator + extra)
        assert result.exit_code == 0, result.output
        actual = (out / "egress/firewall.nft").read_bytes()
        direct = subprocess.check_output([str(binary), "--config", str(out / "egress/egress-ctl.toml"),
                                          "--print-firewall-plan", "nft", *extra], timeout=10)
        assert actual == direct
        status = json.loads(result.stdout)["egress_firewall"]
        assert status == {"plan": "rendered", "kernel": "not_checked", "sha256": hashlib.sha256(actual).hexdigest()}
        assert json.loads((out / "render-report.json").read_text("utf-8"))["egress_firewall"] == status
        matrix = json.loads((out / "egress/firewall-matrix.json").read_text("utf-8"))
        assert matrix["firewall"] == status
        if profile == "egress":
            assert "8002" not in json.dumps(matrix)
            assert "100.64.0.3" in json.dumps(matrix)
            assert (out / "egress/ownmesh-firewall@.service.d/split.conf").is_file()
        else:
            assert not (out / "egress/ownmesh-firewall@.service.d").exists()
        # No silent reuse of a previous plan if the current render has no generator.
        result = runner.invoke(app, cmd)
        assert result.exit_code == 0
        assert json.loads(result.stdout)["egress_firewall"]["plan"] == "blocked"
        assert b"OWNMESH_EGRESS_FIREWALL_NOT_READY" in (out / "egress/firewall.nft").read_bytes()


def test_render_split_firewall_dropin_format_and_escaping():
    from meshctl.render import render_split_firewall_dropin

    rendered = render_split_firewall_dropin(
        egress_ctl_bin="/usr/local/libexec/ownmesh/egress-ctl",
        ctl_config="/srv/ownmesh/config/egress/egress-ctl.toml",
        proxy_config="/srv/ownmesh/config/egress/egress-proxy.toml",
        dns_resolvers=("1.1.1.1:53", "9.9.9.9:53"),
        control_ips=("100.64.0.2", "fd7a:115c:a1e0::2"),
    )
    assert rendered == (
        "[Service]\n"
        "ExecStart=\n"
        "ExecStart=/usr/local/libexec/ownmesh/egress-ctl"
        " --config /srv/ownmesh/config/egress/egress-ctl.toml"
        " --attest-firewall /srv/ownmesh/config/egress/egress-proxy.toml"
        " --dns-resolver 1.1.1.1:53"
        " --dns-resolver 9.9.9.9:53"
        " --control-overlay-ip 100.64.0.2"
        " --control-overlay-ip fd7a:115c:a1e0::2\n"
    )
    escaped = render_split_firewall_dropin(
        egress_ctl_bin=r'/opt/a\b"c%i$VAR/egress-ctl',
        ctl_config="/srv/ownmesh's/config/egress/egress-ctl.toml",
        proxy_config="/srv/ownmesh;test/config/egress/egress-proxy.toml",
        dns_resolvers=("[fd7a:115c:a1e0::53]:53",),
        control_ips=("100.64.0.2",),
    )
    assert r'"/opt/a\\b\"c%%i$$VAR/egress-ctl"' in escaped
    assert '"/srv/ownmesh\'s/config/egress/egress-ctl.toml"' in escaped
    assert '"/srv/ownmesh;test/config/egress/egress-proxy.toml"' in escaped
    assert "--dns-resolver [fd7a:115c:a1e0::53]:53" in escaped


@pytest.mark.parametrize("kwargs", [
    {"egress_ctl_bin": "/opt/has space/egress-ctl"},
    {"egress_ctl_bin": "/opt/bad\nline/egress-ctl"},
    {"egress_ctl_bin": "/opt/bad\rline/egress-ctl"},
    {"egress_ctl_bin": "/opt/bad\ttab/egress-ctl"},
    {"egress_ctl_bin": "/opt/bad\x00nul/egress-ctl"},
    {"egress_ctl_bin": "/opt/bad\x1besc/egress-ctl"},
    {"egress_ctl_bin": "relative/egress-ctl"},
    {"egress_ctl_bin": ""},
    {"ctl_config": "/srv/ownmesh /egress-ctl.toml"},
    {"proxy_config": "/srv/ownmesh\neg/egress-proxy.toml"},
    {"dns_resolvers": ()},
    {"dns_resolvers": ("1.1.1.1:53\nExecStart=/bin/sh",)},
    {"dns_resolvers": ("1.1.1.1:53 --evil",)},
    {"control_ips": ()},
    {"control_ips": ("100.64.0.2;id",)},
    {"control_ips": ("fd7a:115c:a1e0::0002",)},
    {"control_ips": ("fe80::1%eth0",)},
])
def test_render_split_firewall_dropin_rejects_unsafe_inputs(kwargs):
    from meshctl.render import render_split_firewall_dropin

    base = {
        "egress_ctl_bin": "/usr/local/libexec/ownmesh/egress-ctl",
        "ctl_config": "/srv/ownmesh/config/egress/egress-ctl.toml",
        "proxy_config": "/srv/ownmesh/config/egress/egress-proxy.toml",
        "dns_resolvers": ("1.1.1.1:53",),
        "control_ips": ("100.64.0.2",),
    }
    base.update(kwargs)
    with pytest.raises(ValueError):
        render_split_firewall_dropin(**base)


def test_split_firewall_dropin_emitted_only_for_adopted_split_egress(tmp_path, dep_copy, monkeypatch):
    import stat
    import tempfile
    from pathlib import Path

    from meshctl import render as render_mod

    dep_copy["control"].pop("egress_auth_url")
    fake_nft = b"#!/usr/sbin/nft -f\n# OwnMesh egress per-UID OUTPUT policy,\ntable inet ownmesh_egress {\n}\n"
    identity = {"egress_node_id": "17", "adopted_overlay_ipv4": "100.64.0.5"}
    resolvers = ("1.1.1.1:53", "8.8.8.8:53")
    control_ips = ("100.64.0.2", "fd7a:115c:a1e0::2")

    monkeypatch.setattr(
        subprocess, "run", lambda *a, **kw: subprocess.CompletedProcess([], 0, fake_nft)
    )

    with tempfile.TemporaryDirectory(prefix="ownmesh-dropin-bin-") as bin_dir:
        binary = Path(bin_dir) / "egress-ctl"
        binary.write_bytes(b"fake")

        # Split egress adopted + rendered -> emitted and written strictly under out_dir.
        split = render_all(
            dep_copy, profile="egress", egress_ctl_bin=binary,
            dns_resolvers=resolvers, control_ips=control_ips, **identity,
        )
        assert not [i for i in split.issues if i.severity == "error"]
        assert render_mod.SPLIT_FIREWALL_DROPIN_REL in split.files
        split_out = tmp_path / "split"
        written = write_render(split, split_out)
        dropin_path = split_out / render_mod.SPLIT_FIREWALL_DROPIN_REL
        assert dropin_path in written
        assert dropin_path.is_file()
        dropin_text = dropin_path.read_text(encoding="utf-8")
        assert dropin_text == render_mod.render_split_firewall_dropin(
            egress_ctl_bin=binary,
            ctl_config="/srv/ownmesh/config/egress/egress-ctl.toml",
            proxy_config="/srv/ownmesh/config/egress/egress-proxy.toml",
            dns_resolvers=resolvers,
            control_ips=control_ips,
        )
        lock_doc = json.loads((split_out / "deployment.lock.json").read_text(encoding="utf-8"))
        assert lock_doc["files"][render_mod.SPLIT_FIREWALL_DROPIN_REL] == hashlib.sha256(
            dropin_text.encode("utf-8")
        ).hexdigest()
        assert not any("/etc/systemd/system" in str(p).replace("\\", "/") for p in written)
        if os.name != "nt":
            assert stat.S_IMODE(dropin_path.lstat().st_mode) == 0o644
            assert stat.S_IMODE(dropin_path.parent.lstat().st_mode) == 0o755

        # Unsafe state_root containing whitespace fails closed with EGR115.
        bad_dep = json.loads(json.dumps(dep_copy))
        bad_dep["paths"]["state_root"] = "/srv/own mesh"
        bad_split = render_all(
            bad_dep, profile="egress", egress_ctl_bin=binary,
            dns_resolvers=resolvers, control_ips=control_ips, **identity,
        )
        assert "EGR115" in {i.code for i in bad_split.issues}
        assert render_mod.SPLIT_FIREWALL_DROPIN_REL not in bad_split.files

        # Pre-adopt split egress -> NOT emitted and no empty drop-in dir created.
        preadopt = render_all(
            dep_copy, profile="egress", egress_ctl_bin=binary,
            dns_resolvers=resolvers, control_ips=control_ips,
        )
        assert render_mod.SPLIT_FIREWALL_DROPIN_REL not in preadopt.files
        preadopt_out = tmp_path / "preadopt"
        write_render(preadopt, preadopt_out)
        assert not (preadopt_out / render_mod.SPLIT_FIREWALL_DROPIN_DIR).exists()

        # Control-only -> NOT emitted.
        control_only = render_all(
            dep_copy, profile="control", egress_ctl_bin=binary,
            dns_resolvers=resolvers, control_ips=control_ips, **identity,
        )
        assert render_mod.SPLIT_FIREWALL_DROPIN_REL not in control_only.files

        # Single-host adopted + rendered -> NOT emitted.
        single_dep = json.loads(json.dumps(dep_copy))
        single_dep["control"]["egress_auth_url"] = "http://127.0.0.1:8002/internal/v1/egress/auth"
        single = render_all(single_dep, profile="single-host", egress_ctl_bin=binary, **identity)
        assert single.firewall["plan"] == "rendered"
        assert render_mod.SPLIT_FIREWALL_DROPIN_REL not in single.files
        single_out = tmp_path / "single"
        write_render(single, single_out)
        assert not (single_out / render_mod.SPLIT_FIREWALL_DROPIN_DIR).exists()

    # No source reference to writing /etc/systemd/system in render.py or egress_join.py.
    for mod_name in ("render.py", "egress_join.py"):
        src = (Path(__file__).resolve().parents[1] / "meshctl" / mod_name).read_text(encoding="utf-8")
        assert "/etc/systemd/system" not in src
