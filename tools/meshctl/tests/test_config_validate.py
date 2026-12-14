"""deployment.toml validation: schema, unknown/removed keys, semantic and prefix rules, CLI contract."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from meshctl.cli import app
from meshctl.config import validate_control_data, validate_deployment_data
from meshctl.render import strict_validate_with_render

runner = CliRunner()


def codes(issues):
    return {i.code for i in issues if i.severity == "error"}


def paths(issues, code=None):
    return {i.path for i in issues if i.severity == "error" and (code is None or i.code == code)}


def test_example_is_valid_strict(example_dep, repo):
    assert validate_deployment_data(example_dep, strict=True) == []
    issues = strict_validate_with_render(example_dep, run_compose=False)
    errors = [i for i in issues if i.severity == "error"]
    assert errors == []
    warnings = {i.code for i in issues if i.severity == "warning"}
    assert "CFG092" in warnings  # synthetic image lock is honestly flagged
    assert "CFG091" in warnings  # skeleton GIDs flagged


def test_unknown_key_rejected(example_dep):
    dep = copy.deepcopy(example_dep)
    dep["overlay"]["mystery_key"] = "x"
    issues = validate_deployment_data(dep, strict=True)
    assert "CFG001" in codes(issues)
    assert "overlay.mystery_key" in paths(issues, "CFG001")
    dep2 = copy.deepcopy(example_dep)
    dep2["features"]["bogus"] = True
    assert "features.bogus" in paths(validate_deployment_data(dep2), "CFG001")


@pytest.mark.parametrize(
    "table,key",
    [
        ("overlay", "control_address"),
        ("overlay", "egress_address"),
        ("overlay", "address_index_min"),
    ],
)
def test_removed_overlay_keys_rejected(example_dep, table, key):
    dep = copy.deepcopy(example_dep)
    dep[table][key] = "100.64.0.10"
    issues = validate_deployment_data(dep, strict=True)
    assert "CFG040" in codes(issues)
    assert any(i.code == "CFG040" and i.path == f"{table}.{key}" for i in issues)
    hint = [i for i in issues if i.code == "CFG040"][0].hint
    assert "Headscale" in hint or "delete" in hint


def test_removed_server_listener_table_rejected(example_dep):
    dep = copy.deepcopy(example_dep)
    dep["server"] = {"bind": "0.0.0.0", "port": 8000}
    issues = validate_deployment_data(dep, strict=True)
    assert "CFG040" in codes(issues)
    assert any(i.path == "server.bind" for i in issues if i.code == "CFG040")


def test_secret_value_rejected(example_dep):
    dep = copy.deepcopy(example_dep)
    dep["instance"]["acme_email"] = "ops@example.test"  # valid baseline
    dep["control"]["internal_url"] = "https://internal.example.test?token=abc"  # schema + secret scan
    issues = validate_deployment_data(dep, strict=True)
    assert any(i.code in ("CFG001", "CFG050", "CFG034") for i in issues if i.severity == "error")


def test_secret_pem_rejected(example_dep):
    dep = copy.deepcopy(example_dep)
    # build the PEM marker dynamically so repository secret-marker scanners do not flag this test
    marker = "-----BEGIN " + "PRIVATE KEY-----"
    dep["profiles"]["template_dir"] = "/etc/ownmesh/" + marker
    issues = validate_deployment_data(dep, strict=True)
    assert any(i.code in ("CFG050", "CFG023", "CFG001") for i in issues if i.severity == "error")


@pytest.mark.parametrize(
    "cidr,ok",
    [
        ("100.64.0.0/16", True),
        ("100.127.0.0/24", True),
        ("100.64.128.0/17", True),
        ("100.64.1.0/24", True),
        ("100.64.1.1/24", False),  # host bits / not network aligned
        ("100.64.1.0/23", False),  # not network aligned
        ("100.63.0.0/16", False),  # outside 100.64.0.0/10
        ("100.128.0.0/16", False),
        ("100.64.0.0/15", False),  # larger than /16
        ("100.64.0.0/25", False),  # smaller than /24 (schema pattern)
        ("10.0.0.0/16", False),
    ],
)
def test_overlay_ipv4_constraints(example_dep, cidr, ok):
    dep = copy.deepcopy(example_dep)
    dep["overlay"]["ipv4_cidr"] = cidr
    issues = validate_deployment_data(dep)
    if ok:
        assert not any(i.severity == "error" for i in issues), [i.format_text() for i in issues]
    else:
        assert any(i.code in ("CFG014", "CFG001") for i in issues if i.severity == "error")


@pytest.mark.parametrize(
    "cidr,ok",
    [
        ("fd7a:115c:a1e0::/48", True),
        ("fd7a:115c:a1e0:100::/56", True),
        ("fd7a:115c:a1e0:0:0:0:0:100/120", False),
        ("fd00:64::/48", False),  # arbitrary ULA rejected
        ("fd7a:115c:a1e0::/47", False),
        ("fd7a:115c:a1e0::/65", False),
        ("fd7a:115c:a1e0:100::/56", True),
        ("fd7a:115c:a1e0::100/56", False),  # not network aligned
        ("fd7a:115c:a1e0::/48", True),
    ],
)
def test_overlay_ipv6_constraints(example_dep, cidr, ok):
    dep = copy.deepcopy(example_dep)
    dep["overlay"]["ipv6_cidr"] = cidr
    issues = validate_deployment_data(dep)
    if ok:
        assert not any(i.severity == "error" for i in issues), [i.format_text() for i in issues]
    else:
        assert any(i.code in ("CFG015", "CFG001") for i in issues if i.severity == "error")


def test_ipv4_ipv6_alignment_helpers():
    from meshctl.config import validate_ipv4_cidr, validate_ipv6_cidr

    for bad in ("100.64.1.0/23", "100.64.0.1/16", "100.64.0.0/15", "100.63.0.0/16"):
        with pytest.raises(ValueError):
            validate_ipv4_cidr(bad)
    assert str(validate_ipv4_cidr("100.64.1.0/24")) == "100.64.1.0/24"
    for bad in ("fd7a:115c:a1e0::/47", "fd7a:115c:a1e0::1/64", "fd00:64::/48", "fd7a:115c:a1e0::/65"):
        with pytest.raises(ValueError):
            validate_ipv6_cidr(bad)
    assert str(validate_ipv6_cidr("fd7a:115c:a1e0:ab00::/56")) == "fd7a:115c:a1e0:ab00::/56"


def test_fd00_64_rejected_specifically(example_dep):
    dep = copy.deepcopy(example_dep)
    dep["overlay"]["ipv6_cidr"] = "fd00:64::/48"
    issues = validate_deployment_data(dep)
    assert any(i.code == "CFG015" and i.path == "overlay.ipv6_cidr" for i in issues)


def test_hosts_must_be_strict_subdomains_and_distinct(example_dep):
    dep = copy.deepcopy(example_dep)
    dep["instance"]["admin_host"] = "admin.other.test"
    issues = validate_deployment_data(dep)
    assert "CFG010" in codes(issues) and "instance.admin_host" in paths(issues)

    dep = copy.deepcopy(example_dep)
    dep["instance"]["portal_host"] = dep["instance"]["admin_host"]
    issues = validate_deployment_data(dep)
    assert "CFG011" in codes(issues)

    dep = copy.deepcopy(example_dep)
    dep["instance"]["portal_host"] = "mesh.example.test:443"
    assert "CFG010" in codes(validate_deployment_data(dep))


def test_magic_dns_suffix_rules(example_dep):
    dep = copy.deepcopy(example_dep)
    dep["overlay"]["magic_dns_suffix"] = "mesh.example.test"
    issues = validate_deployment_data(dep)
    assert "CFG012" in codes(issues)
    dep["overlay"]["magic_dns_suffix"] = "mesh.internal"
    assert not any(i.code == "CFG012" for i in validate_deployment_data(dep))


def test_traffic_profile_and_retention_rules(example_dep):
    dep = copy.deepcopy(example_dep)
    dep["traffic"]["collector_stale_after"] = "5s"  # < 3 x 2s
    assert "CFG020" in codes(validate_deployment_data(dep))

    dep = copy.deepcopy(example_dep)
    dep["traffic"]["retention"] = {"raw": "2h", "minute": "1h", "hour": "31d"}
    assert "CFG021" in codes(validate_deployment_data(dep))

    dep = copy.deepcopy(example_dep)
    dep["traffic"]["quota_cycle_day"] = 29
    assert any(i.code in ("CFG020", "CFG001") for i in validate_deployment_data(dep))

    for bad in ("10m", "25h", "0s"):
        dep = copy.deepcopy(example_dep)
        dep["profiles"]["refresh_interval"] = bad
        assert any(i.code in ("CFG022", "CFG001") for i in validate_deployment_data(dep))
    for good in ("15m", "24h", "1h"):
        dep = copy.deepcopy(example_dep)
        dep["profiles"]["refresh_interval"] = good
        assert not any(i.code in ("CFG022", "CFG001") for i in validate_deployment_data(dep))


def test_ports_conflict_and_range_rules(example_dep):
    dep = copy.deepcopy(example_dep)
    dep["ports"]["https"] = dep["ports"]["http"]
    assert "CFG016" in codes(validate_deployment_data(dep))

    dep = copy.deepcopy(example_dep)
    dep["ports"]["socks_udp_range"] = "21200-21100"
    assert "CFG016" in codes(validate_deployment_data(dep))

    dep = copy.deepcopy(example_dep)
    dep["ports"]["socks_udp_range"] = "443-500"
    assert "CFG016" in codes(validate_deployment_data(dep))

    # TCP 443 and UDP 443 may share the numeric port (Caddy TCP + HY2 UDP), and TCP/UDP conflicts are separate.
    assert not any(i.code == "CFG016" for i in validate_deployment_data(example_dep))


def test_egress_allow_private_targets_true_rejected(example_dep):
    dep = copy.deepcopy(example_dep)
    dep["egress"]["allow_private_targets"] = True
    issues = validate_deployment_data(dep, strict=True)
    assert "CFG031" in codes(issues)
    assert any(i.path == "egress.allow_private_targets" for i in issues)


def test_paths_rules(example_dep):
    for bad in ("relative/path", "/srv/../etc", "//host/share", "/"):
        dep = copy.deepcopy(example_dep)
        dep["paths"]["state_root"] = bad
        assert any(i.severity == "error" for i in validate_deployment_data(dep)), bad
    dep = copy.deepcopy(example_dep)
    dep["paths"]["backup_dir"] = "/srv/ownmesh/secrets/backups"
    assert "CFG024" in codes(validate_deployment_data(dep))
    dep = copy.deepcopy(example_dep)
    dep["paths"]["backup_dir"] = "/srv/ownmesh/secrets"  # equal to secrets_dir
    assert "CFG024" in codes(validate_deployment_data(dep))


def test_tls_provider_rules(example_dep):
    dep = copy.deepcopy(example_dep)
    dep["tls"]["acme"]["dns_provider"] = "cloudflare"
    issues = validate_deployment_data(dep, strict=True)
    assert "CFG032" in codes(issues)
    assert "cloudflare" in " ".join(i.message for i in issues)

    dep = copy.deepcopy(example_dep)
    dep["tls"]["provider"] = "internal-ca"
    dep["tls"]["acme"]["dns_provider"] = "cloudflare"  # already compiled / irrelevant for internal-ca
    assert not any(i.code == "CFG032" for i in validate_deployment_data(dep, strict=True))


def test_egress_auth_url_profile_rules(example_dep):
    # example uses single-host loopback URL
    assert not any(i.code == "CFG034" for i in validate_deployment_data(example_dep, profile="single-host"))
    # split control profile rejects the loopback URL
    issues = validate_deployment_data(example_dep, profile="control")
    assert "CFG034" in codes(issues)
    dep = copy.deepcopy(example_dep)
    dep["control"]["egress_auth_url"] = "https://internal.example.test/internal/v1/egress/auth"
    assert not any(i.severity == "error" for i in validate_deployment_data(dep, profile="control")), [i.format_text() for i in validate_deployment_data(dep, profile="control")]
    dep["control"]["internal_url"] = "https://wrong.example.test"
    assert "CFG034" in codes(validate_deployment_data(dep, profile="single-host"))


def test_control_semantics_four_distinct_origins_and_other_rules(example_dep):
    from meshctl.config import build_control_config

    control = build_control_config(example_dep)
    assert validate_control_data(control) == []
    bad = copy.deepcopy(control)
    bad["server"]["portal_origin"] = bad["server"]["public_origin"]
    issues = validate_control_data(bad)
    assert "CFG102" in codes(issues)
    bad2 = copy.deepcopy(control)
    bad2["server"]["ops_bind"] = "127.0.0.1:8002"
    bad2["server"]["egress_auth_bind"] = "127.0.0.1:8002"
    assert "CFG103" in codes(validate_control_data(bad2))
    bad3 = copy.deepcopy(control)
    bad3["mesh"]["cidrs"] = ["100.63.0.0/16", "fd7a:115c:a1e0::/48"]
    assert "CFG104" in codes(validate_control_data(bad3))
    bad4 = copy.deepcopy(control)
    bad4["mesh"]["cidrs"] = ["100.64.0.0/16", "fd00:64::/48"]
    assert "CFG105" in codes(validate_control_data(bad4))


def test_cli_validate_json_and_exit_codes(tmp_path, repo, example_dep):
    good = repo / "deploy" / "deployment.example.toml"
    res = runner.invoke(app, ["config", "validate", "--strict", "--no-compose", "--config", str(good)])
    assert res.exit_code == 0, res.output

    bad_dep = copy.deepcopy(example_dep)
    bad_dep["overlay"]["ipv6_cidr"] = "fd00:64::/48"
    bad_dep["overlay"]["control_address"] = "100.64.0.10"
    import tomllib

    bad_path = tmp_path / "deployment.toml"
    # write simple replacement TOML preserving the rest via our renderer's TOML writer
    from meshctl.config import toml_dumps

    bad_path.write_text(toml_dumps(bad_dep), encoding="utf-8")
    res = runner.invoke(app, ["config", "validate", "--strict", "--no-compose", "--config", str(bad_path), "--json"])
    assert res.exit_code == 2, res.output
    payload = json.loads(res.stdout)
    assert payload["ok"] is False
    codes_found = {e["code"] for e in payload["errors"]}
    assert "CFG015" in codes_found and "CFG040" in codes_found
    for entry in payload["errors"]:
        assert set(entry) >= {"code", "path", "message", "hint", "severity"}

    # missing config file -> exit 2
    res = runner.invoke(app, ["config", "validate", "--config", str(tmp_path / "missing.toml")])
    assert res.exit_code == 2
    assert "CFG000" in res.output


def test_cli_rejects_unknown_with_hint(tmp_path, example_dep):
    dep = copy.deepcopy(example_dep)
    dep["overlay"]["control_address"] = "100.64.0.10"
    from meshctl.config import toml_dumps

    p = tmp_path / "deployment.toml"
    p.write_text(toml_dumps(dep), encoding="utf-8")
    res = runner.invoke(app, ["config", "validate", "--config", str(p)])
    assert res.exit_code == 2
    assert "CFG040" in res.output
    assert "Headscale assigns" in res.output
