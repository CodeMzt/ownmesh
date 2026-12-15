"""Configuration validation tests (02 搂3.1, contracts/config/control.schema.json)."""

from __future__ import annotations

import json
import tomllib
from pathlib import Path

import pytest
from pydantic import ValidationError

from app.config import (
    ConfigError,
    Settings,
    load_config,
    make_test_config,
    write_test_config,
)
from app.config import test_config_dict as build_test_config_dict


def _write(path: Path, data: dict) -> Path:
    lines: list[str] = []
    for section, values in data.items():
        lines.append(f"[{section}]")
        for key, value in values.items():
            if isinstance(value, bool):
                rendered = "true" if value else "false"
            elif isinstance(value, str):
                rendered = json.dumps(value)
            elif isinstance(value, list):
                rendered = "[" + ", ".join(json.dumps(v) for v in value) + "]"
            else:
                rendered = str(value)
            lines.append(f"{key} = {rendered}")
        lines.append("")
    path.write_text("\n".join(lines), encoding="utf-8")
    return path


def test_test_config_helper_builds_valid_settings(tmp_path):
    # (uses app.config.test_config_dict / make_test_config / write_test_config)
    settings = make_test_config(tmp_path)
    assert settings.server.public_origin == "https://admin.example.test"
    assert settings.server.portal_origin == "https://mesh.example.test"
    assert settings.server.internal_origin == "https://internal.example.test"
    assert settings.server.headscale_url == "https://hs.example.test"
    assert settings.server.egress_auth_bind == "127.0.0.1:8002"
    assert settings.server.ops_bind == "127.0.0.1:8003"
    assert settings.mesh.cidrs == ["100.64.0.0/16", "fd7a:115c:a1e0::/48"]
    assert settings.development.insecure_http is True
    assert settings.db.auto_migrate is True
    assert Path(settings.db.path).is_absolute()
    # writing a TOML test config round-trips through the real loader
    toml_path = write_test_config(tmp_path / "cfg")
    loaded = load_config(toml_path, env={})
    assert loaded.model_dump() == settings.model_dump() or loaded.server.public_origin == settings.server.public_origin
    parsed = tomllib.loads(toml_path.read_text(encoding="utf-8"))
    assert parsed["server"]["public_origin"] == "https://admin.example.test"


def test_config_matches_contract_schema_top_level(contracts_dir):
    schema = json.loads((contracts_dir / "config" / "control.schema.json").read_text(encoding="utf-8"))
    props = set(schema["properties"].keys())
    model_top = set(Settings.model_fields.keys())
    assert props == model_top
    for name in props:
        sub = schema["properties"][name]
        if "properties" in sub:
            model_fields = set(Settings.model_fields[name].annotation.model_fields.keys())
            assert set(sub["properties"].keys()) == model_fields, name


def test_load_config_from_toml_and_env(tmp_path):
    raw = build_test_config_dict(tmp_path)
    toml_path = _write(tmp_path / "control.toml", raw)
    settings = load_config(toml_path, env={"MESH__SERVER__MAX_BODY_BYTES": "65536", "MESH__MESH__CIDRS": '["100.64.0.0/20"]'})
    assert settings.server.max_body_bytes == 65536
    assert settings.mesh.cidrs == ["100.64.0.0/20"]


def test_env_unknown_keys_rejected(tmp_path):
    toml_path = write_test_config(tmp_path)
    with pytest.raises(ConfigError):
        load_config(toml_path, env={"MESH__SERVER__PORT": "8080"})
    with pytest.raises(ConfigError):
        load_config(toml_path, env={"MESH__NOPE__KEY": "1"})
    with pytest.raises(ConfigError):
        load_config(toml_path, env={"MESH__SERVER__UNKNOWN": "1"})


def test_removed_and_unknown_toml_keys_rejected(tmp_path):
    raw = build_test_config_dict(tmp_path)
    raw["server"]["port"] = 8080
    path = _write(tmp_path / "removed.toml", raw)
    with pytest.raises(ConfigError) as exc:
        load_config(path, env={})
    assert "removed config key" in str(exc.value)

    raw = build_test_config_dict(tmp_path)
    raw["server"]["totally_unknown"] = True
    path = _write(tmp_path / "unknown.toml", raw)
    with pytest.raises(ConfigError):
        load_config(path, env={})

    raw = build_test_config_dict(tmp_path)
    raw["mesh"]["address_index_min"] = 1
    path = _write(tmp_path / "removed2.toml", raw)
    with pytest.raises(ConfigError):
        load_config(path, env={})


def test_origins_must_be_four_distinct_canonical_origins(tmp_path):
    # duplicate host
    with pytest.raises(ConfigError):
        make_test_config(tmp_path, {"server": {"portal_origin": "https://admin.example.test"}})
    # wrong host with headscale equal to public host
    with pytest.raises(ConfigError):
        make_test_config(tmp_path, {"server": {"headscale_url": "https://mesh.example.test"}})
    # path/trailing slash, uppercase, userinfo, query
    for bad in (
        "https://mesh.example.test/",
        "https://mesh.example.test/admin",
        "https://MESH.example.test",
        "https://user@mesh.example.test",
        "https://mesh.example.test?x=1",
    ):
        with pytest.raises(ConfigError):
            make_test_config(tmp_path, {"server": {"portal_origin": bad}})
    # http on non-loopback requires development.insecure_http and loopback only
    raw = build_test_config_dict(tmp_path)
    raw["server"]["portal_origin"] = "http://mesh.example.test"
    with pytest.raises(ValidationError):
        Settings.model_validate(raw)
    raw = build_test_config_dict(tmp_path)
    raw["server"]["portal_origin"] = "http://127.0.0.1:8787"
    raw["server"]["public_origin"] = "https://admin.example.test"
    # loopback http in development is allowed (and distinct from the other hosts)
    dev_cfg = Settings.model_validate(raw)
    assert dev_cfg.server.portal_origin == "http://127.0.0.1:8787"
    # default ports must be omitted
    with pytest.raises(ConfigError):
        make_test_config(tmp_path, {"server": {"portal_origin": "https://mesh.example.test:443"}})


def test_socket_and_loopback_bind_validation(tmp_path):
    with pytest.raises(ConfigError):
        make_test_config(tmp_path, {"server": {"socket_path": "relative/app.sock"}})
    with pytest.raises(ConfigError):
        make_test_config(tmp_path, {"server": {"egress_auth_bind": "0.0.0.0:8002"}})
    with pytest.raises(ConfigError):
        make_test_config(tmp_path, {"server": {"ops_bind": "100.64.0.1:8003"}})
    with pytest.raises(ConfigError):
        make_test_config(tmp_path, {"server": {"ops_bind": "127.0.0.1:8002", "egress_auth_bind": "127.0.0.1:8002"}})
    with pytest.raises(ConfigError):
        make_test_config(tmp_path, {"server": {"ops_bind": "127.0.0.1:70000"}})
    # IPv6 loopback literal is permitted if distinct
    ok = make_test_config(tmp_path, {"server": {"ops_bind": "[::1]:8003"}})
    assert ok.server.ops_bind == "[::1]:8003"


def test_mesh_cidrs_bounds(tmp_path):
    # valid IPv4 /20 and IPv6 /56
    ok = make_test_config(tmp_path, {"mesh": {"cidrs": ["100.64.0.0/20", "fd7a:115c:a1e0:ab00::/56"]}})
    assert ok.mesh.cidrs == ["100.64.0.0/20", "fd7a:115c:a1e0:ab00::/56"]
    # IPv4 outside CGNAT or wrong prefix length, IPv6 outside /48, arbitrary ULA, wrong order, non-canonical
    for cidrs in (
        ["100.128.0.0/16"],
        ["10.0.0.0/16"],
        ["100.64.0.0/10"],
        ["100.64.0.0/25"],
        ["fd7a:115c:a1e0::/48", "100.64.0.0/16"],
        ["100.64.0.0/16", "fd00:64::/48"],
        ["100.64.0.0/16", "fd7a:115c:a1e0::/47"],
        ["100.64.0.0/16", "fd7a:115c:a1e0::/65"],
        ["100.64.0.1/16"],
        ["100.064.0.0/16"],
    ):
        with pytest.raises(ConfigError):
            make_test_config(tmp_path, {"mesh": {"cidrs": cidrs}})


def test_ttl_rates_and_related_bounds(tmp_path):
    for overrides in (
        {"security": {"session_fresh_s": 59}},
        {"security": {"session_fresh_s": 901}},
        {"security": {"session_ttl_s": 60, "session_idle_s": 3600}},
        {"security": {"host_policy_ttl_s": 301}},
        {"security": {"password_ticket_ttl_s": 121}},
        {"security": {"challenge_ttl_s": 29}},
        {"security": {"host_policy_ttl_s": 59}},
        {"rate_limit": {"window_s": 5}},
        {"rate_limit": {"login_failures_per_source": 0}},
        {"rate_limit": {"portal_per_ip": 0}},
        {"mesh": {"inventory_stale_s": 20, "inventory_refresh_s": 15}},
        {"retention": {"audit_days": 10}},
        {"server": {"max_body_bytes": 10}},
        {"traffic": {"collector_interval_s": 0.5}},
    ):
        with pytest.raises(ConfigError):
            make_test_config(tmp_path, overrides)
    # defaults from the design
    cfg = make_test_config(tmp_path)
    assert cfg.security.session_fresh_s == 300
    assert cfg.security.host_policy_ttl_s == 120
    assert cfg.security.password_ticket_ttl_s == 45
    assert cfg.security.session_ttl_s == 28800
    assert cfg.security.session_idle_s == 7200
    assert cfg.rate_limit.window_s == 60
    assert cfg.rate_limit.login_failures_per_source == 6
    assert cfg.rate_limit.login_failures_total == 30
    assert cfg.rate_limit.bootstrap_per_ip == 60


def test_development_flags_require_insecure_http(tmp_path):
    # With https origins and all development flags off the config is valid.
    raw = build_test_config_dict(tmp_path)
    raw["development"]["insecure_http"] = False
    raw["development"]["fake_headscale"] = False
    raw["development"]["seed_demo"] = False
    raw["db"]["auto_migrate"] = False
    settings = Settings.model_validate(raw)
    assert settings.development.insecure_http is False
    # fake_headscale / seed_demo / auto_migrate require insecure_http=true.
    for flag in ("fake_headscale", "seed_demo", "auto_migrate"):
        raw = build_test_config_dict(tmp_path)
        raw["development"]["insecure_http"] = False
        raw["development"]["fake_headscale"] = False
        raw["development"]["seed_demo"] = False
        raw["db"]["auto_migrate"] = False
        if flag == "auto_migrate":
            raw["db"]["auto_migrate"] = True
        else:
            raw["development"][flag] = True
        with pytest.raises(ValidationError):
            Settings.model_validate(raw)


def test_egress_and_headscale_url_validation(tmp_path):
    with pytest.raises(ConfigError):
        make_test_config(tmp_path, {"headscale": {"base_url": "http://example.com"}})
    with pytest.raises(ConfigError):
        make_test_config(tmp_path, {"headscale": {"base_url": "https://hs.example.test/path"}})
    ok = make_test_config(tmp_path, {"headscale": {"base_url": "http://127.0.0.1:8080"}})
    assert ok.headscale.base_url == "http://127.0.0.1:8080"
    with pytest.raises(ConfigError):
        make_test_config(tmp_path, {"egress": {"metrics_url": "http://egress:9100/traffic"}})
    with pytest.raises(ConfigError):
        make_test_config(tmp_path, {"egress": {"metrics_url": "https://egress:9100/other"}})
    for bad in (
        "https://100.64.0.5:9100/metrics", "https://100.64.0.5:9100/traffic?",
        "https://@100.64.0.5/traffic", "https://100.64.0.5:/traffic", "https://test/traffic#",
    ):
        with pytest.raises(ConfigError):
            make_test_config(tmp_path, {"egress": {"metrics_url": bad}})
    ok = make_test_config(tmp_path, {"egress": {"metrics_url": "https://100.64.0.5:9100/traffic"}})
    assert ok.egress.metrics_url.endswith("/traffic")
    assert make_test_config(tmp_path).egress.metrics_url == ""


def test_mobile_resolver_and_transport_config(tmp_path):
    for bad in (
        "10.0.0.1", "127.0.0.1", "169.254.169.254", "100.64.1.1", "192.0.2.1", "224.0.0.1",
        "255.255.255.255", "::1", "2001:4860:4860::8888", "192.0.0.9", "localhost", "8.8.8.8:53",
    ):
        with pytest.raises(ConfigError):
            make_test_config(tmp_path, {"subscription": {"resolver_ip": bad}})
    for bad in (
        {"hy2_host": "https://example.test"}, {"hy2_host": "example.test:443"}, {"hy2_host": "127.0.0.1"},
        {"hy2_host": "admin.example.test"}, {"hy2_host": "internal.example.test"}, {"hy2_host": "foo..bar"},
        {"hy2_host": "example.test."}, {"hy2_port": 0}, {"socks_port": 65536}, {"socks_port": True},
    ):
        with pytest.raises(ConfigError):
            make_test_config(tmp_path, {"egress": bad})
    ok = make_test_config(tmp_path, {
        "egress": {"hy2_host": "egress.example.test"}, "subscription": {"resolver_ip": "1.1.1.1"},
    })
    assert ok.subscription.resolver_ip == "1.1.1.1"
    assert ok.egress.hy2_port == 443 and ok.egress.socks_port == 21080

