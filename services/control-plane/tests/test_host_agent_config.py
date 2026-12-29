"""Host-agent config rendered by the console is loadable and pins the live policy signer."""

from __future__ import annotations

import json
import secrets

import pytest
from support import Harness, make_harness, mutation_headers

from app.domain.crypto import iso_ts_to_epoch
from app.domain.trust import verify_host_policy
from app.services.keys import activate_host_key, add_host_key

XFF_ADMIN = "100.64.0.10"
XFF_HOST = "100.64.0.20"
FP_HOST = "SHA256:" + "B" * 43 + "="
GO_FIELDS = {
    "listen", "host_key_path", "state_dir", "policy_keys_file", "internal_origin", "target_id",
    "target_name", "vnc_backend", "files_root", "initial_pins",
}


def _admin(h: Harness):
    h.seed_active_admin_source("phone-a", XFF_ADMIN)
    return h.admin, h.admin_login()["csrf"]


def _config(h: Harness, ref: str, **params):
    return h.admin.get(
        f"/api/v1/devices/{ref}/host-agent-config", params=params, headers={"X-Forwarded-For": XFF_ADMIN}
    )


@pytest.mark.parametrize("ttl", [60, 120, 121, 300])
def test_config_matches_host_agent_fields_and_verifies_signed_policy(tmp_path, ttl):
    h = make_harness(tmp_path, overrides={"security": {"host_policy_ttl_s": ttl}})
    client, csrf = _admin(h)
    host = h.seed_device("work-pc", kind="client", ipv4=XFF_HOST, platform="linux")

    # Generated before host enrollment: the agent needs it to print its host key fingerprint.
    r = _config(h, "work-pc", files_root="/srv/ownmesh-share/")
    assert r.status_code == 200, r.text
    assert r.headers["cache-control"] == "no-store"
    cfg = r.json()
    assert set(cfg) == (GO_FIELDS if ttl == 120 else GO_FIELDS | {"max_policy_ttl"})
    assert cfg.get("max_policy_ttl", "120s") == f"{ttl}s"
    assert cfg["listen"] == f"{XFF_HOST}:22380"
    assert cfg["target_id"] == host["id"] and cfg["target_name"] == "work-pc"
    assert cfg["internal_origin"] == h.settings.server.internal_origin
    assert cfg["state_dir"] == "/var/lib/ownmesh/host-agent"
    assert cfg["host_key_path"] == "/var/lib/ownmesh/host-agent/host_key"
    assert cfg["policy_keys_file"] == "/var/lib/ownmesh/host-agent/policy-keys.json"
    assert cfg["vnc_backend"] == "tcp://127.0.0.1:5900"
    assert cfg["files_root"] == "/srv/ownmesh-share"
    pins = cfg["initial_pins"]
    assert [k["kid"] for k in pins["host_policy_keys"]] == ["hp_a1"]
    assert [k["kid"] for k in pins["password_ticket_keys"]] == ["pt_a1"]
    for key in pins["host_policy_keys"] + pins["password_ticket_keys"]:
        assert set(key) == {"kid", "purpose", "public_key", "not_before", "not_after"}
    body = r.text
    for forbidden in ("token", "secret", "private", "seed", "password\"", "membership"):
        assert forbidden not in body

    # Operator pastes the agent's fingerprint; the target can then fetch a policy the pins accept.
    r = client.post(
        f"/api/v1/devices/{host['id']}/actions",
        json={"action": "enroll-target", "transport": "linux-ssh", "ssh_host_fingerprint": FP_HOST},
        headers=mutation_headers(h.admin_headers(csrf)),
    )
    assert r.status_code == 200, r.text
    policy = h.internal.get(
        f"/internal/v1/host-policy?nonce={secrets.token_hex(16)}", headers={"X-Forwarded-For": XFF_HOST}
    )
    assert policy.status_code == 200, policy.text
    env = policy.json()
    assert env["payload"]["target_id"] == cfg["target_id"] and env["payload"]["target"] == cfg["target_name"]
    verdict = verify_host_policy(
        env, pins, now=iso_ts_to_epoch(env["payload"]["issued_at"]),
        max_ttl_s=int(cfg.get("max_policy_ttl", "120s").removesuffix("s")),
    )
    assert verdict["accepted"], verdict

    # Still available afterwards, e.g. to reinstall the agent.
    assert _config(h, host["id"], files_root="/srv/ownmesh-share").json() == cfg


def test_control_address_opt_in_reuses_bootstrap_mapping(tmp_path):
    h = make_harness(tmp_path)
    _admin(h)
    h.seed_device("work-pc", kind="target", ipv4=XFF_HOST, platform="linux")
    query = {"files_root": "/srv/share"}
    legacy = _config(h, "work-pc", **query).json()
    assert set(legacy) == GO_FIELDS
    assert _config(h, "work-pc", **query, resolve_internal="1").json() == legacy

    h.seed_device("control", kind="infrastructure", ipv4="100.64.0.2", device_id="dev_control")
    assert _config(h, "work-pc", **query).json() == legacy
    assert _config(h, "work-pc", **query, resolve_internal="1").json() == {
        **legacy, "internal_address": "100.64.0.2",
    }
    assert _config(h, "work-pc", **query, resolve_internal=XFF_HOST).status_code == 400


def test_windows_paths_ipv6_listen_and_platform_default(tmp_path):
    h = make_harness(tmp_path)
    _admin(h)
    h.seed_device("desk", kind="target", ipv6="fd7a:115c:a1e0::20", platform="windows")
    cfg = _config(h, "desk", files_root="D:/Shared/../Shared/Docs").json()
    assert cfg["listen"] == "[fd7a:115c:a1e0::20]:22380"
    assert cfg["state_dir"] == "C:\\ProgramData\\OwnMesh\\host-agent"
    assert cfg["host_key_path"] == "C:\\ProgramData\\OwnMesh\\host-agent\\host_key"
    assert cfg["policy_keys_file"] == "C:\\ProgramData\\OwnMesh\\host-agent\\policy-keys.json"
    assert cfg["files_root"] == "D:\\Shared\\Docs"
    # Explicit platform overrides the recorded one.
    linux = _config(h, "desk", platform="linux", files_root="/home/user/share").json()
    assert linux["state_dir"] == "/var/lib/ownmesh/host-agent" and linux["files_root"] == "/home/user/share"


def test_pins_follow_host_policy_rotation(tmp_path):
    h = make_harness(tmp_path)
    _admin(h)
    h.seed_device("work-pc", kind="client", ipv4=XFF_HOST, platform="linux")
    kid = add_host_key(h.db, h.runtime.secrets, "host_policy", now=h.now)
    assert [k["kid"] for k in _config(h, "work-pc", files_root="/s").json()["initial_pins"]["host_policy_keys"]] == ["hp_a1"]
    activate_host_key(h.db, h.runtime.secrets, "host_policy", kid, now=h.now + 8 * 86400)
    assert [k["kid"] for k in _config(h, "work-pc", files_root="/s").json()["initial_pins"]["host_policy_keys"]] == [kid]


@pytest.mark.parametrize(
    ("seed", "params", "status", "code"),
    [
        ({"kind": "client", "status": "pending"}, {"files_root": "/s"}, 409, "device_state_invalid"),
        ({"kind": "client", "status": "disabled", "ipv4": XFF_HOST}, {"files_root": "/s"}, 409, "device_state_invalid"),
        ({"kind": "client", "status": "revoked"}, {"files_root": "/s"}, 409, "device_state_invalid"),
        ({"kind": "proxy_only"}, {"files_root": "/s"}, 409, "device_state_invalid"),
        ({"kind": "infrastructure", "ipv4": XFF_HOST}, {"files_root": "/s"}, 409, "device_state_invalid"),
        ({"kind": "client"}, {"files_root": "/s"}, 409, "device_state_invalid"),
        ({"kind": "client", "ipv4": XFF_HOST, "platform": "android"}, {"files_root": "/s"}, 422, "validation_failed"),
        ({"kind": "client", "ipv4": XFF_HOST}, {"platform": "macos", "files_root": "/s"}, 422, "validation_failed"),
        ({"kind": "client", "ipv4": XFF_HOST, "platform": "linux"}, {}, 422, "validation_failed"),
        ({"kind": "client", "ipv4": XFF_HOST, "platform": "linux"}, {"files_root": "relative/dir"}, 422, "validation_failed"),
        ({"kind": "client", "ipv4": XFF_HOST, "platform": "linux"}, {"files_root": "//home/user/share"}, 422, "validation_failed"),
        ({"kind": "client", "ipv4": XFF_HOST}, {"files_root": "/srv/.."}, 422, "validation_failed"),
        ({"kind": "client", "ipv4": XFF_HOST}, {"files_root": "/var/lib/ownmesh"}, 422, "validation_failed"),
        ({"kind": "client", "ipv4": XFF_HOST}, {"files_root": "/etc/ownmesh"}, 422, "validation_failed"),
        ({"kind": "client", "ipv4": XFF_HOST, "platform": "windows"}, {"files_root": "D:/"}, 422, "validation_failed"),
        ({"kind": "client", "ipv4": XFF_HOST, "platform": "windows"},
         {"files_root": "c:/ProgramData/ownmesh/host-agent/transfers"}, 422, "validation_failed"),
        ({"kind": "client", "ipv4": XFF_HOST, "platform": "windows"}, {"files_root": "/not/windows"}, 422, "validation_failed"),
        ({"kind": "client", "ipv4": XFF_HOST, "platform": "linux"}, {"files_root": "/a\nb"}, 422, "validation_failed"),
        ({"kind": "client", "ipv4": XFF_HOST, "platform": "linux"}, {"files_root": "/s", "debug": "1"}, 400, "invalid_request"),
    ],
)
def test_rejects_devices_that_cannot_host_and_bad_parameters(tmp_path, seed, params, status, code):
    h = make_harness(tmp_path)
    _admin(h)
    h.seed_device("host-x", **{"platform": "linux", **seed})
    r = _config(h, "host-x", **params)
    assert r.status_code == status, r.text
    problem = r.json()
    assert problem["code"] == code and r.headers["cache-control"] == "no-store"
    assert "/s" not in json.dumps(problem.get("detail", ""))


def test_requires_session_and_unknown_device_is_404(tmp_path):
    h = make_harness(tmp_path)
    h.seed_active_admin_source("phone-a", XFF_ADMIN)
    h.seed_device("work-pc", kind="client", ipv4=XFF_HOST, platform="linux")
    r = h.admin.get("/api/v1/devices/work-pc/host-agent-config?files_root=/s", headers={"X-Forwarded-For": XFF_ADMIN})
    assert r.status_code == 401 and r.json()["code"] == "unauthenticated"
    h.admin_login()
    assert _config(h, "missing", files_root="/s").status_code == 404
    # Never offered on the public portal.
    r = h.portal.get("/api/v1/devices/work-pc/host-agent-config?files_root=/s", headers={"X-Forwarded-For": XFF_ADMIN})
    assert r.status_code == 404
