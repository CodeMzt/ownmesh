"""Egress auth/registration/TLS pins, ops endpoints, maintenance freeze and health."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import secrets
from datetime import UTC, datetime

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from sqlalchemy import select, update
from support import Harness, make_harness, mutation_headers, reopen_harness

from app.db import schema
from app.db.migrate import head_revision
from app.domain.crypto import b64url_encode, derive_egress_credential, iso_ts_to_epoch
from app.services import ops as ops_service
from app.services.reaper import reap_once

XFF_ADMIN = "100.64.0.10"
XFF_TARGET = "100.64.0.20"
CTL_IP = "100.64.0.5"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def make_egress_cert(ips: list[str], now: int):
    key = ec.generate_private_key(ec.SECP256R1())
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "egress.test")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.fromtimestamp(now - 3600, UTC))
        .not_valid_after(datetime.fromtimestamp(now + 30 * 86400, UTC))
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address(ip)) for ip in ips] or [x509.DNSName('egress.test')]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    pem = cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
    der = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    spki = b64url_encode(hashlib.sha256(der).digest())
    return pem, spki


def test_metrics_certificate_without_ip_sans_rejected():
    import pytest

    from app.errors import ProblemError
    from app.services.egress import validate_egress_certificate
    from app.services.store import now_s

    now = now_s()
    pem, pin = make_egress_cert([], now)
    with pytest.raises(ProblemError) as error:
        validate_egress_certificate(pem, pin, [CTL_IP], now)
    assert error.value.code == "validation_failed"


def _admin(h: Harness, ipv4: str = XFF_ADMIN, name: str = "phone-a"):
    h.seed_active_admin_source(name, ipv4)
    data = h.admin_login(ipv4=ipv4)
    return h.admin, data["csrf"]


def _action(h: Harness, client, csrf: str, ref: str, action: str, **payload):
    return client.post(
        f"/api/v1/devices/{ref}/actions",
        json={"action": action, **payload},
        headers=mutation_headers(h.admin_headers(csrf)),
    )


def _setup_infra(h: Harness, client, csrf: str, ip: str = CTL_IP, name: str = "egress-node") -> dict:
    infra = h.seed_device(name, kind="infrastructure", status="active", ipv4=ip, platform="linux")
    node_id = h.runtime.fake_headscale.register_node(infra["id"], ip)
    with h.db.write() as conn:
        conn.execute(update(schema.devices).where(schema.devices.c.id == infra["id"]).values(headscale_node_id=node_id))
    return {"infra": infra, "node_id": node_id, "ip": ip}


def _ops_headers(h: Harness) -> dict:
    return {"Authorization": f"Bearer {h.ops_token}", "Content-Type": "application/json"}


def _egress_headers(h: Harness) -> dict:
    return {"Authorization": f"Bearer {h.service_token}", "Content-Type": "application/json"}


def _join_token(h: Harness) -> str:
    r = h.ops.post("/ops/v1/egress/join-tokens", headers=_ops_headers(h))
    assert r.status_code == 200, r.text
    return r.json()["token"]


def _register_body(token: str, node_id: str, ip: str, spki: str, pem: str, *, port: int = 9100,
                   transport: str = "both") -> dict:
    return {
        "join_token": token,
        "node_id": node_id,
        "addresses": {"ipv4": ip},
        "metrics_port": port,
        "spki_sha256": spki,
        "certificate_pem": pem,
        "transport": transport,
    }


def _register(h: Harness, ctx: dict, *, port: int = 9100, transport: str = "both", ip: str | None = None,
              client=None):
    ip = ip or ctx["ip"]
    pem, spki = make_egress_cert([ip], h.now)
    token = _join_token(h)
    body = _register_body(token, ctx["node_id"], ip, spki, pem, port=port, transport=transport)
    r = (client or h.egress).post("/internal/v1/egress/register", json=body, headers=_egress_headers(h))
    return r, spki, pem, body, token


def _reg_row(h: Harness) -> dict:
    with h.db.read() as conn:
        row = conn.execute(select(schema.egress_registration).where(schema.egress_registration.c.id == 1)).first()
    return dict(row._mapping)


def _proxy_active(h: Harness, client, csrf: str, name: str = "proxy-one") -> tuple[dict, str, str]:
    r = client.post("/api/v1/devices", json={"name": name, "kind": "proxy_only", "platform": "linux"}, headers=mutation_headers(h.admin_headers(csrf)))
    assert r.status_code == 201, r.text
    dev = r.json()
    r = _action(h, client, csrf, dev["id"], "enroll")
    assert r.status_code == 200, r.text
    out = r.json()
    r = h.portal.get(
        f"/sub/{out['bundle']['token']}",
        headers={"X-Forwarded-For": XFF_ADMIN, "X-OwnMesh-Bootstrap": out["bootstrap_id"]},
    )
    assert r.status_code == 200, r.text
    return dev, out["bundle"]["token"], out["bootstrap_id"]


def _egress_auth(h: Harness, device_id: str, password: str, *, protocol: str = "hy2", client=None) -> dict:
    r = (client or h.egress).post(
        "/internal/v1/egress/auth",
        json={"protocol": protocol, "username": device_id, "password": password},
        headers=_egress_headers(h),
    )
    assert r.status_code == 200, r.text
    return r.json()


# ---------------------------------------------------------------------------
# Egress pending state, registration and profiles
# ---------------------------------------------------------------------------


def test_egress_pending_profile_then_registration_activates_profiles(tmp_path):
    h = make_harness(tmp_path, overrides={"egress": {
        "enabled": True, "hy2_host": "egress.example.test", "hy2_port": 443, "socks_port": 21080,
    }})
    client, csrf = _admin(h)
    # overlay client: enroll -> consume join -> adopt node -> active final profile with egress pending
    # This test checks the transitional flat profile and enrolls infrastructure later.
    dev = client.post("/api/v1/devices", json={"name": "phone-c", "kind": "client", "platform": ""}, headers=mutation_headers(h.admin_headers(csrf))).json()
    out = _action(h, client, csrf, dev["id"], "enroll").json()
    r = h.portal.get(f"/sub/{out['bundle']['token']}", headers={"X-Forwarded-For": XFF_ADMIN, "X-OwnMesh-Bootstrap": out["bootstrap_id"]})
    assert r.status_code == 200 and r.json()["phase"] == "join"
    token = out["bundle"]["token"]
    h.runtime.fake_headscale.register_node(dev["id"], "100.64.0.11")
    assert _action(h, client, csrf, dev["id"], "recheck").json()["device"]["status"] == "active"
    r = h.portal.get(f"/sub/{token}", headers={"X-Forwarded-For": XFF_ADMIN})
    assert r.status_code == 200
    final = r.json()
    assert final["phase"] == "final"
    # Clean start: egress pending -> overlay-only profile, egress_available false, stable ETag.
    assert final["egress_available"] is False and final["egress"] is None and final["pins"] == []
    assert all(o["tag"] != "egress" for o in final["outbounds"])
    assert "0.0.0.0/0" not in final["routes"] and "::/0" not in final["routes"]
    assert "100.64.0.0/16" in final["routes"]
    etag_pending = r.headers["etag"]
    r304 = h.portal.get(f"/sub/{token}", headers={"X-Forwarded-For": XFF_ADMIN, "If-None-Match": etag_pending})
    assert r304.status_code == 304
    assert _reg_row(h)["phase"] == "pending"
    assert _reg_row(h)["metrics_url"] is None and _reg_row(h)["spki_sha256"] is None
    # readyz / overview report pending without failing readiness.
    rz = h.ops.get("/readyz")
    assert rz.status_code == 200 and rz.json()["dependencies"]["egress"] == {"phase": "pending"}
    ov = client.get("/api/v1/overview", headers={"X-Forwarded-For": XFF_ADMIN})
    assert ov.status_code == 200 and ov.json()["egress"]["phase"] == "pending"
    # Register the egress endpoint.
    infra_ctx = _setup_infra(h, client, csrf)
    with h.db.read() as conn:
        sub_rev_before = json.loads(conn.execute(select(schema.settings.c.value).where(schema.settings.c.key == "subscription_rev")).scalar())
    r, spki, pem, body, jtok = _register(h, infra_ctx)
    assert r.status_code == 200, r.text
    reg = r.json()
    metrics_url = f"https://{CTL_IP}:9100/traffic"
    assert reg == {"phase": "active", "subscription_rev": sub_rev_before + 1, "metrics_url": metrics_url}
    row = _reg_row(h)
    assert row["phase"] == "active" and row["node_id"] == infra_ctx["node_id"]
    assert json.loads(row["addresses_json"]) == [CTL_IP]
    assert row["metrics_port"] == 9100 and row["metrics_url"] == metrics_url
    assert row["metrics_spki_sha256"] == spki
    assert row["spki_sha256"] is None and json.loads(row["pin_set_json"]) == []
    assert row["transport"] == "both" and row["certificate_not_after"] is not None and row["registered_at"] is not None
    # Join token was consumed atomically; token_hash stored raw sha256 only.
    with h.db.read() as conn:
        jrow = conn.execute(select(schema.egress_join_tokens)).first()._mapping
        assert bytes(jrow["token_hash"]) == hashlib.sha256(jtok.encode()).digest()
        assert jrow["consumed_at"] is not None and jrow["consumed_request_id"]
        pin_rows = [dict(x._mapping) for x in conn.execute(select(schema.egress_tls_pins)).all()]
        assert pin_rows == []
    pending = h.portal.get(f"/sub/{token}", headers={"X-Forwarded-For": XFF_ADMIN})
    assert pending.json()["egress_available"] is False and spki not in pending.text
    # The Go ctl process stages the distinct proxy pin immediately after registration.
    rejected = h.egress.post("/internal/v1/egress/tls", json={"action": "stage", "spki_sha256": spki},
                             headers=_egress_headers(h))
    assert rejected.status_code == 422
    _, spki = make_egress_cert([CTL_IP], h.now)
    staged = h.egress.post("/internal/v1/egress/tls", json={"action": "stage", "spki_sha256": spki},
                           headers=_egress_headers(h))
    assert staged.status_code == 200 and staged.json()["pin_set"] == [spki]
    # Profile now advertises egress: pins, outbound, egress routes, egress_available true.
    r = h.portal.get(f"/sub/{token}", headers={"X-Forwarded-For": XFF_ADMIN})
    assert r.status_code == 200
    assert r.headers["etag"] != etag_pending
    final2 = r.json()
    assert final2["egress_available"] is True
    assert final2["pins"] == [spki]
    final_cred = derive_egress_credential(h.runtime.master_key(), dev["id"], 1)
    assert final2["egress"] == {
        "phase": "active", "type": "hy2", "server": "egress.example.test", "port": 443,
        "available": True, "pins": [spki], "username": dev["id"],
        "credential_epoch": 1, "password": final_cred,
    }
    assert {"0.0.0.0/0", "::/0", "100.64.0.0/16"} <= set(final2["routes"])
    out_tags = [o["tag"] for o in final2["outbounds"]]
    assert "egress" in out_tags and "direct" in out_tags
    egress_outbound = next(o for o in final2["outbounds"] if o["tag"] == "egress")
    assert egress_outbound == {
        "type": "hy2", "tag": "egress", "server": "egress.example.test", "server_port": 443,
        "pin_set": [spki], "username": dev["id"], "credential_epoch": 1, "password": final_cred,
    }
    assert final2["dns_rules"] == [
        {"name": "admin.example.test", "address": CTL_IP},
        {"name": "internal.example.test", "address": CTL_IP},
    ]
    # readyz/metrics/overview now report active.
    assert h.ops.get("/readyz").json()["dependencies"]["egress"] == {"phase": "active"}
    assert 'ownmesh_egress_phase{phase="active"} 1' in h.ops.get("/metrics").text
    ov = client.get("/api/v1/overview", headers={"X-Forwarded-For": XFF_ADMIN}).json()
    assert ov["egress"]["phase"] == "active" and ov["egress"]["metrics_url"] == metrics_url
    assert ov["egress"]["selected_pin"] == spki


def test_proxy_only_and_generic_profiles_use_public_external_endpoints_and_credentials(tmp_path):
    h = make_harness(tmp_path, overrides={"egress": {
        "enabled": True, "hy2_host": "egress.example.test", "hy2_port": 443, "socks_port": 21080,
    }})
    client, csrf = _admin(h)
    infra_ctx = _setup_infra(h, client, csrf)
    r, _spki, _pem, _body, _jtok = _register(h, infra_ctx)
    assert r.status_code == 200, r.text
    _, proxy_pin = make_egress_cert([CTL_IP], h.now)
    staged = h.egress.post(
        "/internal/v1/egress/tls",
        json={"action": "stage", "spki_sha256": proxy_pin},
        headers=_egress_headers(h),
    )
    assert staged.status_code == 200 and staged.json()["pin_set"] == [proxy_pin], staged.text
    dev, token, _bid = _proxy_active(h, client, csrf, "proxy-public")
    cred = derive_egress_credential(h.runtime.master_key(), dev["id"], 1)

    r = h.portal.get(f"/sub/{token}", headers={"X-Forwarded-For": XFF_ADMIN})
    assert r.status_code == 200, r.text
    text = r.content.decode("utf-8")
    assert '  server: "egress.example.test"' in text
    assert "  port: 443" in text
    assert f'  username: "{dev["id"]}"' in text
    assert "  credential_epoch: 1" in text
    assert f'  password: "{cred}"' in text


def test_active_egress_with_empty_hy2_host_fails_closed(tmp_path):
    h = make_harness(tmp_path, overrides={"egress": {"enabled": True, "hy2_host": ""}})
    client, csrf = _admin(h)
    infra_ctx = _setup_infra(h, client, csrf)
    r, _spki, _pem, _body, _jtok = _register(h, infra_ctx)
    assert r.status_code == 200, r.text
    _, proxy_pin = make_egress_cert([CTL_IP], h.now)
    staged = h.egress.post(
        "/internal/v1/egress/tls",
        json={"action": "stage", "spki_sha256": proxy_pin},
        headers=_egress_headers(h),
    )
    assert staged.status_code == 200 and staged.json()["pin_set"] == [proxy_pin], staged.text
    r = client.post(
        "/api/v1/devices",
        json={"name": "proxy-no-host", "kind": "proxy_only", "platform": "linux"},
        headers=mutation_headers(h.admin_headers(csrf)),
    )
    assert r.status_code == 201, r.text
    dev = r.json()
    r = _action(h, client, csrf, dev["id"], "enroll")
    assert r.status_code == 200, r.text
    out = r.json()
    r = h.portal.get(
        f"/sub/{out['bundle']['token']}",
        headers={"X-Forwarded-For": XFF_ADMIN, "X-OwnMesh-Bootstrap": out["bootstrap_id"]},
    )
    assert r.status_code == 503
    assert "subscription_template_unavailable" in r.text
    assert '"server": null' not in r.text
    assert "server: null" not in r.text


def test_transport_change_updates_device_and_subscription_without_losing_preference(tmp_path):
    h = make_harness(tmp_path, overrides={"egress": {"enabled": True, "hy2_host": "exit.example.test"}})
    client, csrf = _admin(h)
    infra = _setup_infra(h, client, csrf)
    assert _register(h, infra, transport="both")[0].status_code == 200
    _, pin = make_egress_cert([CTL_IP], h.now)
    assert h.egress.post(
        "/internal/v1/egress/tls", json={"action": "stage", "spki_sha256": pin}, headers=_egress_headers(h)
    ).status_code == 200
    dev = h.seed_device("laptop", platform="windows", ipv4=XFF_TARGET)
    path = "/api/v1/devices/" + dev["id"]
    assert _action(h, client, csrf, dev["id"], "set-egress", egress_pref="mesh-socks").status_code == 200
    bundle = _action(h, client, csrf, dev["id"], "rotate-token").json()["bundle"]
    profile = "/sub/" + bundle["token"]
    first = h.portal.get(profile, headers={"X-OwnMesh-Bootstrap": bundle["bootstrap_id"]})
    assert first.json()["egress"]["type"] == "mesh-socks"
    previous = client.get(path)
    assert previous.json()["can_change_egress"]
    _, proxy_token, _ = _proxy_active(h, client, csrf)
    listing = client.get("/api/v1/devices")

    # A stale client must see the new capability even though no device was edited.
    assert _register(h, infra, transport="hy2")[0].status_code == 200
    current = client.get(path, headers={"If-None-Match": previous.headers["etag"]})
    assert current.status_code == 200 and not current.json()["can_change_egress"]
    assert current.json()["egress_pref"] == "hy2"
    changed = client.get("/api/v1/devices", headers={"If-None-Match": listing.headers["etag"]})
    row = next(d for d in changed.json()["devices"] if d["id"] == dev["id"])
    assert not row["can_change_egress"] and row["egress_pref"] == "hy2"
    sub = h.portal.get(profile, headers={"If-None-Match": first.headers["etag"]})
    assert sub.status_code == 200 and sub.json()["egress"]["type"] == "hy2"
    rejected = _action(h, client, csrf, dev["id"], "set-egress", egress_pref="mesh-socks")
    assert rejected.status_code == 409 and rejected.json()["code"] == "device_state_invalid"
    patch = client.patch(path, json={"egress_pref": "mesh-socks", "display_title": "Stale"}, headers=h.admin_headers(csrf))
    assert patch.status_code == 409 and patch.json()["code"] == "device_state_invalid"
    assert client.get(path, headers={"If-None-Match": current.headers["etag"]}).status_code == 304
    assert h.portal.get(profile, headers={"If-None-Match": sub.headers["etag"]}).status_code == 304

    # The temporary fallback did not replace the user's choice.
    assert _register(h, infra, transport="both")[0].status_code == 200
    assert h.portal.get(profile).json()["egress"]["type"] == "mesh-socks"
    assert client.get(path).json()["can_change_egress"]
    assert _register(h, infra, transport="socks5")[0].status_code == 200
    assert _action(h, client, csrf, dev["id"], "set-egress", egress_pref="hy2").status_code == 409
    proxy = h.portal.get("/sub/" + proxy_token)
    assert "egress_available: false" in proxy.text and "password:" not in proxy.text and "pins: []" in proxy.text


def test_generic_final_profile_mesh_socks_uses_overlay_endpoint_and_credentials(tmp_path):
    h = make_harness(tmp_path, overrides={"egress": {
        "enabled": True, "hy2_host": "egress.example.test", "hy2_port": 443, "socks_port": 21080,
    }})
    client, csrf = _admin(h)
    infra_ctx = _setup_infra(h, client, csrf)
    r, _spki, _pem, _body, _jtok = _register(h, infra_ctx)
    assert r.status_code == 200, r.text
    _, proxy_pin = make_egress_cert([CTL_IP], h.now)
    staged = h.egress.post(
        "/internal/v1/egress/tls",
        json={"action": "stage", "spki_sha256": proxy_pin},
        headers=_egress_headers(h),
    )
    assert staged.status_code == 200 and staged.json()["pin_set"] == [proxy_pin], staged.text

    dev = client.post(
        "/api/v1/devices",
        json={"name": "phone-socks", "kind": "client", "platform": ""},
        headers=mutation_headers(h.admin_headers(csrf)),
    ).json()
    out = _action(h, client, csrf, dev["id"], "enroll").json()
    token = out["bundle"]["token"]
    r = h.portal.get(
        f"/sub/{token}",
        headers={"X-Forwarded-For": XFF_ADMIN, "X-OwnMesh-Bootstrap": out["bootstrap_id"]},
    )
    assert r.status_code == 200 and r.json()["phase"] == "join"
    h.runtime.fake_headscale.register_node(dev["id"], "100.64.0.11")
    assert _action(h, client, csrf, dev["id"], "recheck").json()["device"]["status"] == "active"
    assert _action(h, client, csrf, dev["id"], "set-egress", egress_pref="mesh-socks").status_code == 200
    final = h.portal.get(f"/sub/{token}", headers={"X-Forwarded-For": XFF_ADMIN}).json()
    cred = derive_egress_credential(h.runtime.master_key(), dev["id"], 1)
    assert final["egress"] == {
        "phase": "active", "type": "mesh-socks", "server": CTL_IP, "port": 21080,
        "available": True, "pins": [proxy_pin], "username": dev["id"],
        "credential_epoch": 1, "password": cred,
    }
    outbound = next(o for o in final["outbounds"] if o["tag"] == "egress")
    assert outbound == {
        "type": "mesh-socks", "tag": "egress", "server": CTL_IP, "server_port": 21080,
        "pin_set": [proxy_pin], "username": dev["id"], "credential_epoch": 1, "password": cred,
    }


def test_egress_register_validation_and_one_time_join_token(tmp_path):
    h = make_harness(tmp_path)
    client, csrf = _admin(h)
    infra_ctx = _setup_infra(h, client, csrf)
    # Join-token route requires the ops token (egress/metrics tokens are independent).
    for bearer in (None, h.service_token, h.metrics_token):
        headers = {"Content-Type": "application/json"}
        if bearer:
            headers["Authorization"] = f"Bearer {bearer}"
        r = h.ops.post("/ops/v1/egress/join-tokens", headers=headers)
        assert r.status_code == 401 and r.json()["code"] == "service_auth_failed"
    r = h.ops.post("/ops/v1/egress/join-tokens", json={}, headers=_ops_headers(h))
    assert r.status_code == 200
    jt = r.json()
    assert len(jt["token"]) == 43 and jt["expires_at"]
    assert jt["token"] not in json.dumps([dict(x._mapping) for x in []] or [])
    # Register transport requires the egress service token.
    pem, spki = make_egress_cert([CTL_IP], h.now)
    good = _register_body(_join_token(h), infra_ctx["node_id"], CTL_IP, spki, pem)
    for bearer in (None, h.ops_token, h.metrics_token):
        headers = {"Content-Type": "application/json"}
        if bearer:
            headers["Authorization"] = f"Bearer {bearer}"
        r = h.egress.post("/internal/v1/egress/register", json=good, headers=headers)
        assert r.status_code == 401 and r.json()["code"] == "service_auth_failed"
    # Validation failures never consume the join token and leave phase pending.
    def pending_and_token_untouched(token: str):
        assert _reg_row(h)["phase"] == "pending"
        with h.db.read() as conn:
            row = conn.execute(
                select(schema.egress_join_tokens).where(schema.egress_join_tokens.c.token_hash == hashlib.sha256(token.encode()).digest())
            ).first()
            assert row is not None and row._mapping["consumed_at"] is None

    # unknown join token
    r = h.egress.post("/internal/v1/egress/register", json=dict(good, join_token="A" * 43), headers=_egress_headers(h))
    assert r.status_code == 403 and r.json()["code"] == "join_token_invalid"
    # wrong spki pin (does not match certificate)
    tok = _join_token(h)
    other_pem, other_spki = make_egress_cert([CTL_IP], h.now)
    r = h.egress.post("/internal/v1/egress/register", json=dict(good, join_token=tok, spki_sha256=other_spki), headers=_egress_headers(h))
    assert r.status_code == 422 and r.json()["code"] == "validation_failed"
    pending_and_token_untouched(tok)
    # certificate SAN does not cover the declared address
    other_ip_pem, other_ip_spki = make_egress_cert(["100.64.0.99"], h.now)
    r = h.egress.post(
        "/internal/v1/egress/register",
        json=dict(good, join_token=tok, spki_sha256=other_ip_spki, certificate_pem=other_ip_pem),
        headers=_egress_headers(h),
    )
    assert r.status_code == 422 and r.json()["code"] == "validation_failed"
    pending_and_token_untouched(tok)
    # unknown Headscale node
    r = h.egress.post("/internal/v1/egress/register", json=dict(good, join_token=tok, node_id="node_unknown"), headers=_egress_headers(h))
    assert r.status_code == 409 and r.json()["code"] == "device_state_invalid"
    pending_and_token_untouched(tok)
    # node addresses differ from declared addresses (certificate itself covers both)
    multi_pem, multi_spki = make_egress_cert([CTL_IP, "100.64.0.6"], h.now)
    r = h.egress.post(
        "/internal/v1/egress/register",
        json=dict(good, join_token=tok, addresses={"ipv4": "100.64.0.6"}, certificate_pem=multi_pem, spki_sha256=multi_spki),
        headers=_egress_headers(h),
    )
    assert r.status_code == 409 and r.json()["code"] == "device_state_invalid"
    pending_and_token_untouched(tok)
    # declared addresses outside mesh.cidrs
    r = h.egress.post(
        "/internal/v1/egress/register",
        json=dict(good, join_token=tok, addresses={"ipv4": "10.0.0.5"}),
        headers=_egress_headers(h),
    )
    assert r.status_code == 422 and r.json()["code"] == "validation_failed"
    # metrics_port out of range / bad transport / unknown fields
    for patch in ({"metrics_port": 0}, {"metrics_port": 70000}, {"transport": "quic"}, {"extra": 1}, {"addresses": {"ipv4": "100.64.0.5", "ipv6": "fd7a:115c:a1e0::6"}}):
        r = h.egress.post("/internal/v1/egress/register", json=dict(good, join_token=tok, **patch), headers=_egress_headers(h))
        assert r.status_code in (409, 422), (patch, r.status_code, r.text)
    pending_and_token_untouched(tok)
    # Node belonging to a non-infrastructure device is rejected.
    client_dev = h.seed_device("plain-node", kind="client", status="active", ipv4="100.64.0.7")
    bad_node = h.runtime.fake_headscale.register_node(client_dev["id"], "100.64.0.7")
    pem7, spki7 = make_egress_cert(["100.64.0.7"], h.now)
    r = h.egress.post(
        "/internal/v1/egress/register",
        json=_register_body(_join_token(h), bad_node, "100.64.0.7", spki7, pem7),
        headers=_egress_headers(h),
    )
    assert r.status_code == 409 and r.json()["code"] == "device_state_invalid"
    # Expired join token.
    tok_expired = _join_token(h)
    with h.db.write() as conn:
        conn.execute(
            update(schema.egress_join_tokens)
            .where(schema.egress_join_tokens.c.token_hash == hashlib.sha256(tok_expired.encode()).digest())
            .values(created_at=h.now - 2000, expires_at=h.now - 100)
        )
    r = h.egress.post("/internal/v1/egress/register", json=dict(good, join_token=tok_expired), headers=_egress_headers(h))
    assert r.status_code == 403 and r.json()["code"] == "join_token_invalid"
    # Success with the still-valid earlier token and transport=hy2.
    r = h.egress.post("/internal/v1/egress/register", json=dict(good, join_token=tok, transport="hy2"), headers=_egress_headers(h))
    assert r.status_code == 200, r.text
    assert _reg_row(h)["phase"] == "active" and _reg_row(h)["transport"] == "hy2"
    # Replaying the same join token fails; previous active registration stays intact.
    r2 = h.egress.post("/internal/v1/egress/register", json=dict(good, join_token=tok), headers=_egress_headers(h))
    assert r2.status_code == 403 and r2.json()["code"] == "join_token_invalid"
    assert _reg_row(h)["phase"] == "active" and _reg_row(h)["metrics_spki_sha256"] == spki


# ---------------------------------------------------------------------------
# Egress auth
# ---------------------------------------------------------------------------


def test_egress_kick_retry_cannot_revoke_new_login(tmp_path, monkeypatch):
    import asyncio

    from app.adapters.egress_metrics import FakeEgressMetricsAdapter
    from app.services import traffic
    from app.services.traffic_transport import MetricsError

    h = make_harness(tmp_path, overrides={"egress": {"enabled": True, "hy2_host": "egress.example.test"}})
    client, csrf = _admin(h)
    def no_write():
        raise AssertionError("idle outbox acquired the SQLite writer")

    with monkeypatch.context() as m:
        m.setattr(h.db, "write", no_write)
        asyncio.run(traffic.dispatch_kicks(h.runtime))
    assert _register(h, _setup_infra(h, client, csrf))[0].status_code == 200
    with monkeypatch.context() as m:
        m.setattr(h.db, "write", no_write)
        asyncio.run(traffic.dispatch_kicks(h.runtime))
    dev, _, _ = _proxy_active(h, client, csrf)
    did = dev["id"]
    adapter = FakeEgressMetricsAdapter()
    h.runtime.egress_metrics = adapter

    def auth(epoch):
        cred = derive_egress_credential(h.runtime.master_key(), did, epoch)
        resp = h.egress.post("/internal/v1/egress/auth", headers=_egress_headers(h), json={
            "username": did, "password": cred, "protocol": "hy2",
        })
        return resp.headers.get("X-OwnMesh-Egress-Generation")

    assert auth(1) == "1"
    assert _action(h, client, csrf, did, "rotate-credential").status_code == 200
    assert auth(1) is None and auth(2) == "2"
    assert _action(h, client, csrf, did, "disable").status_code == 200
    assert auth(2) is None
    assert _action(h, client, csrf, did, "enable").status_code == 200
    assert auth(2) == "3"  # same password, new session identity
    now = h.now + 5
    monkeypatch.setattr(traffic, "now_s", lambda: now)

    async def pending(*args):
        raise MetricsError("kick_pending")

    def states():
        with h.db.read() as conn:
            jobs = schema.outbox_jobs.c
            return conn.execute(select(jobs.state, jobs.next_attempt_at).where(
                jobs.device_id == did, jobs.kind == "egress_kick",
            )).all()

    with monkeypatch.context() as m:
        m.setattr(adapter, "kick", pending)
        asyncio.run(traffic.dispatch_kicks(h.runtime))
        assert states() == [("pending", now + 1)] * 2
    now += 1
    asyncio.run(traffic.dispatch_kicks(h.runtime))
    assert states() == [("done", None)] * 2
    assert len(adapter.kicks) == 1
    assert set(json.loads(adapter.kicks[0])) == {did, f"{did}~1", f"{did}~2"}
    assert auth(2) == "3"


def test_egress_auth_credentials_rotation_disable_and_quarantine(tmp_path):
    h = make_harness(tmp_path)
    client, csrf = _admin(h)
    infra_ctx = _setup_infra(h, client, csrf)
    r, spki, pem, _, _ = _register(h, infra_ctx)
    assert r.status_code == 200
    dev, token, bid = _proxy_active(h, client, csrf)
    cred = derive_egress_credential(h.runtime.master_key(), dev["id"], 1)
    # Valid credentials on the egress listener (hy2 and socks5).
    for proto in ("hy2", "socks5"):
        out = _egress_auth(h, dev["id"], cred, protocol=proto)
        assert out == {"ok": True, "device_id": dev["id"], "epoch": 1}
    # Same endpoint is exposed on the split internal vhost with the same bearer check.
    out = _egress_auth(h, dev["id"], cred, client=h.internal)
    assert out["ok"] is True
    # invalid credentials / unknown user / non-canonical name -> 200 {ok:false}
    assert _egress_auth(h, dev["id"], "wrong-password") == {"ok": False}
    assert _egress_auth(h, "proxy-one", cred) == {"ok": False}  # names are never usernames
    assert _egress_auth(h, "dev_unknown", cred) == {"ok": False}
    # Bearer required; tokens are independent (metrics/ops tokens are not accepted).
    body = {"protocol": "hy2", "username": dev["id"], "password": cred}
    for client_ in (h.egress, h.internal):
        for bearer in (None, h.ops_token, h.metrics_token, "garbage"):
            headers = {"Content-Type": "application/json"}
            if bearer:
                headers["Authorization"] = f"Bearer {bearer}"
            r = client_.post("/internal/v1/egress/auth", json=body, headers=headers)
            assert r.status_code == 401 and r.json()["code"] == "service_auth_failed"
    # Malformed bodies -> 400 invalid_request
    for bad in (
        {"protocol": "http", "username": dev["id"], "password": cred},
        {"protocol": "hy2", "username": dev["id"]},
        {"protocol": "hy2", "username": dev["id"], "password": cred, "extra": 1},
        {"protocol": "hy2", "username": "", "password": cred},
    ):
        r = h.egress.post("/internal/v1/egress/auth", json=bad, headers=_egress_headers(h))
        assert r.status_code == 400 and r.json()["code"] == "invalid_request", bad
    # Host/forwarded headers are ignored on the egress listener.
    r = h.egress.post(
        "/internal/v1/egress/auth",
        json=body,
        headers={**_egress_headers(h), "Host": "admin.example.test", "X-Forwarded-For": "10.9.9.9"},
    )
    assert r.status_code == 200 and r.json()["ok"] is True
    # rotate-credential: epoch 2 active; old credential denied, new accepted.
    r = _action(h, client, csrf, dev["id"], "rotate-credential")
    assert r.status_code == 200 and r.json()["credential_epoch"] == 2
    assert _egress_auth(h, dev["id"], cred) == {"ok": False}
    cred2 = derive_egress_credential(h.runtime.master_key(), dev["id"], 2)
    assert cred2 != cred
    assert _egress_auth(h, dev["id"], cred2) == {"ok": True, "device_id": dev["id"], "epoch": 2}
    # disable denies authentication immediately; enable restores the active credential.
    assert _action(h, client, csrf, dev["id"], "disable").status_code == 200
    assert _egress_auth(h, dev["id"], cred2) == {"ok": False}
    assert _action(h, client, csrf, dev["id"], "enable").status_code == 200
    assert _egress_auth(h, dev["id"], cred2) == {"ok": True, "device_id": dev["id"], "epoch": 2}
    # revoke denies and marks credentials revoked.
    assert _action(h, client, csrf, dev["id"], "revoke", confirmation="proxy-one").status_code == 200
    assert _egress_auth(h, dev["id"], cred2) == {"ok": False}
    with h.db.read() as conn:
        creds = conn.execute(select(schema.egress_credentials).where(schema.egress_credentials.c.device_id == dev["id"])).all()
        assert all(c._mapping["status"] != "active" for c in creds)
    # Quarantine denies every credential (200 ok:false); register/tls are 503.
    dev2, token2, bid2 = _proxy_active(h, client, csrf, "proxy-two")
    cred3 = derive_egress_credential(h.runtime.master_key(), dev2["id"], 1)
    assert _egress_auth(h, dev2["id"], cred3)["ok"] is True
    tok_q = _join_token(h)
    ops_service.enter_quarantine(h.db, backup_id="backup_q")
    assert _egress_auth(h, dev2["id"], cred3) == {"ok": False}
    pem2, spki2 = make_egress_cert([CTL_IP], h.now)
    r = h.egress.post("/internal/v1/egress/tls", json={"action": "stage", "spki_sha256": spki2}, headers=_egress_headers(h))
    assert r.status_code == 503 and r.json()["code"] == "restore_quarantined"
    r = h.egress.post(
        "/internal/v1/egress/register",
        json=_register_body(tok_q, infra_ctx["node_id"], CTL_IP, spki2, pem2),
        headers=_egress_headers(h),
    )
    assert r.status_code == 503 and r.json()["code"] == "restore_quarantined"
    # Ops join-token creation is unavailable in quarantine as well.
    r = h.ops.post("/ops/v1/egress/join-tokens", headers=_ops_headers(h))
    assert r.status_code == 503 and r.json()["code"] == "restore_quarantined"


# ---------------------------------------------------------------------------
# Egress TLS pin staging / retirement
# ---------------------------------------------------------------------------


def test_egress_tls_pin_stage_retire_and_profile_pins(tmp_path):
    h = make_harness(tmp_path, overrides={"egress": {
        "enabled": True, "hy2_host": "egress.example.test", "hy2_port": 443, "socks_port": 21080,
    }})
    client, csrf = _admin(h)
    infra_ctx = _setup_infra(h, client, csrf)
    # Before registration, TLS pin actions are rejected with 409 device_state_invalid.
    pem1, spki1 = make_egress_cert([CTL_IP], h.now)
    r = h.egress.post("/internal/v1/egress/tls", json={"action": "stage", "spki_sha256": spki1}, headers=_egress_headers(h))
    assert r.status_code == 409 and r.json()["code"] == "device_state_invalid"
    r, metrics_pin, _, _, _ = _register(h, infra_ctx)
    assert r.status_code == 200
    r = h.egress.post("/internal/v1/egress/tls", json={"action": "stage", "spki_sha256": spki1},
                      headers=_egress_headers(h))
    assert r.status_code == 200 and r.json()["pin_set"] == [spki1]
    assert _reg_row(h)["metrics_spki_sha256"] == metrics_pin
    # Re-registration keeps verified proxy identity only on the same node.
    fresh, metrics_pin, *_ = _register(h, infra_ctx)
    assert fresh.status_code == 200
    assert _reg_row(h)["metrics_spki_sha256"] == metrics_pin
    assert _reg_row(h)["spki_sha256"] == spki1
    # Create a proxy_only device to observe pins in its rendered profile.
    dev, token, bid = _proxy_active(h, client, csrf)
    def profile_pins() -> list[str]:
        r = h.portal.get(f"/sub/{token}", headers={"X-Forwarded-For": XFF_ADMIN})
        assert r.status_code == 200
        text = r.content.decode()
        # parse YAML block list under "pins:"
        lines = text.splitlines()
        idx = lines.index("pins:")
        assert idx >= 0
        out = []
        for line in lines[idx + 1 :]:
            if line.startswith("  - "):
                out.append(json.loads(line[4:]))
            else:
                break
        return out

    assert profile_pins() == [spki1]
    # Stage a second pin: both pins accepted during rotation, subscription_rev bumped.
    pem2, spki2 = make_egress_cert([CTL_IP], h.now)
    with h.db.read() as conn:
        rev_before = json.loads(conn.execute(select(schema.settings.c.value).where(schema.settings.c.key == "subscription_rev")).scalar())
    r = h.egress.post("/internal/v1/egress/tls", json={"action": "stage", "spki_sha256": spki2}, headers=_egress_headers(h))
    assert r.status_code == 200, r.text
    out = r.json()
    assert out == {"pin_set": [spki1, spki2], "subscription_rev": rev_before + 1}
    assert profile_pins() == [spki1, spki2]
    with h.db.read() as conn:
        pins = {p._mapping["spki_sha256"]: p._mapping["status"] for p in conn.execute(select(schema.egress_tls_pins)).all()}
    assert pins == {spki1: "active", spki2: "staged"}
    _, spki3 = make_egress_cert([CTL_IP], h.now)
    third = {"action": "stage", "spki_sha256": spki3}
    r = h.egress.post("/internal/v1/egress/tls", json=third, headers=_egress_headers(h))
    assert r.status_code == 409 and r.json()["code"] == "device_state_invalid"
    assert profile_pins() == [spki1, spki2]
    assert reap_once(h.runtime)["egress_tls_pins"] == 0
    # Staging the same pin again is idempotent and does not bump subscription_rev.
    r = h.egress.post("/internal/v1/egress/tls", json={"action": "stage", "spki_sha256": spki2}, headers=_egress_headers(h))
    assert r.status_code == 200 and r.json()["pin_set"] == [spki1, spki2] and r.json()["subscription_rev"] == rev_before + 1
    # Retire the old active pin after propagation: the remaining pin becomes selected/active.
    reg_before = _reg_row(h)
    assert reg_before["spki_sha256"] == spki1
    r = h.egress.post("/internal/v1/egress/tls", json={"action": "retire", "spki_sha256": spki1}, headers=_egress_headers(h))
    assert r.status_code == 200, r.text
    assert r.json() == {"pin_set": [spki2], "subscription_rev": rev_before + 2}
    assert profile_pins() == [spki2]
    reg_after = _reg_row(h)
    assert reg_after["spki_sha256"] == spki2 and json.loads(reg_after["pin_set_json"]) == [spki2]
    with h.db.read() as conn:
        pins = {p._mapping["spki_sha256"]: p._mapping["status"] for p in conn.execute(select(schema.egress_tls_pins)).all()}
    assert pins == {spki1: "retired", spki2: "active"}
    # Refuses to remove the last active pin.
    r = h.egress.post("/internal/v1/egress/tls", json={"action": "retire", "spki_sha256": spki2}, headers=_egress_headers(h))
    assert r.status_code == 409 and r.json()["code"] == "device_state_invalid"
    assert json.loads(_reg_row(h)["pin_set_json"]) == [spki2]
    # Retiring an unknown pin / bad action / malformed pin / missing auth.
    r = h.egress.post("/internal/v1/egress/tls", json={"action": "retire", "spki_sha256": spki1}, headers=_egress_headers(h))
    assert r.status_code == 400 and r.json()["code"] == "invalid_request"
    r = h.egress.post("/internal/v1/egress/tls", json={"action": "bogus", "spki_sha256": spki2}, headers=_egress_headers(h))
    assert r.status_code == 400
    r = h.egress.post("/internal/v1/egress/tls", json={"action": "stage", "spki_sha256": "short"}, headers=_egress_headers(h))
    assert r.status_code == 422 and r.json()["code"] == "validation_failed"
    r = h.egress.post("/internal/v1/egress/tls", json={"action": "stage", "spki_sha256": spki1}, headers={"Content-Type": "application/json"})
    assert r.status_code == 401 and r.json()["code"] == "service_auth_failed"
    # Once the old pin is retired the next rotation can start, even as the
    # reaper removes the retired key. Neither advertised key is pruned.
    r = h.egress.post("/internal/v1/egress/tls", json=third, headers=_egress_headers(h))
    assert r.status_code == 200 and r.json()["subscription_rev"] == rev_before + 3
    assert reap_once(h.runtime)["egress_tls_pins"] == 1
    assert profile_pins() == [spki2, spki3]
    with h.db.read() as conn:
        tls = schema.egress_tls_pins.c
        assert dict(conn.execute(select(tls.spki_sha256, tls.status)).all()) == {spki2: "active", spki3: "staged"}


def test_registration_does_not_inherit_a_different_nodes_proxy_key(tmp_path):
    h = make_harness(tmp_path)
    client, csrf = _admin(h)
    first = _setup_infra(h, client, csrf)
    second = _setup_infra(h, client, csrf, ip="100.64.0.33", name="other-node")
    assert _register(h, first)[0].status_code == 200
    _, pin = make_egress_cert([CTL_IP], h.now)
    stage = h.egress.post("/internal/v1/egress/tls", json={"action": "stage", "spki_sha256": pin},
                          headers=_egress_headers(h))
    assert stage.status_code == 200
    assert _register(h, second)[0].status_code == 200
    assert _reg_row(h)["spki_sha256"] is None
    assert json.loads(_reg_row(h)["pin_set_json"]) == []


# ---------------------------------------------------------------------------
# Ops health / readiness / metrics
# ---------------------------------------------------------------------------


def test_ops_health_ready_metrics_and_listener_isolation(tmp_path):
    h = make_harness(tmp_path)
    r = h.ops.get("/healthz")
    assert r.status_code == 200 and r.json()["status"] == "ok"
    r = h.ops.get("/readyz")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "ok" and body["mode"] == "normal"
    assert body["schema_version"] == head_revision()
    deps = body["dependencies"]
    assert deps["database"] == "ok" and deps["signing"] == "ok"
    assert deps["egress"] == {"phase": "pending"}
    assert deps["inventory"]["revision"] == 0 and deps["inventory"]["stale"] is False
    r = h.ops.get("/metrics")
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/plain")
    text = r.text
    assert 'ownmesh_info{version="1.0.0"} 1' in text
    assert 'ownmesh_egress_phase{phase="pending"} 1' in text
    assert "ownmesh_inventory_rev 0" in text
    assert "ownmesh_quarantined 0" in text
    assert "ownmesh_audit_rows_total" in text
    # Ops endpoints live only on the ops listener; management routes are absent from UDS apps.
    for client_ in (h.egress, h.internal, h.portal, h.admin):
        assert client_.get("/healthz", headers={"X-Forwarded-For": XFF_ADMIN}).status_code == 404
        assert client_.get("/readyz").status_code == 404
        assert client_.get("/metrics").status_code == 404
    for path in ("/healthz", "/readyz", "/metrics"):
        assert h.ops.post(path).status_code == 405
    # Ops mutating routes need the ops bearer token.
    for path, payload in (
        ("/ops/v1/maintenance/freeze", {"freeze_id": "a" * 32}),
        ("/ops/v1/maintenance/thaw", {"freeze_id": "a" * 32}),
    ):
        for bearer in (None, h.service_token, h.metrics_token, "bad"):
            headers = {"Content-Type": "application/json"}
            if bearer:
                headers["Authorization"] = f"Bearer {bearer}"
            r = h.ops.post(path, json=payload, headers=headers)
            assert r.status_code == 401 and r.json()["code"] == "service_auth_failed", (path, bearer)
    r = h.ops.post("/ops/v1/egress/join-tokens", headers={"Authorization": "Bearer wrong"})
    assert r.status_code == 401
    # Ops routes are absent from the egress listener and UDS apps.
    r = h.egress.post("/ops/v1/egress/join-tokens", json={}, headers=_ops_headers(h))
    assert r.status_code == 404
    r = h.admin.post("/ops/v1/egress/join-tokens", json={}, headers=_ops_headers(h))
    assert r.status_code == 404
    # Egress endpoints are absent from the ops listener.
    for path in ("/internal/v1/egress/auth", "/internal/v1/egress/register", "/internal/v1/egress/tls"):
        assert h.ops.post(path, json={}, headers=_egress_headers(h)).status_code == 404


def test_readyz_quarantined_mode(tmp_path):
    h = make_harness(tmp_path)
    ops_service.enter_quarantine(h.db, backup_id="backup_ready")
    assert h.ops.get("/healthz").status_code == 200
    r = h.ops.get("/readyz")
    assert r.status_code == 503
    body = r.json()
    assert body["status"] == "not_ready" and body["mode"] == "quarantined"
    assert body["restore"]["backup_id"] == "backup_ready" and body["restore"]["restored_at"]
    assert h.ops.get("/metrics").status_code == 200 and "ownmesh_quarantined 1" in h.ops.get("/metrics").text


# ---------------------------------------------------------------------------
# Maintenance freeze / thaw
# ---------------------------------------------------------------------------


def test_maintenance_freeze_blocks_mutations_while_reads_and_ops_continue(tmp_path):
    h = make_harness(tmp_path)
    client, csrf = _admin(h)
    # Prepare an active overlay device/token and a pending proxy_only enrollment for consumption tests.
    dev = client.post("/api/v1/devices", json={"name": "phone-z", "kind": "client", "platform": ""}, headers=mutation_headers(h.admin_headers(csrf))).json()
    out = _action(h, client, csrf, dev["id"], "enroll").json()
    pending_dev = client.post("/api/v1/devices", json={"name": "proxy-z", "kind": "proxy_only", "platform": "linux"}, headers=mutation_headers(h.admin_headers(csrf))).json()
    pending_out = _action(h, client, csrf, pending_dev["id"], "enroll").json()
    # Active device with an already-activated token (fresh profile reads stay available).
    h.runtime.fake_headscale.register_node(dev["id"], "100.64.0.11")
    assert _action(h, client, csrf, dev["id"], "recheck").json()["device"]["status"] == "active"
    consumed = h.portal.get(f"/sub/{out['bundle']['token']}", headers={"X-Forwarded-For": XFF_ADMIN, "X-OwnMesh-Bootstrap": out["bootstrap_id"]})
    assert consumed.status_code == 200
    # Egress infra + registration setup for auth during freeze.
    infra_ctx = _setup_infra(h, client, csrf)
    r, spki, pem, _, _ = _register(h, infra_ctx)
    assert r.status_code == 200
    # Freeze validation
    fid = secrets.token_hex(16)
    for bad, status in (
        ({"freeze_id": "XYZ"}, 400),
        ({"freeze_id": fid, "ttl_s": 59}, 422),
        ({"freeze_id": fid, "ttl_s": 601}, 422),
        ({"freeze_id": fid, "extra": 1}, 422),
    ):
        r = h.ops.post("/ops/v1/maintenance/freeze", json=bad, headers=_ops_headers(h))
        assert r.status_code == status, (bad, r.text)
    r = h.ops.post("/ops/v1/maintenance/freeze", json={"freeze_id": fid, "ttl_s": 60}, headers=_ops_headers(h))
    assert r.status_code == 200, r.text
    fz = r.json()
    assert fz["freeze_id"] == fid
    assert iso_ts_to_epoch(fz["expires_at"]) - h.now <= 60
    assert fz["schema_version"] == head_revision()
    assert "inventory" in fz["high_water"]["targets"] or fz["high_water"]["targets"] == {}
    assert isinstance(fz["high_water"]["subjects"], dict)
    assert h.runtime.hub.suspended is True
    with h.db.read() as conn:
        setting = json.loads(conn.execute(select(schema.settings.c.value).where(schema.settings.c.key == "maintenance_freeze")).scalar())
        assert setting["freeze_id"] == fid
        mrow = conn.execute(select(schema.maintenance).where(schema.maintenance.c.id == 1)).first()._mapping
        assert mrow["freeze_id"] == fid and mrow["expires_at"] > h.now
    # Hub publication is paused while frozen.
    assert h.runtime.hub.publish(["inventory"], {"inventory": 1}) is None

    # --- Mutations return 503 maintenance_in_progress with Retry-After 5 ----------------
    cases = [
        ("POST", "/api/v1/devices", {"name": "blocked-dev", "kind": "client"}, h.admin_headers(csrf)),
        ("PATCH", f"/api/v1/devices/{pending_dev['id']}", {"display_title": "x"}, h.admin_headers(csrf)),
        ("DELETE", f"/api/v1/devices/{pending_dev['id']}", None, h.admin_headers(csrf)),
        ("POST", "/api/v1/session/step-up", {"password": h.admin_password}, h.admin_headers(csrf)),
        ("DELETE", "/api/v1/session", None, h.admin_headers(csrf)),
        ("PUT", "/api/v1/access/rules/phone-a/phone-z", {"remote": "view", "files": "read"}, h.admin_headers(csrf)),
        ("POST", "/api/v1/pairing/challenge", {"purpose": "register"}, h.admin_headers(csrf)),
    ]
    for method, path, payload, headers in cases:
        kwargs = {"headers": headers}
        if payload is not None:
            kwargs["json"] = payload
        r = client.request(method, path, **kwargs)
        assert r.status_code == 503, (method, path, r.status_code, r.text)
        assert r.json()["code"] == "maintenance_in_progress"
        assert r.headers["Retry-After"] == "5"
        assert r.headers["content-type"].startswith("application/problem+json")
    # No device was created / renamed by the blocked mutations.
    assert client.get("/api/v1/devices/blocked-dev", headers={"X-Forwarded-For": XFF_ADMIN}).status_code == 404
    assert client.get(f"/api/v1/devices/{pending_dev['id']}", headers={"X-Forwarded-For": XFF_ADMIN}).json()["presentation"]["title"] == "proxy-z"
    # Portal bootstrap consumption is a mutation -> 503; token stays unactivated and bundle issued.
    r = h.portal.get(f"/sub/{pending_out['bundle']['token']}", headers={"X-Forwarded-For": XFF_ADMIN, "X-OwnMesh-Bootstrap": pending_out["bootstrap_id"]})
    assert r.status_code == 503 and r.json()["code"] == "maintenance_in_progress"
    with h.db.read() as conn:
        brow = conn.execute(select(schema.bootstrap_bundles).where(schema.bootstrap_bundles.c.bootstrap_id == pending_out["bootstrap_id"])).first()._mapping
        assert brow["status"] == "issued" and brow["erased_at"] is None
        trow = conn.execute(
            select(schema.subscription_tokens).where(schema.subscription_tokens.c.token_hash == hashlib.sha256(pending_out["bundle"]["token"].encode()).digest())
        ).first()._mapping
        assert trow["activated_at"] is None
    # Egress register/TLS staging are mutations -> 503 (auth still uses bearer check first).
    pem2, spki2 = make_egress_cert([CTL_IP], h.now)
    r = h.egress.post("/internal/v1/egress/tls", json={"action": "stage", "spki_sha256": spki2}, headers=_egress_headers(h))
    assert r.status_code == 503 and r.json()["code"] == "maintenance_in_progress"
    r = h.egress.post(
        "/internal/v1/egress/register",
        json=_register_body(_join_token_in_freeze(h), infra_ctx["node_id"], CTL_IP, spki2, pem2),
        headers=_egress_headers(h),
    )
    assert r.status_code == 503 and r.json()["code"] == "maintenance_in_progress"
    # Egress auth remains available (checks still work while frozen).
    proxy_dev, _, _ = _proxy_active_before_freeze(h, pending_dev["id"])
    cred = derive_egress_credential(h.runtime.master_key(), proxy_dev, 1)
    assert _egress_auth(h, proxy_dev, cred)["ok"] is True

    # --- Reads, health, metrics, ops and host-policy stay available ----------------------
    assert client.get("/api/v1/devices", headers={"X-Forwarded-For": XFF_ADMIN}).status_code == 200
    assert client.get("/api/v1/session", headers={"X-Forwarded-For": XFF_ADMIN}).json()["authenticated"] is True
    assert client.get("/api/v1/overview", headers={"X-Forwarded-For": XFF_ADMIN}).status_code == 200
    r = h.portal.get(f"/sub/{out['bundle']['token']}", headers={"X-Forwarded-For": XFF_ADMIN})
    assert r.status_code == 200 and r.json()["phase"] == "final"
    assert h.ops.get("/healthz").status_code == 200
    assert h.ops.get("/readyz").status_code == 200
    assert h.ops.get("/metrics").status_code == 200
    assert client.get("/api/v1/inventory", headers={"X-Forwarded-For": XFF_ADMIN}).status_code == 200
    # Renew with the same freeze_id returns updated expiry; a different id conflicts.
    r = h.ops.post("/ops/v1/maintenance/freeze", json={"freeze_id": fid, "ttl_s": 120}, headers=_ops_headers(h))
    assert r.status_code == 200 and r.json()["freeze_id"] == fid
    assert iso_ts_to_epoch(r.json()["expires_at"]) > iso_ts_to_epoch(fz["expires_at"])
    other = secrets.token_hex(16)
    r = h.ops.post("/ops/v1/maintenance/freeze", json={"freeze_id": other}, headers=_ops_headers(h))
    assert r.status_code == 409 and r.json()["code"] == "conflict"
    # Thaw with the wrong id conflicts; matching thaw resumes service.
    r = h.ops.post("/ops/v1/maintenance/thaw", json={"freeze_id": other}, headers=_ops_headers(h))
    assert r.status_code == 409 and r.json()["code"] == "conflict"
    assert client.post("/api/v1/devices", json={"name": "still-frozen", "kind": "client"}, headers=mutation_headers(h.admin_headers(csrf))).status_code == 503
    r = h.ops.post("/ops/v1/maintenance/thaw", json={"freeze_id": fid}, headers=_ops_headers(h))
    assert r.status_code == 200 and r.json()["thawed"] is True and r.json()["was_frozen"] is True
    assert h.runtime.hub.suspended is False
    with h.db.read() as conn:
        assert conn.execute(select(schema.maintenance.c.freeze_id).where(schema.maintenance.c.id == 1)).scalar() is None
        assert conn.execute(select(schema.settings.c.key).where(schema.settings.c.key == "maintenance_freeze")).first() is None
        actions = [r._mapping["action"] for r in conn.execute(select(schema.audit_log)).all()]
        assert "maintenance-freeze" in actions and "maintenance-thaw" in actions
    # Mutations work again.
    r = client.post("/api/v1/devices", json={"name": "after-thaw", "kind": "client"}, headers=mutation_headers(h.admin_headers(csrf)))
    assert r.status_code == 201, r.text
    r = h.portal.get(f"/sub/{pending_out['bundle']['token']}", headers={"X-Forwarded-For": XFF_ADMIN, "X-OwnMesh-Bootstrap": pending_out["bootstrap_id"]})
    assert r.status_code == 200
    r = h.egress.post("/internal/v1/egress/tls", json={"action": "stage", "spki_sha256": spki2}, headers=_egress_headers(h))
    assert r.status_code == 200 and spki2 in r.json()["pin_set"]
    # Thawing again is idempotent success.
    r = h.ops.post("/ops/v1/maintenance/thaw", json={"freeze_id": fid}, headers=_ops_headers(h))
    assert r.status_code == 200 and r.json()["was_frozen"] is False


def _join_token_in_freeze(h: Harness) -> str:
    return _join_token(h)


def _proxy_active_before_freeze(h: Harness, proxy_device_id: str) -> tuple[str, None, None]:
    """Activate a proxy_only device directly (its enroll bundle consumption predates freeze)."""

    now = h.now
    with h.db.write() as conn:
        conn.execute(update(schema.devices).where(schema.devices.c.id == proxy_device_id).values(status="active", updated_at=now))
        conn.execute(
            schema.egress_credentials.insert().values(
                device_id=proxy_device_id, epoch=1, algorithm="hkdf-sha256-v1", status="active", created_at=now, retired_at=None
            )
        )
    return proxy_device_id, None, None


def test_maintenance_freeze_expiry_and_startup_clear(tmp_path):
    h = make_harness(tmp_path)
    client, csrf = _admin(h)
    fid = secrets.token_hex(16)
    r = h.ops.post("/ops/v1/maintenance/freeze", json={"freeze_id": fid, "ttl_s": 60}, headers=_ops_headers(h))
    assert r.status_code == 200
    # Simulate the freeze expiring: the request path clears it with an audit event.
    past = h.now - 5
    with h.db.write() as conn:
        conn.execute(update(schema.maintenance).where(schema.maintenance.c.id == 1).values(expires_at=past))
        conn.execute(
            update(schema.settings)
            .where(schema.settings.c.key == "maintenance_freeze")
            .values(value=json.dumps({"freeze_id": fid, "expires_at": past}))
        )
    r = client.post("/api/v1/devices", json={"name": "expired-freeze-ok", "kind": "client"}, headers=mutation_headers(h.admin_headers(csrf)))
    assert r.status_code == 201, r.text
    assert h.runtime.hub.suspended is False
    with h.db.read() as conn:
        assert conn.execute(select(schema.settings.c.key).where(schema.settings.c.key == "maintenance_freeze")).first() is None
        actions = [r._mapping["action"] for r in conn.execute(select(schema.audit_log)).all()]
        assert "maintenance-freeze-expired" in actions
    # Thaw after expiry is idempotent success (already cleared).
    r = h.ops.post("/ops/v1/maintenance/thaw", json={"freeze_id": fid}, headers=_ops_headers(h))
    assert r.status_code == 200 and r.json()["was_frozen"] is False
    # Startup clears a freeze left behind by a crashed helper, with audit.
    fid2 = secrets.token_hex(16)
    assert h.ops.post("/ops/v1/maintenance/freeze", json={"freeze_id": fid2}, headers=_ops_headers(h)).status_code == 200
    assert client.post("/api/v1/devices", json={"name": "blocked", "kind": "client"}, headers=mutation_headers(h.admin_headers(csrf))).status_code == 503
    h2 = reopen_harness(h)
    h.runtime.close()
    assert h2.runtime.startup_freeze_cleared is True
    assert h2.runtime.hub.suspended is False
    with h2.db.read() as conn:
        assert conn.execute(select(schema.maintenance.c.freeze_id).where(schema.maintenance.c.id == 1)).scalar() is None
        actions = [r._mapping["action"] for r in conn.execute(select(schema.audit_log)).all()]
        assert "maintenance-freeze-cleared" in actions
    c2 = h2.fresh_uds_client("admin.example.test")
    login2 = h2.admin_login(client=c2)
    r = c2.post("/api/v1/devices", json={"name": "after-restart", "kind": "client"}, headers=mutation_headers(h2.admin_headers(login2["csrf"])))
    assert r.status_code == 201, r.text
