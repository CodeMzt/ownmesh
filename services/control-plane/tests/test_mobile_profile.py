"""Mobile enrollment, profile rendering and rollback across the actual portal gate."""

import base64
import hmac
import json
from concurrent.futures import ThreadPoolExecutor

import pytest
from sqlalchemy import select, update
from support import make_harness, make_settings, mutation_headers

from app.db import schema
from app.domain.crypto import b64url_encode
from app.errors import ProblemError
from app.services import bundles, egress, mobile_profile

CONTROL = "100.64.0.1"
PHONE = "100.64.0.16"
IPV6 = "fd7a:115c:a1e0::10"
CONFIG = {
    "subscription": {"resolver_ip": "1.1.1.1", "refresh_interval_s": 1800},
    "egress": {"enabled": True, "hy2_host": "exit.example.test", "hy2_port": 8443, "socks_port": 22080},
}


def _issue(h, platform, *, control=True):
    h.seed_active_admin_source()
    if control:
        h.seed_device("controller", kind="infrastructure", ipv4=CONTROL)
    headers = h.admin_headers(h.admin_login()["csrf"])
    r = h.admin.post("/api/v1/devices", json={"name": "phone-b", "kind": "client", "platform": platform},
                     headers=mutation_headers(headers))
    assert r.status_code == 201
    did = r.json()["id"]

    def action(name, **fields):
        result = h.admin.post(f"/api/v1/devices/{did}/actions", json={"action": name, **fields}, headers=mutation_headers(headers))
        assert result.status_code == 200
        return result.json()

    return did, action, action("enroll")["bundle"]


def _fetch(h, bundle, first=False, **headers):
    if first:
        headers["X-OwnMesh-Bootstrap"] = bundle["bootstrap_id"]
    return h.portal.get("/sub/" + bundle["token"], headers=headers)


def _assert_unspent(h, bundle):
    with h.db.read() as conn:
        b = conn.execute(select(schema.bootstrap_bundles).where(
            schema.bootstrap_bundles.c.bootstrap_id == bundle["bootstrap_id"])).one()
        assert b.status == "issued" and b.consumed_at is None
        assert b.bundle_ciphertext is not None and b.membership_key_enc is not None
        assert conn.execute(select(schema.subscription_tokens.c.activated_at).where(
            schema.subscription_tokens.c.device_id == bundle["device"]["id"])).one()[0] is None
        assert not conn.scalar(select(schema.audit_log.c.seq).where(schema.audit_log.c.action == "bootstrap-consume"))


@pytest.mark.parametrize(("platform", "ipv6"), [("android", IPV6), ("harmony", None), ("HarmonyOS", IPV6)])
def test_mobile_join_poll_final_and_reauth(tmp_path, platform, ipv6):
    h = make_harness(tmp_path, overrides=CONFIG)
    did, action, bundle = _issue(h, platform)
    r = h.portal.head("/sub/" + bundle["token"], headers={"X-OwnMesh-Bootstrap": bundle["bootstrap_id"]})
    assert r.status_code == 403
    _assert_unspent(h, bundle)
    first = _fetch(h, bundle, True, **{"If-None-Match": "*"})
    assert first.status_code == 200
    profile = first.json()
    assert set(profile) == {"profile", "endpoints", "inbounds", "outbounds", "dns", "route"}
    info = profile["profile"]
    assert info["phase"] == "join" and info["kind"] == "mobile" and info["device_id"] == did
    assert info["refresh_interval_seconds"] == 1800 and info["schema_version"] == 1
    assert not info["egress_available"]
    endpoint, = profile["endpoints"]
    assert endpoint["type"] == "tailscale" and endpoint["tag"] == "overlay"
    assert endpoint["control_url"] == bundle["headscale_url"]
    assert endpoint["state_directory"] == "mesh/" + did
    assert hmac.compare_digest(endpoint["auth_key"], bundle["membership_key"])
    assert endpoint["domain_resolver"] == profile["dns"]["servers"][0]["tag"] == "bootstrap-dns"
    assert profile["dns"]["servers"][0]["server"] == CONFIG["subscription"]["resolver_ip"]
    tun, = profile["inbounds"]
    assert tun["stack"] == "gvisor"
    assert tun["address"] == info["vpn"]["ipv4_cidr"] == [bundles.link_address(did) + "/32"]
    assert not tun["auto_route"] and not tun["strict_route"] and "route_address" not in tun
    assert not info["vpn"]["dns4"] and not info["vpn"]["dns6"]
    assert profile["route"] == {"rules": [], "final": "direct"}
    assert profile["outbounds"] == [{"tag": "direct", "type": "direct"}]
    assert _fetch(h, bundle, True).status_code == 409
    waiting = _fetch(h, bundle)
    assert waiting.json()["profile"]["phase"] == "join"
    assert waiting.json()["inbounds"][0]["stack"] == "gvisor"
    assert "auth_key" not in waiting.json()["endpoints"][0]
    assert waiting.headers["etag"] != first.headers["etag"]
    h.runtime.fake_headscale.register_node(did, PHONE, ipv6)
    action("recheck")
    final = _fetch(h, bundle)
    assert final.status_code == 200 and final.headers["etag"] != waiting.headers["etag"]
    document = final.json()
    info = document["profile"]
    assert info["phase"] == "final" and not info["egress_available"]
    assert document["endpoints"][0]["state_directory"] == endpoint["state_directory"]
    assert "auth_key" not in document["endpoints"][0]
    assert document["outbounds"] == [{"type": "direct", "tag": "direct"}]
    tun, = document["inbounds"]
    assert tun["stack"] == "gvisor"
    vpn = info["vpn"]
    assert tun["address"] == vpn["ipv4_cidr"] + vpn["ipv6_cidr"]
    assert tun["address"] == [PHONE + "/32"] + ([IPV6 + "/128"] if ipv6 else [])
    assert tun["auto_route"] and tun["strict_route"] and tun["mtu"] == vpn["mtu"] == 1280
    assert tun["route_address"] == ["0.0.0.0/0"] + (["::/0"] if ipv6 else [])
    assert tun["dns_address"] == vpn["dns4"] == [CONTROL]
    assert document["dns"]["servers"][1]["predefined"] == {r["name"]: [r["address"]] for r in bundle["dns_rules"]}
    rules = document["route"]["rules"]
    assert rules[0] == {"action": "hijack-dns", "port": 53}
    assert rules[1] == {"action": "route", "outbound": "overlay", "ip_cidr": h.settings.mesh.cidrs}
    assert rules[2]["outbound"] == "direct" and rules[3]["action"] == "reject"
    assert document["route"]["final"] == "direct"
    assert document["route"]["default_domain_resolver"] == document["dns"]["final"] == "bootstrap-dns"
    assert _fetch(h, bundle, **{"If-None-Match": final.headers["etag"]}).status_code == 304
    rotated = action("rotate-token")["bundle"]
    assert _fetch(h, bundle).status_code == 404
    assert _fetch(h, rotated).status_code == 403
    assert _fetch(h, rotated, True).content == final.content


def test_unavailable_or_changed_trust_never_consumes(tmp_path):
    h = make_harness(tmp_path)
    _, _, bundle = _issue(h, "android")
    # A resolver cannot be selected from the physical network by the template.
    for resolver in ("", "127.0.0.1", "169.254.169.254"):
        h.settings.subscription.resolver_ip = resolver
        failed = _fetch(h, bundle, True)
        assert failed.status_code == 503 and failed.json()["code"] == "subscription_template_unavailable"
        _assert_unspent(h, bundle)
    h.settings.subscription.resolver_ip = "1.1.1.1"
    with h.db.write() as conn:
        conn.execute(update(schema.devices).where(schema.devices.c.kind == "infrastructure").values(ipv4="100.64.0.6"))
    assert _fetch(h, bundle, True).status_code == 503
    _assert_unspent(h, bundle)
    with h.db.write() as conn:
        conn.execute(update(schema.devices).where(schema.devices.c.kind == "infrastructure").values(ipv4=CONTROL))
    assert _fetch(h, bundle, True).status_code == 200


def test_no_signed_hosts_or_mutated_bundle_cannot_be_redeemed(tmp_path):
    h = make_harness(tmp_path, overrides=CONFIG)
    _, _, bundle = _issue(h, "harmony", control=False)
    assert _fetch(h, bundle, True).status_code == 503
    h.seed_device("controller", kind="infrastructure", ipv4=CONTROL)
    assert _fetch(h, bundle, True).status_code == 503
    _assert_unspent(h, bundle)
    with h.db.write() as conn:
        conn.execute(update(schema.bootstrap_bundles).values(bundle_sha256=bytes(32)))
    assert _fetch(h, bundle, True).status_code == 403
    _assert_unspent(h, bundle)


def test_concurrent_redemptions_return_exactly_one_key(tmp_path):
    h = make_harness(tmp_path, overrides=CONFIG)
    _, _, bundle = _issue(h, "android")

    def redeem(_):
        try:
            response = bundles.handle_subscription(h.runtime, bundle["token"], bundle["bootstrap_id"], request_id="")
        except ProblemError as exc:
            return exc.code
        return "issued" if "auth_key" in json.loads(response["body"])["endpoints"][0] else "missing"

    with ThreadPoolExecutor(max_workers=4) as pool:
        outcomes = list(pool.map(redeem, range(6)))
    assert outcomes.count("issued") == 1 and outcomes.count("bootstrap_consumed") == 5


def test_mobile_egress_pins_selection_and_derived_credentials(tmp_path):
    h = make_harness(tmp_path, overrides=CONFIG)
    did, action, bundle = _issue(h, "android")
    assert _fetch(h, bundle, True).status_code == 200
    h.runtime.fake_headscale.register_node(did, PHONE)
    action("recheck")
    metrics = b64url_encode(bytes([33])*32)
    raw = [bytes([255])*32, bytes([254])*32]
    pins = [b64url_encode(data) for data in raw]
    with h.db.write() as conn:
        conn.execute(update(schema.egress_registration).values(
            node_id="11", metrics_url=f"https://{CONTROL}:9100/traffic", metrics_port=9100,
            metrics_spki_sha256=metrics, addresses_json=json.dumps([CONTROL]), phase="active",
            registered_at=h.now, transport="both", pin_set_json=json.dumps([metrics]),
        ))
    pending = _fetch(h, bundle)
    assert not pending.json()["profile"]["egress_available"]
    with h.db.write() as conn:
        conn.execute(update(schema.egress_registration).values(spki_sha256=pins[0], pin_set_json=json.dumps(pins)))
    active = _fetch(h, bundle)
    assert active.status_code == 200 and active.headers["etag"] != pending.headers["etag"]
    document = active.json()
    assert document["profile"]["egress_available"] and document["route"]["final"] == "egress"
    assert document["route"]["default_domain_resolver"] == "tunnel-dns"
    assert document["dns"]["final"] == "tunnel-dns" and document["dns"]["servers"][-1]["detour"] == "egress"
    _, hy2, socks, selector = document["outbounds"]
    assert selector == {"type": "selector", "tag": "egress", "outbounds": ["egress-hy2", "egress-socks"],
                        "default": "egress-hy2"}
    assert hy2["type"] == "hysteria2" and hy2["server_port"] == 8443
    assert hy2["tls"] == {"enabled": True, "server_name": "exit.example.test",
                          "certificate_public_key_sha256": [base64.b64encode(pin).decode() for pin in raw]}
    assert hy2["server"] == hy2["tls"]["server_name"]
    assert socks["detour"] == "overlay" and socks["server"] == CONTROL and socks["server_port"] == 22080
    assert socks["username"] == did
    assert hmac.compare_digest(hy2["password"], did + ":" + socks["password"])
    auth = {"username": did, "password": socks["password"]}
    for proto in ("hy2", "socks5"):
        assert egress.egress_auth(h.runtime, {**auth, "protocol": proto})["ok"]
    action("set-egress", egress_pref="mesh-socks")
    socks_profile = _fetch(h, bundle)
    assert socks_profile.json()["outbounds"][-1]["default"] == "egress-socks"
    with h.db.write() as conn:
        conn.execute(update(schema.egress_registration).values(transport="hy2"))
    changed = _fetch(h, bundle, **{"If-None-Match": socks_profile.headers["etag"]})
    assert changed.status_code == 200
    assert changed.json()["outbounds"][-1]["outbounds"] == ["egress-hy2"]
    assert changed.json()["outbounds"][-1]["default"] == "egress-hy2"
    with h.db.write() as conn:
        conn.execute(update(schema.egress_registration).values(transport="both"))
    action("rotate-credential")
    assert not egress.egress_auth(h.runtime, {**auth, "protocol": "hy2"})["ok"]
    rotated = _fetch(h, bundle)
    assert rotated.headers["etag"] != active.headers["etag"]
    assert not hmac.compare_digest(rotated.json()["outbounds"][1]["password"], hy2["password"])
    for bad in ([pins[0], "invalid"], [*pins, b64url_encode(bytes(32))]):
        with h.db.write() as conn:
            conn.execute(update(schema.egress_registration).values(pin_set_json=json.dumps(bad)))
        failed = _fetch(h, bundle)
        assert failed.status_code == 503 and failed.json()["code"] == "subscription_template_unavailable"


def test_bad_address_or_state_directory_fails_closed(tmp_path):
    settings = make_settings(tmp_path, CONFIG)
    rules = [{"name": name + ".example.test", "address": CONTROL} for name in ("admin", "internal")]
    device = {"platform": "android", "id": "dev_test", "kind": "client", "status": "active",
              "ipv4": PHONE, "ipv6": IPV6, "headscale_node_id": "11"}
    for invalid in (
        {"id": "../other"}, {"id": "/absolute"}, {"id": "dev\\other"}, {"ipv4": "10.0.0.1"},
        {"ipv4": "100.64.0.0"}, {"ipv4": CONTROL}, {"ipv6": "fd00::1"}, {"address_conflict": "duplicate"},
        {"headscale_node_id": None},
    ):
        with pytest.raises(ProblemError, match="subscription_template_unavailable"):
            mobile_profile.render(settings, {**device, **invalid}, link="169.254.0.10", rules=rules,
                                  egress={"phase": "pending"})
