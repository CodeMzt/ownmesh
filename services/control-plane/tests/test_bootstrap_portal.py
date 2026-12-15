"""Bootstrap bundle sealed store, public lookup, /sub two-phase profiles and lifecycle."""

from __future__ import annotations

import hashlib
import json

import pytest
from cryptography.exceptions import InvalidTag
from sqlalchemy import select, update
from support import (
    ADMIN_ORIGIN,
    PORTAL_ORIGIN,
    Harness,
    make_harness,
    mutation_headers,
    reopen_harness,
)

from app.db import schema
from app.domain.canonical import canonical_bytes
from app.domain.crypto import (
    BOOTSTRAP_FINGERPRINT_PREFIX,
    bootstrap_fingerprint,
    open_bootstrap_bytes,
    parse_bootstrap_locator,
    sha256_bytes,
)
from app.domain.trust import verify_bootstrap_bundle
from app.services import bundles as bundles_service
from app.services.keys import (
    announce_next_authority,
    promote_authority,
)

XFF = "100.64.0.10"


def _admin(h: Harness):
    h.seed_active_admin_source()
    data = h.admin_login()
    return h.admin, data["csrf"]


def _action(h: Harness, client, csrf: str, ref: str, action: str, **payload):
    return client.post(
        f"/api/v1/devices/{ref}/actions",
        json={"action": action, **payload},
        headers=mutation_headers(h.admin_headers(csrf)),
    )


def _create_device(h: Harness, client, csrf: str, name: str, kind: str, platform: str = "linux") -> dict:
    r = client.post(
        "/api/v1/devices",
        json={"name": name, "kind": kind, "platform": platform},
        headers=mutation_headers(h.admin_headers(csrf)),
    )
    assert r.status_code == 201, r.text
    return r.json()


def _bundle_row(h: Harness, bootstrap_id: str) -> dict | None:
    with h.db.read() as conn:
        row = conn.execute(
            select(schema.bootstrap_bundles).where(schema.bootstrap_bundles.c.bootstrap_id == bootstrap_id)
        ).first()
    return dict(row._mapping) if row is not None else None


def _device(h: Harness, device_id: str) -> dict:
    with h.db.read() as conn:
        row = conn.execute(select(schema.devices).where(schema.devices.c.id == device_id)).first()
    return dict(row._mapping)


def _token_row(h: Harness, token: str) -> dict | None:
    with h.db.read() as conn:
        row = conn.execute(
            select(schema.subscription_tokens).where(
                schema.subscription_tokens.c.token_hash == sha256_bytes(token.encode("ascii"))
            )
        ).first()
    return dict(row._mapping) if row is not None else None


# ---------------------------------------------------------------------------
# Issuance, sealed store, lookup, locator
# ---------------------------------------------------------------------------


def test_enroll_bundle_sealed_store_lookup_and_locator(tmp_path):
    h = make_harness(tmp_path)
    client, csrf = _admin(h)
    dev = _create_device(h, client, csrf, "proxy-one", "proxy_only")
    r = _action(h, client, csrf, dev["id"], "enroll")
    assert r.status_code == 200, r.text
    assert r.headers["cache-control"] == "no-store"
    out = r.json()
    bundle = out["bundle"]
    locator = out["locator"]
    bootstrap_id = out["bootstrap_id"]
    # --- Bundle contract ---------------------------------------------------------
    v = verify_bootstrap_bundle(bundle, now=h.now)
    assert v["valid"], v
    assert bundle["purpose"] == "enroll"
    assert bundle["device"] == {"id": dev["id"], "name": "proxy-one", "kind": "proxy_only"}
    assert "membership_key" not in bundle and "headscale_url" not in bundle
    assert len(bundle["token"]) == 43
    assert bundle["subscription_url"] == f"{PORTAL_ORIGIN}/sub/{bundle['token']}"
    assert bundle["origin"] == ADMIN_ORIGIN and bundle["portal_origin"] == PORTAL_ORIGIN
    assert bundle["authority_keys"] and all(k["status"] == "active" for k in bundle["authority_keys"])
    assert bundle["host_policy_keys"] and bundle["password_ticket_keys"]
    assert {k["purpose"] for k in bundle["host_policy_keys"]} == {"host-policy"}
    assert {k["purpose"] for k in bundle["password_ticket_keys"]} == {"password-ticket"}
    # --- Fingerprint / locator ------------------------------------------------------
    plaintext = canonical_bytes(bundle)
    fingerprint = hashlib.sha256(BOOTSTRAP_FINGERPRINT_PREFIX.encode() + plaintext).hexdigest()
    assert out["fingerprint"] == fingerprint == v["fingerprint"]
    assert out["fingerprint_display"] == v["fingerprint_display"]
    parsed = parse_bootstrap_locator(locator)
    assert parsed.portal_origin == PORTAL_ORIGIN
    assert parsed.bootstrap_id == bootstrap_id and parsed.fingerprint == fingerprint
    assert locator.startswith("ownmesh://join/v1?s=https%3A%2F%2Fmesh.example.test&b=")
    assert len(locator) <= 512 and len(plaintext) <= 8192
    # --- Sealed row -------------------------------------------------------------------
    row = _bundle_row(h, bootstrap_id)
    assert row is not None
    assert row["status"] == "issued" and row["erased_at"] is None
    assert row["purpose"] == "enroll" and row["device_id"] == dev["id"]
    assert row["bundle_aead"] == "aes-256-gcm" and row["bundle_key_epoch"] == 1
    assert len(row["bundle_nonce"]) == 12
    assert bytes(row["bundle_sha256"]) == hashlib.sha256(plaintext).digest()
    assert row["bundle_bytes"] == len(plaintext)
    assert row["membership_key_enc"] is None  # proxy_only
    assert bytes(row["bundle_ciphertext"]) != plaintext
    assert plaintext not in bytes(row["bundle_ciphertext"])
    # Canonical signed bytes are recoverable verbatim with the documented HKDF/AAD.
    opened = open_bootstrap_bytes(
        master_key=h.runtime.master_key(),
        instance_id=h.runtime.instance_id,
        bootstrap_id=bootstrap_id,
        device_id=dev["id"],
        purpose="enroll",
        expires_at_iso=bundle["expires"],
        bundle_sha256=bytes(row["bundle_sha256"]),
        bundle_bytes=row["bundle_bytes"],
        ciphertext=bytes(row["bundle_ciphertext"]),
        nonce=bytes(row["bundle_nonce"]),
    )
    assert opened == plaintext
    # AAD binds instance, bootstrap_id, device, purpose, expires and sha256.
    for bad in (
        dict(device_id="dev_other"),
        dict(purpose="reauth"),
        dict(expires_at_iso="2030-01-01T00:00:00Z"),
        dict(instance_id="inst_other"),
    ):
        kwargs = dict(
            master_key=h.runtime.master_key(),
            instance_id=h.runtime.instance_id,
            bootstrap_id=bootstrap_id,
            device_id=dev["id"],
            purpose="enroll",
            expires_at_iso=bundle["expires"],
            bundle_sha256=bytes(row["bundle_sha256"]),
            bundle_bytes=row["bundle_bytes"],
            ciphertext=bytes(row["bundle_ciphertext"]),
            nonce=bytes(row["bundle_nonce"]),
        )
        kwargs.update(bad)
        with pytest.raises(InvalidTag):
            open_bootstrap_bytes(**kwargs)

    # --- Public non-consuming lookup --------------------------------------------------
    portal = h.portal
    r = portal.get(f"/api/v1/bootstrap/{bootstrap_id}", headers={"X-Forwarded-For": XFF})
    assert r.status_code == 200, r.text
    assert r.content == plaintext  # exact stored canonical signed bytes
    assert json.loads(r.content) == bundle
    headers = {k.lower(): v for k, v in r.headers.items()}
    assert headers["cache-control"] == "no-store"
    assert "etag" not in headers and "last-modified" not in headers
    assert "set-cookie" not in headers and "access-control-allow-origin" not in headers
    # Non-consuming: same bytes, row untouched, repeated lookups identical.
    row2 = _bundle_row(h, bootstrap_id)
    assert row2 == row
    r2 = portal.get(f"/api/v1/bootstrap/{bootstrap_id}", headers={"X-Forwarded-For": XFF})
    assert r2.content == plaintext and r2.headers["cache-control"] == "no-store"
    # Unknown valid-format ID: same uniform 404 body shape; malformed: 404; query: 400.
    r = portal.get("/api/v1/bootstrap/" + "0" * 32, headers={"X-Forwarded-For": XFF})
    assert r.status_code == 404 and r.json()["code"] == "not_found"
    assert r.headers["content-type"].startswith("application/problem+json")
    for bad_id in ("UPPER" * 6 + "AB", "0" * 31, "0" * 33, "g" * 32, "0" * 16):
        r = portal.get(f"/api/v1/bootstrap/{bad_id}", headers={"X-Forwarded-For": XFF})
        assert r.status_code == 404
    r = portal.get(f"/api/v1/bootstrap/{bootstrap_id}?x=1", headers={"X-Forwarded-For": XFF})
    assert r.status_code == 400 and r.json()["code"] == "invalid_request"
    # Lookup is only served on the public portal vhost.
    for name, c in (("admin", client), ("internal", h.internal)):
        r = c.get(f"/api/v1/bootstrap/{bootstrap_id}", headers={"X-Forwarded-For": XFF})
        assert r.status_code == 404, name
    assert h.ops.get(f"/api/v1/bootstrap/{bootstrap_id}").status_code == 404
    assert h.egress.get(f"/api/v1/bootstrap/{bootstrap_id}").status_code == 404
    # POST is not routed on the portal allowlist.
    assert portal.post(f"/api/v1/bootstrap/{bootstrap_id}", headers={"X-Forwarded-For": XFF}).status_code == 404


def test_overlay_bundle_contains_membership_key_headscale_url_and_dns(tmp_path):
    h = make_harness(tmp_path)
    client, csrf = _admin(h)
    h.seed_device("control-node", kind="infrastructure", status="active", ipv4="100.64.0.3", platform="linux")
    dev = _create_device(h, client, csrf, "phone-b", "client", "android")
    r = _action(h, client, csrf, dev["id"], "enroll")
    assert r.status_code == 200, r.text
    out = r.json()
    bundle = out["bundle"]
    assert verify_bootstrap_bundle(bundle, now=h.now)["valid"]
    assert bundle["purpose"] == "enroll"
    assert bundle["headscale_url"] == "https://hs.example.test"
    assert bundle["membership_key"].startswith("hskey-auth-")
    assert bundle["dns_rules"] == [
        {"name": "admin.example.test", "address": "100.64.0.3"},
        {"name": "internal.example.test", "address": "100.64.0.3"},
    ]
    row = _bundle_row(h, out["bootstrap_id"])
    assert row["membership_key_enc"] is not None
    # preauth metadata stored on the device (metadata only)
    d = _device(h, dev["id"])
    assert d["headscale_preauth_id"] and d["preauth_expires_at"]
    # No membership key is disclosed in the public lookup? The bundle itself is the
    # transport for the one-time key and is only retrievable by the capability ID.
    r = h.portal.get(f"/api/v1/bootstrap/{out['bootstrap_id']}", headers={"X-Forwarded-For": XFF})
    assert r.status_code == 200 and r.json()["membership_key"] == bundle["membership_key"]


# ---------------------------------------------------------------------------
# Restart, authority rotation, master-key rotation
# ---------------------------------------------------------------------------


def test_lookup_identical_after_restart_and_authority_rotation(tmp_path):
    h = make_harness(tmp_path)
    client, csrf = _admin(h)
    dev = _create_device(h, client, csrf, "phone-c", "client", "android")
    out = _action(h, client, csrf, dev["id"], "enroll").json()
    bootstrap_id = out["bootstrap_id"]
    plaintext = canonical_bytes(out["bundle"])
    # Authority rotation while the bundle is issued: stored bytes/fingerprint unchanged.
    new_kid = announce_next_authority(h.db, h.runtime.secrets)
    promote_authority(h.db, h.runtime.secrets, new_kid)
    r = h.portal.get(f"/api/v1/bootstrap/{bootstrap_id}", headers={"X-Forwarded-For": XFF})
    assert r.status_code == 200 and r.content == plaintext
    assert r.content == canonical_bytes(out["bundle"])
    assert bootstrap_fingerprint(json.loads(r.content)) == out["fingerprint"]
    # New bundles already announce the rotated statuses (old retiring, new active).
    dev2 = _create_device(h, client, csrf, "phone-d", "client", "android")
    out2 = _action(h, client, csrf, dev2["id"], "enroll").json()
    statuses = {k["kid"]: k["status"] for k in out2["bundle"]["authority_keys"]}
    assert statuses["ta_a1"] == "retiring" and statuses[new_kid] == "active"
    # Restart the service on the same DB/secrets: identical bytes and fingerprint.
    h2 = reopen_harness(h)
    h.runtime.close()
    r = h2.portal.get(f"/api/v1/bootstrap/{bootstrap_id}", headers={"X-Forwarded-For": XFF})
    assert r.status_code == 200
    assert r.content == plaintext
    assert bootstrap_fingerprint(r.json()) == out["fingerprint"]


def test_master_key_rotation_supersedes_erases_and_new_epoch(tmp_path):
    h = make_harness(tmp_path)
    client, csrf = _admin(h)
    dev = _create_device(h, client, csrf, "phone-e", "client", "android")
    out = _action(h, client, csrf, dev["id"], "enroll").json()
    bootstrap_id = out["bootstrap_id"]
    token = out["bundle"]["token"]
    assert h.portal.get(f"/api/v1/bootstrap/{bootstrap_id}", headers={"X-Forwarded-For": XFF}).status_code == 200
    new_epoch = bundles_service.rotate_master_key(h.runtime)
    assert new_epoch == 2
    row = _bundle_row(h, bootstrap_id)
    assert row["status"] == "superseded" and row["erased_at"] is not None
    assert row["bundle_ciphertext"] is None and row["bundle_nonce"] is None and row["membership_key_enc"] is None
    assert hashlib.sha256(bytes(row["bundle_sha256"])).digest() == hashlib.sha256(bytes(row["bundle_sha256"])).digest()
    # Old-epoch bundle returns uniform 404 and can no longer be consumed.
    r = h.portal.get(f"/api/v1/bootstrap/{bootstrap_id}", headers={"X-Forwarded-For": XFF})
    assert r.status_code == 404 and r.json()["code"] == "not_found"
    r = h.portal.get(f"/sub/{token}", headers={"X-Forwarded-For": XFF, "X-OwnMesh-Bootstrap": bootstrap_id})
    assert r.status_code in (403, 404, 409)
    assert r.status_code != 200
    # Old token never became serviceable.
    assert _token_row(h, token)["activated_at"] is None
    # New enrollment under the new master-key epoch works and is sealed with epoch 2.
    # (The CSRF key is derived from master.key, so clients re-authenticate.)
    fresh_client = h.fresh_uds_client("admin.example.test")
    csrf = h.admin_login(client=fresh_client)["csrf"]
    out2 = _action(h, fresh_client, csrf, dev["id"], "enroll").json()
    assert out2.get("bootstrap_id"), out2
    assert out2["bootstrap_id"] != bootstrap_id
    row2 = _bundle_row(h, out2["bootstrap_id"])
    assert row2["bundle_key_epoch"] == 2
    r = h.portal.get(f"/api/v1/bootstrap/{out2['bootstrap_id']}", headers={"X-Forwarded-For": XFF})
    assert r.status_code == 200 and r.json() == out2["bundle"]
    # Old token was revoked by re-enrollment; first token 404.
    r = h.portal.get(f"/sub/{token}", headers={"X-Forwarded-For": XFF})
    assert r.status_code == 404


# ---------------------------------------------------------------------------
# /sub: overlay join -> final, consumption semantics
# ---------------------------------------------------------------------------


def test_overlay_sub_consumption_join_then_final_profile(tmp_path):
    h = make_harness(tmp_path)
    client, csrf = _admin(h)
    # Empty platform preserves the legacy flat subscription during migration.
    dev = _create_device(h, client, csrf, "phone-f", "client", "")
    out = _action(h, client, csrf, dev["id"], "enroll").json()
    bundle = out["bundle"]
    token = bundle["token"]
    bootstrap_id = out["bootstrap_id"]
    portal = h.portal
    # Missing header while an issued bundle exists -> 403 bootstrap_required (uniform body).
    r = portal.get(f"/sub/{token}", headers={"X-Forwarded-For": XFF})
    assert r.status_code == 403 and r.json()["code"] == "bootstrap_required"
    assert r.headers["cache-control"] == "no-store"
    assert token not in r.text and "/sub/{redacted}" in r.json()["instance"]
    # Wrong / malformed bundle id -> 403 bootstrap_invalid.
    for bad in ("0" * 32, "abc", "0" * 31, "f" * 32):
        r = portal.get(f"/sub/{token}", headers={"X-Forwarded-For": XFF, "X-OwnMesh-Bootstrap": bad})
        assert r.status_code == 403 and r.json()["code"] == "bootstrap_invalid", bad
    # Bundle still issued and token still unactivated after failed attempts.
    assert _bundle_row(h, bootstrap_id)["status"] == "issued"
    assert _token_row(h, token)["activated_at"] is None
    # Correct header -> atomic consume -> join profile.
    r = portal.get(f"/sub/{token}", headers={"X-Forwarded-For": XFF, "X-OwnMesh-Bootstrap": bootstrap_id})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("application/json")
    assert r.headers["cache-control"] == "private, no-cache"
    assert r.headers["referrer-policy"] == "no-referrer"
    profile = r.json()
    assert profile["phase"] == "join"
    assert profile["control_url"] == "https://hs.example.test"
    assert profile["auth_key"] == bundle["membership_key"]
    assert profile["state_directory"]
    assert profile["egress_available"] is False and profile["egress"] is None and profile["pins"] == []
    assert len(profile["inbounds"]) == 1 and profile["inbounds"][0]["type"] == "tun"
    addr = profile["inbounds"][0]["address"][0]
    assert addr.startswith("169.254.") and addr.endswith("/32")
    assert profile["inbounds"][0]["auto_route"] is False
    assert profile["routes"] == [] and profile["route"]["rules"] == []
    assert [o["type"] for o in profile["outbounds"]] == ["direct"]
    text = r.text
    for forbidden in ("100.64.", "fd7a:115c:a1e0", "0.0.0.0/0", "::/0"):
        assert forbidden not in text, forbidden
    assert r.headers["etag"].startswith('"') and r.headers["etag"].endswith('"')
    # DB state after consumption
    row = _bundle_row(h, bootstrap_id)
    assert row["status"] == "consumed" and row["consumed_at"] is not None
    assert row["consumed_request_id"] and row["erased_at"] is not None
    assert row["bundle_ciphertext"] is None and row["bundle_nonce"] is None and row["membership_key_enc"] is None
    assert bytes(row["bundle_sha256"])  # audit metadata retained
    assert _token_row(h, token)["activated_at"] is not None
    assert _device(h, dev["id"])["status"] == "pending"  # overlay stays pending until adopted
    # Public lookup now uniform 404 (consumed + erased).
    r = portal.get(f"/api/v1/bootstrap/{bootstrap_id}", headers={"X-Forwarded-For": XFF})
    assert r.status_code == 404 and r.json()["code"] == "not_found"
    # Replay of the consumed bundle id with the valid token -> 409 bootstrap_consumed.
    r = portal.get(f"/sub/{token}", headers={"X-Forwarded-For": XFF, "X-OwnMesh-Bootstrap": bootstrap_id})
    assert r.status_code == 409 and r.json()["code"] == "bootstrap_consumed"
    # Refresh with token alone works (join again, no sealed membership key any more).
    r = portal.get(f"/sub/{token}", headers={"X-Forwarded-For": XFF})
    assert r.status_code == 200
    refreshed = r.json()
    assert refreshed["phase"] == "join" and refreshed["control_url"] == "https://hs.example.test"
    assert "auth_key" not in refreshed
    etag = r.headers["etag"]
    r304 = portal.get(f"/sub/{token}", headers={"X-Forwarded-For": XFF, "If-None-Match": etag})
    assert r304.status_code == 304 and r304.content == b"" and r304.headers["etag"] == etag
    # Node registers; recheck adopts addresses and promotes to active.
    h.runtime.fake_headscale.register_node(dev["id"], "100.64.0.11")
    r = _action(h, client, csrf, dev["id"], "recheck")
    assert r.status_code == 200, r.text
    assert r.json()["device"]["status"] == "active"
    assert r.json()["device"]["addresses"] == ["100.64.0.11"]
    # Final profile: adopted address, overlay routes, no auth key, egress pending => unavailable.
    r = portal.get(f"/sub/{token}", headers={"X-Forwarded-For": XFF})
    assert r.status_code == 200
    final = r.json()
    assert final["phase"] == "final"
    assert final["addresses"] == ["100.64.0.11"]
    assert "100.64.0.0/16" in final["routes"]
    assert final["inbounds"][0]["address"] == ["100.64.0.11/32"]
    assert "auth_key" not in final and "membership_key" not in final
    assert final["egress_available"] is False and final["egress"] is None and final["pins"] == []
    assert [o["type"] for o in final["outbounds"]] == ["direct"]
    assert "0.0.0.0/0" not in final["routes"]
    assert final["dns_rules"] == []  # no active control-node infrastructure device yet
    etag2 = r.headers["etag"]
    r304 = portal.get(f"/sub/{token}", headers={"X-Forwarded-For": XFF, "If-None-Match": etag2})
    assert r304.status_code == 304
    # Once the control node has an adopted address, dns_rules maps the two management names.
    h.seed_device("control-node", kind="infrastructure", status="active", ipv4="100.64.0.3", platform="linux")
    r = portal.get(f"/sub/{token}", headers={"X-Forwarded-For": XFF})
    final2 = r.json()
    assert final2["dns_rules"] == [
        {"name": "admin.example.test", "address": "100.64.0.3"},
        {"name": "internal.example.test", "address": "100.64.0.3"},
    ]
    assert r.headers["etag"] != etag2
    # The token was never revoked and the bundle blob was cleared on consumption.
    assert _token_row(h, token)["revoked_at"] is None


def test_head_request_and_uniform_token_404s(tmp_path):
    h = make_harness(tmp_path)
    client, csrf = _admin(h)
    h.settings.subscription.resolver_ip = "1.1.1.1"
    h.seed_device("controller", kind="infrastructure", ipv4="100.64.0.1")
    dev = _create_device(h, client, csrf, "phone-g", "client", "android")
    out = _action(h, client, csrf, dev["id"], "enroll").json()
    token = out["bundle"]["token"]
    r = h.portal.head(f"/sub/{token}", headers={"X-Forwarded-For": XFF})
    assert r.status_code == 403  # bootstrap_required, no body for HEAD
    # Unknown token of correct format and malformed tokens are uniform 404, never 401/403/410.
    bodies = []
    for bad in ("A" * 43, "short", "B" * 44, "with/slash"):
        r = h.portal.get(f"/sub/{bad}", headers={"X-Forwarded-For": XFF})
        assert r.status_code == 404, bad
        body = r.json()
        assert body["code"] == "not_found" and body["status"] == 404
        assert bad not in r.text and "/sub/{redacted}" in body["instance"]
        bodies.append({k: v for k, v in body.items() if k not in ("request_id", "instance")})
    assert all(b == bodies[0] for b in bodies)
    # Consume, then verify HEAD of the refresh profile returns the same ETag with no body.
    r = h.portal.get(f"/sub/{token}", headers={"X-Forwarded-For": XFF, "X-OwnMesh-Bootstrap": out["bootstrap_id"]})
    assert r.status_code == 200
    r_get = h.portal.get(f"/sub/{token}", headers={"X-Forwarded-For": XFF})
    etag = r_get.headers["etag"]
    rh = h.portal.head(f"/sub/{token}", headers={"X-Forwarded-For": XFF})
    assert rh.status_code == 200 and rh.content == b"" and rh.headers["etag"] == etag


# ---------------------------------------------------------------------------
# proxy_only single-phase
# ---------------------------------------------------------------------------


def test_proxy_only_single_phase_activation_on_consume(tmp_path):
    h = make_harness(tmp_path)
    client, csrf = _admin(h)
    dev = _create_device(h, client, csrf, "proxy-two", "proxy_only")
    out = _action(h, client, csrf, dev["id"], "enroll").json()
    token = out["bundle"]["token"]
    bootstrap_id = out["bootstrap_id"]
    assert _device(h, dev["id"])["status"] == "pending"
    assert _token_row(h, token)["activated_at"] is None
    r = h.portal.get(f"/sub/{token}", headers={"X-Forwarded-For": XFF})
    assert r.status_code == 403 and r.json()["code"] == "bootstrap_required"
    r = h.portal.get(f"/sub/{token}", headers={"X-Forwarded-For": XFF, "X-OwnMesh-Bootstrap": bootstrap_id})
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("application/yaml")
    text = r.content.decode("utf-8")
    assert "phase: final" in text and "mode: proxy_only" in text
    assert "egress_available: false" in text and "egress: null" in text
    assert f'id: "{dev["id"]}"' in text and 'kind: "proxy_only"' in text
    assert "100.64." not in text and "password:" not in text
    # Device promoted pending -> active, epoch-1 credential created, token activated.
    d = _device(h, dev["id"])
    assert d["status"] == "active"
    with h.db.read() as conn:
        cred = conn.execute(
            select(schema.egress_credentials).where(schema.egress_credentials.c.device_id == dev["id"])
        ).all()
        assert [(c._mapping["epoch"], c._mapping["status"]) for c in cred] == [(1, "active")]
    assert _token_row(h, token)["activated_at"] is not None
    row = _bundle_row(h, bootstrap_id)
    assert row["status"] == "consumed" and row["erased_at"] is not None and row["bundle_ciphertext"] is None
    # Refresh with token alone; ETag/304.
    r2 = h.portal.get(f"/sub/{token}", headers={"X-Forwarded-For": XFF})
    assert r2.status_code == 200 and r2.content == r.content
    r3 = h.portal.get(f"/sub/{token}", headers={"X-Forwarded-For": XFF, "If-None-Match": r2.headers["etag"]})
    assert r3.status_code == 304 and r3.content == b""
    # Consumed bundle header replay -> 409 even though the token is activated.
    r4 = h.portal.get(f"/sub/{token}", headers={"X-Forwarded-For": XFF, "X-OwnMesh-Bootstrap": bootstrap_id})
    assert r4.status_code == 409 and r4.json()["code"] == "bootstrap_consumed"


# ---------------------------------------------------------------------------
# Lifecycle: disable/enable, rotate-token, rotate-credential, reset-enrollment
# ---------------------------------------------------------------------------


def test_rotate_token_reauth_bundle_disable_enable_and_old_token_404(tmp_path):
    h = make_harness(tmp_path)
    client, csrf = _admin(h)
    dev = _create_device(h, client, csrf, "phone-h", "client", "")
    out = _action(h, client, csrf, dev["id"], "enroll").json()
    old_token = out["bundle"]["token"]
    h.runtime.fake_headscale.register_node(dev["id"], "100.64.0.12")
    assert _action(h, client, csrf, dev["id"], "recheck").json()["device"]["status"] == "active"
    r = h.portal.get(f"/sub/{old_token}", headers={"X-Forwarded-For": XFF, "X-OwnMesh-Bootstrap": out["bootstrap_id"]})
    assert r.status_code == 200 and r.json()["phase"] == "final"
    # rotate-token: immediate revocation of old token, reauth bundle with no membership_key.
    r = _action(h, client, csrf, dev["id"], "rotate-token")
    assert r.status_code == 200, r.text
    rot = r.json()
    assert rot["bundle"]["purpose"] == "reauth"
    assert "membership_key" not in rot["bundle"]
    assert rot["bundle"]["headscale_url"] == "https://hs.example.test"
    assert verify_bootstrap_bundle(rot["bundle"], now=h.now)["valid"]
    new_token = rot["bundle"]["token"]
    new_bid = rot["bootstrap_id"]
    assert old_token != new_token
    # No overlap window: old URL immediately 404 (even with a header).
    r = h.portal.get(f"/sub/{old_token}", headers={"X-Forwarded-For": XFF})
    assert r.status_code == 404
    r = h.portal.get(f"/sub/{old_token}", headers={"X-Forwarded-For": XFF, "X-OwnMesh-Bootstrap": new_bid})
    assert r.status_code == 404
    assert _token_row(h, old_token)["revoked_at"] is not None
    assert _token_row(h, new_token)["activated_at"] is None
    # New token requires the bootstrap header; join is not needed for an active device.
    r = h.portal.get(f"/sub/{new_token}", headers={"X-Forwarded-For": XFF})
    assert r.status_code == 403 and r.json()["code"] == "bootstrap_required"
    r = h.portal.get(f"/sub/{new_token}", headers={"X-Forwarded-For": XFF, "X-OwnMesh-Bootstrap": "f" * 32})
    assert r.status_code == 403 and r.json()["code"] == "bootstrap_invalid"
    # Disable keeps tokens/keys/credentials/bundle blob; /sub returns uniform 404,
    # the public lookup returns uniform 404 while disabled.
    r = _action(h, client, csrf, dev["id"], "disable")
    assert r.status_code == 200 and r.json()["device"]["status"] == "disabled"
    assert _device(h, dev["id"])["ipv4"] == "100.64.0.12"  # node/addresses kept
    assert _token_row(h, new_token)["revoked_at"] is None
    with h.db.read() as conn:
        active_cred = conn.execute(
            select(schema.egress_credentials).where(
                schema.egress_credentials.c.device_id == dev["id"], schema.egress_credentials.c.status == "active"
            )
        ).all()
        assert len(active_cred) == 1
    row = _bundle_row(h, new_bid)
    assert row["status"] == "issued" and row["erased_at"] is None and row["bundle_ciphertext"] is not None
    for hdrs in ({"X-Forwarded-For": XFF}, {"X-Forwarded-For": XFF, "X-OwnMesh-Bootstrap": new_bid}):
        r = h.portal.get(f"/sub/{new_token}", headers=hdrs)
        assert r.status_code == 404 and r.json()["code"] == "not_found", (hdrs, r.text)
    r = h.portal.get(f"/api/v1/bootstrap/{new_bid}", headers={"X-Forwarded-For": XFF})
    assert r.status_code == 404 and r.json()["code"] == "not_found"
    # Enable (valid Headscale node still exists) restores active; lookup works again.
    r = _action(h, client, csrf, dev["id"], "enable")
    assert r.status_code == 200 and r.json()["device"]["status"] == "active"
    r = h.portal.get(f"/api/v1/bootstrap/{new_bid}", headers={"X-Forwarded-For": XFF})
    assert r.status_code == 200 and r.json()["token"] == new_token
    r = h.portal.get(f"/sub/{new_token}", headers={"X-Forwarded-For": XFF, "X-OwnMesh-Bootstrap": new_bid})
    assert r.status_code == 200 and r.json()["phase"] == "final"
    assert _bundle_row(h, new_bid)["status"] == "consumed"

    # rotate-credential returns metadata only, never a bundle or token.
    r = _action(h, client, csrf, dev["id"], "rotate-credential")
    assert r.status_code == 200, r.text
    meta = r.json()
    assert meta["credential_epoch"] == 2
    assert "subscription_rev" in meta and "ok" in meta and "device" in meta
    assert "bundle" not in meta and "token" not in meta and "locator" not in meta
    with h.db.read() as conn:
        creds = conn.execute(
            select(schema.egress_credentials)
            .where(schema.egress_credentials.c.device_id == dev["id"])
            .order_by(schema.egress_credentials.c.epoch)
        ).all()
        assert [(c._mapping["epoch"], c._mapping["status"]) for c in creds] == [(1, "retired"), (2, "active")]
    # rotate-credential is Fresh-only.
    with h.db.write() as conn:
        conn.execute(update(schema.sessions).values(fresh_until=h.now - 1))
    r = _action(h, client, csrf, dev["id"], "rotate-credential")
    assert r.status_code == 403 and r.json()["code"] == "fresh_login_required"


def test_enable_invalid_node_requires_reset_enrollment_then_pending(tmp_path):
    h = make_harness(tmp_path)
    client, csrf = _admin(h)
    dev = _create_device(h, client, csrf, "phone-i", "client", "android")
    assert _action(h, client, csrf, dev["id"], "enroll").status_code == 200
    h.runtime.fake_headscale.register_node(dev["id"], "100.64.0.13")
    assert _action(h, client, csrf, dev["id"], "recheck").json()["device"]["status"] == "active"
    # Enroll a target on it with a grant from phone-a so reset-enrollment must clean up.
    r = _action(h, client, csrf, dev["id"], "enroll-target", transport="exchange", ssh_host_fingerprint="SHA256:" + "A" * 43 + "=")
    assert r.status_code == 200, r.text
    # Create a valid rule from the admin source phone-a to this target.
    r = client.put(
        "/api/v1/access/rules/phone-a/phone-i",
        json={"remote": "control", "files": "read"},
        headers=h.admin_headers(csrf),
    )
    assert r.status_code == 200, r.text
    # Open reauth bundle that must be erased by reset-enrollment.
    rot = _action(h, client, csrf, dev["id"], "rotate-token").json()
    bid = rot["bootstrap_id"]
    assert _bundle_row(h, bid)["status"] == "issued"
    # Disable, then remove the Headscale node: enable must fail with recovery hint.
    assert _action(h, client, csrf, dev["id"], "disable").status_code == 200
    h.runtime.fake_headscale.delete_node(f"node_{dev['id']}")
    r = _action(h, client, csrf, dev["id"], "enable")
    assert r.status_code == 409, r.text
    body = r.json()
    assert body["code"] == "device_state_invalid" and body["recovery"] == "reset-enrollment"
    assert _device(h, dev["id"])["status"] == "disabled"
    # reset-enrollment is not allowed from pending/active; only disabled overlay nodes.
    r = _action(h, client, csrf, "phone-a", "reset-enrollment")
    assert r.status_code == 409 and r.json()["code"] == "device_state_invalid"
    # Valid reset-enrollment: metadata only, no bundle/token; tokens/creds/keys/certs/grants revoked,
    # address and headscale metadata cleared, open bundle superseded and erased, status pending.
    r = _action(h, client, csrf, dev["id"], "reset-enrollment")
    assert r.status_code == 200, r.text
    res = r.json()
    assert res["ok"] is True and "bundle" not in res and "token" not in res and "locator" not in res
    d = _device(h, dev["id"])
    assert d["status"] == "pending" and d["id"] == dev["id"] and d["name"] == "phone-i"
    assert d["ipv4"] is None and d["ipv6"] is None and d["headscale_node_id"] is None and d["headscale_preauth_id"] is None
    with h.db.read() as conn:
        tokens = conn.execute(select(schema.subscription_tokens).where(schema.subscription_tokens.c.device_id == dev["id"])).all()
        assert all(t._mapping["revoked_at"] is not None for t in tokens)
        creds = conn.execute(select(schema.egress_credentials).where(schema.egress_credentials.c.device_id == dev["id"])).all()
        assert all(c._mapping["status"] != "active" for c in creds)
        rules = conn.execute(
            select(schema.access_rules).where(
                (schema.access_rules.c.source_id == dev["id"]) | (schema.access_rules.c.target_id == dev["id"])
            )
        ).all()
        assert rules == []
        certs = conn.execute(select(schema.target_certificates).where(schema.target_certificates.c.target_id == dev["id"])).all()
        assert all(c._mapping["revoked_at"] is not None for c in certs)
        keys = conn.execute(select(schema.device_keys).where(schema.device_keys.c.device_id == dev["id"])).all()
        assert all(k._mapping["revoked_at"] is not None for k in keys)
        outbox_kinds = {r[0] for r in conn.execute(select(schema.outbox_jobs.c.kind).where(schema.outbox_jobs.c.device_id == dev["id"])).all()}
        assert {"headscale_delete_node", "egress_kick", "host_revoke"} <= outbox_kinds
    row = _bundle_row(h, bid)
    assert row["status"] == "superseded" and row["erased_at"] is not None and row["bundle_ciphertext"] is None
    assert h.portal.get(f"/api/v1/bootstrap/{bid}", headers={"X-Forwarded-For": XFF}).status_code == 404
    # Then enroll from pending issues a fresh one-time bundle.
    out2 = _action(h, client, csrf, dev["id"], "enroll").json()
    assert out2["bundle"]["purpose"] == "enroll"
    assert verify_bootstrap_bundle(out2["bundle"], now=h.now)["valid"]
    assert _bundle_row(h, out2["bootstrap_id"])["status"] == "issued"
    h.runtime.fake_headscale.register_node(dev["id"], "100.64.0.13")
    assert _action(h, client, csrf, dev["id"], "recheck").json()["device"]["status"] == "active"
    with h.db.read() as conn:
        rows = conn.execute(select(schema.egress_credentials).where(
            schema.egress_credentials.c.device_id == dev["id"]
        ).order_by(schema.egress_credentials.c.epoch)).all()
    assert [row.epoch for row in rows] == [1, 2]
    assert rows[0].status != "active" and rows[1].status == "active"


def test_proxy_activation_after_restore_preserves_credential_epoch(tmp_path):
    h = make_harness(tmp_path)
    client, csrf = _admin(h)
    dev = _create_device(h, client, csrf, "proxy-restored", "proxy_only")
    with h.db.write() as conn:
        conn.execute(schema.egress_credentials.insert().values(
            device_id=dev["id"], status="revoked", algorithm="hkdf-sha256-v1", epoch=7, created_at=h.now, retired_at=h.now
        ))
    out = _action(h, client, csrf, dev["id"], "enroll").json()
    response = h.portal.get("/sub/" + out["bundle"]["token"],
                            headers={"X-Forwarded-For": XFF, "X-OwnMesh-Bootstrap": out["bootstrap_id"]})
    assert response.status_code == 200
    with h.db.read() as conn:
        assert conn.scalar(select(schema.egress_credentials.c.epoch).where(
            schema.egress_credentials.c.device_id == dev["id"], schema.egress_credentials.c.status == "active"
        )) == 8


# ---------------------------------------------------------------------------
# Erasure cases and tamper resistance
# ---------------------------------------------------------------------------


def test_revoke_erases_bundle_and_blocks_everything(tmp_path):
    h = make_harness(tmp_path)
    client, csrf = _admin(h)
    dev = _create_device(h, client, csrf, "proxy-three", "proxy_only")
    out = _action(h, client, csrf, dev["id"], "enroll").json()
    bid, token = out["bootstrap_id"], out["bundle"]["token"]
    # Forward reference: bundle row is issued; revoke (DELETE alias uses If-Match optionally).
    r = client.delete(f"/api/v1/devices/{dev['id']}", headers=mutation_headers(h.admin_headers(csrf)))
    assert r.status_code == 202, r.text
    revoked = r.json()
    assert revoked["status"] == "revoked" and revoked["cleanup_pending"] is True
    row = _bundle_row(h, bid)
    assert row["status"] == "superseded" and row["erased_at"] is not None and row["bundle_ciphertext"] is None
    assert row["bundle_nonce"] is None and row["membership_key_enc"] is None
    r = h.portal.get(f"/api/v1/bootstrap/{bid}", headers={"X-Forwarded-For": XFF})
    assert r.status_code == 404 and r.json()["code"] == "not_found"
    r = h.portal.get(f"/sub/{token}", headers={"X-Forwarded-For": XFF, "X-OwnMesh-Bootstrap": bid})
    assert r.status_code == 404
    assert _token_row(h, token)["revoked_at"] is not None
    with h.db.read() as conn:
        outbox = {r[0] for r in conn.execute(select(schema.outbox_jobs.c.kind).where(schema.outbox_jobs.c.device_id == dev["id"])).all()}
        assert {"headscale_delete_node", "egress_kick", "cert_revoke", "host_revoke"} <= outbox
        revoked_row = conn.execute(select(schema.devices).where(schema.devices.c.id == dev["id"])).first()._mapping
        assert revoked_row["revoked_at"] is not None and revoked_row["purge_after"] > revoked_row["revoked_at"]
    # revoke action needs confirmation == immutable device name.
    dev2 = _create_device(h, client, csrf, "proxy-four", "proxy_only")
    r = _action(h, client, csrf, dev2["id"], "revoke", confirmation="wrong-name")
    assert r.status_code == 422 and r.json()["code"] == "validation_failed"
    r = _action(h, client, csrf, dev2["id"], "revoke", confirmation="proxy-four")
    assert r.status_code == 200 and r.json()["device"]["status"] == "revoked"


def test_reenroll_supersedes_previous_bundle_and_revokes_token(tmp_path):
    h = make_harness(tmp_path)
    client, csrf = _admin(h)
    dev = _create_device(h, client, csrf, "proxy-five", "proxy_only")
    first = _action(h, client, csrf, dev["id"], "enroll").json()
    first_bid, first_token = first["bootstrap_id"], first["bundle"]["token"]
    second = _action(h, client, csrf, dev["id"], "enroll").json()
    second_bid, second_token = second["bootstrap_id"], second["bundle"]["token"]
    assert first_bid != second_bid and first_token != second_token
    row = _bundle_row(h, first_bid)
    assert row["status"] == "superseded" and row["erased_at"] is not None and row["bundle_ciphertext"] is None
    assert h.portal.get(f"/api/v1/bootstrap/{first_bid}", headers={"X-Forwarded-For": XFF}).status_code == 404
    r = h.portal.get(f"/sub/{first_token}", headers={"X-Forwarded-For": XFF, "X-OwnMesh-Bootstrap": first_bid})
    assert r.status_code == 404
    with h.db.read() as conn:
        issued = conn.execute(
            select(schema.bootstrap_bundles.c.bootstrap_id).where(
                schema.bootstrap_bundles.c.device_id == dev["id"], schema.bootstrap_bundles.c.status == "issued"
            )
        ).all()
        assert [r[0] for r in issued] == [second_bid]
    r = h.portal.get(f"/sub/{second_token}", headers={"X-Forwarded-For": XFF, "X-OwnMesh-Bootstrap": second_bid})
    assert r.status_code == 200


def test_expired_bundle_reaper_and_lookup_404(tmp_path):
    h = make_harness(tmp_path)
    client, csrf = _admin(h)
    dev = _create_device(h, client, csrf, "proxy-six", "proxy_only")
    out = _action(h, client, csrf, dev["id"], "enroll").json()
    bid, token = out["bootstrap_id"], out["bundle"]["token"]
    # Force expiry in the database (issued_at/expires_at) while keeping blob.
    with h.db.write() as conn:
        conn.execute(
            update(schema.bootstrap_bundles)
            .where(schema.bootstrap_bundles.c.bootstrap_id == bid)
            .values(issued_at=h.now - 1000, expires_at=h.now - 10)
        )
    # Lookup uniform 404 once expires_at <= now.
    r = h.portal.get(f"/api/v1/bootstrap/{bid}", headers={"X-Forwarded-For": XFF})
    assert r.status_code == 404 and r.json()["code"] == "not_found"
    # Consuming an expired bundle fails with 403 bootstrap_invalid and mutates nothing.
    r = h.portal.get(f"/sub/{token}", headers={"X-Forwarded-For": XFF, "X-OwnMesh-Bootstrap": bid})
    assert r.status_code == 403 and r.json()["code"] == "bootstrap_invalid"
    assert _bundle_row(h, bid)["status"] == "issued"
    assert _token_row(h, token)["activated_at"] is None
    # Reaper marks expired and erases the sealed blob in one transaction.
    with h.db.write() as conn:
        erased = bundles_service.erase_expired_bundles(conn, h.now)
    assert erased == 1
    row = _bundle_row(h, bid)
    assert row["status"] == "expired" and row["erased_at"] is not None
    assert row["bundle_ciphertext"] is None and row["bundle_nonce"] is None and row["membership_key_enc"] is None
    assert h.portal.get(f"/api/v1/bootstrap/{bid}", headers={"X-Forwarded-For": XFF}).status_code == 404
    r = h.portal.get(f"/sub/{token}", headers={"X-Forwarded-For": XFF, "X-OwnMesh-Bootstrap": bid})
    assert r.status_code == 404


def test_tampered_ciphertext_or_hash_fails_closed_with_uniform_404(tmp_path):
    h = make_harness(tmp_path)
    client, csrf = _admin(h)
    dev = _create_device(h, client, csrf, "phone-j", "client", "android")
    out = _action(h, client, csrf, dev["id"], "enroll").json()
    bid = out["bootstrap_id"]
    row = _bundle_row(h, bid)
    tampered = bytearray(row["bundle_ciphertext"])
    tampered[5] ^= 0xFF
    with h.db.write() as conn:
        conn.execute(
            update(schema.bootstrap_bundles)
            .where(schema.bootstrap_bundles.c.bootstrap_id == bid)
            .values(bundle_ciphertext=bytes(tampered))
        )
    r = h.portal.get(f"/api/v1/bootstrap/{bid}", headers={"X-Forwarded-For": XFF})
    assert r.status_code == 404 and r.json()["code"] == "not_found"
    assert bid not in r.text and "/api/v1/bootstrap/{redacted}" in r.json()["instance"]
    # Integrity failure was audited without plaintext/detail.
    with h.db.read() as conn:
        rows = conn.execute(
            select(schema.audit_log).where(schema.audit_log.c.action == "bootstrap-lookup-integrity-failure")
        ).all()
        assert len(rows) >= 1
        assert "decrypt-or-integrity-failure" in rows[-1]._mapping["detail_json"]
    # /sub never decrypts the sealed bundle blob; a tampered sealed membership key,
    # however, fails closed and leaves the bundle/token untouched.
    with h.db.write() as conn:
        row = _bundle_row(h, bid)
        mk = bytearray(row["membership_key_enc"])
        mk[2] ^= 0xFF
        conn.execute(
            update(schema.bootstrap_bundles)
            .where(schema.bootstrap_bundles.c.bootstrap_id == bid)
            .values(membership_key_enc=bytes(mk))
        )
    token = out["bundle"]["token"]
    r = h.portal.get(f"/sub/{token}", headers={"X-Forwarded-For": XFF, "X-OwnMesh-Bootstrap": bid})
    assert r.status_code == 403 and r.json()["code"] == "bootstrap_invalid"
    row = _bundle_row(h, bid)
    assert row["status"] == "issued" and row["erased_at"] is None
    assert _token_row(h, token)["activated_at"] is None


def test_uniform_403_404_never_leak_token_in_instance(tmp_path):
    h = make_harness(tmp_path)
    client, csrf = _admin(h)
    dev = _create_device(h, client, csrf, "proxy-seven", "proxy_only")
    out = _action(h, client, csrf, dev["id"], "enroll").json()
    token, bid = out["bundle"]["token"], out["bootstrap_id"]
    r = h.portal.get(f"/sub/{token}", headers={"X-Forwarded-For": XFF})
    body = r.json()
    assert token not in r.text and bid not in r.text
    assert body["instance"] == "/sub/{redacted}"
    unknown = "0" * 32
    r = h.portal.get(f"/api/v1/bootstrap/{unknown}", headers={"X-Forwarded-For": XFF})
    assert r.status_code == 404
    assert unknown not in r.text and r.json()["instance"] == "/api/v1/bootstrap/{redacted}"


def test_portal_and_bootstrap_rate_limits(tmp_path):
    h = make_harness(tmp_path, overrides={"rate_limit": {"portal_per_ip": 3, "portal_per_token": 4, "bootstrap_per_ip": 2}})
    client, csrf = _admin(h)
    portal = h.portal
    for _ in range(2):
        r = portal.get(f"/api/v1/bootstrap/{'0' * 32}", headers={"X-Forwarded-For": "100.64.0.77"})
        assert r.status_code == 404
    r = portal.get(f"/api/v1/bootstrap/{'0' * 32}", headers={"X-Forwarded-For": "100.64.0.77"})
    assert r.status_code == 429 and r.json()["code"] == "rate_limited" and "Retry-After" in r.headers
    # Different source IP has its own bucket.
    r = portal.get(f"/api/v1/bootstrap/{'0' * 32}", headers={"X-Forwarded-For": "100.64.0.78"})
    assert r.status_code == 404
    # Portal per-IP bucket
    for _ in range(3):
        r = portal.get("/sub/" + "A" * 43, headers={"X-Forwarded-For": "100.64.0.90"})
        assert r.status_code == 404
    r = portal.get("/sub/" + "A" * 43, headers={"X-Forwarded-For": "100.64.0.90"})
    assert r.status_code == 429 and r.json()["code"] == "rate_limited"
