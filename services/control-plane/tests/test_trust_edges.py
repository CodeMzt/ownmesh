"""Extra trust-boundary edge cases, bundle-seeded trust and challenge limits."""

from __future__ import annotations

import copy
import hashlib

from conftest import load_vector
from sqlalchemy import update
from support import Harness, make_harness, mutation_headers

from app.db import schema
from app.domain.crypto import (
    ed25519_private_from_seed,
    iso_ts_to_epoch,
    sign_bootstrap_bundle,
)
from app.domain.trust import (
    verify_bootstrap_bundle,
    verify_host_policy,
    verify_inventory,
    verify_ticket_response,
)

XFF_A = "100.64.0.10"
FP_B = "SHA256:" + "A" * 43 + "="


def _fresh_harness(tmp_path, **kw):
    h = make_harness(tmp_path, **kw)
    h.seed_active_admin_source("phone-a", XFF_A)
    return h


def _login(h: Harness):
    data = h.admin_login()
    return h.admin, data["csrf"]


# ---------------------------------------------------------------------------
# Verifier edge cases
# ---------------------------------------------------------------------------


def test_inventory_envelope_edges():
    vec = next(v for v in load_vector("inventory")["vectors"] if v["id"] == "initial_issuance")
    env = vec["envelope"]
    trust = vec["trust_state"]
    now = iso_ts_to_epoch(env["payload"]["issued_at"])
    subject = env["payload"]["subject_device_id"]
    assert verify_inventory(env, trust, subject_device_id=subject, now=now)["accepted"]
    # Duplicate signature kid
    dup = copy.deepcopy(env)
    dup["signatures"].append(dict(dup["signatures"][0]))
    r = verify_inventory(dup, trust, now=now)
    assert not r["accepted"] and r["reason"] == "duplicate_kid"
    # Unknown envelope field / unknown payload field / missing payload field
    extra = copy.deepcopy(env)
    extra["kid"] = "ta_k0"
    assert verify_inventory(extra, trust, now=now)["reason"] == "unknown_field"
    extra = copy.deepcopy(env)
    extra["payload"]["extra"] = 1
    assert verify_inventory(extra, trust, now=now)["reason"] == "unknown_field"
    missing = copy.deepcopy(env)
    del missing["payload"]["authority_keys"]
    assert verify_inventory(missing, trust, now=now)["reason"] == "missing_field"
    # Signature encoding: padding, non-canonical trailing bits, wrong length
    for bad in ("A" * 85, "A" * 87, env["signatures"][0]["signature"] + "=", "!" * 86):
        e = copy.deepcopy(env)
        e["signatures"][0]["signature"] = bad
        r = verify_inventory(e, trust, now=now)
        assert not r["accepted"] and r["reason"] == "invalid_signature_encoding", bad
    # Unknown witness kid not present in state or payload -> rejected
    unknown = copy.deepcopy(env)
    unknown["signatures"].append({"kid": "ghost_kid", "signature": "A" * 86})
    r = verify_inventory(unknown, trust, now=now)
    assert not r["accepted"] and r["reason"] == "unknown_kid"
    # Flipped payload byte invalidates signatures -> no pre-existing eligible signer
    tampered = copy.deepcopy(env)
    tampered["payload"]["revision"] = 129
    r = verify_inventory(tampered, trust, now=now)
    assert not r["accepted"] and r["reason"] == "no_pre_existing_eligible_signer"
    # Revision rollback / equal revision with different digest
    state = copy.deepcopy(trust)
    state["highest_revision"] = 200
    assert verify_inventory(env, state, now=now)["reason"] in ("revision_rollback", "sequence_rollback")
    state = copy.deepcopy(trust)
    state["highest_sequence"] = 41  # initial vector expects 42
    state["highest_revision"] = 128
    state["content_digest"] = "f" * 64
    assert verify_inventory(env, state, now=now)["reason"] == "content_digest_mismatch"
    # Legacy state with only last_payload_canonical remains replayable and
    # upgrades to the confirmed subject binding and payload SHA-256.
    from app.domain.canonical import canonical_bytes

    replay_state = dict(trust, last_payload_canonical=canonical_bytes(env["payload"]).decode("utf-8"))
    replay = verify_inventory(env, replay_state, subject_device_id=subject, now=now)
    assert replay["accepted"], replay
    assert replay["trust_state"]["subject_device_id"] == subject
    assert replay["trust_state"]["last_payload_sha256"] == hashlib.sha256(
        canonical_bytes(env["payload"])
    ).hexdigest()
    # Key binding change for a pre-existing kid fails closed.
    rebind = copy.deepcopy(env)
    # Use the overlap vector with a modified (and re-signed) payload is covered by vectors;
    # here changing the payload binding without re-signing must fail before transitions.
    for key in rebind["payload"]["authority_keys"]:
        if key["kid"] == "ta_k0":
            key["not_after"] = "2029-01-01T00:00:00Z"
    r = verify_inventory(rebind, trust, now=now)
    assert not r["accepted"]
    # Non-integer / bool revision and sequence rejected.
    for field, bad in (("revision", True), ("sequence", 0), ("sequence", True), ("v", 2)):
        e = copy.deepcopy(env)
        e["payload"][field] = bad
        r = verify_inventory(e, trust, now=now)
        assert not r["accepted"] and r["reason"] == "invalid_payload", (field, bad)


def test_host_policy_and_ticket_verifier_edges():
    hp = load_vector("host-policy")
    vec = next(v for v in hp["vectors"] if v["id"] == "overlap_dual_signed")
    payload = vec["envelope"]["payload"]
    now = iso_ts_to_epoch(payload["issued_at"])
    pins = vec["pins"]
    assert verify_host_policy(vec["envelope"], pins, now=now)["accepted"]
    # Empty signatures / malformed encoding / expired policy
    empty = copy.deepcopy(vec["envelope"])
    empty["signatures"] = []
    r = verify_host_policy(empty, pins, now=now)
    assert not r["accepted"] and r["reason"] == "invalid_envelope"
    bad = copy.deepcopy(vec["envelope"])
    bad["signatures"][0]["signature"] = "***"
    r = verify_host_policy(bad, pins, now=now)
    assert not r["accepted"] and r["reason"] == "invalid_signature_encoding"
    r = verify_host_policy(vec["envelope"], pins, now=iso_ts_to_epoch(payload["expires_at"]) + 1)
    assert not r["accepted"] and r["reason"] == "policy_expired"
    # Key object carrying a signer-status field is rejected (unknown field in key object)
    bad_status = copy.deepcopy(vec["envelope"])
    bad_status["payload"]["host_policy_keys"][0]["status"] = "active"
    r = verify_host_policy(bad_status, pins, now=now)
    assert not r["accepted"] and r["reason"] == "unknown_field"
    # Ticket: expires mismatch and TTL cap
    dp = load_vector("desktop-password")
    tvec = next(v for v in dp["vectors"] if v["id"] == "dual_overlap_signed")
    resp = copy.deepcopy(tvec["response"])
    tn = iso_ts_to_epoch(resp["ticket"]["payload"]["issued_at"])
    assert verify_ticket_response(resp, tvec["pins"], now=tn)["accepted"]
    mismatch = copy.deepcopy(resp)
    mismatch["expires_at"] = "2026-01-01T00:01:00Z"
    r = verify_ticket_response(mismatch, tvec["pins"], now=tn)
    assert not r["accepted"] and r["reason"] == "expires_mismatch"
    long_lived = copy.deepcopy(resp)
    long_lived["expires_at"] = "2026-01-01T00:10:00Z"
    long_lived["ticket"]["payload"]["expires"] = "2026-01-01T00:10:00Z"
    r = verify_ticket_response(long_lived, tvec["pins"], now=tn)
    assert not r["accepted"] and r["reason"] == "ttl_exceeded"
    r = verify_ticket_response(resp, tvec["pins"], now=tn + 46)
    assert not r["accepted"] and r["reason"] == "ticket_expired"


def test_bootstrap_bundle_edges_and_size_cap():
    vec = next(v for v in load_vector("bootstrap")["vectors"] if v["id"] == "enroll_target_example")
    base = vec["bundle"]
    now = iso_ts_to_epoch(base["issued_at"])
    seed = bytes.fromhex("10" * 32)
    priv = ed25519_private_from_seed(seed)
    # 8 KiB cap: a validly signed but oversized bundle is rejected.
    big = {k: v for k, v in base.items() if k != "signature"}
    big["metadata"] = {
        "features": {f"feature_{'f' * 60}_{i:03d}": True for i in range(64)},
        "gates": {f"gate_{'g' * 60}_{i:03d}": True for i in range(64)},
    }
    signed_big = sign_bootstrap_bundle(big, priv)
    from app.domain.canonical import canonical_bytes

    assert len(canonical_bytes(signed_big)) > 8192
    r = verify_bootstrap_bundle(signed_big, now=now)
    assert not r["valid"] and r["reason"] == "bundle_too_large"
    # No active/retiring included key -> no_eligible_signer (even if the signature was made by that key)
    only_next = {k: v for k, v in base.items() if k != "signature"}
    only_next["authority_keys"] = [dict(k, status="next") for k in base["authority_keys"]]
    signed_next = sign_bootstrap_bundle(only_next, priv)
    r = verify_bootstrap_bundle(signed_next, now=now)
    assert not r["valid"] and r["reason"] == "no_eligible_signer"
    # Lifetime over 900s rejected.
    long_life = copy.deepcopy(base)
    long_life["expires"] = "2026-01-01T01:00:00Z"
    r = verify_bootstrap_bundle(long_life, now=now)
    assert not r["valid"] and r["reason"] == "lifetime_exceeded"
    # Subscription URL must match portal origin + /sub/ + token.
    bad_url = copy.deepcopy(base)
    bad_url["subscription_url"] = bad_url["subscription_url"].replace("mesh.example.test", "other.example.test")
    r = verify_bootstrap_bundle(bad_url, now=now)
    assert not r["valid"]
    # Origins must be distinct.
    dup_origin = copy.deepcopy(base)
    dup_origin["internal_origin"] = dup_origin["origin"]
    r = verify_bootstrap_bundle(dup_origin, now=now)
    assert not r["valid"] and r["reason"] == "origins_not_distinct"
    # A device signed bundle with a different key than the included one fails.
    other_priv = ed25519_private_from_seed(bytes.fromhex("11" * 32))
    wrong_signer = sign_bootstrap_bundle({k: v for k, v in base.items() if k != "signature"}, other_priv)
    r = verify_bootstrap_bundle(wrong_signer, now=now)
    assert not r["valid"] and r["reason"] == "signature_invalid"


# ---------------------------------------------------------------------------
# Bundle-seeded trust end to end
# ---------------------------------------------------------------------------


def test_inventory_verifies_against_trust_seeded_from_issued_bundle(tmp_path):
    h = _fresh_harness(tmp_path)
    client, csrf = _login(h)
    # Active target with certificate so the inventory has content.
    target = h.seed_device("work-pc", kind="target", status="active", ipv4="100.64.0.20", transport="exchange", fingerprint=FP_B)
    r = client.post(f"/api/v1/devices/{target['id']}/actions", json={"action": "issue-certificate"}, headers=mutation_headers(h.admin_headers(csrf)))
    assert r.status_code == 200
    # Second client device: enroll -> bundle is the out-of-band trust anchor.
    h.settings.subscription.resolver_ip = "1.1.1.1"
    h.seed_device("controller", kind="infrastructure", ipv4="100.64.0.1")
    r = client.post("/api/v1/devices", json={"name": "phone-b", "kind": "client", "platform": "android"}, headers=mutation_headers(h.admin_headers(csrf)))
    phone_b = r.json()
    r = client.post(f"/api/v1/devices/{phone_b['id']}/actions", json={"action": "enroll"}, headers=mutation_headers(h.admin_headers(csrf)))
    enroll = r.json()
    bundle = enroll["bundle"]
    assert verify_bootstrap_bundle(bundle, now=h.now)["valid"]
    # Consume the bundle on the portal (join profile) -> token activated.
    r = h.portal.get(f"/sub/{bundle['token']}", headers={"X-Forwarded-For": XFF_A, "X-OwnMesh-Bootstrap": enroll["bootstrap_id"]})
    assert r.status_code == 200 and r.json()["profile"]["phase"] == "join"
    # Adopt node + activate so the device can log in from its overlay address.
    h.runtime.fake_headscale.register_node(phone_b["id"], "100.64.0.11")
    r = client.post(f"/api/v1/devices/{phone_b['id']}/actions", json={"action": "recheck"}, headers=mutation_headers(h.admin_headers(csrf)))
    assert r.json()["device"]["status"] == "active"
    # Initial trust from the bundle: active + retiring signers seed trust; next is recorded.
    trust_state = {
        "content_digest": None,
        "highest_revision": 0,
        "highest_sequence": 0,
        "keys": [dict(k) for k in bundle["authority_keys"] if k["status"] in ("active", "retiring", "next")],
    }
    client_b = h.fresh_uds_client("admin.example.test")
    login_b = h.admin_login(client=client_b, ipv4="100.64.0.11")
    r = client_b.get("/api/v1/inventory", headers={"X-Forwarded-For": "100.64.0.11"})
    assert r.status_code == 200, r.text
    env = r.json()
    assert env["payload"]["subject_device_id"] == phone_b["id"]
    assert [t["target_id"] for t in env["payload"]["targets"]] == [target["id"]]
    assert env["payload"]["targets"][0]["grant"] == {"remote": "deny", "files": "deny", "clipboard": False}
    res = verify_inventory(env, trust_state, subject_device_id=phone_b["id"], now=iso_ts_to_epoch(env["payload"]["issued_at"]))
    assert res["accepted"], res
    assert res["certificate_verified"]["target_id"] == target["id"]
    assert res["ignored_witness_kids"] == []
    # Fresh operation from the trusted device works after step-up (non-fresh session first).
    assert login_b["fresh"] is True


# ---------------------------------------------------------------------------
# Challenge rate limits, outstanding nonce cap and challenge TTL
# ---------------------------------------------------------------------------


def test_pairing_challenge_rate_limit_and_outstanding_cap(tmp_path):
    h = _fresh_harness(tmp_path, overrides={"rate_limit": {"pairing_creations_per_device": 3}, "security": {"max_challenges_per_device": 2}})
    headers = {"X-Forwarded-For": XFF_A, "Content-Type": "application/json"}
    # Public login challenges for an enrolled active device.
    r = h.admin.post("/api/v1/pairing/challenge", json={"purpose": "login"}, headers=headers)
    assert r.status_code == 200, r.text
    ch = r.json()
    assert len(ch["nonce"]) == 43 and ch["expires_at"]
    assert ch["message"].startswith("OwnMesh v1\nhttps://admin.example.test\nlogin\n")
    # Second outstanding nonce allowed; third hits the outstanding cap (2) -> 429 rate_limited.
    assert h.admin.post("/api/v1/pairing/challenge", json={"purpose": "login"}, headers=headers).status_code == 200
    r = h.admin.post("/api/v1/pairing/challenge", json={"purpose": "login"}, headers=headers)
    assert r.status_code == 429 and r.json()["code"] == "rate_limited" and "Retry-After" in r.headers
    # Unknown source cannot create login challenges.
    r = h.admin.post("/api/v1/pairing/challenge", json={"purpose": "login"}, headers={"X-Forwarded-For": "100.64.0.99"})
    assert r.status_code == 403 and r.json()["code"] == "source_not_enrolled"
    # Invalid purpose -> 422.
    r = h.admin.post("/api/v1/pairing/challenge", json={"purpose": "bogus"}, headers=headers)
    assert r.status_code == 422
    # Expired challenge is rejected (challenge_invalid) and does not burn anything.
    with h.db.write() as conn:
        conn.execute(update(schema.pairing_challenges).values(expires_at=h.now - 5))
    r = h.admin.post(
        "/api/v1/pairing",
        json={"purpose": "login", "nonce": ch["nonce"], "public": "x", "signature": "y"},
        headers=headers,
    )
    assert r.status_code == 400 and r.json()["code"] == "challenge_invalid"


def test_pairing_creation_rate_limit(tmp_path):
    h = _fresh_harness(tmp_path, overrides={"rate_limit": {"pairing_creations_per_device": 3}, "security": {"max_challenges_per_device": 12}})
    headers = {"X-Forwarded-For": XFF_A, "Content-Type": "application/json"}
    for i in range(3):
        r = h.admin.post("/api/v1/pairing/challenge", json={"purpose": "login"}, headers=headers)
        assert r.status_code == 200, (i, r.text)
    r = h.admin.post("/api/v1/pairing/challenge", json={"purpose": "login"}, headers=headers)
    assert r.status_code == 429 and r.json()["code"] == "rate_limited"
    # Another device has its own pairing-creation budget.
    h.seed_device("phone-b", kind="client", status="active", ipv4="100.64.0.11")
    r = h.admin.post("/api/v1/pairing/challenge", json={"purpose": "login"}, headers={"X-Forwarded-For": "100.64.0.11", "Content-Type": "application/json"})
    assert r.status_code == 200
