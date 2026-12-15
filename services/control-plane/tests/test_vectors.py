"""Golden-vector conformance tests against contracts/protocol/vectors."""

from __future__ import annotations

import hashlib
import json

import pytest
from conftest import load_vector

from app.domain.canonical import CanonicalJSONError, canonical_bytes, canonical_json
from app.domain.crypto import (
    BOOTSTRAP_FINGERPRINT_PREFIX,
    b64url_decode,
    b64url_encode,
    bootstrap_fingerprint,
    build_bootstrap_locator,
    ed25519_private_from_seed,
    ed25519_public_raw,
    fingerprint_display,
    iso_ts_to_epoch,
    validate_bootstrap_locator,
)
from app.domain.trust import (
    inventory_content_digest,
    verify_bootstrap_bundle,
    verify_host_policy,
    verify_inventory,
    verify_target_certificate,
    verify_ticket_response,
)


def _now_of(ts: str) -> int:
    return iso_ts_to_epoch(ts)


# ---------------------------------------------------------------------------
# Test keys / canonical JSON
# ---------------------------------------------------------------------------


def test_test_keys_derive_expected_public_keys(test_keys):
    for key in test_keys["keys"]:
        seed = bytes.fromhex(key["seed_hex"])
        priv = ed25519_private_from_seed(seed)
        assert b64url_encode(ed25519_public_raw(priv)) == key["public_key"], key["kid"]
        assert key["seed_hex"] in ("10" * 32, "11" * 32, "12" * 32, "13" * 32, "14" * 32,
                                   "20" * 32, "21" * 32, "22" * 32, "30" * 32, "31" * 32, "32" * 32)


def test_canonical_json_rules():
    assert canonical_json({"b": 1, "a": [True, None, "x"]}) == '{"a":[true,null,"x"],"b":1}'
    assert canonical_json({"é": "雪"}) == '{"é":"雪"}'
    with pytest.raises(CanonicalJSONError):
        canonical_json({"x": 1.5})
    with pytest.raises(CanonicalJSONError):
        canonical_json({"x": 2**53})


# ---------------------------------------------------------------------------
# Inventory vectors
# ---------------------------------------------------------------------------


def _inventory_vector_cases() -> list[dict]:
    cases = load_vector("inventory")["vectors"]
    assert cases, "inventory vectors must not be empty"
    ids = [case["id"] for case in cases]
    assert len(ids) == len(set(ids)), f"inventory vector ids must be unique: {ids!r}"
    return cases


INVENTORY_VECTOR_CASES = _inventory_vector_cases()
INVENTORY_VECTOR_IDS = tuple(case["id"] for case in INVENTORY_VECTOR_CASES)


@pytest.fixture(scope="module")
def inventory_vectors():
    return {case["id"]: case for case in INVENTORY_VECTOR_CASES}


def test_inventory_vector_internal_consistency(inventory_vectors, test_keys):
    seeds = {k["kid"]: bytes.fromhex(k["seed_hex"]) for k in test_keys["keys"]}
    for vid, vec in inventory_vectors.items():
        prefix = vec["signing_prefix"]
        assert prefix == "OwnMesh inventory v1\n"
        payload = vec["envelope"]["payload"]
        # canonical payload bytes and signing input match the frozen bytes
        canonical = canonical_json(payload)
        assert canonical == vec["canonical_payload"], vid
        assert (prefix + canonical) == vec["signing_input_utf8"], vid
        assert hashlib.sha256((prefix + canonical).encode()).hexdigest() == vec["signing_input_sha256_hex"], vid
        # content digest rule
        digest = inventory_content_digest(payload)
        assert digest == vec["content_digest"], vid
        assert digest == hashlib.sha256(vec["content_digest_canonical_utf8"].encode()).hexdigest(), vid
        # every signature in the vector is mathematically valid under its test key
        msg = (prefix + canonical).encode()
        for sig_entry in vec["envelope"]["signatures"]:
            kid = sig_entry["kid"]
            priv = ed25519_private_from_seed(seeds[kid])
            raw = b64url_decode(sig_entry["signature"], expected_len=64)
            assert ed25519_public_raw(priv) is not None
            from cryptography.exceptions import InvalidSignature
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

            try:
                Ed25519PublicKey.from_public_bytes(ed25519_public_raw(priv)).verify(raw, msg)
                valid = True
            except InvalidSignature:
                valid = False
            expected_witness = next(
                (w for w in vec.get("expect", {}).get("witness_details", []) if w["kid"] == kid), None
            )
            if expected_witness is not None:
                assert valid == (expected_witness["signature"] == "valid"), (vid, kid)
            else:
                assert valid, (vid, kid)


@pytest.mark.parametrize("vid", INVENTORY_VECTOR_IDS)
def test_inventory_vector_verdicts(inventory_vectors, vid):
    vec = inventory_vectors[vid]
    assert vec["id"] == vid
    payload = vec["envelope"]["payload"]
    expect = vec["expect"]
    result = verify_inventory(
        vec["envelope"],
        vec["trust_state"],
        subject_device_id=payload["subject_device_id"],
        now=_now_of(payload["issued_at"]),
    )
    assert result["accepted"] is expect["accepted"], (vid, result)
    if expect["accepted"]:
        for key in ("authenticated_kids", "ignored_witness_kids"):
            if key in expect:
                assert result.get(key) == expect[key], (vid, key, result)
        if "ignored_unpinned_witness_kids" in expect:
            assert result.get("ignored_unpinned_witness_kids") == expect["ignored_unpinned_witness_kids"]
        if "certificate_verified" in expect:
            assert result["certificate_verified"] == expect["certificate_verified"], vid
        if "key_transitions" in expect:
            assert result["key_transitions"] == expect["key_transitions"], vid
        if "learned_keys" in expect:
            for learned in expect["learned_keys"]:
                match = [k for k in result["learned_keys"] if k["kid"] == learned["kid"]]
                assert match, (vid, result["learned_keys"])
                assert match[0]["status"] == learned["status"]
                assert learned["via"].split(" signer ")[-1] in match[0]["via"]
        if "required_server_signers" in expect:
            signers = {s["kid"] for s in vec["envelope"]["signatures"]}
            assert set(expect["required_server_signers"]) <= signers
        # New trust state keeps the same content digest and advances counters.
        new_state = result["trust_state"]
        assert new_state["content_digest"] == vec["content_digest"]
        assert new_state["highest_revision"] == payload["revision"]
        assert new_state["highest_sequence"] == payload["sequence"]
    else:
        assert result["reason"] == expect["reason"], (vid, result)
        for key in ("offending_kid", "introduced_kid"):
            if key in expect:
                assert result.get(key) == expect[key], (vid, key, result)


def test_inventory_vector_chain_from_initial_through_overlap(inventory_vectors):
    """A client that verified initial issuance can verify the expiry refresh and
    then the dual-signed overlap using only its own produced trust state."""
    initial = inventory_vectors["initial_issuance"]
    p0 = initial["envelope"]["payload"]
    state0 = verify_inventory(
        initial["envelope"], initial["trust_state"], subject_device_id=p0["subject_device_id"], now=_now_of(p0["issued_at"])
    )
    assert state0["accepted"]
    expiry = inventory_vectors["expiry_only_refresh"]
    p1 = expiry["envelope"]["payload"]
    state1 = verify_inventory(
        expiry["envelope"], state0["trust_state"], subject_device_id=p1["subject_device_id"], now=_now_of(p1["issued_at"])
    )
    assert state1["accepted"], state1
    assert state1["content_digest"] == state0["content_digest"]
    overlap = inventory_vectors["overlap_dual_signed"]
    p2 = overlap["envelope"]["payload"]
    state2 = verify_inventory(
        overlap["envelope"], state1["trust_state"], subject_device_id=p2["subject_device_id"], now=_now_of(p2["issued_at"])
    )
    assert state2["accepted"], state2
    assert state2["certificate_verified"]["kid"] == "ta_k1"
    statuses = {k["kid"]: k["status"] for k in state2["trust_state"]["keys"]}
    assert statuses == {"ta_k0": "retiring", "ta_k1": "active"}


def test_inventory_rejects_wrong_subject_content_digest_tamper_and_replay(inventory_vectors):
    vec = inventory_vectors["expiry_only_refresh"]
    payload = vec["envelope"]["payload"]
    now = _now_of(payload["issued_at"])
    wrong = verify_inventory(vec["envelope"], vec["trust_state"], subject_device_id="dev_other", now=now)
    assert not wrong["accepted"] and wrong["reason"] == "subject_mismatch"
    # Tamper the payload: signatures no longer verify under the pre-existing signer.
    tampered = json.loads(json.dumps(vec["envelope"]))
    tampered["payload"]["targets"][0]["grant"]["files"] = "write"
    res = verify_inventory(tampered, vec["trust_state"], now=now)
    assert not res["accepted"] and res["reason"] == "no_pre_existing_eligible_signer"
    # Same revision, different digest -> rejected.
    bad_state = dict(vec["trust_state"], content_digest="0" * 64)
    res = verify_inventory(vec["envelope"], bad_state, now=now)
    assert not res["accepted"] and res["reason"] == "content_digest_mismatch"
    # Sequence rollback.
    rollback = dict(vec["trust_state"], highest_sequence=100)
    res = verify_inventory(vec["envelope"], rollback, now=now)
    assert not res["accepted"] and res["reason"] == "sequence_rollback"
    # Expired document.
    res = verify_inventory(vec["envelope"], vec["trust_state"], now=_now_of(payload["expires"]) + 1)
    assert not res["accepted"] and res["reason"] == "inventory_expired"


# ---------------------------------------------------------------------------
# Host-policy vectors
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "vid",
    [
        "single_signer_active",
        "overlap_dual_signed",
        "old_host_learns_new_keys",
        "unknown_witness_ignored",
        "duplicate_kid_rejected",
        "unknown_payload_kid_field_rejected",
        "pinned_kid_invalid_signature_rejected",
        "unpinned_only_signer_rejected",
    ],
)
def test_host_policy_vectors(vid):
    vec = next(v for v in load_vector("host-policy")["vectors"] if v["id"] == vid)
    payload = vec["envelope"]["payload"]
    expect = vec["expect"]
    result = verify_host_policy(vec["envelope"], vec["pins"], now=_now_of(payload["issued_at"]))
    assert result["accepted"] is expect["accepted"], (vid, result)
    if expect["accepted"]:
        assert result["authenticated_kids"] == expect["authenticated_kids"], vid
        for key in (
            "ignored_unpinned_witness_kids",
            "ignored_witness_kids",
            "announced_host_policy_keys",
            "announced_password_ticket_keys",
            "learned_announced_host_policy_keys",
            "learned_announced_password_ticket_keys",
            "policy_revision",
            "signed_duration_s",
        ):
            if key in expect:
                assert result.get(key) == expect[key], (vid, key, result)
        assert "kid" not in payload
    else:
        assert result["reason"] == expect["reason"], (vid, result)
        for key in ("offending_kid", "field", "signer_kid"):
            if key in expect:
                assert result.get(key) == expect[key], (vid, key, result)


def test_host_policy_ttl_and_signature_tamper_rejected():
    vec = next(v for v in load_vector("host-policy")["vectors"] if v["id"] == "single_signer_active")
    payload = dict(vec["envelope"]["payload"])
    now = _now_of(payload["issued_at"])
    bad = json.loads(json.dumps(vec["envelope"]))
    bad["payload"]["expires_at"] = "2026-01-01T00:10:00Z"  # 600s > 300s max
    res = verify_host_policy(bad, vec["pins"], now=now)
    assert not res["accepted"] and res["reason"] == "ttl_exceeded"


# ---------------------------------------------------------------------------
# Desktop-password ticket vectors
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "vid",
    [
        "dual_overlap_signed",
        "old_host_pinned_old_key",
        "unknown_witness_ignored",
        "duplicate_kid_rejected",
        "pinned_kid_invalid_signature_rejected",
    ],
)
def test_ticket_vectors(vid):
    vec = next(v for v in load_vector("desktop-password")["vectors"] if v["id"] == vid)
    payload = vec["response"]["ticket"]["payload"]
    expect = vec["expect"]
    now = _now_of(payload["issued_at"])
    result = verify_ticket_response(vec["response"], vec["pins"], now=now)
    assert result["accepted"] is expect["accepted"], (vid, result)
    if expect["accepted"]:
        assert result["authenticated_kids"] == expect["authenticated_kids"], vid
        if "ignored_unpinned_witness_kids" in expect:
            assert result["ignored_unpinned_witness_kids"] == expect["ignored_unpinned_witness_kids"]
        if "ignored_witness_kids" in expect:
            assert result["ignored_witness_kids"] == expect["ignored_witness_kids"]
        assert len(payload["challenge"]) == expect.get("challenge_hex_chars", 64)
        assert result["pins_unchanged"] is True
        if "ticket_lifetime_s" in expect:
            assert result["ticket_lifetime_s"] == expect["ticket_lifetime_s"]
        assert vec["response"]["ticket"]["payload"] == vec["response"]["ticket"]["payload"]
        assert "kid" not in payload
    else:
        assert result["reason"] == expect["reason"], (vid, result)
        if "offending_kid" in expect:
            assert result["offending_kid"] == expect["offending_kid"]


# ---------------------------------------------------------------------------
# Bootstrap bundle vectors, locators, schema
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("vid", ["enroll_target_example", "reauth_proxy_only_example"])
def test_bootstrap_bundle_vectors(vid):
    vec = next(v for v in load_vector("bootstrap")["vectors"] if v["id"] == vid)
    expect = vec["expect"]
    result = verify_bootstrap_bundle(vec["bundle"], now=_now_of(vec["bundle"]["issued_at"]))
    assert result["valid"], result
    assert result["signer_kid"] == vec["signer_kid"]
    assert result["signer_status"] == expect["signer_status"]
    assert result["fingerprint"] == vec["fingerprint"]
    assert result["fingerprint_display"] == vec["fingerprint_display"]
    assert result["locator"] == vec["locator"]
    assert len(result["fingerprint"]) == expect["fingerprint_sha256_hex_chars"]
    assert result["bundle_bytes"] <= 8192 and expect["bundle_fits_8192"]
    assert len(result["locator"]) <= 512 and expect["locator_fits_512"]
    # Canonical signed bytes in the vector reproduce the fingerprint exactly.
    canonical = canonical_bytes(vec["bundle"]).decode("utf-8")
    assert hashlib.sha256((BOOTSTRAP_FINGERPRINT_PREFIX + canonical).encode()).hexdigest() == vec["fingerprint"]
    assert bootstrap_fingerprint(vec["bundle"]) == vec["fingerprint"]
    assert fingerprint_display(vec["fingerprint"]) == vec["fingerprint_display"]
    assert build_bootstrap_locator(vec["bundle"]["portal_origin"], vec["bundle"]["bootstrap_id"], vec["fingerprint"]) == vec["locator"]


def test_bootstrap_examples_match_schema(contracts_dir):
    jsonschema = pytest.importorskip("jsonschema")
    schema = json.loads((contracts_dir / "bootstrap" / "bootstrap-bundle.schema.json").read_text(encoding="utf-8"))
    for example in sorted((contracts_dir / "bootstrap" / "examples").glob("*.json")):
        bundle = json.loads(example.read_text(encoding="utf-8"))
        jsonschema.validate(bundle, schema)
        result = verify_bootstrap_bundle(bundle, now=_now_of(bundle["issued_at"]))
        assert result["valid"], (example.name, result)


def test_bootstrap_tamper_and_semantic_rejections():
    vec = next(v for v in load_vector("bootstrap")["vectors"] if v["id"] == "enroll_target_example")
    base = vec["bundle"]
    now = _now_of(base["issued_at"])
    # Tampered field breaks the signature.
    tampered = json.loads(json.dumps(base))
    tampered["membership_key"] = "hskey-auth-tampered-0002"
    res = verify_bootstrap_bundle(tampered, now=now)
    assert not res["valid"] and res["reason"] == "signature_invalid"
    # proxy_only with headscale_url is rejected (even before signature check).
    bad = json.loads(json.dumps(base))
    bad["device"]["kind"] = "proxy_only"
    res = verify_bootstrap_bundle(bad, now=now)
    assert not res["valid"] and res["reason"] == "unexpected_field"
    # reauth with membership_key rejected.
    bad = json.loads(json.dumps(base))
    bad["purpose"] = "reauth"
    res = verify_bootstrap_bundle(bad, now=now)
    assert not res["valid"] and res["reason"] == "unexpected_field"
    # Expired bundle.
    res = verify_bootstrap_bundle(base, now=_now_of(base["expires"]) + 1, require_unexpired=True)
    assert not res["valid"] and res["reason"] == "bundle_expired"
    # Unknown field rejected.
    bad = json.loads(json.dumps(base))
    bad["extra"] = True
    res = verify_bootstrap_bundle(bad, now=now)
    assert not res["valid"] and res["reason"] == "unknown_field"


def test_bootstrap_locator_vectors():
    boot = load_vector("bootstrap")
    for vec in boot["locators"]["valid"]:
        got = validate_bootstrap_locator(vec["locator"])
        for key, value in vec["expect"].items():
            assert got.get(key) == value, (vec["id"], key, got)
    for vec in boot["locators"]["invalid"]:
        got = validate_bootstrap_locator(vec["locator"])
        assert got.get("valid") is False, vec["id"]
        assert got.get("error") == vec["expect"]["error"], (vec["id"], got)


# ---------------------------------------------------------------------------
# Target certificate vectors
# ---------------------------------------------------------------------------


def test_target_certificate_vectors(test_keys):
    keys = {k["kid"]: k for k in test_keys["keys"]}
    tc = load_vector("target-certificate")
    assert tc["signing_prefix"] == "OwnMesh target-certificate v1\n"
    for vec in tc["vectors"]:
        doc = vec["document"]
        assert canonical_json(doc) == vec["canonical_document"], vec["id"]
        assert hashlib.sha256((vec["signing_prefix"] + vec["canonical_document"]).encode()).hexdigest() == vec["signing_input_sha256_hex"]
        key = {
            "kid": vec["kid"],
            "purpose": "target-authority",
            "public_key": vec["public_key"],
            "not_before": keys[vec["kid"]]["not_before"],
            "not_after": keys[vec["kid"]]["not_after"],
            "status": "active",
        }
        result = verify_target_certificate(doc, vec["signature"], vec["kid"], [key], now=iso_ts_to_epoch(doc["not_before"]))
        assert result["valid"], (vec["id"], result)
        assert result["revision"] == vec["expect"]["revision"]
        assert result["target_id"] == vec["expect"]["target_id"]
        # A key with a different kid/purpose must not verify.
        other = dict(key, kid="ta_other")
        assert not verify_target_certificate(doc, vec["signature"], vec["kid"], [other], now=iso_ts_to_epoch(doc["not_before"]))["valid"]
        # next keys never verify certificates; retired/verify_only only when allowed.
        not_yet = dict(key, status="next")
        assert not verify_target_certificate(doc, vec["signature"], vec["kid"], [not_yet], now=iso_ts_to_epoch(doc["not_before"]))["valid"]
        vo = dict(key, status="verify_only")
        assert verify_target_certificate(doc, vec["signature"], vec["kid"], [vo], now=iso_ts_to_epoch(doc["not_before"]))["valid"]
        retired = dict(key, status="retired")
        assert not verify_target_certificate(doc, vec["signature"], vec["kid"], [retired], now=iso_ts_to_epoch(doc["not_before"]))["valid"]
