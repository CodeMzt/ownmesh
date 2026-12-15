"""Strict per-target certificate revision replay tests for Python verifier."""

from __future__ import annotations

import copy
import hashlib

from conftest import load_vector
from support import make_harness

from app.domain.canonical import canonical_bytes
from app.domain.crypto import b64url_encode, iso_ts_to_epoch
from app.domain.trust import verify_inventory
from app.services.store import iso

FP_TARGET = "SHA256:" + "A" * 43 + "="
TARGET_ID = "dev_work_pc"
TARGET_IPV4 = "100.64.0.20"


def _setup(tmp_path):
    h = make_harness(tmp_path)
    subject = h.seed_device("phone-a", kind="client", status="active", ipv4="100.64.0.10")
    return h, subject["id"], h.now


def _document_sha256(document: dict) -> str:
    return hashlib.sha256(canonical_bytes(document)).hexdigest()


def _certificate(
    h,
    *,
    revision: int,
    certificate_id: str,
    not_before: int,
    not_after: int,
) -> dict:
    document = {
        "v": 1,
        "target_id": TARGET_ID,
        "addresses": [TARGET_IPV4],
        "transport": "exchange",
        "ssh_host_fingerprint": FP_TARGET,
        "not_before": iso(not_before),
        "not_after": iso(not_after),
        "revision": revision,
        "certificate_id": certificate_id,
    }
    with h.db.read() as conn:
        kid, signature = h.runtime.keys.sign_target_certificate(conn, document)
    return {
        "document": document,
        "signature": b64url_encode(signature),
        "kid": kid,
    }


def _target_entry(certificate: dict) -> dict:
    document = certificate["document"]
    return {
        "target_id": TARGET_ID,
        "name": "work-pc",
        "addresses": list(document["addresses"]),
        "transport": document["transport"],
        "ssh_host_fingerprint": document["ssh_host_fingerprint"],
        "certificate": certificate,
        "grant": {"remote": "control", "files": "read", "clipboard": True},
    }


def _envelope(
    h,
    subject_id: str,
    targets: list[dict],
    *,
    revision: int,
    sequence: int,
    issued_at: int,
) -> dict:
    with h.db.read() as conn:
        payload = {
            "v": 1,
            "revision": revision,
            "sequence": sequence,
            "issued_at": iso(issued_at),
            "expires": iso(issued_at + 900),
            "subject_device_id": subject_id,
            "targets": targets,
            "revoked_targets": [],
            "authority_keys": h.runtime.keys.authority_key_objects(conn),
            "host_policy_keys": h.runtime.keys.host_policy_key_objects(conn),
            "password_ticket_keys": h.runtime.keys.password_ticket_key_objects(conn),
        }
        signatures = h.runtime.keys.sign_inventory(conn, payload)
    return {"payload": payload, "signatures": signatures}


def _initial_state(envelope: dict) -> dict:
    return {
        "content_digest": None,
        "highest_revision": 0,
        "highest_sequence": 0,
        "keys": [
            dict(key)
            for key in envelope["payload"]["authority_keys"]
            if key["status"] in ("active", "retiring")
        ],
    }


def _accept_initial(h, subject_id: str, now: int, certificate: dict) -> tuple[dict, dict]:
    envelope = _envelope(
        h,
        subject_id,
        [_target_entry(certificate)],
        revision=5,
        sequence=1,
        issued_at=now,
    )
    state = _initial_state(envelope)
    before_state = copy.deepcopy(state)
    before_envelope = copy.deepcopy(envelope)
    result = verify_inventory(envelope, state, subject_device_id=subject_id, now=now)
    assert result["accepted"], result
    assert state == before_state
    assert envelope == before_envelope
    assert result["trust_state"]["subject_device_id"] == subject_id
    assert result["trust_state"]["last_payload_sha256"] == hashlib.sha256(
        canonical_bytes(envelope["payload"])
    ).hexdigest()
    return envelope, result


def test_same_revision_modified_certificate_rejected_even_with_higher_revision(tmp_path):
    h, subject_id, now = _setup(tmp_path)
    cert1 = _certificate(
        h,
        revision=1,
        certificate_id="a" * 32,
        not_before=now - 60,
        not_after=now + 30 * 86400,
    )
    _, first = _accept_initial(h, subject_id, now, cert1)
    entry = first["trust_state"]["target_revisions"][TARGET_ID]
    assert entry == {
        "revision": 1,
        "certificate_id": "a" * 32,
        "document_sha256": _document_sha256(cert1["document"]),
    }

    state_before = copy.deepcopy(first["trust_state"])
    modified = _certificate(
        h,
        revision=1,
        certificate_id="a" * 32,
        not_before=now - 60,
        not_after=now + 31 * 86400,
    )
    assert modified["document"]["not_after"] != cert1["document"]["not_after"]
    envelope = _envelope(
        h,
        subject_id,
        [_target_entry(modified)],
        revision=6,
        sequence=2,
        issued_at=now + 1,
    )
    result = verify_inventory(
        envelope, first["trust_state"], subject_device_id=subject_id, now=now + 1
    )
    assert result["accepted"] is False
    assert result["reason"] == "certificate_invalid"
    assert result["certificate_reason"] == "certificate_revision_replay"
    assert result["target_id"] == TARGET_ID
    assert "trust_state" not in result
    assert first["trust_state"] == state_before


def test_identical_certificate_replay_is_accepted(tmp_path):
    h, subject_id, now = _setup(tmp_path)
    cert = _certificate(
        h,
        revision=1,
        certificate_id="a" * 32,
        not_before=now - 60,
        not_after=now + 30 * 86400,
    )
    envelope1, first = _accept_initial(h, subject_id, now, cert)
    entry = copy.deepcopy(first["trust_state"]["target_revisions"][TARGET_ID])
    state_before = copy.deepcopy(first["trust_state"])
    envelope2 = _envelope(
        h,
        subject_id,
        [_target_entry(cert)],
        revision=6,
        sequence=2,
        issued_at=now + 1,
    )
    result = verify_inventory(
        envelope2, first["trust_state"], subject_device_id=subject_id, now=now + 1
    )
    assert result["accepted"], result
    assert result["trust_state"]["target_revisions"][TARGET_ID] == entry
    assert first["trust_state"] == state_before

    assert first["trust_state"]["subject_device_id"] == subject_id
    assert first["trust_state"]["last_payload_sha256"] == hashlib.sha256(
        canonical_bytes(envelope1["payload"])
    ).hexdigest()
    replay = verify_inventory(
        envelope1, first["trust_state"], subject_device_id=subject_id, now=now
    )
    assert replay["accepted"], replay
    assert replay["trust_state"]["subject_device_id"] == subject_id
    assert replay["trust_state"]["last_payload_sha256"] == hashlib.sha256(
        canonical_bytes(envelope1["payload"])
    ).hexdigest()
    assert replay["trust_state"]["target_revisions"][TARGET_ID] == entry
    assert first["trust_state"] == state_before

    changed = _envelope(
        h,
        subject_id,
        [_target_entry(cert)],
        revision=5,
        sequence=1,
        issued_at=now + 1,
    )
    conflict = verify_inventory(
        changed, first["trust_state"], subject_device_id=subject_id, now=now + 1
    )
    assert conflict["accepted"] is False
    assert conflict["reason"] == "sequence_not_advanced"
    assert first["trust_state"] == state_before


def test_disappearance_preserves_high_water_and_reappearance_rollback_rejected(tmp_path):
    h, subject_id, now = _setup(tmp_path)
    cert1 = _certificate(
        h,
        revision=1,
        certificate_id="a" * 32,
        not_before=now - 60,
        not_after=now + 30 * 86400,
    )
    _, first = _accept_initial(h, subject_id, now, cert1)
    cert2 = _certificate(
        h,
        revision=2,
        certificate_id="b" * 32,
        not_before=now - 60,
        not_after=now + 31 * 86400,
    )
    updated_env = _envelope(
        h,
        subject_id,
        [_target_entry(cert2)],
        revision=6,
        sequence=2,
        issued_at=now + 1,
    )
    updated = verify_inventory(
        updated_env, first["trust_state"], subject_device_id=subject_id, now=now + 1
    )
    assert updated["accepted"], updated
    entry2 = updated["trust_state"]["target_revisions"][TARGET_ID]
    assert entry2 == {
        "revision": 2,
        "certificate_id": "b" * 32,
        "document_sha256": _document_sha256(cert2["document"]),
    }

    absent_env = _envelope(
        h,
        subject_id,
        [],
        revision=7,
        sequence=3,
        issued_at=now + 2,
    )
    absent = verify_inventory(
        absent_env, updated["trust_state"], subject_device_id=subject_id, now=now + 2
    )
    assert absent["accepted"], absent
    assert absent["trust_state"]["target_revisions"][TARGET_ID] == entry2
    state_before = copy.deepcopy(absent["trust_state"])

    rollback_env = _envelope(
        h,
        subject_id,
        [_target_entry(cert1)],
        revision=8,
        sequence=4,
        issued_at=now + 3,
    )
    rollback = verify_inventory(
        rollback_env, absent["trust_state"], subject_device_id=subject_id, now=now + 3
    )
    assert rollback["accepted"] is False
    assert rollback["reason"] == "certificate_invalid"
    assert rollback["certificate_reason"] == "certificate_revision_replay"
    assert "backwards" in rollback.get("detail", "")
    assert "trust_state" not in rollback
    assert absent["trust_state"] == state_before

    modified_same = _certificate(
        h,
        revision=2,
        certificate_id="b" * 32,
        not_before=now - 60,
        not_after=now + 32 * 86400,
    )
    conflict_env = _envelope(
        h,
        subject_id,
        [_target_entry(modified_same)],
        revision=9,
        sequence=5,
        issued_at=now + 4,
    )
    conflict = verify_inventory(
        conflict_env, absent["trust_state"], subject_device_id=subject_id, now=now + 4
    )
    assert conflict["accepted"] is False
    assert conflict["certificate_reason"] == "certificate_revision_replay"
    assert "identical canonical" in conflict.get("detail", "")
    assert absent["trust_state"] == state_before

    reappear_env = _envelope(
        h,
        subject_id,
        [_target_entry(cert2)],
        revision=10,
        sequence=6,
        issued_at=now + 5,
    )
    reappear = verify_inventory(
        reappear_env, absent["trust_state"], subject_device_id=subject_id, now=now + 5
    )
    assert reappear["accepted"], reappear
    assert reappear["trust_state"]["target_revisions"][TARGET_ID] == entry2
    assert absent["trust_state"] == state_before


def test_legacy_state_fails_closed_on_same_revision_and_accepts_higher(tmp_path):
    h, subject_id, now = _setup(tmp_path)
    cert1 = _certificate(
        h,
        revision=1,
        certificate_id="a" * 32,
        not_before=now - 60,
        not_after=now + 30 * 86400,
    )
    _, first = _accept_initial(h, subject_id, now, cert1)
    same_env = _envelope(
        h,
        subject_id,
        [_target_entry(cert1)],
        revision=6,
        sequence=2,
        issued_at=now + 1,
    )
    cert2 = _certificate(
        h,
        revision=2,
        certificate_id="b" * 32,
        not_before=now - 60,
        not_after=now + 31 * 86400,
    )
    higher_env = _envelope(
        h,
        subject_id,
        [_target_entry(cert2)],
        revision=6,
        sequence=2,
        issued_at=now + 1,
    )

    legacy_int = copy.deepcopy(first["trust_state"])
    legacy_int["target_revisions"] = {TARGET_ID: 1}
    int_before = copy.deepcopy(legacy_int)
    same = verify_inventory(
        same_env, legacy_int, subject_device_id=subject_id, now=now + 1
    )
    assert same["accepted"] is False
    assert same["reason"] == "certificate_invalid"
    assert same["certificate_reason"] == "certificate_revision_replay"
    assert "document_sha256" in same.get("detail", "") or "legacy" in same.get("detail", "")
    assert "trust_state" not in same
    assert legacy_int == int_before

    higher = verify_inventory(
        higher_env, legacy_int, subject_device_id=subject_id, now=now + 1
    )
    assert higher["accepted"], higher
    assert higher["trust_state"]["target_revisions"][TARGET_ID] == {
        "revision": 2,
        "certificate_id": "b" * 32,
        "document_sha256": _document_sha256(cert2["document"]),
    }
    assert legacy_int == int_before

    legacy_dict = copy.deepcopy(first["trust_state"])
    legacy_dict["target_revisions"] = {
        TARGET_ID: {"revision": 1, "certificate_id": "a" * 32}
    }
    dict_before = copy.deepcopy(legacy_dict)
    same_dict = verify_inventory(
        same_env, legacy_dict, subject_device_id=subject_id, now=now + 1
    )
    assert same_dict["accepted"] is False
    assert same_dict["certificate_reason"] == "certificate_revision_replay"
    assert (
        "document_sha256" in same_dict.get("detail", "")
        or "legacy" in same_dict.get("detail", "")
    )
    assert legacy_dict == dict_before
    higher_dict = verify_inventory(
        higher_env, legacy_dict, subject_device_id=subject_id, now=now + 1
    )
    assert higher_dict["accepted"], higher_dict
    assert (
        higher_dict["trust_state"]["target_revisions"][TARGET_ID]["document_sha256"]
        == _document_sha256(cert2["document"])
    )
    assert legacy_dict == dict_before

    malformed_digest = copy.deepcopy(first["trust_state"])
    malformed_digest["target_revisions"] = {
        TARGET_ID: {
            "revision": 1,
            "certificate_id": "a" * 32,
            "document_sha256": "not-a-sha256",
        }
    }
    bad_digest = verify_inventory(
        same_env, malformed_digest, subject_device_id=subject_id, now=now + 1
    )
    assert bad_digest["accepted"] is False
    assert bad_digest["certificate_reason"] == "certificate_revision_replay"

    malformed_state = copy.deepcopy(first["trust_state"])
    malformed_state["target_revisions"] = []
    invalid = verify_inventory(
        same_env, malformed_state, subject_device_id=subject_id, now=now + 1
    )
    assert invalid["accepted"] is False and invalid["reason"] == "invalid_trust_state"


def test_legacy_canonical_replay_and_conflicting_replay_fields_rejected(tmp_path):
    h, subject_id, now = _setup(tmp_path)
    cert = _certificate(
        h,
        revision=1,
        certificate_id="a" * 32,
        not_before=now - 60,
        not_after=now + 30 * 86400,
    )
    envelope, first = _accept_initial(h, subject_id, now, cert)
    canonical = canonical_bytes(envelope["payload"]).decode("utf-8")
    sha = hashlib.sha256(canonical_bytes(envelope["payload"])).hexdigest()

    legacy_state = copy.deepcopy(first["trust_state"])
    legacy_state.pop("last_payload_sha256")
    legacy_state.pop("subject_device_id")
    legacy_state["last_payload_canonical"] = canonical
    legacy_before = copy.deepcopy(legacy_state)
    replay = verify_inventory(
        envelope, legacy_state, subject_device_id=subject_id, now=now
    )
    assert replay["accepted"], replay
    assert replay["trust_state"]["subject_device_id"] == subject_id
    assert replay["trust_state"]["last_payload_sha256"] == sha
    assert legacy_state == legacy_before

    changed = _envelope(
        h,
        subject_id,
        [_target_entry(cert)],
        revision=5,
        sequence=1,
        issued_at=now + 1,
    )
    changed_canonical = canonical_bytes(changed["payload"]).decode("utf-8")
    rejected = verify_inventory(
        changed, legacy_state, subject_device_id=subject_id, now=now + 1
    )
    assert rejected["accepted"] is False
    assert rejected["reason"] == "sequence_not_advanced"
    assert legacy_state == legacy_before

    for bad_state in (
        {**first["trust_state"], "last_payload_canonical": changed_canonical},
        {**first["trust_state"], "last_payload_canonical": canonical, "last_payload_sha256": "0" * 64},
        {**first["trust_state"], "last_payload_sha256": "not-a-sha256"},
    ):
        state_before = copy.deepcopy(bad_state)
        result = verify_inventory(
            envelope, bad_state, subject_device_id=subject_id, now=now
        )
        assert result["accepted"] is False
        assert result["reason"] == "invalid_trust_state"
        assert bad_state == state_before


def test_subject_binding_is_enforced_and_cannot_be_rebound_by_candidate(tmp_path):
    h, subject_id, now = _setup(tmp_path)
    cert = _certificate(
        h,
        revision=1,
        certificate_id="a" * 32,
        not_before=now - 60,
        not_after=now + 30 * 86400,
    )
    envelope_a, first = _accept_initial(h, subject_id, now, cert)
    bound_state = first["trust_state"]
    assert bound_state["subject_device_id"] == subject_id
    bound_before = copy.deepcopy(bound_state)

    other_subject = "dev_phone_b"
    envelope_b = _envelope(
        h,
        other_subject,
        [_target_entry(cert)],
        revision=6,
        sequence=2,
        issued_at=now + 1,
    )
    for kwargs in (
        {"subject_device_id": other_subject},
        {},
    ):
        result = verify_inventory(
            envelope_b, bound_state, now=now + 1, **kwargs
        )
        assert result["accepted"] is False and result["reason"] == "subject_mismatch"
    mismatch_arg = verify_inventory(
        envelope_a, bound_state, subject_device_id=other_subject, now=now
    )
    assert mismatch_arg["accepted"] is False and mismatch_arg["reason"] == "subject_mismatch"
    assert bound_state == bound_before

    malformed = copy.deepcopy(bound_state)
    malformed["subject_device_id"] = "not a device id"
    malformed_result = verify_inventory(
        envelope_a, malformed, subject_device_id=subject_id, now=now
    )
    assert malformed_result["accepted"] is False
    assert malformed_result["reason"] == "invalid_trust_state"

    unbound = _initial_state(envelope_a)
    assert "subject_device_id" not in unbound
    rebound_a = verify_inventory(
        envelope_a, unbound, subject_device_id=subject_id, now=now
    )
    assert rebound_a["accepted"], rebound_a
    assert rebound_a["trust_state"]["subject_device_id"] == subject_id
    unbound_b = _initial_state(envelope_a)
    rebound_b = verify_inventory(
        envelope_b, unbound_b, subject_device_id=other_subject, now=now + 1
    )
    assert rebound_b["accepted"], rebound_b
    assert rebound_b["trust_state"]["subject_device_id"] == other_subject


LOCAL_SUBJECT = "dev_phone_a"


def _verifier_reason(result: dict) -> str | None:
    if result["accepted"]:
        return None
    reason = result.get("reason")
    if reason == "subject_mismatch":
        return "subject_mismatch"
    if reason == "certificate_invalid" and result.get("certificate_reason") == "certificate_revision_replay":
        return "certificate_revision_replay"
    raise AssertionError(f"unmapped inventory verifier rejection: {result}")


def test_shared_inventory_history_continuous_consumption():
    history = load_vector("inventory-history")
    assert history["schema"] == 1
    assert history["protocol"] == "ownmesh-inventory-history-v1"
    assert history["subject_device_id"] == LOCAL_SUBJECT
    target_id = history["target_id"]
    assert target_id == TARGET_ID

    inventory = load_vector("inventory")
    seed = next(
        vector
        for vector in inventory["vectors"]
        if vector["id"] == history["seed_vector_id"]
    )
    seed_before = copy.deepcopy(seed["trust_state"])
    seed_envelope_before = copy.deepcopy(seed["envelope"])
    seed_now = iso_ts_to_epoch(seed["envelope"]["payload"]["issued_at"])
    seed_result = verify_inventory(
        seed["envelope"],
        seed["trust_state"],
        subject_device_id=LOCAL_SUBJECT,
        now=seed_now,
    )
    assert seed_result["accepted"], seed_result
    assert seed["trust_state"] == seed_before
    assert seed["envelope"] == seed_envelope_before
    trusted_state = seed_result["trust_state"]
    trusted_payload = copy.deepcopy(seed["envelope"]["payload"])

    for step in history["steps"]:
        step_id = step["id"]
        envelope = step["envelope"]
        expect = step["expect"]
        state_before = copy.deepcopy(trusted_state)
        payload_before = copy.deepcopy(trusted_payload)
        envelope_before = copy.deepcopy(envelope)
        now = iso_ts_to_epoch(envelope["payload"]["issued_at"])
        result = verify_inventory(
            envelope,
            trusted_state,
            subject_device_id=LOCAL_SUBJECT,
            now=now,
        )
        assert trusted_state == state_before, step_id
        assert trusted_payload == payload_before, step_id
        assert envelope == envelope_before, step_id
        assert result["accepted"] is expect["accepted"], (step_id, result)
        assert _verifier_reason(result) == expect["reason"], (step_id, result)

        if result["accepted"]:
            trusted_state = result["trust_state"]
            trusted_payload = copy.deepcopy(envelope["payload"])
        else:
            assert "trust_state" not in result, step_id

        assert trusted_state["highest_sequence"] == expect["highest_sequence"], step_id
        assert trusted_state["highest_revision"] == expect["highest_revision"], step_id
        certificate_state = trusted_state["target_revisions"][target_id]
        assert certificate_state["revision"] == expect["certificate_revision"], step_id
        digest = expect["document_sha256"]
        assert len(digest) == 64 and all(ch in "0123456789abcdef" for ch in digest), step_id
        assert certificate_state["document_sha256"] == digest, step_id
        target_present = any(
            entry["target_id"] == target_id for entry in trusted_payload["targets"]
        )
        assert target_present is expect["target_present"], step_id
