from __future__ import annotations

import base64
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from conftest import ISSUED, NONCE, NOW, base_policy_dict

from ownmesh_guards import GRANT_PREFIX
from ownmesh_guards.canonical import canonical_bytes, key_id, loads_strict
from ownmesh_guards.config import validate_policy_dict
from ownmesh_guards.errors import (
    GRANT_DEVICE_MISMATCH,
    GRANT_DIRECTION_NOT_ALLOWED,
    GRANT_DUPLICATE_KEY,
    GRANT_ENDPOINT_MISMATCH,
    GRANT_EXPIRED,
    GRANT_INVALID_JSON,
    GRANT_KEY_NOT_ACTIVE,
    GRANT_KID_MISMATCH,
    GRANT_MISSING_FIELD,
    GRANT_NONCE_INVALID,
    GRANT_NOT_YET_VALID,
    GRANT_PLATFORM_MISMATCH,
    GRANT_POLICY_MISMATCH,
    GRANT_PORT_NOT_ALLOWED,
    GRANT_SIGNATURE_INVALID,
    GRANT_SIGNATURE_MALFORMED,
    GRANT_SIGNING_KEY_MISMATCH,
    GRANT_SUBJECT_MISMATCH,
    GRANT_TIME_INVALID,
    GRANT_UNKNOWN_FIELD,
    GRANT_VALIDITY_TOO_LONG,
    GRANT_WRONG_VERSION,
    KEY_EXISTS,
    SIGN_REQUEST_INVALID,
    GuardError,
)
from ownmesh_guards.grants import (
    build_grant_payload,
    create_signed_grant,
    generate_recovery_key,
    load_private_key,
    parse_grant_text,
    public_key_hex,
    signing_message,
    verify_grant,
    write_grant_file,
    write_private_key_pem,
)


def test_prefix_matches_registered_domain_separation() -> None:
    assert GRANT_PREFIX == b"OwnMesh guard recovery v1\n"


def test_valid_grant_verifies(linux_policy, grant_factory, recovery_private) -> None:
    grant = grant_factory(linux_policy)
    verified = verify_grant(grant, linux_policy, now=NOW, expected_kid=linux_policy.key_id)
    assert verified.subject == 1000
    assert verified.ip == "100.64.0.10" and verified.port == 22
    assert verified.nonce == NONCE
    assert verified.validity_seconds == 120
    assert verified.remaining_seconds(NOW) == 60.0
    assert verified.key_id == linux_policy.key_id
    assert verified.key_id == key_id(linux_policy.recovery_key)
    assert "signature" not in verified.payload
    assert verified.public_record()["direction"] == "outbound"
    assert "signature" not in verified.public_record()


def test_signature_covers_prefix_plus_canonical_payload_without_signature(linux_policy, payload_factory, recovery_private) -> None:
    payload = payload_factory(linux_policy)
    # Independent reconstruction using raw cryptography APIs.
    message = b"OwnMesh guard recovery v1\n" + canonical_bytes(payload)
    assert signing_message(payload) == message
    sig = recovery_private.sign(message)
    grant = dict(payload)
    grant["signature"] = base64.urlsafe_b64encode(sig).rstrip(b"=").decode("ascii")
    verified = verify_grant(grant, linux_policy, now=NOW)
    assert verified.signature == sig
    # Field order in the JSON file must not matter for verification.
    reordered = {k: grant[k] for k in reversed(list(grant))}
    assert verify_grant(reordered, linux_policy, now=NOW).grant_sha256 == verified.grant_sha256


def test_tampered_payload_or_signature_rejected(linux_policy, grant_factory, recovery_private) -> None:
    grant = grant_factory(linux_policy)
    raw = bytearray(base64.urlsafe_b64decode(grant["signature"] + "=="))
    raw[0] ^= 0x01
    grant["signature"] = base64.urlsafe_b64encode(bytes(raw)).rstrip(b"=").decode("ascii")
    with pytest.raises(GuardError) as exc:
        verify_grant(grant, linux_policy, now=NOW)
    assert exc.value.code == GRANT_SIGNATURE_INVALID

    grant2 = grant_factory(linux_policy)
    grant2["port"] = 443
    with pytest.raises(GuardError) as exc2:
        verify_grant(grant2, linux_policy, now=NOW)
    assert exc2.value.code == GRANT_SIGNATURE_INVALID


def test_signature_by_wrong_key_rejected(linux_policy, grant_factory, other_private) -> None:
    grant = grant_factory(linux_policy, key=other_private)
    with pytest.raises(GuardError) as exc:
        verify_grant(grant, linux_policy, now=NOW)
    assert exc.value.code == GRANT_SIGNATURE_INVALID


def test_expired_grant_rejected_at_and_after_expiry(linux_policy, grant_factory) -> None:
    grant = grant_factory(linux_policy)
    at_expiry = datetime(2026, 6, 1, 0, 2, 0, tzinfo=UTC)
    for check_time in (at_expiry, at_expiry + timedelta(seconds=1)):
        with pytest.raises(GuardError) as exc:
            verify_grant(grant, linux_policy, now=check_time)
        assert exc.value.code == GRANT_EXPIRED
    # last valid second
    assert verify_grant(grant, linux_policy, now=at_expiry - timedelta(seconds=1)).remaining_seconds(at_expiry - timedelta(seconds=1)) == 1.0


def test_default_verification_clock_keeps_subsecond_expiry_precision(monkeypatch, linux_policy, grant_factory) -> None:
    import ownmesh_guards.grants as grants_mod

    grant = grant_factory(linux_policy)
    expiry = datetime(2026, 6, 1, 0, 2, 0, tzinfo=UTC)
    monkeypatch.setattr(grants_mod, "now_utc", lambda: expiry + timedelta(microseconds=1))
    with pytest.raises(GuardError) as exc:
        verify_grant(grant, linux_policy)
    assert exc.value.code == GRANT_EXPIRED
    monkeypatch.setattr(grants_mod, "now_utc", lambda: expiry - timedelta(microseconds=1))
    assert verify_grant(grant, linux_policy).remaining_seconds(expiry) == pytest.approx(0.0)


def test_not_yet_valid_grant_rejected(linux_policy, grant_factory) -> None:
    grant = grant_factory(linux_policy)
    with pytest.raises(GuardError) as exc:
        verify_grant(grant, linux_policy, now=datetime(2026, 5, 31, 23, 59, 59, tzinfo=UTC))
    assert exc.value.code == GRANT_NOT_YET_VALID


def test_validity_limits(linux_policy, grant_factory) -> None:
    ok = grant_factory(linux_policy, expires_at="2026-06-01T00:05:00Z")  # exactly 300s
    assert verify_grant(ok, linux_policy, now=NOW).validity_seconds == 300
    too_long = grant_factory(linux_policy, expires_at="2026-06-01T00:05:01Z")  # 301s
    with pytest.raises(GuardError) as exc:
        verify_grant(too_long, linux_policy, now=NOW)
    assert exc.value.code == GRANT_VALIDITY_TOO_LONG
    zero = grant_factory(linux_policy, expires_at=ISSUED)
    with pytest.raises(GuardError) as exc2:
        verify_grant(zero, linux_policy, now=NOW)
    assert exc2.value.code == GRANT_TIME_INVALID
    negative = grant_factory(linux_policy, expires_at="2026-05-31T23:59:00Z")
    with pytest.raises(GuardError) as exc3:
        verify_grant(negative, linux_policy, now=NOW)
    assert exc3.value.code == GRANT_TIME_INVALID


@pytest.mark.parametrize("field,value,code", [
    ("platform", "windows", GRANT_PLATFORM_MISMATCH),
    ("device", "workstation-2", GRANT_DEVICE_MISMATCH),
    ("policy_sha256", "0" * 64, GRANT_POLICY_MISMATCH),
    ("subject", 1001, GRANT_SUBJECT_MISMATCH),
    ("subject", "1000", GRANT_SUBJECT_MISMATCH),
    ("subject", True, GRANT_SUBJECT_MISMATCH),
    ("ip", "100.64.0.11", GRANT_ENDPOINT_MISMATCH),
    ("port", 443, GRANT_ENDPOINT_MISMATCH),
    ("port", 8080, GRANT_PORT_NOT_ALLOWED),
    ("nonce", "ABC", GRANT_NONCE_INVALID),
    ("nonce", "00112233445566778899AABBCCDDEEFF", GRANT_NONCE_INVALID),
    ("nonce", "00" * 15, GRANT_NONCE_INVALID),
    ("version", 2, GRANT_WRONG_VERSION),
    ("version", True, GRANT_WRONG_VERSION),
])
def test_binding_and_field_mismatches_rejected(linux_policy, grant_factory, field, value, code) -> None:
    grant = grant_factory(linux_policy, **{field: value})
    with pytest.raises(GuardError) as exc:
        verify_grant(grant, linux_policy, now=NOW)
    assert exc.value.code == code


@pytest.mark.parametrize("ts", [
    "2026-06-01T00:00:00+00:00",
    "2026-06-01 00:00:00Z",
    "2026-06-01T00:00:00",
    "2026-06-01T00:00:00.000Z",
    "2026-13-01T00:00:00Z",
])
def test_timestamp_format_is_strict(linux_policy, grant_factory, ts) -> None:
    grant = grant_factory(linux_policy, issued_at=ts)
    with pytest.raises(GuardError) as exc:
        verify_grant(grant, linux_policy, now=NOW)
    assert exc.value.code == GRANT_TIME_INVALID


def test_unknown_extra_and_direction_fields_rejected(linux_policy, grant_factory) -> None:
    grant = grant_factory(linux_policy)
    grant["kid"] = linux_policy.key_id
    with pytest.raises(GuardError) as exc:
        verify_grant(grant, linux_policy, now=NOW)
    assert exc.value.code == GRANT_UNKNOWN_FIELD
    for field, code in (("direction", GRANT_DIRECTION_NOT_ALLOWED), ("protocol", GRANT_DIRECTION_NOT_ALLOWED)):
        grant2 = grant_factory(linux_policy)
        grant2[field] = "outbound" if field == "direction" else "tcp"
        with pytest.raises(GuardError) as exc2:
            verify_grant(grant2, linux_policy, now=NOW)
        assert exc2.value.code == code


def test_missing_fields_rejected(linux_policy, grant_factory) -> None:
    for field in ("signature", "nonce", "policy_sha256", "version"):
        grant = grant_factory(linux_policy)
        del grant[field]
        with pytest.raises(GuardError) as exc:
            verify_grant(grant, linux_policy, now=NOW)
        assert exc.value.code == GRANT_MISSING_FIELD


def test_signature_encoding_must_be_canonical_unpadded_base64url(linux_policy, grant_factory) -> None:
    grant = grant_factory(linux_policy)
    padded = grant["signature"] + "="
    grant["signature"] = padded
    with pytest.raises(GuardError) as exc:
        verify_grant(grant, linux_policy, now=NOW)
    assert exc.value.code == GRANT_SIGNATURE_MALFORMED

    grant2 = grant_factory(linux_policy)
    std_b64 = base64.b64encode(base64.urlsafe_b64decode(grant2["signature"] + "==")).decode("ascii")  # may contain + /
    if "+" in std_b64 or "/" in std_b64:
        grant2["signature"] = std_b64.rstrip("=")
        with pytest.raises(GuardError) as exc2:
            verify_grant(grant2, linux_policy, now=NOW)
        assert exc2.value.code == GRANT_SIGNATURE_MALFORMED

    grant3 = grant_factory(linux_policy)
    grant3["signature"] = grant3["signature"][:-2]
    with pytest.raises(GuardError) as exc3:
        verify_grant(grant3, linux_policy, now=NOW)
    assert exc3.value.code == GRANT_SIGNATURE_MALFORMED


def test_kid_mismatch_and_non_active_key_status_rejected(linux_policy, grant_factory) -> None:
    grant = grant_factory(linux_policy)
    with pytest.raises(GuardError) as exc:
        verify_grant(grant, linux_policy, now=NOW, expected_kid="0000000000000000")
    assert exc.value.code == GRANT_KID_MISMATCH
    for status in ("verify_only", "retired", "next", "unknown", ""):
        with pytest.raises(GuardError) as exc2:
            verify_grant(grant, linux_policy, now=NOW, key_status=status)
        assert exc2.value.code == GRANT_KEY_NOT_ACTIVE


def test_duplicate_json_keys_in_grant_rejected() -> None:
    with pytest.raises(GuardError) as exc:
        parse_grant_text('{"version":1,"version":1}')
    assert exc.value.code == GRANT_DUPLICATE_KEY
    with pytest.raises(GuardError) as exc2:
        parse_grant_text("{not json")
    assert exc2.value.code == GRANT_INVALID_JSON


def test_windows_grant_verifies_and_linux_grant_rejects_windows_policy(windows_policy, linux_policy, grant_factory) -> None:
    grant = grant_factory(windows_policy)
    verified = verify_grant(grant, windows_policy, now=NOW)
    assert verified.subject == windows_policy.rescue.subject and verified.port == 443
    with pytest.raises(GuardError) as exc:
        verify_grant(grant, linux_policy, now=NOW)
    assert exc.value.code in (GRANT_PLATFORM_MISMATCH, GRANT_SIGNATURE_INVALID)  # different policy key/signature


def test_policy_reinstall_invalidates_grant(policy_factory, grant_factory) -> None:
    p1 = policy_factory("linux")
    grant = grant_factory(p1)
    p2 = policy_factory("linux", interfaces=["ownmesh0", "tun1"])
    assert p2.device == p1.device
    with pytest.raises(GuardError) as exc:
        verify_grant(grant, p2, now=NOW)
    assert exc.value.code == GRANT_POLICY_MISMATCH


def test_create_signed_grant_roundtrip(linux_policy, tmp_path: Path) -> None:
    key = generate_recovery_key()
    policy = validate_policy_dict({**base_policy_dict("linux", public_key_hex(key))})
    grant = create_signed_grant(
        key, policy, subject=1000, ip="100.64.0.10", port=22, seconds=120,
        issued_at=NOW - timedelta(minutes=1), nonce=NONCE,
    )
    verified = verify_grant(grant, policy, now=NOW)
    assert verified.nonce == NONCE
    out = tmp_path / "grant.json"
    write_grant_file(out, grant)
    assert out.exists()
    loaded = loads_strict(out.read_text(encoding="utf-8"))
    assert verify_grant(loaded, policy, now=NOW).grant_sha256 == verified.grant_sha256
    with pytest.raises(GuardError) as exc:
        write_grant_file(out, grant)
    assert exc.value.code == "grant_output_exists"
    write_grant_file(out, grant, force=True)


def test_create_signed_grant_validation(linux_policy, tmp_path: Path, recovery_private, other_private) -> None:
    issued = NOW - timedelta(minutes=1)
    with pytest.raises(GuardError) as exc:
        create_signed_grant(other_private, linux_policy, subject=1000, ip="100.64.0.10", port=22, seconds=60, issued_at=issued)
    assert exc.value.code == GRANT_SIGNING_KEY_MISMATCH
    for kwargs in (
        {"subject": 1001},
        {"ip": "100.64.0.11"},
        {"port": 443},
        {"port": 8080},
        {"seconds": 301},
        {"seconds": 0},
        {"seconds": -5},
        {"nonce": "zz"},
        {"issued_at": NOW.replace(microsecond=5000)},
    ):
        base = {"subject": 1000, "ip": "100.64.0.10", "port": 22, "seconds": 60, "issued_at": issued}
        base.update(kwargs)
        with pytest.raises(GuardError) as exc2:
            create_signed_grant(recovery_private, linux_policy, **base)
        assert exc2.value.code == SIGN_REQUEST_INVALID
    with pytest.raises(GuardError) as exc3:
        create_signed_grant(recovery_private, linux_policy, subject=1000, ip="100.64.0.10", port=22, seconds=60, issued_at=issued, expected_kid="deadbeefdeadbeef")
    assert exc3.value.code == GRANT_KID_MISMATCH


def test_build_grant_payload_uses_policy_values(linux_policy) -> None:
    payload = build_grant_payload(linux_policy, subject=1000, ip="100.64.0.10", port=22, seconds=300, issued_at=NOW, nonce=NONCE)
    assert payload["platform"] == "linux" and payload["device"] == "workstation-1"
    assert payload["policy_sha256"] == linux_policy.fingerprint
    assert payload["issued_at"] == "2026-06-01T00:01:00Z"
    assert payload["expires_at"] == "2026-06-01T00:06:00Z"


def test_private_key_pem_roundtrip_and_no_overwrite(tmp_path: Path) -> None:
    key = generate_recovery_key()
    path = tmp_path / "offline" / "recovery.key"
    write_private_key_pem(path, key)
    pem = path.read_bytes()
    assert pem.startswith(b"-----BEGIN PRIVATE KEY-----")
    assert public_key_hex(load_private_key(path)) == public_key_hex(key)
    with pytest.raises(GuardError) as exc:
        write_private_key_pem(path, key)
    assert exc.value.code == KEY_EXISTS
    bad = tmp_path / "bad.key"
    bad.write_text("not a pem", encoding="utf-8")
    with pytest.raises(GuardError) as exc2:
        load_private_key(bad)
    assert exc2.value.code == "key_invalid"
    # error messages never echo file contents
    assert "not a pem" not in str(exc2.value)
