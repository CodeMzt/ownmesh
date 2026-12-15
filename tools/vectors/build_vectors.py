#!/usr/bin/env python3
"""Deterministically build OwnMesh M0 protocol vectors and bootstrap examples.

This script owns the fixed TEST-ONLY Ed25519 seeds and generates:
  contracts/protocol/vectors/test-keys.json
  contracts/protocol/vectors/target-certificate.json
  contracts/protocol/vectors/inventory.json
  contracts/protocol/vectors/inventory-history.json
  contracts/protocol/vectors/host-policy.json
  contracts/protocol/vectors/desktop-password.json
  contracts/protocol/vectors/bootstrap.json
  contracts/bootstrap/examples/enroll-workstation.json
  contracts/bootstrap/examples/reauth-proxy-only.json

Usage:
  python tools/vectors/build_vectors.py --write   # regenerate checked-in files
  python tools/vectors/build_vectors.py --check   # fail on any drift

Requires Python 3.12 and cryptography==46.0.3 (see tools/requirements.txt).
The keys below are public test-only constants. Never use them outside tests.
"""

from __future__ import annotations

import argparse
import base64
import copy
import hashlib
import json
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[2]
VECTORS_DIR = ROOT / "contracts" / "protocol" / "vectors"
EXAMPLES_DIR = ROOT / "contracts" / "bootstrap" / "examples"

MAX_SAFE_INTEGER = 2**53 - 1
TEST_ONLY_WARNING = (
    "FIXED TEST-ONLY KEYS. These seeds are public, deterministic, and used only to "
    "reproduce contract vectors. Never use them in any deployment, bundle, or test of "
    "production trust."
)

# kid -> (fixed 32-byte test-only seed hex, purpose, not_before, not_after)
TEST_KEYS: dict[str, dict[str, str]] = {
    "ta_k0": {
        "seed_hex": "10" * 32,
        "purpose": "target-authority",
        "not_before": "2025-01-01T00:00:00Z",
        "not_after": "2027-01-01T00:00:00Z",
    },
    "ta_k1": {
        "seed_hex": "11" * 32,
        "purpose": "target-authority",
        "not_before": "2026-01-01T00:00:00Z",
        "not_after": "2028-01-01T00:00:00Z",
    },
    "ta_k2": {
        "seed_hex": "12" * 32,
        "purpose": "target-authority",
        "not_before": "2025-06-01T00:00:00Z",
        "not_after": "2027-06-01T00:00:00Z",
    },
    "ta_k3": {
        "seed_hex": "13" * 32,
        "purpose": "target-authority",
        "not_before": "2025-01-01T00:00:00Z",
        "not_after": "2027-06-01T00:00:00Z",
    },
    "ta_k4": {
        "seed_hex": "14" * 32,
        "purpose": "target-authority",
        "not_before": "2026-06-01T00:00:00Z",
        "not_after": "2028-06-01T00:00:00Z",
    },
    "hp_k0": {
        "seed_hex": "20" * 32,
        "purpose": "host-policy",
        "not_before": "2025-01-01T00:00:00Z",
        "not_after": "2027-01-01T00:00:00Z",
    },
    "hp_k1": {
        "seed_hex": "21" * 32,
        "purpose": "host-policy",
        "not_before": "2026-01-01T00:00:00Z",
        "not_after": "2028-01-01T00:00:00Z",
    },
    "hp_k2": {
        "seed_hex": "22" * 32,
        "purpose": "host-policy",
        "not_before": "2025-01-01T00:00:00Z",
        "not_after": "2027-01-01T00:00:00Z",
    },
    "pt_k0": {
        "seed_hex": "30" * 32,
        "purpose": "password-ticket",
        "not_before": "2025-01-01T00:00:00Z",
        "not_after": "2027-01-01T00:00:00Z",
    },
    "pt_k1": {
        "seed_hex": "31" * 32,
        "purpose": "password-ticket",
        "not_before": "2026-01-01T00:00:00Z",
        "not_after": "2028-01-01T00:00:00Z",
    },
    "pt_k2": {
        "seed_hex": "32" * 32,
        "purpose": "password-ticket",
        "not_before": "2025-01-01T00:00:00Z",
        "not_after": "2027-01-01T00:00:00Z",
    },
}

PREFIX_INVENTORY = "OwnMesh inventory v1\n"
PREFIX_TARGET_CERT = "OwnMesh target-certificate v1\n"
PREFIX_HOST_POLICY = "OwnMesh host policy v1\n"
PREFIX_DESKTOP_PASSWORD = "OwnMesh desktop password v1\n"
PREFIX_BOOTSTRAP_FINGERPRINT = "OwnMesh bootstrap v1\n"

UTC_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")


class CanonicalJSONError(ValueError):
    """Raised when a value is outside the rfc8785-style-v1 profile."""


def _validate_canonical(value: Any, path: str = "$") -> None:
    if value is None or isinstance(value, bool):
        return
    if isinstance(value, int):
        if value < -MAX_SAFE_INTEGER or value > MAX_SAFE_INTEGER:
            raise CanonicalJSONError(f"{path}: integer outside +/-2^53-1")
        return
    if isinstance(value, float):
        raise CanonicalJSONError(f"{path}: floating-point numbers are not supported")
    if isinstance(value, str):
        try:
            value.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise CanonicalJSONError(f"{path}: string is not valid UTF-8") from exc
        return
    if isinstance(value, list):
        for index, item in enumerate(value):
            _validate_canonical(item, f"{path}[{index}]")
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise CanonicalJSONError(f"{path}: object key is not a string")
            try:
                key.encode("utf-8")
            except UnicodeEncodeError as exc:
                raise CanonicalJSONError(f"{path}: object key is not valid UTF-8") from exc
            _validate_canonical(item, f"{path}.{key}")
        return
    raise CanonicalJSONError(f"{path}: unsupported type {type(value).__name__}")


def canonical_json(value: Any) -> str:
    """RFC 8785-style canonical JSON: code-point sorted keys, no whitespace, integers only."""
    _validate_canonical(value)
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    )


def canonical_bytes(value: Any) -> bytes:
    return canonical_json(value).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64u_nopad_decode(text: str) -> bytes:
    if not isinstance(text, str) or "=" in text or not re.fullmatch(r"[A-Za-z0-9_-]*", text):
        raise ValueError("non-canonical unpadded base64url")
    padded = text + "=" * ((4 - len(text) % 4) % 4)
    raw = base64.urlsafe_b64decode(padded.encode("ascii"))
    if b64u(raw) != text:
        raise ValueError("non-canonical unpadded base64url")
    return raw


def private_key(kid: str) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(bytes.fromhex(TEST_KEYS[kid]["seed_hex"]))


def public_key_bytes(kid: str) -> bytes:
    return private_key(kid).public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )


def public_key_b64u(kid: str) -> str:
    return b64u(public_key_bytes(kid))


def sign_bytes(kid: str, message: bytes) -> str:
    return b64u(private_key(kid).sign(message))


def verify_bytes(kid: str, message: bytes, signature_b64u: str) -> bool:
    try:
        private_key(kid).public_key().verify(
            b64u_nopad_decode(signature_b64u), message
        )
        return True
    except (InvalidSignature, ValueError):
        return False


def key_object(kid: str, status: str | None = None) -> dict[str, Any]:
    meta = TEST_KEYS[kid]
    obj: dict[str, Any] = {
        "kid": kid,
        "purpose": meta["purpose"],
        "public_key": public_key_b64u(kid),
        "not_before": meta["not_before"],
        "not_after": meta["not_after"],
    }
    if status is not None:
        obj["status"] = status
    return obj


def authority_key(kid: str, status: str) -> dict[str, Any]:
    assert TEST_KEYS[kid]["purpose"] == "target-authority"
    return key_object(kid, status)


def host_policy_key(kid: str) -> dict[str, Any]:
    assert TEST_KEYS[kid]["purpose"] == "host-policy"
    return key_object(kid)


def password_ticket_key(kid: str) -> dict[str, Any]:
    assert TEST_KEYS[kid]["purpose"] == "password-ticket"
    return key_object(kid)


def sign_document(kid: str, prefix: str, payload_obj: Any) -> str:
    return sign_bytes(kid, prefix.encode("utf-8") + canonical_bytes(payload_obj))


def validate_timestamp(value: str) -> datetime:
    if not UTC_RE.fullmatch(value):
        raise ValueError(f"bad UTC timestamp: {value}")
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def isoTimestamp(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def signed_envelope(prefix: str, payload: dict[str, Any], signers: list[str]) -> list[dict[str, str]]:
    message = prefix.encode("utf-8") + canonical_bytes(payload)
    return [{"kid": kid, "signature": sign_bytes(kid, message)} for kid in sorted(signers)]


def parse_locator(locator: str) -> dict[str, Any]:
    """Strict locator parser used for vector generation and documented in locator.md."""
    if not isinstance(locator, str):
        raise ValueError("non_ascii")
    if any(ord(ch) > 0x7F for ch in locator):
        raise ValueError("non_ascii")
    raw = locator.encode("ascii")
    if len(raw) > 512:
        raise ValueError("too_long")
    prefix = "ownmesh://join/v1?"
    if not locator.startswith(prefix):
        raise ValueError("bad_prefix")
    rest = locator[len(prefix):]
    if "#" in rest or any(ch.isspace() or ord(ch) < 0x20 for ch in rest):
        raise ValueError("unexpected_character")
    parts = rest.split("&")
    if len(parts) != 3:
        raise ValueError("wrong_param_order")
    keys = [part.split("=", 1)[0] if "=" in part else "" for part in parts]
    if keys != ["s", "b", "f"]:
        raise ValueError("wrong_param_order")
    s_raw = parts[0][2:]
    b_value = parts[1][2:]
    f_value = parts[2][2:]
    if not re.fullmatch(r"[0-9a-f]{32}", b_value):
        raise ValueError("bad_bootstrap_id")
    if not re.fullmatch(r"[0-9a-f]{64}", f_value):
        raise ValueError("bad_fingerprint")
    if not s_raw:
        raise ValueError("bad_percent_encoding")
    out = bytearray()
    index = 0
    while index < len(s_raw):
        ch = s_raw[index]
        if ch == "%":
            if index + 2 >= len(s_raw):
                raise ValueError("bad_percent_encoding")
            hex_part = s_raw[index + 1:index + 3]
            if not re.fullmatch(r"[0-9A-F]{2}", hex_part):
                raise ValueError("bad_percent_encoding")
            out.append(int(hex_part, 16))
            index += 3
        elif ch in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~":
            out.extend(ch.encode("ascii"))
            index += 1
        else:
            raise ValueError("bad_percent_encoding")
    try:
        s_value = out.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("bad_percent_encoding") from exc
    if percent_encode_origin(s_value) != s_raw:
        raise ValueError("bad_percent_encoding")
    if not (HTTPS_ORIGIN_RE.fullmatch(s_value) or LOOPBACK_HTTP_ORIGIN_RE.fullmatch(s_value)):
        if s_value.startswith("http://"):
            raise ValueError("non_https_origin")
        raise ValueError("invalid_portal_origin")
    return {"s": s_value, "b": b_value, "f": f_value, "bytes": len(raw)}


HTTPS_ORIGIN_RE = re.compile(
    r"^https://[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*(:[1-9][0-9]{0,4})?$"
)
LOOPBACK_HTTP_ORIGIN_RE = re.compile(
    r"^http://(127\.0\.0\.1|localhost|\[::1\])(:[1-9][0-9]{0,4})?$"
)
UNRESERVED_BYTES = set(
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"
)


def percent_encode_origin(origin: str) -> str:
    pieces: list[str] = []
    for byte in origin.encode("utf-8"):
        if byte in UNRESERVED_BYTES:
            pieces.append(chr(byte))
        else:
            pieces.append(f"%{byte:02X}")
    return "".join(pieces)


def build_locator(portal_origin: str, bootstrap_id: str, fingerprint: str) -> str:
    return (
        "ownmesh://join/v1?s="
        + percent_encode_origin(portal_origin)
        + "&b="
        + bootstrap_id
        + "&f="
        + fingerprint
    )


def fingerprint_display(fingerprint: str) -> str:
    head = fingerprint[:32].upper()
    return "-".join(head[i:i + 4] for i in range(0, 32, 4))


def target_fingerprint(seed_label: str) -> str:
    digest = hashlib.sha256(f"ownmesh-test-only-host-key:{seed_label}".encode("utf-8")).digest()
    return "SHA256:" + base64.b64encode(digest).decode("ascii")


def vector_fingerprint_inputs(prefix: str, obj: dict[str, Any]) -> dict[str, Any]:
    canon = canonical_json(obj)
    signing_input = prefix + canon
    return {
        "canonical_payload": canon,
        "signing_prefix": prefix,
        "signing_input_utf8": signing_input,
        "signing_input_sha256_hex": sha256_hex(signing_input.encode("utf-8")),
    }


def make_target_cert(
    target_id: str,
    addresses: list[str],
    transport: str,
    ssh_fingerprint: str,
    revision: int,
    certificate_id: str,
    signer_kid: str,
    not_before: str = "2026-01-01T00:00:00Z",
    not_after: str = "2026-06-30T00:00:00Z",
) -> dict[str, Any]:
    document = {
        "v": 1,
        "target_id": target_id,
        "addresses": addresses,
        "transport": transport,
        "ssh_host_fingerprint": ssh_fingerprint,
        "not_before": not_before,
        "not_after": not_after,
        "revision": revision,
        "certificate_id": certificate_id,
    }
    signature = sign_document(signer_kid, PREFIX_TARGET_CERT, document)
    return {
        "document": document,
        "signature": signature,
        "kid": signer_kid,
        "not_before": not_before,
        "not_after": not_after,
    }


def build_test_keys() -> dict[str, Any]:
    keys = []
    for kid, meta in TEST_KEYS.items():
        keys.append(
            {
                "kid": kid,
                "purpose": meta["purpose"],
                "seed_hex": meta["seed_hex"],
                "public_key": public_key_b64u(kid),
                "not_before": meta["not_before"],
                "not_after": meta["not_after"],
            }
        )
    return {
        "schema": 1,
        "protocol": "ownmesh-test-vectors-v1",
        "algorithm": "Ed25519",
        "warning": TEST_ONLY_WARNING,
        "keys": keys,
    }


def make_trust_state(
    statuses: dict[str, str], highest_sequence: int, highest_revision: int, content_digest: str | None
) -> dict[str, Any]:
    keys = []
    for kid, status in statuses.items():
        obj = authority_key(kid, status)
        keys.append(obj)
    return {
        "keys": keys,
        "highest_sequence": highest_sequence,
        "highest_revision": highest_revision,
        "content_digest": content_digest,
    }


def target_entry(certificate: dict[str, Any]) -> dict[str, Any]:
    return {
        "target_id": "dev_work_pc",
        "name": "work-pc",
        "addresses": ["100.64.0.10"],
        "transport": "exchange",
        "ssh_host_fingerprint": certificate["document"]["ssh_host_fingerprint"],
        "certificate": {
            "document": certificate["document"],
            "signature": certificate["signature"],
            "kid": certificate["kid"],
        },
        "grant": {"remote": "control", "files": "read", "clipboard": True},
    }


def build_inventory_vectors() -> dict[str, Any]:
    ssh_fp = target_fingerprint("dev_work_pc")
    cert_k0 = make_target_cert(
        "dev_work_pc", ["100.64.0.10"], "exchange", ssh_fp, 7, "9f2c1d7a4b6e8f0a1c3d5e7f9b2a4c6d", "ta_k0"
    )
    cert_k1 = make_target_cert(
        "dev_work_pc", ["100.64.0.10"], "exchange", ssh_fp, 8, "b1c2d3e4f5a60718293a4b5c6d7e8f90", "ta_k1"
    )

    authority_initial = [authority_key("ta_k0", "active"), authority_key("ta_k1", "next")]
    hp_initial = [host_policy_key("hp_k0")]
    pt_initial = [password_ticket_key("pt_k0")]

    def inv_payload(
        revision: int,
        sequence: int,
        issued_at: str,
        expires: str,
        certificate: dict[str, Any],
        authority_keys: list[dict[str, Any]],
        host_keys: list[dict[str, Any]],
        ticket_keys: list[dict[str, Any]],
        revoked_targets: list[dict[str, Any] | str] | None = None,
    ) -> dict[str, Any]:
        return {
            "v": 1,
            "revision": revision,
            "sequence": sequence,
            "issued_at": issued_at,
            "expires": expires,
            "subject_device_id": "dev_phone_a",
            "targets": [target_entry(certificate)],
            "revoked_targets": revoked_targets if revoked_targets is not None else [],
            "authority_keys": authority_keys,
            "host_policy_keys": host_keys,
            "password_ticket_keys": ticket_keys,
        }

    def digest_of(payload: dict[str, Any]) -> tuple[str, str]:
        content = {
            key: value
            for key, value in payload.items()
            if key not in ("sequence", "issued_at", "expires")
        }
        canon = canonical_json(content)
        return sha256_hex(canon.encode("utf-8")), canon

    def inv_vector(
        vector_id: str,
        description: str,
        payload: dict[str, Any],
        signatures: list[dict[str, str]],
        trust_state: dict[str, Any],
        expect: dict[str, Any],
        **extra: Any,
    ) -> dict[str, Any]:
        envelope = {"payload": payload, "signatures": signatures}
        content_digest, content_canonical = digest_of(payload)
        record: dict[str, Any] = {
            "id": vector_id,
            "description": description,
            "envelope": envelope,
            "signing_prefix": PREFIX_INVENTORY,
            "canonical_payload": canonical_json(payload),
            "signing_input_utf8": PREFIX_INVENTORY + canonical_json(payload),
            "signing_input_sha256_hex": sha256_hex(
                (PREFIX_INVENTORY + canonical_json(payload)).encode("utf-8")
            ),
            "content_digest": content_digest,
            "content_digest_canonical_utf8": content_canonical,
            "content_digest_sha256_input_hex": sha256_hex(content_canonical.encode("utf-8")),
            "trust_state": trust_state,
            "expect": expect,
        }
        record.update(extra)
        return record

    vectors: list[dict[str, Any]] = []

    # 1. Initial issuance
    p_initial = inv_payload(
        128, 42, "2026-01-01T00:00:00Z", "2026-01-01T00:15:00Z", cert_k0,
        authority_initial, hp_initial, pt_initial,
    )
    s_initial = signed_envelope(PREFIX_INVENTORY, p_initial, ["ta_k0"])
    digest_initial = digest_of(p_initial)[0]
    vectors.append(
        inv_vector(
            "initial_issuance",
            "Initial inventory issuance (revision 128, sequence 42) signed by active ta_k0 with announced next ta_k1 and a target certificate under ta_k0.",
            p_initial,
            s_initial,
            make_trust_state({"ta_k0": "active", "ta_k1": "next"}, 41, 127, None),
            {
                "accepted": True,
                "authenticated_kids": ["ta_k0"],
                "certificate_verified": {"target_id": "dev_work_pc", "kid": "ta_k0", "revision": 7},
            },
        )
    )

    # 2. Expiry-only refresh (same revision, same content_digest)
    p_refresh = inv_payload(
        128, 43, "2026-01-01T00:15:00Z", "2026-01-01T00:30:00Z", cert_k0,
        authority_initial, hp_initial, pt_initial,
    )
    s_refresh = signed_envelope(PREFIX_INVENTORY, p_refresh, ["ta_k0"])
    vectors.append(
        inv_vector(
            "expiry_only_refresh",
            "Expiry-only refresh: sequence/issued_at/expires change, revision and content_digest stay identical; an expiry-only refresh must not interrupt active sessions.",
            p_refresh,
            s_refresh,
            make_trust_state({"ta_k0": "active", "ta_k1": "next"}, 42, 128, digest_initial),
            {
                "accepted": True,
                "authenticated_kids": ["ta_k0"],
                "content_digest_same_as": "initial_issuance",
                "changed_fields": ["sequence", "issued_at", "expires"],
                "signature_bytes_changed_vs": "initial_issuance",
            },
            same_content_digest_as="initial_issuance",
        )
    )

    # 3. Overlap: old active -> retiring, next -> active, reissued certificate; both MUST sign
    p_overlap = inv_payload(
        129, 44, "2026-01-01T00:30:00Z", "2026-01-01T00:45:00Z", cert_k1,
        [authority_key("ta_k0", "retiring"), authority_key("ta_k1", "active")],
        [host_policy_key("hp_k0"), host_policy_key("hp_k1")],
        [password_ticket_key("pt_k0"), password_ticket_key("pt_k1")],
    )
    s_overlap = signed_envelope(PREFIX_INVENTORY, p_overlap, ["ta_k0", "ta_k1"])
    digest_overlap = digest_of(p_overlap)[0]
    trust_overlap_aware = make_trust_state(
        {"ta_k0": "active", "ta_k1": "next"}, 43, 128, digest_initial
    )
    vectors.append(
        inv_vector(
            "overlap_dual_signed",
            "Authority overlap: ta_k1 promoted next->active, ta_k0 active->retiring, target certificate reissued under ta_k1 (revision 8). The envelope carries mandatory signatures from both active and retiring keys.",
            p_overlap,
            s_overlap,
            trust_overlap_aware,
            {
                "accepted": True,
                "authenticated_kids": ["ta_k0"],
                "ignored_witness_kids": ["ta_k1"],
                "required_server_signers": ["ta_k0", "ta_k1"],
                "key_transitions": [
                    {"kid": "ta_k0", "from": "active", "to": "retiring"},
                    {"kid": "ta_k1", "from": "next", "to": "active"},
                ],
                "certificate_verified": {"target_id": "dev_work_pc", "kid": "ta_k1", "revision": 8},
            },
        )
    )

    # 4. Missed successor catch-up: client knows only ta_k0 active (missed next announcement)
    trust_k0_only = make_trust_state({"ta_k0": "active"}, 42, 128, digest_initial)
    vectors.append(
        inv_vector(
            "missed_successor_catch_up",
            "K0-only client that never saw the ta_k1 next announcement returns during overlap and accepts the dual-signed payload: pre-existing eligible signer ta_k0 authenticates the payload, which introduces unseen ta_k1 directly as active and reissues the certificate under ta_k1.",
            p_overlap,
            s_overlap,
            trust_k0_only,
            {
                "accepted": True,
                "trust_fixture": "k0_only",
                "authenticated_kids": ["ta_k0"],
                "required_server_signers": ["ta_k0", "ta_k1"],
                "learned_keys": [
                    {"kid": "ta_k1", "status": "active", "via": "authenticated catch-up from pre-existing eligible signer ta_k0"}
                ],
                "key_transitions": [{"kid": "ta_k0", "from": "active", "to": "retiring"}],
                "certificate_verified": {"target_id": "dev_work_pc", "kid": "ta_k1", "revision": 8},
            },
            same_payload_as="overlap_dual_signed",
            same_content_digest_as="overlap_dual_signed",
        )
    )

    # 5. Tombstone non-resurrection: retired ta_k0 declared active again, valid signatures by ta_k1 (eligible) and ta_k0
    p_res = inv_payload(
        131, 46, "2026-01-01T01:00:00Z", "2026-01-01T01:15:00Z", cert_k1,
        [authority_key("ta_k0", "active"), authority_key("ta_k1", "active"), authority_key("ta_k2", "retired")],
        [host_policy_key("hp_k0"), host_policy_key("hp_k1")],
        [password_ticket_key("pt_k0"), password_ticket_key("pt_k1")],
    )
    s_res = signed_envelope(PREFIX_INVENTORY, p_res, ["ta_k0", "ta_k1"])
    trust_res = make_trust_state(
        {"ta_k0": "retired", "ta_k1": "active", "ta_k2": "verify_only"}, 45, 130, digest_overlap
    )
    vectors.append(
        inv_vector(
            "verify_only_retired_tombstone_non_resurrection",
            "Signed payload attempts retired ta_k0 -> active. Signatures verify under pre-existing eligible signer ta_k1, but tombstones are permanent; the client must reject with fail-closed equivocation reporting.",
            p_res,
            s_res,
            trust_res,
            {
                "accepted": False,
                "reason": "key_status_resurrection",
                "offending_kid": "ta_k0",
                "detail": "retired -> active is forbidden; verify_only/retired are permanent tombstones and their kid/public-key bindings cannot be reused.",
            },
        )
    )

    # 5b. Tombstone non-resurrection from verify_only: verify_only ta_k0 declared active again
    p_vres = inv_payload(
        131, 46, "2026-01-01T01:00:00Z", "2026-01-01T01:15:00Z", cert_k1,
        [authority_key("ta_k0", "active"), authority_key("ta_k1", "active")],
        [host_policy_key("hp_k0"), host_policy_key("hp_k1")],
        [password_ticket_key("pt_k0"), password_ticket_key("pt_k1")],
    )
    s_vres = signed_envelope(PREFIX_INVENTORY, p_vres, ["ta_k0", "ta_k1"])
    trust_vres = make_trust_state(
        {"ta_k0": "verify_only", "ta_k1": "active"}, 45, 130, digest_overlap
    )
    vectors.append(
        inv_vector(
            "verify_only_active_resurrection_rejected",
            "Signed payload attempts verify_only ta_k0 -> active. Signatures verify under pre-existing eligible signer ta_k1, but verify_only is a permanent tombstone; the client rejects the resurrection fail-closed.",
            p_vres,
            s_vres,
            trust_vres,
            {
                "accepted": False,
                "reason": "key_status_resurrection",
                "offending_kid": "ta_k0",
                "detail": "verify_only -> active/next/retiring is forbidden; verify_only keys verify only unexpired certificates and are never inventory signers again.",
            },
        )
    )

    # 6. Appended valid/invalid retired and verify_only signatures are ignored
    s_appended = [
        {"kid": "ta_k0", "signature": s_overlap[0]["signature"]},
        {"kid": "ta_k1", "signature": s_overlap[1]["signature"]},
        {"kid": "ta_k2", "signature": sign_document("ta_k2", PREFIX_INVENTORY, p_overlap)},
        {"kid": "ta_k3", "signature": b64u(b"\x00" * 64)},
    ]
    trust_witness = make_trust_state(
        {"ta_k0": "retiring", "ta_k1": "active", "ta_k2": "retired", "ta_k3": "verify_only"},
        43, 128, digest_initial,
    )
    vectors.append(
        inv_vector(
            "appended_retired_witness_signatures_ignored",
            "Overlap envelope with two extra witness entries: a cryptographically valid signature under retired ta_k2 and an invalid 64-byte signature under verify_only ta_k3. Both bindings exist in the persisted trust state; both are ignored for authentication and eligibility.",
            p_overlap,
            s_appended,
            trust_witness,
            {
                "accepted": True,
                "authenticated_kids": ["ta_k0", "ta_k1"],
                "ignored_witness_kids": ["ta_k2", "ta_k3"],
                "witness_details": [
                    {"kid": "ta_k2", "signature": "valid", "effect": "ignored"},
                    {"kid": "ta_k3", "signature": "invalid", "effect": "ignored"},
                ],
            },
            same_payload_as="overlap_dual_signed",
            same_content_digest_as="overlap_dual_signed",
            signature_order_semantics="not significant",
        )
    )

    # 7. Witness-only introduction of an unseen active key (no pre-existing eligible signer)
    p_witness = inv_payload(
        130, 45, "2026-01-01T00:45:00Z", "2026-01-01T01:00:00Z", cert_k1,
        [authority_key("ta_k0", "active"), authority_key("ta_k1", "active"), authority_key("ta_k4", "active")],
        [host_policy_key("hp_k0"), host_policy_key("hp_k1")],
        [password_ticket_key("pt_k0"), password_ticket_key("pt_k1")],
    )
    s_witness = signed_envelope(PREFIX_INVENTORY, p_witness, ["ta_k4"])
    trust_witness_only = make_trust_state(
        {"ta_k0": "active", "ta_k1": "active"}, 44, 129, digest_overlap
    )
    vectors.append(
        inv_vector(
            "witness_only_new_active_rejected",
            "Payload introduces unseen ta_k4 directly as active but is signed only by ta_k4 itself. Although the signature verifies under the payload's own key binding, there is no pre-existing eligible signer; witnesses never derive or expand trust.",
            p_witness,
            s_witness,
            trust_witness_only,
            {
                "accepted": False,
                "reason": "no_pre_existing_eligible_signer",
                "introduced_kid": "ta_k4",
                "detail": "An unseen kid declared active/retiring in a payload without a valid signature from a pre-existing active/retiring key is rejected before any key-state update.",
            },
        )
    )

    # 8. Later K0-only inventory after K0 became verify_only is rejected
    p_late_k0 = inv_payload(
        132, 47, "2026-01-01T01:15:00Z", "2026-01-01T01:30:00Z", cert_k1,
        [authority_key("ta_k0", "verify_only"), authority_key("ta_k1", "active")],
        [host_policy_key("hp_k0"), host_policy_key("hp_k1")],
        [password_ticket_key("pt_k0"), password_ticket_key("pt_k1")],
    )
    s_late_k0 = signed_envelope(PREFIX_INVENTORY, p_late_k0, ["ta_k0"])
    trust_k0_verify_only = make_trust_state(
        {"ta_k0": "verify_only", "ta_k1": "active"}, 46, 131, digest_of(p_res)[0]
    )
    vectors.append(
        inv_vector(
            "k0_only_after_verify_only_rejected",
            "After ta_k0 moves to verify_only, an envelope signed only by ta_k0 is rejected even though its signature verifies and it is listed verify_only in the payload; verify_only is never an inventory signer.",
            p_late_k0,
            s_late_k0,
            trust_k0_verify_only,
            {
                "accepted": False,
                "reason": "no_pre_existing_eligible_signer",
                "detail": "Only pre-existing active/retiring keys authenticate inventory; verify_only/retired/next signatures are ignored.",
            },
        )
    )

    # 9. Non-empty revoked_targets objects: {target_id, revoked_at} for a target
    # not present in active targets, validly signed and accepted.
    trust_revoked = make_trust_state({"ta_k0": "active", "ta_k1": "next"}, 43, 128, digest_initial)
    p_revoked = inv_payload(
        129, 44, "2026-01-01T00:30:00Z", "2026-01-01T00:45:00Z", cert_k0,
        authority_initial, hp_initial, pt_initial,
        revoked_targets=[{"target_id": "dev_old_tablet", "revoked_at": "2026-01-01T00:29:00Z"}],
    )
    vectors.append(
        inv_vector(
            "revoked_targets_objects_accepted",
            "Non-empty revoked_targets uses the required {target_id, revoked_at} object and lists a target outside active targets; signed by active ta_k0 and accepted.",
            p_revoked,
            signed_envelope(PREFIX_INVENTORY, p_revoked, ["ta_k0"]),
            trust_revoked,
            {
                "accepted": True,
                "authenticated_kids": ["ta_k0"],
                "certificate_verified": {"target_id": "dev_work_pc", "kid": "ta_k0", "revision": 7},
            },
        )
    )

    # 10. Legacy string entry in revoked_targets: validly signed but rejected.
    p_revoked_legacy = inv_payload(
        129, 44, "2026-01-01T00:30:00Z", "2026-01-01T00:45:00Z", cert_k0,
        authority_initial, hp_initial, pt_initial,
        revoked_targets=["dev_old_tablet"],
    )
    vectors.append(
        inv_vector(
            "revoked_targets_legacy_string_rejected",
            "Validly signed inventory with a legacy string entry in revoked_targets is rejected: each entry must be a {target_id, revoked_at} object.",
            p_revoked_legacy,
            signed_envelope(PREFIX_INVENTORY, p_revoked_legacy, ["ta_k0"]),
            trust_revoked,
            {
                "accepted": False,
                "reason": "invalid_payload",
                "detail": "revoked_targets entries must be objects with target_id and revoked_at.",
            },
        )
    )

    # 11. Missing revoked_at in a revoked_targets object: validly signed but rejected.
    p_revoked_missing_time = inv_payload(
        129, 44, "2026-01-01T00:30:00Z", "2026-01-01T00:45:00Z", cert_k0,
        authority_initial, hp_initial, pt_initial,
        revoked_targets=[{"target_id": "dev_old_tablet"}],
    )
    vectors.append(
        inv_vector(
            "revoked_targets_missing_revoked_at_rejected",
            "Validly signed inventory whose revoked_targets object omits revoked_at is rejected as missing_field.",
            p_revoked_missing_time,
            signed_envelope(PREFIX_INVENTORY, p_revoked_missing_time, ["ta_k0"]),
            trust_revoked,
            {
                "accepted": False,
                "reason": "missing_field",
                "detail": "each revoked_targets object requires both target_id and revoked_at.",
            },
        )
    )

    # 12. Wrong revoked_at type in a revoked_targets object: validly signed but rejected.
    p_revoked_bad_time_type = inv_payload(
        129, 44, "2026-01-01T00:30:00Z", "2026-01-01T00:45:00Z", cert_k0,
        authority_initial, hp_initial, pt_initial,
        revoked_targets=[{"target_id": "dev_old_tablet", "revoked_at": 1735689600}],
    )
    vectors.append(
        inv_vector(
            "revoked_targets_invalid_revoked_at_type_rejected",
            "Validly signed inventory whose revoked_targets.revoked_at is an integer instead of the canonical UTC timestamp is rejected as invalid_timestamp.",
            p_revoked_bad_time_type,
            signed_envelope(PREFIX_INVENTORY, p_revoked_bad_time_type, ["ta_k0"]),
            trust_revoked,
            {
                "accepted": False,
                "reason": "invalid_timestamp",
                "detail": "revoked_at must be a canonical UTC timestamp string.",
            },
        )
    )

    return {
        "schema": 1,
        "protocol": "ownmesh-inventory-v1",
        "description": "Signed inventory envelope vectors (02 §4.6, 04 §3.3/§4.4, ADR-0011, G2-01/G2-03/G3-02). Test-only keys: see test-keys.json.",
        "signing_prefix": PREFIX_INVENTORY,
        "content_digest_rule": "SHA-256(canonical_json(payload without sequence, issued_at, expires)); lowercase hex",
        "test_only_keys": TEST_ONLY_WARNING,
        "vectors": vectors,
    }


def build_inventory_history_vectors() -> dict[str, Any]:
    """Sequential signed-inventory regression after the shared initial_issuance seed.

    Each step is verified against the last trusted state (failures do not advance or
    mutate it); the synthetic clock is the candidate payload's own issued_at, while
    the local trusted subject is fixed to dev_phone_a. Expectations describe the
    trusted state after the step.
    """
    inventory = build_inventory_vectors()
    seed = next(vector for vector in inventory["vectors"] if vector["id"] == "initial_issuance")
    seed_payload = seed["envelope"]["payload"]
    ssh_fp = target_fingerprint("dev_work_pc")
    cert7 = seed_payload["targets"][0]["certificate"]
    assert cert7["document"]["revision"] == 7
    assert cert7["document"]["certificate_id"] == "9f2c1d7a4b6e8f0a1c3d5e7f9b2a4c6d"

    def cert_document_sha256(certificate: dict[str, Any]) -> str:
        return sha256_hex(canonical_json(certificate["document"]).encode("utf-8"))

    hash7 = cert_document_sha256(cert7)

    # Same revision 7 with genuine signatures, but a shortened or extended not_after.
    # The extended candidate keeps a 180-day validity window by moving not_before too,
    # so it is structurally valid and only fails the per-target revision replay rule.
    cert7_short = make_target_cert(
        "dev_work_pc", ["100.64.0.10"], "exchange", ssh_fp, 7,
        "9f2c1d7a4b6e8f0a1c3d5e7f9b2a4c6d", "ta_k0",
        not_before="2026-01-01T00:00:00Z", not_after="2026-06-01T00:00:00Z",
    )
    cert7_extended = make_target_cert(
        "dev_work_pc", ["100.64.0.10"], "exchange", ssh_fp, 7,
        "9f2c1d7a4b6e8f0a1c3d5e7f9b2a4c6d", "ta_k0",
        not_before="2026-01-01T00:30:00Z", not_after="2026-06-30T00:30:00Z",
    )
    assert cert7_short["document"]["not_after"] < cert7["document"]["not_after"]
    assert cert7_extended["document"]["not_after"] > cert7["document"]["not_after"]

    cert8 = make_target_cert(
        "dev_work_pc", ["100.64.0.10"], "exchange", ssh_fp, 8,
        "b1c2d3e4f5a60718293a4b5c6d7e8f90", "ta_k0",
    )
    hash8 = sha256_hex(canonical_json(cert8["document"]).encode("utf-8"))
    assert hash8 != hash7

    def payload(
        revision: int,
        sequence: int,
        issued_at: str,
        expires: str,
        certificate: dict[str, Any] | None,
        subject: str = "dev_phone_a",
    ) -> dict[str, Any]:
        out = copy.deepcopy(seed_payload)
        out["revision"] = revision
        out["sequence"] = sequence
        out["issued_at"] = issued_at
        out["expires"] = expires
        out["subject_device_id"] = subject
        out["targets"] = [target_entry(certificate)] if certificate is not None else []
        out["revoked_targets"] = []
        return out

    def step(
        step_id: str,
        candidate: dict[str, Any],
        *,
        accepted: bool,
        reason: str | None,
        highest_sequence: int,
        highest_revision: int,
        certificate_revision: int,
        document_sha256: str,
        target_present: bool,
    ) -> dict[str, Any]:
        return {
            "id": step_id,
            "envelope": {
                "payload": candidate,
                "signatures": signed_envelope(PREFIX_INVENTORY, candidate, ["ta_k0"]),
            },
            "expect": {
                "accepted": accepted,
                "reason": reason,
                "highest_sequence": highest_sequence,
                "highest_revision": highest_revision,
                "certificate_revision": certificate_revision,
                "document_sha256": document_sha256,
                "target_present": target_present,
            },
        }

    steps: list[dict[str, Any]] = []

    # 1. Same certificate revision 7 replay: identical canonical document and ID at a
    #    newer inventory revision/sequence is accepted.
    steps.append(
        step(
            "same_revision_identical_replay",
            payload(129, 43, "2026-01-01T00:15:00Z", "2026-01-01T00:30:00Z", cert7),
            accepted=True,
            reason=None,
            highest_sequence=43,
            highest_revision=129,
            certificate_revision=7,
            document_sha256=hash7,
            target_present=True,
        )
    )

    # 2-3. Same certificate revision 7 with a genuinely re-signed changed not_after
    #      (shortened, then extended). Both use the same candidate inventory sequence
    #      and revision; rejection leaves the trusted state at step 1.
    steps.append(
        step(
            "same_revision_not_after_shortened_rejected",
            payload(130, 44, "2026-01-01T00:30:00Z", "2026-01-01T00:45:00Z", cert7_short),
            accepted=False,
            reason="certificate_revision_replay",
            highest_sequence=43,
            highest_revision=129,
            certificate_revision=7,
            document_sha256=hash7,
            target_present=True,
        )
    )
    steps.append(
        step(
            "same_revision_not_after_extended_rejected",
            payload(130, 44, "2026-01-01T00:45:00Z", "2026-01-01T01:00:00Z", cert7_extended),
            accepted=False,
            reason="certificate_revision_replay",
            highest_sequence=43,
            highest_revision=129,
            certificate_revision=7,
            document_sha256=hash7,
            target_present=True,
        )
    )

    # 4. Temporary removal with empty targets (no explicit revocation) at the SAME
    #    sequence/revision as the two rejected attempts: accepted, proving rejection
    #    did not advance counters, while the certificate high-water remains cached.
    steps.append(
        step(
            "temporary_target_removal",
            payload(130, 44, "2026-01-01T01:00:00Z", "2026-01-01T01:15:00Z", None),
            accepted=True,
            reason=None,
            highest_sequence=44,
            highest_revision=130,
            certificate_revision=7,
            document_sha256=hash7,
            target_present=False,
        )
    )

    # 5. Target reappears with identical rev7 document while the high-water is kept.
    steps.append(
        step(
            "target_reappearance_rev7_replay",
            payload(131, 45, "2026-01-01T01:15:00Z", "2026-01-01T01:30:00Z", cert7),
            accepted=True,
            reason=None,
            highest_sequence=45,
            highest_revision=131,
            certificate_revision=7,
            document_sha256=hash7,
            target_present=True,
        )
    )

    # 6. Legitimate higher certificate revision 8 with a changed certificate_id.
    steps.append(
        step(
            "higher_revision_rev8_new_certificate_id",
            payload(132, 46, "2026-01-01T01:30:00Z", "2026-01-01T01:45:00Z", cert8),
            accepted=True,
            reason=None,
            highest_sequence=46,
            highest_revision=132,
            certificate_revision=8,
            document_sha256=hash8,
            target_present=True,
        )
    )

    # 7. Rollback to rev7 is rejected as certificate_revision_replay; state and
    #    certificate high-water stay at rev8.
    steps.append(
        step(
            "rollback_to_rev7_rejected",
            payload(133, 47, "2026-01-01T01:45:00Z", "2026-01-01T02:00:00Z", cert7),
            accepted=False,
            reason="certificate_revision_replay",
            highest_sequence=46,
            highest_revision=132,
            certificate_revision=8,
            document_sha256=hash8,
            target_present=True,
        )
    )

    # 8. Validly signed envelope bound to a different subject is rejected with
    #    subject_mismatch; the fixed local trusted subject remains dev_phone_a.
    steps.append(
        step(
            "wrong_subject_dev_phone_b_rejected",
            payload(133, 47, "2026-01-01T02:00:00Z", "2026-01-01T02:15:00Z", cert8, subject="dev_phone_b"),
            accepted=False,
            reason="subject_mismatch",
            highest_sequence=46,
            highest_revision=132,
            certificate_revision=8,
            document_sha256=hash8,
            target_present=True,
        )
    )

    # 9. Recovery after rejections at the same candidate sequence/revision as steps
    #    7-8: accepted because failures neither advanced nor poisoned the trusted state.
    steps.append(
        step(
            "recovery_after_rejections_same_sequence",
            payload(133, 47, "2026-01-01T02:15:00Z", "2026-01-01T02:30:00Z", cert8),
            accepted=True,
            reason=None,
            highest_sequence=47,
            highest_revision=133,
            certificate_revision=8,
            document_sha256=hash8,
            target_present=True,
        )
    )

    return {
        "schema": 1,
        "protocol": "ownmesh-inventory-history-v1",
        "description": (
            "Sequential signed inventory history seeded by inventory.json initial_issuance. "
            "Verify the seed, pass the last trusted state to each step, use payload.issued_at "
            "as the synthetic clock and dev_phone_a as the fixed local trusted subject; "
            "expectations are the trusted state after each step (rejections do not advance)."
        ),
        "seed_vector_id": "initial_issuance",
        "subject_device_id": "dev_phone_a",
        "target_id": "dev_work_pc",
        "signing_prefix": PREFIX_INVENTORY,
        "test_only_keys": TEST_ONLY_WARNING,
        "steps": steps,
    }


def build_target_certificate_vectors() -> dict[str, Any]:
    ssh_fp = target_fingerprint("dev_work_pc")
    cert_k0 = make_target_cert(
        "dev_work_pc", ["100.64.0.10"], "exchange", ssh_fp, 7, "9f2c1d7a4b6e8f0a1c3d5e7f9b2a4c6d", "ta_k0"
    )
    cert_k1 = make_target_cert(
        "dev_work_pc", ["100.64.0.10"], "exchange", ssh_fp, 8, "b1c2d3e4f5a60718293a4b5c6d7e8f90", "ta_k1"
    )

    def record(vector_id: str, description: str, cert: dict[str, Any], expected_kid: str) -> dict[str, Any]:
        payload = cert["document"]
        signed = validate_timestamp(payload["not_before"]) < validate_timestamp(payload["not_after"])
        return {
            "id": vector_id,
            "description": description,
            "document": payload,
            "canonical_document": canonical_json(payload),
            "signing_prefix": PREFIX_TARGET_CERT,
            "signing_input_utf8": PREFIX_TARGET_CERT + canonical_json(payload),
            "signing_input_sha256_hex": sha256_hex(
                (PREFIX_TARGET_CERT + canonical_json(payload)).encode("utf-8")
            ),
            "signature": cert["signature"],
            "kid": expected_kid,
            "public_key": public_key_b64u(expected_kid),
            "expect": {
                "valid": True,
                "target_id": "dev_work_pc",
                "revision": payload["revision"],
                "certificate_id": payload["certificate_id"],
                "signer_purpose": "target-authority",
                "not_before_lt_not_after": signed,
            },
        }

    return {
        "schema": 1,
        "protocol": "ownmesh-target-certificate-v1",
        "signing_prefix": PREFIX_TARGET_CERT,
        "test_only_keys": TEST_ONLY_WARNING,
        "vectors": [
            record(
                "target_certificate_r7_ta_k0",
                "Target certificate revision 7 for dev_work_pc signed by ta_k0 (pre-overlap authority).",
                cert_k0, "ta_k0",
            ),
            record(
                "target_certificate_r8_ta_k1",
                "Reissued target certificate revision 8 for dev_work_pc signed by ta_k1 during overlap; inventory vectors must verify it under active ta_k1.",
                cert_k1, "ta_k1",
            ),
        ],
    }


def build_host_policy_vectors() -> dict[str, Any]:
    # Deterministic test-only scalar. Only its SEC1 public point is serialized.
    scalar = int.from_bytes(hashlib.sha256(b"ownmesh-test-only-ssh-key:dev_phone_a").digest(), "big")
    ssh_key = ec.derive_private_key(scalar, ec.SECP256R1()).public_key()
    grants_public_key = b64u(ssh_key.public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    ))

    def hp_payload(
        policy_revision: int,
        nonce: str,
        issued_at: str,
        expires_at: str,
        host_keys: list[dict[str, Any]],
        ticket_keys: list[dict[str, Any]],
    ) -> dict[str, Any]:
        return {
            "v": 1,
            "target_id": "dev_work_pc",
            "target": "work-pc",
            "nonce": nonce,
            "issued_at": issued_at,
            "expires_at": expires_at,
            "policy_revision": policy_revision,
            "peers": [{"id": "dev_phone_a", "name": "phone-a", "addresses": ["100.64.0.10"]}],
            "grants": [
                {
                    "source_id": "dev_phone_a",
                    "name": "phone-a",
                    "public_key": grants_public_key,
                    "remote": "control",
                    "files": "read",
                    "clipboard": True,
                }
            ],
            "host_policy_keys": host_keys,
            "password_ticket_keys": ticket_keys,
        }

    def hp_vector(
        vector_id: str,
        description: str,
        payload: dict[str, Any],
        signatures: list[dict[str, str]],
        pins_host: list[str],
        pins_ticket: list[str],
        expect: dict[str, Any],
        **extra: Any,
    ) -> dict[str, Any]:
        record: dict[str, Any] = {
            "id": vector_id,
            "description": description,
            "envelope": {"payload": payload, "signatures": signatures},
            "pins": {
                "host_policy_keys": [host_policy_key(kid) for kid in pins_host],
                "password_ticket_keys": [password_ticket_key(kid) for kid in pins_ticket],
            },
            "expect": expect,
        }
        record.update(hp_inputs(payload))
        return record

    def hp_inputs(payload: dict[str, Any]) -> dict[str, Any]:
        canon = canonical_json(payload)
        signing_input = PREFIX_HOST_POLICY + canon
        return {
            "signing_prefix": PREFIX_HOST_POLICY,
            "canonical_payload": canon,
            "signing_input_utf8": signing_input,
            "signing_input_sha256_hex": sha256_hex(signing_input.encode("utf-8")),
        }

    vectors: list[dict[str, Any]] = []

    single_payload = hp_payload(
        5,
        "0123456789abcdef0123456789abcdef",
        "2026-01-01T00:00:00Z",
        "2026-01-01T00:02:00Z",
        [host_policy_key("hp_k0")],
        [password_ticket_key("pt_k0")],
    )
    vectors.append(
        hp_vector(
            "single_signer_active",
            "Single active host-policy key hp_k0 signs the response; payload has no kid field and announces hp_k0 and pt_k0 without signer-status fields.",
            single_payload,
            signed_envelope(PREFIX_HOST_POLICY, single_payload, ["hp_k0"]),
            ["hp_k0"], ["pt_k0"],
            {
                "accepted": True,
                "authenticated_kids": ["hp_k0"],
                "signed_duration_s": 120,
                "lease_deadline_rule": "fetch_start + 120 s on a suspend-inclusive monotonic clock",
                "policy_revision": 5,
            },
        )
    )

    dual_payload = hp_payload(
        6,
        "1123456789abcdef0123456789abcdef",
        "2026-01-01T00:05:00Z",
        "2026-01-01T00:07:00Z",
        [host_policy_key("hp_k0"), host_policy_key("hp_k1")],
        [password_ticket_key("pt_k0"), password_ticket_key("pt_k1")],
    )
    dual_sigs = signed_envelope(PREFIX_HOST_POLICY, dual_payload, ["hp_k0", "hp_k1"])
    vectors.append(
        hp_vector(
            "overlap_dual_signed",
            "Host-policy/password-ticket key overlap: active hp_k1 and retiring hp_k0 both sign; announced host-policy and password-ticket arrays contain both keys without signer status; payload has no kid field.",
            dual_payload,
            dual_sigs,
            ["hp_k0", "hp_k1"], ["pt_k0", "pt_k1"],
            {
                "accepted": True,
                "authenticated_kids": ["hp_k0", "hp_k1"],
                "required_server_signers": ["hp_k0", "hp_k1"],
                "signed_duration_s": 120,
                "policy_revision": 6,
                "announced_host_policy_keys": ["hp_k0", "hp_k1"],
                "announced_password_ticket_keys": ["pt_k0", "pt_k1"],
            },
        )
    )
    vectors.append(
        hp_vector(
            "old_host_learns_new_keys",
            "A host pinned only to retiring hp_k0 verifies the dual-signed overlap response with its pre-existing pin, ignores unpinned hp_k1 as an authentication witness, and learns hp_k1/pt_k1 from the signed announcement arrays before persisting pins atomically.",
            dual_payload,
            dual_sigs,
            ["hp_k0"], ["pt_k0"],
            {
                "accepted": True,
                "authenticated_kids": ["hp_k0"],
                "ignored_unpinned_witness_kids": ["hp_k1"],
                "learned_announced_host_policy_keys": ["hp_k1"],
                "learned_announced_password_ticket_keys": ["pt_k1"],
            },
        )
    )
    vectors.append(
        hp_vector(
            "unknown_witness_ignored",
            "Dual-signed response with an extra valid signature by unpinned hp_k2. Unknown/unpinned witness signatures are ignored, not treated as malformed envelopes.",
            dual_payload,
            dual_sigs + [{"kid": "hp_k2", "signature": sign_document("hp_k2", PREFIX_HOST_POLICY, dual_payload)}],
            ["hp_k0", "hp_k1"], ["pt_k0", "pt_k1"],
            {
                "accepted": True,
                "authenticated_kids": ["hp_k0", "hp_k1"],
                "ignored_witness_kids": ["hp_k2"],
            },
        )
    )
    vectors.append(
        hp_vector(
            "duplicate_kid_rejected",
            "Duplicate signature kid hp_k1 must fail closed as malformed even though both pinned signatures verify.",
            dual_payload,
            [dual_sigs[0], dual_sigs[1], {"kid": "hp_k1", "signature": dual_sigs[1]["signature"]}],
            ["hp_k0", "hp_k1"], ["pt_k0", "pt_k1"],
            {"accepted": False, "reason": "duplicate_kid", "offending_kid": "hp_k1"},
        )
    )

    payload_with_kid = json.loads(json.dumps(dual_payload))
    payload_with_kid["kid"] = "hp_k1"
    vectors.append(
        hp_vector(
            "unknown_payload_kid_field_rejected",
            "Host-policy payload carrying a top-level kid field is rejected as an unknown field even with valid signatures from both pinned keys.",
            payload_with_kid,
            signed_envelope(PREFIX_HOST_POLICY, payload_with_kid, ["hp_k0", "hp_k1"]),
            ["hp_k0", "hp_k1"], ["pt_k0", "pt_k1"],
            {"accepted": False, "reason": "unknown_field", "field": "kid"},
        )
    )
    vectors.append(
        hp_vector(
            "pinned_kid_invalid_signature_rejected",
            "A signature entry for known pinned hp_k1 fails verification while hp_k0 verifies; a known pinned kid with a non-verifying signature fails closed.",
            dual_payload,
            [dual_sigs[0], {"kid": "hp_k1", "signature": b64u(b"\x00" * 64)}],
            ["hp_k0", "hp_k1"], ["pt_k0", "pt_k1"],
            {"accepted": False, "reason": "signature_verification_failed", "offending_kid": "hp_k1"},
        )
    )

    unpinned_payload = hp_payload(
        7,
        "2123456789abcdef0123456789abcdef",
        "2026-01-01T00:10:00Z",
        "2026-01-01T00:12:00Z",
        [host_policy_key("hp_k0"), host_policy_key("hp_k1"), host_policy_key("hp_k2")],
        [password_ticket_key("pt_k0"), password_ticket_key("pt_k1")],
    )
    vectors.append(
        hp_vector(
            "unpinned_only_signer_rejected",
            "Response is signed only by unpinned hp_k2 while announcing itself; with no valid signature under the host's pre-existing pinned set, verification fails closed.",
            unpinned_payload,
            signed_envelope(PREFIX_HOST_POLICY, unpinned_payload, ["hp_k2"]),
            ["hp_k0", "hp_k1"], ["pt_k0", "pt_k1"],
            {"accepted": False, "reason": "no_pinned_signature", "signer_kid": "hp_k2"},
        )
    )

    return {
        "schema": 1,
        "protocol": "ownmesh-host-policy-v1",
        "description": "Host-policy envelope vectors (04 §5.6, 02 §7.5, ADR-0011, G2-03/G2-04/G3-03). Test-only keys: see test-keys.json.",
        "signing_prefix": PREFIX_HOST_POLICY,
        "test_only_keys": TEST_ONLY_WARNING,
        "vectors": vectors,
    }


def build_desktop_password_vectors() -> dict[str, Any]:
    def ticket_payload(source_id: str, target_id: str, challenge: str, issued_at: str, expires: str) -> dict[str, Any]:
        return {
            "v": 1,
            "source_id": source_id,
            "target_id": target_id,
            "challenge": challenge,
            "expires": expires,
            "issued_at": issued_at,
        }

    def ticket_response(payload: dict[str, Any], signatures: list[dict[str, str]]) -> dict[str, Any]:
        return {"ticket": {"payload": payload, "signatures": signatures}, "expires_at": payload["expires"]}

    def ticket_vector(
        vector_id: str,
        description: str,
        payload: dict[str, Any],
        signatures: list[dict[str, str]],
        pins: list[str],
        expect: dict[str, Any],
    ) -> dict[str, Any]:
        canon = canonical_json(payload)
        signing_input = PREFIX_DESKTOP_PASSWORD + canon
        return {
            "id": vector_id,
            "description": description,
            "response": ticket_response(payload, signatures),
            "signing_prefix": PREFIX_DESKTOP_PASSWORD,
            "canonical_payload": canon,
            "signing_input_utf8": signing_input,
            "signing_input_sha256_hex": sha256_hex(signing_input.encode("utf-8")),
            "pins": {"password_ticket_keys": [password_ticket_key(kid) for kid in pins]},
            "expect": expect,
        }

    payload = ticket_payload(
        "dev_phone_a",
        "dev_work_pc",
        "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
        "2026-01-01T00:00:00Z",
        "2026-01-01T00:00:45Z",
    )
    dual_sigs = signed_envelope(PREFIX_DESKTOP_PASSWORD, payload, ["pt_k0", "pt_k1"])
    vectors = [
        ticket_vector(
            "dual_overlap_signed",
            "Password-rotation ticket during the 7-day password-ticket key overlap: signed by active pt_k1 and retiring pt_k0; top-level expires_at equals payload expires; payload has no kid field.",
            payload,
            dual_sigs,
            ["pt_k0", "pt_k1"],
            {
                "accepted": True,
                "authenticated_kids": ["pt_k0", "pt_k1"],
                "required_server_signers": ["pt_k0", "pt_k1"],
                "ticket_lifetime_s": 45,
                "challenge_hex_chars": 64,
                "pins_unchanged": True,
            },
        ),
        ticket_vector(
            "old_host_pinned_old_key",
            "Host pinned only to retiring pt_k0 accepts the dual-signed ticket with its pre-existing pin; ticket envelopes never add or change pinned keys.",
            payload,
            dual_sigs,
            ["pt_k0"],
            {
                "accepted": True,
                "authenticated_kids": ["pt_k0"],
                "ignored_unpinned_witness_kids": ["pt_k1"],
                "pins_unchanged": True,
            },
        ),
        ticket_vector(
            "unknown_witness_ignored",
            "Ticket with an extra valid signature by unpinned pt_k2; unknown/unpinned witness signatures are ignored.",
            payload,
            dual_sigs + [{"kid": "pt_k2", "signature": sign_document("pt_k2", PREFIX_DESKTOP_PASSWORD, payload)}],
            ["pt_k0", "pt_k1"],
            {
                "accepted": True,
                "authenticated_kids": ["pt_k0", "pt_k1"],
                "ignored_witness_kids": ["pt_k2"],
            },
        ),
        ticket_vector(
            "duplicate_kid_rejected",
            "Duplicate signature kid pt_k1 must fail closed even when all signatures verify.",
            payload,
            [dual_sigs[0], dual_sigs[1], {"kid": "pt_k1", "signature": dual_sigs[1]["signature"]}],
            ["pt_k0", "pt_k1"],
            {"accepted": False, "reason": "duplicate_kid", "offending_kid": "pt_k1"},
        ),
        ticket_vector(
            "pinned_kid_invalid_signature_rejected",
            "Known pinned pt_k0 has an invalid signature while pt_k1 verifies; verification fails closed.",
            payload,
            [{"kid": "pt_k0", "signature": b64u(b"\x00" * 64)}, dual_sigs[1]],
            ["pt_k0", "pt_k1"],
            {"accepted": False, "reason": "signature_verification_failed", "offending_kid": "pt_k0"},
        ),
    ]
    return {
        "schema": 1,
        "protocol": "ownmesh-desktop-password-v1",
        "description": "Desktop password-rotation ticket response vectors (04 §5.7, 02 §7.4, G2-03/G3-03). Test-only keys: see test-keys.json.",
        "signing_prefix": PREFIX_DESKTOP_PASSWORD,
        "test_only_keys": TEST_ONLY_WARNING,
        "vectors": vectors,
    }


def make_bundle(
    *,
    purpose: str,
    bootstrap_id: str,
    token: str,
    device: dict[str, str],
    portal_origin: str = "https://mesh.example.test",
    subscription_url: str | None = None,
    include_headscale: bool = True,
    include_membership: bool = True,
    include_dns_rules: bool = True,
    signer_kid: str = "ta_k0",
) -> dict[str, Any]:
    portal = portal_origin
    without_sig: dict[str, Any] = {
        "v": 1,
        "purpose": purpose,
        "instance_id": "inst_example",
        "origin": "https://admin.example.test",
        "portal_origin": portal,
        "internal_origin": "https://internal.example.test",
        "subscription_url": subscription_url or f"{portal}/sub/{token}",
        "token": token,
        "device": device,
        "authority_keys": [authority_key("ta_k0", "active"), authority_key("ta_k1", "next")],
        "host_policy_keys": [host_policy_key("hp_k0")],
        "password_ticket_keys": [password_ticket_key("pt_k0")],
        "bootstrap_id": bootstrap_id,
        "issued_at": "2026-01-01T00:00:00Z",
        "expires": "2026-01-01T00:15:00Z",
    }
    if include_headscale:
        without_sig["headscale_url"] = "https://hs.example.test"
    if include_membership:
        without_sig["membership_key"] = "hskey-auth-example-test-only-0001"
    if include_dns_rules:
        without_sig["dns_rules"] = [
            {"name": "admin.example.test", "address": "100.64.0.3"},
            {"name": "internal.example.test", "address": "100.64.0.3"},
        ]
    signing_input = canonical_json(without_sig)
    signature = sign_bytes(signer_kid, signing_input.encode("utf-8"))
    bundle = dict(without_sig)
    bundle["signature"] = signature
    return bundle


def build_bootstrap_vectors() -> dict[str, Any]:
    token_enroll = b64u(hashlib.sha256(b"ownmesh-test-only-token:enroll-workstation").digest())
    token_proxy = b64u(hashlib.sha256(b"ownmesh-test-only-token:reauth-proxy-only").digest())
    enroll_bundle = make_bundle(
        purpose="enroll",
        bootstrap_id="3f9c2a7e5b1d4c6f8a0e2b4d6f8a1c3e",
        token=token_enroll,
        device={"id": "dev_example_workstation", "name": "workstation-1", "kind": "target"},
        include_dns_rules=True,
        include_membership=True,
        include_headscale=True,
    )
    proxy_bundle = make_bundle(
        purpose="reauth",
        bootstrap_id="7a1b2c3d4e5f60718293a4b5c6d7e8f9",
        token=token_proxy,
        device={"id": "dev_example_proxy", "name": "proxy-1", "kind": "proxy_only"},
        include_dns_rules=False,
        include_membership=False,
        include_headscale=False,
    )

    def bundle_record(vector_id: str, description: str, bundle: dict[str, Any]) -> dict[str, Any]:
        signed = {k: v for k, v in bundle.items() if k != "signature"}
        signed_canonical = canonical_json(bundle)
        signed_bytes = signed_canonical.encode("utf-8")
        signing_input = canonical_json(signed)
        fingerprint = sha256_hex(PREFIX_BOOTSTRAP_FINGERPRINT.encode("utf-8") + signed_bytes)
        boot = bundle["bootstrap_id"]
        locator = build_locator(bundle["portal_origin"], boot, fingerprint)
        return {
            "id": vector_id,
            "description": description,
            "bundle": bundle,
            "signer_kid": "ta_k0",
            "signer_status": "active",
            "signing_prefix": None,
            "signing_input_without_signature": signing_input,
            "signing_input_sha256_hex": sha256_hex(signing_input.encode("utf-8")),
            "canonical_signed_bundle": signed_canonical,
            "canonical_signed_bundle_sha256": sha256_hex(signed_bytes),
            "canonical_signed_bundle_bytes": len(signed_bytes),
            "fingerprint": fingerprint,
            "fingerprint_display": fingerprint_display(fingerprint),
            "locator": locator,
            "locator_bytes": len(locator.encode("ascii")),
            "expect": {
                "schema_valid": True,
                "signature_valid": True,
                "signer_status": "active",
                "bundle_fits_8192": len(signed_bytes) <= 8192,
                "locator_fits_512": len(locator.encode("ascii")) <= 512,
                "fingerprint_sha256_hex_chars": 64,
            },
        }

    enroll_record = bundle_record(
        "enroll_target_example",
        "Synthetic enroll bundle for dev_example_workstation (target) on example.test / inst_example, signed by included active ta_k0. Contains headscale_url, membership_key, dns_rules, and managed-host key arrays.",
        enroll_bundle,
    )
    proxy_record = bundle_record(
        "reauth_proxy_only_example",
        "Synthetic reauth bundle for a proxy_only device: no headscale_url, no membership_key, no dns_rules, signed by included active ta_k0.",
        proxy_bundle,
    )

    portal = "https://mesh.example.test"
    b = enroll_bundle["bootstrap_id"]
    f = enroll_record["fingerprint"]
    valid_locators = [
        {
            "id": "canonical_enroll_example",
            "locator": enroll_record["locator"],
            "expect": {"valid": True, "s": portal, "b": b, "f": f, "bytes": len(enroll_record["locator"])},
        },
        {
            "id": "canonical_with_explicit_port_https",
            "locator": build_locator("https://mesh.example.test:8443", b, f),
            "expect": {
                "valid": True,
                "s": "https://mesh.example.test:8443",
                "b": b,
                "f": f,
                "bytes": len(build_locator("https://mesh.example.test:8443", b, f)),
            },
        },
        {
            "id": "canonical_development_loopback_http",
            "locator": build_locator("http://127.0.0.1:8080", b, f),
            "expect": {
                "valid": True,
                "s": "http://127.0.0.1:8080",
                "b": b,
                "f": f,
                "bytes": len(build_locator("http://127.0.0.1:8080", b, f)),
                "development_only": True,
            },
        },
    ]

    def invalid_case(case_id: str, locator: str, error: str) -> dict[str, Any]:
        # Guard: each invalid case must actually be rejected with the stated reason.
        try:
            parse_locator(locator)
            raise AssertionError(f"invalid locator case unexpectedly parsed: {case_id}")
        except ValueError as exc:
            if str(exc) != error:
                raise AssertionError(f"{case_id}: expected error {error}, parser returned {exc}") from exc
        return {"id": case_id, "locator": locator, "expect": {"valid": False, "error": error}}

    encoded_portal = percent_encode_origin(portal)
    invalid_locators = [
        invalid_case(
            "legacy_bundle_deep_link",
            "ownmesh://join/v1?b=eyJ2IjoxLCJwdXJwb3NlIjoiZW5yb2xsIn0",
            "wrong_param_order",
        ),
        invalid_case(
            "reordered_b_a_s",
            f"ownmesh://join/v1?b={b}&s={encoded_portal}&f={f}",
            "wrong_param_order",
        ),
        invalid_case(
            "missing_fingerprint",
            f"ownmesh://join/v1?s={encoded_portal}&b={b}",
            "wrong_param_order",
        ),
        invalid_case(
            "duplicate_bootstrap_id",
            f"ownmesh://join/v1?s={encoded_portal}&b={b}&f={f}&b={b}",
            "wrong_param_order",
        ),
        invalid_case(
            "unknown_parameter",
            f"ownmesh://join/v1?s={encoded_portal}&b={b}&f={f}&x=1",
            "wrong_param_order",
        ),
        invalid_case(
            "uppercase_hex_bootstrap_id",
            f"ownmesh://join/v1?s={encoded_portal}&b={b.upper()}&f={f}",
            "bad_bootstrap_id",
        ),
        invalid_case(
            "percent_encoded_bootstrap_id",
            f"ownmesh://join/v1?s={encoded_portal}&b=%33{b[1:]}&f={f}",
            "bad_bootstrap_id",
        ),
        invalid_case(
            "truncated_fingerprint",
            f"ownmesh://join/v1?s={encoded_portal}&b={b}&f={f[:32]}",
            "bad_fingerprint",
        ),
        invalid_case(
            "uppercase_hex_fingerprint",
            f"ownmesh://join/v1?s={encoded_portal}&b={b}&f={f.upper()}",
            "bad_fingerprint",
        ),
        invalid_case(
            "lowercase_percent_hex_in_s",
            f"ownmesh://join/v1?s=https%3a%2f%2fmesh.example.test&b={b}&f={f}",
            "bad_percent_encoding",
        ),
        invalid_case(
            "form_plus_in_s",
            f"ownmesh://join/v1?s=https%3A%2F%2Fmesh.example.test+&b={b}&f={f}",
            "bad_percent_encoding",
        ),
        invalid_case(
            "percent_encoded_unreserved_in_s",
            f"ownmesh://join/v1?s=%68ttps%3A%2F%2Fmesh.example.test&b={b}&f={f}",
            "bad_percent_encoding",
        ),
        invalid_case(
            "http_non_loopback_portal",
            f"ownmesh://join/v1?s=http%3A%2F%2Fmesh.example.test&b={b}&f={f}",
            "non_https_origin",
        ),
        invalid_case(
            "origin_with_trailing_slash",
            f"ownmesh://join/v1?s=https%3A%2F%2Fmesh.example.test%2F&b={b}&f={f}",
            "invalid_portal_origin",
        ),
        invalid_case(
            "origin_with_path",
            f"ownmesh://join/v1?s=https%3A%2F%2Fmesh.example.test%2Fadmin&b={b}&f={f}",
            "invalid_portal_origin",
        ),
        invalid_case(
            "fragment",
            f"ownmesh://join/v1?s={encoded_portal}&b={b}&f={f}#frag",
            "unexpected_character",
        ),
        invalid_case(
            "extra_path_segment",
            f"ownmesh://join/v2?s={encoded_portal}&b={b}&f={f}",
            "bad_prefix",
        ),
        invalid_case(
            "uppercase_authority",
            f"ownmesh://JOIN/v1?s={encoded_portal}&b={b}&f={f}",
            "bad_prefix",
        ),
        invalid_case(
            "authority_port",
            f"ownmesh://join:99/v1?s={encoded_portal}&b={b}&f={f}",
            "bad_prefix",
        ),
        invalid_case(
            "whitespace_inside_locator",
            f"ownmesh://join/v1?s={encoded_portal}&b={b}&f={f} ",
            "unexpected_character",
        ),
        invalid_case(
            "non_ascii_character",
            f"ownmesh://join/v1?s={encoded_portal}&b={b}&f={f}\u00e9",
            "non_ascii",
        ),
        {
            "id": "over_512_bytes",
            "locator": build_locator(
                "https://" + "a" * 250 + ".example.test", b, f
            ),
            "expect": {"valid": False, "error": "invalid_portal_origin"},
        },
    ]
    # The over-512 vector above must be rejected for length before origin parsing; build a
    # genuinely parseable prefix longer than 512 bytes using an oversized though grammar-
    # invalid origin would confuse the reason. Instead assert parser errors and label the
    # first failure precisely by checking the raw length first.
    long_locator = "ownmesh://join/v1?s=" + "a" * 520 + f"&b={b}&f={f}"
    try:
        parse_locator(long_locator)
        raise AssertionError("over_512_bytes unexpectedly accepted")
    except ValueError as exc:
        assert str(exc) == "too_long", exc
    invalid_locators[-1] = {
        "id": "over_512_bytes",
        "locator": long_locator,
        "expect": {"valid": False, "error": "too_long"},
    }

    return {
        "schema": 1,
        "protocol": "ownmesh-bootstrap-v1",
        "description": "Bootstrap bundle, fingerprint, locator, and trust-anchor vectors (04 §3.3/§4.1/§4.2, 02 §7.2, ADR-0011, G3-01). Test-only keys: see test-keys.json.",
        "signing_prefix": None,
        "signature_rule": "Ed25519 over canonical_json(bundle without signature); no prefix, no trailing newline",
        "fingerprint_prefix": PREFIX_BOOTSTRAP_FINGERPRINT,
        "fingerprint_rule": "SHA-256(UTF8('OwnMesh bootstrap v1\\n') || canonical_json(complete signed bundle including signature)); 64 lowercase hex",
        "test_only_keys": TEST_ONLY_WARNING,
        "vectors": [enroll_record, proxy_record],
        "locators": {"valid": valid_locators, "invalid": invalid_locators},
    }


def pretty_json(obj: Any) -> str:
    _validate_canonical(obj)
    return json.dumps(obj, indent=2, ensure_ascii=False, sort_keys=True) + "\n"


def build_all() -> dict[Path, str]:
    files: dict[Path, str] = {}
    files[VECTORS_DIR / "test-keys.json"] = pretty_json(build_test_keys())
    files[VECTORS_DIR / "target-certificate.json"] = pretty_json(build_target_certificate_vectors())
    files[VECTORS_DIR / "inventory.json"] = pretty_json(build_inventory_vectors())
    files[VECTORS_DIR / "inventory-history.json"] = pretty_json(build_inventory_history_vectors())
    files[VECTORS_DIR / "host-policy.json"] = pretty_json(build_host_policy_vectors())
    files[VECTORS_DIR / "desktop-password.json"] = pretty_json(build_desktop_password_vectors())
    bootstrap = build_bootstrap_vectors()
    files[VECTORS_DIR / "bootstrap.json"] = pretty_json(bootstrap)

    bundles = {v["id"]: v["bundle"] for v in bootstrap["vectors"]}
    files[EXAMPLES_DIR / "enroll-workstation.json"] = pretty_json(bundles["enroll_target_example"])
    files[EXAMPLES_DIR / "reauth-proxy-only.json"] = pretty_json(bundles["reauth_proxy_only_example"])
    return files


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--write", action="store_true", help="write generated files")
    group.add_argument("--check", action="store_true", help="fail if checked-in files differ")
    args = parser.parse_args(argv)

    files = build_all()
    changed: list[str] = []
    for path, content in sorted(files.items()):
        rel = path.relative_to(ROOT).as_posix()
        if args.write:
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("w", encoding="utf-8", newline="\n") as handle:
                handle.write(content)
            print(f"wrote {rel} ({len(content.encode('utf-8'))} bytes)")
        else:
            if not path.exists():
                changed.append(f"missing {rel}")
                continue
            existing = path.read_text(encoding="utf-8")
            if existing != content:
                changed.append(f"stale {rel}")
    if args.check:
        if changed:
            print("vector drift detected:", file=sys.stderr)
            for item in changed:
                print(f"  - {item}", file=sys.stderr)
            print("run: python tools/vectors/build_vectors.py --write", file=sys.stderr)
            return 1
        print(f"vectors up to date ({len(files)} files)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
