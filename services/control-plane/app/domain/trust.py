"""Client/host-side verification rules for signed OwnMesh documents.

The control plane signs documents; these pure verifiers mirror the acceptance
rules that hosts and clients apply. They are exercised against the golden
vectors in contracts/protocol/vectors (G3-02/G3-03) so both sides stay aligned.

Every verifier returns a plain ``dict`` with ``accepted`` (or ``valid``) plus
diagnostic fields whose names match the ``expect`` blocks of the shared
vectors. Failure reasons are stable strings used by tests and audit logs.
"""

from __future__ import annotations

import copy
import hashlib
import re
from datetime import UTC, datetime
from typing import Any

from cryptography.hazmat.primitives.asymmetric import ec, ed25519

from app.domain.canonical import CanonicalJSONError, canonical_bytes
from app.domain.crypto import (
    AUTHORITY_STATUSES,
    BOOTSTRAP_FINGERPRINT_PREFIX,
    DESKTOP_PASSWORD_PREFIX,
    HEX32_RE,
    HEX64_RE,
    HOST_POLICY_PREFIX,
    INVENTORY_PREFIX,
    KID_RE,
    TARGET_CERTIFICATE_PREFIX,
    EncodingError,
    b64url_decode,
    bootstrap_fingerprint,
    bootstrap_fingerprint_prefix_bytes,
    build_bootstrap_locator,
    ed25519_verify,
    fingerprint_display,
    parse_iso_utc,
    signing_input,
)

HEX_NONCE_RE = re.compile(r"^[0-9a-f]{32}$")
UID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
DEVICE_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,31}$")
SSH_FP_RE = re.compile(r"^SHA256:[A-Za-z0-9+/]{43}=$")
ORIGIN_RE = re.compile(
    r"^(?:https://[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*(?::[1-9][0-9]{0,4})?"
    r"|http://(?:127\.0\.0\.1|localhost|\[::1\])(?::[1-9][0-9]{0,4})?)$"
)
SUBSCRIPTION_URL_RE = re.compile(
    r"^(?:https://[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*(?::[1-9][0-9]{0,4})?"
    r"|http://(?:127\.0\.0\.1|localhost|\[::1\])(?::[1-9][0-9]{0,4})?)/sub/[A-Za-z0-9_-]{43}$"
)
BUNDLE_MAX_BYTES = 8192
BUNDLE_MAX_LIFETIME_S = 900
INVENTORY_MAX_LIFETIME_S = 900
INVENTORY_MAX_CLOCK_SKEW_S = 300
INVENTORY_VALIDATION_WINDOW_S = 1200
HOST_POLICY_MAX_TTL_S = 300
TICKET_MAX_TTL_S = 120

INVENTORY_PAYLOAD_KEYS = {
    "v",
    "revision",
    "sequence",
    "issued_at",
    "expires",
    "subject_device_id",
    "targets",
    "revoked_targets",
    "authority_keys",
    "host_policy_keys",
    "password_ticket_keys",
}
HOST_POLICY_PAYLOAD_KEYS = {
    "v",
    "target_id",
    "target",
    "nonce",
    "issued_at",
    "expires_at",
    "policy_revision",
    "peers",
    "grants",
    "host_policy_keys",
    "password_ticket_keys",
}
TICKET_PAYLOAD_KEYS = {"v", "source_id", "target_id", "challenge", "expires", "issued_at"}
CERTIFICATE_KEYS = {
    "v",
    "target_id",
    "addresses",
    "transport",
    "ssh_host_fingerprint",
    "not_before",
    "not_after",
    "revision",
    "certificate_id",
}
AUTHORITY_KEY_KEYS = {"kid", "purpose", "public_key", "not_before", "not_after", "status"}
PINNED_KEY_KEYS = {"kid", "purpose", "public_key", "not_before", "not_after"}

# Forward-only authority key transitions (G3-02). Equality is always allowed.
FORWARD_TRANSITIONS: dict[str, set[str]] = {
    "next": {"active", "retired"},
    "active": {"retiring", "verify_only", "retired"},
    "retiring": {"verify_only", "retired"},
    "verify_only": {"retired"},
    "retired": set(),
}
TOMBSTONE_STATUSES = {"verify_only", "retired"}


class TrustError(Exception):
    """Verification failure with vector-compatible diagnostic fields."""

    def __init__(self, reason: str, detail: str = "", **fields: Any) -> None:
        self.reason = reason
        self.detail = detail
        self.fields: dict[str, Any] = dict(fields)
        if detail:
            self.fields.setdefault("detail", detail)
        super().__init__(f"{reason}: {detail}" if detail else reason)

    def as_result(self) -> dict[str, Any]:
        out: dict[str, Any] = {"accepted": False, "reason": self.reason}
        out.update(self.fields)
        return out


# ---------------------------------------------------------------------------
# Low-level shape helpers
# ---------------------------------------------------------------------------


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _require_object(value: Any, reason: str = "invalid_payload", detail: str = "") -> dict[str, Any]:
    if not isinstance(value, dict):
        raise TrustError(reason, detail or "expected a JSON object")
    return value


def _check_keys(
    obj: dict[str, Any],
    required: set[str],
    *,
    optional: set[str] | None = None,
    reason_unknown: str = "unknown_field",
) -> None:
    optional = optional or set()
    for key in obj:
        if key not in required and key not in optional:
            raise TrustError(reason_unknown, f"unknown field {key!r}", field=key)
    for key in required:
        if key not in obj:
            raise TrustError("missing_field", f"missing field {key!r}", field=key)


def _check_child_keys(obj: dict[str, Any], keys: set[str], context: str) -> None:
    for key in obj:
        if key not in keys:
            raise TrustError("unknown_field", f"unknown field {key!r} in {context}", field=key)
    for key in keys:
        if key not in obj:
            raise TrustError("missing_field", f"missing field {key!r} in {context}", field=key)


def _decode_b64url(value: Any, length: int, label: str, *, reason: str = "invalid_encoding") -> bytes:
    if not isinstance(value, str):
        raise TrustError(reason, f"{label} must be a base64url string")
    try:
        return b64url_decode(value, expected_len=length, label=label)
    except EncodingError as exc:
        raise TrustError(reason, str(exc)) from None


def _parse_ts(value: Any, label: str) -> int:
    if not isinstance(value, str):
        raise TrustError("invalid_timestamp", f"{label} must be a UTC timestamp")
    try:
        return int(parse_iso_utc(value).timestamp())
    except EncodingError as exc:
        raise TrustError("invalid_timestamp", f"{label}: {exc}") from None


def _now_epoch(now: int | float | datetime | None) -> int:
    if now is None:
        return int(datetime.now(UTC).timestamp())
    if isinstance(now, datetime):
        return int(now.timestamp())
    return int(now)


def _canonical_signing_input(prefix: str, payload: Any) -> bytes:
    try:
        return signing_input(prefix, payload)
    except (CanonicalJSONError, ValueError) as exc:
        raise TrustError("invalid_payload", f"payload is not canonical JSON: {exc}") from None


def _check_authority_key_object(key: Any, *, with_status: bool) -> dict[str, Any]:
    key = _require_object(key, "invalid_key_object")
    _check_child_keys(key, AUTHORITY_KEY_KEYS if with_status else PINNED_KEY_KEYS, "key object")
    kid = key["kid"]
    if not isinstance(kid, str) or not KID_RE.fullmatch(kid):
        raise TrustError("invalid_key_object", "kid must match [a-z0-9_-]{1,32}", offending_kid=kid if isinstance(kid, str) else None)
    if key["purpose"] != "target-authority":
        raise TrustError("invalid_key_object", "authority key purpose must be target-authority", offending_kid=kid)
    _decode_b64url(key["public_key"], 32, "public_key", reason="invalid_key_object")
    nb = _parse_ts(key["not_before"], "not_before")
    na = _parse_ts(key["not_after"], "not_after")
    if na <= nb:
        raise TrustError("invalid_key_object", "not_after must be after not_before", offending_kid=kid)
    if with_status and key["status"] not in AUTHORITY_STATUSES:
        raise TrustError("invalid_key_object", "invalid authority key status", offending_kid=kid)
    return key


def _check_announced_key_object(key: Any, *, purpose: str) -> dict[str, Any]:
    key = _require_object(key, "invalid_key_object")
    _check_child_keys(key, PINNED_KEY_KEYS, "announced key object")
    kid = key["kid"]
    if not isinstance(kid, str) or not KID_RE.fullmatch(kid):
        raise TrustError("invalid_key_object", "invalid kid", offending_kid=kid if isinstance(kid, str) else None)
    if key["purpose"] != purpose:
        raise TrustError("invalid_key_object", f"key purpose must be {purpose}", offending_kid=kid)
    _decode_b64url(key["public_key"], 32, "public_key", reason="invalid_key_object")
    nb = _parse_ts(key["not_before"], "not_before")
    na = _parse_ts(key["not_after"], "not_after")
    if na <= nb:
        raise TrustError("invalid_key_object", "not_after must be after not_before", offending_kid=kid)
    return key


def _check_key_list(
    keys: Any,
    *,
    purpose: str,
    with_status: bool,
    field: str,
    non_empty: bool = True,
    max_items: int = 16,
) -> list[dict[str, Any]]:
    if not isinstance(keys, list):
        raise TrustError("invalid_payload", f"{field} must be an array")
    if non_empty and not keys:
        raise TrustError("invalid_payload", f"{field} must not be empty")
    if len(keys) > max_items:
        raise TrustError("invalid_payload", f"{field} exceeds {max_items} entries")
    seen: set[str] = set()
    out: list[dict[str, Any]] = []
    for key in keys:
        if with_status:
            obj = _check_authority_key_object(key, with_status=True)
        else:
            obj = _check_announced_key_object(key, purpose=purpose)
        kid = obj["kid"]
        if kid in seen:
            raise TrustError("duplicate_kid", f"duplicate kid {kid} in {field}", offending_kid=kid)
        seen.add(kid)
        out.append(obj)
    return out


def _binding(key: dict[str, Any]) -> tuple[str, str, str, str, str]:
    return (key["kid"], key["purpose"], key["public_key"], key["not_before"], key["not_after"])


def _binding_differs(a: dict[str, Any], b: dict[str, Any]) -> bool:
    return (
        a["public_key"] != b["public_key"]
        or a["purpose"] != b["purpose"]
        or a["not_before"] != b["not_before"]
        or a["not_after"] != b["not_after"]
    )


def _signature_entries(signatures: Any) -> list[tuple[str, str, bytes]]:
    if not isinstance(signatures, list):
        raise TrustError("invalid_envelope", "signatures must be an array")
    if not signatures:
        raise TrustError("invalid_envelope", "signatures must not be empty")
    seen: set[str] = set()
    out: list[tuple[str, str, bytes]] = []
    for entry in signatures:
        if not isinstance(entry, dict):
            raise TrustError("invalid_envelope", "signature entry must be an object")
        _check_child_keys(entry, {"kid", "signature"}, "signature entry")
        kid = entry["kid"]
        if not isinstance(kid, str) or not KID_RE.fullmatch(kid):
            raise TrustError("invalid_signature_encoding", "invalid kid in signature entry", offending_kid=kid if isinstance(kid, str) else None)
        if kid in seen:
            raise TrustError("duplicate_kid", f"duplicate signature kid {kid}", offending_kid=kid)
        seen.add(kid)
        sig_b64 = entry["signature"]
        if not isinstance(sig_b64, str) or len(sig_b64) != 86:
            raise TrustError("invalid_signature_encoding", f"signature for {kid} must be 86 base64url characters", offending_kid=kid)
        sig = _decode_b64url(sig_b64, 64, "signature", reason="invalid_signature_encoding")
        out.append((kid, sig_b64, sig))
    return out


def _decode_key_bytes(key: dict[str, Any]) -> bytes:
    return b64url_decode(key["public_key"], expected_len=32, label="public_key")


# ---------------------------------------------------------------------------
# Pinned-envelope verification (host policy + password ticket)
# ---------------------------------------------------------------------------


def _verify_pinned_envelope(
    *,
    payload: dict[str, Any],
    signatures: Any,
    prefix: str,
    pins: list[dict[str, Any]],
    purpose: str,
    now: int,
    purpose_error: str = "wrong_key_purpose",
) -> dict[str, Any]:
    """G3-03 unified acceptance rule: at least one valid signature under a
    pre-existing pinned key; unknown/unpinned witnesses are ignored;
    malformed entries, duplicate kids and pinned-but-invalid signatures fail closed."""

    entries = _signature_entries(signatures)
    message = _canonical_signing_input(prefix, payload)
    pin_map: dict[str, dict[str, Any]] = {}
    for pin in pins:
        if not isinstance(pin, dict) or not isinstance(pin.get("kid"), str):
            raise TrustError("invalid_pins", "pin object is malformed")
        if pin.get("purpose") != purpose:
            continue
        pin_map[pin["kid"]] = pin
    authenticated: list[str] = []
    ignored_unpinned: list[str] = []
    valid_unpinned: list[str] = []
    for kid, _sig_b64, sig in entries:
        pin = pin_map.get(kid)
        if pin is None:
            # Unknown/unpinned witness: ignored for authentication, never trusted.
            ignored_unpinned.append(kid)
            valid_unpinned.append(kid)
            continue
        try:
            pub = _decode_b64url(pin.get("public_key"), 32, "public_key", reason="invalid_pins")
            nb = _parse_ts(pin.get("not_before"), "not_before")
            na = _parse_ts(pin.get("not_after"), "not_after")
        except TrustError:
            raise
        if not (nb <= now <= na):
            # Pinned key is not current at verification time: ignore as a witness.
            ignored_unpinned.append(kid)
            continue
        if ed25519_verify(pub, message, sig):
            authenticated.append(kid)
        else:
            raise TrustError(
                "signature_verification_failed",
                f"pinned key {kid} signature did not verify",
                offending_kid=kid,
            )
    if not authenticated:
        fields: dict[str, Any] = {}
        signer = valid_unpinned[0] if len(valid_unpinned) == 1 else (ignored_unpinned[0] if ignored_unpinned else None)
        if signer is not None:
            fields["signer_kid"] = signer
        raise TrustError(
            "no_pinned_signature",
            "no valid signature under a pre-existing pinned key",
            **fields,
        )
    return {
        "authenticated_kids": authenticated,
        "ignored_unpinned_witness_kids": ignored_unpinned,
    }


def _check_host_grants(peers: list[Any], grants: list[Any]) -> None:
    names: dict[str, str] = {}
    for entry in peers:
        peer = _require_object(entry)
        source, name = peer.get("id"), peer.get("name")
        if (not isinstance(source, str) or not UID_RE.fullmatch(source) or source in names
                or not isinstance(name, str) or not DEVICE_NAME_RE.fullmatch(name)):
            raise TrustError("invalid_payload", "invalid or duplicate peer")
        names[source] = name
    sources, public_keys = set(), set()
    for entry in grants:
        grant = _require_object(entry)
        if set(grant) != {"source_id", "name", "public_key", "remote", "files", "clipboard"}:
            raise TrustError("invalid_payload", "invalid host grant fields")
        source, public = grant["source_id"], grant["public_key"]
        if (not isinstance(source, str) or source not in names or names[source] != grant["name"]
                or source in sources or not isinstance(public, str) or public in public_keys):
            raise TrustError("invalid_payload", "ambiguous host grant")
        sources.add(source)
        public_keys.add(public)
        try:
            raw = b64url_decode(public, label="public_key")
            if len(raw) == 65 and raw[0] == 4:
                ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), raw)
            elif len(raw) == 32:
                # Legacy Ed25519 only. A P-256 signer never matches this form.
                ed25519.Ed25519PublicKey.from_public_bytes(raw)
            else:
                raise ValueError
        except (EncodingError, ValueError) as exc:
            raise TrustError("invalid_payload", "invalid grant public_key") from exc
        remote, files, clip = grant["remote"], grant["files"], grant["clipboard"]
        if (remote not in ("deny", "view", "control") or files not in ("deny", "read", "write")
                or remote == files == "deny" or not isinstance(clip, bool) or (clip and remote != "control")):
            raise TrustError("invalid_payload", "invalid host grant capabilities")


def verify_host_policy(
    envelope: Any,
    pins: dict[str, Any],
    *,
    now: int | float | datetime | None = None,
    max_ttl_s: int = HOST_POLICY_MAX_TTL_S,
) -> dict[str, Any]:
    """Verify a host-policy response envelope against persisted pre-existing pins."""

    now_i = _now_epoch(now)
    try:
        env = _require_object(envelope, "invalid_envelope")
        _check_keys(env, {"payload", "signatures"})
        payload = _require_object(env["payload"], "invalid_payload")
        _check_keys(payload, HOST_POLICY_PAYLOAD_KEYS)
        if payload["v"] != 1 or isinstance(payload["v"], bool):
            raise TrustError("invalid_payload", "v must be 1", field="v")
        for field in ("target_id", "target"):
            if not isinstance(payload[field], str) or not payload[field]:
                raise TrustError("invalid_payload", f"{field} must be a non-empty string", field=field)
        if not isinstance(payload["nonce"], str) or not HEX_NONCE_RE.fullmatch(payload["nonce"]):
            raise TrustError("invalid_payload", "nonce must be 32 lowercase hex", field="nonce")
        issued = _parse_ts(payload["issued_at"], "issued_at")
        expires = _parse_ts(payload["expires_at"], "expires_at")
        if expires <= issued:
            raise TrustError("invalid_payload", "expires_at must be after issued_at", field="expires_at")
        duration = expires - issued
        if duration > max_ttl_s:
            raise TrustError("ttl_exceeded", f"signed duration {duration}s exceeds {max_ttl_s}s", duration_s=duration)
        if expires <= now_i:
            raise TrustError("policy_expired", "host policy is expired")
        if not _is_int(payload["policy_revision"]) or payload["policy_revision"] < 0:
            raise TrustError("invalid_payload", "policy_revision must be a non-negative integer", field="policy_revision")
        if not isinstance(payload["peers"], list):
            raise TrustError("invalid_payload", "peers must be an array", field="peers")
        if not isinstance(payload["grants"], list):
            raise TrustError("invalid_payload", "grants must be an array", field="grants")
        _check_host_grants(payload["peers"], payload["grants"])
        _check_key_list(payload["host_policy_keys"], purpose="host-policy", with_status=False, field="host_policy_keys")
        _check_key_list(
            payload["password_ticket_keys"], purpose="password-ticket", with_status=False, field="password_ticket_keys"
        )
        pins_obj = _require_object(pins, "invalid_pins")
        hp_pins = _check_key_list(
            pins_obj.get("host_policy_keys", []),
            purpose="host-policy",
            with_status=False,
            field="host_policy_keys",
            non_empty=False,
        )
        # Password-ticket pins may be absent when only host-policy verification is exercised.
        if "password_ticket_keys" in pins_obj:
            _check_key_list(
                pins_obj["password_ticket_keys"],
                purpose="password-ticket",
                with_status=False,
                field="password_ticket_keys",
                non_empty=False,
            )
        auth = _verify_pinned_envelope(
            payload=payload,
            signatures=env["signatures"],
            prefix=HOST_POLICY_PREFIX,
            pins=hp_pins,
            purpose="host-policy",
            now=now_i,
        )
        pinned_hp_kids = {k["kid"] for k in hp_pins}
        pinned_pt_kids = {k["kid"] for k in pins_obj.get("password_ticket_keys", [])}
        announced_hp = [k["kid"] for k in payload["host_policy_keys"]]
        announced_pt = [k["kid"] for k in payload["password_ticket_keys"]]
        result: dict[str, Any] = {
            "accepted": True,
            "payload": payload,
            "authenticated_kids": auth["authenticated_kids"],
            "ignored_unpinned_witness_kids": auth["ignored_unpinned_witness_kids"],
            "ignored_witness_kids": auth["ignored_unpinned_witness_kids"],
            "announced_host_policy_keys": announced_hp,
            "announced_password_ticket_keys": announced_pt,
            "learned_announced_host_policy_keys": [kid for kid in announced_hp if kid not in pinned_hp_kids],
            "learned_announced_password_ticket_keys": [kid for kid in announced_pt if kid not in pinned_pt_kids],
            "policy_revision": payload["policy_revision"],
            "signed_duration_s": duration,
            "host_policy_keys": copy.deepcopy(payload["host_policy_keys"]),
            "password_ticket_keys": copy.deepcopy(payload["password_ticket_keys"]),
        }
        return result
    except TrustError as exc:
        return exc.as_result()


def verify_ticket_response(
    response: Any,
    pins: dict[str, Any],
    *,
    now: int | float | datetime | None = None,
    max_ttl_s: int = TICKET_MAX_TTL_S,
) -> dict[str, Any]:
    """Verify a desktop password-ticket response under persisted password-ticket pins."""

    now_i = _now_epoch(now)
    try:
        resp = _require_object(response, "invalid_response")
        _check_keys(resp, {"ticket", "expires_at"})
        ticket = _require_object(resp["ticket"], "invalid_response")
        _check_keys(ticket, {"payload", "signatures"})
        payload = _require_object(ticket["payload"], "invalid_payload")
        _check_keys(payload, TICKET_PAYLOAD_KEYS)
        if payload["v"] != 1 or isinstance(payload["v"], bool):
            raise TrustError("invalid_payload", "v must be 1", field="v")
        for field in ("source_id", "target_id"):
            if not isinstance(payload[field], str) or not payload[field]:
                raise TrustError("invalid_payload", f"{field} must be a non-empty string", field=field)
        if not isinstance(payload["challenge"], str) or not HEX64_RE.fullmatch(payload["challenge"]):
            raise TrustError("invalid_payload", "challenge must be 64 lowercase hex", field="challenge")
        issued = _parse_ts(payload["issued_at"], "issued_at")
        expires = _parse_ts(payload["expires"], "expires")
        top_expires = _parse_ts(resp["expires_at"], "expires_at")
        if top_expires != expires:
            raise TrustError("expires_mismatch", "top-level expires_at must equal payload expires")
        if expires <= issued:
            raise TrustError("invalid_payload", "expires must be after issued_at", field="expires")
        duration = expires - issued
        if duration > max_ttl_s:
            raise TrustError("ttl_exceeded", f"ticket lifetime {duration}s exceeds {max_ttl_s}s", duration_s=duration)
        if expires <= now_i:
            raise TrustError("ticket_expired", "ticket is expired")
        pins_obj = _require_object(pins, "invalid_pins")
        pt_pins = _check_key_list(
            pins_obj.get("password_ticket_keys", []),
            purpose="password-ticket",
            with_status=False,
            field="password_ticket_keys",
            non_empty=False,
        )
        auth = _verify_pinned_envelope(
            payload=payload,
            signatures=ticket["signatures"],
            prefix=DESKTOP_PASSWORD_PREFIX,
            pins=pt_pins,
            purpose="password-ticket",
            now=now_i,
        )
        return {
            "accepted": True,
            "payload": payload,
            "authenticated_kids": auth["authenticated_kids"],
            "ignored_unpinned_witness_kids": auth["ignored_unpinned_witness_kids"],
            "ignored_witness_kids": auth["ignored_unpinned_witness_kids"],
            "pins_unchanged": True,
            "ticket_lifetime_s": duration,
            "expires_at": resp["expires_at"],
        }
    except TrustError as exc:
        return exc.as_result()


# ---------------------------------------------------------------------------
# Target certificates
# ---------------------------------------------------------------------------


def verify_target_certificate(
    document: Any,
    signature_b64: Any,
    kid: Any,
    authority_keys: list[dict[str, Any]] | list[bytes],
    *,
    now: int | float | datetime | None = None,
    allowed_statuses: tuple[str, ...] = ("active", "retiring", "verify_only"),
    expected_target_id: str | None = None,
    min_revision: int | None = None,
) -> dict[str, Any]:
    """Verify a target certificate against authority key objects (status-bearing)."""

    now_i = _now_epoch(now)
    try:
        doc = _require_object(document, "invalid_certificate")
        _check_child_keys(doc, CERTIFICATE_KEYS, "certificate document")
        if doc["v"] != 1 or isinstance(doc["v"], bool):
            raise TrustError("invalid_certificate", "v must be 1")
        for field in ("target_id", "transport", "ssh_host_fingerprint"):
            if not isinstance(doc[field], str):
                raise TrustError("invalid_certificate", f"{field} must be a string")
        if doc["transport"] not in ("exchange", "linux-ssh"):
            raise TrustError("invalid_certificate", "transport must be exchange or linux-ssh")
        if not SSH_FP_RE.fullmatch(doc["ssh_host_fingerprint"]):
            raise TrustError("invalid_certificate", "ssh_host_fingerprint is malformed")
        if not isinstance(doc["addresses"], list) or not doc["addresses"]:
            raise TrustError("invalid_certificate", "addresses must be a non-empty array")
        for addr in doc["addresses"]:
            if not isinstance(addr, str):
                raise TrustError("invalid_certificate", "addresses must be strings")
        nb = _parse_ts(doc["not_before"], "not_before")
        na = _parse_ts(doc["not_after"], "not_after")
        if na <= nb:
            raise TrustError("invalid_certificate", "not_after must be after not_before")
        if not (nb <= now_i < na):
            raise TrustError("certificate_not_valid_at_time", "certificate is outside its validity window")
        rev = doc["revision"]
        if not _is_int(rev) or not 1 <= rev <= 9007199254740991:
            raise TrustError("invalid_certificate", "revision must be an integer in 1..2^53-1")
        if min_revision is not None and rev <= min_revision:
            raise TrustError("certificate_revision_replay", "certificate revision must increase")
        if not isinstance(doc["certificate_id"], str) or not HEX32_RE.fullmatch(doc["certificate_id"]):
            raise TrustError("invalid_certificate", "certificate_id must be 32 lowercase hex")
        if expected_target_id is not None and doc["target_id"] != expected_target_id:
            raise TrustError("certificate_target_mismatch", "certificate target_id does not match")
        if not isinstance(kid, str) or not KID_RE.fullmatch(kid):
            raise TrustError("invalid_certificate", "kid is malformed")
        sig = _decode_b64url(signature_b64, 64, "signature", reason="invalid_signature_encoding")
        key = None
        for candidate in authority_keys:
            if isinstance(candidate, (bytes, bytearray)):
                continue
            if candidate.get("kid") == kid:
                key = candidate
                break
        if key is None:
            raise TrustError("certificate_unknown_signer", "certificate signer is not in the authority set", offending_kid=kid)
        if key.get("purpose") != "target-authority" or key.get("status") not in allowed_statuses:
            raise TrustError("certificate_signer_not_eligible", "certificate signer is not eligible", offending_kid=kid)
        knb = _parse_ts(key["not_before"], "not_before")
        kna = _parse_ts(key["not_after"], "not_after")
        if not (knb <= now_i <= kna):
            raise TrustError("certificate_signer_expired", "certificate signer is outside its validity window", offending_kid=kid)
        pub = _decode_b64url(key["public_key"], 32, "public_key", reason="invalid_key_object")
        if not ed25519_verify(pub, _canonical_signing_input(TARGET_CERTIFICATE_PREFIX, doc), sig):
            raise TrustError("signature_verification_failed", "certificate signature did not verify", offending_kid=kid)
        return {
            "valid": True,
            "kid": kid,
            "revision": rev,
            "target_id": doc["target_id"],
            "certificate_id": doc["certificate_id"],
            "signed_document": doc,
        }
    except TrustError as exc:
        out = {"valid": False, "reason": exc.reason}
        out.update(exc.fields)
        return out


# ---------------------------------------------------------------------------
# Signed inventory (client-side validation, 02 §4.6)
# ---------------------------------------------------------------------------


def inventory_content_digest(payload: dict[str, Any]) -> str:
    """SHA-256(RFC 8785(payload minus {sequence, issued_at, expires}))."""

    import hashlib

    reduced = {k: v for k, v in payload.items() if k not in ("sequence", "issued_at", "expires")}
    try:
        return hashlib.sha256(canonical_bytes(reduced)).hexdigest()
    except CanonicalJSONError as exc:
        raise TrustError("invalid_payload", f"payload is not canonical JSON: {exc}") from None


def _validate_target_entry(entry: Any) -> None:
    entry = _require_object(entry, "invalid_payload")
    _check_child_keys(
        entry,
        {"target_id", "name", "addresses", "transport", "ssh_host_fingerprint", "certificate", "grant"},
        "target entry",
    )
    if not isinstance(entry["target_id"], str) or not entry["target_id"]:
        raise TrustError("invalid_payload", "target_id must be a non-empty string")
    if not isinstance(entry["name"], str) or not DEVICE_NAME_RE.fullmatch(entry["name"]):
        raise TrustError("invalid_payload", "target name must be a lowercase slug")
    if not isinstance(entry["addresses"], list) or not all(isinstance(a, str) for a in entry["addresses"]):
        raise TrustError("invalid_payload", "target addresses must be strings")
    if entry["transport"] not in ("exchange", "linux-ssh"):
        raise TrustError("invalid_payload", "target transport is invalid")
    if not isinstance(entry["ssh_host_fingerprint"], str):
        raise TrustError("invalid_payload", "ssh_host_fingerprint must be a string")
    cert = _require_object(entry["certificate"], "invalid_payload")
    _check_child_keys(cert, {"document", "signature", "kid"}, "certificate")
    grant = _require_object(entry["grant"], "invalid_payload")
    _check_child_keys(grant, {"remote", "files", "clipboard"}, "grant")
    if grant["remote"] not in ("deny", "view", "control") or grant["files"] not in ("deny", "read", "write"):
        raise TrustError("invalid_payload", "grant values are invalid")
    if not isinstance(grant["clipboard"], bool) or (grant["clipboard"] and grant["remote"] != "control"):
        raise TrustError("invalid_payload", "grant clipboard is invalid")


def _check_target_certificate_consistency(entry: dict[str, Any]) -> None:
    doc = entry["certificate"].get("document")
    if isinstance(doc, dict):
        if doc.get("target_id") != entry["target_id"]:
            raise TrustError("certificate_target_mismatch", "certificate target_id mismatch")
        if doc.get("addresses") != entry["addresses"]:
            raise TrustError("certificate_address_mismatch", "certificate addresses mismatch")
        if doc.get("transport") != entry["transport"]:
            raise TrustError("certificate_transport_mismatch", "certificate transport mismatch")
        if doc.get("ssh_host_fingerprint") != entry["ssh_host_fingerprint"]:
            raise TrustError("certificate_fingerprint_mismatch", "certificate fingerprint mismatch")


def verify_inventory(
    envelope: Any,
    trust_state: dict[str, Any],
    *,
    subject_device_id: str | None = None,
    now: int | float | datetime | None = None,
) -> dict[str, Any]:
    """Verify a signed inventory envelope and compute the next trust state.

    Implements 02 §4.6: witness-only signatures, pre-existing eligible signer
    authentication, forward-only key transitions with authenticated catch-up
    (G3-02), permanent tombstones, sequence/revision/content_digest rules, and
    nested target-certificate verification.
    """

    now_i = _now_epoch(now)
    try:
        env = _require_object(envelope, "invalid_envelope")
        _check_keys(env, {"payload", "signatures"})
        payload = _require_object(env["payload"], "invalid_payload")
        _check_keys(payload, INVENTORY_PAYLOAD_KEYS)
        if payload["v"] != 1 or isinstance(payload["v"], bool):
            raise TrustError("invalid_payload", "v must be 1", field="v")
        subject = payload["subject_device_id"]
        if not isinstance(subject, str) or not UID_RE.fullmatch(subject):
            raise TrustError("invalid_payload", "subject_device_id is malformed", field="subject_device_id")
        if subject_device_id is not None and subject != subject_device_id:
            raise TrustError("subject_mismatch", "inventory is for a different subject device")
        if not _is_int(payload["sequence"]) or payload["sequence"] < 1:
            raise TrustError("invalid_payload", "sequence must be an integer >= 1", field="sequence")
        if not _is_int(payload["revision"]) or payload["revision"] < 0:
            raise TrustError("invalid_payload", "revision must be an integer >= 0", field="revision")
        issued = _parse_ts(payload["issued_at"], "issued_at")
        expires = _parse_ts(payload["expires"], "expires")
        if expires <= issued:
            raise TrustError("invalid_payload", "expires must be after issued_at")
        lifetime = expires - issued
        if lifetime > INVENTORY_MAX_LIFETIME_S:
            raise TrustError("invalid_payload", f"inventory lifetime {lifetime}s exceeds {INVENTORY_MAX_LIFETIME_S}s")
        if expires <= now_i:
            raise TrustError("inventory_expired", "inventory document is expired")
        if issued > now_i + INVENTORY_MAX_CLOCK_SKEW_S:
            raise TrustError("inventory_issued_in_future", "issued_at is too far in the future")
        if now_i - issued > INVENTORY_VALIDATION_WINDOW_S:
            raise TrustError("inventory_expired", "inventory document is outside the validation window")
        if not isinstance(payload["targets"], list):
            raise TrustError("invalid_payload", "targets must be an array")
        if not isinstance(payload["revoked_targets"], list):
            raise TrustError("invalid_payload", "revoked_targets must be an array")
        seen_targets: set[str] = set()
        for target in payload["targets"]:
            _validate_target_entry(target)
            if target["target_id"] in seen_targets:
                raise TrustError("invalid_payload", "duplicate target_id in inventory")
            seen_targets.add(target["target_id"])
        seen_revoked: set[str] = set()
        for revoked in payload["revoked_targets"]:
            revoked_obj = _require_object(revoked, "invalid_payload", "revoked_targets entry must be an object")
            _check_child_keys(revoked_obj, {"target_id", "revoked_at"}, "revoked_targets entry")
            revoked_id = revoked_obj["target_id"]
            if not isinstance(revoked_id, str) or not UID_RE.fullmatch(revoked_id):
                raise TrustError("invalid_payload", "revoked target_id is malformed", field="target_id")
            if revoked_id in seen_revoked:
                raise TrustError("invalid_payload", "duplicate target_id in revoked_targets")
            if revoked_id in seen_targets:
                raise TrustError("invalid_payload", "target is listed in both targets and revoked_targets")
            seen_revoked.add(revoked_id)
            _parse_ts(revoked_obj["revoked_at"], "revoked_at")
        authority_keys = _check_key_list(
            payload["authority_keys"], purpose="target-authority", with_status=True, field="authority_keys"
        )
        payload_hp_keys = _check_key_list(
            payload["host_policy_keys"], purpose="host-policy", with_status=False, field="host_policy_keys"
        )
        payload_pt_keys = _check_key_list(
            payload["password_ticket_keys"],
            purpose="password-ticket",
            with_status=False,
            field="password_ticket_keys",
        )
        # Validate trust state structure.
        if not isinstance(trust_state, dict):
            raise TrustError("invalid_trust_state", "trust_state must be an object")
        state_keys_list = trust_state.get("keys", [])
        if not isinstance(state_keys_list, list):
            raise TrustError("invalid_trust_state", "trust_state.keys must be an array")
        state_keys: dict[str, dict[str, Any]] = {}
        for key in state_keys_list:
            if not isinstance(key, dict) or not isinstance(key.get("kid"), str):
                raise TrustError("invalid_trust_state", "trust_state key is malformed")
            state_keys[key["kid"]] = dict(key)
        prior_subject = trust_state.get("subject_device_id")
        if prior_subject is not None:
            if not isinstance(prior_subject, str) or not UID_RE.fullmatch(prior_subject):
                raise TrustError("invalid_trust_state", "trust_state.subject_device_id is malformed")
            if prior_subject != subject:
                raise TrustError("subject_mismatch", "inventory subject differs from persisted subject")
            if subject_device_id is not None and prior_subject != subject_device_id:
                raise TrustError("subject_mismatch", "inventory subject differs from the trusted device")
        prior_payload_sha = trust_state.get("last_payload_sha256")
        if prior_payload_sha is not None:
            if not isinstance(prior_payload_sha, str) or not HEX64_RE.fullmatch(prior_payload_sha):
                raise TrustError("invalid_trust_state", "trust_state.last_payload_sha256 is malformed")
        prior_payload_canonical = trust_state.get("last_payload_canonical")
        if prior_payload_canonical is not None:
            if not isinstance(prior_payload_canonical, str):
                raise TrustError("invalid_trust_state", "trust_state.last_payload_canonical is malformed")
            if prior_payload_sha is not None:
                try:
                    canonical_sha = hashlib.sha256(prior_payload_canonical.encode("utf-8")).hexdigest()
                except UnicodeEncodeError:
                    canonical_sha = None
                if canonical_sha != prior_payload_sha:
                    raise TrustError("invalid_trust_state", "trust_state replay fields conflict")
        payload_keys: dict[str, dict[str, Any]] = {k["kid"]: k for k in authority_keys}

        # Binding immutability for every pre-existing kid present in the payload.
        for kid, pk in payload_keys.items():
            st = state_keys.get(kid)
            if st is not None and _binding_differs(st, pk):
                raise TrustError(
                    "key_binding_changed",
                    f"pre-existing kid {kid} changed key material, purpose, or validity",
                    offending_kid=kid,
                )

        # Signature collection: only pre-existing active/retiring bindings authenticate.
        entries = _signature_entries(env["signatures"])
        message = _canonical_signing_input(INVENTORY_PREFIX, payload)
        authenticated: list[str] = []
        ignored: list[str] = []
        for kid, _sig_b64, sig in entries:
            st = state_keys.get(kid)
            if st is None:
                # Present in payload or entirely unknown: never authenticates.
                if kid in payload_keys:
                    ignored.append(kid)
                    continue
                raise TrustError("unknown_kid", f"signature kid {kid} has no key binding", offending_kid=kid)
            if st.get("purpose") != "target-authority":
                ignored.append(kid)
                continue
            status = st.get("status")
            if status not in ("active", "retiring"):
                # next / verify_only / retired witnesses never authenticate.
                ignored.append(kid)
                continue
            try:
                knb = _parse_ts(st["not_before"], "not_before")
                kna = _parse_ts(st["not_after"], "not_after")
                pub = _decode_b64url(st["public_key"], 32, "public_key", reason="invalid_trust_state")
            except (KeyError, TrustError) as exc:
                raise TrustError("invalid_trust_state", f"pre-existing key {kid} is malformed: {exc}") from None
            if not (knb <= now_i <= kna):
                ignored.append(kid)
                continue
            if ed25519_verify(pub, message, sig):
                authenticated.append(kid)
            # A pre-existing eligible key with a non-verifying signature simply
            # does not authenticate; another eligible signature may still do so.
        if not authenticated:
            unseen_active = [
                k["kid"] for k in authority_keys if k["kid"] not in state_keys and k["status"] in ("active", "retiring")
            ]
            signed_unseen = [kid for kid in unseen_active if any(kid == e[0] for e in entries)]
            if signed_unseen or unseen_active:
                raise TrustError(
                    "no_pre_existing_eligible_signer",
                    "An unseen kid declared active/retiring in a payload without a valid signature from a "
                    "pre-existing active/retiring key is rejected before any key-state update.",
                    introduced_kid=(signed_unseen or unseen_active)[0],
                )
            raise TrustError(
                "no_pre_existing_eligible_signer",
                "Only pre-existing active/retiring keys authenticate inventory; verify_only/retired/next "
                "signatures are ignored.",
            )

        # Sequence, revision and content-digest rules.
        digest = inventory_content_digest(payload)
        try:
            payload_bytes = canonical_bytes(payload)
        except CanonicalJSONError as exc:
            raise TrustError("invalid_payload", f"payload is not canonical JSON: {exc}") from None
        payload_canonical = payload_bytes.decode("utf-8")
        payload_sha256 = hashlib.sha256(payload_bytes).hexdigest()
        highest_sequence = trust_state.get("highest_sequence")
        highest_revision = trust_state.get("highest_revision")
        prev_digest = trust_state.get("content_digest")
        if not _is_int(highest_sequence) or not _is_int(highest_revision):
            raise TrustError("invalid_trust_state", "highest_sequence/highest_revision must be integers")
        seq = payload["sequence"]
        rev = payload["revision"]
        if seq < highest_sequence:
            raise TrustError("sequence_rollback", "sequence is lower than the persisted highest")
        if seq == highest_sequence:
            # Identical replay of the stored canonical bytes is idempotent; a
            # different document at the same sequence is equivocation.
            proofs: list[bool] = []
            if prior_payload_sha is not None:
                proofs.append(prior_payload_sha == payload_sha256)
            if prior_payload_canonical is not None:
                proofs.append(prior_payload_canonical == payload_canonical)
            if not proofs or not all(proofs):
                raise TrustError("sequence_not_advanced", "sequence must be strictly higher than the persisted highest")
        if rev < highest_revision:
            raise TrustError("revision_rollback", "revision is lower than the persisted highest")
        if rev == highest_revision:
            if prev_digest is not None and digest != prev_digest:
                raise TrustError(
                    "content_digest_mismatch",
                    "equal revision with a different content_digest",
                    expected_content_digest=prev_digest,
                    content_digest=digest,
                )
        else:
            if seq <= highest_sequence:
                raise TrustError("sequence_not_advanced", "a higher revision requires a higher sequence")

        # Forward-only key transitions + authenticated catch-up (G3-02).
        new_keys: dict[str, dict[str, Any]] = {kid: dict(v) for kid, v in state_keys.items()}
        transitions: list[dict[str, str]] = []
        learned: list[dict[str, str]] = []
        catch_up_signer = authenticated[0]
        for pk in authority_keys:
            kid = pk["kid"]
            st = state_keys.get(kid)
            if st is None:
                learned.append(
                    {
                        "kid": kid,
                        "status": pk["status"],
                        "via": f"authenticated catch-up from pre-existing eligible signer {catch_up_signer}",
                    }
                )
                new_keys[kid] = {
                    "kid": kid,
                    "purpose": pk["purpose"],
                    "public_key": pk["public_key"],
                    "not_before": pk["not_before"],
                    "not_after": pk["not_after"],
                    "status": pk["status"],
                }
                continue
            old_status = st.get("status")
            new_status = pk["status"]
            if old_status == new_status:
                continue
            if old_status in TOMBSTONE_STATUSES and new_status in ("active", "next", "retiring"):
                if old_status == "retired":
                    detail = (
                        "retired -> active is forbidden; verify_only/retired are permanent tombstones and their "
                        "kid/public-key bindings cannot be reused."
                    )
                else:
                    detail = (
                        "verify_only -> active/next/retiring is forbidden; verify_only keys verify only unexpired "
                        "certificates and are never inventory signers again."
                    )
                raise TrustError("key_status_resurrection", detail, offending_kid=kid)
            if new_status not in FORWARD_TRANSITIONS.get(old_status or "", set()):
                raise TrustError(
                    "invalid_key_transition",
                    f"{old_status} -> {new_status} is not a forward transition",
                    offending_kid=kid,
                    **{"from": old_status, "to": new_status},
                )
            transitions.append({"from": old_status, "kid": kid, "to": new_status})
            updated = dict(st)
            updated["status"] = new_status
            new_keys[kid] = updated

        # Verify every nested target certificate against the updated trust set.
        verify_keys = [
            k
            for k in new_keys.values()
            if k.get("purpose") == "target-authority" and k.get("status") in ("active", "retiring", "verify_only")
        ]
        cert_verified: dict[str, Any] | None = None
        raw_target_revisions = trust_state.get("target_revisions")
        prior_targets: dict[str, tuple[int, str | None, str | None]] = {}
        if raw_target_revisions is not None:
            if not isinstance(raw_target_revisions, dict):
                raise TrustError("invalid_trust_state", "trust_state.target_revisions must be an object")
            for target_id, raw in raw_target_revisions.items():
                if not isinstance(target_id, str) or not target_id:
                    raise TrustError("invalid_trust_state", "trust_state.target_revisions key is malformed")
                if _is_int(raw):
                    if raw < 1:
                        raise TrustError(
                            "invalid_trust_state", "trust_state.target_revisions revision is malformed"
                        )
                    prior_targets[target_id] = (raw, None, None)
                    continue
                if not isinstance(raw, dict):
                    raise TrustError(
                        "invalid_trust_state", "trust_state.target_revisions entry is malformed"
                    )
                revision = raw.get("revision")
                if not _is_int(revision) or revision < 1:
                    raise TrustError(
                        "invalid_trust_state", "trust_state.target_revisions revision is malformed"
                    )
                cid_raw = raw.get("certificate_id")
                if cid_raw is not None and not isinstance(cid_raw, str):
                    raise TrustError(
                        "invalid_trust_state", "trust_state.target_revisions certificate_id is malformed"
                    )
                sha_raw = raw.get("document_sha256")
                if sha_raw is not None and not isinstance(sha_raw, str):
                    raise TrustError(
                        "invalid_trust_state", "trust_state.target_revisions document_sha256 is malformed"
                    )
                cid = cid_raw if isinstance(cid_raw, str) and HEX32_RE.fullmatch(cid_raw) else None
                sha = sha_raw if isinstance(sha_raw, str) and HEX64_RE.fullmatch(sha_raw) else None
                prior_targets[target_id] = (revision, cid, sha)
        # Keep every previously accepted target high-water mark, including for
        # targets that are temporarily absent from this payload (e.g. revoked
        # or disabled), so they cannot later reappear at a lower revision.
        new_target_revisions: dict[str, Any] = {}
        for target_id, (revision, cid, sha) in prior_targets.items():
            entry = {"revision": revision}
            if cid is not None:
                entry["certificate_id"] = cid
            if sha is not None:
                entry["document_sha256"] = sha
            new_target_revisions[target_id] = entry
        for entry in payload["targets"]:
            _check_target_certificate_consistency(entry)
            cert = entry["certificate"]
            doc = cert["document"]
            if not isinstance(doc, dict):
                raise TrustError("certificate_invalid", "certificate document must be an object", target_id=entry["target_id"])
            res = verify_target_certificate(
                doc,
                cert["signature"],
                cert["kid"],
                verify_keys,
                now=now_i,
                allowed_statuses=("active", "retiring", "verify_only"),
                expected_target_id=entry["target_id"],
            )
            document_sha256: str | None = None
            if res["valid"]:
                document_sha256 = hashlib.sha256(canonical_bytes(doc)).hexdigest()
                prev = prior_targets.get(entry["target_id"])
                if prev is not None:
                    prev_rev, prev_cid, prev_sha = prev
                    # Strict per-target ordering: a higher revision advances;
                    # an equal revision is valid only as a byte-identical
                    # canonical document replay under previously verified state.
                    if res["revision"] < prev_rev:
                        res = {
                            "valid": False,
                            "reason": "certificate_revision_replay",
                            "detail": "certificate revision went backwards",
                        }
                    elif res["revision"] == prev_rev:
                        if prev_sha is None or prev_cid is None:
                            res = {
                                "valid": False,
                                "reason": "certificate_revision_replay",
                                "detail": (
                                    "legacy trust state has no trusted document_sha256 and certificate_id "
                                    "for this target; an equal certificate revision cannot be verified and "
                                    "must be reissued at a higher revision (re-bootstrap or migrate trust state)"
                                ),
                            }
                        elif res["certificate_id"] != prev_cid or document_sha256 != prev_sha:
                            res = {
                                "valid": False,
                                "reason": "certificate_revision_replay",
                                "detail": (
                                    "same certificate revision must replay the identical canonical "
                                    "certificate document"
                                ),
                            }
            if not res["valid"]:
                fail = TrustError(
                    "certificate_invalid",
                    str(res.get("detail") or res.get("reason") or "target certificate verification failed"),
                    certificate_reason=res.get("reason"),
                    target_id=entry["target_id"],
                )
                raise fail
            new_target_revisions[entry["target_id"]] = {
                "revision": res["revision"],
                "certificate_id": res["certificate_id"],
                "document_sha256": document_sha256,
            }
            if cert_verified is None:
                cert_verified = {
                    "kid": res["kid"],
                    "revision": res["revision"],
                    "target_id": res["target_id"],
                }

        new_state: dict[str, Any] = {
            "subject_device_id": subject,
            "content_digest": digest,
            "highest_revision": rev,
            "highest_sequence": seq,
            "last_payload_sha256": payload_sha256,
            "keys": list(new_keys.values()),
        }
        if new_target_revisions:
            new_state["target_revisions"] = new_target_revisions
        result: dict[str, Any] = {
            "accepted": True,
            "subject_device_id": subject,
            "revision": rev,
            "sequence": seq,
            "content_digest": digest,
            "authenticated_kids": authenticated,
            "ignored_witness_kids": ignored,
            "key_transitions": transitions,
            "learned_keys": learned,
            "host_policy_keys": payload_hp_keys,
            "password_ticket_keys": payload_pt_keys,
            "authority_keys": authority_keys,
            "trust_state": new_state,
        }
        if cert_verified is not None:
            result["certificate_verified"] = cert_verified
        return result
    except TrustError as exc:
        return exc.as_result()


# ---------------------------------------------------------------------------
# Bootstrap bundle validation (04 §4.1/§4.2, contracts/bootstrap)
# ---------------------------------------------------------------------------


BUNDLE_REQUIRED_KEYS = {
    "v",
    "purpose",
    "instance_id",
    "origin",
    "portal_origin",
    "internal_origin",
    "subscription_url",
    "token",
    "device",
    "authority_keys",
    "host_policy_keys",
    "password_ticket_keys",
    "bootstrap_id",
    "issued_at",
    "expires",
    "signature",
}
BUNDLE_OPTIONAL_KEYS = {"headscale_url", "membership_key", "dns_rules", "control_ca", "metadata"}


def bundle_keys() -> set[str]:
    return BUNDLE_REQUIRED_KEYS | BUNDLE_OPTIONAL_KEYS


def verify_bootstrap_bundle(
    bundle: Any,
    *,
    now: int | float | datetime | None = None,
    require_unexpired: bool = False,
    signer_statuses: tuple[str, ...] = ("active", "retiring"),
) -> dict[str, Any]:
    """Validate a complete signed bootstrap bundle (structure + semantics + signature)."""

    try:
        obj = _require_object(bundle, "invalid_bundle")
        _check_keys(obj, BUNDLE_REQUIRED_KEYS, optional=BUNDLE_OPTIONAL_KEYS)
        # Size cap is defined on the complete signed JSON in canonical form.
        try:
            size = len(canonical_bytes(obj))
        except CanonicalJSONError as exc:
            raise TrustError("invalid_bundle", f"bundle is not canonical JSON: {exc}") from None
        if size > BUNDLE_MAX_BYTES:
            raise TrustError("bundle_too_large", f"bundle is {size} bytes (max {BUNDLE_MAX_BYTES})")
        if obj["v"] != 1 or isinstance(obj["v"], bool):
            raise TrustError("invalid_bundle", "v must be 1", field="v")
        if obj["purpose"] not in ("enroll", "reauth"):
            raise TrustError("invalid_bundle", "purpose must be enroll or reauth", field="purpose")
        for field in ("origin", "portal_origin", "internal_origin", "headscale_url"):
            if field in obj and (not isinstance(obj[field], str) or not ORIGIN_RE.fullmatch(obj[field])):
                raise TrustError("invalid_origin", f"{field} is not a canonical origin", field=field)
        origins = [obj["origin"], obj["portal_origin"], obj["internal_origin"]]
        if "headscale_url" in obj:
            origins.append(obj["headscale_url"])
        if len(set(origins)) != len(origins):
            raise TrustError("origins_not_distinct", "the four origins must be distinct")
        instance_id = obj["instance_id"]
        if not isinstance(instance_id, str) or not UID_RE.fullmatch(instance_id):
            raise TrustError("invalid_bundle", "instance_id is malformed", field="instance_id")
        token = obj["token"]
        _decode_b64url(token, 32, "token", reason="invalid_token")
        sub_url = obj["subscription_url"]
        if not isinstance(sub_url, str) or not SUBSCRIPTION_URL_RE.fullmatch(sub_url):
            raise TrustError("invalid_subscription_url", "subscription_url is malformed", field="subscription_url")
        if sub_url != f"{obj['portal_origin']}/sub/{token}":
            raise TrustError(
                "subscription_url_mismatch", "subscription_url must equal portal_origin + /sub/ + token", field="subscription_url"
            )
        device = _require_object(obj["device"], "invalid_bundle")
        _check_child_keys(device, {"id", "name", "kind"}, "device")
        if not isinstance(device["id"], str) or not UID_RE.fullmatch(device["id"]):
            raise TrustError("invalid_bundle", "device.id is malformed", field="device.id")
        if not isinstance(device["name"], str) or not DEVICE_NAME_RE.fullmatch(device["name"]):
            raise TrustError("invalid_bundle", "device.name is malformed", field="device.name")
        if device["kind"] not in ("client", "target", "infrastructure", "proxy_only"):
            raise TrustError("invalid_bundle", "device.kind is invalid", field="device.kind")
        is_overlay = device["kind"] != "proxy_only"
        if is_overlay and "headscale_url" not in obj:
            raise TrustError("missing_field", "headscale_url is required for overlay kinds", field="headscale_url")
        if not is_overlay and "headscale_url" in obj:
            raise TrustError("unexpected_field", "headscale_url is forbidden for proxy_only", field="headscale_url")
        if obj["purpose"] == "reauth" and "membership_key" in obj:
            raise TrustError("unexpected_field", "membership_key is forbidden in reauth bundles", field="membership_key")
        if obj["purpose"] == "enroll" and is_overlay:
            mk = obj.get("membership_key")
            if not isinstance(mk, str) or not re.fullmatch(r"[!-~]{8,256}", mk):
                raise TrustError("missing_field", "membership_key is required for overlay enroll bundles", field="membership_key")
        elif "membership_key" in obj:
            raise TrustError("unexpected_field", "membership_key is forbidden for this purpose/kind", field="membership_key")
        _check_key_list(obj["authority_keys"], purpose="target-authority", with_status=True, field="authority_keys")
        _check_key_list(obj["host_policy_keys"], purpose="host-policy", with_status=False, field="host_policy_keys")
        _check_key_list(
            obj["password_ticket_keys"], purpose="password-ticket", with_status=False, field="password_ticket_keys"
        )
        if "control_ca" in obj:
            ca = obj["control_ca"]
            if not isinstance(ca, str) or not re.fullmatch(r"[A-Za-z0-9_-]{16,4096}", ca):
                raise TrustError("invalid_bundle", "control_ca must be unpadded base64url", field="control_ca")
        if "dns_rules" in obj:
            rules = obj["dns_rules"]
            if not isinstance(rules, list) or not 1 <= len(rules) <= 32:
                raise TrustError("invalid_bundle", "dns_rules must contain 1..32 entries", field="dns_rules")
            for rule in rules:
                rule_obj = _require_object(rule, "invalid_bundle")
                _check_child_keys(rule_obj, {"name", "address"}, "dns_rule")
                if not isinstance(rule_obj["name"], str) or len(rule_obj["name"]) > 253:
                    raise TrustError("invalid_bundle", "dns rule name is malformed", field="dns_rules")
                try:
                    import ipaddress

                    ipaddress.ip_address(rule_obj["address"])
                except (ValueError, TypeError):
                    raise TrustError("invalid_bundle", "dns rule address is not an IP literal", field="dns_rules") from None
        if "metadata" in obj:
            meta = _require_object(obj["metadata"], "invalid_bundle")
            _check_keys(meta, set(), optional={"min_client_version", "features", "gates"})
            for name in ("features", "gates"):
                if name in meta:
                    if not isinstance(meta[name], dict) or not all(
                        isinstance(k, str) and isinstance(v, bool) for k, v in meta[name].items()
                    ):
                        raise TrustError("invalid_bundle", f"metadata.{name} must be a boolean map", field=f"metadata.{name}")
            if "min_client_version" in meta and not isinstance(meta["min_client_version"], str):
                raise TrustError("invalid_bundle", "metadata.min_client_version must be a string", field="metadata.min_client_version")
        bootstrap_id = obj["bootstrap_id"]
        if not isinstance(bootstrap_id, str) or not HEX32_RE.fullmatch(bootstrap_id):
            raise TrustError("invalid_bootstrap_id", "bootstrap_id must be 32 lowercase hex", field="bootstrap_id")
        issued = _parse_ts(obj["issued_at"], "issued_at")
        expires = _parse_ts(obj["expires"], "expires")
        if expires <= issued:
            raise TrustError("invalid_bundle", "expires must be after issued_at")
        if expires - issued > BUNDLE_MAX_LIFETIME_S:
            raise TrustError("lifetime_exceeded", "bundle lifetime exceeds 900 s")
        now_i = _now_epoch(now)
        if require_unexpired and expires <= now_i:
            raise TrustError("bundle_expired", "bootstrap bundle is expired")
        sig = _decode_b64url(obj["signature"], 64, "signature", reason="invalid_signature_encoding")
        # Verify against included active/retiring authority keys.
        candidates = [k for k in obj["authority_keys"] if k["status"] in signer_statuses]
        if not candidates:
            raise TrustError("no_eligible_signer", "bundle has no included active/retiring authority key")
        unsigned = {k: v for k, v in obj.items() if k != "signature"}
        message = _canonical_signing_input("", unsigned)
        signer_kid: str | None = None
        for key in candidates:
            pub = _decode_key_bytes(key)
            if ed25519_verify(pub, message, sig):
                signer_kid = key["kid"]
                break
        if signer_kid is None:
            raise TrustError("signature_invalid", "bundle signature does not verify under any included active/retiring key")
        fingerprint = bootstrap_fingerprint(obj)
        locator = build_bootstrap_locator(obj["portal_origin"], bootstrap_id, fingerprint)
        return {
            "valid": True,
            "signer_kid": signer_kid,
            "signer_status": next(k["status"] for k in obj["authority_keys"] if k["kid"] == signer_kid),
            "fingerprint": fingerprint,
            "fingerprint_display": fingerprint_display(fingerprint),
            "locator": locator,
            "bundle_bytes": size,
            "canonical_signed_bundle": canonical_bytes(obj).decode("utf-8"),
            "bundle": obj,
        }
    except TrustError as exc:
        out = {"valid": False, "reason": exc.reason}
        out.update(exc.fields)
        return out


__all__ = [
    "TrustError",
    "verify_inventory",
    "verify_host_policy",
    "verify_ticket_response",
    "verify_target_certificate",
    "verify_bootstrap_bundle",
    "inventory_content_digest",
    "bootstrap_fingerprint",
    "bootstrap_fingerprint_prefix_bytes",
    "TARGET_CERTIFICATE_PREFIX",
    "BOOTSTRAP_FINGERPRINT_PREFIX",
    "FORWARD_TRANSITIONS",
]
