"""Cryptographic primitives and OwnMesh wire encodings."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import re
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from app.domain.canonical import canonical_bytes, canonical_json  # noqa: F401 - re-exported for callers

KID_RE = re.compile(r"^[a-z0-9_-]{1,32}$")
HEX32_RE = re.compile(r"^[0-9a-f]{32}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
B64URL43_RE = re.compile(r"^[A-Za-z0-9_-]{43}$")
DEVICE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
DEVICE_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,31}$")
SSH_FINGERPRINT_RE = re.compile(r"^SHA256:[A-Za-z0-9+/]{43}=$")

INVENTORY_PREFIX = "OwnMesh inventory v1\n"
TARGET_CERTIFICATE_PREFIX = "OwnMesh target-certificate v1\n"
HOST_POLICY_PREFIX = "OwnMesh host policy v1\n"
DESKTOP_PASSWORD_PREFIX = "OwnMesh desktop password v1\n"
PASSWORD_TICKET_PREFIX = DESKTOP_PASSWORD_PREFIX
BOOTSTRAP_FINGERPRINT_PREFIX = "OwnMesh bootstrap v1\n"
BOOTSTRAP_STORE_LABEL = "OwnMesh bootstrap-store v1"
BOOTSTRAP_STORE_AAD_LABEL = "OwnMesh bootstrap-store v1\n"
PAIRING_PREFIX = "OwnMesh v1\n"
HKDF_SALT_LABEL = b"OwnMesh hkdf v1"

AUTHORITY_PURPOSES = "target-authority"
HOST_POLICY_PURPOSE = "host-policy"
PASSWORD_TICKET_PURPOSE = "password-ticket"
AUTHORITY_STATUSES = ("active", "next", "retiring", "verify_only", "retired")


class EncodingError(ValueError):
    """Malformed wire encoding."""


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(value: str, *, expected_len: int | None = None, label: str = "value") -> bytes:
    """Strict unpadded canonical base64url decode (no padding, no non-canonical trailing bits)."""

    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]*", value):
        raise EncodingError(f"{label}: invalid base64url")
    if expected_len is not None:
        expected_chars = (expected_len * 4 + 2) // 3
        if len(value) != expected_chars:
            raise EncodingError(f"{label}: expected {expected_chars} base64url characters")
    try:
        raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except (binascii.Error, ValueError) as exc:
        raise EncodingError(f"{label}: invalid base64url") from exc
    if b64url_encode(raw) != value:
        raise EncodingError(f"{label}: non-canonical base64url")
    if expected_len is not None and len(raw) != expected_len:
        raise EncodingError(f"{label}: expected {expected_len} bytes")
    return raw


def decode_hex(value: str, length: int, *, label: str = "value") -> bytes:
    if not isinstance(value, str) or len(value) != length or not re.fullmatch(rf"[0-9a-f]{{{length}}}", value):
        raise EncodingError(f"{label}: expected {length} lowercase hex characters")
    return bytes.fromhex(value)


def utc_now() -> datetime:
    return datetime.now(UTC).replace(microsecond=0)


def iso_utc(ts: int | float | datetime) -> str:
    if isinstance(ts, datetime):
        dt = ts.astimezone(UTC)
    else:
        dt = datetime.fromtimestamp(int(ts), UTC)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso_utc(value: str) -> datetime:
    if not isinstance(value, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", value):
        raise EncodingError("timestamp must be canonical UTC YYYY-MM-DDTHH:MM:SSZ")
    try:
        dt = datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
    except ValueError as exc:
        raise EncodingError("invalid UTC timestamp") from exc
    if iso_utc(dt) != value:
        raise EncodingError("non-canonical UTC timestamp")
    return dt


def iso_ts_to_epoch(value: str) -> int:
    return int(parse_iso_utc(value).timestamp())


# ---------------------------------------------------------------------------
# Ed25519
# ---------------------------------------------------------------------------


def ed25519_private_from_seed(seed: bytes) -> Ed25519PrivateKey:
    if len(seed) != 32:
        raise EncodingError("Ed25519 seed must be 32 bytes")
    return Ed25519PrivateKey.from_private_bytes(seed)


def ed25519_public_raw(key: Ed25519PrivateKey | Ed25519PublicKey) -> bytes:
    pub = key.public_key() if isinstance(key, Ed25519PrivateKey) else key
    return pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def ed25519_public_from_raw(raw: bytes) -> Ed25519PublicKey:
    if len(raw) != 32:
        raise EncodingError("Ed25519 public key must be 32 bytes")
    return Ed25519PublicKey.from_public_bytes(raw)


def ed25519_sign(private_key: Ed25519PrivateKey, message: bytes) -> bytes:
    return private_key.sign(message)


def ed25519_verify(public_key: Ed25519PublicKey | bytes, message: bytes, signature: bytes) -> bool:
    try:
        pub = ed25519_public_from_raw(public_key) if isinstance(public_key, bytes) else public_key
        if len(signature) != 64:
            return False
        pub.verify(signature, message)
        return True
    except (InvalidSignature, ValueError, EncodingError):
        return False


def generate_ed25519_keypair() -> tuple[bytes, bytes]:
    priv = Ed25519PrivateKey.generate()
    seed = priv.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    return seed, ed25519_public_raw(priv)


def signing_input(prefix: str, payload: Any) -> bytes:
    return prefix.encode("ascii") + canonical_bytes(payload)


def sign_payload(prefix: str, payload: Any, private_key: Ed25519PrivateKey) -> bytes:
    return ed25519_sign(private_key, signing_input(prefix, payload))


def verify_payload(
    prefix: str,
    payload: Any,
    signature: bytes,
    public_key: Ed25519PublicKey | bytes,
) -> bool:
    return ed25519_verify(public_key, signing_input(prefix, payload), signature)


@dataclass(frozen=True)
class Signer:
    kid: str
    private_key: Ed25519PrivateKey

    @property
    def public_key(self) -> bytes:
        return ed25519_public_raw(self.private_key)


def sign_envelope(prefix: str, payload: dict[str, Any], signers: list[Signer]) -> dict[str, Any]:
    """Create ``{payload, signatures:[{kid,signature}]}`` with Ed25519 witnesses."""

    if not signers:
        raise EncodingError("at least one signer is required")
    kids = [s.kid for s in signers]
    if len(set(kids)) != len(kids):
        raise EncodingError("duplicate signer kid")
    signatures: list[dict[str, str]] = []
    for signer in signers:
        if not KID_RE.fullmatch(signer.kid):
            raise EncodingError(f"invalid kid: {signer.kid!r}")
        sig = sign_payload(prefix, payload, signer.private_key)
        signatures.append({"kid": signer.kid, "signature": b64url_encode(sig)})
    return {"payload": payload, "signatures": signatures}


def content_digest(payload: dict[str, Any]) -> str:
    """SHA-256(RFC8785(payload minus {sequence, issued_at, expires})), lowercase hex."""

    reduced = {k: v for k, v in payload.items() if k not in ("sequence", "issued_at", "expires")}
    return hashlib.sha256(canonical_bytes(reduced)).hexdigest()


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_bytes(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


# ---------------------------------------------------------------------------
# HKDF / derived secrets
# ---------------------------------------------------------------------------


def _hkdf(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(ikm)


def hkdf_salt() -> bytes:
    return hashlib.sha256(HKDF_SALT_LABEL).digest()


def derive_csrf_key(master_key: bytes) -> bytes:
    return _hkdf(master_key, hkdf_salt(), b"csrf-v1", 32)


def compute_csrf(master_key: bytes, session_token: str) -> str:
    key = derive_csrf_key(master_key)
    mac = hmac.new(key, session_token.encode("ascii"), hashlib.sha256).digest()
    return b64url_encode(mac)


def derive_egress_credential(master_key: bytes, device_id: str, epoch: int) -> str:
    """04 §3.3 / 02 §5.4: base64url(HKDF-SHA256(master, salt=SHA256('OwnMesh hkdf v1'),
    info='egress-credential-v1' || 0x00 || device_id || 0x00 || u32be(epoch), L=32)).
    """

    info = b"egress-credential-v1\x00" + device_id.encode("utf-8") + b"\x00" + int(epoch).to_bytes(4, "big")
    return b64url_encode(_hkdf(master_key, hkdf_salt(), info, 32))


def random_token(nbytes: int = 32) -> str:
    return b64url_encode(secrets.token_bytes(nbytes))


def random_hex(nbytes: int) -> str:
    return secrets.token_hex(nbytes)


# ---------------------------------------------------------------------------
# Bootstrap store sealing (G3-01)
# ---------------------------------------------------------------------------


def bootstrap_store_key(master_key: bytes, instance_id: str, bootstrap_id: str) -> bytes:
    info = f"{instance_id}\n{bootstrap_id}".encode()
    return _hkdf(master_key, BOOTSTRAP_STORE_LABEL.encode("ascii"), info, 32)


def bootstrap_store_aad(
    instance_id: str,
    bootstrap_id: str,
    device_id: str,
    purpose: str,
    expires_at_iso: str,
    bundle_sha256_hex: str,
) -> bytes:
    return (
        BOOTSTRAP_STORE_AAD_LABEL
        + f"{instance_id}\n{bootstrap_id}\n{device_id}\n{purpose}\n{expires_at_iso}\n{bundle_sha256_hex}"
    ).encode("utf-8")


def seal_bootstrap_bytes(
    *,
    master_key: bytes,
    instance_id: str,
    bootstrap_id: str,
    device_id: str,
    purpose: str,
    expires_at_iso: str,
    plaintext: bytes,
    nonce: bytes | None = None,
) -> dict[str, Any]:
    if len(plaintext) > 8192:
        raise EncodingError("signed bootstrap bundle exceeds 8192 bytes")
    nonce = secrets.token_bytes(12) if nonce is None else nonce
    if len(nonce) != 12:
        raise EncodingError("bootstrap nonce must be 12 bytes")
    digest = hashlib.sha256(plaintext).digest()
    key = bootstrap_store_key(master_key, instance_id, bootstrap_id)
    aad = bootstrap_store_aad(instance_id, bootstrap_id, device_id, purpose, expires_at_iso, digest.hex())
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, aad)
    return {
        "bundle_ciphertext": ciphertext,
        "bundle_nonce": nonce,
        "bundle_aead": "aes-256-gcm",
        "bundle_sha256": digest,
        "bundle_bytes": len(plaintext),
    }


def open_bootstrap_bytes(
    *,
    master_key: bytes,
    instance_id: str,
    bootstrap_id: str,
    device_id: str,
    purpose: str,
    expires_at_iso: str,
    bundle_sha256: bytes,
    bundle_bytes: int,
    ciphertext: bytes,
    nonce: bytes,
) -> bytes:
    key = bootstrap_store_key(master_key, instance_id, bootstrap_id)
    aad = bootstrap_store_aad(instance_id, bootstrap_id, device_id, purpose, expires_at_iso, bundle_sha256.hex())
    plaintext = AESGCM(key).decrypt(nonce, ciphertext, aad)
    if hashlib.sha256(plaintext).digest() != bundle_sha256 or len(plaintext) != bundle_bytes:
        raise EncodingError("sealed bootstrap integrity check failed")
    return plaintext


def seal_membership_key(
    master_key: bytes,
    instance_id: str,
    bootstrap_id: str,
    membership_key: str,
) -> bytes:
    """AEAD-seal the one-time preauth key copy used for the bootstrap-authenticated join render."""

    key = _hkdf(
        master_key,
        BOOTSTRAP_STORE_LABEL.encode("ascii"),
        f"membership-key\n{instance_id}\n{bootstrap_id}".encode(),
        32,
    )
    nonce = secrets.token_bytes(12)
    aad = f"OwnMesh membership-key v1\n{instance_id}\n{bootstrap_id}".encode()
    return nonce + AESGCM(key).encrypt(nonce, membership_key.encode("utf-8"), aad)


def open_membership_key(
    master_key: bytes,
    instance_id: str,
    bootstrap_id: str,
    blob: bytes,
) -> str:
    if len(blob) < 12 + 16:
        raise EncodingError("sealed membership key is malformed")
    key = _hkdf(
        master_key,
        BOOTSTRAP_STORE_LABEL.encode("ascii"),
        f"membership-key\n{instance_id}\n{bootstrap_id}".encode(),
        32,
    )
    aad = f"OwnMesh membership-key v1\n{instance_id}\n{bootstrap_id}".encode()
    plaintext = AESGCM(key).decrypt(blob[:12], blob[12:], aad)
    return plaintext.decode("utf-8")


# ---------------------------------------------------------------------------
# Bootstrap bundle signature / fingerprint / locator
# ---------------------------------------------------------------------------


def bundle_signing_input(bundle: dict[str, Any]) -> bytes:
    unsigned = {k: v for k, v in bundle.items() if k != "signature"}
    return canonical_bytes(unsigned)


def sign_bootstrap_bundle(bundle_without_signature: dict[str, Any], private_key: Ed25519PrivateKey) -> dict[str, Any]:
    bundle = dict(bundle_without_signature)
    sig = ed25519_sign(private_key, bundle_signing_input(bundle))
    bundle["signature"] = b64url_encode(sig)
    return bundle


def verify_bundle_signature(bundle: dict[str, Any]) -> bool:
    """Verify the bundle's self-contained signature under an included active/retiring authority key."""

    try:
        sig = b64url_decode(bundle["signature"], expected_len=64, label="bundle.signature")
        keys = {k["kid"]: k for k in bundle["authority_keys"]}
        message = bundle_signing_input(bundle)
        for kid, key_obj in keys.items():
            if not KID_RE.fullmatch(kid) or key_obj.get("purpose") != AUTHORITY_PURPOSES:
                continue
            if key_obj.get("status") not in ("active", "retiring"):
                continue
            pub = b64url_decode(key_obj["public_key"], expected_len=32, label="public_key")
            if ed25519_verify(pub, message, sig):
                return True
        return False
    except (KeyError, TypeError, ValueError, EncodingError):
        return False


def bootstrap_fingerprint(signed_bundle: dict[str, Any]) -> str:
    """SHA-256(UTF8('OwnMesh bootstrap v1\\n') || canonical_json(complete signed bundle))."""

    return hashlib.sha256(bootstrap_fingerprint_prefix_bytes() + canonical_bytes(signed_bundle)).hexdigest()


def bootstrap_fingerprint_prefix_bytes() -> bytes:
    return BOOTSTRAP_FINGERPRINT_PREFIX.encode("ascii")


def fingerprint_display(fingerprint: str) -> str:
    """First 16 bytes as eight groups of four uppercase hex digits, hyphen-separated."""

    if not HEX64_RE.fullmatch(fingerprint):
        raise EncodingError("fingerprint must be 64 lowercase hex characters")
    h = fingerprint[:32].upper()
    return "-".join(h[i : i + 4] for i in range(0, 32, 4))


class LocatorError(ValueError):
    """Locator failed validation; ``reason`` is stable for tests."""

    def __init__(self, reason: str, detail: str = "") -> None:
        self.reason = reason
        super().__init__(f"{reason}: {detail}" if detail else reason)


@dataclass(frozen=True)
class BootstrapLocator:
    portal_origin: str
    bootstrap_id: str
    fingerprint: str
    raw: str


def _canonical_portal_origin_from_s(decoded: str) -> str:
    # Decode exactly once, ASCII only; canonical origin is https or loopback dev http.
    try:
        decoded.encode("ascii")
    except UnicodeEncodeError as exc:
        raise LocatorError("invalid_portal_origin", "non-ASCII origin") from exc
    if any(c in decoded for c in "/?#@"):
        # A path is allowed only in the scheme's "//" portion; splitting handles it.
        pass
    try:
        origin, host = _validate_bootstrap_origin(decoded)
    except ValueError as exc:
        msg = str(exc)
        if msg == "non_https_origin":
            raise LocatorError("non_https_origin", decoded) from None
        raise LocatorError("invalid_portal_origin", decoded) from None
    return origin


def _validate_bootstrap_origin(value: str) -> tuple[str, str]:
    from urllib.parse import urlsplit

    if not value or value != value.strip() or "?" in value or "#" in value or "@" in value:
        raise ValueError("invalid_portal_origin")
    parts = urlsplit(value)
    if parts.scheme not in ("https", "http"):
        raise ValueError("invalid_portal_origin")
    if parts.path not in ("",) or parts.query or parts.fragment or parts.username or parts.password:
        raise ValueError("invalid_portal_origin")
    host = parts.hostname
    if not host or host != parts.hostname:
        raise ValueError("invalid_portal_origin")
    if parts.scheme == "http" and host not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError("non_https_origin")
    if parts.scheme == "https" and not _HOST_RE_LOCAL.fullmatch(host):
        raise ValueError("invalid_portal_origin")
    try:
        port = parts.port
    except ValueError as exc:
        raise ValueError("invalid_portal_origin") from exc
    if port is not None and port == (443 if parts.scheme == "https" else 80):
        raise ValueError("invalid_portal_origin")
    host_out = f"[{host}]" if ":" in host else host
    netloc = f"{host_out}:{port}" if port is not None else host_out
    canonical = f"{parts.scheme}://{netloc}"
    if parts.netloc.lower() != netloc or canonical != value:
        raise ValueError("invalid_portal_origin")
    return canonical, host


_HOST_RE_LOCAL = re.compile(r"^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*$")
_UNRESERVED = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")


def parse_bootstrap_locator(raw: str) -> BootstrapLocator:
    """Parse ``ownmesh://join/v1?s=...&b=...&f=...`` strictly (bootstrap.json locators)."""

    if not isinstance(raw, str):
        raise LocatorError("unexpected_character", "not a string")
    try:
        raw.encode("ascii")
    except UnicodeEncodeError as exc:
        raise LocatorError("non_ascii", "locator contains non-ASCII") from exc
    if len(raw.encode("ascii")) > 512:
        raise LocatorError("too_long", "locator exceeds 512 bytes")
    if any(c.isspace() for c in raw) or "#" in raw:
        raise LocatorError("unexpected_character", "whitespace or fragment")
    prefix = "ownmesh://join/v1?"
    if not raw.startswith(prefix):
        raise LocatorError("bad_prefix", "scheme/authority/path mismatch")
    query = raw[len(prefix) :]
    if "?" in query:
        raise LocatorError("unexpected_character", "extra ? in query")
    for c in query:
        if not (0x21 <= ord(c) <= 0x7E):
            raise LocatorError("unexpected_character", f"unexpected character {c!r}")
    # Parse fixed ordered parameters without form decoding.
    parts = query.split("&")
    if len(parts) != 3:
        raise LocatorError("wrong_param_order", "expected exactly s, b, f")
    names = [p.split("=", 1)[0] if "=" in p else "" for p in parts]
    if names != ["s", "b", "f"]:
        raise LocatorError("wrong_param_order", "parameters must be s, b, f in this order")
    s_raw, b_val, f_val = (p.split("=", 1)[1] for p in parts)
    if not s_raw or not b_val or not f_val:
        raise LocatorError("wrong_param_order", "empty parameter")

    # s: canonical RFC 3986 percent-encoding of canonical origin; uppercase hex only.
    out = bytearray()
    i = 0
    while i < len(s_raw):
        ch = s_raw[i]
        if ch == "%":
            if i + 2 >= len(s_raw) or not re.fullmatch(r"[0-9A-F]{2}", s_raw[i + 1 : i + 3]):
                raise LocatorError("bad_percent_encoding", "percent escape must be uppercase hex")
            out.append(int(s_raw[i + 1 : i + 3], 16))
            i += 3
            continue
        if ch in _UNRESERVED:
            out.append(ord(ch))
            i += 1
            continue
        # Raw reserved characters (for example '+', '/', ':') are not canonical percent-encoding.
        raise LocatorError("bad_percent_encoding", f"raw reserved character {ch!r} in s")
    try:
        decoded = out.decode("ascii")
    except UnicodeDecodeError as exc:
        raise LocatorError("invalid_portal_origin", "non-ASCII percent bytes") from exc
    if quote(decoded, safe="-._~") != s_raw:
        raise LocatorError("bad_percent_encoding", "s is not canonical percent-encoding")
    origin = _canonical_portal_origin_from_s(decoded)

    if not HEX32_RE.fullmatch(b_val):
        raise LocatorError("bad_bootstrap_id", "b must be 32 lowercase hex")
    if not HEX64_RE.fullmatch(f_val):
        raise LocatorError("bad_fingerprint", "f must be 64 lowercase hex")
    return BootstrapLocator(portal_origin=origin, bootstrap_id=b_val, fingerprint=f_val, raw=raw)


def build_bootstrap_locator(portal_origin: str, bootstrap_id: str, fingerprint: str) -> str:
    origin, _ = _validate_bootstrap_origin(portal_origin)
    if not HEX32_RE.fullmatch(bootstrap_id):
        raise EncodingError("bootstrap_id must be 32 lowercase hex")
    if not HEX64_RE.fullmatch(fingerprint):
        raise EncodingError("fingerprint must be 64 lowercase hex")
    locator = f"ownmesh://join/v1?s={quote(origin, safe='-._~')}&b={bootstrap_id}&f={fingerprint}"
    if len(locator.encode("ascii")) > 512:
        raise EncodingError("locator exceeds 512 bytes")
    return locator


def validate_bootstrap_locator(raw: str) -> dict[str, Any]:
    """Vector-friendly wrapper returning the contract's ``expect`` shape."""

    try:
        loc = parse_bootstrap_locator(raw)
    except LocatorError as exc:
        return {"valid": False, "error": exc.reason}
    out: dict[str, Any] = {
        "valid": True,
        "s": loc.portal_origin,
        "b": loc.bootstrap_id,
        "f": loc.fingerprint,
        "bytes": len(loc.raw.encode("ascii")),
    }
    if loc.portal_origin.startswith("http://"):
        out["development_only"] = True
    return out
