"""Signed short-lived single-use recovery grants (15-guards.md section 4).

Signature input (04-security-trust-model.md section 3.3)::

    UTF8("OwnMesh guard recovery v1\\n") || RFC8785({
      version, platform, device, policy_sha256, subject, ip, port,
      issued_at, expires_at, nonce
    })

The offline Ed25519 recovery key has no signer-status or ``kid`` field in the grant
payload: the policy pins exactly one ``recovery_key`` and the grant must match the exact
installed policy fingerprint. The key identifier is derived from that pinned key
(``sha256(pubkey)[:16]`` hex) and is recorded in plans/audit. ``verify_grant`` additionally
accepts ``expected_kid`` and ``key_status`` so callers enforcing an expected signer or a
key lifecycle state reject mismatches and non-active (e.g. ``verify_only``) keys.
"""

from __future__ import annotations

import base64
import os
import re
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from . import GRANT_PREFIX
from .canonical import (
    CanonicalJsonError,
    DuplicateKeyError,
    canonical_bytes,
    key_id,
    loads_strict,
    sha256_hex,
)
from .config import ALLOWED_RESCUE_PORTS
from .errors import (
    GRANT_DEVICE_MISMATCH,
    GRANT_DIRECTION_NOT_ALLOWED,
    GRANT_DUPLICATE_KEY,
    GRANT_ENDPOINT_MISMATCH,
    GRANT_EXPIRED,
    GRANT_INVALID_FIELD,
    GRANT_INVALID_JSON,
    GRANT_IO_ERROR,
    GRANT_KEY_NOT_ACTIVE,
    GRANT_KID_MISMATCH,
    GRANT_MISSING_FIELD,
    GRANT_NONCE_INVALID,
    GRANT_NOT_YET_VALID,
    GRANT_OUTPUT_EXISTS,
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
    KEY_INVALID,
    SIGN_REQUEST_INVALID,
    GuardError,
)
from .models import GuardPolicy
from .timeutil import format_utc, now_utc, parse_utc_timestamp

MAX_VALIDITY_SECONDS = 300
_NONCE_RE = re.compile(r"^[0-9a-f]{32}$")
_SIG_RE = re.compile(r"^[A-Za-z0-9_-]+$")
GRANT_PAYLOAD_FIELDS = (
    "version",
    "platform",
    "device",
    "policy_sha256",
    "subject",
    "ip",
    "port",
    "issued_at",
    "expires_at",
    "nonce",
)
GRANT_FIELDS = frozenset(GRANT_PAYLOAD_FIELDS) | {"signature"}
ACTIVE_KEY_STATUS = "active"


def b64url_nopad_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def b64url_nopad_decode(value: object, *, code: str, what: str) -> bytes:
    """Strict unpadded canonical base64url decoding."""

    if not isinstance(value, str) or not value or not _SIG_RE.fullmatch(value) or len(value) % 4 == 1:
        raise GuardError(code, f"{what} is not canonical unpadded base64url")
    padded = value + "=" * (-len(value) % 4)
    try:
        raw = base64.b64decode(padded.encode("ascii"), altchars=b"-_", validate=True)
    except Exception as exc:
        raise GuardError(code, f"{what} is not valid base64url") from exc
    if b64url_nopad_encode(raw) != value:
        raise GuardError(code, f"{what} is not canonical unpadded base64url")
    return raw


def signing_message(payload_without_signature: dict[str, Any]) -> bytes:
    """Exact byte string covered by the Ed25519 recovery grant signature."""

    return GRANT_PREFIX + canonical_bytes(payload_without_signature)


def generate_recovery_key() -> Ed25519PrivateKey:
    """Generate a fresh offline recovery key with the OS CSPRNG."""

    return Ed25519PrivateKey.generate()


def private_key_to_pem(private_key: Ed25519PrivateKey) -> bytes:
    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )


def public_key_hex(private_key: Ed25519PrivateKey) -> str:
    raw = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )
    return raw.hex()


def load_private_key(path: str | Path) -> Ed25519PrivateKey:
    """Load an unencrypted PKCS#8 PEM Ed25519 private key for offline signing."""

    key_path = Path(path)
    try:
        pem = key_path.read_bytes()
    except OSError as exc:
        raise GuardError(KEY_INVALID, "cannot read recovery key file", hint=str(exc.strerror or "check path")) from exc
    try:
        key = serialization.load_pem_private_key(pem, password=None)
    except Exception as exc:
        raise GuardError(KEY_INVALID, "recovery key is not a valid unencrypted PKCS#8 PEM Ed25519 key") from exc
    if not isinstance(key, Ed25519PrivateKey):
        raise GuardError(KEY_INVALID, "recovery key must be an Ed25519 private key")
    return key


def write_private_key_pem(path: str | Path, private_key: Ed25519PrivateKey) -> None:
    """Atomically create a new 0600 private key file; never overwrites an existing file."""

    key_path = Path(path)
    key_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    pem = private_key_to_pem(private_key)
    try:
        fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError as exc:
        raise GuardError(KEY_EXISTS, "refusing to overwrite an existing recovery key file") from exc
    except OSError as exc:
        raise GuardError(KEY_INVALID, "cannot create recovery key file", hint=str(exc.strerror or "check directory")) from exc
    try:
        os.write(fd, pem)
        os.fsync(fd)
    finally:
        os.close(fd)
    try:
        os.chmod(key_path, 0o600)
    except OSError:  # pragma: no cover - Windows ACLs govern access; best effort only
        pass


@dataclass(frozen=True)
class VerifiedGrant:
    payload: dict[str, Any]
    signature: bytes
    signature_b64: str
    issued_at: datetime
    expires_at: datetime
    key_id: str
    grant_sha256: str

    @property
    def nonce(self) -> str:
        return str(self.payload["nonce"])

    @property
    def subject(self) -> int | str:
        return self.payload["subject"]

    @property
    def ip(self) -> str:
        return str(self.payload["ip"])

    @property
    def port(self) -> int:
        return int(self.payload["port"])

    @property
    def policy_sha256(self) -> str:
        return str(self.payload["policy_sha256"])

    @property
    def validity_seconds(self) -> int:
        return int((self.expires_at - self.issued_at).total_seconds())

    @property
    def endpoint(self) -> str:
        return f"[{self.ip}]:{self.port}" if ":" in self.ip else f"{self.ip}:{self.port}"

    def remaining_seconds(self, now: datetime) -> float:
        return (self.expires_at - now).total_seconds()

    def is_active(self, now: datetime) -> bool:
        return self.issued_at <= now < self.expires_at

    def public_record(self) -> dict[str, Any]:
        """Audit-safe summary (no signature bytes)."""

        return {
            "version": self.payload["version"],
            "platform": self.payload["platform"],
            "device": self.payload["device"],
            "policy_sha256": self.payload["policy_sha256"],
            "subject": self.payload["subject"],
            "ip": self.payload["ip"],
            "port": self.payload["port"],
            "issued_at": self.payload["issued_at"],
            "expires_at": self.payload["expires_at"],
            "nonce": self.payload["nonce"],
            "key_id": self.key_id,
            "grant_sha256": self.grant_sha256,
            "direction": "outbound",
        }


def _subject_equal(a: object, b: object) -> bool:
    if isinstance(a, bool) or isinstance(b, bool):
        return False
    return type(a) is type(b) and a == b


def parse_grant_text(text: str) -> Any:
    try:
        return loads_strict(text)
    except DuplicateKeyError as exc:
        raise GuardError(GRANT_DUPLICATE_KEY, f"duplicate field in grant: {exc.key!r}") from exc
    except CanonicalJsonError as exc:
        raise GuardError(GRANT_INVALID_JSON, f"grant is not valid strict JSON: {exc}") from exc


def load_grant(path: str | Path) -> Any:
    try:
        raw = Path(path).read_bytes()
    except OSError as exc:
        raise GuardError(GRANT_IO_ERROR, "cannot read grant file", hint=str(exc.strerror or "check path")) from exc
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise GuardError(GRANT_INVALID_JSON, "grant file is not valid UTF-8") from exc
    return parse_grant_text(text)


def verify_grant(
    grant: Any,
    policy: GuardPolicy,
    *,
    now: datetime | None = None,
    expected_kid: str | None = None,
    key_status: str = ACTIVE_KEY_STATUS,
) -> VerifiedGrant:
    """Verify a recovery grant against the installed policy at time *now*.

    Checks, in order: strict field set/types, validity ceiling (syntactic), Ed25519
    signature under the pinned ``recovery_key``, key status/kid, platform/device/policy
    fingerprint, subject/endpoint/port binding, and finally the closed time window
    ``issued_at <= now < expires_at``.
    """

    if now is None:
        now = now_utc()
    if now.tzinfo is None:
        raise GuardError(GRANT_TIME_INVALID, "verification time must be timezone-aware")
    now = now.astimezone(UTC)

    if not isinstance(grant, dict):
        raise GuardError(GRANT_INVALID_FIELD, "grant must be a JSON object")
    for key in grant:
        if key not in GRANT_FIELDS:
            if key in ("direction", "protocol"):
                raise GuardError(
                    GRANT_DIRECTION_NOT_ALLOWED,
                    f"grant field {key!r} is not part of the signed schema; direction is fixed to outbound and protocol is not grantable",
                )
            raise GuardError(GRANT_UNKNOWN_FIELD, f"unknown grant field: {key!r}")
    missing = [field for field in (*GRANT_PAYLOAD_FIELDS, "signature") if field not in grant]
    if missing:
        raise GuardError(GRANT_MISSING_FIELD, f"grant is missing field(s): {', '.join(missing)}")

    version = grant["version"]
    if isinstance(version, bool) or version != 1 or not isinstance(version, int):
        raise GuardError(GRANT_WRONG_VERSION, "grant.version must be the integer 1")

    nonce = grant["nonce"]
    if not isinstance(nonce, str) or not _NONCE_RE.fullmatch(nonce):
        raise GuardError(GRANT_NONCE_INVALID, "grant.nonce must be exactly 32 lowercase hex characters")
    if not isinstance(grant["ip"], str) or not isinstance(grant["port"], int) or isinstance(grant["port"], bool):
        raise GuardError(GRANT_INVALID_FIELD, "grant.ip must be a string and grant.port an integer")

    issued_at = parse_utc_timestamp(grant["issued_at"], field="grant.issued_at")
    expires_at = parse_utc_timestamp(grant["expires_at"], field="grant.expires_at")
    validity = (expires_at - issued_at).total_seconds()
    if validity <= 0:
        raise GuardError(GRANT_TIME_INVALID, "grant.expires_at must be after grant.issued_at")
    if validity > MAX_VALIDITY_SECONDS:
        raise GuardError(
            GRANT_VALIDITY_TOO_LONG,
            f"grant validity {int(validity)}s exceeds the {MAX_VALIDITY_SECONDS}s maximum",
        )

    payload = {field: grant[field] for field in GRANT_PAYLOAD_FIELDS}
    signature_raw = b64url_nopad_decode(grant["signature"], code=GRANT_SIGNATURE_MALFORMED, what="grant.signature")
    if len(signature_raw) != 64:
        raise GuardError(GRANT_SIGNATURE_MALFORMED, "Ed25519 signature must be exactly 64 bytes")

    public_key = Ed25519PublicKey.from_public_bytes(policy.recovery_key)
    try:
        public_key.verify(signature_raw, signing_message(payload))
    except InvalidSignature as exc:
        raise GuardError(GRANT_SIGNATURE_INVALID, "recovery grant signature does not verify under the pinned recovery_key") from exc
    except Exception as exc:  # pragma: no cover - malformed canonical payload covered above
        raise GuardError(GRANT_SIGNATURE_INVALID, "recovery grant signature verification failed") from exc

    if key_status != ACTIVE_KEY_STATUS:
        raise GuardError(
            GRANT_KEY_NOT_ACTIVE,
            f"recovery key status {key_status!r} is not active; only active keys may authorize grants",
            details={"key_status": key_status, "key_id": policy.key_id},
        )
    if expected_kid is not None and expected_kid != policy.key_id:
        raise GuardError(
            GRANT_KID_MISMATCH,
            "expected recovery key id does not match the key pinned in the installed policy",
            details={"expected_kid": expected_kid, "pinned_kid": policy.key_id},
        )

    if payload["platform"] != policy.platform:
        raise GuardError(GRANT_PLATFORM_MISMATCH, "grant.platform does not match the installed policy")
    if payload["device"] != policy.device:
        raise GuardError(GRANT_DEVICE_MISMATCH, "grant.device does not match the installed policy")
    if payload["policy_sha256"] != policy.fingerprint:
        raise GuardError(GRANT_POLICY_MISMATCH, "grant.policy_sha256 does not match the installed policy fingerprint")
    if not _subject_equal(payload["subject"], policy.rescue.subject):
        raise GuardError(GRANT_SUBJECT_MISMATCH, "grant.subject does not match the configured rescue subject")
    if payload["ip"] != policy.rescue.ip:
        raise GuardError(GRANT_ENDPOINT_MISMATCH, "grant.ip does not match the configured rescue endpoint")
    if payload["port"] not in ALLOWED_RESCUE_PORTS:
        raise GuardError(GRANT_PORT_NOT_ALLOWED, "grant.port is outside {22, 443, 63333}")
    if payload["port"] != policy.rescue.port:
        raise GuardError(GRANT_ENDPOINT_MISMATCH, "grant.port does not match the configured rescue endpoint")

    if now < issued_at:
        raise GuardError(GRANT_NOT_YET_VALID, "recovery grant is not valid yet")
    if now >= expires_at:
        raise GuardError(GRANT_EXPIRED, "recovery grant has expired")

    return VerifiedGrant(
        payload=payload,
        signature=signature_raw,
        signature_b64=str(grant["signature"]),
        issued_at=issued_at,
        expires_at=expires_at,
        key_id=policy.key_id,
        grant_sha256=sha256_hex(canonical_bytes(payload)),
    )


def build_grant_payload(
    policy: GuardPolicy,
    *,
    subject: int | str,
    ip: str,
    port: int,
    seconds: int,
    issued_at: datetime | None = None,
    nonce: str | None = None,
) -> dict[str, Any]:
    """Validate sign-request arguments against the policy and build the payload."""

    if isinstance(seconds, bool) or not isinstance(seconds, int) or seconds < 1 or seconds > MAX_VALIDITY_SECONDS:
        raise GuardError(SIGN_REQUEST_INVALID, f"--seconds must be an integer between 1 and {MAX_VALIDITY_SECONDS}")
    if not _subject_equal(subject, policy.rescue.subject):
        raise GuardError(SIGN_REQUEST_INVALID, "grant subject must equal the policy rescue.subject")
    if ip != policy.rescue.ip:
        raise GuardError(SIGN_REQUEST_INVALID, "grant ip must equal the policy rescue.ip")
    if isinstance(port, bool) or not isinstance(port, int) or port not in ALLOWED_RESCUE_PORTS:
        raise GuardError(SIGN_REQUEST_INVALID, "grant port must be one of 22, 443, 63333")
    if port != policy.rescue.port:
        raise GuardError(SIGN_REQUEST_INVALID, "grant port must equal the policy rescue.port")
    if issued_at is None:
        # Signed timestamps stay strict YYYY-MM-DDTHH:MM:SSZ; only the signing
        # default is floored to whole seconds, while runtime expiry checks keep
        # full microsecond precision.
        issued_at = now_utc().replace(microsecond=0)
    if issued_at.tzinfo is None:
        raise GuardError(SIGN_REQUEST_INVALID, "issued_at must be timezone-aware")
    issued_at = issued_at.astimezone(UTC)
    if issued_at.microsecond != 0:
        raise GuardError(SIGN_REQUEST_INVALID, "issued_at must have whole-second precision")
    if nonce is None:
        nonce = secrets.token_hex(16)
    if not isinstance(nonce, str) or not _NONCE_RE.fullmatch(nonce):
        raise GuardError(SIGN_REQUEST_INVALID, "nonce must be exactly 32 lowercase hex characters")
    expires_at = issued_at + timedelta(seconds=seconds)
    return {
        "version": 1,
        "platform": policy.platform,
        "device": policy.device,
        "policy_sha256": policy.fingerprint,
        "subject": policy.rescue.subject,
        "ip": policy.rescue.ip,
        "port": policy.rescue.port,
        "issued_at": format_utc(issued_at),
        "expires_at": format_utc(expires_at),
        "nonce": nonce,
    }


def sign_grant_payload(private_key: Ed25519PrivateKey, payload: dict[str, Any]) -> str:
    if set(payload) != set(GRANT_PAYLOAD_FIELDS):  # pragma: no cover - defensive
        raise GuardError(SIGN_REQUEST_INVALID, "grant payload fields are not canonical")
    signature = private_key.sign(signing_message(payload))
    return b64url_nopad_encode(signature)


def create_signed_grant(
    private_key: Ed25519PrivateKey,
    policy: GuardPolicy,
    *,
    subject: int | str,
    ip: str,
    port: int,
    seconds: int,
    issued_at: datetime | None = None,
    nonce: str | None = None,
    expected_kid: str | None = None,
) -> dict[str, Any]:
    if public_key_hex(private_key) != policy.recovery_key.hex():
        raise GuardError(
            GRANT_SIGNING_KEY_MISMATCH,
            "signing key does not match the recovery_key pinned in the policy",
            hint="refusing to sign with the wrong offline key",
        )
    signing_kid = key_id(bytes.fromhex(public_key_hex(private_key)))
    if expected_kid is not None and expected_kid != signing_kid:
        raise GuardError(GRANT_KID_MISMATCH, "--key-id does not match the signing key id")
    payload = build_grant_payload(
        policy, subject=subject, ip=ip, port=port, seconds=seconds, issued_at=issued_at, nonce=nonce
    )
    grant = dict(payload)
    grant["signature"] = sign_grant_payload(private_key, payload)
    return grant


def write_grant_file(path: str | Path, grant: dict[str, Any], *, force: bool = False) -> Path:
    """Write the grant JSON atomically with 0600 permissions; refuse overwrite by default."""

    import json

    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(grant, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    data = text.encode("utf-8")
    if not force:
        try:
            fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError as exc:
            raise GuardError(GRANT_OUTPUT_EXISTS, "refusing to overwrite an existing grant file") from exc
        except OSError as exc:
            raise GuardError(GRANT_IO_ERROR, "cannot create grant file", hint=str(exc.strerror or "check path")) from exc
        try:
            os.write(fd, data)
            os.fsync(fd)
        finally:
            os.close(fd)
        try:
            os.chmod(target, 0o600)
        except OSError:  # pragma: no cover
            pass
        return target
    tmp = target.with_name(f".{target.name}.tmp-{os.getpid()}-{secrets.token_hex(4)}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)
    try:
        os.replace(tmp, target)
    except OSError:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise
    return target
