"""Admin verifier hashing: Argon2id PHC plus legacy scrypt first-login upgrade."""

from __future__ import annotations

import hashlib
import hmac
import os
import re
from pathlib import Path

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from argon2.low_level import Type

# OWASP-recommended Argon2id parameters (memory 64 MiB, t=3, p=4).
ARGON2_TIME_COST = 3
ARGON2_MEMORY_COST = 65536
ARGON2_PARALLELISM = 4
ARGON2_HASH_LEN = 32
ARGON2_SALT_LEN = 16

_hasher = PasswordHasher(
    time_cost=ARGON2_TIME_COST,
    memory_cost=ARGON2_MEMORY_COST,
    parallelism=ARGON2_PARALLELISM,
    hash_len=ARGON2_HASH_LEN,
    salt_len=ARGON2_SALT_LEN,
    type=Type.ID,
)

LEGACY_SCRYPT_RE = re.compile(r"^[0-9a-f]{32}:[0-9a-f]{64}$")
# Legacy scrypt(N=16384, r=8, p=1, dklen=32).
LEGACY_N = 16384
LEGACY_R = 8
LEGACY_P = 1
LEGACY_DKLEN = 32


class VerifierFormatError(ValueError):
    """Verifier content is neither Argon2id PHC nor legacy scrypt."""


class LegacyScryptVerifier:
    """Marker returned when a legacy scrypt verifier matched and must be upgraded."""

    def __init__(self, upgraded_hash: str) -> None:
        self.upgraded_hash = upgraded_hash


def parse_verifier(text: str) -> str:
    """Validate verifier text, returning the stripped content."""

    content = text.strip()
    if content.startswith("$argon2id$"):
        # Verify PHC parseability through argon2-cffi.
        try:
            from argon2 import extract_parameters

            extract_parameters(content)
        except Exception as exc:  # noqa: BLE001 - argon2-cffi raises several types
            raise VerifierFormatError(f"unparsable Argon2id verifier: {exc}") from exc
        if _hasher.check_needs_rehash(content) is None:  # pragma: no cover - defensive
            raise VerifierFormatError("unparsable Argon2id verifier")
        return content
    if LEGACY_SCRYPT_RE.fullmatch(content):
        return content
    raise VerifierFormatError("admin.verifier must be Argon2id PHC or legacy lowercase-hex scrypt salt:hash")


def is_legacy_verifier(content: str) -> bool:
    return bool(LEGACY_SCRYPT_RE.fullmatch(content))


def needs_rehash(content: str) -> bool:
    if is_legacy_verifier(content):
        return True
    return bool(_hasher.check_needs_rehash(content))


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(content: str, password: str) -> tuple[bool, str | None]:
    """Return (ok, rehashed). ``rehashed`` is a fresh Argon2id hash when the
    stored verifier was legacy scrypt or used weaker parameters."""

    if is_legacy_verifier(content):
        salt_hex, hash_hex = content.split(":")
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(hash_hex)
        derived = hashlib.scrypt(
            password.encode("utf-8"), salt=salt, n=LEGACY_N, r=LEGACY_R, p=LEGACY_P, dklen=LEGACY_DKLEN
        )
        if hmac.compare_digest(derived, expected):
            return True, hash_password(password)
        return False, None
    try:
        _hasher.verify(content, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False, None
    return True, (hash_password(password) if _hasher.check_needs_rehash(content) else None)


def legacy_scrypt_hash(password: str, salt: bytes | None = None) -> str:
    """Test/migration helper producing the legacy `salt_hex:hash_hex` format."""

    salt = os.urandom(16) if salt is None else salt
    if len(salt) != 16:
        raise ValueError("legacy scrypt salt must be 16 bytes")
    derived = hashlib.scrypt(
        password.encode("utf-8"), salt=salt, n=LEGACY_N, r=LEGACY_R, p=LEGACY_P, dklen=LEGACY_DKLEN
    )
    return f"{salt.hex()}:{derived.hex()}"


def atomic_write_secret(path: Path, content: str, *, mode: int = 0o400) -> None:
    """Write a secret file via temp + fsync + atomic rename + directory fsync."""

    path = Path(path)
    directory = path.parent
    directory.mkdir(parents=True, exist_ok=True)
    tmp = directory / f".{path.name}.tmp-{os.getpid()}-{os.urandom(4).hex()}"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY
    fd = os.open(tmp, flags, 0o600)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(content.encode("utf-8"))
            fh.flush()
            os.fsync(fh.fileno())
        if os.name == "nt":
            # Windows: os.replace onto a read-only destination fails; clear the
            # read-only attribute first (content is unchanged) and re-apply the
            # final mode after the atomic replace.
            try:
                os.replace(tmp, path)
            except PermissionError:
                if not path.exists():
                    raise
                os.chmod(path, 0o600)
                os.replace(tmp, path)
            try:
                os.chmod(path, mode)
            except OSError:
                pass
        else:
            os.chmod(tmp, mode)
            os.replace(tmp, path)
            try:
                os.chmod(path, mode)
            except OSError:
                pass
        if hasattr(os, "O_DIRECTORY"):
            try:
                dfd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    os.fsync(dfd)
                finally:
                    os.close(dfd)
            except OSError:
                pass
    except BaseException:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise
