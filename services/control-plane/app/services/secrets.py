"""Immutable root secrets and the writable auth-secrets store.

Immutable roots live under ``secrets.dir`` (master.key, ops.token,
egress.service_token, egress.metrics_token, signing/*.key). The only writable
secret files are ``admin.verifier`` and ``admin.totp`` under
``secrets.state_dir`` (the auth-secrets volume).
"""

from __future__ import annotations

import hashlib
import os
import re
import stat
from pathlib import Path

from app.domain.crypto import b64url_encode, random_token
from app.domain.password import atomic_write_secret

SIGNING_FILE_PREFIX = {
    "target_certificate": "target-authority",
    "host_policy": "host-policy",
    "password_ticket": "password-ticket",
    "audit_archive": "audit-archive",
    "backup": "backup",
}

TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{43}$")


class SecretsError(RuntimeError):
    """A required secret file is missing or malformed."""


class SecretStore:
    def __init__(self, settings) -> None:
        self.dir = Path(settings.secrets.dir)
        self.state_dir = Path(settings.secrets.state_dir)
        self.signing_dir = self.dir / "signing"

    # -- paths ---------------------------------------------------------------
    @property
    def master_key_path(self) -> Path:
        return self.dir / "master.key"

    @property
    def ops_token_path(self) -> Path:
        return self.dir / "ops.token"

    @property
    def egress_service_token_path(self) -> Path:
        return self.dir / "egress.service_token"

    @property
    def egress_metrics_token_path(self) -> Path:
        return self.dir / "egress.metrics_token"

    @property
    def verifier_path(self) -> Path:
        return self.state_dir / "admin.verifier"

    @property
    def totp_path(self) -> Path:
        return self.state_dir / "admin.totp"

    def signing_key_path(self, purpose: str, kid: str) -> Path:
        prefix = SIGNING_FILE_PREFIX[purpose]
        # meshctl includes the purpose in its kid. Legacy CLI ids use a short code.
        if re.fullmatch(re.escape(prefix) + r"-[a-f0-9]{12}", kid):
            return self.signing_dir / f"{kid}.key"
        return self.signing_dir / f"{prefix}-{kid}.key"

    # -- generic helpers -------------------------------------------------------
    def ensure_dirs(self) -> None:
        self.dir.mkdir(parents=True, exist_ok=True)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.signing_dir.mkdir(parents=True, exist_ok=True)

    @staticmethod
    def _read(path: Path) -> str:
        return path.read_text(encoding="utf-8").strip()

    @staticmethod
    def file_sha256(path: Path) -> str | None:
        try:
            data = path.read_bytes()
        except FileNotFoundError:
            return None
        return hashlib.sha256(data).hexdigest()

    # -- master key / tokens ---------------------------------------------------
    def has_master_key(self) -> bool:
        return self.master_key_path.exists()

    def read_headscale_api_key(self) -> str:
        path = self.dir / "headscale.api_key"
        try:
            fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
            with os.fdopen(fd, "rb") as f:
                info = os.fstat(f.fileno())
                if path.is_symlink() or not stat.S_ISREG(info.st_mode):
                    raise ValueError
                if os.name == "posix" and (stat.S_IMODE(info.st_mode) != 0o400 or info.st_uid != os.geteuid()):
                    raise ValueError
                value = f.read(1025)
                if not re.fullmatch(rb"[!-~]{16,1000}(?:\r?\n)?", value):
                    raise ValueError
                return value.rstrip(b"\r\n").decode("ascii")
        except (OSError, ValueError):
            raise SecretsError("headscale.api_key must be a readable, owned 0400 file with one API key") from None

    def write_master_key(self, raw: bytes) -> None:
        if len(raw) != 32:
            raise SecretsError("master.key must be 32 bytes")
        self.ensure_dirs()
        atomic_write_secret(self.master_key_path, b64url_encode(raw), mode=0o400)

    def read_master_key(self) -> bytes:
        try:
            text = self._read(self.master_key_path)
        except FileNotFoundError as exc:
            raise SecretsError(f"master.key is missing at {self.master_key_path}") from exc
        if len(text) != 43:
            raise SecretsError("master.key must contain 43 base64url characters")
        try:
            from app.domain.crypto import b64url_decode

            raw = b64url_decode(text, expected_len=32, label="master.key")
        except Exception as exc:  # noqa: BLE001
            raise SecretsError(f"master.key is malformed: {exc}") from exc
        return raw

    def write_token(self, name: str, token: str | None = None) -> str:
        value = token or random_token(32)
        if not TOKEN_RE.fullmatch(value):
            raise SecretsError(f"{name}: token must be 43 base64url characters")
        self.ensure_dirs()
        atomic_write_secret(self.dir / name, value, mode=0o400)
        return value

    def _read_token(self, path: Path, name: str) -> str | None:
        try:
            value = self._read(path)
        except FileNotFoundError:
            return None
        if not TOKEN_RE.fullmatch(value):
            raise SecretsError(f"{name} is malformed")
        return value

    def read_ops_token(self) -> str | None:
        return self._read_token(self.ops_token_path, "ops.token")

    def read_egress_service_token(self) -> str | None:
        return self._read_token(self.egress_service_token_path, "egress.service_token")

    def read_egress_metrics_token(self) -> str | None:
        return self._read_token(self.egress_metrics_token_path, "egress.metrics_token")

    # -- signing keys ------------------------------------------------------------
    def read_signing_seed(self, purpose: str, kid: str) -> bytes | None:
        path = self.signing_key_path(purpose, kid)
        try:
            if path.name == f"{kid}.key":
                if path.is_symlink():
                    raise SecretsError("signing key must not be a symlink")
                seed = path.read_bytes()
                if len(seed) != 32:
                    raise SecretsError("expected a raw 32-byte signing seed")
                return seed
            text = self._read(path)
        except FileNotFoundError:
            return None
        from app.domain.crypto import EncodingError, b64url_decode

        try:
            return b64url_decode(text, expected_len=32, label=f"{purpose}-{kid}.key")
        except EncodingError as exc:
            raise SecretsError(f"signing key file {path.name} is malformed: {exc}") from exc

    def write_signing_seed(self, purpose: str, kid: str, seed: bytes) -> Path:
        if len(seed) != 32:
            raise SecretsError("Ed25519 seed must be 32 bytes")
        self.ensure_dirs()
        path = self.signing_key_path(purpose, kid)
        atomic_write_secret(path, b64url_encode(seed), mode=0o400)
        return path

    def delete_signing_key(self, purpose: str, kid: str) -> None:
        try:
            self.signing_key_path(purpose, kid).unlink()
        except FileNotFoundError:
            pass

    # -- mutable verifier / TOTP ---------------------------------------------------
    def read_verifier(self) -> str | None:
        try:
            return self._read(self.verifier_path)
        except FileNotFoundError:
            return None

    def write_verifier(self, content: str) -> None:
        self.state_dir.mkdir(parents=True, exist_ok=True)
        atomic_write_secret(self.verifier_path, content + "\n", mode=0o400)

    def read_totp_text(self) -> str | None:
        try:
            return self._read(self.totp_path)
        except FileNotFoundError:
            return None

    def write_totp(self, seed_b32: str) -> None:
        self.state_dir.mkdir(parents=True, exist_ok=True)
        atomic_write_secret(self.totp_path, seed_b32 + "\n", mode=0o400)

    def state_dir_writable(self) -> bool:
        """Probe writability of the auth-secrets volume (create + unlink temp)."""

        try:
            self.state_dir.mkdir(parents=True, exist_ok=True)
            probe = self.state_dir / f".write-probe-{os.getpid()}"
            fd = os.open(probe, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            os.close(fd)
            probe.unlink(missing_ok=True)
            return True
        except OSError:
            return False
