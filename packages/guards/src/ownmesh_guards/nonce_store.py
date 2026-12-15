"""Locked, atomic single-use nonce and active-recovery state file.

State file schema (JSON, integer-only canonical form)::

    {
      "version": 1,
      "consumed": {
        "<nonce>": {"consumed_at", "expires_at", "grant_sha256", "key_id",
                     "subject", "endpoint", "policy_sha256"}
      },
      "active_recovery": null | {"nonce", "grant_sha256", "key_id", "issued_at",
                                  "expires_at", "subject", "endpoint", "policy_sha256",
                                  "started_at"}
    }

Writes use a same-directory temporary file, fsync, atomic rename and (on POSIX) a
directory fsync while holding an exclusive cross-process lock. A corrupt or unreadable
state file fails closed and is never silently reset. No private key or signature bytes
are stored.
"""

from __future__ import annotations

import json
import os
import secrets
import sys
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from .canonical import CanonicalJsonError, loads_strict
from .errors import (
    NONCE_LOCK_TIMEOUT,
    NONCE_REPLAYED,
    NONCE_STORE_CORRUPT,
    NONCE_STORE_ERROR,
    RECOVERY_ALREADY_ACTIVE,
    RECOVERY_WINDOW_TOO_SHORT,
    GuardError,
)
from .filelock import exclusive_file_lock
from .timeutil import format_utc, parse_utc_timestamp

STATE_VERSION = 1
DEFAULT_RETENTION_SECONDS = 3600
OPERATION_LOCK_NAME = "guard-operation.lock"

_CONSUMED_FIELDS = {
    "consumed_at",
    "expires_at",
    "grant_sha256",
    "key_id",
    "subject",
    "endpoint",
    "policy_sha256",
}
_ACTIVE_FIELDS = {
    "nonce",
    "grant_sha256",
    "key_id",
    "issued_at",
    "expires_at",
    "subject",
    "endpoint",
    "policy_sha256",
    "started_at",
}
_TOP_FIELDS = {"version", "consumed", "active_recovery"}


def _utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        raise GuardError(NONCE_STORE_ERROR, "timestamps must be timezone-aware")
    return dt.astimezone(UTC)


def _fresh_state() -> dict[str, Any]:
    return {"version": STATE_VERSION, "consumed": {}, "active_recovery": None}


def _corrupt(message: str) -> GuardError:
    return GuardError(
        NONCE_STORE_CORRUPT,
        f"recovery state file is corrupt: {message}",
        hint="do not delete silently; inspect the admin-owned state file and recover manually",
    )


def _validate_state(state: Any) -> dict[str, Any]:
    if not isinstance(state, dict) or set(state) != _TOP_FIELDS:
        raise _corrupt("unexpected top-level structure")
    if state.get("version") != STATE_VERSION or isinstance(state.get("version"), bool):
        raise _corrupt("unsupported state version")
    consumed = state.get("consumed")
    if not isinstance(consumed, dict):
        raise _corrupt("consumed must be an object")
    for nonce, record in consumed.items():
        if not isinstance(nonce, str) or len(nonce) != 32:
            raise _corrupt("invalid nonce key")
        if not isinstance(record, dict) or not _CONSUMED_FIELDS.issubset(record):
            raise _corrupt("invalid consumed nonce record")
        parse_utc_timestamp(record.get("consumed_at"), field="consumed_at", code=NONCE_STORE_CORRUPT)
        parse_utc_timestamp(record.get("expires_at"), field="expires_at", code=NONCE_STORE_CORRUPT)
    active = state.get("active_recovery")
    if active is not None:
        if not isinstance(active, dict) or set(active) != _ACTIVE_FIELDS:
            raise _corrupt("invalid active_recovery record")
        parse_utc_timestamp(active.get("issued_at"), field="active.issued_at", code=NONCE_STORE_CORRUPT)
        parse_utc_timestamp(active.get("expires_at"), field="active.expires_at", code=NONCE_STORE_CORRUPT)
        parse_utc_timestamp(active.get("started_at"), field="active.started_at", code=NONCE_STORE_CORRUPT)
        if active.get("nonce") not in consumed:
            raise _corrupt("active_recovery nonce is not recorded as consumed")
    return state


def _fsync_dir(directory: Path) -> None:
    if sys.platform == "win32":  # pragma: no cover - directory fsync is POSIX-specific
        return
    try:
        fd = os.open(directory, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    except OSError:  # pragma: no cover
        return
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def operation_lock_path(state_path: str | Path) -> Path:
    """Return the operation-lock path beside *state_path* in the same state directory."""

    return Path(state_path).with_name(OPERATION_LOCK_NAME)


@contextmanager
def guard_operation_lock(state_path: str | Path, *, timeout: float = 0.0) -> Iterator[None]:
    """Serialize Linux guard mutation commands using the CLI state directory.

    The lock is a dedicated sibling of ``recovery-state.json`` in the resolved
    CLI state directory, not the nonce-store lock file, so callers may hold it
    while nonce-store operations take their own short lock. Missing state
    directories are created with 0700 permissions; existing directories are
    never chmodded. The advisory lock only covers commands that resolve to the
    same state directory; callers using a different ``--state-dir`` /
    ``OWNMESH_GUARDS_STATE_DIR`` or mutating host rules outside this CLI are
    outside this lock domain.
    """

    state = Path(state_path)
    lock_path = operation_lock_path(state)
    with ExitStack() as stack:
        try:
            stack.enter_context(exclusive_file_lock(lock_path, timeout=timeout))
        except GuardError as exc:
            if exc.code != NONCE_LOCK_TIMEOUT:
                raise
            raise GuardError(
                NONCE_LOCK_TIMEOUT,
                f"guard operation lock is busy for state file {state.name}",
                hint=(
                    "another recover/apply/cleanup command is running for this state directory; "
                    "wait for it to exit and keep --state-dir / OWNMESH_GUARDS_STATE_DIR consistent"
                ),
                details={"lock_file": str(lock_path)},
            ) from exc
        yield


@dataclass(frozen=True)
class ConsumeResult:
    state: dict[str, Any]
    replaced_stale_active: dict[str, Any] | None


class RecoveryStateStore:
    """Admin-owned local recovery state (nonce replay + active window)."""

    def __init__(self, path: str | Path, *, lock_timeout: float = 5.0, retention_seconds: int = DEFAULT_RETENTION_SECONDS) -> None:
        self.path = Path(path)
        self.lock_path = self.path.with_name(self.path.name + ".lock")
        self.lock_timeout = lock_timeout
        self.retention_seconds = retention_seconds

    # -- low level ---------------------------------------------------------------
    @contextmanager
    def _lock(self) -> Iterator[None]:
        with exclusive_file_lock(self.lock_path, timeout=self.lock_timeout):
            yield

    def _load_unlocked(self) -> dict[str, Any]:
        try:
            raw = self.path.read_bytes()
        except FileNotFoundError:
            return _fresh_state()
        except OSError as exc:
            raise GuardError(NONCE_STORE_ERROR, "cannot read recovery state file") from exc
        try:
            state = loads_strict(raw.decode("utf-8"))
        except (UnicodeDecodeError, CanonicalJsonError) as exc:
            raise _corrupt(str(exc)) from exc
        return _validate_state(state)

    def _save_unlocked(self, state: dict[str, Any]) -> None:
        data = (json.dumps(state, sort_keys=True, ensure_ascii=True, separators=(",", ":")) + "\n").encode("utf-8")
        directory = self.path.parent
        tmp = directory / f".{self.path.name}.tmp-{os.getpid()}-{secrets.token_hex(6)}"
        fd = -1
        try:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            os.write(fd, data)
            os.fsync(fd)
            os.close(fd)
            fd = -1
            os.replace(tmp, self.path)
            try:
                os.chmod(self.path, 0o600)
            except OSError:  # pragma: no cover
                pass
            _fsync_dir(directory)
        except OSError as exc:
            if fd >= 0:
                os.close(fd)
            try:
                tmp.unlink()
            except OSError:
                pass
            raise GuardError(NONCE_STORE_ERROR, "cannot persist recovery state file", hint=str(exc.strerror or "check directory permissions")) from exc

    @staticmethod
    def _prune(state: dict[str, Any], now: datetime, retention_seconds: int) -> None:
        cutoff = now - timedelta(seconds=retention_seconds)
        expired: list[str] = []
        for nonce, record in state["consumed"].items():
            expires_at = parse_utc_timestamp(record["expires_at"], code=NONCE_STORE_CORRUPT)
            if expires_at < cutoff:
                expired.append(nonce)
        for nonce in expired:
            del state["consumed"][nonce]

    # -- public API --------------------------------------------------------------
    def snapshot(self, now: datetime) -> dict[str, Any]:
        """Return a read-only summary without creating state files when absent."""

        now = _utc(now)
        if not self.path.exists():
            state = _fresh_state()
        else:
            with self._lock():
                state = self._load_unlocked() if self.path.exists() else _fresh_state()
        active = state["active_recovery"]
        active_summary: dict[str, Any] | None = None
        if active is not None:
            expires_at = parse_utc_timestamp(active["expires_at"], code=NONCE_STORE_CORRUPT)
            active_summary = dict(active)
            active_summary["expired"] = now >= expires_at
            active_summary["remaining_seconds"] = max(0.0, (expires_at - now).total_seconds())
        return {
            "state_file": str(self.path),
            "consumed_count": len(state["consumed"]),
            "active_recovery": active_summary,
        }

    def is_consumed(self, nonce: str) -> bool:
        if not self.path.exists():
            return False
        with self._lock():
            state = self._load_unlocked()
        return nonce in state["consumed"]

    def consume_and_activate(
        self,
        *,
        nonce: str,
        now: datetime,
        issued_at: datetime,
        expires_at: datetime,
        grant_sha256: str,
        key_id: str,
        subject: int | str,
        endpoint: str,
        policy_sha256: str,
    ) -> ConsumeResult:
        """Atomically consume *nonce* and open the active recovery window.

        Rejects replay and concurrent active windows. An expired stale active window left
        by a crashed supervisor is cleared (the caller replaces runtime rules atomically).
        """

        now = _utc(now)
        issued_at = _utc(issued_at)
        expires_at = _utc(expires_at)
        if expires_at <= now:
            raise GuardError(RECOVERY_WINDOW_TOO_SHORT, "recovery window has already expired")
        with self._lock():
            state = self._load_unlocked()
            self._prune(state, now, self.retention_seconds)
            if nonce in state["consumed"]:
                raise GuardError(
                    NONCE_REPLAYED,
                    "recovery grant nonce has already been consumed",
                    hint="request a fresh short-lived grant signed by the offline recovery key",
                )
            replaced: dict[str, Any] | None = None
            active = state["active_recovery"]
            if active is not None:
                active_expires = parse_utc_timestamp(active["expires_at"], code=NONCE_STORE_CORRUPT)
                if active_expires > now:
                    raise GuardError(
                        RECOVERY_ALREADY_ACTIVE,
                        "another recovery window is still active on this host",
                        hint="wait for the active recovery window to expire or clean up first",
                        details={"active_expires_at": active["expires_at"], "active_endpoint": active.get("endpoint")},
                    )
                replaced = dict(active)
            stamp = format_utc(now)
            state["consumed"][nonce] = {
                "consumed_at": stamp,
                "expires_at": format_utc(expires_at),
                "grant_sha256": grant_sha256,
                "key_id": key_id,
                "subject": subject,
                "endpoint": endpoint,
                "policy_sha256": policy_sha256,
            }
            state["active_recovery"] = {
                "nonce": nonce,
                "grant_sha256": grant_sha256,
                "key_id": key_id,
                "issued_at": format_utc(issued_at),
                "expires_at": format_utc(expires_at),
                "subject": subject,
                "endpoint": endpoint,
                "policy_sha256": policy_sha256,
                "started_at": stamp,
            }
            self._save_unlocked(state)
            return ConsumeResult(state=json.loads(json.dumps(state)), replaced_stale_active=replaced)

    def clear_active(self, *, nonce: str | None = None) -> bool:
        """Clear the active recovery marker (optionally only when it matches *nonce*)."""

        if not self.path.exists():
            return False
        with self._lock():
            state = self._load_unlocked()
            active = state["active_recovery"]
            if active is None:
                return False
            if nonce is not None and active.get("nonce") != nonce:
                return False
            state["active_recovery"] = None
            self._save_unlocked(state)
            return True
