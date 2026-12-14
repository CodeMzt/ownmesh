"""Tamper-evident-in-intent local JSONL audit log (no secrets are ever written).

Each event is one JSON object per line, appended under an exclusive file lock and
fsynced. A best-effort key filter strips secret-looking fields and PEM blocks before
serialization; callers are still required to pass only audit-safe fields.
"""

from __future__ import annotations

import json
import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .errors import AUDIT_UNAVAILABLE, GuardError
from .filelock import exclusive_file_lock
from .timeutil import format_utc, now_utc

_SECRET_KEY_PARTS = ("private", "secret", "password", "token", "pem", "signature")
_PEM_MARKERS = ("-----BEGIN", "PRIVATE KEY", "OPENSSH PRIVATE")


def _looks_secret_key(key: str) -> bool:
    lowered = key.lower()
    if lowered in ("key_id", "public_key", "recovery_key", "policy_sha256", "grant_sha256"):
        return False
    return any(part in lowered for part in _SECRET_KEY_PARTS)


def sanitize(value: Any) -> Any:
    """Recursively drop secret-looking keys and redact PEM markers from strings."""

    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for key, item in value.items():
            skey = str(key)
            if _looks_secret_key(skey):
                continue
            out[skey] = sanitize(item)
        return out
    if isinstance(value, (list, tuple)):
        return [sanitize(item) for item in value]
    if isinstance(value, str):
        if any(marker in value for marker in _PEM_MARKERS):
            return "[redacted]"
        if len(value) > 1024:
            return value[:1024] + "...[truncated]"
        return value
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return str(value)


class AuditLogger:
    """Append-only JSONL audit log."""

    def __init__(self, path: str | Path, *, lock_timeout: float = 5.0) -> None:
        self.path = Path(path)
        self.lock_path = self.path.with_name(self.path.name + ".lock")
        self.lock_timeout = lock_timeout

    def append(self, event: str, *, now: datetime | None = None, **fields: Any) -> dict[str, Any]:
        timestamp = format_utc(now or now_utc())
        record: dict[str, Any] = {"ts": timestamp, "event": event}
        record.update(sanitize(fields))
        line = (json.dumps(record, sort_keys=True, ensure_ascii=True, separators=(",", ":")) + "\n").encode("utf-8")
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            with exclusive_file_lock(self.lock_path, timeout=self.lock_timeout):
                fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
                try:
                    os.write(fd, line)
                    os.fsync(fd)
                finally:
                    os.close(fd)
                try:
                    os.chmod(self.path, 0o600)
                except OSError:  # pragma: no cover
                    pass
        except GuardError:
            raise
        except OSError as exc:
            raise GuardError(
                AUDIT_UNAVAILABLE,
                "cannot append to guard audit log",
                hint=str(exc.strerror or "check audit log directory permissions"),
            ) from exc
        return record

    def read_events(self) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []
        events: list[dict[str, Any]] = []
        for line in self.path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            events.append(json.loads(line))
        return events


def append_best_effort(path: str | Path, event: str, *, now: datetime | None = None, **fields: Any) -> tuple[bool, str | None]:
    """Append an audit event without raising; returns (written, error_message)."""

    logger = AuditLogger(path)
    try:
        if now is None:
            logger.append(event, **fields)
        else:
            logger.append(event, now=now.astimezone(UTC), **fields)
        return True, None
    except GuardError as exc:
        return False, f"{exc.code}: {exc.message}"
