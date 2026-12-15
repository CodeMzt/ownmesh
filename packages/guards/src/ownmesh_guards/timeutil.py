"""UTC timestamp helpers; signed timestamps keep a strict RFC 3339 ``...Z`` second-precision profile."""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta

from .errors import GRANT_TIME_INVALID, GuardError

_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)


def parse_utc_timestamp(value: object, *, field: str = "timestamp", code: str = GRANT_TIME_INVALID) -> datetime:
    """Parse ``YYYY-MM-DDTHH:MM:SSZ`` into an aware UTC datetime.

    Offsets, fractional seconds and lower-case separators are rejected so that signed
    grant bytes have exactly one representation per instant.
    """

    if not isinstance(value, str) or not _UTC_RE.fullmatch(value):
        raise GuardError(code, f"{field} must be a UTC timestamp formatted as YYYY-MM-DDTHH:MM:SSZ")
    try:
        parsed = datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
    except ValueError as exc:
        raise GuardError(code, f"{field} is not a valid calendar timestamp") from exc
    if format_utc(parsed) != value:  # pragma: no cover - defensive round-trip
        raise GuardError(code, f"{field} is not canonical")
    return parsed


def format_utc(value: datetime) -> str:
    if value.tzinfo is None:
        raise ValueError("datetime must be timezone-aware")
    utc = value.astimezone(UTC)
    return utc.strftime("%Y-%m-%dT%H:%M:%SZ")


def now_utc() -> datetime:
    """Return the current aware UTC time without truncating sub-second precision."""

    return datetime.now(UTC)


def utc_epoch_seconds(value: datetime) -> int:
    """Return whole Unix epoch seconds for an aware datetime (UTC epoch, no local TZ)."""

    if value.tzinfo is None:
        raise ValueError("datetime must be timezone-aware")
    delta = value.astimezone(UTC) - _EPOCH
    if delta.microseconds != 0:
        raise ValueError("absolute expiry must have whole-second precision")
    return delta.days * 86400 + delta.seconds


def parse_duration_seconds(start: datetime, end: datetime) -> int:
    """Return exact whole seconds between two aware datetimes."""

    delta: timedelta = end - start
    if delta.microseconds != 0:
        raise GuardError(GRANT_TIME_INVALID, "timestamps must have second precision")
    return int(delta.total_seconds())
