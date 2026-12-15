from __future__ import annotations

from datetime import UTC, datetime, timedelta, timezone

import pytest
from conftest import NONCE

from ownmesh_guards import timeutil
from ownmesh_guards.grants import build_grant_payload


def test_now_utc_preserves_microseconds(monkeypatch) -> None:
    fixed = datetime(2026, 6, 1, 0, 1, 0, 987654, tzinfo=UTC)

    class FakeDateTime(datetime):
        @classmethod
        def now(cls, tz=None):
            return fixed.astimezone(tz) if tz is not None else fixed

    monkeypatch.setattr(timeutil, "datetime", FakeDateTime)
    result = timeutil.now_utc()
    assert result == fixed
    assert result.microsecond == 987654


def test_format_utc_keeps_signed_second_precision_format() -> None:
    value = datetime(2026, 6, 1, 0, 1, 0, 987654, tzinfo=UTC)
    assert timeutil.format_utc(value) == "2026-06-01T00:01:00Z"
    parsed = timeutil.parse_utc_timestamp("2026-06-01T00:01:00Z")
    assert parsed == datetime(2026, 6, 1, 0, 1, 0, tzinfo=UTC)


def test_utc_epoch_seconds_is_utc_epoch_and_whole_second() -> None:
    assert timeutil.utc_epoch_seconds(datetime(2026, 6, 1, 0, 2, 0, tzinfo=UTC)) == 1780272120
    plus_two = timezone(timedelta(hours=2))
    assert timeutil.utc_epoch_seconds(datetime(2026, 6, 1, 2, 2, 0, tzinfo=plus_two)) == 1780272120
    with pytest.raises(ValueError):
        timeutil.utc_epoch_seconds(datetime(2026, 6, 1, 0, 2, 0))
    with pytest.raises(ValueError):
        timeutil.utc_epoch_seconds(datetime(2026, 6, 1, 0, 2, 0, 1, tzinfo=UTC))


def test_default_grant_timestamp_floors_to_whole_second(monkeypatch, linux_policy) -> None:
    import ownmesh_guards.grants as grants_mod

    fixed = datetime(2026, 6, 1, 0, 1, 0, 987654, tzinfo=UTC)
    monkeypatch.setattr(grants_mod, "now_utc", lambda: fixed)
    payload = build_grant_payload(
        linux_policy, subject=1000, ip="100.64.0.10", port=22, seconds=60, nonce=NONCE
    )
    assert payload["issued_at"] == "2026-06-01T00:01:00Z"
    assert payload["expires_at"] == "2026-06-01T00:02:00Z"
