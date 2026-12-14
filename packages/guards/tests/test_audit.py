from __future__ import annotations

import os
import stat
from pathlib import Path

from conftest import NOW

from ownmesh_guards.audit import AuditLogger, append_best_effort, sanitize
from ownmesh_guards.errors import AUDIT_UNAVAILABLE, GuardError


def test_audit_appends_jsonl_and_strips_secret_fields(tmp_path: Path) -> None:
    logger = AuditLogger(tmp_path / "state" / "audit.jsonl")
    logger.append(
        "grant_signed",
        now=NOW,
        policy_sha256="a" * 64,
        key_id="0123456789abcdef",
        private_key="-----BEGIN PRIVATE KEY-----\nSECRET\n-----END PRIVATE KEY-----",
        password="hunter2",
        nested={"token": "abc", "endpoint": "100.64.0.10:22", "pem": "x"},
        note="-----BEGIN PRIVATE KEY-----\nSECRET",
    )
    logger.append("plan_generated", now=NOW, platform="linux", rescue_blocked=True)
    raw = logger.path.read_text(encoding="utf-8")
    assert "SECRET" not in raw and "hunter2" not in raw and "PRIVATE KEY" not in raw and '"abc"' not in raw
    events = logger.read_events()
    assert len(events) == 2
    assert events[0]["event"] == "grant_signed"
    assert events[0]["ts"] == "2026-06-01T00:01:00Z"
    assert events[0]["policy_sha256"] == "a" * 64
    assert events[0]["nested"] == {"endpoint": "100.64.0.10:22"}
    assert events[1]["event"] == "plan_generated" and events[1]["rescue_blocked"] is True
    if os.name == "posix":
        assert stat.S_IMODE(logger.path.stat().st_mode) == 0o600


def test_sanitize_truncates_long_strings_and_strips_private_markers() -> None:
    cleaned = sanitize({"k": "x" * 2000, "signature": "sig", "key_id": "kid", "public_key": "pub", "recovery_key": "r" * 64})
    assert cleaned["k"].endswith("...[truncated]") and len(cleaned["k"]) < 1100
    assert "signature" not in cleaned
    assert cleaned["key_id"] == "kid" and cleaned["public_key"] == "pub" and cleaned["recovery_key"] == "r" * 64


def test_append_best_effort_reports_failure_without_raising(tmp_path: Path) -> None:
    # A path whose parent is a regular file cannot be created.
    blocker = tmp_path / "file"
    blocker.write_text("x", encoding="utf-8")
    ok, error = append_best_effort(blocker / "sub" / "audit.jsonl", "plan_generated", now=NOW)
    assert ok is False and error
    with pytest_raises_guard():
        AuditLogger(blocker / "sub" / "audit.jsonl").append("plan_generated", now=NOW)


class pytest_raises_guard:
    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        assert exc_type is GuardError, exc
        assert exc.code == AUDIT_UNAVAILABLE
        return True
