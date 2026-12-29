"""M0.5 acceptance item 2: signed-inventory continuity measurement harness.

pytest uses a controllable clock, two independent source logins, real ASGI HTTP,
real Ed25519 signatures/verification, and independent bundle-seeded trust state.
The optional script entrypoint runs the same logic on the real clock for 60 min
and prints safe aggregate JSON:

    python tests/test_inventory_continuity.py
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import tempfile
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

SERVICE_ROOT = Path(__file__).resolve().parents[1]
TESTS_DIR = Path(__file__).resolve().parent
for _path in (SERVICE_ROOT, TESTS_DIR):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

from sqlalchemy import func, select, text  # noqa: E402
from support import Harness, make_harness, mutation_headers  # noqa: E402

import app.app as app_module  # noqa: E402
from app.db import schema  # noqa: E402
from app.domain.canonical import canonical_bytes  # noqa: E402
from app.domain.crypto import iso_ts_to_epoch  # noqa: E402
from app.domain.trust import inventory_content_digest, verify_bootstrap_bundle, verify_inventory  # noqa: E402
from app.services.auth import SESSION_COOKIE  # noqa: E402
from app.services.inventory import INVENTORY_RENEWAL_WINDOW_S, INVENTORY_TTL_S  # noqa: E402
from app.services.store import get_rev  # noqa: E402

if not __debug__:
    raise SystemExit("refusing to run with python -O: assertions are disabled")

XFF_A, XFF_B = "100.64.0.10", "100.64.0.11"
TARGET_IPV4, TARGET_NAME = "100.64.0.20", "work-pc"
TARGET_FINGERPRINT = "SHA256:" + "A" * 43 + "="
COVERAGE_S, POLL_INTERVAL_S = 60 * 60, 15
MIN_CONDITIONAL_304_RATIO, MAX_SEQUENCES_60MIN = 0.95, 5
MAX_POLL_LATENESS_S, ALLOW_EXTRA_STABLE_SAMPLES = 5.0, 1
DENY_GRANT = {"remote": "deny", "files": "deny", "clipboard": False}
VIEW_GRANT = {"remote": "view", "files": "read", "clipboard": False}

_ISOLATION_SQL = text(
    """SELECT
    (SELECT COUNT(*) FROM inventory_documents WHERE subject_device_id=:sid),
    (SELECT sequence FROM inventory_documents WHERE subject_device_id=:sid ORDER BY sequence DESC LIMIT 1),
    (SELECT revision FROM inventory_documents WHERE subject_device_id=:sid ORDER BY sequence DESC LIMIT 1),
    (SELECT document_json FROM inventory_documents WHERE subject_device_id=:sid ORDER BY sequence DESC LIMIT 1),
    (SELECT signatures_json FROM inventory_documents WHERE subject_device_id=:sid ORDER BY sequence DESC LIMIT 1),
    (SELECT issued_at FROM inventory_documents WHERE subject_device_id=:sid ORDER BY sequence DESC LIMIT 1),
    (SELECT expires_at FROM inventory_documents WHERE subject_device_id=:sid ORDER BY sequence DESC LIMIT 1),
    (SELECT last_sequence FROM subject_inventory_state WHERE subject_device_id=:sid),
    (SELECT last_revision FROM subject_inventory_state WHERE subject_device_id=:sid),
    (SELECT last_issued_at FROM subject_inventory_state WHERE subject_device_id=:sid),
    (SELECT updated_at FROM subject_inventory_state WHERE subject_device_id=:sid)"""
)


@dataclass
class SimulatedClock:
    current: int

    def now(self) -> int:
        return self.current

    def monotonic(self) -> float:
        return float(self.current)

    def wait_until(self, deadline_mono: float) -> None:
        if deadline_mono > self.current:
            self.current = int(deadline_mono)


class RealClock:
    def now(self) -> int:
        return int(time.time())

    def monotonic(self) -> float:
        return time.monotonic()

    def wait_until(self, deadline_mono: float) -> None:
        while (remaining := deadline_mono - time.monotonic()) > 0:
            time.sleep(remaining)


@dataclass
class InventoryClient:
    label: str
    name: str
    source_ip: str
    device_id: str
    client: Any
    csrf: str
    session_id: str
    session_cookie: str
    session_created_at: int
    session_expires_at: int
    trust_state: dict[str, Any] = field(default_factory=dict)
    etag: str | None = None
    payload: dict[str, Any] | None = None
    digest: str | None = None
    view_digest: str | None = None
    sequence: int = 0
    revision: int = 0
    expires_at: int | None = None
    polls: int = 0
    conditional_polls: int = 0
    responses_200: int = 0
    responses_304: int = 0
    issued_records: list[dict[str, Any]] = field(default_factory=list)
    poll_monotonic: list[float] = field(default_factory=list)


@contextmanager
def patched_app_clock(clock: Any) -> Iterator[None]:
    original = app_module._now
    app_module._now = clock.now
    try:
        yield
    finally:
        app_module._now = original


def _inventory_rev(h: Harness) -> int:
    with h.db.read() as conn:
        return get_rev(conn, "inventory_rev")


def _inventory_db_state(h: Harness, subject_device_id: str) -> tuple[Any, ...]:
    with h.db.read() as conn:
        row = conn.execute(_ISOLATION_SQL, {"sid": subject_device_id}).first()
    return tuple(row) if row is not None else ()


def _session_rows(h: Harness, device_id: str) -> list[dict[str, Any]]:
    with h.db.read() as conn:
        rows = conn.execute(select(schema.sessions).where(schema.sessions.c.device_id == device_id)).all()
    return [dict(row._mapping) for row in rows]


def _require_status(response: Any, expected: int, label: str) -> None:
    assert response.status_code == expected, f"{label}: expected HTTP {expected}, got {response.status_code}"


def _session_cookie(client: Any) -> str:
    value = client.cookies.get(SESSION_COOKIE)
    assert value, "independent client has no session cookie"
    return str(value)


def _write_headers(h: Harness, subject: InventoryClient) -> dict[str, str]:
    return h.admin_headers(subject.csrf, ipv4=subject.source_ip)


def _max_interval(times: list[float]) -> float:
    return max((b - a for a, b in zip(times, times[1:], strict=False)), default=0.0)


def _subject_view_digest(payload: dict[str, Any]) -> str:
    reduced = {k: v for k, v in payload.items() if k not in ("revision", "sequence", "issued_at", "expires")}
    return hashlib.sha256(canonical_bytes(reduced)).hexdigest()


def _seed_and_login(h: Harness, label: str, name: str, source_ip: str) -> InventoryClient:
    h.seed_device(name, kind="client", status="active", ipv4=source_ip)
    client = h.fresh_uds_client("admin.example.test")
    login = h.admin_login(client=client, ipv4=source_ip)
    assert login["authenticated"] is True and login["fresh"] is True
    response = client.get("/api/v1/session", headers={"X-Forwarded-For": source_ip})
    _require_status(response, 200, f"{label} initial session")
    body = response.json()
    assert body["authenticated"] is True and body["device"]["id"] == login["device"]["id"]
    assert body["csrf"] == login["csrf"]
    rows = _session_rows(h, login["device"]["id"])
    assert len(rows) == 1
    return InventoryClient(
        label, name, source_ip, login["device"]["id"], client, login["csrf"],
        body["session"]["id"], _session_cookie(client), int(rows[0]["created_at"]), int(rows[0]["expires_at"]),
    )


def _seed_trust_from_reauth_bundle(h: Harness, subject: InventoryClient, clock: Any) -> None:
    response = subject.client.post(
        f"/api/v1/devices/{subject.device_id}/actions", json={"action": "rotate-token"},
        headers=mutation_headers(_write_headers(h, subject)),
    )
    _require_status(response, 200, f"{subject.label} rotate-token")
    bundle = response.json().get("bundle")
    assert isinstance(bundle, dict), f"{subject.label} rotate-token returned no signed bundle"
    verdict = verify_bootstrap_bundle(bundle, now=clock.now())
    assert verdict["valid"], f"{subject.label} bundle verification failed: reason={verdict.get('reason')}"
    keys = [dict(k) for k in bundle["authority_keys"] if k["status"] in ("active", "retiring", "next")]
    assert any(k["status"] == "active" for k in keys)
    subject.trust_state = {
        "content_digest": None, "highest_revision": 0, "highest_sequence": 0, "keys": keys,
    }


def _assert_session_preserved(subject: InventoryClient, *, expected_fresh: bool | None = None) -> None:
    response = subject.client.get("/api/v1/session", headers={"X-Forwarded-For": subject.source_ip})
    _require_status(response, 200, f"{subject.label} session")
    body = response.json()
    assert body["authenticated"] is True and body["session"]["id"] == subject.session_id
    assert body["device"]["id"] == subject.device_id and body["csrf"] == subject.csrf
    if expected_fresh is not None:
        assert body["fresh"] is expected_fresh, f"{subject.label} fresh={body['fresh']} expected={expected_fresh}"
    assert _session_cookie(subject.client) == subject.session_cookie and "set-cookie" not in response.headers


def _assert_session_db_unchanged(h: Harness, subject: InventoryClient) -> None:
    rows = _session_rows(h, subject.device_id)
    assert len(rows) == 1, f"{subject.label} session rows={len(rows)}"
    row = rows[0]
    assert row["id"] == subject.session_id and row["revoked_at"] is None
    assert int(row["created_at"]) == subject.session_created_at
    assert int(row["expires_at"]) == subject.session_expires_at


def _poll_subject(
    h: Harness, subject: InventoryClient, other: InventoryClient, clock: Any, *, target_id: str, isolation: dict[str, int]
) -> str:
    other_before, hub_before = _inventory_db_state(h, other.device_id), len(h.runtime.hub.events)
    request_started = clock.now()
    conditional = subject.etag is not None
    headers = {"X-Forwarded-For": subject.source_ip}
    if conditional:
        headers["If-None-Match"] = subject.etag
        subject.conditional_polls += 1
    subject.poll_monotonic.append(clock.monotonic())
    response = subject.client.get("/api/v1/inventory", headers=headers)
    subject.polls += 1
    completed_now = clock.now()

    hub_delta = len(h.runtime.hub.events) - hub_before
    isolation["invalidate_events"] += hub_delta
    if _inventory_db_state(h, other.device_id) != other_before:
        isolation["row_changes"] += 1
    isolation["checks"] += 1
    assert hub_delta == 0, f"{subject.label} inventory request emitted an invalidate event"
    assert isolation["row_changes"] == 0, f"{subject.label} mutated {other.label}'s database state"
    assert response.headers.get("cache-control") == "private, no-cache"

    if response.status_code == 304:
        assert conditional and subject.etag is not None and subject.expires_at is not None
        assert subject.expires_at - request_started > INVENTORY_RENEWAL_WINDOW_S, f"{subject.label} missed renewal"
        assert response.content == b"" and response.headers.get("etag") == subject.etag
        assert "set-cookie" not in response.headers
        subject.responses_304 += 1
        return "304"

    _require_status(response, 200, f"{subject.label} inventory")
    envelope = response.json()
    assert set(envelope) == {"payload", "signatures"}
    payload = envelope["payload"]
    assert payload["subject_device_id"] == subject.device_id and response.content == canonical_bytes(envelope)
    issued_at, expires_at = iso_ts_to_epoch(payload["issued_at"]), iso_ts_to_epoch(payload["expires"])
    assert request_started <= issued_at <= completed_now + 1
    assert expires_at - issued_at == INVENTORY_TTL_S == 900 and expires_at > completed_now

    sequence, revision = payload["sequence"], payload["revision"]
    assert isinstance(sequence, int) and not isinstance(sequence, bool) and sequence >= 1
    assert isinstance(revision, int) and not isinstance(revision, bool) and revision >= 0
    if subject.payload is not None:
        previous = subject.payload
        assert sequence > previous["sequence"] and revision >= previous["revision"]
        if revision == previous["revision"]:
            assert inventory_content_digest(payload) == subject.digest
            assert subject.expires_at is not None and 0 < subject.expires_at - issued_at <= INVENTORY_RENEWAL_WINDOW_S

    verdict = verify_inventory(envelope, subject.trust_state, subject_device_id=subject.device_id, now=completed_now)
    assert verdict["accepted"], f"{subject.label} inventory verification failed: reason={verdict.get('reason')}"
    digest = verdict["content_digest"]
    assert digest == inventory_content_digest(payload) and verdict["sequence"] == sequence
    assert verdict["revision"] == revision
    subject.trust_state = verdict["trust_state"]
    assert subject.trust_state["highest_sequence"] == sequence
    assert subject.trust_state["highest_revision"] == revision
    assert subject.trust_state["content_digest"] == digest

    expected_signers = {k["kid"] for k in payload["authority_keys"] if k["status"] in ("active", "retiring")}
    actual_signers = [s["kid"] for s in envelope["signatures"]]
    assert len(actual_signers) == len(set(actual_signers)) and set(actual_signers) == expected_signers
    cert_verified = verdict.get("certificate_verified")
    assert isinstance(cert_verified, dict) and cert_verified["target_id"] == target_id

    etag = response.headers.get("etag")
    assert etag == f'"rev-{revision}-seq-{sequence}"' and "set-cookie" not in response.headers
    target_entries = [e for e in payload["targets"] if e["target_id"] == target_id]
    assert len(target_entries) == 1
    target_entry = target_entries[0]
    view_digest = _subject_view_digest(payload)
    subject.issued_records.append(
        {
            "sequence": sequence, "revision": revision, "etag": etag, "digest": digest,
            "subject_view_digest": view_digest, "issued_at": issued_at, "expires_at": expires_at,
            "target_grant": target_entry["grant"], "target_certificate": target_entry["certificate"],
        }
    )
    subject.responses_200 += 1
    subject.etag, subject.payload, subject.digest, subject.view_digest = etag, payload, digest, view_digest
    subject.sequence, subject.revision, subject.expires_at = sequence, revision, expires_at
    return "200"


def _counter_snapshot(subject: InventoryClient) -> dict[str, Any]:
    conditional = subject.conditional_polls
    return {
        "polls": subject.polls, "conditional_requests": conditional,
        "responses_200": subject.responses_200, "responses_304": subject.responses_304,
        "conditional_304_ratio": round((subject.responses_304 / conditional) if conditional else 0.0, 6),
    }


def _assert_stable_phase(
    subject: InventoryClient, *, stable_revision: int, max_sequences: int, counter: dict[str, Any]
) -> None:
    records = subject.issued_records
    sequences = [r["sequence"] for r in records]
    assert 3 <= len(records) <= max_sequences
    assert sequences == list(range(1, len(records) + 1)) and max(sequences) <= MAX_SEQUENCES_60MIN
    assert {r["revision"] for r in records} == {stable_revision}
    assert len({r["digest"] for r in records}) == 1
    assert len({r["subject_view_digest"] for r in records}) == 1
    assert counter["responses_304"] > 0 and counter["conditional_304_ratio"] >= MIN_CONDITIONAL_304_RATIO
    assert all(r["target_grant"] == DENY_GRANT for r in records)
    assert all(r["target_certificate"] == records[0]["target_certificate"] for r in records[1:])


def _mutate_access(h: Harness, actor: InventoryClient, *, method: str, current_rev: int) -> int:
    hub_before = len(h.runtime.hub.events)
    path = f"/api/v1/access/rules/{actor.name}/{TARGET_NAME}"
    if method == "put":
        response = actor.client.put(path, json=VIEW_GRANT, headers=_write_headers(h, actor))
        _require_status(response, 200, "grant access rule")
        new_rev = response.json()["inventory_revision"]
    elif method == "delete":
        response = actor.client.delete(path, headers=_write_headers(h, actor))
        _require_status(response, 204, "revoke access rule")
        new_rev = _inventory_rev(h)
    else:
        raise ValueError(method)
    assert new_rev == current_rev + 1 and _inventory_rev(h) == new_rev
    assert len(h.runtime.hub.events) == hub_before + 1
    event = h.runtime.hub.events[-1]
    assert event["type"] == "invalidate" and "inventory" in event["resources"]
    assert event["rev"]["inventory"] == new_rev
    return new_rev


def _assert_change_polls(
    h: Harness, subjects: list[InventoryClient], clock: Any, *, target_id: str, isolation: dict[str, int],
    expected_revision: int, expected_grants: dict[str, dict[str, Any]],
    expected_view_same_as_stable: dict[str, bool], stable_view_digests: dict[str, str],
) -> None:
    for subject in subjects:
        other = next(s for s in subjects if s is not subject)
        previous, first = subject.issued_records[-1], subject.issued_records[0]
        status = _poll_subject(h, subject, other, clock, target_id=target_id, isolation=isolation)
        assert status == "200"
        record = subject.issued_records[-1]
        assert record["sequence"] == previous["sequence"] + 1 and record["revision"] == expected_revision
        assert record["target_grant"] == expected_grants[subject.label]
        assert record["target_certificate"] == first["target_certificate"]
        assert record["digest"] != previous["digest"]
        assert (record["subject_view_digest"] == stable_view_digests[subject.label]) is expected_view_same_as_stable[subject.label]
        _assert_session_preserved(subject)
        status = _poll_subject(h, subject, other, clock, target_id=target_id, isolation=isolation)
        assert status == "304"


def _assert_persisted_inventory(h: Harness, subject: InventoryClient, *, expected_last_revision: int) -> None:
    with h.db.read() as conn:
        doc_sequences = list(
            conn.execute(
                select(schema.inventory_documents.c.sequence)
                .where(schema.inventory_documents.c.subject_device_id == subject.device_id)
                .order_by(schema.inventory_documents.c.sequence)
            ).scalars()
        )
        audit_count = int(
            conn.scalar(
                select(func.count()).select_from(schema.audit_log).where(
                    schema.audit_log.c.action == "inventory-issue",
                    schema.audit_log.c.target == subject.device_id,
                )
            ) or 0
        )
        state_row = conn.execute(
            select(schema.subject_inventory_state).where(schema.subject_inventory_state.c.subject_device_id == subject.device_id)
        ).first()
    expected_sequences = [r["sequence"] for r in subject.issued_records]
    assert [int(v) for v in doc_sequences] == expected_sequences and audit_count == len(expected_sequences)
    assert state_row is not None
    state = state_row._mapping
    assert int(state["last_sequence"]) == subject.sequence and int(state["last_revision"]) == expected_last_revision


def _subject_summary(
    subject: InventoryClient, *, stable_counter: dict[str, Any], stable_record_count: int,
    stable_times: list[float], max_interval: float,
) -> dict[str, Any]:
    records = subject.issued_records
    stable_records, post_records = records[:stable_record_count], records[stable_record_count:]
    assert len(stable_records) >= 3 and len(post_records) == 2
    by_revision: dict[str, int] = {}
    for record in records:
        by_revision[str(record["revision"])] = by_revision.get(str(record["revision"]), 0) + 1
    return {
        **stable_counter,
        "stable_issue_count": len(stable_records),
        "stable_issued_sequences": [r["sequence"] for r in stable_records],
        "max_stable_sequence": max(r["sequence"] for r in stable_records),
        "stable_revision": stable_records[-1]["revision"],
        "stable_span_s": round(stable_times[-1] - stable_times[0], 3),
        "max_poll_interval_s": round(max_interval, 3),
        "issuances_by_revision": by_revision,
        "post_change_issued_sequences": [r["sequence"] for r in post_records],
        "grant_after_grant": post_records[0]["target_grant"],
        "grant_after_revoke": post_records[1]["target_grant"],
        "protocol_distinct_digests": len({r["digest"] for r in records}),
        "own_view_distinct_digests": len({r["subject_view_digest"] for r in records}),
    }


def run_inventory_continuity(
    tmp_path: Path, clock: Any, *, coverage_s: int = COVERAGE_S,
    poll_interval_s: int = POLL_INTERVAL_S, clock_mode: str = "simulated",
) -> dict[str, Any]:
    assert coverage_s >= COVERAGE_S and coverage_s > 2 * INVENTORY_TTL_S and poll_interval_s > 0
    assert INVENTORY_TTL_S == 900 and INVENTORY_RENEWAL_WINDOW_S == 60
    max_sequences = 1 + coverage_s // (INVENTORY_TTL_S - INVENTORY_RENEWAL_WINDOW_S)
    assert max_sequences <= MAX_SEQUENCES_60MIN
    wall_started = time.monotonic()
    h = make_harness(tmp_path)
    clients: list[Any] = []
    try:
        with patched_app_clock(clock):
            assert h.runtime.settings.mesh.inventory_refresh_s == POLL_INTERVAL_S
            assert h.runtime.settings.mesh.inventory_stale_s == 3 * POLL_INTERVAL_S
            assert h.runtime.settings.security.session_idle_s > coverage_s + poll_interval_s
            assert h.runtime.settings.security.session_ttl_s > coverage_s + poll_interval_s

            subject_a = _seed_and_login(h, "a", "phone-a", XFF_A)
            subject_b = _seed_and_login(h, "b", "phone-b", XFF_B)
            clients.extend([subject_a.client, subject_b.client])
            assert subject_a.device_id != subject_b.device_id and subject_a.session_id != subject_b.session_id
            assert subject_a.session_cookie != subject_b.session_cookie and subject_a.csrf != subject_b.csrf
            _assert_session_preserved(subject_a, expected_fresh=True)
            _assert_session_preserved(subject_b, expected_fresh=True)

            target = h.seed_device(
                TARGET_NAME, kind="target", status="active", ipv4=TARGET_IPV4,
                transport="exchange", fingerprint=TARGET_FINGERPRINT,
            )
            cert_response = subject_a.client.post(
                f"/api/v1/devices/{target['id']}/actions", json={"action": "issue-certificate"},
                headers=mutation_headers(_write_headers(h, subject_a)),
            )
            _require_status(cert_response, 200, "issue target certificate")
            _seed_trust_from_reauth_bundle(h, subject_a, clock)
            _seed_trust_from_reauth_bundle(h, subject_b, clock)

            stable_revision = _inventory_rev(h)
            hub_baseline = len(h.runtime.hub.events)
            isolation = {"checks": 0, "invalidate_events": 0, "row_changes": 0}
            timeline_start = clock.monotonic()

            def poll_stable_tick(offset: int) -> None:
                deadline = timeline_start + offset
                clock.wait_until(deadline)
                lateness = clock.monotonic() - deadline
                if clock_mode == "real":
                    assert lateness <= MAX_POLL_LATENESS_S, (
                        f"poll wakeup {lateness:.3f}s late; refusing catch-up after stall"
                    )
                _poll_subject(h, subject_a, subject_b, clock, target_id=target["id"], isolation=isolation)
                if offset >= poll_interval_s:
                    _poll_subject(h, subject_b, subject_a, clock, target_id=target["id"], isolation=isolation)

            nominal_offsets = list(range(0, coverage_s + poll_interval_s + 1, poll_interval_s))
            for offset in nominal_offsets:
                poll_stable_tick(offset)

            def stable_span(subject: InventoryClient) -> float:
                return subject.poll_monotonic[-1] - subject.poll_monotonic[0]

            min_span = min(stable_span(subject_a), stable_span(subject_b))
            extra_stable_samples = 0
            if min_span < coverage_s and extra_stable_samples < ALLOW_EXTRA_STABLE_SAMPLES:
                poll_stable_tick(nominal_offsets[-1] + poll_interval_s)
                extra_stable_samples += 1
                min_span = min(stable_span(subject_a), stable_span(subject_b))
            assert min_span >= coverage_s, (
                f"stable monotonic spans a={stable_span(subject_a):.3f}s "
                f"b={stable_span(subject_b):.3f}s do not cover {coverage_s}s"
            )
            assert extra_stable_samples <= ALLOW_EXTRA_STABLE_SAMPLES
            assert _inventory_rev(h) == stable_revision and len(h.runtime.hub.events) == hub_baseline

            stable_isolation = dict(isolation)
            stable_times_a, stable_times_b = list(subject_a.poll_monotonic), list(subject_b.poll_monotonic)
            stable_counters = {"a": _counter_snapshot(subject_a), "b": _counter_snapshot(subject_b)}
            for subject in (subject_a, subject_b):
                _assert_stable_phase(
                    subject, stable_revision=stable_revision, max_sequences=max_sequences,
                    counter=stable_counters[subject.label],
                )
                _assert_session_preserved(subject, expected_fresh=False)
            stable_record_count_a, stable_record_count_b = len(subject_a.issued_records), len(subject_b.issued_records)
            stable_view_digests = {"a": subject_a.view_digest or "", "b": subject_b.view_digest or ""}
            assert all(stable_view_digests.values())

            step_up = subject_a.client.post(
                "/api/v1/session/step-up", json={"password": h.admin_password}, headers=_write_headers(h, subject_a)
            )
            _require_status(step_up, 200, "step-up")
            assert step_up.json()["fresh"] is True and "set-cookie" not in step_up.headers
            _assert_session_preserved(subject_a, expected_fresh=True)
            _assert_session_preserved(subject_b, expected_fresh=False)

            subjects = [subject_a, subject_b]
            grant_revision = _mutate_access(h, subject_a, method="put", current_rev=stable_revision)
            _assert_change_polls(
                h, subjects, clock, target_id=target["id"], isolation=isolation,
                expected_revision=grant_revision, expected_grants={"a": VIEW_GRANT, "b": DENY_GRANT},
                expected_view_same_as_stable={"a": False, "b": True}, stable_view_digests=stable_view_digests,
            )
            revoke_revision = _mutate_access(h, subject_a, method="delete", current_rev=grant_revision)
            _assert_change_polls(
                h, subjects, clock, target_id=target["id"], isolation=isolation,
                expected_revision=revoke_revision, expected_grants={"a": DENY_GRANT, "b": DENY_GRANT},
                expected_view_same_as_stable={"a": True, "b": True}, stable_view_digests=stable_view_digests,
            )

            content_change_invalidations = len(h.runtime.hub.events) - hub_baseline
            assert content_change_invalidations == 2
            assert len({r["digest"] for r in subject_a.issued_records}) == 3
            assert len({r["digest"] for r in subject_b.issued_records}) == 3
            assert len({r["subject_view_digest"] for r in subject_b.issued_records}) == 1
            assert len({r["subject_view_digest"] for r in subject_a.issued_records}) == 2
            for subject in subjects:
                _assert_persisted_inventory(h, subject, expected_last_revision=revoke_revision)
                _assert_session_db_unchanged(h, subject)

            max_a, max_b = _max_interval(subject_a.poll_monotonic), _max_interval(subject_b.poll_monotonic)
            max_interval = max(max_a, max_b)
            max_allowed_interval = poll_interval_s + MAX_POLL_LATENESS_S
            assert max_interval <= max_allowed_interval, (
                f"max poll interval {max_interval:.3f}s exceeds {max_allowed_interval:.3f}s"
            )
            change_isolation = {
                "checks": isolation["checks"] - stable_isolation["checks"],
                "invalidate_events": isolation["invalidate_events"] - stable_isolation["invalidate_events"],
                "row_changes": isolation["row_changes"] - stable_isolation["row_changes"],
            }
            summary_a = _subject_summary(
                subject_a, stable_counter=stable_counters["a"], stable_record_count=stable_record_count_a,
                stable_times=stable_times_a, max_interval=max_a,
            )
            summary_b = _subject_summary(
                subject_b, stable_counter=stable_counters["b"], stable_record_count=stable_record_count_b,
                stable_times=stable_times_b, max_interval=max_b,
            )
            return {
                "ok": True, "tool": "inventory_continuity", "clock_mode": clock_mode,
                "coverage_target_s": coverage_s, "poll_interval_s": poll_interval_s,
                "inventory_ttl_s": INVENTORY_TTL_S, "stable_min_span_s": round(min_span, 3),
                "ttls_covered_min": round(min_span / INVENTORY_TTL_S, 3),
                "extra_stable_samples": extra_stable_samples, "max_poll_interval_s": round(max_interval, 3),
                "subjects": {"a": summary_a, "b": summary_b},
                "stable_phase": {
                    "global_revision": stable_revision,
                    "inventory_invalidations": stable_isolation["invalidate_events"],
                    "isolation_checks": stable_isolation["checks"],
                    "cross_subject_row_changes": stable_isolation["row_changes"],
                },
                "content_change_phase": {
                    "global_revisions": {"grant": grant_revision, "revoke": revoke_revision},
                    "inventory_invalidations": content_change_invalidations,
                    "isolation_checks": change_isolation["checks"],
                    "cross_subject_row_changes": change_isolation["row_changes"],
                },
                "wall_elapsed_s": round(time.monotonic() - wall_started, 3),
            }
    finally:
        for client in clients:
            try:
                client.close()
            except Exception:
                pass
        h.runtime.close()


def test_inventory_continuity_across_ttls_and_relevant_change(tmp_path: Path) -> None:
    result = run_inventory_continuity(
        tmp_path, SimulatedClock(int(time.time())), coverage_s=COVERAGE_S,
        poll_interval_s=POLL_INTERVAL_S, clock_mode="simulated",
    )
    assert result["ok"] is True and result["stable_min_span_s"] >= COVERAGE_S
    assert result["ttls_covered_min"] > 2 and result["extra_stable_samples"] == 0
    assert 0 < result["max_poll_interval_s"] <= POLL_INTERVAL_S + MAX_POLL_LATENESS_S
    revisions = result["content_change_phase"]["global_revisions"]
    assert revisions["grant"] == result["stable_phase"]["global_revision"] + 1
    assert revisions["revoke"] == revisions["grant"] + 1
    for label in ("a", "b"):
        s = result["subjects"][label]
        assert 3 <= s["stable_issue_count"] <= 5
        assert s["stable_issued_sequences"] == list(range(1, s["stable_issue_count"] + 1))
        assert s["max_stable_sequence"] <= 5
        assert s["responses_304"] > 0 and s["conditional_304_ratio"] >= MIN_CONDITIONAL_304_RATIO
        assert s["stable_revision"] == result["stable_phase"]["global_revision"]
        assert s["stable_span_s"] >= COVERAGE_S
        assert 0 < s["max_poll_interval_s"] <= POLL_INTERVAL_S + MAX_POLL_LATENESS_S
        assert s["issuances_by_revision"] == {
            str(s["stable_revision"]): s["stable_issue_count"],
            str(revisions["grant"]): 1, str(revisions["revoke"]): 1,
        }
        assert s["post_change_issued_sequences"] == [s["max_stable_sequence"] + 1, s["max_stable_sequence"] + 2]
        assert s["grant_after_grant"] == (VIEW_GRANT if label == "a" else DENY_GRANT)
        assert s["grant_after_revoke"] == DENY_GRANT
        assert s["protocol_distinct_digests"] == 3
        assert s["own_view_distinct_digests"] == (2 if label == "a" else 1)
    assert result["stable_phase"]["inventory_invalidations"] == 0
    assert result["stable_phase"]["cross_subject_row_changes"] == 0
    assert result["content_change_phase"]["inventory_invalidations"] == 2
    assert result["content_change_phase"]["cross_subject_row_changes"] == 0


def _safe_failure(exc: Exception) -> dict[str, Any]:
    message = str(exc)[:300] if isinstance(exc, AssertionError) else (
        "unexpected failure; details withheld to avoid leaking secrets or response bodies"
    )
    return {
        "ok": False, "tool": "inventory_continuity", "clock_mode": "real",
        "error_type": type(exc).__name__, "message": message,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run the M0.5 signed-inventory continuity measurement with the real clock "
        "for 60 minutes at 15-second polling and print safe aggregate JSON."
    )
    parser.parse_args(argv)
    try:
        with tempfile.TemporaryDirectory(prefix="ownmesh-inventory-continuity-") as tmp:
            result = run_inventory_continuity(
                Path(tmp), RealClock(), coverage_s=COVERAGE_S,
                poll_interval_s=POLL_INTERVAL_S, clock_mode="real",
            )
    except Exception as exc:
        print(json.dumps(_safe_failure(exc), sort_keys=True))
        return 1
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
