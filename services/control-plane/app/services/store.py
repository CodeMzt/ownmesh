"""Transactional state helpers: settings, revisions, audit hash chain, outbox."""

from __future__ import annotations

import hashlib
import json
import secrets
import time
import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import delete, select, update
from sqlalchemy.engine import Connection

from app.db import schema
from app.domain.canonical import canonical_json
from app.domain.crypto import iso_utc

GENESIS_HASH = b"\x00" * 32

# Headscale preauth writes are bounded at 2s by the adapter, and the
# idempotency reservation treats a pending device mutation as stale after 30s.
# Use the same bounded window for the pre-commit compensation intent and for a
# dispatcher's finite claim lease. Explicit failures release the intent
# immediately; a crashed process leaves it recoverable after this window.
ENROLL_INTENT_NOT_BEFORE_S = 30
OUTBOX_CLAIM_LEASE_S = 30


class SigningUnavailable(RuntimeError):
    pass


def now_s() -> int:
    return int(time.time())


def iso(ts: int | float | datetime) -> str:
    return iso_utc(int(ts)) if not isinstance(ts, datetime) else iso_utc(ts)


def from_iso(value: str) -> int:
    return int(datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC).timestamp())


# ---------------------------------------------------------------------------
# Settings
# ---------------------------------------------------------------------------


def get_setting(conn: Connection, key: str, default: Any = None) -> Any:
    row = conn.execute(select(schema.settings.c.value).where(schema.settings.c.key == key)).first()
    if row is None:
        return default
    try:
        return json.loads(row[0])
    except (TypeError, ValueError):
        return default


def set_setting(conn: Connection, key: str, value: Any, now: int | None = None) -> None:
    ts = now_s() if now is None else now
    payload = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    existing = conn.execute(select(schema.settings.c.key).where(schema.settings.c.key == key)).first()
    if existing is None:
        conn.execute(schema.settings.insert().values(key=key, value=payload, updated_at=ts))
    else:
        conn.execute(update(schema.settings).where(schema.settings.c.key == key).values(value=payload, updated_at=ts))


def delete_setting(conn: Connection, key: str) -> None:
    conn.execute(delete(schema.settings).where(schema.settings.c.key == key))


def get_rev(conn: Connection, name: str) -> int:
    value = get_setting(conn, name, 0)
    return int(value) if isinstance(value, (int, float)) else 0


def bump_rev(conn: Connection, name: str, now: int | None = None) -> int:
    value = get_rev(conn, name) + 1
    set_setting(conn, name, value, now)
    if (changes := conn.info.get("ownmesh_revisions")) is not None:
        changes[name] = value
    return value


def get_revisions(conn: Connection) -> dict[str, int]:
    names = ("inventory_rev", "access_rev", "policy_rev", "subscription_rev", "target_rev", "config_rev", "verifier_rev")
    return {name: get_rev(conn, name) for name in names}


# ---------------------------------------------------------------------------
# Audit log (append-only, hash-chained; B-06)
# ---------------------------------------------------------------------------


def append_audit(
    conn: Connection,
    *,
    actor_type: str,
    actor_id: str | None,
    action: str,
    target: str | None,
    result: str,
    detail: dict[str, Any] | None = None,
    request_id: str = "",
    source_addr: str | None = None,
    now: int | None = None,
) -> int:
    ts = now_s() if now is None else now
    last = conn.execute(
        select(schema.audit_log.c.seq, schema.audit_log.c.hash).order_by(schema.audit_log.c.seq.desc()).limit(1)
    ).first()
    if last is None:
        seq = 1
        prev_hash = GENESIS_HASH
    else:
        seq = int(last[0]) + 1
        prev_hash = bytes(last[1])
    event_id = "evt_" + uuid.uuid4().hex
    clean_detail = detail or {}
    # detail_json is a redacted allowlist; callers must never place secrets here.
    detail_json = canonical_json(clean_detail)
    fields = {
        "event_id": event_id,
        "seq": seq,
        "at": ts,
        "request_id": request_id or "",
        "actor_type": actor_type,
        "actor_id": actor_id,
        "action": action,
        "target": target,
        "result": result,
        "source_addr": source_addr,
        "detail": clean_detail,
    }
    chain_input = prev_hash + canonical_json(fields).encode("utf-8")
    digest = hashlib.sha256(chain_input).digest()
    conn.execute(
        schema.audit_log.insert().values(
            event_id=event_id,
            seq=seq,
            at=ts,
            request_id=request_id or "",
            actor_type=actor_type,
            actor_id=actor_id,
            action=action,
            target=target,
            result=result,
            source_addr=source_addr,
            detail_json=detail_json,
            prev_hash=prev_hash,
            hash=digest,
        )
    )
    return seq


def verify_audit_chain(conn: Connection) -> bool:
    """Recompute the full hash chain; used by tests and admin integrity checks."""

    prev = GENESIS_HASH
    expected_seq = 1
    rows = conn.execute(select(schema.audit_log).order_by(schema.audit_log.c.seq)).all()
    for row in rows:
        m = row._mapping
        if m["seq"] != expected_seq or bytes(m["prev_hash"]) != prev:
            return False
        fields = {
            "event_id": m["event_id"],
            "seq": m["seq"],
            "at": m["at"],
            "request_id": m["request_id"],
            "actor_type": m["actor_type"],
            "actor_id": m["actor_id"],
            "action": m["action"],
            "target": m["target"],
            "result": m["result"],
            "source_addr": m["source_addr"],
            "detail": json.loads(m["detail_json"]),
        }
        computed = hashlib.sha256(prev + canonical_json(fields).encode("utf-8")).digest()
        if computed != bytes(m["hash"]):
            return False
        prev = computed
        expected_seq += 1
    return True


# ---------------------------------------------------------------------------
# Outbox
# ---------------------------------------------------------------------------


def enqueue_outbox(
    conn: Connection,
    kind: str,
    device_id: str | None,
    payload: dict[str, Any] | None = None,
    *,
    now: int | None = None,
    not_before: int | None = None,
) -> str:
    ts = now_s() if now is None else now
    due = ts if not_before is None else not_before
    if kind == "egress_kick" and device_id:
        # A disable/enable pair intentionally preserves the password epoch.
        # Rotate the proxy session identity in this transaction, so a delayed
        # kick can only close the pre-change connections of this device.
        key = f"egress_session:{device_id}"
        generation = get_setting(conn, key, 1)
        if payload and payload.get("reason") == "revoked":
            delete_setting(conn, key)  # terminal, no future authentication
        else:
            set_setting(conn, key, generation + 1, ts)
        payload = {**(payload or {}), "generation": generation}
    job_id = "job_" + uuid.uuid4().hex
    conn.execute(
        schema.outbox_jobs.insert().values(
            id=job_id,
            kind=kind,
            device_id=device_id,
            payload_json=canonical_json(payload or {}),
            state="pending",
            attempts=0,
            next_attempt_at=due,
            last_error=None,
            created_at=ts,
            updated_at=ts,
        )
    )
    return job_id


def consume_outbox_intent(
    conn: Connection,
    intent_id: str,
    *,
    device_id: str,
    now: int,
    not_before: int | None = None,
    kind: str = "headscale_expire",
) -> bool:
    """Conditionally consume the exact unclaimed, unexpired intent on commit."""
    jobs = schema.outbox_jobs
    conditions = [
        jobs.c.id == intent_id,
        jobs.c.kind == kind,
        jobs.c.device_id == device_id,
        jobs.c.state == "pending",
        jobs.c.attempts == 0,
        jobs.c.next_attempt_at > now,
    ]
    if not_before is not None:
        conditions.append(jobs.c.next_attempt_at == not_before)
    result = conn.execute(delete(jobs).where(*conditions))
    return result.rowcount == 1


def release_outbox_intent(
    conn: Connection,
    intent_id: str,
    *,
    device_id: str,
    now: int,
    not_before: int | None = None,
    kind: str = "headscale_expire",
    discard: bool = False,
) -> bool:
    """Release only this still-unclaimed intent, discarding it on pre-send failure."""
    jobs = schema.outbox_jobs
    conditions = [
        jobs.c.id == intent_id,
        jobs.c.kind == kind,
        jobs.c.device_id == device_id,
        jobs.c.state == "pending",
        jobs.c.attempts == 0,
    ]
    if not_before is not None:
        conditions.append(jobs.c.next_attempt_at == not_before)
    if discard:
        result = conn.execute(delete(jobs).where(*conditions))
    else:
        result = conn.execute(
            update(jobs).where(*conditions).values(next_attempt_at=now, updated_at=now)
        )
    return result.rowcount == 1


def pending_outbox(conn: Connection, device_id: str) -> list[dict[str, Any]]:
    rows = conn.execute(
        select(schema.outbox_jobs).where(
            schema.outbox_jobs.c.device_id == device_id,
            schema.outbox_jobs.c.state == "pending",
        )
    ).all()
    return [{"id": r._mapping["id"], "kind": r._mapping["kind"]} for r in rows]


# ---------------------------------------------------------------------------
# Egress credential helpers
# ---------------------------------------------------------------------------


def retire_active_credentials(conn: Connection, device_id: str, *, status: str, now: int) -> None:
    # The caller holds BEGIN IMMEDIATE. Resolve the unique active row first:
    # changing status removes it from the partial index used for that lookup.
    # Update by the stable WITHOUT ROWID primary key, never by scanning the
    # index being modified (the original UPDATE crashed on hosted Linux).
    current = active_egress_credential(conn, device_id)
    if current is None:
        return
    credentials = schema.egress_credentials
    conn.execute(
        update(credentials)
        .where(credentials.c.device_id == device_id, credentials.c.epoch == current["epoch"])
        .values(status=status, retired_at=now)
    )


def activate_egress_credential(conn: Connection, device_id: str, epoch: int, now: int) -> None:
    retire_active_credentials(conn, device_id, status="retired", now=now)
    conn.execute(
        schema.egress_credentials.insert().values(
            device_id=device_id,
            epoch=epoch,
            algorithm="hkdf-sha256-v1",
            status="active",
            created_at=now,
            retired_at=None,
        )
    )


def active_egress_credential(conn: Connection, device_id: str) -> dict[str, Any] | None:
    row = conn.execute(
        select(schema.egress_credentials).where(
            schema.egress_credentials.c.device_id == device_id, schema.egress_credentials.c.status == "active"
        )
    ).first()
    return dict(row._mapping) if row is not None else None


def next_credential_epoch(conn: Connection, device_id: str) -> int:
    row = conn.execute(
        select(schema.egress_credentials.c.epoch)
        .where(schema.egress_credentials.c.device_id == device_id)
        .order_by(schema.egress_credentials.c.epoch.desc())
        .limit(1)
    ).first()
    return (int(row[0]) + 1) if row is not None else 1


def new_id(prefix: str, nbytes: int = 8) -> str:
    return f"{prefix}_{secrets.token_hex(nbytes)}"
