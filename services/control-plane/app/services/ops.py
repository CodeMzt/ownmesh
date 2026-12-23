"""Operational state: maintenance freeze, egress join tokens, restore quarantine."""

from __future__ import annotations

import hashlib
import hmac
import secrets
from typing import Any

from sqlalchemy import select, update

from app.db import schema
from app.errors import ProblemError
from app.services.store import (
    append_audit,
    bump_rev,
    delete_setting,
    get_rev,
    get_setting,
    iso,
    now_s,
    set_setting,
)

FREEZE_HEX_RE = __import__("re").compile(r"^[0-9a-f]{32}$")


def bearer_ok(authorization: str | None, expected: str | None) -> bool:
    """Constant-time bearer comparison; a missing expected token never matches."""

    if not expected or not authorization:
        return False
    prefix = "Bearer "
    if not authorization.startswith(prefix):
        return False
    supplied = authorization[len(prefix) :]
    return hmac.compare_digest(supplied.encode("utf-8"), expected.encode("utf-8"))


# ---------------------------------------------------------------------------
# Maintenance freeze
# ---------------------------------------------------------------------------


def _freeze_row(conn) -> dict[str, Any] | None:
    row = conn.execute(select(schema.maintenance).where(schema.maintenance.c.id == 1)).first()
    return dict(row._mapping) if row is not None else None


def _is_active(row: dict[str, Any] | None, now: int) -> bool:
    return bool(row and row.get("freeze_id") and row.get("expires_at") is not None and int(row["expires_at"]) > now)


def quarantined_in(runtime, conn) -> bool:
    """Recheck on the writer connection after remote I/O."""
    return runtime.restore_env or bool(conn.scalar(
        select(schema.restore_state.c.quarantined).where(schema.restore_state.c.id == 1)
    ))


def frozen_in(conn, now: int) -> bool:
    return _is_active(_freeze_row(conn), now)


def _clear_freeze_tx(conn, row: dict[str, Any], *, reason: str, action: str, now: int, request_id: str = "") -> None:
    conn.execute(
        update(schema.maintenance)
        .where(schema.maintenance.c.id == 1)
        .values(freeze_id=None, expires_at=None, updated_at=now)
    )
    delete_setting(conn, "maintenance_freeze")
    append_audit(
        conn,
        actor_type="system" if reason != "thaw" else "admin",
        actor_id="ops" if reason == "thaw" else "system",
        action=action,
        target=None,
        result="ok",
        detail={"freeze_id": row.get("freeze_id"), "reason": reason},
        request_id=request_id,
        now=now,
    )


def active_freeze(runtime, now: int | None = None) -> dict[str, Any] | None:
    """Return the active freeze (auto-clearing an expired one with audit)."""

    ts = now_s() if now is None else now
    with runtime.db.read() as conn:
        row = _freeze_row(conn)
    if row is None or not row.get("freeze_id"):
        return None
    if int(row["expires_at"]) > ts:
        return {
            "freeze_id": row["freeze_id"],
            "expires_at": int(row["expires_at"]),
            "expires_at_iso": iso(int(row["expires_at"])),
        }
    # A renewal may have committed while we waited for the writer. Only
    # the row inside this transaction determines the final publication gate.
    active = None
    with runtime.db.write(on_commit=lambda: setattr(runtime.hub, "suspended", active is not None)) as conn:
        current = _freeze_row(conn)
        if _is_active(current, ts):
            active = {
                "freeze_id": current["freeze_id"],
                "expires_at": int(current["expires_at"]),
                "expires_at_iso": iso(int(current["expires_at"])),
            }
        elif current and current.get("freeze_id"):
            _clear_freeze_tx(conn, current, reason="expired", action="maintenance-freeze-expired", now=ts)
    return active


def high_water(conn) -> dict[str, Any]:
    subjects = {
        row[0]: int(row[1])
        for row in conn.execute(
            select(schema.subject_inventory_state.c.subject_device_id, schema.subject_inventory_state.c.last_sequence)
        ).all()
    }
    targets = {
        row[0]: int(row[1])
        for row in conn.execute(select(schema.targets.c.device_id, schema.targets.c.certificate_revision)).all()
    }
    from app.db.migrate import head_revision

    return {
        "subjects": subjects,
        "targets": targets,
        "inventory_rev": get_rev(conn, "inventory_rev"),
        "schema_version": head_revision(),
    }


def freeze(runtime, freeze_id: str, ttl_s: int | None, *, request_id: str = "", now: int | None = None) -> dict[str, Any]:
    ts = now_s() if now is None else now
    if runtime.enrolling or runtime.cleaning_headscale:
        raise ProblemError("conflict", "Headscale mutation in progress", retry_after_s=1)
    if not isinstance(freeze_id, str) or not FREEZE_HEX_RE.fullmatch(freeze_id):
        raise ProblemError("invalid_request", "freeze_id must be 32 lowercase hex")
    ttl = 600 if ttl_s is None else int(ttl_s)
    if not 60 <= ttl <= 600:
        raise ProblemError("validation_failed", "ttl_s must be between 60 and 600")
    with runtime.db.write(on_commit=lambda: setattr(runtime.hub, "suspended", True)) as conn:
        row = _freeze_row(conn)
        if _is_active(row, ts):
            if row["freeze_id"] != freeze_id:
                raise ProblemError("conflict", "a different maintenance freeze is active")
            new_expiry = ts + ttl
        else:
            if row and row.get("freeze_id"):
                _clear_freeze_tx(conn, row, reason="expired", action="maintenance-freeze-expired", now=ts)
            new_expiry = ts + ttl
            conn.execute(
                update(schema.maintenance)
                .where(schema.maintenance.c.id == 1)
                .values(freeze_id=freeze_id, expires_at=new_expiry, created_at=ts, updated_at=ts)
            )
            conn.execute(
                update(schema.maintenance)
                .where(schema.maintenance.c.id == 1, schema.maintenance.c.created_at.is_(None))
                .values(created_at=ts)
            )
        conn.execute(
            update(schema.maintenance)
            .where(schema.maintenance.c.id == 1)
            .values(freeze_id=freeze_id, expires_at=new_expiry, updated_at=ts)
        )
        set_setting(conn, "maintenance_freeze", {"freeze_id": freeze_id, "expires_at": new_expiry}, ts)
        append_audit(
            conn,
            actor_type="admin",
            actor_id="ops",
            action="maintenance-freeze",
            target=None,
            result="ok",
            detail={"freeze_id": freeze_id, "expires_at": iso(new_expiry)},
            request_id=request_id,
            now=ts,
        )
        hw = high_water(conn)
    return {
        "freeze_id": freeze_id,
        "expires_at": iso(new_expiry),
        "inventory_rev": hw["inventory_rev"],
        "high_water": {"subjects": hw["subjects"], "targets": hw["targets"]},
        "schema_version": hw["schema_version"],
    }


def thaw(runtime, freeze_id: str, *, request_id: str = "", now: int | None = None) -> dict[str, Any]:
    ts = now_s() if now is None else now
    if not isinstance(freeze_id, str) or not FREEZE_HEX_RE.fullmatch(freeze_id):
        raise ProblemError("invalid_request", "freeze_id must be 32 lowercase hex")
    with runtime.db.write(on_commit=lambda: setattr(runtime.hub, "suspended", False)) as conn:
        row = _freeze_row(conn)
        was_frozen = False
        if _is_active(row, ts):
            if row["freeze_id"] != freeze_id:
                raise ProblemError("conflict", "freeze_id does not match the active maintenance freeze")
            _clear_freeze_tx(conn, row, reason="thaw", action="maintenance-thaw", now=ts, request_id=request_id)
            was_frozen = True
        elif row and row.get("freeze_id"):
            # Already expired: clearing is idempotent.
            _clear_freeze_tx(conn, row, reason="expired", action="maintenance-freeze-expired", now=ts, request_id=request_id)
        # Unknown/already-cleared freeze_id: idempotent success.
    return {"thawed": True, "was_frozen": was_frozen, "freeze_id": freeze_id}


# ---------------------------------------------------------------------------
# Egress join tokens
# ---------------------------------------------------------------------------


def create_egress_join_token(runtime, *, request_id: str = "", now: int | None = None) -> dict[str, Any]:
    ts = now_s() if now is None else now
    from app.domain.crypto import random_token

    token = random_token(32)
    token_hash = hashlib.sha256(token.encode("ascii")).digest()
    expires = ts + 900
    with runtime.db.write() as conn:
        conn.execute(
            schema.egress_join_tokens.insert().values(
                token_hash=token_hash,
                created_at=ts,
                expires_at=expires,
                consumed_at=None,
                consumed_request_id=None,
            )
        )
        append_audit(
            conn,
            actor_type="service",
            actor_id="ops",
            action="egress-join-token",
            target=None,
            result="ok",
            detail={"expires_at": iso(expires)},
            request_id=request_id,
            now=ts,
        )
    return {"token": token, "expires_at": iso(expires)}


# ---------------------------------------------------------------------------
# Restore quarantine (minimal M0.5 surface)
# ---------------------------------------------------------------------------


def enter_quarantine(
    db,
    *,
    backup_id: str = "backup_" + secrets.token_hex(8),
    restore_id: str | None = None,
    now: int | None = None,
) -> dict[str, Any]:
    """Record restore quarantine state (host-side restore helper calls this)."""

    ts = now_s() if now is None else now
    rid = restore_id or ("restore_" + secrets.token_hex(8))
    from app.db.migrate import head_revision

    with db.write() as conn:
        inv_rev = get_rev(conn, "inventory_rev")
        existing = conn.execute(select(schema.restore_state.c.id).where(schema.restore_state.c.id == 1)).first()
        values = dict(
            id=1,
            restore_id=rid,
            backup_id=backup_id,
            manifest_json="{}",
            schema_version=head_revision(),
            inventory_rev=inv_rev,
            quarantined=1,
            restored_at=ts,
            reconciled_at=None,
            reconciliation_json=None,
        )
        if existing is None:
            conn.execute(schema.restore_state.insert().values(**values))
        else:
            conn.execute(update(schema.restore_state).where(schema.restore_state.c.id == 1).values(**values))
        append_audit(
            conn,
            actor_type="system",
            actor_id="restore",
            action="restore-quarantine",
            target=backup_id,
            result="ok",
            detail={"restore_id": rid},
            now=ts,
        )
    return restore_status(db, env_override=False)


def restore_status(db, *, env_override: bool = False) -> dict[str, Any]:
    from app.db.migrate import INITIAL_REVISION

    with db.read() as conn:
        row = conn.execute(select(schema.restore_state).where(schema.restore_state.c.id == 1)).first()
    if row is None:
        return {
            "quarantined": bool(env_override),
            "schema_version": INITIAL_REVISION,
            "inventory_rev": None,
        }
    m = row._mapping
    out: dict[str, Any] = {
        "quarantined": bool(m["quarantined"]) or bool(env_override),
        "restore_id": m["restore_id"],
        "backup_id": m["backup_id"],
        "restored_at": iso(int(m["restored_at"])),
        "reconciled_at": iso(int(m["reconciled_at"])) if m["reconciled_at"] is not None else None,
        "schema_version": m["schema_version"],
        "inventory_rev": int(m["inventory_rev"]),
    }
    return out


def clear_quarantine(runtime, *, now: int | None = None) -> dict[str, Any]:
    """Minimal ``restore --quarantine`` reconciliation for M0.5.

    Clears quarantine, revokes sessions/keys/tokens, supersedes and erases every
    issued bootstrap bundle, and advances the master-key epoch so fresh
    enrollment bundles are required. Full credential/key rotation remains a
    host-side ``meshctl restore --quarantine`` responsibility.
    """

    ts = now_s() if now is None else now
    from app.services.bundles import supersede_all_issued_bundles

    with runtime.db.write() as conn:
        row = conn.execute(select(schema.restore_state).where(schema.restore_state.c.id == 1)).first()
        if row is None or not row._mapping["quarantined"]:
            # still erase any stray issued bundles to be safe
            pass
        epoch = int(get_setting(conn, "master_key_epoch", 1)) + 1
        set_setting(conn, "master_key_epoch", epoch, ts)
        erased = supersede_all_issued_bundles(conn, ts, reason="restore-reconciliation")
        conn.execute(
            update(schema.sessions).where(schema.sessions.c.revoked_at.is_(None)).values(revoked_at=ts)
        )
        conn.execute(
            update(schema.pairing_challenges)
            .where(schema.pairing_challenges.c.consumed_at.is_(None))
            .values(consumed_at=ts)
        )
        conn.execute(
            update(schema.device_keys).where(schema.device_keys.c.revoked_at.is_(None)).values(revoked_at=ts)
        )
        conn.execute(
            update(schema.subscription_tokens)
            .where(schema.subscription_tokens.c.revoked_at.is_(None))
            .values(revoked_at=ts)
        )
        # Materialize the active primary keys before changing partial-index membership.
        creds = schema.egress_credentials
        active = conn.execute(select(creds.c.device_id, creds.c.epoch).where(creds.c.status == "active")).all()
        if active:
            conn.exec_driver_sql(
                "UPDATE egress_credentials SET status='revoked', retired_at=? WHERE device_id=? AND epoch=?",
                [(ts, row.device_id, row.epoch) for row in active],
            )
        if row is not None:
            conn.execute(
                update(schema.restore_state)
                .where(schema.restore_state.c.id == 1)
                .values(
                    quarantined=0,
                    reconciled_at=ts,
                    reconciliation_json='{"mode":"minimal-m0.5","bundle_blobs_erased":true}',
                )
            )
        bump_rev(conn, "subscription_rev", ts)
        append_audit(
            conn,
            actor_type="system",
            actor_id="restore",
            action="restore-reconcile",
            target=None,
            result="ok",
            detail={"master_key_epoch": epoch, "bundles_erased": erased, "mode": "minimal-m0.5"},
            now=ts,
        )
    runtime.restore_env = False
    return restore_status(runtime.db, env_override=False)
