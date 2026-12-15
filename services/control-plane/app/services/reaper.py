"""Bounded retention passes. Each table commits independently under the writer lock."""

from __future__ import annotations

import asyncio
import json
import logging

from sqlalchemy import and_, delete, exists, or_, select, tuple_, update
from sqlalchemy.exc import SQLAlchemyError

from app.db import schema as s
from app.services import bundles, ops
from app.services.store import append_audit, bump_rev, iso, now_s
from app.services.traffic_queries import retention

logger = logging.getLogger(__name__)
BATCH = 500
HOUR = 3600
DAY = 24 * HOUR


def _expire_bundles(conn, now):
    table = s.bootstrap_bundles
    pending = select(table.c.bootstrap_id).where(
        table.c.status == "issued", table.c.expires_at <= now
    ).order_by(table.c.expires_at).limit(BATCH)
    result = conn.execute(update(table).where(table.c.bootstrap_id.in_(pending)).values(
        **bundles.erase_fields(status="expired", now=now)
    ))
    if result.rowcount:
        append_audit(conn, actor_type="system", actor_id="bundle-reaper", action="bootstrap-expire",
                     target=None, result="ok", detail={"count": result.rowcount}, now=now)
    return result.rowcount


def _prune(conn, table, condition):
    keys = list(table.primary_key)
    eligible = select(*keys).where(condition).limit(BATCH)
    key = keys[0] if len(keys) == 1 else tuple_(*keys)
    return conn.execute(delete(table).where(key.in_(eligible))).rowcount


def _rules(runtime, now):
    old = now - 30 * DAY
    yield s.pairing_challenges, s.pairing_challenges.c.expires_at <= now
    yield s.sessions, s.sessions.c.expires_at <= now - HOUR
    yield s.password_tickets, s.password_tickets.c.expires_at <= now - HOUR
    yield s.inventory_documents, s.inventory_documents.c.expires_at <= now - HOUR
    yield s.host_policies, s.host_policies.c.expires_at <= now - 48 * HOUR
    yield s.idempotency_keys, s.idempotency_keys.c.expires_at <= now
    yield s.egress_join_tokens, s.egress_join_tokens.c.expires_at <= now - DAY
    yield s.rate_limit_counters, and_(
        s.rate_limit_counters.c.window_start <= now - max(runtime.settings.rate_limit.window_s, HOUR),
        or_(s.rate_limit_counters.c.blocked_until.is_(None), s.rate_limit_counters.c.blocked_until <= now),
    )
    yield s.outbox_jobs, and_(
        s.outbox_jobs.c.state == "done", s.outbox_jobs.c.updated_at <= now - runtime.settings.retention.outbox_days * DAY
    )
    yield s.bootstrap_bundles, and_(
        s.bootstrap_bundles.c.status != "issued", s.bootstrap_bundles.c.erased_at <= iso(old)
    )
    yield s.device_keys, s.device_keys.c.revoked_at <= old
    yield s.subscription_tokens, or_(s.subscription_tokens.c.revoked_at <= old, s.subscription_tokens.c.expires_at <= old)
    yield s.target_certificates, and_(
        s.target_certificates.c.revoked_at <= now - 90 * DAY, s.target_certificates.c.not_after <= now
    )
    credentials = s.egress_credentials.c
    newer = s.egress_credentials.alias()
    # The maximum epoch is also the durable HKDF high water while disabled
    # or pending. Retain that row even if every credential is revoked.
    yield s.egress_credentials, and_(
        credentials.status != "active", credentials.retired_at <= old,
        exists(select(1).where(newer.c.device_id == credentials.device_id, newer.c.epoch > credentials.epoch)),
    )
    yield s.devices, and_(s.devices.c.status == "revoked", s.devices.c.purge_after <= now)
    for width, keep in retention(runtime.settings.traffic).items():
        yield s.traffic_samples, and_(s.traffic_samples.c.width == width, s.traffic_samples.c.at < now - keep)


def _retired_pins(conn, now):
    reg = conn.execute(select(s.egress_registration)).one()
    advertised = json.loads(reg.pin_set_json)
    if not isinstance(advertised, list) or not all(isinstance(pin, str) for pin in advertised):
        return 0
    protected = {pin for pin in [*advertised, reg.spki_sha256, reg.metrics_spki_sha256] if pin}
    pins = s.egress_tls_pins.c
    return _prune(conn, s.egress_tls_pins, and_(
        pins.status == "retired", pins.retired_at <= now, pins.spki_sha256.not_in(protected)
    ))


def _paused(runtime, conn, now):
    # Recheck inside each BEGIN IMMEDIATE, including if a freeze was committed
    # while this pass was waiting for the writer or switching between tables.
    return (
        runtime.restore_env or conn.scalar(select(s.restore_state.c.quarantined))
        or (conn.scalar(select(s.maintenance.c.expires_at)) or 0) > now
    )


def reap_once(runtime, *, now=None) -> dict[str, int]:
    """Remove at most one batch per table/tier. Preserve audit logs and high waters."""
    ts = now_s() if now is None else now
    if runtime.is_quarantined() or ops.active_freeze(runtime, ts):
        return {}
    counts = {}
    steps = [("expired_bundles", _expire_bundles), ("egress_tls_pins", _retired_pins)]
    steps.extend((table.name, (table, condition)) for table, condition in _rules(runtime, ts))
    for name, step in steps:
        try:
            with runtime.db.write() as conn:
                if _paused(runtime, conn, ts):
                    break
                count = step(conn, ts) if callable(step) else _prune(conn, *step)
                if count and name == "devices":
                    bump_rev(conn, "inventory_rev", ts)
                    append_audit(conn, actor_type="system", actor_id="reaper", action="device-purge", target=None,
                                 result="ok", detail={"count": count}, now=ts)
            counts[name] = counts.get(name, 0) + count
        except (SQLAlchemyError, ValueError):
            # Never include SQL parameters, token digests or sealed blobs.
            logger.error("Retention batch failed for %s", name)
    return counts


async def run_forever(runtime) -> None:
    """Run on the UDS lifespan, including expiry checks during a backup."""
    interval = min(300, runtime.settings.traffic.cleanup_interval_s)
    loop = asyncio.get_running_loop()
    deadline = loop.time()
    while True:
        try:
            if runtime.is_quarantined() or ops.active_freeze(runtime):
                # Resume promptly when a freeze expires or quarantine ends.
                deadline = loop.time()
            elif loop.time() >= deadline:
                counts = await asyncio.to_thread(reap_once, runtime)
                deadline = loop.time() + (1 if any(n >= BATCH for n in counts.values()) else interval)
        except Exception:
            logger.error("Retention pass interrupted")
        await asyncio.sleep(1)
