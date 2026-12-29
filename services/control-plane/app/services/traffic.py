"""Single-writer, restart-safe egress collector and traffic read API."""

from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import math

from sqlalchemy import select, update
from sqlalchemy.dialects.sqlite import insert
from sqlalchemy.exc import SQLAlchemyError

from app.db import schema
from app.domain.crypto import B64URL43_RE
from app.services import traffic_data
from app.services.ops import active_freeze
from app.services.secrets import SecretsError
from app.services.store import bump_rev, get_setting, now_s, set_setting
from app.services.traffic_queries import latest_body, overview, query, retention
from app.services.traffic_transport import Endpoint, MetricsError

__all__ = ["collect_forever", "ingest", "overview", "poll_once", "query"]

logger = logging.getLogger(__name__)


def _registration(runtime, conn, ts):
    if runtime.restore_env or not runtime.settings.egress.enabled:
        return None
    if conn.scalar(select(schema.restore_state.c.quarantined)):
        return None
    if (conn.scalar(select(schema.maintenance.c.expires_at)) or 0) > ts:
        return None
    return conn.execute(select(schema.egress_registration).where(
        schema.egress_registration.c.phase.in_(("active", "degraded"))
    )).first()


def _endpoint(runtime, row):
    if not row.metrics_spki_sha256 or not B64URL43_RE.fullmatch(row.metrics_spki_sha256):
        raise MetricsError("metrics_pin_missing")
    try:
        ip = ipaddress.IPv4Address(json.loads(row.addresses_json)[0])
        if ip not in ipaddress.ip_network(runtime.settings.mesh.cidrs[0]):
            raise ValueError
        if not row.node_id or not row.registered_at or not row.metrics_port or row.metrics_url != f"https://{ip}:{row.metrics_port}/traffic":
            raise ValueError
        return Endpoint(str(ip), row.metrics_port, row.metrics_spki_sha256, row.node_id, row.registered_at)
    except (ValueError, TypeError, IndexError, KeyError):
        raise MetricsError("metrics_endpoint") from None


def _health(conn, row, ts, error=None):
    phase = "degraded" if error else "active"
    if error and row.phase == phase and row.last_error == error:
        return None
    conn.execute(update(schema.egress_registration).where(schema.egress_registration.c.id == 1)
                 .values(phase=phase, last_health_at=ts, last_error=error, updated_at=ts))
    # The final profile embeds egress.phase. Invalidate only on a transition.
    if row.phase != phase:
        bump_rev(conn, "subscription_rev", ts)


def _cleanup(conn, config, now):
    if get_setting(conn, "traffic_next_cleanup", 0) > now:
        return
    more = False
    for width, keep in retention(config).items():
        result = conn.exec_driver_sql(
            """DELETE FROM traffic_samples WHERE (width, at, device_id, source) IN
               (SELECT width, at, device_id, source FROM traffic_samples
                WHERE width = ? AND at < ? ORDER BY at LIMIT 2048)""", (width, now - keep)
        )
        more |= result.rowcount == 2048
    set_setting(conn, "traffic_next_cleanup", now if more else now + config.cleanup_interval_s, now)


def ingest(runtime, packet: bytes | dict, *, now=None, expected: Endpoint | None = None) -> int | None:
    """Commit all accepted packets, tiers, baselines and latest under one BEGIN IMMEDIATE."""
    ts = now_s() if now is None else now
    samples, cycle = traffic_data.decode(packet, ts, runtime.settings.egress.max_backfill)
    config = runtime.settings.traffic
    with runtime.db.write() as conn:
        row = _registration(runtime, conn, ts)
        if row is None:
            return None
        endpoint = _endpoint(runtime, row)
        if expected is not None and endpoint != expected:
            return None
        since = (row.registered_at or 0) // 2 * 2
        samples = [sample for sample in samples if sample["at"] >= since]
        if not samples:
            return None
        at, diagnostics = traffic_data.save_batch(conn, samples, endpoint, ts)
        if at is not None:
            body = latest_body(conn, config, at, cycle, row.transport, since=since)
            conn.execute(insert(schema.traffic_latest).prefix_with("OR REPLACE").values(
                id=1, at=at, received_at=ts, body=json.dumps(body, separators=(",", ":"))
            ))
            if diagnostics:
                set_setting(conn, "traffic_last_gap", diagnostics, ts)
        _cleanup(conn, config, ts)
        if ts - samples[-1]["at"] > runtime.settings.egress.stale_after_s:
            _health(conn, row, ts, "metrics_stale")
        elif at is not None:
            _health(conn, row, ts)
    return at


def _failure(runtime, previous, error):
    ts = now_s()
    with runtime.db.write() as conn:
        row = _registration(runtime, conn, ts)
        if row is None or row != previous:
            return
        _cleanup(conn, runtime.settings.traffic, ts)
        _health(conn, row, ts, error)


def _poll_target(runtime):
    if not runtime.settings.egress.enabled or runtime.is_quarantined() or active_freeze(runtime):
        return None
    with runtime.db.read() as conn:
        row = _registration(runtime, conn, now_s())
    return row


def _metrics_token(runtime):
    token = runtime.secrets.read_egress_metrics_token()
    if not token or token == runtime.secrets.read_egress_service_token():
        raise MetricsError("metrics_credentials")
    return token


def _pending_kicks(runtime):
    # Only the UDS app owns this worker. Never take a SQLite write lock on
    # an idle tick or hold a read snapshot while waiting for the proxy.
    jobs = schema.outbox_jobs
    ts = now_s()
    with runtime.db.read() as conn:
        batch = conn.execute(
            select(jobs.c.id, jobs.c.device_id, jobs.c.payload_json, jobs.c.attempts, jobs.c.created_at)
            .where(jobs.c.state == "pending", jobs.c.kind == "egress_kick", jobs.c.next_attempt_at <= ts)
            .order_by(jobs.c.next_attempt_at, jobs.c.id).limit(32)
        ).all()
        row = _registration(runtime, conn, ts) if batch else None
    return row, batch


def _finish_kicks(runtime, row, batch, error):
    ts = now_s()
    jobs = schema.outbox_jobs
    with runtime.db.write() as conn:
        current = _registration(runtime, conn, ts)
        if current is None or _endpoint(runtime, current) != _endpoint(runtime, row):
            return
        for job in batch:
            # HY2's command auth can finish after /online was read. Kick
            # immediately, then confirm once outside the 3 s helper timeout.
            verify_at = job.created_at + 4
            retry_at = verify_at if ts < verify_at else None
            if error:
                retry_at = ts + (1 if error == "kick_pending" else min(300, 2 ** min(job.attempts + 1, 9)))
            conn.execute(
                update(jobs).where(jobs.c.id == job.id, jobs.c.state == "pending", jobs.c.attempts == job.attempts)
                .values(
                    attempts=job.attempts + 1, updated_at=ts, state="pending" if retry_at else "done",
                    next_attempt_at=retry_at, last_error=error,
                )
            )


async def dispatch_kicks(runtime) -> None:
    row, batch = await asyncio.to_thread(_pending_kicks, runtime)
    if row is None:
        return
    # Old jobs and pre-upgrade connections have a bare device id. No new
    # auth uses it. An unacknowledged batch can safely be replayed as-is.
    ids = set()
    for job in batch:
        ids.add(job.device_id)
        generation = json.loads(job.payload_json).get("generation")
        if generation:
            ids.add(f"{job.device_id}~{generation}")
    error = None
    try:
        endpoint = _endpoint(runtime, row)
        token = await asyncio.to_thread(_metrics_token, runtime)
        await runtime.egress_metrics.kick(
            endpoint, token, min(3.5, runtime.settings.egress.timeout_s), json.dumps(sorted(ids)).encode()
        )
    except (MetricsError, SecretsError, OSError, UnicodeError) as exc:
        error = "kick_pending" if isinstance(exc, MetricsError) and str(exc) == "kick_pending" else "kick_unconfirmed"
    await asyncio.to_thread(_finish_kicks, runtime, row, batch, error)


async def kick_forever(runtime) -> None:
    # Independent of sampling and Headscale health, design 02 outbox cadence.
    while True:
        try:
            await dispatch_kicks(runtime)
        except Exception:
            logger.error("Egress session cleanup failed")
        await asyncio.sleep(1)


async def poll_once(runtime) -> int | None:
    """No network activity while disabled, pending, frozen or quarantined."""
    row = await asyncio.to_thread(_poll_target, runtime)
    if row is None:
        return None
    try:
        endpoint = _endpoint(runtime, row)
        token = await asyncio.to_thread(_metrics_token, runtime)
        packet = await runtime.egress_metrics.fetch(
            endpoint, token, min(3.5, runtime.settings.egress.timeout_s)
        )
        return await asyncio.to_thread(ingest, runtime, packet, expected=endpoint)
    except MetricsError as exc:
        await asyncio.to_thread(_failure, runtime, row, str(exc))
    except (SecretsError, OSError, UnicodeError):
        await asyncio.to_thread(_failure, runtime, row, "metrics_credentials")
    return None


async def collect_forever(runtime, on_sample=None) -> None:
    """Single-flight monotonic schedule. Missed ticks recover through the egress ring."""
    interval = runtime.settings.traffic.collector_interval_s
    loop = asyncio.get_running_loop()
    deadline = loop.time()
    while True:
        try:
            at = await poll_once(runtime)
            if at is not None and on_sample is not None:
                await on_sample(at)
        except SQLAlchemyError:
            logger.error("Traffic batch rolled back")
        except Exception:
            # Neither upstream errors nor SQL parameters belong in logs.
            logger.error("Traffic collector tick failed")
        deadline += max(1, math.floor((loop.time() - deadline) / interval) + 1) * interval
        await asyncio.sleep(max(0, deadline - loop.time()))
