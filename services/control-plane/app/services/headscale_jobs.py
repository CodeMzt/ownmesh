"""Single-process dispatch of durable Headscale compensation and revocation jobs."""

from __future__ import annotations

import asyncio
import json
import logging
from contextlib import asynccontextmanager, suppress

from sqlalchemy import select, update

from app.adapters.headscale import HeadscaleClient
from app.db import schema
from app.errors import ProblemError
from app.services.ops import active_freeze
from app.services.store import OUTBOX_CLAIM_LEASE_S, now_s

logger = logging.getLogger(__name__)


async def _run_job(runtime, job: dict) -> None:
    adapter = runtime.headscale
    payload = json.loads(job["payload_json"])
    user = payload.get("user")
    preauth_id = payload.get("preauth_id")
    did = job["device_id"]
    if job["kind"] == "headscale_expire":
        with runtime.db.read() as conn:
            keep_id = conn.scalar(
                select(schema.devices.c.headscale_preauth_id).where(
                    schema.devices.c.id == did, schema.devices.c.status == "pending"
                )
            )
        await adapter.expire_preauth(user, preauth_id, orphan_expiry=payload.get("orphan_expiry"), keep_id=keep_id)
        return

    node_id = payload.get("node_id")
    if node_id:
        if not user:
            raise ProblemError("headscale_conflict")
        node = await adapter.get_node(node_id, include_expired=True)
        if node and node["user"] != user:
            raise ProblemError("headscale_conflict")
    elif preauth_id and user:
        # A device can be revoked between joining and local address adoption.
        await adapter.expire_preauth(user, preauth_id)
        node = await adapter.node_for_device(did, user=user)
        if node and node["preauth_id"] != preauth_id:
            raise ProblemError("headscale_conflict")
    else:
        # No Headscale identity (e.g. a proxy-only device).
        return
    if node:
        await adapter.delete_node(node["id"])


async def dispatch_headscale(runtime, *, now: int | None = None) -> bool:
    """Process one due job. Interrupted operations remain pending and idempotent."""
    if not isinstance(runtime.headscale, HeadscaleClient) or not runtime.settings.headscale.base_url:
        return False
    if runtime.is_quarantined() or active_freeze(runtime):
        return False
    jobs = schema.outbox_jobs
    current = now_s() if now is None else now
    claimed: dict | None = None
    with runtime.db.write() as conn:
        row = conn.execute(
            select(jobs)
            .where(
                jobs.c.state == "pending",
                jobs.c.kind.in_(("headscale_delete_node", "headscale_expire")),
                jobs.c.next_attempt_at <= current,
            )
            .order_by(jobs.c.next_attempt_at, jobs.c.id)
            .limit(1)
        ).first()
        if row is None:
            return False
        job = dict(row._mapping)
        did = job["device_id"]
        if did in runtime.enrolling or did in runtime.cleaning_headscale:
            return False
        claimed_until = current + OUTBOX_CLAIM_LEASE_S
        attempts = int(job["attempts"] or 0) + 1
        result = conn.execute(
            update(jobs)
            .where(
                jobs.c.id == job["id"],
                jobs.c.state == "pending",
                jobs.c.next_attempt_at == job["next_attempt_at"],
                jobs.c.attempts == job["attempts"],
            )
            .values(
                next_attempt_at=claimed_until,
                attempts=attempts,
                updated_at=current,
            )
        )
        if result.rowcount != 1:
            return False
        claimed = {
            **job,
            "next_attempt_at": claimed_until,
            "attempts": attempts,
            "updated_at": current,
        }
    did = claimed["device_id"]
    runtime.cleaning_headscale.add(did)
    try:
        error = None
        try:
            await _run_job(runtime, claimed)
        except ProblemError as exc:
            error = exc.code
        except (ValueError, TypeError, KeyError, AttributeError):
            error = "invalid_cleanup_payload"
        finished = now_s() if now is None else now
        with runtime.db.write() as conn:
            conn.execute(
                update(jobs)
                .where(
                    jobs.c.id == claimed["id"],
                    jobs.c.state == "pending",
                    jobs.c.next_attempt_at == claimed["next_attempt_at"],
                    jobs.c.attempts == claimed["attempts"],
                )
                .values(
                    state="pending" if error else "done",
                    next_attempt_at=(
                        finished + min(300, 2 ** min(claimed["attempts"], 9)) if error else None
                    ),
                    last_error=error,
                    updated_at=finished,
                )
            )
    finally:
        runtime.cleaning_headscale.discard(did)
    return True


async def _worker(runtime) -> None:
    while True:
        try:
            if await dispatch_headscale(runtime):
                await asyncio.sleep(0)
                continue
        except Exception:
            # Avoid exception text as it may contain upstream or SQL data.
            logger.error("Headscale outbox dispatch failed")
        await asyncio.sleep(2)


@asynccontextmanager
async def headscale_lifespan(app):
    runtime = app.state.runtime
    if not isinstance(runtime.headscale, HeadscaleClient) or not runtime.settings.headscale.base_url:
        yield
        return
    async with runtime.headscale:
        task = asyncio.create_task(_worker(runtime))
        try:
            yield
        finally:
            task.cancel()
            with suppress(asyncio.CancelledError):
                await task
