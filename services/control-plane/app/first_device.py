"""Local first-client issuance. No admin session or additional HTTP listener."""

from __future__ import annotations

import secrets

from sqlalchemy import select

from app.db import schema
from app.errors import ProblemError
from app.services import bundles, devices, ops
from app.services.store import append_audit, get_setting, now_s, set_setting


def _check_install(runtime, conn, now: int) -> None:
    if ops.quarantined_in(runtime, conn):
        raise ProblemError("restore_quarantined")
    if ops.frozen_in(conn, now):
        raise ProblemError("maintenance_in_progress")
    control = devices.get_device_row(conn, "dev_control")
    if not (control and control["id"] == "dev_control" and control["kind"] == "infrastructure"
            and control["status"] == "active" and control["ipv4"]):
        raise ProblemError("device_state_invalid")


def _other_client(conn, first_id: str | None) -> bool:
    d = schema.devices.c
    return conn.scalar(select(d.id).where(d.kind.in_(devices.TARGET_KINDS), d.id != first_id).limit(1)) is not None


async def issue_first_device(runtime, name: str, platform: str) -> bytes:
    """Reserve one pending client. Retries recover the original sealed bytes."""
    rid = "first-" + secrets.token_hex(12)
    now = now_s()
    with runtime.db.write() as conn:
        _check_install(runtime, conn, now)
        did = get_setting(conn, "first_device_id")
        if _other_client(conn, did):
            raise ProblemError("conflict")
        if did is None:
            device = devices.create_device(runtime, conn, {
                "name": name, "kind": "client", "platform": platform,
            }, now, rid)
            did = device["id"]
            set_setting(conn, "first_device_id", did, now)
        snapshot = devices.get_device_row(conn, did)
        if not (snapshot and snapshot["id"] == did and snapshot["kind"] == "client"
                and snapshot["name"] == name and snapshot["platform"] == platform
                and snapshot["status"] == "pending" and not snapshot["headscale_node_id"]):
            raise ProblemError("conflict")
        b = schema.bootstrap_bundles.c
        existing = conn.scalar(select(b.bootstrap_id).where(
            b.device_id == did, b.purpose == "enroll", b.status == "issued", b.expires_at > now,
        ))
        if not existing and (snapshot["preauth_expires_at"] or 0) > now:
            # A consumed bundle may already be joining. Do not rotate its token.
            raise ProblemError("device_state_invalid")

    if existing:
        bootstrap_id = existing
    else:
        # The normal enrollment path owns Headscale compensation, signing,
        # token rotation and sealing. Never hold a DB lock across the network.
        async with devices.prepare_action(runtime, snapshot, "enroll", now) as prepared:
            with runtime.db.write() as conn:
                now = now_s()
                _check_install(runtime, conn, now)
                if devices.get_device_row(conn, did) != snapshot or _other_client(conn, did):
                    raise ProblemError("conflict")
                result = devices.action_enroll(runtime, conn, snapshot, {}, now, rid, **prepared)
                bootstrap_id = result["bootstrap_id"]
                append_audit(conn, actor_type="system", actor_id="meshctl", action="first-device",
                             target=did, result="ok", request_id=rid, now=now)

    # Read back the committed, signature-checked bytes, also on the first call.
    raw = bundles.get_public_bundle(runtime, bootstrap_id)
    if raw is None:
        raise ProblemError("bootstrap_invalid")
    return raw
