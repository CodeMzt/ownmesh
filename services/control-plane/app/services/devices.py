"""Device lifecycle, actions, target eligibility and certificate issuance."""

from __future__ import annotations

import ipaddress
import secrets
from collections.abc import Mapping
from contextlib import asynccontextmanager
from typing import Any

from sqlalchemy import Select, delete, select, update

from app.adapters.headscale import HeadscaleClient, PreauthSubmission, user_for_device
from app.db import schema
from app.domain.crypto import (
    DEVICE_NAME_RE,
    SSH_FINGERPRINT_RE,
    b64url_encode,
    canonical_json,
    random_token,
    sha256_bytes,
)
from app.errors import ProblemError
from app.services.bundles import issue_bundle, supersede_open_bundles
from app.services.egress import effective_preference, egress_preferences, egress_state
from app.services.store import (
    ENROLL_INTENT_NOT_BEFORE_S,
    activate_egress_credential,
    active_egress_credential,
    append_audit,
    bump_rev,
    consume_outbox_intent,
    enqueue_outbox,
    iso,
    next_credential_epoch,
    release_outbox_intent,
    retire_active_credentials,
)

OVERLAY_KINDS = ("client", "target", "infrastructure")
TARGET_KINDS = ("client", "target")
ACTIONS = (
    "enroll",
    "recheck",
    "set-egress",
    "rename",
    "disable",
    "enable",
    "reset-enrollment",
    "rotate-token",
    "rotate-credential",
    "revoke",
    "enroll-target",
    "rotate-host-key",
    "issue-certificate",
)
FRESH_ACTIONS = (
    "enroll",
    "disable",
    "enable",
    "reset-enrollment",
    "rotate-token",
    "rotate-credential",
    "revoke",
    "enroll-target",
    "rotate-host-key",
    "issue-certificate",
)
WRITE_ACTIONS = ("recheck", "set-egress", "rename")
CERT_VALIDITY_S = 180 * 86400


# ---------------------------------------------------------------------------
# Lookup / projections
# ---------------------------------------------------------------------------


def get_device_row(conn, ref: str) -> dict[str, Any] | None:
    row = conn.execute(select(schema.devices).where(schema.devices.c.id == ref)).first()
    if row is None:
        row = conn.execute(select(schema.devices).where(schema.devices.c.name == ref)).first()
    return dict(row._mapping) if row is not None else None


def source_eligible(device: Mapping[str, Any]) -> bool:
    return device["status"] == "active" and device["kind"] in TARGET_KINDS


def target_row(conn, device_id: str) -> dict[str, Any] | None:
    row = conn.execute(select(schema.targets).where(schema.targets.c.device_id == device_id)).first()
    return dict(row._mapping) if row is not None else None


def target_eligible(conn, device: dict[str, Any]) -> bool:
    if device["status"] != "active" or device["kind"] not in TARGET_KINDS:
        return False
    trow = target_row(conn, device["id"])
    return bool(trow and trow.get("ssh_host_fingerprint"))


def with_grant(query: Select, source_id: str) -> Select:
    # Keep the source restriction in ON: an absent rule is a denial, not a missing device.
    rules = schema.access_rules.c
    return query.add_columns(rules.remote, rules.files, rules.clipboard).outerjoin_from(
        schema.devices, schema.access_rules, (schema.devices.c.id == rules.target_id) & (rules.source_id == source_id)
    )


def grant_from_row(row: Mapping[str, Any] | None) -> dict[str, Any]:
    if row is None or row["remote"] is None:
        return {"remote": "deny", "files": "deny", "clipboard": False}
    return {"remote": row["remote"], "files": row["files"], "clipboard": bool(row["clipboard"])}


def effective_grant(conn, source_id: str, target_id: str) -> dict[str, Any]:
    row = conn.execute(
        select(schema.access_rules).where(
            schema.access_rules.c.source_id == source_id, schema.access_rules.c.target_id == target_id
        )
    ).mappings().first()
    return grant_from_row(row)


def _exit_choices(runtime, conn) -> tuple[str, ...]:
    return egress_preferences(runtime.settings, egress_state(conn)) if runtime.settings.egress.enabled else ()


def list_devices(runtime, conn, caller_id: str) -> list[dict[str, Any]]:
    targets = schema.targets.c
    query = (
        select(schema.devices, targets.transport, targets.ssh_host_fingerprint, targets.certificate_revision)
        .outerjoin(schema.targets, schema.devices.c.id == targets.device_id)
        .where(schema.devices.c.status != "revoked")
        .order_by(schema.devices.c.display_order, schema.devices.c.id)
    )
    choices = _exit_choices(runtime, conn)
    result = []
    for row in conn.execute(with_grant(query, caller_id)).mappings():
        device = dict(row)
        access = grant_from_row(row) if caller_id != device["id"] else None
        target = row if row["transport"] is not None else None
        result.append(_device_json(device, target, access, runtime.device_online(device), choices))
    return result


def device_to_json(
    runtime,
    conn,
    device: dict[str, Any],
    *,
    caller_id: str | None = None,
    online: bool = False,
) -> dict[str, Any]:
    access = effective_grant(conn, caller_id, device["id"]) if caller_id and caller_id != device["id"] else None
    return _device_json(device, target_row(conn, device["id"]), access, online, _exit_choices(runtime, conn))


def _device_json(
    device: dict[str, Any], trow: Mapping[str, Any] | None, access: dict[str, Any] | None, online: bool,
    choices: tuple[str, ...],
) -> dict[str, Any]:
    eligible = device["kind"] in TARGET_KINDS and device["status"] == "active"
    addresses = [a for a in (device.get("ipv4"), device.get("ipv6")) if a]
    out: dict[str, Any] = {
        "id": device["id"],
        "name": device["name"],
        "kind": device["kind"],
        "platform": device.get("platform") or "",
        "status": device["status"],
        "enabled": device["status"] in ("pending", "active"),
        "presentation": {
            "title": device.get("display_title") or device["name"],
            "model": device.get("display_model") or "",
            "order": int(device.get("display_order") or 0),
        },
        "addresses": addresses,
        "ipv4": device.get("ipv4"),
        "ipv6": device.get("ipv6"),
        "address_conflict": device.get("address_conflict"),
        "egress_pref": effective_preference(device, choices if eligible else ()),
        "online": bool(online),
        "last_seen": None,
        "egress": None,
        "egress_usage": None,
        "manageable": device["kind"] in ("client", "target"),
        "source_eligible": source_eligible(device),
        "target_eligible": source_eligible(device) and bool(trow and trow["ssh_host_fingerprint"]),
        "can_change_egress": eligible and len(choices) > 1,
        "access": access,
        "created_at": iso(int(device["created_at"])),
        "updated_at": iso(int(device["updated_at"])),
        "disabled_at": iso(int(device["disabled_at"])) if device.get("disabled_at") else None,
        "revoked_at": iso(int(device["revoked_at"])) if device.get("revoked_at") else None,
        "purge_after": iso(int(device["purge_after"])) if device.get("purge_after") else None,
    }
    if trow is not None:
        out["transport"] = trow["transport"]
        out["ssh_fingerprint"] = trow["ssh_host_fingerprint"]
        out["target_identity"] = {"device_id": device["id"], "revision": int(trow["certificate_revision"])}
    return out


def _audit(conn, action: str, device_id: str, result: str = "ok", *, detail=None, request_id="", now=None) -> None:
    append_audit(
        conn,
        actor_type="admin",
        actor_id="admin",
        action=action,
        target=device_id,
        result=result,
        detail=detail or {},
        request_id=request_id,
        now=now,
    )


# ---------------------------------------------------------------------------
# Create / PATCH
# ---------------------------------------------------------------------------


def _check_display_title(value: Any, field: str, *, max_len: int = 48) -> str:
    if not isinstance(value, str):
        raise ProblemError("validation_failed", f"{field} must be a string")
    cleaned = value.strip()
    if not 1 <= len(cleaned) <= max_len:
        raise ProblemError("validation_failed", f"{field} must be 1..{max_len} characters")
    if any((not ch.isprintable()) or ord(ch) < 32 for ch in cleaned):
        raise ProblemError("validation_failed", f"{field} must contain printable characters only")
    return cleaned


def create_device(runtime, conn, payload: dict[str, Any], now: int, request_id: str) -> dict[str, Any]:
    allowed = {"name", "kind", "platform", "transport", "ssh_host_fingerprint", "display"}
    extra = set(payload) - allowed
    if extra:
        raise ProblemError("validation_failed", f"unknown fields: {sorted(extra)}")
    name = payload.get("name")
    if not isinstance(name, str) or not DEVICE_NAME_RE.fullmatch(name):
        raise ProblemError("validation_failed", "name must be a lowercase slug of 2..32 characters")
    kind = payload.get("kind")
    if kind not in ("client", "target", "infrastructure", "proxy_only"):
        raise ProblemError("validation_failed", "kind must be client, target, infrastructure, or proxy_only")
    platform = payload.get("platform", "")
    if not isinstance(platform, str) or len(platform) > 32 or any(not ch.isprintable() for ch in platform):
        raise ProblemError("validation_failed", "platform must be a short printable string")
    existing = conn.execute(
        select(schema.devices.c.id).where(schema.devices.c.name == name, schema.devices.c.status != "revoked")
    ).first()
    if existing is not None:
        raise ProblemError("name_taken", "a device with this name already exists")
    display = payload.get("display") or {}
    if not isinstance(display, dict):
        raise ProblemError("validation_failed", "display must be an object")
    extra_display = set(display) - {"title", "model", "order"}
    if extra_display:
        raise ProblemError("validation_failed", f"unknown display fields: {sorted(extra_display)}")
    title = _check_display_title(display["title"], "display.title") if "title" in display else None
    model = _check_display_title(display["model"], "display.model") if "model" in display else None
    order = display.get("order", 0)
    if not isinstance(order, int) or isinstance(order, bool) or not 0 <= order <= 100000:
        raise ProblemError("validation_failed", "display.order must be a non-negative integer")
    transport = payload.get("transport")
    fingerprint = payload.get("ssh_host_fingerprint")
    if (transport is None) != (fingerprint is None):
        raise ProblemError("validation_failed", "transport and ssh_host_fingerprint must be provided together")
    if transport is not None:
        if kind not in TARGET_KINDS:
            raise ProblemError("validation_failed", "only client or target devices can be enrolled as targets")
        if transport not in ("exchange", "linux-ssh"):
            raise ProblemError("validation_failed", "transport must be exchange or linux-ssh")
        if not isinstance(fingerprint, str) or not SSH_FINGERPRINT_RE.fullmatch(fingerprint):
            raise ProblemError("validation_failed", "ssh_host_fingerprint must be SHA256:<43 base64 chars>=")
    device_id = "dev_" + secrets.token_hex(6)
    conn.execute(
        schema.devices.insert().values(
            id=device_id,
            name=name,
            kind=kind,
            platform=platform,
            status="pending",
            ipv4=None,
            ipv6=None,
            address_conflict=None,
            headscale_user=None,
            headscale_node_id=None,
            headscale_preauth_id=None,
            preauth_expires_at=None,
            egress_pref="hy2",
            display_title=title,
            display_model=model,
            display_order=order,
            created_at=now,
            updated_at=now,
            disabled_at=None,
            revoked_at=None,
            purge_after=None,
        )
    )
    if transport is not None:
        conn.execute(
            schema.targets.insert().values(
                device_id=device_id,
                transport=transport,
                ssh_host_fingerprint=fingerprint,
                certificate_revision=0,
                updated_at=now,
            )
        )
    _audit(conn, "device-create", device_id, detail={"name": name, "kind": kind}, request_id=request_id, now=now)
    row = get_device_row(conn, device_id)
    assert row is not None
    return device_to_json(runtime, conn, row)


def patch_device(runtime, conn, device: dict[str, Any], payload: dict[str, Any], now: int, request_id: str) -> dict[str, Any]:
    allowed = {"display_title", "display_model", "display_order", "egress_pref"}
    extra = set(payload) - allowed
    if extra:
        raise ProblemError("validation_failed", f"unknown fields: {sorted(extra)}")
    if not payload:
        raise ProblemError("validation_failed", "at least one field is required")
    values: dict[str, Any] = {}
    for field in ("display_title", "display_model"):
        if field in payload:
            values[field] = _check_display_title(payload[field], field)
    if "display_order" in payload:
        order = payload["display_order"]
        if not isinstance(order, int) or isinstance(order, bool) or not 0 <= order <= 100000:
            raise ProblemError("validation_failed", "display_order must be a non-negative integer")
        values["display_order"] = order
    if "egress_pref" in payload:
        pref = payload["egress_pref"]
        _validate_egress_pref(runtime, conn, device, pref)
        values["egress_pref"] = pref
        bump_rev(conn, "subscription_rev", now)
    if values:
        values["updated_at"] = now
        conn.execute(update(schema.devices).where(schema.devices.c.id == device["id"]).values(**values))
    _audit(conn, "device-update", device["id"], detail={"fields": sorted(values)}, request_id=request_id, now=now)
    row = get_device_row(conn, device["id"])
    assert row is not None
    return device_to_json(runtime, conn, row, online=runtime.device_online(row))


def _validate_egress_pref(runtime, conn, device: dict[str, Any], pref: Any) -> None:
    if pref not in ("hy2", "mesh-socks"):
        raise ProblemError("validation_failed", "egress_pref must be hy2 or mesh-socks")
    if device["kind"] not in TARGET_KINDS:
        raise ProblemError("device_state_invalid", "only overlay clients and targets select an egress preference")
    if device["status"] != "active":
        raise ProblemError("device_state_invalid", "set-egress requires an active device")
    if pref not in _exit_choices(runtime, conn):
        raise ProblemError("device_state_invalid", "requested egress transport is not available")


# ---------------------------------------------------------------------------
# Target certificates
# ---------------------------------------------------------------------------


def _validate_fingerprint(fingerprint: Any) -> str:
    if not isinstance(fingerprint, str) or not SSH_FINGERPRINT_RE.fullmatch(fingerprint):
        raise ProblemError("validation_failed", "ssh_host_fingerprint must be SHA256:<43 base64 chars>=")
    return fingerprint


def issue_target_certificate(
    runtime,
    conn,
    device: dict[str, Any],
    trow: dict[str, Any],
    *,
    now: int,
    request_id: str,
    action: str,
) -> dict[str, Any]:
    addresses = [a for a in (device.get("ipv4"), device.get("ipv6")) if a]
    if not device.get("ipv4"):
        raise ProblemError("device_state_invalid", "target has no adopted overlay address")
    if not trow.get("ssh_host_fingerprint"):
        raise ProblemError("device_state_invalid", "target has no pinned SSH host key")
    revision = int(trow.get("certificate_revision") or 0) + 1
    if revision > 9007199254740991:
        raise ProblemError("conflict", "certificate revision high-water exhausted")
    certificate_id = secrets.token_hex(16)
    not_before = now
    not_after = now + CERT_VALIDITY_S
    document: dict[str, Any] = {
        "v": 1,
        "target_id": device["id"],
        "addresses": addresses,
        "transport": trow["transport"],
        "ssh_host_fingerprint": trow["ssh_host_fingerprint"],
        "not_before": iso(not_before),
        "not_after": iso(not_after),
        "revision": revision,
        "certificate_id": certificate_id,
    }
    kid, signature = runtime.keys.sign_target_certificate(conn, document)
    conn.execute(
        update(schema.target_certificates)
        .where(schema.target_certificates.c.target_id == device["id"], schema.target_certificates.c.revoked_at.is_(None))
        .values(revoked_at=now)
    )
    conn.execute(
        schema.target_certificates.insert().values(
            id="tc_" + secrets.token_hex(8),
            target_id=device["id"],
            revision=revision,
            certificate_id=certificate_id,
            descriptor_json=canonical_json(document),
            signature=signature,
            kid=kid,
            not_before=not_before,
            not_after=not_after,
            revoked_at=None,
            created_at=now,
        )
    )
    conn.execute(
        update(schema.targets)
        .where(schema.targets.c.device_id == device["id"])
        .values(certificate_revision=revision, updated_at=now)
    )
    bump_rev(conn, "target_rev", now)
    bump_rev(conn, "inventory_rev", now)
    _audit(
        conn,
        action,
        device["id"],
        detail={"revision": revision, "certificate_id": certificate_id, "kid": kid},
        request_id=request_id,
        now=now,
    )
    return {
        "document": document,
        "signature": b64url_encode(signature),
        "kid": kid,
        "revision": revision,
        "certificate_id": certificate_id,
        "target_id": device["id"],
        "addresses": addresses,
        "transport": trow["transport"],
        "ssh_host_fingerprint": trow["ssh_host_fingerprint"],
        "not_before": iso(not_before),
        "not_after": iso(not_after),
    }


def _upsert_target(runtime, conn, device: dict[str, Any], transport: str, fingerprint: str, now: int) -> dict[str, Any]:
    trow = target_row(conn, device["id"])
    if trow is None:
        conn.execute(
            schema.targets.insert().values(
                device_id=device["id"],
                transport=transport,
                ssh_host_fingerprint=fingerprint,
                certificate_revision=0,
                updated_at=now,
            )
        )
    else:
        conn.execute(
            update(schema.targets)
            .where(schema.targets.c.device_id == device["id"])
            .values(transport=transport, ssh_host_fingerprint=fingerprint, updated_at=now)
        )
    trow = target_row(conn, device["id"])
    assert trow is not None
    return trow


def action_enroll_target(runtime, conn, device: dict[str, Any], payload: dict[str, Any], now: int, request_id: str) -> dict[str, Any]:
    if device["status"] != "active" or device["kind"] not in TARGET_KINDS:
        raise ProblemError("device_state_invalid", "enroll-target requires an active client or target device")
    extra = set(payload) - {"transport", "ssh_host_fingerprint"}
    if extra:
        raise ProblemError("validation_failed", f"unknown fields: {sorted(extra)}")
    transport = payload.get("transport")
    if transport not in ("exchange", "linux-ssh"):
        raise ProblemError("validation_failed", "transport must be exchange or linux-ssh")
    fingerprint = _validate_fingerprint(payload.get("ssh_host_fingerprint"))
    trow = _upsert_target(runtime, conn, device, transport, fingerprint, now)
    certificate = issue_target_certificate(
        runtime, conn, device, trow, now=now, request_id=request_id, action="enroll-target"
    )
    bump_rev(conn, "policy_rev", now)
    return {"ok": True, "certificate": certificate, "target": {"device_id": device["id"], "transport": transport, "ssh_host_fingerprint": fingerprint}}


def action_rotate_host_key(runtime, conn, device: dict[str, Any], payload: dict[str, Any], now: int, request_id: str) -> dict[str, Any]:
    if device["status"] != "active" or device["kind"] not in TARGET_KINDS:
        raise ProblemError("device_state_invalid", "rotate-host-key requires an active client or target device")
    trow = target_row(conn, device["id"])
    if trow is None:
        raise ProblemError("device_state_invalid", "device is not an enrolled target")
    extra = set(payload) - {"transport", "ssh_host_fingerprint"}
    if extra:
        raise ProblemError("validation_failed", f"unknown fields: {sorted(extra)}")
    fingerprint = _validate_fingerprint(payload.get("ssh_host_fingerprint"))
    transport = payload.get("transport", trow["transport"])
    if transport not in ("exchange", "linux-ssh"):
        raise ProblemError("validation_failed", "transport must be exchange or linux-ssh")
    trow = _upsert_target(runtime, conn, device, transport, fingerprint, now)
    certificate = issue_target_certificate(
        runtime, conn, device, trow, now=now, request_id=request_id, action="rotate-host-key"
    )
    enqueue_outbox(conn, "host_revoke", device["id"], {"reason": "host-key-rotated"}, now=now)
    enqueue_outbox(conn, "cert_revoke", device["id"], {"reason": "host-key-rotated"}, now=now)
    bump_rev(conn, "policy_rev", now)
    return {"ok": True, "certificate": certificate}


def action_issue_certificate(runtime, conn, device: dict[str, Any], payload: dict[str, Any], now: int, request_id: str) -> dict[str, Any]:
    if device["status"] != "active" or device["kind"] not in TARGET_KINDS:
        raise ProblemError("device_state_invalid", "issue-certificate requires an active client or target device")
    trow = target_row(conn, device["id"])
    if trow is None:
        raise ProblemError("device_state_invalid", "device is not an enrolled target")
    certificate = issue_target_certificate(
        runtime, conn, device, trow, now=now, request_id=request_id, action="issue-certificate"
    )
    return {"ok": True, "certificate": certificate}


# ---------------------------------------------------------------------------
# Headscale node adoption / enable branches
# ---------------------------------------------------------------------------


def _parse_network(raw: str):
    return ipaddress.ip_network(raw, strict=True)


def validate_node_addresses(runtime, conn, device: dict[str, Any], node: dict[str, Any] | None) -> tuple[bool, str | None, str | None, str | None]:
    """Return (valid, ipv4, ipv6, reason)."""

    if node is None:
        return False, None, None, "node_missing"
    addresses = node.get("addresses") or []
    if not addresses:
        return False, None, None, "no_addresses"
    v4_net = _parse_network(runtime.settings.mesh.cidrs[0])
    v6_net = _parse_network(runtime.settings.mesh.cidrs[1]) if len(runtime.settings.mesh.cidrs) > 1 else None
    ipv4: str | None = None
    ipv6: str | None = None
    for raw in addresses:
        try:
            ip = ipaddress.ip_address(raw)
        except ValueError:
            return False, None, None, "invalid_address"
        if ip.version == 4:
            if ipv4 is not None:
                return False, None, None, "duplicate_ipv4"
            if ip not in v4_net:
                return False, None, None, "outside_prefix"
            ipv4 = str(ip)
        else:
            if ipv6 is not None:
                return False, None, None, "duplicate_ipv6"
            if v6_net is None or ip not in v6_net:
                return False, None, None, "outside_prefix"
            ipv6 = str(ip)
    if ipv4 is None:
        return False, None, None, "missing_ipv4"
    # uniqueness across other devices
    for column, value in ((schema.devices.c.ipv4, ipv4), (schema.devices.c.ipv6, ipv6)):
        if value is None:
            continue
        other = conn.execute(
            select(schema.devices.c.id).where(column == value, schema.devices.c.id != device["id"])
        ).first()
        if other is not None:
            return False, None, None, "address_conflict"
    return True, ipv4, ipv6, None


async def _node_for(runtime, device: dict[str, Any]) -> dict[str, Any] | None:
    if device["kind"] == "proxy_only":
        return None
    owner = device["headscale_user"]
    if not runtime.settings.development.fake_headscale and not runtime.settings.headscale.base_url:
        raise ProblemError("headscale_unavailable", retry_after_s=5)
    if not runtime.settings.development.fake_headscale and not owner:
        # An unissued device must never claim a node merely by guessing its name.
        if device["headscale_node_id"]:
            raise ProblemError("headscale_conflict", "device has no Headscale user mapping")
        return None
    if device["headscale_node_id"]:
        node = await runtime.headscale.get_node(device["headscale_node_id"])
    else:
        node = await runtime.headscale.node_for_device(device["id"], user=owner)
    if node is None or runtime.settings.development.fake_headscale:
        return node
    if node["user"] != owner:
        raise ProblemError("headscale_conflict", "node owner has changed")
    if not device["headscale_node_id"] and (
        not device["headscale_preauth_id"] or node["preauth_id"] != device["headscale_preauth_id"]
    ):
        raise ProblemError("headscale_conflict", "node does not match this enrollment")
    return node


def needs_preparation(device: dict, action: str) -> bool:
    """These actions are the only ones that may leave SQLite for Headscale."""
    return action in ("enable", "reset-enrollment", "recheck") or (action == "enroll" and device["kind"] != "proxy_only")


@asynccontextmanager
async def prepare_action(
    runtime, device: dict, action: str, now: int, submission: PreauthSubmission | None = None
):
    """Perform bounded network I/O outside SQLite. The caller rechecks the snapshot."""
    if submission is None:
        submission = PreauthSubmission()
    if action in ("enable", "reset-enrollment", "recheck"):
        if action in ("enable", "reset-enrollment") and device["status"] != "disabled":
            raise ProblemError("device_state_invalid", "operation requires a disabled device")
        if action == "recheck" and device["status"] == "revoked":
            raise ProblemError("device_state_invalid", "device is revoked")
        yield {"node": await _node_for(runtime, device)}
        return
    if not needs_preparation(device, action):
        yield {}
        return
    if device["status"] != "pending":
        raise ProblemError("device_state_invalid", "enroll requires a pending device")
    did = device["id"]
    if did in runtime.enrolling or did in runtime.cleaning_headscale:
        raise ProblemError("idempotency_in_progress", retry_after_s=1)
    runtime.enrolling.add(did)
    intent: str | None = None
    intent_not_before: int | None = None
    try:
        user = device["headscale_user"]
        if not runtime.settings.development.fake_headscale:
            if not runtime.settings.headscale.base_url:
                raise ProblemError("headscale_unavailable", retry_after_s=5)
            user = user or user_for_device(did)
            # Commit compensation BEFORE sending a non-idempotent request. If
            # the API times out or the local commit fails, cleanup survives.
            intent_not_before = now + ENROLL_INTENT_NOT_BEFORE_S
            with runtime.db.write() as conn:
                intent = enqueue_outbox(
                    conn,
                    "headscale_expire",
                    did,
                    {"user": user, "orphan_expiry": now + 900},
                    now=now,
                    not_before=intent_not_before,
                )
            submission.intent_id = intent
        try:
            if isinstance(runtime.headscale, HeadscaleClient):
                preauth = await runtime.headscale.create_preauth_key(
                    did, now, user=user, submission=submission
                )
            else:
                # An unknown adapter cannot report whether it sent the request.
                submission.mark_sent()
                preauth = await runtime.headscale.create_preauth_key(did, now, user=user)
        except BaseException:
            if intent is not None and intent_not_before is not None:
                _release_enrollment_intent(
                    runtime,
                    intent=intent,
                    device_id=did,
                    not_before=intent_not_before,
                    now=now,
                    discard=not submission.may_have_sent,
                )
            raise
        try:
            yield {
                "preauth": preauth,
                "intent": intent,
                "intent_not_before": intent_not_before,
            }
        except BaseException as exc:
            if not isinstance(exc, GeneratorExit) and intent is not None and intent_not_before is not None:
                _release_enrollment_intent(
                    runtime,
                    intent=intent,
                    device_id=did,
                    not_before=intent_not_before,
                    now=now,
                    discard=False,
                )
            raise
    finally:
        runtime.enrolling.discard(did)


def _release_enrollment_intent(
    runtime,
    *,
    intent: str,
    device_id: str,
    not_before: int,
    now: int,
    discard: bool,
) -> None:
    """Best-effort prompt compensation release; the persisted lease is the backstop."""
    try:
        with runtime.db.write() as conn:
            release_outbox_intent(
                conn,
                intent,
                device_id=device_id,
                not_before=not_before,
                now=now,
                discard=discard,
            )
    except Exception:
        # Preserve the original enrollment failure; the not-before lease still
        # makes the persisted intent reclaimable after a crash or DB error.
        pass


def reconcile_device(runtime, conn, device: dict[str, Any], now: int, request_id: str = "", *, node: dict | None) -> bool:
    """Adopt Headscale-reported addresses; promote pending overlay nodes to active."""

    if device["kind"] == "proxy_only":
        return False
    if node is None:
        return False
    valid, ipv4, ipv6, reason = validate_node_addresses(runtime, conn, device, node)
    if not valid:
        if device.get("address_conflict") != reason or device["status"] == "pending":
            conn.execute(
                update(schema.devices)
                .where(schema.devices.c.id == device["id"])
                .values(address_conflict=reason, updated_at=now)
            )
            append_audit(
                conn,
                actor_type="system",
                actor_id="inventory-reconciler",
                action="address-conflict",
                target=device["id"],
                result="failed",
                detail={"reason": reason},
                request_id=request_id,
                now=now,
            )
        return False
    changed = (
        device.get("ipv4") != ipv4
        or device.get("ipv6") != ipv6
        or device.get("headscale_node_id") != node["id"]
        or device.get("address_conflict") is not None
        or device.get("headscale_preauth_id") is not None
    )
    values: dict[str, Any] = {
        "ipv4": ipv4,
        "ipv6": ipv6,
        "address_conflict": None,
        "headscale_node_id": node["id"],
        "headscale_preauth_id": None,
        "preauth_expires_at": None,
        "updated_at": now,
    }
    activated = False
    if device["status"] == "pending":
        values["status"] = "active"
        activated = True
    conn.execute(update(schema.devices).where(schema.devices.c.id == device["id"]).values(**values))
    if activated:
        if active_egress_credential(conn, device["id"]) is None:
            activate_egress_credential(conn, device["id"], next_credential_epoch(conn, device["id"]), now)
        append_audit(
            conn,
            actor_type="system",
            actor_id="inventory-reconciler",
            action="device-activated",
            target=device["id"],
            result="ok",
            detail={"ipv4": ipv4, "ipv6": ipv6},
            request_id=request_id,
            now=now,
        )
        bump_rev(conn, "policy_rev", now)
    if changed or activated:
        if target_row(conn, device["id"]) is not None or device["kind"] == "target":
            bump_rev(conn, "inventory_rev", now)
        bump_rev(conn, "subscription_rev", now)
    return changed or activated


# ---------------------------------------------------------------------------
# Actions
# ---------------------------------------------------------------------------


def _new_subscription_token(runtime, conn, device_id: str, now: int) -> str:
    token = random_token(32)
    conn.execute(
        schema.subscription_tokens.insert().values(
            id="tok_" + secrets.token_hex(8),
            device_id=device_id,
            token_hash=sha256_bytes(token.encode("ascii")),
            label=None,
            created_at=now,
            last_used_at=None,
            activated_at=None,
            revoked_at=None,
            expires_at=None,
        )
    )
    return token


def _revoke_tokens(conn, device_id: str, now: int) -> int:
    result = conn.execute(
        update(schema.subscription_tokens)
        .where(schema.subscription_tokens.c.device_id == device_id, schema.subscription_tokens.c.revoked_at.is_(None))
        .values(revoked_at=now)
    )
    return int(result.rowcount or 0)


def action_enroll(runtime, conn, device: dict[str, Any], payload: dict[str, Any], now: int, request_id: str,
                  *, preauth: dict | None = None, intent: str | None = None,
                  intent_not_before: int | None = None) -> dict[str, Any]:
    if device["status"] != "pending":
        raise ProblemError("device_state_invalid", "enroll requires a pending device")
    membership_key: str | None = None
    values: dict[str, Any] = {"updated_at": now}
    if device["kind"] != "proxy_only":
        if preauth is None:
            raise ProblemError("headscale_unavailable")
        if intent:
            if not consume_outbox_intent(
                conn,
                intent,
                device_id=device["id"],
                not_before=intent_not_before,
                now=now,
            ):
                raise ProblemError("conflict", "enrollment intent was claimed or expired")
            values["headscale_user"] = preauth["user"]
        membership_key = preauth["key"]
        if device.get("headscale_preauth_id"):
            enqueue_outbox(conn, "headscale_expire", device["id"],
                           {"preauth_id": device["headscale_preauth_id"], "user": device["headscale_user"]}, now=now)
        values["headscale_preauth_id"] = preauth["id"]
        values["preauth_expires_at"] = preauth["expires_at"]
    conn.execute(update(schema.devices).where(schema.devices.c.id == device["id"]).values(**values))
    device = dict(device, **values)
    supersede_open_bundles(conn, device["id"], now, request_id=request_id)
    _revoke_tokens(conn, device["id"], now)
    token = _new_subscription_token(runtime, conn, device["id"], now)
    issued = issue_bundle(
        runtime,
        conn,
        device,
        purpose="enroll",
        token=token,
        membership_key=membership_key,
        now=now,
        request_id=request_id,
    )
    bump_rev(conn, "subscription_rev", now)
    row = get_device_row(conn, device["id"])
    assert row is not None
    return {
        "ok": True,
        "device": device_to_json(runtime, conn, row),
        "bundle": issued["bundle"],
        "locator": issued["locator"],
        "fingerprint": issued["fingerprint"],
        "fingerprint_display": issued["fingerprint_display"],
        "bootstrap_id": issued["bootstrap_id"],
        "expires_at": issued["expires_at"],
    }


def action_rotate_token(runtime, conn, device: dict[str, Any], payload: dict[str, Any], now: int, request_id: str) -> dict[str, Any]:
    if device["status"] not in ("active", "disabled"):
        raise ProblemError("device_state_invalid", "rotate-token requires an active or disabled device")
    supersede_open_bundles(conn, device["id"], now, request_id=request_id)
    _revoke_tokens(conn, device["id"], now)
    token = _new_subscription_token(runtime, conn, device["id"], now)
    issued = issue_bundle(
        runtime,
        conn,
        device,
        purpose="reauth",
        token=token,
        membership_key=None,
        now=now,
        request_id=request_id,
    )
    conn.execute(update(schema.devices).where(schema.devices.c.id == device["id"]).values(updated_at=now))
    bump_rev(conn, "subscription_rev", now)
    row = get_device_row(conn, device["id"])
    assert row is not None
    return {
        "ok": True,
        "device": device_to_json(runtime, conn, row),
        "bundle": issued["bundle"],
        "locator": issued["locator"],
        "fingerprint": issued["fingerprint"],
        "fingerprint_display": issued["fingerprint_display"],
        "bootstrap_id": issued["bootstrap_id"],
        "expires_at": issued["expires_at"],
    }


def action_rotate_credential(runtime, conn, device: dict[str, Any], payload: dict[str, Any], now: int, request_id: str) -> dict[str, Any]:
    if device["status"] != "active":
        raise ProblemError("device_state_invalid", "rotate-credential requires an active device")
    new_epoch = next_credential_epoch(conn, device["id"])
    retire_active_credentials(conn, device["id"], status="retired", now=now)
    conn.execute(
        schema.egress_credentials.insert().values(
            device_id=device["id"],
            epoch=new_epoch,
            algorithm="hkdf-sha256-v1",
            status="active",
            created_at=now,
            retired_at=None,
        )
    )
    subscription_rev = bump_rev(conn, "subscription_rev", now)
    enqueue_outbox(conn, "egress_kick", device["id"], {"reason": "credential-rotated", "epoch": new_epoch}, now=now)
    conn.execute(update(schema.devices).where(schema.devices.c.id == device["id"]).values(updated_at=now))
    _audit(conn, "rotate-credential", device["id"], detail={"credential_epoch": new_epoch}, request_id=request_id, now=now)
    row = get_device_row(conn, device["id"])
    assert row is not None
    return {
        "ok": True,
        "device": device_to_json(runtime, conn, row),
        "credential_epoch": new_epoch,
        "subscription_rev": subscription_rev,
    }


def action_disable(runtime, conn, device: dict[str, Any], payload: dict[str, Any], now: int, request_id: str) -> dict[str, Any]:
    if device["status"] != "active":
        raise ProblemError("device_state_invalid", "disable requires an active device")
    conn.execute(
        update(schema.devices)
        .where(schema.devices.c.id == device["id"])
        .values(status="disabled", disabled_at=now, updated_at=now)
    )
    conn.execute(
        update(schema.sessions)
        .where(schema.sessions.c.device_id == device["id"], schema.sessions.c.revoked_at.is_(None))
        .values(revoked_at=now)
    )
    bump_rev(conn, "policy_rev", now)
    bump_rev(conn, "inventory_rev", now)
    bump_rev(conn, "subscription_rev", now)
    enqueue_outbox(conn, "egress_kick", device["id"], {"reason": "disabled"}, now=now)
    enqueue_outbox(conn, "host_revoke", device["id"], {"reason": "disabled"}, now=now)
    _audit(conn, "disable", device["id"], request_id=request_id, now=now)
    row = get_device_row(conn, device["id"])
    assert row is not None
    return {"ok": True, "device": device_to_json(runtime, conn, row)}


def action_enable(runtime, conn, device: dict[str, Any], payload: dict[str, Any], now: int, request_id: str,
                  *, node: dict | None) -> dict[str, Any]:
    if device["status"] != "disabled":
        raise ProblemError("device_state_invalid", "enable requires a disabled device")
    values: dict[str, Any] = {"status": "active", "disabled_at": None, "updated_at": now}
    if device["kind"] != "proxy_only":
        valid, ipv4, ipv6, reason = validate_node_addresses(runtime, conn, device, node)
        if not valid:
            raise ProblemError(
                "device_state_invalid",
                "overlay node is missing or invalid; reset enrollment to re-enroll this device",
                extra={"recovery": "reset-enrollment"},
            )
        values.update(
            ipv4=ipv4,
            ipv6=ipv6,
            address_conflict=None,
            headscale_node_id=node["id"],
            headscale_preauth_id=None,
            preauth_expires_at=None,
        )
    conn.execute(update(schema.devices).where(schema.devices.c.id == device["id"]).values(**values))
    if active_egress_credential(conn, device["id"]) is None:
        epoch = next_credential_epoch(conn, device["id"])
        conn.execute(
            schema.egress_credentials.insert().values(
                device_id=device["id"],
                epoch=epoch,
                algorithm="hkdf-sha256-v1",
                status="active",
                created_at=now,
                retired_at=None,
            )
        )
    bump_rev(conn, "policy_rev", now)
    bump_rev(conn, "inventory_rev", now)
    bump_rev(conn, "subscription_rev", now)
    _audit(conn, "enable", device["id"], detail={"kind": device["kind"]}, request_id=request_id, now=now)
    row = get_device_row(conn, device["id"])
    assert row is not None
    return {"ok": True, "device": device_to_json(runtime, conn, row)}


def action_reset_enrollment(runtime, conn, device: dict[str, Any], payload: dict[str, Any], now: int, request_id: str,
                            *, node: dict | None) -> dict[str, Any]:
    if device["status"] != "disabled":
        raise ProblemError("device_state_invalid", "reset-enrollment is allowed only from disabled")
    if device["kind"] == "proxy_only":
        raise ProblemError("device_state_invalid", "reset-enrollment is not allowed for proxy_only devices")
    valid, _v4, _v6, _reason = validate_node_addresses(runtime, conn, device, node)
    if valid:
        raise ProblemError(
            "device_state_invalid",
            "device still has a valid Headscale node; enable it instead of resetting enrollment",
        )
    conn.execute(
        update(schema.subscription_tokens)
        .where(schema.subscription_tokens.c.device_id == device["id"], schema.subscription_tokens.c.revoked_at.is_(None))
        .values(revoked_at=now)
    )
    retire_active_credentials(conn, device["id"], status="revoked", now=now)
    conn.execute(
        update(schema.device_keys)
        .where(schema.device_keys.c.device_id == device["id"], schema.device_keys.c.revoked_at.is_(None))
        .values(revoked_at=now)
    )
    conn.execute(
        update(schema.target_certificates)
        .where(schema.target_certificates.c.target_id == device["id"], schema.target_certificates.c.revoked_at.is_(None))
        .values(revoked_at=now)
    )
    deleted_rules = conn.execute(
        delete(schema.access_rules).where(
            (schema.access_rules.c.source_id == device["id"]) | (schema.access_rules.c.target_id == device["id"])
        )
    ).rowcount or 0
    conn.execute(
        update(schema.sessions)
        .where(schema.sessions.c.device_id == device["id"], schema.sessions.c.revoked_at.is_(None))
        .values(revoked_at=now)
    )
    conn.execute(
        update(schema.pairing_challenges)
        .where(schema.pairing_challenges.c.device_id == device["id"], schema.pairing_challenges.c.consumed_at.is_(None))
        .values(consumed_at=now)
    )
    supersede_open_bundles(conn, device["id"], now, request_id=request_id)
    if device.get("headscale_node_id") or node is not None:
        enqueue_outbox(conn, "headscale_delete_node", device["id"],
                       {"node_id": device["headscale_node_id"] or node["id"], "user": device["headscale_user"]}, now=now)
    enqueue_outbox(conn, "egress_kick", device["id"], {"reason": "reset-enrollment"}, now=now)
    enqueue_outbox(conn, "host_revoke", device["id"], {"reason": "reset-enrollment"}, now=now)
    conn.execute(
        update(schema.devices)
        .where(schema.devices.c.id == device["id"])
        .values(
            status="pending",
            ipv4=None,
            ipv6=None,
            address_conflict=None,
            headscale_node_id=None,
            headscale_preauth_id=None,
            preauth_expires_at=None,
            disabled_at=None,
            updated_at=now,
        )
    )
    bump_rev(conn, "policy_rev", now)
    bump_rev(conn, "inventory_rev", now)
    bump_rev(conn, "subscription_rev", now)
    if deleted_rules:
        bump_rev(conn, "access_rev", now)
    _audit(
        conn,
        "reset-enrollment",
        device["id"],
        detail={"access_rules_deleted": int(deleted_rules)},
        request_id=request_id,
        now=now,
    )
    row = get_device_row(conn, device["id"])
    assert row is not None
    return {"ok": True, "device": device_to_json(runtime, conn, row)}


def action_revoke(runtime, conn, device: dict[str, Any], payload: dict[str, Any], now: int, request_id: str) -> dict[str, Any]:
    if device["status"] == "revoked":
        raise ProblemError("device_state_invalid", "device is already revoked")
    confirmation = payload.get("confirmation")
    if confirmation != device["name"]:
        raise ProblemError("validation_failed", "confirmation must equal the immutable device name")
    purge_after = now + int(runtime.settings.retention.revoked_device_days) * 86400
    conn.execute(
        update(schema.devices)
        .where(schema.devices.c.id == device["id"])
        .values(status="revoked", revoked_at=now, updated_at=now, purge_after=purge_after)
    )
    _revoke_tokens(conn, device["id"], now)
    retire_active_credentials(conn, device["id"], status="revoked", now=now)
    conn.execute(
        update(schema.device_keys)
        .where(schema.device_keys.c.device_id == device["id"], schema.device_keys.c.revoked_at.is_(None))
        .values(revoked_at=now)
    )
    conn.execute(
        update(schema.sessions)
        .where(schema.sessions.c.device_id == device["id"], schema.sessions.c.revoked_at.is_(None))
        .values(revoked_at=now)
    )
    conn.execute(
        update(schema.pairing_challenges)
        .where(schema.pairing_challenges.c.device_id == device["id"], schema.pairing_challenges.c.consumed_at.is_(None))
        .values(consumed_at=now)
    )
    supersede_open_bundles(conn, device["id"], now, request_id=request_id)
    deleted_rules = conn.execute(
        delete(schema.access_rules).where(
            (schema.access_rules.c.source_id == device["id"]) | (schema.access_rules.c.target_id == device["id"])
        )
    ).rowcount or 0
    conn.execute(
        update(schema.target_certificates)
        .where(schema.target_certificates.c.target_id == device["id"], schema.target_certificates.c.revoked_at.is_(None))
        .values(revoked_at=now)
    )
    bump_rev(conn, "policy_rev", now)
    bump_rev(conn, "inventory_rev", now)
    bump_rev(conn, "subscription_rev", now)
    if deleted_rules:
        bump_rev(conn, "access_rev", now)
    enqueue_outbox(conn, "headscale_delete_node", device["id"],
                   {"node_id": device["headscale_node_id"], "user": device["headscale_user"],
                    "preauth_id": device["headscale_preauth_id"]}, now=now)
    if device["headscale_preauth_id"]:
        enqueue_outbox(conn, "headscale_expire", device["id"],
                       {"preauth_id": device["headscale_preauth_id"], "user": device["headscale_user"]}, now=now)
    enqueue_outbox(conn, "egress_kick", device["id"], {"reason": "revoked"}, now=now)
    enqueue_outbox(conn, "cert_revoke", device["id"], {"reason": "revoked"}, now=now)
    enqueue_outbox(conn, "host_revoke", device["id"], {"reason": "revoked"}, now=now)
    _audit(conn, "revoke", device["id"], request_id=request_id, now=now)
    row = get_device_row(conn, device["id"])
    assert row is not None
    out = device_to_json(runtime, conn, row)
    out["cleanup_pending"] = True
    return {"ok": True, "device": out, "cleanup_pending": True}


def action_recheck(runtime, conn, device: dict[str, Any], payload: dict[str, Any], now: int, request_id: str,
                   *, node: dict | None) -> dict[str, Any]:
    changed = reconcile_device(runtime, conn, device, now, request_id, node=node)
    row = get_device_row(conn, device["id"])
    assert row is not None
    return {
        "ok": True,
        "device": device_to_json(runtime, conn, row),
        "changed": changed,
        "observed": {
            "status": row["status"],
            "ipv4": row["ipv4"],
            "ipv6": row["ipv6"],
            "address_conflict": row["address_conflict"],
        },
    }


def action_rename(runtime, conn, device: dict[str, Any], payload: dict[str, Any], now: int, request_id: str) -> dict[str, Any]:
    if device["status"] == "revoked":
        raise ProblemError("device_state_invalid", "revoked devices cannot be renamed")
    extra = set(payload) - {"display_title"}
    if extra or "display_title" not in payload:
        raise ProblemError("validation_failed", "rename requires display_title")
    title = _check_display_title(payload["display_title"], "display_title")
    conn.execute(
        update(schema.devices).where(schema.devices.c.id == device["id"]).values(display_title=title, updated_at=now)
    )
    _audit(conn, "rename", device["id"], detail={"display_title": title}, request_id=request_id, now=now)
    row = get_device_row(conn, device["id"])
    assert row is not None
    return {"ok": True, "device": device_to_json(runtime, conn, row)}


def action_set_egress(runtime, conn, device: dict[str, Any], payload: dict[str, Any], now: int, request_id: str) -> dict[str, Any]:
    extra = set(payload) - {"egress_pref"}
    if extra or "egress_pref" not in payload:
        raise ProblemError("validation_failed", "set-egress requires egress_pref")
    _validate_egress_pref(runtime, conn, device, payload["egress_pref"])
    conn.execute(
        update(schema.devices)
        .where(schema.devices.c.id == device["id"])
        .values(egress_pref=payload["egress_pref"], updated_at=now)
    )
    bump_rev(conn, "subscription_rev", now)
    _audit(conn, "set-egress", device["id"], detail={"egress_pref": payload["egress_pref"]}, request_id=request_id, now=now)
    row = get_device_row(conn, device["id"])
    assert row is not None
    return {"ok": True, "device": device_to_json(runtime, conn, row)}


ACTION_HANDLERS = {
    "enroll": action_enroll,
    "recheck": action_recheck,
    "set-egress": action_set_egress,
    "rename": action_rename,
    "disable": action_disable,
    "enable": action_enable,
    "reset-enrollment": action_reset_enrollment,
    "rotate-token": action_rotate_token,
    "rotate-credential": action_rotate_credential,
    "revoke": action_revoke,
    "enroll-target": action_enroll_target,
    "rotate-host-key": action_rotate_host_key,
    "issue-certificate": action_issue_certificate,
}
