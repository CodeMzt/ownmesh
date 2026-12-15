"""Host-policy leases and desktop password-ticket authorization (02 §7.4/§7.5)."""

from __future__ import annotations

import hashlib
import secrets
from typing import Any

from sqlalchemy import func, select

from app.db import schema
from app.domain.canonical import canonical_json
from app.domain.crypto import HEX32_RE, b64url_encode, canonical_bytes, sha256_bytes
from app.errors import ProblemError
from app.services.auth import (
    consume_challenge,
    decode_p256_point,
    decode_raw_p256_signature,
    desktop_password_suffix,
    find_admin_key,
    pairing_message,
    verify_p256_signature,
)
from app.services.store import (
    append_audit,
    get_rev,
    iso,
)


def _hash_nonce(nonce: str) -> bytes:
    return sha256_bytes(nonce.encode("ascii"))


def resolve_target_by_source(runtime, source_ip: str | None, now: int) -> tuple[dict[str, Any], dict[str, Any], bool] | None:
    """Map the source overlay address to (target device, targets row, drain)."""

    if not source_ip:
        return None
    with runtime.db.read() as conn:
        rows = conn.execute(
            select(schema.devices, schema.targets)
            .join(schema.targets, schema.targets.c.device_id == schema.devices.c.id)
            .where(
                schema.targets.c.ssh_host_fingerprint.is_not(None),
                (schema.devices.c.ipv4 == source_ip) | (schema.devices.c.ipv6 == source_ip),
            )
        ).all()
        row = rows[0] if rows else None
        if row is None:
            return None
        m = row._mapping
        device_cols = [c.name for c in schema.devices.columns]
        target_cols = [c.name for c in schema.targets.columns]
        device = {name: m[name] for name in device_cols}
        trow = {name: m[f"{name}_1"] if f"{name}_1" in m else m[name] for name in target_cols}
    if device["status"] == "active":
        return device, trow, False
    if device["status"] in ("disabled", "revoked"):
        inactive_at = device.get("disabled_at") if device["status"] == "disabled" else device.get("revoked_at")
        if inactive_at is None:
            inactive_at = device.get("updated_at")
        window = min(int(runtime.settings.security.host_policy_ttl_s), 300)
        if inactive_at is not None and (now - int(inactive_at)) <= window:
            return device, trow, True
    return None


def _grants_and_peers(runtime, conn, target_id: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    # A policy binds one SSH key per source. Reject ambiguous legacy ownership
    # (including an SSH point also registered as an admin key) before signing.
    keys = schema.device_keys.c
    active = select(
        keys.device_id, keys.public_point, keys.kind,
        func.count().over(partition_by=keys.public_point).label("owners"),
        func.count().over(partition_by=(keys.device_id, keys.kind)).label("key_count"),
    ).where(keys.revoked_at.is_(None)).subquery()
    rows = conn.execute(
        select(schema.access_rules, schema.devices, active.c.public_point)
        .join(schema.devices, schema.devices.c.id == schema.access_rules.c.source_id)
        .join(active, active.c.device_id == schema.access_rules.c.source_id)
        .where(
            schema.access_rules.c.target_id == target_id,
            (schema.access_rules.c.remote != "deny") | (schema.access_rules.c.files != "deny"),
            active.c.kind == "ssh_access", active.c.owners == 1, active.c.key_count == 1,
            schema.devices.c.status == "active",
            schema.devices.c.kind.in_(("client", "target")),
        )
        .order_by(schema.access_rules.c.source_id)
    ).all()
    grants: list[dict[str, Any]] = []
    peers: list[dict[str, Any]] = []
    for row in rows:
        m = row._mapping
        source_id = m["source_id"]
        public_key = b64url_encode(bytes(m["public_point"]))
        try:
            decode_p256_point(public_key, field="sshPublic")
        except ProblemError:
            # A damaged or partially migrated point must never grant access.
            continue
        grants.append(
            {
                "source_id": source_id,
                "name": m["name"],
                "public_key": public_key,
                "remote": m["remote"],
                "files": m["files"],
                "clipboard": bool(m["clipboard"]),
            }
        )
        addresses = [a for a in (m["ipv4"], m["ipv6"]) if a]
        peers.append({"id": source_id, "name": m["name"], "addresses": addresses})
    return grants, peers


def issue_host_policy(
    runtime,
    conn,
    target_device: dict[str, Any],
    target_row: dict[str, Any],
    nonce: str,
    *,
    drain: bool,
    now: int,
    request_id: str = "",
) -> dict[str, Any]:
    if not isinstance(nonce, str) or not HEX32_RE.fullmatch(nonce):
        raise ProblemError("invalid_request", "nonce must be 32 lowercase hex characters")
    nonce_hash = _hash_nonce(nonce)
    existing = conn.execute(
        select(schema.host_policies.c.nonce_hash).where(schema.host_policies.c.nonce_hash == nonce_hash)
    ).first()
    if existing is not None:
        raise ProblemError("conflict", "nonce was already used")
    quarantine = runtime.is_quarantined()
    ttl = int(runtime.settings.security.host_policy_ttl_s)
    if quarantine:
        ttl = min(ttl, 60)
    empty = drain or quarantine or target_device["status"] != "active"
    if empty:
        grants: list[dict[str, Any]] = []
        peers: list[dict[str, Any]] = []
    else:
        grants, peers = _grants_and_peers(runtime, conn, target_device["id"])
    issued_at = now
    expires_at = now + ttl
    payload: dict[str, Any] = {
        "v": 1,
        "target_id": target_device["id"],
        "target": target_device["name"],
        "nonce": nonce,
        "issued_at": iso(issued_at),
        "expires_at": iso(expires_at),
        "policy_revision": get_rev(conn, "policy_rev"),
        "peers": peers,
        "grants": grants,
        "host_policy_keys": runtime.keys.host_policy_key_objects(conn),
        "password_ticket_keys": runtime.keys.password_ticket_key_objects(conn),
    }
    signatures = runtime.keys.sign_host_policy(conn, payload)
    grants_digest = hashlib.sha256(canonical_bytes(grants)).digest()
    conn.execute(
        schema.host_policies.insert().values(
            nonce_hash=nonce_hash,
            target_id=target_device["id"],
            policy_revision=payload["policy_revision"],
            grants_digest=grants_digest,
            signing_kids=canonical_json([s["kid"] for s in signatures]),
            issued_at=issued_at,
            expires_at=expires_at,
        )
    )
    return {"payload": payload, "signatures": signatures}


# ---------------------------------------------------------------------------
# Desktop password ticket authorization
# ---------------------------------------------------------------------------


def authorize_desktop_password(
    runtime,
    caller: dict[str, Any],
    body: dict[str, Any],
    *,
    now: int,
    request_id: str = "",
    source_addr: str | None = None,
) -> dict[str, Any]:
    """Authorize a desktop password ticket from a Write session + P-256 key proof.

    The challenge nonce is burned in its own committed transaction BEFORE signature
    verification, so an invalid proof still consumes the challenge.
    """

    from app.services.devices import effective_grant, get_device_row, target_eligible

    extra = set(body) - {"target", "challenge", "proof"}
    if extra:
        raise ProblemError("validation_failed", f"unknown fields: {sorted(extra)}")
    target_ref = body.get("target")
    challenge = body.get("challenge")
    proof = body.get("proof")
    if not isinstance(target_ref, str) or not target_ref:
        raise ProblemError("validation_failed", "target is required")
    if not isinstance(challenge, str) or not (32 <= len(challenge) <= 64) or any(
        c not in "0123456789abcdef" for c in challenge
    ):
        raise ProblemError("challenge_invalid", "challenge must be lowercase hex")
    if not isinstance(proof, dict):
        raise ProblemError("challenge_invalid", "proof is required")
    if set(proof) != {"nonce", "public", "signature"}:
        raise ProblemError("challenge_invalid", "proof must contain nonce, public and signature")
    caller_state = caller

    def _permission_check(conn) -> tuple[dict[str, Any], dict[str, Any]]:
        if caller_state["status"] != "active" or caller_state["kind"] not in ("client", "target"):
            raise ProblemError("permission_denied", "caller is not an active eligible source")
        target_row = get_device_row(conn, target_ref)
        if target_row is None or not target_eligible(conn, target_row):
            raise ProblemError("permission_denied", "target is not an active pinned target")
        if target_row["id"] == caller_state["id"]:
            raise ProblemError("permission_denied", "targets must differ from the source")
        grant_row = effective_grant(conn, caller_state["id"], target_row["id"])
        if grant_row["remote"] != "control":
            raise ProblemError("permission_denied", "a remote=control grant is required")
        return target_row, grant_row

    with runtime.db.read() as conn:
        target, _grant = _permission_check(conn)
        key = find_admin_key(conn, caller_state["id"], decode_p256_point(proof["public"], field="public"))
    point = decode_p256_point(proof["public"], field="public")
    signature = decode_raw_p256_signature(proof["signature"])
    nonce = proof["nonce"]
    # Burn the nonce durably before verifying the proof.
    consume_challenge(runtime, nonce=nonce, device_id=caller_state["id"], purpose="desktop-password", now=now)
    message = pairing_message(
        runtime.settings.server.public_origin,
        "desktop-password",
        caller_state["id"],
        nonce,
        desktop_password_suffix(target["id"], challenge),
    ).encode("ascii")
    if key is None or not verify_p256_signature(point, message, signature):
        raise ProblemError("challenge_invalid", "proof did not verify for a registered trusted key")
    challenge_hash = sha256_bytes(challenge.encode("ascii"))
    with runtime.db.write() as conn:
        target, _grant = _permission_check(conn)
        # Re-verify the key binding inside the write transaction.
        key = find_admin_key(conn, caller_state["id"], point)
        if key is None:
            raise ProblemError("challenge_invalid", "proof did not verify for a registered trusted key")
        existing = conn.execute(
            select(schema.password_tickets).where(
                schema.password_tickets.c.target_id == target["id"],
                schema.password_tickets.c.challenge_hash == challenge_hash,
            )
        ).first()
        if existing is not None:
            m = existing._mapping
            if int(m["expires_at"]) > now:
                import json as _json

                return {
                    "ticket": {"payload": _json.loads(m["payload_json"]), "signatures": _json.loads(m["signatures_json"])},
                    "expires_at": iso(int(m["expires_at"])),
                }
            raise ProblemError("challenge_used", "this host challenge already received a ticket that expired")
        ttl = int(runtime.settings.security.password_ticket_ttl_s)
        expires_at = now + ttl
        payload: dict[str, Any] = {
            "v": 1,
            "source_id": caller_state["id"],
            "target_id": target["id"],
            "challenge": challenge,
            "expires": iso(expires_at),
            "issued_at": iso(now),
        }
        signatures = runtime.keys.sign_password_ticket(conn, payload)
        conn.execute(
            schema.password_tickets.insert().values(
                id="pt_" + secrets.token_hex(8),
                target_id=target["id"],
                source_id=caller_state["id"],
                key_id=key["id"],
                challenge_hash=challenge_hash,
                payload_json=canonical_json(payload),
                signatures_json=canonical_json(signatures),
                issued_at=now,
                expires_at=expires_at,
            )
        )
        append_audit(
            conn,
            actor_type="device",
            actor_id=caller_state["id"],
            action="desktop-password-ticket",
            target=target["id"],
            result="ok",
            detail={"signer_kids": [s["kid"] for s in signatures]},
            request_id=request_id,
            source_addr=source_addr,
            now=now,
        )
    return {"ticket": {"payload": payload, "signatures": signatures}, "expires_at": iso(expires_at)}
