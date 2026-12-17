"""Signed inventory issuance and per-subject document cache (02 §4.6)."""

from __future__ import annotations

import json
from typing import Any

from sqlalchemy import select, update

from app.db import schema
from app.domain.canonical import canonical_json
from app.domain.trust import inventory_content_digest as _trust_inventory_content_digest
from app.services.store import append_audit, get_rev, iso, now_s

INVENTORY_TTL_S = 900


def inventory_etag(revision: int, sequence: int) -> str:
    return f'"rev-{revision}-seq-{sequence}"'


def _etag_matches(if_none_match: str | None, etag: str) -> bool:
    if not if_none_match:
        return False
    for part in if_none_match.split(","):
        candidate = part.strip()
        if candidate.startswith("W/"):
            candidate = candidate[2:].strip()
        if candidate == "*" or candidate == etag:
            return True
    return False


def _revoked_targets(conn) -> list[dict[str, Any]]:
    rows = conn.execute(
        select(
            schema.devices.c.id,
            schema.devices.c.revoked_at,
            schema.devices.c.updated_at,
            schema.devices.c.created_at,
        )
        .join(schema.targets, schema.targets.c.device_id == schema.devices.c.id)
        .where(schema.devices.c.status == "revoked")
        .order_by(schema.devices.c.id)
    ).all()
    out = []
    for device_id, revoked_at, updated_at, created_at in rows:
        # revoked_at is authoritative. Legacy rows may have NULL there, so use
        # the persisted last transition time (same fallback as host-policy
        # drain, and stable across inventory expiry refreshes). created_at is a
        # defensive final fallback; never use issuance time, which would make
        # content_digest drift at an unchanged revision.
        stamp = revoked_at if revoked_at is not None else (updated_at if updated_at is not None else created_at)
        out.append({"target_id": device_id, "revoked_at": iso(int(stamp))})
    return out


def build_inventory_payload(
    runtime,
    conn,
    subject: dict[str, Any],
    *,
    revision: int,
    sequence: int,
    issued_at: int,
    expires_at: int,
) -> dict[str, Any]:
    targets: list[dict[str, Any]] = []
    rows = conn.execute(
        select(
            schema.devices,
            schema.targets.c.transport,
            schema.targets.c.ssh_host_fingerprint,
            schema.target_certificates.c.descriptor_json,
            schema.target_certificates.c.signature,
            schema.target_certificates.c.kid,
        )
        .join(schema.targets, schema.targets.c.device_id == schema.devices.c.id)
        .join(
            schema.target_certificates,
            (schema.target_certificates.c.target_id == schema.devices.c.id)
            & (schema.target_certificates.c.revoked_at.is_(None))
            # Publish only the target's active certificate while it is valid at
            # issuance time.  An unrevoked but expired (or not-yet-valid) row is
            # not an active certificate: clients reject certificates outside
            # their validity window and the whole inventory would fail closed.
            & (schema.target_certificates.c.not_before <= issued_at)
            & (schema.target_certificates.c.not_after > issued_at),
        )
        .where(
            schema.devices.c.status == "active",
            schema.devices.c.kind.in_(("client", "target")),
            schema.devices.c.id != subject["id"],
            schema.targets.c.ssh_host_fingerprint.is_not(None),
        )
        .order_by(schema.devices.c.id)
    ).all()
    seen: set[str] = set()
    for row in rows:
        m = row._mapping
        target_id = m["id"]
        if target_id in seen:
            continue
        addresses = [a for a in (m["ipv4"], m["ipv6"]) if a]
        if not m["ipv4"]:
            continue
        try:
            document = json.loads(m["descriptor_json"])
        except ValueError:
            continue
        grant = _effective_grant(conn, subject["id"], target_id)
        targets.append(
            {
                "target_id": target_id,
                "name": m["name"],
                "addresses": addresses,
                "transport": m["transport"],
                "ssh_host_fingerprint": m["ssh_host_fingerprint"],
                "certificate": {
                    "document": document,
                    "signature": _b64(m["signature"]),
                    "kid": m["kid"],
                },
                "grant": grant,
            }
        )
        seen.add(target_id)
    payload: dict[str, Any] = {
        "v": 1,
        "revision": revision,
        "sequence": sequence,
        "issued_at": iso(issued_at),
        "expires": iso(expires_at),
        "subject_device_id": subject["id"],
        "targets": targets,
        "revoked_targets": _revoked_targets(conn),
        "authority_keys": runtime.keys.authority_key_objects(conn),
        "host_policy_keys": runtime.keys.host_policy_key_objects(conn),
        "password_ticket_keys": runtime.keys.password_ticket_key_objects(conn),
    }
    return payload


def _b64(data: bytes) -> str:
    from app.domain.crypto import b64url_encode

    return b64url_encode(bytes(data))


def _effective_grant(conn, source_id: str, target_id: str) -> dict[str, Any]:
    row = conn.execute(
        select(schema.access_rules).where(
            schema.access_rules.c.source_id == source_id, schema.access_rules.c.target_id == target_id
        )
    ).first()
    if row is None:
        return {"remote": "deny", "files": "deny", "clipboard": False}
    m = row._mapping
    return {"remote": m["remote"], "files": m["files"], "clipboard": bool(m["clipboard"])}


def _state_row(conn, subject_id: str) -> dict[str, Any] | None:
    row = conn.execute(
        select(schema.subject_inventory_state).where(schema.subject_inventory_state.c.subject_device_id == subject_id)
    ).first()
    return dict(row._mapping) if row is not None else None


def _latest_doc(conn, subject_id: str) -> dict[str, Any] | None:
    row = conn.execute(
        select(schema.inventory_documents)
        .where(schema.inventory_documents.c.subject_device_id == subject_id)
        .order_by(schema.inventory_documents.c.sequence.desc())
        .limit(1)
    ).first()
    return dict(row._mapping) if row is not None else None


def _envelope_from_doc(doc: dict[str, Any]) -> dict[str, Any]:
    return {"payload": json.loads(doc["document_json"]), "signatures": json.loads(doc["signatures_json"])}


def get_inventory(
    runtime,
    subject_device_id: str,
    *,
    if_none_match: str | None = None,
    now: int | None = None,
    request_id: str = "",
) -> dict[str, Any]:
    """Return the subject's cached document, a 304, or a newly issued document.

    Issuance bumps only the subject's sequence; it never bumps ``inventory_rev``
    and never touches, invalidates or re-sequences any other subject.
    """

    ts = now_s() if now is None else now
    with runtime.db.read() as conn:
        rev = get_rev(conn, "inventory_rev")
        doc = _latest_doc(conn, subject_device_id)
        if doc is not None and int(doc["revision"]) == rev and int(doc["expires_at"]) > ts:
            etag = inventory_etag(rev, int(doc["sequence"]))
            if _etag_matches(if_none_match, etag):
                return {"status": 304, "etag": etag, "envelope": None}
            return {"status": 200, "etag": etag, "envelope": _envelope_from_doc(doc)}

    # Issue a new document in one durable write transaction.
    with runtime.db.write() as conn:
        rev = get_rev(conn, "inventory_rev")
        doc = _latest_doc(conn, subject_device_id)
        if doc is not None and int(doc["revision"]) == rev and int(doc["expires_at"]) > ts:
            etag = inventory_etag(rev, int(doc["sequence"]))
            if _etag_matches(if_none_match, etag):
                return {"status": 304, "etag": etag, "envelope": None}
            return {"status": 200, "etag": etag, "envelope": _envelope_from_doc(doc)}
        subject_row = conn.execute(select(schema.devices).where(schema.devices.c.id == subject_device_id)).first()
        if subject_row is None:
            raise KeyError(subject_device_id)
        subject = dict(subject_row._mapping)
        state = _state_row(conn, subject_device_id)
        last_seq = int(state["last_sequence"]) if state else 0
        if doc is not None:
            last_seq = max(last_seq, int(doc["sequence"]))
        sequence = last_seq + 1
        expires_at = ts + INVENTORY_TTL_S
        payload = build_inventory_payload(
            runtime,
            conn,
            subject,
            revision=rev,
            sequence=sequence,
            issued_at=ts,
            expires_at=expires_at,
        )
        signatures = runtime.keys.sign_inventory(conn, payload)
        document_json = canonical_json(payload)
        signatures_json = canonical_json(signatures)
        conn.execute(
            schema.inventory_documents.insert().values(
                subject_device_id=subject_device_id,
                sequence=sequence,
                revision=rev,
                document_json=document_json,
                signatures_json=signatures_json,
                issued_at=ts,
                expires_at=expires_at,
            )
        )
        if state is None:
            conn.execute(
                schema.subject_inventory_state.insert().values(
                    subject_device_id=subject_device_id,
                    last_sequence=sequence,
                    last_revision=rev,
                    last_issued_at=ts,
                    updated_at=ts,
                )
            )
        else:
            conn.execute(
                update(schema.subject_inventory_state)
                .where(schema.subject_inventory_state.c.subject_device_id == subject_device_id)
                .values(last_sequence=sequence, last_revision=rev, last_issued_at=ts, updated_at=ts)
            )
        append_audit(
            conn,
            actor_type="device",
            actor_id=subject_device_id,
            action="inventory-issue",
            target=subject_device_id,
            result="ok",
            detail={
                "revision": rev,
                "sequence": sequence,
                "expires_at": iso(expires_at),
                "signer_kids": [s["kid"] for s in signatures],
            },
            request_id=request_id,
            now=ts,
        )
        envelope = {"payload": payload, "signatures": signatures}
    return {"status": 200, "etag": inventory_etag(rev, sequence), "envelope": envelope}


def inventory_content_digest(envelope: dict[str, Any]) -> str:
    """Compatibility wrapper: callers pass an envelope; delegate to the one algorithm."""

    return _trust_inventory_content_digest(envelope["payload"])
