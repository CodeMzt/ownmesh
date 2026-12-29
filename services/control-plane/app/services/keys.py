"""Signing keys: load public/private halves, sign documents, rotate keys.

Public halves live in ``signing_keys`` (DB); private Ed25519 seeds live only in
read-only files under ``secrets.dir/signing/`` (mode 0400).
"""

from __future__ import annotations

import secrets
from typing import Any

from sqlalchemy import select, update
from sqlalchemy.engine import Connection

from app.db import schema
from app.db.database import Database
from app.domain.crypto import (
    AUTHORITY_STATUSES,
    HOST_POLICY_PREFIX,
    INVENTORY_PREFIX,
    KID_RE,
    PASSWORD_TICKET_PREFIX,
    TARGET_CERTIFICATE_PREFIX,
    Signer,
    b64url_encode,
    ed25519_sign,
    generate_ed25519_keypair,
    iso_utc,
    sign_bootstrap_bundle,
    sign_envelope,
    sign_payload,
    signing_input,
)
from app.domain.trust import FORWARD_TRANSITIONS
from app.services.secrets import SecretStore
from app.services.store import SigningUnavailable, append_audit, bump_rev, now_s

DB_PURPOSE = {
    "target-authority": "target_certificate",
    "host_policy": "host_policy",
    "password-ticket": "password_ticket",
    "audit_archive": "audit_archive",
}
LABEL_PURPOSE = {
    "target_certificate": "target-authority",
    "host_policy": "host-policy",
    "password_ticket": "password-ticket",
    "audit_archive": "audit-archive",
    "backup": "backup",
}
KID_PREFIX = {
    "target_certificate": "ta_",
    "host_policy": "hp_",
    "password_ticket": "pt_",
    "audit_archive": "aa_",
}
# G1-11: a pending host-policy/password-ticket key must be announced for at
# least 7 days before activation, and a retiring key must stay in the overlap
# for at least 7 days before retirement.  The supported host-policy poll
# interval is at most 30 s, so the design's ">= 2 poll intervals" requirement is
# at most 60 s and is comfortably covered by 7 days.
HOST_KEY_ANNOUNCE_S = 7 * 86400
HOST_KEY_OVERLAP_S = 7 * 86400
# G2-01/G2-03: the previous active target-authority key stays in the
# mandatory signing overlap for at least 30 days, during which the active key
# and every retiring key sign inventory.  Before it leaves signing for
# verify_only, every active target certificate it signed must be reissued
# under the new active authority (old rows revoked in the same transaction);
# verify_only is retained until every certificate it signed has expired.
AUTHORITY_OVERLAP_S = 30 * 86400


def _key_obj(row: Any, *, with_status: bool) -> dict[str, Any]:
    purpose = LABEL_PURPOSE[row["purpose"]]
    obj: dict[str, Any] = {
        "kid": row["kid"],
        "purpose": purpose,
        "public_key": b64url_encode(bytes(row["public_key"])),
        "not_before": iso_utc(int(row["not_before"])),
        "not_after": iso_utc(int(row["not_after"])),
    }
    if with_status:
        obj["status"] = row["status"]
    return obj


class KeyService:
    def __init__(self, secrets_store: SecretStore) -> None:
        self.secrets = secrets_store

    # -- reads -----------------------------------------------------------------
    def rows(self, conn: Connection, purpose: str, statuses: tuple[str, ...] | None = None) -> list[dict[str, Any]]:
        stmt = select(schema.signing_keys).where(schema.signing_keys.c.purpose == purpose)
        if statuses is not None:
            stmt = stmt.where(schema.signing_keys.c.status.in_(statuses))
        rows = conn.execute(stmt.order_by(schema.signing_keys.c.kid)).all()
        return [dict(r._mapping) for r in rows]

    def authority_key_objects(self, conn: Connection) -> list[dict[str, Any]]:
        """All authority keys with signed status (active, retiring, next, verify_only, retired)."""

        rows = self.rows(conn, "target_certificate")
        order = {"active": 0, "retiring": 1, "next": 2, "verify_only": 3, "retired": 4}
        rows.sort(key=lambda r: (order.get(r["status"], 9), r["kid"]))
        return [_key_obj(r, with_status=True) for r in rows]

    def host_policy_key_objects(self, conn: Connection) -> list[dict[str, Any]]:
        """Announced host-policy key objects (pending, active and retiring; no signer status)."""

        rows = self.rows(conn, "host_policy", ("pending", "active", "retiring"))
        order = {"active": 0, "retiring": 1, "pending": 2}
        rows.sort(key=lambda r: (order.get(r["status"], 9), r["kid"]))
        return [_key_obj(r, with_status=False) for r in rows]

    def password_ticket_key_objects(self, conn: Connection) -> list[dict[str, Any]]:
        """Announced password-ticket key objects (pending, active and retiring; no signer status)."""

        rows = self.rows(conn, "password_ticket", ("pending", "active", "retiring"))
        order = {"active": 0, "retiring": 1, "pending": 2}
        rows.sort(key=lambda r: (order.get(r["status"], 9), r["kid"]))
        return [_key_obj(r, with_status=False) for r in rows]

    def active_key_objects(self, conn: Connection, purpose: str) -> list[dict[str, Any]]:
        """Active key objects without signer status, used as host-agent first-boot pins."""

        return [_key_obj(r, with_status=False) for r in self.rows(conn, purpose, ("active",))]

    def active_row(self, conn: Connection, purpose: str) -> dict[str, Any] | None:
        rows = self.rows(conn, purpose, ("active",))
        return rows[0] if rows else None

    # -- private key loading -----------------------------------------------------
    def private_key(self, purpose: str, kid: str):
        seed = self.secrets.read_signing_seed(purpose, kid)
        if seed is None:
            raise SigningUnavailable(f"private key for {purpose}/{kid} is not available")
        from app.domain.crypto import ed25519_private_from_seed

        return ed25519_private_from_seed(seed)

    def _signers(self, conn: Connection, purpose: str, *, require_active: bool = True) -> list[Signer]:
        rows = self.rows(conn, purpose, ("active", "retiring"))
        order = {"active": 0, "retiring": 1}
        rows.sort(key=lambda r: (order.get(r["status"], 9), r["kid"]))
        if require_active and not any(r["status"] == "active" for r in rows):
            raise SigningUnavailable(f"no active {purpose} signing key")
        return [Signer(kid=r["kid"], private_key=self.private_key(purpose, r["kid"])) for r in rows]

    # -- document signing ---------------------------------------------------------
    def sign_inventory(self, conn: Connection, payload: dict[str, Any]) -> list[dict[str, str]]:
        rows = self.rows(conn, "target_certificate", ("active", "retiring"))
        if not any(r["status"] == "active" for r in rows):
            raise SigningUnavailable("no active target-authority signing key")
        order = {"active": 0, "retiring": 1}
        rows.sort(key=lambda r: (order.get(r["status"], 9), r["kid"]))
        message_input = signing_input(INVENTORY_PREFIX, payload)
        out: list[dict[str, str]] = []
        for row in rows:
            priv = self.private_key("target_certificate", row["kid"])
            out.append({"kid": row["kid"], "signature": b64url_encode(ed25519_sign(priv, message_input))})
        return out

    def sign_host_policy(self, conn: Connection, payload: dict[str, Any]) -> list[dict[str, str]]:
        signers = self._signers(conn, "host_policy")
        return sign_envelope(HOST_POLICY_PREFIX, payload, signers)["signatures"]

    def sign_password_ticket(self, conn: Connection, payload: dict[str, Any]) -> list[dict[str, str]]:
        signers = self._signers(conn, "password_ticket")
        return sign_envelope(PASSWORD_TICKET_PREFIX, payload, signers)["signatures"]

    def sign_bundle(self, conn: Connection, unsigned_bundle: dict[str, Any]) -> dict[str, Any]:
        row = self.active_row(conn, "target_certificate")
        if row is None:
            raise SigningUnavailable("no active target-authority signing key")
        priv = self.private_key("target_certificate", row["kid"])
        return sign_bootstrap_bundle(unsigned_bundle, priv)

    def sign_target_certificate(self, conn: Connection, document: dict[str, Any]) -> tuple[str, bytes]:
        row = self.active_row(conn, "target_certificate")
        if row is None:
            raise SigningUnavailable("no active target-authority signing key")
        priv = self.private_key("target_certificate", row["kid"])
        return row["kid"], sign_payload(TARGET_CERTIFICATE_PREFIX, document, priv)


# ---------------------------------------------------------------------------
# Key lifecycle helpers (CLI/admin/test use; each runs in its own transaction)
# ---------------------------------------------------------------------------


def _insert_key(
    db: Database,
    secrets_store: SecretStore,
    *,
    purpose: str,
    kid: str,
    status: str,
    now: int,
    not_before: int | None = None,
    not_after: int | None = None,
    validity_days: int = 365,
) -> None:
    if not KID_RE.fullmatch(kid):
        raise ValueError(f"invalid kid {kid!r}")
    seed, public = generate_ed25519_keypair()
    nb = (now - 300) if not_before is None else not_before
    na = (now + validity_days * 86400) if not_after is None else not_after
    secrets_store.write_signing_seed(purpose, kid, seed)
    with db.write() as conn:
        conn.execute(
            schema.signing_keys.insert().values(
                kid=kid,
                purpose=purpose,
                public_key=public,
                status=status,
                not_before=nb,
                not_after=na,
                pending_announced_at=now if status == "pending" else None,
                retiring_since=now if status == "retiring" else None,
                retired_at=None,
                created_at=now,
            )
        )


def ensure_base_keys(db: Database, secrets_store: SecretStore, now: int | None = None) -> None:
    """Create the initial active keys (and initial immutable token files) if absent."""

    ts = now_s() if now is None else now
    secrets_store.ensure_dirs()
    if not secrets_store.has_master_key():
        secrets_store.write_master_key(secrets.token_bytes(32))
    for name, attr in (
        ("ops.token", "read_ops_token"),
        ("egress.service_token", "read_egress_service_token"),
        ("egress.metrics_token", "read_egress_metrics_token"),
    ):
        if getattr(secrets_store, attr)() is None:
            secrets_store.write_token(name)
    with db.write() as conn:
        existing = {
            row[0]
            for row in conn.execute(
                select(schema.signing_keys.c.purpose).where(schema.signing_keys.c.status.in_(("active", "pending", "next")))
            ).all()
        }
    defaults = [
        ("target_certificate", "ta_a1", "active", 730),
        ("host_policy", "hp_a1", "active", 400),
        ("password_ticket", "pt_a1", "active", 400),
        ("audit_archive", "aa_a1", "active", 730),
    ]
    for purpose, kid, status, days in defaults:
        if purpose in existing:
            continue
        if not secrets_store.signing_key_path(purpose, kid).exists():
            _insert_key(db, secrets_store, purpose=purpose, kid=kid, status=status, now=ts, validity_days=days)
            existing.add(purpose)


def _new_kid(conn: Connection, purpose: str) -> str:
    prefix = KID_PREFIX[purpose]
    while True:
        candidate = prefix + secrets.token_hex(4)
        exists = conn.execute(select(schema.signing_keys.c.kid).where(schema.signing_keys.c.kid == candidate)).first()
        if exists is None:
            return candidate


def announce_next_authority(db: Database, secrets_store: SecretStore, now: int | None = None) -> str:
    """Generate a successor authority key announced as ``next`` (not a signer)."""

    ts = now_s() if now is None else now
    with db.write() as conn:
        kid = _new_kid(conn, "target_certificate")
        seed, public = generate_ed25519_keypair()
        secrets_store.write_signing_seed("target_certificate", kid, seed)
        conn.execute(
            schema.signing_keys.insert().values(
                kid=kid,
                purpose="target_certificate",
                public_key=public,
                status="next",
                not_before=ts - 300,
                not_after=ts + 730 * 86400,
                pending_announced_at=None,
                retiring_since=None,
                retired_at=None,
                created_at=ts,
            )
        )
        bump_rev(conn, "inventory_rev", ts)
        append_audit(
            conn,
            actor_type="admin",
            actor_id="system",
            action="signing-key-announce",
            target=kid,
            result="ok",
            detail={"purpose": "target-authority", "status": "next"},
            now=ts,
        )
    return kid


def promote_authority(db: Database, secrets_store: SecretStore, kid: str, now: int | None = None) -> None:
    """Promote ``next`` -> ``active`` and demote the previous active to ``retiring``."""

    ts = now_s() if now is None else now
    with db.write() as conn:
        row = conn.execute(select(schema.signing_keys).where(schema.signing_keys.c.kid == kid)).first()
        if row is None or row._mapping["purpose"] != "target_certificate":
            raise ValueError("unknown target-authority kid")
        if row._mapping["status"] != "next":
            raise ValueError("only a next authority key can be promoted to active")
        old = conn.execute(
            select(schema.signing_keys).where(
                schema.signing_keys.c.purpose == "target_certificate",
                schema.signing_keys.c.status == "active",
            )
        ).all()
        for old_row in old:
            conn.execute(
                update(schema.signing_keys)
                .where(schema.signing_keys.c.kid == old_row._mapping["kid"])
                .values(status="retiring", retiring_since=ts)
            )
        conn.execute(
            update(schema.signing_keys)
            .where(schema.signing_keys.c.kid == kid)
            .values(status="active", retiring_since=None)
        )
        bump_rev(conn, "inventory_rev", ts)
        append_audit(
            conn,
            actor_type="admin",
            actor_id="system",
            action="signing-key-promote",
            target=kid,
            result="ok",
            detail={"purpose": "target-authority", "status": "active"},
            now=ts,
        )


def transition_authority(
    db: Database, secrets_store: SecretStore, kid: str, to_status: str, now: int | None = None
) -> None:
    """Move an authority key forward: retiring -> verify_only -> retired.

    ``next -> active`` is exclusively :func:`promote_authority`, and an active
    key is demoted only by promoting a successor.  A retiring key must wait the
    full 30-day overlap and have no active target certificates referencing it
    before moving to verify_only; it cannot jump directly to retired.  A
    verify_only key can only be retired once every certificate it signed has
    expired (revoked rows included; maximum certificate validity is 180 days).
    All checks run before any mutation so failures leave status, revisions and
    the audit log untouched.  Client verifiers keep their forward-only
    transition rules without these server-side timing/certificate gates.
    """

    ts = now_s() if now is None else now
    if to_status not in AUTHORITY_STATUSES:
        raise ValueError("invalid authority status")
    if to_status not in ("verify_only", "retired"):
        raise ValueError(
            "transition-authority only supports verify_only or retired; "
            "use promote-authority to move a next authority key to active"
        )
    with db.write() as conn:
        row = conn.execute(select(schema.signing_keys).where(schema.signing_keys.c.kid == kid)).first()
        if row is None or row._mapping["purpose"] != "target_certificate":
            raise ValueError("unknown target-authority kid")
        from_status = row._mapping["status"]
        if from_status == to_status:
            return
        if from_status == "active":
            raise ValueError(
                "the active authority key cannot transition directly; "
                "promote a successor first to move it to retiring"
            )
        if to_status not in FORWARD_TRANSITIONS.get(from_status, set()):
            raise ValueError(f"forbidden authority transition {from_status} -> {to_status}")
        if from_status == "retiring" and to_status == "retired":
            raise ValueError(
                f"retiring authority key {kid} cannot move directly to retired; "
                "wait out the 30-day overlap, reissue/revoke its active target certificates, "
                "and transition it to verify_only first"
            )
        if from_status == "retiring" and to_status == "verify_only":
            retiring_since = row._mapping["retiring_since"]
            if retiring_since is None:
                raise ValueError(
                    f"retiring authority key {kid} has no recorded retirement-start time; "
                    f"it must complete a fresh 30-day ({AUTHORITY_OVERLAP_S}s) overlap before verify_only"
                )
            overlap_age = ts - int(retiring_since)
            if overlap_age < AUTHORITY_OVERLAP_S:
                raise ValueError(
                    f"authority key {kid} has been retiring for {overlap_age}s; verify_only requires at least "
                    f"30 days ({AUTHORITY_OVERLAP_S}s) of overlap since it became retiring"
                )
            active_certs = conn.execute(
                select(schema.target_certificates.c.id).where(
                    schema.target_certificates.c.kid == kid,
                    schema.target_certificates.c.revoked_at.is_(None),
                )
            ).all()
            if active_certs:
                raise ValueError(
                    f"authority key {kid} still signs {len(active_certs)} active target certificate(s); "
                    "reissue every active target certificate under the active authority and revoke the old "
                    "rows before moving it to verify_only"
                )
        if from_status == "verify_only" and to_status == "retired":
            unexpired_certs = conn.execute(
                select(schema.target_certificates.c.id).where(
                    schema.target_certificates.c.kid == kid,
                    schema.target_certificates.c.not_after > ts,
                )
            ).all()
            if unexpired_certs:
                raise ValueError(
                    f"authority key {kid} still has {len(unexpired_certs)} unexpired target certificate(s) "
                    "(revoked certificates included); keep it verify_only until every certificate it signed "
                    "has expired"
                )
        values: dict[str, Any] = {"status": to_status}
        if to_status == "retired":
            values["retired_at"] = ts
        conn.execute(update(schema.signing_keys).where(schema.signing_keys.c.kid == kid).values(**values))
        bump_rev(conn, "inventory_rev", ts)
        append_audit(
            conn,
            actor_type="admin",
            actor_id="system",
            action="signing-key-transition",
            target=kid,
            result="ok",
            detail={"purpose": "target-authority", "from": from_status, "to": to_status},
            now=ts,
        )


def add_host_key(
    db: Database, secrets_store: SecretStore, purpose: str, now: int | None = None, kid: str | None = None
) -> str:
    """Create a pending host-policy or password-ticket key and start its announcement clock.

    The key is immediately included in host-policy/inventory/bundle
    announcement arrays, but never signs until activation.  Key-set changes
    bump ``inventory_rev`` (never ``policy_rev``) so cached signed inventory
    documents cannot hide the announcement.
    """

    if purpose not in ("host_policy", "password_ticket"):
        raise ValueError("purpose must be host_policy or password_ticket")
    ts = now_s() if now is None else now
    with db.write() as conn:
        new_kid = kid or _new_kid(conn, purpose)
        seed, public = generate_ed25519_keypair()
        secrets_store.write_signing_seed(purpose, new_kid, seed)
        conn.execute(
            schema.signing_keys.insert().values(
                kid=new_kid,
                purpose=purpose,
                public_key=public,
                status="pending",
                not_before=ts - 300,
                not_after=ts + 400 * 86400,
                pending_announced_at=ts,
                retiring_since=None,
                retired_at=None,
                created_at=ts,
            )
        )
        bump_rev(conn, "inventory_rev", ts)
        append_audit(
            conn,
            actor_type="admin",
            actor_id="system",
            action="signing-key-add",
            target=new_kid,
            result="ok",
            detail={"purpose": purpose, "status": "pending"},
            now=ts,
        )
    return new_kid


def activate_host_key(
    db: Database, secrets_store: SecretStore, purpose: str, kid: str, now: int | None = None
) -> None:
    """Activate a pending host key after its >=7-day announcement window.

    The previous active key becomes ``retiring`` and records ``retiring_since``
    so the >=7-day retirement overlap is enforced separately.
    """

    if purpose not in ("host_policy", "password_ticket"):
        raise ValueError("purpose must be host_policy or password_ticket")
    ts = now_s() if now is None else now
    with db.write() as conn:
        row = conn.execute(select(schema.signing_keys).where(schema.signing_keys.c.kid == kid)).first()
        if row is None or row._mapping["purpose"] != purpose:
            raise ValueError("unknown key")
        current = row._mapping["status"]
        if current != "pending":
            raise ValueError(f"key must be pending before activation (current status: {current})")
        announced_at = row._mapping["pending_announced_at"]
        if announced_at is None:
            raise ValueError(
                f"pending key {kid} has no recorded announcement time; announce it and wait at least "
                f"7 days ({HOST_KEY_ANNOUNCE_S}s) before activation"
            )
        announced_age = ts - int(announced_at)
        if announced_age < HOST_KEY_ANNOUNCE_S:
            raise ValueError(
                f"key {kid} has been announced for {announced_age}s; activation requires at least "
                f"7 days ({HOST_KEY_ANNOUNCE_S}s) of pre-announcement (host poll interval max 30s; "
                "2 poll intervals <=60s are covered by the 7-day window)"
            )
        old = conn.execute(
            select(schema.signing_keys).where(
                schema.signing_keys.c.purpose == purpose, schema.signing_keys.c.status == "active"
            )
        ).all()
        for old_row in old:
            conn.execute(
                update(schema.signing_keys)
                .where(schema.signing_keys.c.kid == old_row._mapping["kid"])
                .values(status="retiring", retiring_since=ts)
            )
        conn.execute(
            update(schema.signing_keys)
            .where(schema.signing_keys.c.kid == kid)
            .values(status="active", retiring_since=None)
        )
        bump_rev(conn, "inventory_rev", ts)
        append_audit(
            conn,
            actor_type="admin",
            actor_id="system",
            action="signing-key-activate",
            target=kid,
            result="ok",
            detail={"purpose": purpose, "status": "active"},
            now=ts,
        )


def retire_host_key(db: Database, secrets_store: SecretStore, purpose: str, kid: str, now: int | None = None) -> None:
    """Retire a retiring host key after its >=7-day overlap starting at retiring_since."""

    if purpose not in ("host_policy", "password_ticket"):
        raise ValueError("purpose must be host_policy or password_ticket")
    ts = now_s() if now is None else now
    with db.write() as conn:
        row = conn.execute(select(schema.signing_keys).where(schema.signing_keys.c.kid == kid)).first()
        if row is None or row._mapping["purpose"] != purpose:
            raise ValueError("unknown key")
        current = row._mapping["status"]
        if current == "active":
            raise ValueError("active key cannot be retired directly; activate a successor first")
        if current == "pending":
            raise ValueError("pending key cannot be retired directly; only a retiring key can be retired")
        if current == "retired":
            raise ValueError("retired key cannot be retired again; retirement is terminal")
        if current != "retiring":
            raise ValueError(f"key must be retiring before retirement (current status: {current})")
        retiring_since = row._mapping["retiring_since"]
        if retiring_since is None:
            raise ValueError(
                f"retiring key {kid} has no recorded retirement-start time; it must complete a fresh "
                f"7-day ({HOST_KEY_OVERLAP_S}s) overlap before retirement"
            )
        overlap_age = ts - int(retiring_since)
        if overlap_age < HOST_KEY_OVERLAP_S:
            raise ValueError(
                f"key {kid} has been retiring for {overlap_age}s; retirement requires at least "
                f"7 days ({HOST_KEY_OVERLAP_S}s) of overlap since it became retiring"
            )
        conn.execute(
            update(schema.signing_keys)
            .where(schema.signing_keys.c.kid == kid)
            .values(status="retired", retired_at=ts)
        )
        bump_rev(conn, "inventory_rev", ts)
        append_audit(
            conn,
            actor_type="admin",
            actor_id="system",
            action="signing-key-retire",
            target=kid,
            result="ok",
            detail={"purpose": purpose, "status": "retired"},
            now=ts,
        )
