"""Process runtime: database, secrets, signing keys, caches and test adapters."""

from __future__ import annotations

import asyncio
import os
import secrets
import time
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import select, update

from app.adapters.egress_metrics import EgressMetricsAdapter, HttpEgressMetricsAdapter
from app.adapters.headscale import HeadscaleClient
from app.config import Settings
from app.db import migrate, schema
from app.db.database import Database
from app.domain import totp as totp_mod
from app.domain.password import hash_password
from app.domain.totp import encode_totp_seed
from app.services.events import EventHub
from app.services.keys import KeyService, ensure_base_keys
from app.services.secrets import SecretStore
from app.services.store import (
    append_audit,
    bump_rev,
    delete_setting,
    get_rev,
    get_setting,
    now_s,
    set_setting,
)

RESTORE_ENV = "OWNMESH_RESTORE_QUARANTINE"


class InMemoryRateLimiter:
    """Fixed-window counters for in-memory scopes (portal, bootstrap, pairing)."""

    def __init__(self, capacity: int = 16384) -> None:
        self._capacity = capacity
        self._buckets: dict[str, tuple[int, int]] = {}
        self._reap_at = 0

    def hit(self, scope: str, limit: int, window_s: int, now: int | None = None) -> tuple[bool, int]:
        ts = now_s() if now is None else now
        window_start = ts - (ts % window_s)
        until = window_start + window_s
        if scope not in self._buckets and len(self._buckets) >= self._capacity:
            if ts >= self._reap_at:
                # Never evict a live budget to admit an arbitrary new token.
                self._buckets = {k: v for k, v in self._buckets.items() if v[0] > ts}
                self._reap_at = min((v[0] for v in self._buckets.values()), default=until)
            if len(self._buckets) >= self._capacity:
                return False, max(1, self._reap_at - ts)
        expires, count = self._buckets.get(scope, (until, 0))
        if expires != until:
            count = 0
        if count >= limit:
            return False, max(1, until - ts)
        self._buckets[scope] = (until, count + 1)
        return True, 0

    def reset(self) -> None:
        self._buckets.clear()
        self._reap_at = 0


class FakeHeadscale:
    """In-memory adapter enabled only by the explicit development flag."""

    status = "fake"

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.nodes: dict[str, dict[str, Any]] = {}
        self.preauth: dict[str, dict[str, Any]] = {}

    async def create_preauth_key(self, device_id: str, now: int | None = None, ttl_s: int = 900, *, user=None) -> dict[str, Any]:
        ts = now_s() if now is None else now
        key = "hskey-auth-" + secrets.token_hex(16)
        preauth_id = "pre_" + secrets.token_hex(4)
        self.preauth[key] = {"id": preauth_id, "device_id": device_id, "expires_at": ts + ttl_s}
        return {"key": key, "id": preauth_id, "expires_at": ts + ttl_s}

    def register_node(
        self, device_id: str, ipv4: str, ipv6: str | None = None, node_id: str | None = None
    ) -> str:
        """Simulate a Headscale node registering for ``device_id`` (test helper)."""

        nid = node_id or f"node_{device_id}"
        addresses = [ipv4] + ([ipv6] if ipv6 else [])
        self.nodes[nid] = {"id": nid, "device_id": device_id, "addresses": addresses}
        return nid

    async def get_node(self, node_id: str) -> dict[str, Any] | None:
        return self.nodes.get(node_id)

    async def node_for_device(self, device_id: str, *, user=None) -> dict[str, Any] | None:
        for node in self.nodes.values():
            if node["device_id"] == device_id:
                return node
        return None

    def delete_node(self, node_id: str) -> None:
        self.nodes.pop(node_id, None)

    def expire_preauth(self, key: str) -> None:
        self.preauth.pop(key, None)


@dataclass
class Runtime:
    settings: Settings
    db: Database
    secrets: SecretStore
    keys: KeyService
    headscale: HeadscaleClient | FakeHeadscale
    instance_id: str
    hub: EventHub = field(default_factory=EventHub)
    limiter: InMemoryRateLimiter = field(default_factory=InMemoryRateLimiter)
    restore_env: bool = False
    started_at: int = field(default_factory=now_s)
    startup_freeze_cleared: bool = False
    password_checks: asyncio.Lock = field(default_factory=asyncio.Lock)
    enrolling: set[str] = field(default_factory=set)
    cleaning_headscale: set[str] = field(default_factory=set)
    egress_metrics: EgressMetricsAdapter = field(default_factory=HttpEgressMetricsAdapter)
    # Replace the snapshot as a unit. An online node ID alone is not an identity.
    node_presence: tuple[frozenset[tuple[str, str]], float] = field(default_factory=lambda: (frozenset(), 0.0))

    def update_node_presence(self, nodes: list[dict[str, Any]]) -> None:
        online = frozenset((n["id"], n["user"]) for n in nodes if n["online"])
        self.node_presence = (online, time.monotonic())

    def device_online(self, device: dict[str, Any]) -> bool:
        if device["status"] != "active" or device["kind"] == "proxy_only":
            return False
        online, polled_at = self.node_presence
        age = time.monotonic() - polled_at
        return (0 <= age <= self.settings.mesh.inventory_stale_s
                and (device.get("headscale_node_id"), device.get("headscale_user")) in online)

    @property
    def fake_headscale(self) -> FakeHeadscale:
        if not isinstance(self.headscale, FakeHeadscale):
            raise RuntimeError("fake Headscale is disabled")
        return self.headscale

    # -- construction ------------------------------------------------------------
    @classmethod
    def open(
        cls,
        settings: Settings,
        *,
        initialize: bool = False,
        service_start: bool = True,
        admin_password: str | None = None,
        totp_secret: str | None = None,
        env: dict[str, str] | None = None,
        fake_headscale: FakeHeadscale | None = None,
        egress_metrics: EgressMetricsAdapter | None = None,
    ) -> Runtime:
        if settings.development.fake_headscale:
            adapter = fake_headscale or FakeHeadscale(settings)
        else:
            if fake_headscale is not None:
                raise ValueError("fake Headscale requires development.fake_headscale")
            adapter = HeadscaleClient(settings)
        db_path = settings.db.path
        head = migrate.head_revision()
        current = migrate.current_revision(db_path)
        if current != head:
            if settings.db.auto_migrate and current is None:
                migrate.upgrade(db_path)
            else:
                raise RuntimeError(
                    f"database schema is at {current!r}, expected Alembic head {head!r}; run `meshctl db upgrade`"
                )
        db = Database(
            db_path,
            busy_timeout_ms=settings.db.busy_timeout_ms,
            wal_autocheckpoint=settings.db.wal_autocheckpoint,
            readers=settings.db.readers,
        )
        store = SecretStore(settings)
        ts = now_s()
        if initialize:
            ensure_base_keys(db, store, ts)
            with db.write() as conn:
                if get_setting(conn, "instance_id") is None:
                    set_setting(conn, "instance_id", "inst_" + secrets.token_hex(6), ts)
                if admin_password is not None:
                    store.write_verifier(hash_password(admin_password))
                    set_setting(conn, "verifier_digest", store.file_sha256(store.verifier_path), ts)
                    set_setting(conn, "verifier_rev", max(1, get_rev(conn, "verifier_rev")), ts)
                if totp_secret is not None:
                    store.write_totp(encode_totp_seed(totp_mod.decode_totp_seed(totp_secret)))
                    set_setting(conn, "totp_digest", store.file_sha256(store.totp_path), ts)
                    delete_setting(conn, "totp_last_step")
        with db.read() as conn:
            instance_id = get_setting(conn, "instance_id")
        if instance_id is None:
            # Tolerate an uninitialized DB opened without initialize=True (tests/CLI).
            with db.write() as conn:
                instance_id = "inst_" + secrets.token_hex(6)
                set_setting(conn, "instance_id", instance_id, ts)
        runtime = cls(
            settings=settings,
            db=db,
            secrets=store,
            keys=KeyService(store),
            headscale=adapter,
            instance_id=str(instance_id),
            restore_env=((os.environ if env is None else env).get(RESTORE_ENV) == "1"),
            egress_metrics=HttpEgressMetricsAdapter() if egress_metrics is None else egress_metrics,
        )
        db.on_revisions = runtime.hub.committed
        # A local helper may run alongside the server during a backup.
        if service_start:
            reconcile_auth_digests(runtime)
            clear_freeze_on_startup(runtime)
        return runtime

    # -- helpers -------------------------------------------------------------------
    def master_key(self) -> bytes:
        return self.secrets.read_master_key()

    def is_quarantined(self) -> bool:
        if self.restore_env:
            return True
        with self.db.read() as conn:
            row = conn.execute(select(schema.restore_state.c.quarantined).where(schema.restore_state.c.id == 1)).first()
        return bool(row and row[0] == 1)

    def restore_row(self) -> dict[str, Any] | None:
        with self.db.read() as conn:
            row = conn.execute(select(schema.restore_state).where(schema.restore_state.c.id == 1)).first()
        return dict(row._mapping) if row is not None else None

    def egress_phase(self) -> str:
        with self.db.read() as conn:
            row = conn.execute(select(schema.egress_registration.c.phase).where(schema.egress_registration.c.id == 1)).first()
        return str(row[0]) if row else "pending"

    # -- startup reconciliation --------------------------------------------------------
    def close(self) -> None:
        self.db.dispose()


def reconcile_auth_digests(runtime: Runtime, now: int | None = None) -> None:
    """Startup reconciliation of admin.verifier / admin.totp digests (02 §5.4)."""

    ts = now_s() if now is None else now
    verifier_digest = runtime.secrets.file_sha256(runtime.secrets.verifier_path)
    totp_digest = runtime.secrets.file_sha256(runtime.secrets.totp_path)
    with runtime.db.write() as conn:
        stored_verifier = get_setting(conn, "verifier_digest")
        if verifier_digest is not None and verifier_digest != stored_verifier:
            rev = bump_rev(conn, "verifier_rev", ts)
            conn.execute(
                update(schema.sessions)
                .where(schema.sessions.c.auth_method == "password_totp", schema.sessions.c.revoked_at.is_(None))
                .values(revoked_at=ts)
            )
            set_setting(conn, "verifier_digest", verifier_digest, ts)
            append_audit(
                conn,
                actor_type="system",
                actor_id="system",
                action="verifier-reconciled",
                target=None,
                result="ok",
                detail={"verifier_rev": rev},
                now=ts,
            )
        stored_totp = get_setting(conn, "totp_digest")
        if totp_digest is not None and totp_digest != stored_totp:
            set_setting(conn, "totp_digest", totp_digest, ts)
            delete_setting(conn, "totp_last_step")
            append_audit(
                conn,
                actor_type="system",
                actor_id="system",
                action="totp-reconciled",
                target=None,
                result="ok",
                detail={},
                now=ts,
            )


def clear_freeze_on_startup(runtime: Runtime, now: int | None = None) -> None:
    ts = now_s() if now is None else now
    with runtime.db.write() as conn:
        row = conn.execute(select(schema.maintenance).where(schema.maintenance.c.id == 1)).first()
        if row is not None and row._mapping["freeze_id"] is not None:
            conn.execute(
                update(schema.maintenance)
                .where(schema.maintenance.c.id == 1)
                .values(freeze_id=None, expires_at=None, updated_at=ts)
            )
            delete_setting(conn, "maintenance_freeze")
            append_audit(
                conn,
                actor_type="system",
                actor_id="system",
                action="maintenance-freeze-cleared",
                target=None,
                result="ok",
                detail={"freeze_id": row._mapping["freeze_id"], "reason": "startup"},
                now=ts,
            )
            runtime.startup_freeze_cleared = True
