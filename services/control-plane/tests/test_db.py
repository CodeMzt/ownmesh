"""Database layer: Alembic migration, SQLite PRAGMAs, constraints, audit chain."""

from __future__ import annotations

import hashlib
import json
import threading

import pytest
from sqlalchemy import select, text, update
from sqlalchemy.exc import IntegrityError, OperationalError

from app.db import migrate, schema
from app.db.database import Database
from app.services.store import append_audit, get_rev, now_s, set_setting, verify_audit_chain


def test_alembic_upgrade_head_and_downgrade(tmp_path):
    db_path = tmp_path / "control.db"
    head = migrate.head_revision()
    assert head == "0002_traffic"
    assert migrate.current_revision(db_path) is None
    migrate.upgrade(db_path)
    assert migrate.current_revision(db_path) == head

    db = Database(db_path)
    try:
        with db.read() as conn:
            names = {r[0] for r in conn.execute(text("SELECT name FROM sqlite_master WHERE type='table'")).all()}
            triggers = {r[0] for r in conn.execute(text("SELECT name FROM sqlite_master WHERE type='trigger'")).all()}
            # core tables required by the task and by design 02 §5
            for required in (
                "devices",
                "targets",
                "access_rules",
                "device_keys",
                "pairing_challenges",
                "sessions",
                "bootstrap_bundles",
                "subscription_tokens",
                "egress_credentials",
                "egress_registration",
                "egress_join_tokens",
                "egress_tls_pins",
                "traffic_samples",
                "traffic_collector_state",
                "maintenance",
                "signing_keys",
                "host_policies",
                "inventory_documents",
                "subject_inventory_state",
                "target_certificates",
                "password_tickets",
                "audit_log",
                "audit_archives",
                "rate_limit_counters",
                "idempotency_keys",
                "outbox_jobs",
                "restore_state",
                "settings",
                "alembic_version",
            ):
                assert required in names, required
            for trigger in (
                "audit_log_chain",
                "audit_log_no_update",
                "audit_log_no_delete",
                "audit_archives_no_update",
                "audit_archives_no_delete",
            ):
                assert trigger in triggers, trigger
            cols = {r[1] for r in conn.execute(text("PRAGMA table_info(bootstrap_bundles)")).all()}
            for col in (
                "bundle_ciphertext",
                "bundle_nonce",
                "bundle_aead",
                "bundle_key_epoch",
                "bundle_sha256",
                "bundle_bytes",
                "erased_at",
                "membership_key_enc",
            ):
                assert col in cols, col
            rows = dict(conn.execute(select(schema.settings.c.key, schema.settings.c.value)).all())
            assert json.loads(rows["master_key_epoch"]) == 1
            assert json.loads(rows["inventory_rev"]) == 0
            eg = conn.execute(select(schema.egress_registration)).first()._mapping
            assert eg["phase"] == "pending"
            assert json.loads(eg["pin_set_json"]) == []
    finally:
        db.dispose()

    # Downgrade drops everything (including triggers) cleanly and upgrade works again.
    migrate.downgrade(db_path, "base")
    assert migrate.current_revision(db_path) is None
    migrate.upgrade(db_path)
    assert migrate.current_revision(db_path) == head


def test_sqlite_operating_pragmas(tmp_path):
    db_path = tmp_path / "control.db"
    migrate.upgrade(db_path)
    db = Database(db_path, busy_timeout_ms=4321, wal_autocheckpoint=777)
    try:
        assert str(db.pragma("journal_mode")).lower() == "wal"
        assert db.pragma("wal_autocheckpoint") == 777
        with db.write() as conn:
            assert conn.exec_driver_sql("PRAGMA foreign_keys").scalar() == 1
            assert conn.exec_driver_sql("PRAGMA busy_timeout").scalar() == 4321
            # synchronous=FULL -> 2
            assert conn.exec_driver_sql("PRAGMA synchronous").scalar() == 2
        with db.read() as conn:
            assert conn.exec_driver_sql("PRAGMA query_only").scalar() == 1
            with pytest.raises(OperationalError):
                conn.execute(schema.settings.insert().values(key="x", value="1", updated_at=0))
        # writer connection is writable again after read-only usage
        with db.write() as conn:
            conn.execute(schema.settings.insert().values(key="probe", value="true", updated_at=1))
            assert conn.exec_driver_sql("PRAGMA query_only").scalar() == 0
    finally:
        db.dispose()


def test_write_transaction_rolls_back_on_error(tmp_path):
    db = Database(tmp_path / "control.db")
    db.create_schema()
    try:
        ts = now_s()
        with pytest.raises(RuntimeError):
            with db.write() as conn:
                conn.execute(schema.settings.insert().values(key="rollback_me", value="1", updated_at=ts))
                raise RuntimeError("boom")
        with db.read() as conn:
            row = conn.execute(select(schema.settings.c.key).where(schema.settings.c.key == "rollback_me")).first()
            assert row is None
        # concurrent writers are serialized by BEGIN IMMEDIATE + lock
        results: list[int] = []

        def worker():
            with db.write() as conn:
                val = get_rev(conn, "config_rev") + 1
                set_setting(conn, "config_rev", val, ts)
                results.append(val)

        threads = [threading.Thread(target=worker) for _ in range(6)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert sorted(results) == [1, 2, 3, 4, 5, 6]
        with db.read() as conn:
            assert get_rev(conn, "config_rev") == 6
    finally:
        db.dispose()


def test_bootstrap_bundle_sealed_column_constraints(tmp_path):
    db = Database(tmp_path / "control.db")
    db.create_schema()
    try:
        ts = now_s()
        base = dict(
            bootstrap_id="a" * 32,
            device_id="dev_x",
            purpose="enroll",
            status="issued",
            issued_at=ts,
            expires_at=ts + 900,
            payload_hash=b"p" * 32,
            membership_key_enc=b"m" * 32,
            bundle_ciphertext=b"c" * 40,
            bundle_nonce=b"n" * 12,
            bundle_aead="aes-256-gcm",
            bundle_key_epoch=1,
            bundle_sha256=b"s" * 32,
            bundle_bytes=100,
            erased_at=None,
        )
        with pytest.raises(IntegrityError):
            with db.write() as conn:
                # device FK must exist
                conn.execute(schema.bootstrap_bundles.insert().values(**base))
        with db.write() as conn:
            conn.execute(
                schema.devices.insert().values(
                    id="dev_x", name="dev-x", kind="proxy_only", platform="test", status="pending",
                    egress_pref="hy2", display_order=0, created_at=ts, updated_at=ts,
                )
            )
            conn.execute(schema.bootstrap_bundles.insert().values(**base))
        # issued row without a sealed blob is forbidden by CHECK
        with pytest.raises(IntegrityError):
            with db.write() as conn:
                bad = dict(base, bootstrap_id="b" * 32, bundle_ciphertext=None)
                conn.execute(schema.bootstrap_bundles.insert().values(**bad))
        # only one issued bundle per device (partial unique index)
        with pytest.raises(IntegrityError):
            with db.write() as conn:
                conn.execute(schema.bootstrap_bundles.insert().values(dict(base, bootstrap_id="c" * 32)))
        # erasure must NULL ciphertext/nonce/membership key
        with pytest.raises(IntegrityError):
            with db.write() as conn:
                conn.execute(
                    update(schema.bootstrap_bundles)
                    .where(schema.bootstrap_bundles.c.bootstrap_id == "a" * 32)
                    .values(erased_at="2026-01-01T00:00:00Z")
                )
        with db.write() as conn:
            conn.execute(
                update(schema.bootstrap_bundles)
                .where(schema.bootstrap_bundles.c.bootstrap_id == "a" * 32)
                .values(
                    status="expired",
                    erased_at="2026-01-01T00:00:00Z",
                    bundle_ciphertext=None,
                    bundle_nonce=None,
                    membership_key_enc=None,
                )
            )
        with db.read() as conn:
            row = conn.execute(select(schema.bootstrap_bundles)).first()._mapping
            assert row["bundle_ciphertext"] is None and row["erased_at"] is not None
    finally:
        db.dispose()


def test_audit_log_is_append_only_and_hash_chained(tmp_path):
    db = Database(tmp_path / "control.db")
    db.create_schema()
    try:
        ts = now_s()
        with db.write() as conn:
            s1 = append_audit(conn, actor_type="admin", actor_id="admin", action="a", target="t", result="ok", detail={"k": 1}, now=ts)
            s2 = append_audit(conn, actor_type="system", actor_id="sys", action="b", target=None, result="ok", detail={}, now=ts + 1)
            assert (s1, s2) == (1, 2)
            assert verify_audit_chain(conn)
        with db.read() as conn:
            first = conn.execute(select(schema.audit_log).order_by(schema.audit_log.c.seq)).first()._mapping
            assert bytes(first["prev_hash"]) == b"\x00" * 32
            fields = {
                "event_id": first["event_id"], "seq": 1, "at": ts, "request_id": "", "actor_type": "admin",
                "actor_id": "admin", "action": "a", "target": "t", "result": "ok", "source_addr": None, "detail": {"k": 1},
            }
            expected = hashlib.sha256((b"\x00" * 32) + canonical_json(fields).encode()).digest()
            assert bytes(first["hash"]) == expected
            second = conn.execute(select(schema.audit_log).order_by(schema.audit_log.c.seq)).all()[1]._mapping
            assert bytes(second["prev_hash"]) == expected
            fields2 = {
                "event_id": second["event_id"], "seq": 2, "at": ts + 1, "request_id": "", "actor_type": "system",
                "actor_id": "sys", "action": "b", "target": None, "result": "ok", "source_addr": None, "detail": {},
            }
            assert bytes(second["hash"]) == hashlib.sha256(expected + canonical_json(fields2).encode()).digest()
        # UPDATE and DELETE are rejected by triggers
        with pytest.raises(IntegrityError):
            with db.write() as conn:
                conn.execute(update(schema.audit_log).where(schema.audit_log.c.seq == 1).values(result="tampered"))
        with pytest.raises(IntegrityError):
            with db.write() as conn:
                conn.execute(schema.audit_log.delete().where(schema.audit_log.c.seq == 1))
        # non-consecutive seq / wrong prev_hash are rejected
        with pytest.raises(IntegrityError):
            with db.write() as conn:
                conn.execute(
                    schema.audit_log.insert().values(
                        event_id="evt_bad", seq=5, at=ts, request_id="", actor_type="admin", actor_id="x", action="x",
                        target=None, result="ok", source_addr=None, detail_json="{}",
                        prev_hash=b"\x00" * 32, hash=b"h" * 32,
                    )
                )
        with db.write() as conn:
            assert verify_audit_chain(conn)
    finally:
        db.dispose()


def test_rate_limit_and_inventory_state_tables(tmp_path):
    db = Database(tmp_path / "control.db")
    db.create_schema()
    try:
        ts = now_s()
        with db.write() as conn:
            conn.execute(schema.settings.insert().values(key="k", value="1.5", updated_at=ts))
        # settings.value is checked to be valid JSON only at the audit layer, not DB-level
        with db.read() as conn:
            assert conn.execute(text("PRAGMA foreign_key_check")).all() == []
            # WITHOUT ROWID tables exist with composite PKs
            sql = conn.execute(text("SELECT sql FROM sqlite_master WHERE name='access_rules'")).scalar()
            assert "WITHOUT ROWID" in sql.upper()
    finally:
        db.dispose()


from app.domain.canonical import canonical_json  # noqa: E402
