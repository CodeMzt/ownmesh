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
    assert head == "0004_authority_overlap"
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
            key_cols = {r[1] for r in conn.execute(text("PRAGMA table_info(signing_keys)")).all()}
            assert {"pending_announced_at", "retiring_since"} <= key_cols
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


def test_host_key_overlap_migration_backfills_legacy_rows_conservatively(tmp_path):
    """Legacy pending/retiring rows cannot bypass the 7-day gates via created_at."""

    import time

    db_path = tmp_path / "legacy-keys.db"
    migrate.upgrade(db_path, "head")
    from app.db.migrate import current_revision
    from app.services.keys import activate_host_key, retire_host_key

    old_created = int(time.time()) - 30 * 86400
    # Simulate a pre-0003 database: remove the new columns and move the
    # Alembic head marker back to 0002 while keeping a legacy-shaped row set.
    import sqlite3

    with sqlite3.connect(db_path) as conn:
        conn.execute("ALTER TABLE signing_keys DROP COLUMN pending_announced_at")
        conn.execute("ALTER TABLE signing_keys DROP COLUMN retiring_since")
        conn.execute("UPDATE alembic_version SET version_num = '0002_traffic'")
        conn.execute("UPDATE settings SET value = '7' WHERE key = 'inventory_rev'")
        conn.execute("UPDATE settings SET value = '3' WHERE key = 'policy_rev'")
        conn.executemany(
            """
            INSERT INTO signing_keys
                (kid, purpose, public_key, status, not_before, not_after, retired_at, created_at)
            VALUES (?, ?, ?, ?, ?, ?, NULL, ?)
            """,
            [
                ("hp_legacy_active", "host_policy", b"\x01" * 32, "active", old_created - 300, old_created + 400 * 86400, old_created),
                ("hp_legacy_pending", "host_policy", b"\x02" * 32, "pending", old_created - 300, old_created + 400 * 86400, old_created),
                ("pt_legacy_retiring", "password_ticket", b"\x03" * 32, "retiring", old_created - 300, old_created + 400 * 86400, old_created),
            ],
        )
        conn.commit()
    assert current_revision(db_path) == "0002_traffic"
    before = int(time.time())
    migrate.upgrade(db_path, "0003_host_key_overlap")
    after = int(time.time())
    assert current_revision(db_path) == "0003_host_key_overlap"

    db = Database(db_path)
    try:
        with db.read() as conn:
            rows = {
                row._mapping["kid"]: dict(row._mapping)
                for row in conn.execute(select(schema.signing_keys)).all()
            }
            settings = dict(conn.execute(select(schema.settings.c.key, schema.settings.c.value)).all())
        pending_stamp = int(rows["hp_legacy_pending"]["pending_announced_at"])
        retiring_stamp = int(rows["pt_legacy_retiring"]["retiring_since"])
        assert before <= pending_stamp <= after
        assert before <= retiring_stamp <= after
        # Never inferred from the 30-day-old created_at.
        assert pending_stamp != old_created and retiring_stamp != old_created
        assert pending_stamp >= old_created + 20 * 86400
        # Active rows have no rotation window start; key-set announcement change
        # bumps inventory_rev but never policy_rev.
        assert rows["hp_legacy_active"]["pending_announced_at"] is None
        assert rows["hp_legacy_active"]["retiring_since"] is None
        assert json.loads(settings["inventory_rev"]) == 8
        assert json.loads(settings["policy_rev"]) == 3
        # Upgrading to the current head (0004) has no legacy retiring
        # authority rows to backfill here, so it must not bump revisions.
        migrate.upgrade(db_path)
        assert current_revision(db_path) == "0004_authority_overlap"
        with db.read() as conn:
            settings = dict(conn.execute(select(schema.settings.c.key, schema.settings.c.value)).all())
        assert json.loads(settings["inventory_rev"]) == 8
        assert json.loads(settings["policy_rev"]) == 3

        # Using created_at + 7d must not activate/retire the legacy rows.
        with pytest.raises(ValueError):
            activate_host_key(db, None, "host_policy", "hp_legacy_pending", now=old_created + 7 * 86400)
        with pytest.raises(ValueError):
            activate_host_key(db, None, "host_policy", "hp_legacy_pending", now=pending_stamp + 7 * 86400 - 1)
        activate_host_key(db, None, "host_policy", "hp_legacy_pending", now=pending_stamp + 7 * 86400)

        with pytest.raises(ValueError):
            retire_host_key(db, None, "password_ticket", "pt_legacy_retiring", now=old_created + 7 * 86400)
        with pytest.raises(ValueError):
            retire_host_key(db, None, "password_ticket", "pt_legacy_retiring", now=retiring_stamp + 7 * 86400 - 1)
        retire_host_key(db, None, "password_ticket", "pt_legacy_retiring", now=retiring_stamp + 7 * 86400)
        with db.read() as conn:
            assert conn.scalar(
                select(schema.signing_keys.c.status).where(schema.signing_keys.c.kid == "pt_legacy_retiring")
            ) == "retired"
            assert conn.scalar(
                select(schema.signing_keys.c.status).where(schema.signing_keys.c.kid == "hp_legacy_active")
            ) == "retiring"
    finally:
        db.dispose()


def test_authority_overlap_migration_backfills_legacy_retiring_authority_rows(tmp_path):
    """A retiring target-authority row with NULL retiring_since waits a full 30 days."""

    import sqlite3
    import time

    from app.db.migrate import current_revision
    from app.services.keys import transition_authority

    db_path = tmp_path / "legacy-authority.db"
    migrate.upgrade(db_path, "0003_host_key_overlap")
    assert current_revision(db_path) == "0003_host_key_overlap"
    old_created = int(time.time()) - 60 * 86400
    kid = "ta_legacy_retiring"
    cert_id = "a" * 32
    with sqlite3.connect(db_path) as conn:
        conn.execute("UPDATE settings SET value = '7' WHERE key = 'inventory_rev'")
        conn.execute("UPDATE settings SET value = '3' WHERE key = 'policy_rev'")
        conn.execute(
            """
            INSERT INTO signing_keys
                (kid, purpose, public_key, status, not_before, not_after,
                 pending_announced_at, retiring_since, retired_at, created_at)
            VALUES (?, 'target_certificate', ?, 'retiring', ?, ?, NULL, NULL, NULL, ?)
            """,
            (kid, b"\x01" * 32, old_created - 300, old_created + 400 * 86400, old_created),
        )
        conn.execute(
            """
            INSERT INTO devices
                (id, name, kind, platform, status, egress_pref, display_order, created_at, updated_at)
            VALUES ('dev_legacy_target', 'work-pc', 'target', 'test', 'active', 'hy2', 0, ?, ?)
            """,
            (old_created, old_created),
        )
        conn.execute(
            """
            INSERT INTO targets
                (device_id, transport, ssh_host_fingerprint, certificate_revision, updated_at)
            VALUES ('dev_legacy_target', 'exchange', ?, 1, ?)
            """,
            ("SHA256:" + "A" * 43 + "=", old_created),
        )
        conn.execute(
            """
            INSERT INTO target_certificates
                (id, target_id, revision, certificate_id, descriptor_json, signature, kid,
                 not_before, not_after, revoked_at, created_at)
            VALUES ('tc_legacy', 'dev_legacy_target', 1, ?, '{}', ?, ?, ?, ?, NULL, ?)
            """,
            (cert_id, b"\x02" * 64, kid, old_created - 300, old_created + 180 * 86400, old_created),
        )
        conn.commit()

    before = int(time.time())
    migrate.upgrade(db_path)
    after = int(time.time())
    assert current_revision(db_path) == "0004_authority_overlap"

    db = Database(db_path)
    try:
        with db.read() as conn:
            row = dict(
                conn.execute(select(schema.signing_keys).where(schema.signing_keys.c.kid == kid)).one()._mapping
            )
            settings = dict(conn.execute(select(schema.settings.c.key, schema.settings.c.value)).all())
            cert_not_after = conn.scalar(
                select(schema.target_certificates.c.not_after).where(
                    schema.target_certificates.c.id == "tc_legacy"
                )
            )
        stamp = int(row["retiring_since"])
        assert before <= stamp <= after
        assert stamp != old_created
        assert json.loads(settings["inventory_rev"]) == 8
        assert json.loads(settings["policy_rev"]) == 3
        assert cert_not_after > stamp + 30 * 86400

        # The legacy row cannot skip the 30-day overlap or the active
        # certificate precondition, and it cannot jump directly to retired.
        with pytest.raises(ValueError, match="30 days"):
            transition_authority(db, None, kid, "verify_only", now=stamp + 30 * 86400 - 1)
        with pytest.raises(ValueError, match="active target certificate"):
            transition_authority(db, None, kid, "verify_only", now=stamp + 30 * 86400)
        with pytest.raises(ValueError, match="directly to retired"):
            transition_authority(db, None, kid, "retired", now=stamp + 30 * 86400)
        with db.read() as conn:
            assert conn.scalar(select(schema.signing_keys.c.status).where(schema.signing_keys.c.kid == kid)) == "retiring"
            assert get_rev(conn, "inventory_rev") == 8

        with db.write() as conn:
            conn.execute(
                update(schema.target_certificates)
                .where(schema.target_certificates.c.id == "tc_legacy")
                .values(revoked_at=stamp + 30 * 86400)
            )
        transition_authority(db, None, kid, "verify_only", now=stamp + 30 * 86400)
        with db.read() as conn:
            assert conn.scalar(select(schema.signing_keys.c.status).where(schema.signing_keys.c.kid == kid)) == "verify_only"
            assert get_rev(conn, "inventory_rev") == 9

        # Retiring/verify_only: every certificate signed by the key (including
        # the revoked one) must expire before retired is accepted.
        with pytest.raises(ValueError, match="unexpired target certificate"):
            transition_authority(db, None, kid, "retired", now=int(cert_not_after) - 1)
        transition_authority(db, None, kid, "retired", now=int(cert_not_after))
        with db.read() as conn:
            retired = dict(
                conn.execute(select(schema.signing_keys).where(schema.signing_keys.c.kid == kid)).one()._mapping
            )
        assert retired["status"] == "retired" and retired["retired_at"] == int(cert_not_after)
    finally:
        db.dispose()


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
