"""Retention pass boundaries, rollback isolation and durable security state."""

from __future__ import annotations

import asyncio
import json
from concurrent.futures import ThreadPoolExecutor

from sqlalchemy import select, update
from support import mutation_headers
from support import make_harness

from app.db import schema as s
from app.services import ops, reaper
from app.services.store import enqueue_outbox, next_credential_epoch

DAY = 86400


def _seed_challenges(conn, did, now, count):
    conn.execute(s.pairing_challenges.insert(), [
        dict(nonce_hash=i.to_bytes(32), device_id=did, purpose="login", origin="https://admin.test",
             created_at=now-30, expires_at=now, consumed_at=None) for i in range(count)
    ])


def test_erase_and_prune_bundle_preserving_audit(tmp_path):
    h = make_harness(tmp_path)
    h.seed_active_admin_source()
    did = h.seed_device("pending", status="pending")["id"]
    csrf = h.admin_login()["csrf"]
    response = h.admin.post(f"/api/v1/devices/{did}/actions", json={"action": "enroll"}, headers=mutation_headers(h.admin_headers(csrf)))
    assert response.status_code == 200
    with h.db.read() as conn:
        row = conn.execute(select(s.bootstrap_bundles)).one()
        assert row.bundle_ciphertext and row.bundle_nonce and row.membership_key_enc
    now = row.expires_at
    assert reaper.reap_once(h.runtime, now=now-1)["expired_bundles"] == 0
    assert reaper.reap_once(h.runtime, now=now)["expired_bundles"] == 1
    with h.db.read() as conn:
        row = conn.execute(select(s.bootstrap_bundles)).one()
        assert row.status == "expired" and row.erased_at
        assert row.bundle_ciphertext is row.bundle_nonce is row.membership_key_enc is None
    assert reaper.reap_once(h.runtime, now=now+30*DAY-1)["bootstrap_bundles"] == 0
    assert reaper.reap_once(h.runtime, now=now+30*DAY)["bootstrap_bundles"] == 1
    with h.db.read() as conn:
        assert not conn.execute(select(s.bootstrap_bundles)).all()
        assert list(conn.scalars(select(s.audit_log.c.action))).count("bootstrap-expire") == 1


def test_high_waters_and_retention_boundaries(tmp_path):
    h = make_harness(tmp_path)
    now = h.now
    did = h.seed_device("phone")["id"]
    with h.db.write() as conn:
        conn.execute(s.subject_inventory_state.insert().values(subject_device_id=did, last_sequence=8,
                     last_revision=16, updated_at=now))
        conn.execute(s.inventory_documents.insert().values(subject_device_id=did, sequence=8, revision=16,
                     document_json="{}", signatures_json="[]", issued_at=now-5000, expires_at=now-3600))
        for i, delta in enumerate([0, 1]):
            conn.execute(s.sessions.insert().values(
                id=str(i), token_hash=i.to_bytes(32), device_id=did, auth_method="password_totp",
                created_at=now-5000, last_used_at=now-5000, expires_at=now-3600+delta,
            ))
            conn.execute(s.egress_join_tokens.insert().values(
                token_hash=i.to_bytes(32), created_at=now-DAY-100, expires_at=now-DAY+delta,
            ))
            conn.execute(s.egress_credentials.insert().values(
                device_id=did, epoch=i+1, status="revoked", algorithm="hkdf-sha256-v1",
                created_at=now-40*DAY, retired_at=now-30*DAY,
            ))
        enqueue_outbox(conn, "egress_kick", did, now=now-15*DAY)
        done = enqueue_outbox(conn, "host_revoke", did, now=now-15*DAY)
        conn.execute(update(s.outbox_jobs).where(s.outbox_jobs.c.id == done).values(state="done"))
        for pin, status in [("A"*43, "active"), ("B"*43, "retired"), ("C"*43, "retired")]:
            conn.execute(s.egress_tls_pins.insert().values(spki_sha256=pin, status=status,
                         staged_at=now-100, retired_at=now-1 if status == "retired" else None, updated_at=now))
        conn.execute(update(s.egress_registration).values(pin_set_json=json.dumps(["A"*43, "B"*43])))
    result = reaper.reap_once(h.runtime, now=now)
    for table in ("inventory_documents", "sessions", "egress_join_tokens", "egress_credentials", "outbox_jobs", "egress_tls_pins"):
        assert result[table] == 1
    with h.db.read() as conn:
        assert conn.scalar(select(s.subject_inventory_state.c.last_sequence)) == 8
        assert next_credential_epoch(conn, did) == 3
        assert list(conn.scalars(select(s.sessions.c.id))) == ["1"]
        assert list(conn.scalars(select(s.outbox_jobs.c.state))) == ["pending"]
        assert set(conn.scalars(select(s.egress_tls_pins.c.spki_sha256))) == {"A"*43, "B"*43}


def test_freeze_quarantine_and_auto_thaw(tmp_path):
    h = make_harness(tmp_path)
    now = h.now
    did = h.seed_device("phone")["id"]
    with h.db.write() as conn:
        _seed_challenges(conn, did, now, 3)
    ops.freeze(h.runtime, "3"*32, 60, now=now)
    assert reaper.reap_once(h.runtime, now=now+59) == {}
    assert h.runtime.hub.suspended
    assert reaper.reap_once(h.runtime, now=now+60)["pairing_challenges"] == 3
    assert not h.runtime.hub.suspended
    with h.db.write() as conn:
        assert list(conn.scalars(select(s.audit_log.c.action))).count("maintenance-freeze-expired") == 1
        _seed_challenges(conn, did, now, 3)
    h.runtime.restore_env = True
    assert reaper.reap_once(h.runtime) == {}
    h.runtime.restore_env = False
    ops.enter_quarantine(h.db, backup_id="restore")
    assert reaper.reap_once(h.runtime) == {}
    with h.db.read() as conn:
        assert len(conn.execute(select(s.pairing_challenges)).all()) == 3


def test_chunk_limits_and_table_failure_isolation(tmp_path):
    h = make_harness(tmp_path)
    did = h.seed_device("phone")["id"]
    with h.db.write() as conn:
        _seed_challenges(conn, did, h.now, 501)
        conn.exec_driver_sql("""CREATE TRIGGER fail_challenge_purge BEFORE DELETE ON pairing_challenges
                               BEGIN SELECT RAISE(ABORT, 'test'); END""")
        conn.execute(s.rate_limit_counters.insert().values(scope_key="test", window_start=h.now-7200, count=1))
    result = reaper.reap_once(h.runtime)
    assert "pairing_challenges" not in result and result["rate_limit_counters"] == 1
    with h.db.write() as conn:
        conn.exec_driver_sql("DROP TRIGGER fail_challenge_purge")
    with ThreadPoolExecutor(max_workers=2) as pool:
        counts = list(pool.map(lambda _: reaper.reap_once(h.runtime)["pairing_challenges"], range(2)))
    assert sorted(counts) == [1, 500]


def test_purge_respects_device_status_and_independent_history(tmp_path):
    h = make_harness(tmp_path)
    now = h.now
    did = h.seed_device("retired", status="revoked")["id"]
    keep = h.seed_device("keep", status="disabled")["id"]
    with h.db.write() as conn:
        conn.execute(update(s.devices).values(purge_after=now))
        conn.execute(s.traffic_samples.insert().values(width=2, at=now//2*2, device_id=did,
                     source="socks", up_bytes=20, down_bytes=5, elapsed_ms=2000, covered_ms=2000))
    assert reaper.reap_once(h.runtime, now=now)["devices"] == 1
    with h.db.read() as conn:
        assert list(conn.scalars(select(s.devices.c.id))) == [keep]
        assert conn.scalar(select(s.traffic_samples.c.device_id)) == did
        assert not conn.exec_driver_sql("PRAGMA foreign_key_check").all()


def test_worker_stops_on_cancellation(tmp_path, monkeypatch):
    h = make_harness(tmp_path)

    async def run():
        loop = asyncio.get_running_loop()
        event = asyncio.Event()

        def tick(runtime):
            loop.call_soon_threadsafe(event.set)
            return {}

        monkeypatch.setattr(reaper, "reap_once", tick)
        task = asyncio.create_task(reaper.run_forever(h.runtime))
        await asyncio.wait_for(event.wait(), timeout=2)
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
        assert task.cancelled()

    asyncio.run(run())
