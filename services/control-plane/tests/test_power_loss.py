"""M0.5 #4 / M1 SQLite confirmed-durability check across an abrupt process exit.

This is a controlled child-process crash and reopen test on a local, Alembic-migrated
SQLite database using the project's Runtime/Database and real HTTP service paths.
It is not a physical power-loss, kernel-crash, or storage-failure test: no power is
removed and no real system data is touched. WAL + synchronous=FULL durability is
exercised through the real write connections and files in ``tmp_path``.
"""

from __future__ import annotations

import json
import os
import queue
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any

from sqlalchemy import select
from support import Harness, make_harness, make_settings, mutation_headers

from app.db import schema
from app.domain.crypto import iso_ts_to_epoch
from app.domain.trust import verify_inventory
from app.runtime import Runtime
from app.services import devices
from app.services.store import active_egress_credential, verify_audit_chain

SUBJECT_NAME = "phone-a"
SUBJECT_IP = "100.64.0.10"
REVOKED_NAME = "work-pc"
ROLLBACK_NAME = "rollback-pc"
FINGERPRINT = "SHA256:" + "A" * 43 + "="
CHILD_CRASH_CODE = 23
HANDSHAKE_TIMEOUT_S = 60
CHILD_WAIT_TIMEOUT_S = 60
CLEANUP_TIMEOUT_S = 10


def _open_existing(tmp_path: Path) -> Harness:
    settings = make_settings(tmp_path)
    runtime = Runtime.open(settings, initialize=False)
    return Harness(tmp_path=tmp_path, settings=settings, runtime=runtime)


def _send(message: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(message, sort_keys=True) + "\n")
    sys.stdout.flush()


def _read_child_line(stream: Any, timeout_s: float) -> str:
    result: queue.Queue[str] = queue.Queue(maxsize=1)

    def read() -> None:
        try:
            line = stream.readline()
        except (OSError, ValueError):
            line = ""
        result.put(line if isinstance(line, str) else "")

    threading.Thread(target=read, name="power-loss-child-stdout", daemon=True).start()
    try:
        return result.get(timeout=timeout_s)
    except queue.Empty:
        raise AssertionError("power-loss child failure category: handshake_timeout") from None


def _child_main(tmp_path: Path) -> None:
    h = make_harness(tmp_path)
    subject = h.seed_active_admin_source(SUBJECT_NAME, SUBJECT_IP)
    login = h.admin_login(ipv4=SUBJECT_IP)
    headers = h.admin_headers(login["csrf"], ipv4=SUBJECT_IP)

    def create_target(name: str, ipv4: str) -> dict[str, Any]:
        response = h.admin.post(
            "/api/v1/devices",
            json={
                "name": name,
                "kind": "target",
                "transport": "exchange",
                "ssh_host_fingerprint": FINGERPRINT,
            },
            headers=mutation_headers(headers),
        )
        assert response.status_code == 201, "device create failed"
        device = response.json()
        h.runtime.fake_headscale.register_node(device["id"], ipv4)
        response = h.admin.post(
            f"/api/v1/devices/{device['id']}/actions",
            json={"action": "recheck"},
            headers=mutation_headers(headers),
        )
        assert response.status_code == 200 and response.json()["device"]["status"] == "active", (
            "device activation failed"
        )
        response = h.admin.post(
            f"/api/v1/devices/{device['id']}/actions",
            json={"action": "issue-certificate"},
            headers=mutation_headers(headers),
        )
        assert response.status_code == 200, "certificate issuance failed"
        return device

    revoked_target = create_target(REVOKED_NAME, "100.64.0.20")
    rollback_target = create_target(ROLLBACK_NAME, "100.64.0.21")

    response = h.admin.get("/api/v1/inventory", headers={"X-Forwarded-For": SUBJECT_IP})
    assert response.status_code == 200, "inventory issuance failed"
    first = response.json()["payload"]
    assert first["sequence"] == 1
    assert first["revoked_targets"] == []
    assert {t["target_id"] for t in first["targets"]} == {revoked_target["id"], rollback_target["id"]}

    response = h.admin.post(
        f"/api/v1/devices/{revoked_target['id']}/actions",
        json={"action": "revoke", "confirmation": REVOKED_NAME},
        headers=mutation_headers(headers),
    )
    assert response.status_code == 200 and response.json()["device"]["status"] == "revoked", (
        "device revocation failed"
    )

    response = h.admin.get("/api/v1/inventory", headers={"X-Forwarded-For": SUBJECT_IP})
    assert response.status_code == 200, "inventory refresh failed"
    second = response.json()["payload"]
    assert second["sequence"] == 2 and second["revision"] > first["revision"]
    assert [t["target_id"] for t in second["revoked_targets"]] == [revoked_target["id"]]
    assert [t["target_id"] for t in second["targets"]] == [rollback_target["id"]]

    # Keep a real service mutation open inside the real write transaction, then crash
    # before the context manager can commit it. The OS closes the connection; SQLite
    # must discard the whole uncommitted transaction on the parent's reopen.
    with h.db.write() as conn:
        row = devices.get_device_row(conn, rollback_target["id"])
        assert row is not None and row["status"] == "active"
        devices.action_revoke(
            h.runtime,
            conn,
            row,
            {"confirmation": ROLLBACK_NAME},
            h.now,
            "power-loss-uncommitted",
        )
        assert devices.get_device_row(conn, rollback_target["id"])["status"] == "revoked"
        _send(
            {
                "event": "committed",
                "subject_id": subject["id"],
                "revoked_target_id": revoked_target["id"],
                "rollback_target_id": rollback_target["id"],
                "revoked_at": second["revoked_targets"][0]["revoked_at"],
                "first_revision": first["revision"],
                "revision": second["revision"],
                "sequence": second["sequence"],
            }
        )
        if sys.stdin.readline().strip() != "ACK":
            os._exit(24)
        os._exit(CHILD_CRASH_CODE)


def test_abrupt_process_exit_preserves_committed_state_and_rolls_back_open_writes(tmp_path):
    """Process-crash/reopen check (not a physical power-loss test)."""
    service_root = Path(__file__).resolve().parents[1]
    tests_dir = Path(__file__).resolve().parent
    env = os.environ.copy()
    paths = [str(service_root), str(tests_dir)]
    if env.get("PYTHONPATH"):
        paths.append(env["PYTHONPATH"])
    env["PYTHONPATH"] = os.pathsep.join(paths)
    child = subprocess.Popen(
        [sys.executable, "-u", str(Path(__file__).resolve()), "--child", str(tmp_path)],
        cwd=service_root,
        env=env,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        encoding="utf-8",
    )
    assert child.stdin is not None and child.stdout is not None
    try:
        line = _read_child_line(child.stdout, HANDSHAKE_TIMEOUT_S)
        if not line:
            raise AssertionError("power-loss child failure category: handshake_eof")
        try:
            handshake = json.loads(line)
        except (TypeError, ValueError):
            raise AssertionError("power-loss child failure category: invalid_handshake") from None
        required = {
            "event",
            "subject_id",
            "revoked_target_id",
            "rollback_target_id",
            "revoked_at",
            "first_revision",
            "revision",
            "sequence",
        }
        if not isinstance(handshake, dict) or not required <= set(handshake) or handshake["event"] != "committed":
            raise AssertionError("power-loss child failure category: invalid_handshake")
        try:
            child.stdin.write("ACK\n")
            child.stdin.flush()
            child.stdin.close()
        except (OSError, ValueError):
            raise AssertionError("power-loss child failure category: ack_failed") from None
        try:
            returncode = child.wait(timeout=CHILD_WAIT_TIMEOUT_S)
        except subprocess.TimeoutExpired:
            raise AssertionError("power-loss child failure category: exit_timeout") from None
        if returncode != CHILD_CRASH_CODE:
            raise AssertionError("power-loss child failure category: unexpected_exit")
    finally:
        if child.stdin is not None:
            try:
                child.stdin.close()
            except OSError:
                pass
        if child.poll() is None:
            child.terminate()
            child.wait(timeout=CLEANUP_TIMEOUT_S)

    reopened = _open_existing(tmp_path)
    try:
        with reopened.db.write() as conn:
            assert conn.exec_driver_sql("PRAGMA synchronous").scalar() == 2
            revoked = devices.get_device_row(conn, handshake["revoked_target_id"])
            rollback = devices.get_device_row(conn, handshake["rollback_target_id"])
            assert revoked is not None and revoked["status"] == "revoked"
            assert revoked["revoked_at"] is not None
            assert rollback is not None and rollback["status"] == "active"
            assert rollback["revoked_at"] is None
            assert active_egress_credential(conn, handshake["revoked_target_id"]) is None
            assert active_egress_credential(conn, handshake["rollback_target_id"]) is not None
            rolled_back_audits = conn.execute(
                select(schema.audit_log).where(
                    schema.audit_log.c.target == handshake["rollback_target_id"],
                    schema.audit_log.c.action == "revoke",
                )
            ).all()
            assert rolled_back_audits == []

            docs = conn.execute(
                select(schema.inventory_documents)
                .where(schema.inventory_documents.c.subject_device_id == handshake["subject_id"])
                .order_by(schema.inventory_documents.c.sequence)
            ).all()
            assert [doc._mapping["sequence"] for doc in docs] == [1, 2]
            latest = docs[-1]._mapping
            assert latest["sequence"] == handshake["sequence"] == 2
            assert latest["revision"] == handshake["revision"]
            assert docs[0]._mapping["revision"] == handshake["first_revision"]
            state = conn.execute(
                select(schema.subject_inventory_state).where(
                    schema.subject_inventory_state.c.subject_device_id == handshake["subject_id"]
                )
            ).one()._mapping
            assert state["last_sequence"] == 2
            assert state["last_revision"] == handshake["revision"]

            payload = json.loads(latest["document_json"])
            signatures = json.loads(latest["signatures_json"])
            assert payload["sequence"] == 2
            assert [t["target_id"] for t in payload["revoked_targets"]] == [handshake["revoked_target_id"]]
            assert payload["revoked_targets"][0]["revoked_at"] == handshake["revoked_at"]
            assert [t["target_id"] for t in payload["targets"]] == [handshake["rollback_target_id"]]
            trust = {
                "content_digest": None,
                "highest_revision": 0,
                "highest_sequence": 0,
                "keys": [
                    dict(key)
                    for key in payload["authority_keys"]
                    if key["status"] in ("active", "retiring", "next")
                ],
            }
            verdict = verify_inventory(
                {"payload": payload, "signatures": signatures},
                trust,
                subject_device_id=handshake["subject_id"],
                now=iso_ts_to_epoch(payload["issued_at"]),
            )
            assert verdict["accepted"], "inventory verification failed"
            assert verify_audit_chain(conn)
    finally:
        reopened.runtime.close()


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] != "--child":
        raise SystemExit("usage: test_power_loss.py --child TMP_PATH")
    _child_main(Path(sys.argv[2]))
