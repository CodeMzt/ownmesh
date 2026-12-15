"""Cross-Runtime enrollment intent and Headscale outbox race regressions."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import httpx
import pytest
from sqlalchemy import select
from support import make_harness

from app.adapters.headscale import HeadscaleClient
from app.db import schema
from app.errors import ProblemError
from app.runtime import Runtime
from app.services import devices, headscale_jobs
from app.services.headscale_jobs import dispatch_headscale
from app.services.store import ENROLL_INTENT_NOT_BEFORE_S, OUTBOX_CLAIM_LEASE_S

REAL = {"development": {"fake_headscale": False}, "headscale": {"base_url": "http://127.0.0.1:8080"}}
AUTH = "synthetic-race-" + "a" * 32
DEVICE = "dev_012345abcdef"


def write_key(root: Path) -> None:
    path = root / "secrets" / "headscale.api_key"
    path.parent.mkdir(exist_ok=True)
    path.write_text(AUTH + "\n", encoding="ascii")
    path.chmod(0o400)


class Gateway:
    """Minimal stateful Headscale grpc-gateway stand-in for two Runtimes."""

    def __init__(self) -> None:
        self.users: dict[str, dict] = {}
        self.keys: list[dict] = []
        self.expired: list[str] = []
        self.calls: list[tuple[str, str]] = []
        self.drop_create_response = False
        self.next_user_id = 1
        self.next_key_id = 1

    def __call__(self, request: httpx.Request) -> httpx.Response:
        assert request.headers["Authorization"] == "Bearer " + AUTH
        url = request.url
        method_path = (request.method, url.path.removeprefix("/api/v1/"))
        self.calls.append(method_path)
        body = json.loads(request.content) if request.content else None
        if method_path == ("GET", "user"):
            name = url.params["name"]
            user = self.users.get(name)
            return httpx.Response(200, json={"users": [user] if user else []})
        if method_path == ("POST", "user"):
            name = body["name"]
            user = {"id": str(self.next_user_id), "name": name}
            self.next_user_id += 1
            self.users[name] = user
            return httpx.Response(200, json={"user": user})
        if method_path == ("POST", "preauthkey"):
            owner = next(user for user in self.users.values() if user["id"] == body["user"])
            key = {
                "id": str(self.next_key_id),
                "key": f"synthetic-key-{self.next_key_id}-" + "k" * 32,
                "user": owner,
                "expiration": body["expiration"],
                "reusable": False,
                "ephemeral": False,
                "used": False,
            }
            self.next_key_id += 1
            self.keys.append(key)
            if self.drop_create_response:
                raise httpx.ReadTimeout("dropped preauth response")
            return httpx.Response(200, json={"preAuthKey": key})
        if method_path == ("GET", "preauthkey"):
            user_id = url.params["user"]
            rows = [key for key in self.keys if key["user"]["id"] == user_id]
            return httpx.Response(200, json={"preAuthKeys": rows})
        if method_path == ("POST", "preauthkey/expire"):
            key = next(key for key in self.keys if key["key"] == body["key"])
            assert key["user"]["id"] == body["user"]
            self.expired.append(key["id"])
            key["expiration"] = "2000-01-01T00:00:00Z"
            return httpx.Response(200, json={})
        raise AssertionError(method_path)


def _pair(tmp_path: Path):
    write_key(tmp_path)
    h = make_harness(tmp_path, overrides=REAL)
    gateway = Gateway()
    h.runtime.headscale = HeadscaleClient(h.settings, transport=httpx.MockTransport(gateway))
    server_runtime = Runtime.open(h.settings)
    server_runtime.headscale = HeadscaleClient(server_runtime.settings, transport=httpx.MockTransport(gateway))
    return h, server_runtime, gateway


@pytest.fixture
def race_pair(tmp_path):
    h, server_runtime, gateway = _pair(tmp_path)
    try:
        yield h, server_runtime, gateway
    finally:
        server_runtime.close()


def test_other_runtime_cannot_claim_live_enrollment_intent(race_pair):
    h, server_runtime, gateway = race_pair
    dev = h.seed_device("race-client", device_id=DEVICE, kind="client", status="pending")
    now = h.now

    async def scenario():
        with h.db.read() as conn:
            row = devices.get_device_row(conn, dev["id"])
            assert row is not None
        async with devices.prepare_action(h.runtime, row, "enroll", now) as prep:
            assert len(gateway.keys) == 1
            with h.db.read() as conn:
                assert (
                    conn.scalar(
                        select(schema.devices.c.headscale_preauth_id).where(
                            schema.devices.c.id == dev["id"]
                        )
                    )
                    is None
                )
                job = conn.execute(select(schema.outbox_jobs)).one()
                assert job.state == "pending"
                assert job.attempts == 0
                assert job.next_attempt_at == now + ENROLL_INTENT_NOT_BEFORE_S
            # Another Runtime shares SQLite and runs its dispatcher between
            # key creation and the local commit.
            assert not await dispatch_headscale(server_runtime, now=now)
            assert not await dispatch_headscale(
                server_runtime, now=now + ENROLL_INTENT_NOT_BEFORE_S - 1
            )
            assert gateway.expired == []
            with h.db.write() as conn:
                result = devices.action_enroll(h.runtime, conn, row, {}, now + 1, "test", **prep)
                assert result["bundle"]["membership_key"]
                assert (
                    conn.scalar(
                        select(schema.devices.c.headscale_preauth_id).where(
                            schema.devices.c.id == dev["id"]
                        )
                    )
                    == prep["preauth"]["id"]
                )
            assert gateway.expired == []
        assert not await dispatch_headscale(server_runtime, now=now + 1)
        assert gateway.expired == []

    asyncio.run(scenario())


def test_timeout_failure_releases_orphan_compensation_immediately(race_pair):
    h, server_runtime, gateway = race_pair
    dev = h.seed_device("timeout-client", device_id=DEVICE, kind="client", status="pending")
    gateway.drop_create_response = True
    now = h.now

    async def scenario():
        with h.db.read() as conn:
            row = devices.get_device_row(conn, dev["id"])
            assert row is not None
        with pytest.raises(ProblemError, match="headscale_timeout"):
            async with devices.prepare_action(h.runtime, row, "enroll", now):
                raise AssertionError("preauth response was dropped")
        assert len(gateway.keys) == 1
        key_id = gateway.keys[0]["id"]
        assert gateway.expired == []
        with h.db.read() as conn:
            assert conn.execute(select(schema.bootstrap_bundles)).first() is None
            assert conn.scalar(
                select(schema.devices.c.status).where(schema.devices.c.id == dev["id"])
            ) == "pending"
            job = conn.execute(select(schema.outbox_jobs)).one()
            assert job.state == "pending" and job.attempts == 0
            assert job.next_attempt_at <= now
        assert await dispatch_headscale(server_runtime, now=now)
        assert gateway.expired == [key_id]
        with h.db.read() as conn:
            assert conn.execute(select(schema.bootstrap_bundles)).first() is None
            job = conn.execute(select(schema.outbox_jobs)).one()
            assert job.state == "done"

    asyncio.run(scenario())


def test_crash_after_preauth_is_reclaimed_only_after_not_before(race_pair):
    h, server_runtime, gateway = race_pair
    dev = h.seed_device("crash-client", device_id=DEVICE, kind="client", status="pending")
    now = h.now

    async def scenario():
        with h.db.read() as conn:
            row = devices.get_device_row(conn, dev["id"])
            assert row is not None
        # Simulate process death after preauth creation and before action_enroll:
        # the context exits without committing or releasing the intent.
        async with devices.prepare_action(h.runtime, row, "enroll", now) as prep:
            key_id = prep["preauth"]["id"]
        not_before = now + ENROLL_INTENT_NOT_BEFORE_S
        assert not await dispatch_headscale(server_runtime, now=not_before - 1)
        assert gateway.expired == []
        with h.db.read() as conn:
            assert conn.execute(select(schema.bootstrap_bundles)).first() is None
            assert (
                conn.scalar(
                    select(schema.devices.c.headscale_preauth_id).where(
                        schema.devices.c.id == dev["id"]
                    )
                )
                is None
            )
            job = conn.execute(select(schema.outbox_jobs)).one()
            assert job.state == "pending" and job.attempts == 0
            assert job.next_attempt_at == not_before
        assert await dispatch_headscale(server_runtime, now=not_before)
        assert gateway.expired == [key_id]
        with h.db.read() as conn:
            job = conn.execute(select(schema.outbox_jobs)).one()
            assert job.state == "done"
            assert conn.execute(select(schema.bootstrap_bundles)).first() is None

    asyncio.run(scenario())


def test_expired_or_claimed_intent_cannot_issue_credentials(race_pair):
    h, server_runtime, gateway = race_pair
    dev = h.seed_device("expired-client", device_id=DEVICE, kind="client", status="pending")
    now = h.now
    not_before = now + ENROLL_INTENT_NOT_BEFORE_S

    async def scenario():
        with h.db.read() as conn:
            row = devices.get_device_row(conn, dev["id"])
            assert row is not None
        with pytest.raises(ProblemError, match="intent"):
            async with devices.prepare_action(h.runtime, row, "enroll", now) as prep:
                with h.db.write() as conn:
                    devices.action_enroll(h.runtime, conn, row, {}, not_before, "test", **prep)
        assert gateway.expired == []
        with h.db.read() as conn:
            assert conn.execute(select(schema.bootstrap_bundles)).first() is None
            assert conn.execute(select(schema.subscription_tokens)).first() is None
            assert conn.scalar(
                select(schema.devices.c.status).where(schema.devices.c.id == dev["id"])
            ) == "pending"
        # The unclaimed, expired intent remains recoverable by its lease.
        assert await dispatch_headscale(server_runtime, now=not_before + 1)
        assert gateway.expired == [gateway.keys[0]["id"]]

    asyncio.run(scenario())


def test_claimed_intent_rejects_late_local_commit(race_pair):
    h, server_runtime, gateway = race_pair
    dev = h.seed_device("claimed-client", device_id=DEVICE, kind="client", status="pending")
    now = h.now
    not_before = now + ENROLL_INTENT_NOT_BEFORE_S

    async def scenario():
        with h.db.read() as conn:
            row = devices.get_device_row(conn, dev["id"])
            assert row is not None
        with pytest.raises(ProblemError, match="intent"):
            async with devices.prepare_action(h.runtime, row, "enroll", now) as prep:
                assert await dispatch_headscale(server_runtime, now=not_before)
                assert gateway.expired == [prep["preauth"]["id"]]
                with h.db.write() as conn:
                    devices.action_enroll(h.runtime, conn, row, {}, now, "test", **prep)
        with h.db.read() as conn:
            assert conn.execute(select(schema.bootstrap_bundles)).first() is None
            assert conn.execute(select(schema.subscription_tokens)).first() is None
            assert (
                conn.scalar(
                    select(schema.devices.c.headscale_preauth_id).where(
                        schema.devices.c.id == dev["id"]
                    )
                )
                is None
            )

    asyncio.run(scenario())


def test_reenroll_uses_pending_mapping_keep_id_and_expires_old_key_immediately(race_pair):
    h, server_runtime, gateway = race_pair
    dev = h.seed_device("old-map-client", device_id=DEVICE, kind="client", status="pending")
    now = h.now

    async def scenario():
        with h.db.read() as conn:
            row = devices.get_device_row(conn, dev["id"])
            assert row is not None
        async with devices.prepare_action(h.runtime, row, "enroll", now) as prep1:
            with h.db.write() as conn:
                devices.action_enroll(h.runtime, conn, row, {}, now, "test", **prep1)
                row = devices.get_device_row(conn, dev["id"])
                assert row is not None
        old_key_id = prep1["preauth"]["id"]
        assert not gateway.expired
        async with devices.prepare_action(h.runtime, row, "enroll", now + 1) as prep2:
            with h.db.write() as conn:
                devices.action_enroll(h.runtime, conn, row, {}, now + 1, "test", **prep2)
                current = conn.scalar(
                    select(schema.devices.c.headscale_preauth_id).where(
                        schema.devices.c.id == dev["id"]
                    )
                )
                assert current == prep2["preauth"]["id"]
        with h.db.read() as conn:
            job = conn.execute(select(schema.outbox_jobs)).one()
            assert job.kind == "headscale_expire"
            payload = json.loads(job.payload_json)
            assert payload["preauth_id"] == old_key_id
            assert job.state == "pending" and job.attempts == 0
            assert job.next_attempt_at == now + 1
        assert await dispatch_headscale(server_runtime, now=now + 1)
        assert gateway.expired == [old_key_id]
        with h.db.read() as conn:
            assert conn.scalar(
                select(schema.devices.c.headscale_preauth_id).where(
                    schema.devices.c.id == dev["id"]
                )
            ) == prep2["preauth"]["id"]
            job = conn.execute(select(schema.outbox_jobs)).one()
            assert job.state == "done"

    asyncio.run(scenario())


def test_dispatcher_claim_lease_recovers_after_crash(race_pair, monkeypatch):
    h, server_runtime, gateway = race_pair
    dev = h.seed_device("lease-client", device_id=DEVICE, kind="client", status="pending")
    now = h.now
    not_before = now + ENROLL_INTENT_NOT_BEFORE_S
    claimed_until = not_before + OUTBOX_CLAIM_LEASE_S

    async def scenario():
        with h.db.read() as conn:
            row = devices.get_device_row(conn, dev["id"])
            assert row is not None
        async with devices.prepare_action(h.runtime, row, "enroll", now) as prep:
            key_id = prep["preauth"]["id"]
        original = headscale_jobs._run_job

        async def crash(runtime, job):
            raise RuntimeError("simulated dispatcher process death")

        monkeypatch.setattr(headscale_jobs, "_run_job", crash)
        with pytest.raises(RuntimeError, match="simulated"):
            await dispatch_headscale(server_runtime, now=not_before)
        monkeypatch.setattr(headscale_jobs, "_run_job", original)
        with h.db.read() as conn:
            job = conn.execute(select(schema.outbox_jobs)).one()
            assert job.state == "pending" and job.attempts == 1
            assert job.next_attempt_at == claimed_until
        assert not await dispatch_headscale(server_runtime, now=claimed_until - 1)
        assert gateway.expired == []
        assert await dispatch_headscale(server_runtime, now=claimed_until)
        assert gateway.expired == [key_id]
        with h.db.read() as conn:
            job = conn.execute(select(schema.outbox_jobs)).one()
            assert job.state == "done" and job.attempts == 2

    asyncio.run(scenario())
