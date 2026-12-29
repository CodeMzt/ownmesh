"""Focused unit tests for Headscale node presence snapshot and /api/v1/devices online state."""

from __future__ import annotations

import asyncio
import time

import httpx
import pytest
from sqlalchemy import update
from support import make_harness

from app.adapters.headscale import HeadscaleClient, user_for_device
from app.db import schema
from app.errors import ProblemError
from app.services.headscale_jobs import refresh_presence

REAL = {"development": {"fake_headscale": False}, "headscale": {"base_url": "http://127.0.0.1:8080"}}


def _write_key(tmp_path) -> None:
    path = tmp_path / "secrets" / "headscale.api_key"
    path.parent.mkdir(exist_ok=True)
    path.write_text("synthetic-test-only-" + "a" * 32 + "\n", encoding="ascii")
    path.chmod(0o400)


def _node(node_id: str, user: str, ipv4: str, *, online: bool, expiry: str = "0001-01-01T00:00:00Z") -> dict:
    return {
        "id": node_id,
        "user": {"id": node_id, "name": user},
        "ipAddresses": [ipv4],
        "online": online,
        "expiry": expiry,
    }


def test_list_nodes_filters_expired_and_rejects_duplicates(tmp_path):
    _write_key(tmp_path)
    h = make_harness(tmp_path, overrides=REAL)
    nodes = [
        _node("10", user_for_device("dev_alpha1"), "100.64.0.10", online=True),
        _node("11", user_for_device("dev_beta1"), "100.64.0.11", online=False),
        _node("12", user_for_device("dev_old1"), "100.64.0.12", online=True, expiry="2020-01-01T00:00:00Z"),
    ]
    hs = HeadscaleClient(
        h.settings,
        transport=httpx.MockTransport(lambda req: httpx.Response(200, json={"nodes": nodes})),
    )
    listed = asyncio.run(hs.list_nodes())
    assert [(n["id"], n["online"]) for n in listed] == [
        ("10", True),
        ("11", False),
    ]

    dup = HeadscaleClient(
        h.settings,
        transport=httpx.MockTransport(lambda req: httpx.Response(200, json={"nodes": [nodes[0], nodes[0]]})),
    )
    with pytest.raises(ProblemError, match="headscale_unavailable"):
        asyncio.run(dup.list_nodes())
    h.runtime.close()


@pytest.mark.parametrize(
    ("failure", "reason"),
    [(401, "auth_rejected"), (403, "auth_rejected"), (httpx.ReadTimeout, "timeout"),
     (httpx.ConnectError, "unreachable"), (503, "upstream")],
)
def test_ops_reports_presence_failure_without_probing_or_failing_readiness(tmp_path, failure, reason):
    _write_key(tmp_path)
    h = make_harness(tmp_path, overrides=REAL)
    recovered = False
    calls = 0

    def handler(request):
        nonlocal calls
        calls += 1
        assert request.url.path == "/api/v1/node"
        if recovered:
            return httpx.Response(200, json={"nodes": []})
        if isinstance(failure, int):
            return httpx.Response(failure, text="private-upstream-detail")
        raise failure("private-upstream-detail")

    try:
        h.runtime.headscale = HeadscaleClient(h.settings, transport=httpx.MockTransport(handler))
        assert not asyncio.run(refresh_presence(h.runtime))
        attempts = calls
        assert h.ops.get("/healthz").status_code == 200
        ready = h.ops.get("/readyz")
        assert ready.status_code == 200 and calls == attempts
        deps = ready.json()["dependencies"]
        assert deps["headscale"] == "degraded" and deps["headscale_error"] == reason
        assert "private-upstream-detail" not in ready.text

        recovered = True
        assert asyncio.run(refresh_presence(h.runtime))
        deps = h.ops.get("/readyz").json()["dependencies"]
        assert deps["headscale"] == "ok" and "headscale_error" not in deps
    finally:
        h.runtime.close()


def test_devices_api_uses_presence_snapshot_without_per_request_io(tmp_path):
    _write_key(tmp_path)
    h = make_harness(tmp_path, overrides=REAL)
    try:
        calls = 0
        d_online = "dev_online1"
        d_offline = "dev_offline1"
        d_mismatch = "dev_mismatch1"
        d_expired = "dev_expired1"
        d_admin = h.seed_active_admin_source()["id"]

        for dev_id, name, node_id, user, ipv4 in [
            (d_online, "online-pc", "20", user_for_device(d_online), "100.64.0.20"),
            (d_offline, "offline-pc", "21", user_for_device(d_offline), "100.64.0.21"),
            (d_mismatch, "mismatch-pc", "22", user_for_device(d_mismatch), "100.64.0.22"),
            (d_expired, "expired-pc", "23", user_for_device(d_expired), "100.64.0.23"),
        ]:
            h.seed_device(name, device_id=dev_id, kind="client", status="active", ipv4=ipv4)
            with h.db.write() as conn:
                conn.execute(
                    update(schema.devices)
                    .where(schema.devices.c.id == dev_id)
                    .values(headscale_node_id=node_id, headscale_user=user)
                )

        response_nodes = [
            _node("20", user_for_device(d_online), "100.64.0.20", online=True),
            _node("21", user_for_device(d_offline), "100.64.0.21", online=False),
            _node("22", user_for_device("dev_someoneelse"), "100.64.0.22", online=True),
            _node("23", user_for_device(d_expired), "100.64.0.23", online=True, expiry="2020-01-01T00:00:00Z"),
        ]

        def handler(request):
            nonlocal calls
            calls += 1
            assert request.method == "GET" and request.url.path == "/api/v1/node"
            return httpx.Response(200, json={"nodes": response_nodes})

        h.runtime.headscale = HeadscaleClient(h.settings, transport=httpx.MockTransport(handler))
        csrf = h.admin_login()["csrf"]
        headers = h.admin_headers(csrf)

        # Before first poll, everything is offline and GET does not call Headscale.
        before = {d["id"]: d for d in h.admin.get("/api/v1/devices", headers=headers).json()["devices"]}
        assert calls == 0
        assert before[d_online]["online"] is False

        # One background refresh updates the snapshot.
        assert asyncio.run(refresh_presence(h.runtime)) is True
        assert calls == 1

        after = {d["id"]: d for d in h.admin.get("/api/v1/devices", headers=headers).json()["devices"]}
        single = h.admin.get(f"/api/v1/devices/{d_online}", headers=headers).json()
        assert calls == 1  # no per-request Headscale I/O
        assert after[d_online]["online"] is True
        assert after[d_online]["last_seen"] is None  # matches OpenAPI contract (type: null)
        assert single["online"] is True
        assert after[d_offline]["online"] is False
        assert after[d_mismatch]["online"] is False
        assert after[d_expired]["online"] is False
        assert after[d_admin]["online"] is False

        # Stale snapshot reports offline without crashing.
        stale_at = time.monotonic() - (h.settings.mesh.inventory_stale_s + 1)
        table, _ = h.runtime.node_presence
        h.runtime.node_presence = (table, stale_at)
        stale = {d["id"]: d for d in h.admin.get("/api/v1/devices", headers=headers).json()["devices"]}
        assert stale[d_online]["online"] is False
    finally:
        h.runtime.close()
