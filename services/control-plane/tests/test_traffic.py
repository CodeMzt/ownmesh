"""Collector protocol, transactional replay, rollups, privacy and read semantics."""

from __future__ import annotations

import asyncio
import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from support import make_harness, reopen_harness

from app.adapters.egress_metrics import FakeEgressMetricsAdapter, HttpEgressMetricsAdapter
from app.db import migrate, schema
from app.errors import ProblemError
from app.runtime import Runtime
from app.services import egress, ops, traffic, traffic_data
from app.services.store import append_audit, get_rev, get_setting, now_s
from app.services.traffic_transport import Endpoint, MetricsError

AT = 1_800_000_000
DID = "dev_test1"
IP = "100.64.0.11"
PIN = "M" * 43
HY2 = "E" * 43
REG_URL = "https://100.64.0.1:9100/traffic"


@pytest.fixture
def harness(tmp_path):
    h = make_harness(tmp_path)
    h.seed_device("phone", device_id=DID, ipv4=IP)
    with h.db.write() as conn:
        conn.execute(update(schema.egress_registration).values(
            phase="active", addresses_json=json.dumps(["100.64.0.1"]), metrics_url=REG_URL, metrics_port=9100,
            node_id="23", registered_at=1, transport="both", metrics_spki_sha256=PIN,
            spki_sha256=HY2, pin_set_json=json.dumps([HY2, PIN])
        ))
    return h


def packet(at=AT, value=0, *, generation="egress-v1", clock=None, earlier=()):
    return {
        "at": at, "generation": generation, "clock": float(at if clock is None else clock),
        "counters": {
            "hy2": {DID: {"rx": value, "tx": value * 2}},
            "socks": {IP: {"rx": value * 3, "tx": value * 4}},
        },
        "cycle": {"start": at - 60, "end": at + 3600, "quota_bytes": 0},
        "earlier": [{k: v for k, v in p.items() if k not in ("earlier", "cycle")} for p in earlier],
    }


def test_replay_order_restart_scope_and_staleness(harness):
    runtime = harness.runtime
    before = packet()
    mid = packet(AT + 2, 10)
    batch = packet(AT + 4, 20, earlier=[mid, before, before])
    assert traffic.ingest(runtime, batch, now=AT + 4) == AT + 4
    assert traffic.ingest(reopen_harness(harness).runtime, batch, now=AT + 5) is None
    live = traffic.query(runtime, now=AT + 4)
    assert live == traffic.query(runtime, now=AT + 5)
    assert live["current"]["upload_bps"] == 20 and live["current"]["download_bps"] == 30
    assert traffic.overview(runtime, now=AT + 4)["upload_bytes"] == 80
    hist = traffic.query(runtime, "5m", "socks", "phone", now=AT + 4)
    assert hist["device"] == DID and hist["total"] == {"upload_bytes": 60, "download_bytes": 80}
    assert len(hist["points"]) == 150 and hist["points"][0]["upload_bps"] is None
    assert hist["points"][-1]["upload_bps"] == 15
    stale = traffic.query(runtime, now=AT + 14)
    assert stale["stale"] and stale["current"]["upload_bps"] is None
    assert stale["current"]["devices"][DID]["download_bps"] is None
    assert stale["current"]["upload_bytes"] == 80
    with pytest.raises(ProblemError, match="not_found"):
        traffic.query(runtime, "5m", "all", "missing", now=AT + 4)
    with pytest.raises(ProblemError, match="validation_failed"):
        traffic.query(runtime, "1m", now=AT + 4)


def test_baseline_null_valid_zero_generation_clock_reset_and_unsigned(harness):
    runtime = harness.runtime
    with pytest.raises(ProblemError, match="traffic_unavailable"):
        traffic.query(runtime)
    assert traffic.query(runtime, "24h")["total"]["upload_bytes"] is None
    assert not traffic.overview(runtime)["available"]

    def receive(pkt):
        traffic.ingest(runtime, pkt, now=pkt["at"])
        return traffic.query(runtime, source="hy2", now=pkt["at"])["current"]["upload_bps"]

    high = packet()
    high["counters"]["hy2"][DID]["rx"] = 2**64 - 1
    assert receive(high) is None
    assert receive(packet(AT + 2)) is None
    assert receive(packet(AT + 4)) == 0
    assert receive(packet(AT + 6, 10, generation="next")) is None
    assert receive(packet(AT + 8, 20, generation="next", clock=AT + 6.25)) is None
    assert receive(packet(AT + 10, 30, generation="next", clock=AT + 16)) is None
    assert receive(packet(AT + 12, 40, generation="next", clock=AT + 18)) == 5
    assert traffic.ingest(runtime, packet(AT), now=AT + 12) is None


def test_unknown_bytes_and_reassigned_address_never_move_between_devices(harness):
    runtime = harness.runtime
    unknown = "100.64.0.231"
    for tick in (0, 2):
        p = packet(AT + tick, tick)
        p["counters"]["socks"][unknown] = {"rx": tick * 3, "tx": tick * 4}
        traffic.ingest(runtime, p, now=p["at"])
    result = traffic.query(runtime, now=AT + 2)
    assert result["current"]["unattributed_bytes"] == 14
    hist = traffic.query(runtime, "5m", "socks", now=AT + 2)
    assert hist["total"]["upload_bytes"] == 12 and hist["devices"][0]["upload_bytes"] == 6
    assert len(hist["devices"]) == 1 and unknown not in str(hist)
    with runtime.db.write() as conn:
        assert unknown not in str(conn.execute(select(schema.traffic_collector_state)).all())
        conn.execute(update(schema.devices).where(schema.devices.c.id == DID).values(ipv4=None))
    harness.seed_device("desktop", device_id="dev_other", ipv4=IP)
    traffic.ingest(runtime, packet(AT + 4, 99), now=AT + 4)
    assert traffic.query(runtime, "5m", "socks", "desktop", now=AT + 4)["total"]["upload_bytes"] is None
    traffic.ingest(runtime, packet(AT + 6, 100), now=AT + 6)
    assert traffic.query(runtime, "5m", "socks", "desktop", now=AT + 6)["total"]["upload_bytes"] == 3


def test_rollup_coverage_after_pruning_and_retention(harness):
    runtime = harness.runtime
    cfg = runtime.settings.traffic
    cfg.retention_raw_s = 60
    cfg.cleanup_interval_s = 60
    # 27 valid deltas = 54 s at 90%. A prior failed interval stays a gap.
    for i in range(28):
        traffic.ingest(runtime, packet(AT + 2*i, 2*i), now=AT + 2*i)
    traffic.ingest(runtime, packet(AT + 120, 900), now=AT + 120)
    with runtime.db.read() as conn:
        assert not conn.execute(select(schema.traffic_samples).where(schema.traffic_samples.c.width == 2)).all()
    minute = traffic.query(runtime, "24h", "hy2", now=AT + 120)
    assert minute["total"]["upload_bytes"] == 54
    assert minute["points"][-3]["upload_bps"] == 1
    cfg.min_bucket_coverage = 0.91
    assert traffic.query(runtime, "24h", "hy2", now=AT + 120)["points"][-3]["upload_bps"] is None
    for period, length in [("7d", 168), ("30d", 720)]:
        hour = traffic.query(runtime, period, "hy2", now=AT + 120)
        assert hour["total"]["upload_bytes"] == 54
        assert len(hour["points"]) == length and hour["points"][-1]["upload_bps"] is None
    far = AT + cfg.retention_hour_s + 3600
    traffic.ingest(runtime, packet(far), now=far)
    with runtime.db.read() as conn:
        assert not conn.execute(select(schema.traffic_samples)).all()


def test_concurrent_retries_and_transaction_rollback(harness):
    runtime = harness.runtime
    traffic.ingest(runtime, packet(), now=AT)
    with runtime.db.write() as conn:
        conn.exec_driver_sql("""CREATE TRIGGER fail_latest BEFORE INSERT ON traffic_latest
                               BEGIN SELECT RAISE(ABORT, 'simulated write failure'); END""")
    tick = packet(AT + 2, 55)
    with pytest.raises(IntegrityError):
        traffic.ingest(runtime, tick, now=AT + 2)
    with runtime.db.write() as conn:
        assert conn.scalar(select(schema.traffic_latest.c.at)) == AT
        assert conn.scalar(select(schema.traffic_collector_state.c.last_at)) == AT
        assert not conn.execute(select(schema.traffic_samples)).all()
        conn.exec_driver_sql("DROP TRIGGER fail_latest")
    with ThreadPoolExecutor(max_workers=4) as pool:
        epochs = list(pool.map(lambda _: traffic.ingest(runtime, tick, now=AT+2), range(8)))
    assert epochs.count(AT + 2) == 1
    assert traffic.query(runtime, now=AT+2)["current"]["upload_bytes"] == 220


@pytest.mark.parametrize("invalid", [
    b'{"at":1,"at":2}', b"[]", b"x" * 3, b"\xff", packet(AT - 22), packet(AT + 4),
    packet(AT + 1), packet(clock=float("nan")), packet(value=-1), packet(value=2**64),
    {**packet(), "earlier": [None]}, {**packet(), "url": "should-never-be-recorded"},
])
def test_packet_validation(invalid):
    with pytest.raises(MetricsError):
        traffic_data.decode(invalid, AT, 8)


def test_poll_freeze_quarantine_health_endpoint_race_and_credentials(harness, caplog):
    runtime = harness.runtime
    assert isinstance(runtime.egress_metrics, HttpEgressMetricsAdapter)
    calls = []
    epoch = now_s() // 2 * 2

    async def fetch(endpoint, token, timeout):
        assert endpoint.pin == PIN
        assert token == harness.metrics_token and token != harness.service_token
        calls.append(endpoint.ip)
        if len(calls) == 1:
            return b'{"debug":"never-store-response"}'
        if len(calls) == 2:
            return json.dumps(packet(epoch)).encode()
        if len(calls) == 3:
            ops.freeze(runtime, "1"*32, 60)
        else:
            with runtime.db.write() as conn:
                conn.execute(update(schema.egress_registration).values(metrics_spki_sha256="Q"*43))
        return json.dumps(packet(epoch + 2, 50)).encode()

    adapter = FakeEgressMetricsAdapter(fetch)
    runtime.egress_metrics = adapter

    def poll():
        return asyncio.run(traffic.poll_once(runtime))

    runtime.restore_env = True
    assert poll() is None
    runtime.restore_env = False
    runtime.settings.egress.enabled = False
    assert poll() is None
    runtime.settings.egress.enabled = True
    with runtime.db.write() as conn:
        conn.execute(update(schema.egress_registration).values(phase="pending"))
    assert poll() is None
    with runtime.db.write() as conn:
        conn.execute(update(schema.egress_registration).values(phase="active"))
        initial = get_rev(conn, "subscription_rev")
    assert not calls
    assert poll() is None and runtime.egress_phase() == "degraded"
    assert poll() == epoch and runtime.egress_phase() == "active"
    with runtime.db.read() as conn:
        assert get_rev(conn, "subscription_rev") == initial + 2
    assert poll() is None
    assert poll() is None and len(calls) == 3
    ops.thaw(runtime, "1"*32)
    assert poll() is None
    with runtime.db.read() as conn:
        assert conn.scalar(select(schema.traffic_latest.c.at)) == epoch
        state = str(conn.execute(select(schema.egress_registration)).first())
    assert "never-store-response" not in caplog.text + state
    assert harness.metrics_token not in caplog.text + state
    assert len(adapter.calls) == len(calls)
    assert harness.metrics_token not in repr(adapter.calls)


def test_untrusted_legacy_subscription_pin_requires_registration(harness):
    path = harness.settings.db.path
    harness.runtime.close()
    migrate.downgrade(path, "0001_initial")
    migrate.upgrade(path)

    async def no_fetch(*args):
        pytest.fail("missing metrics pin must not send a token")

    adapter = FakeEgressMetricsAdapter(no_fetch)
    runtime = reopen_harness(harness, egress_metrics=adapter).runtime
    with runtime.db.read() as conn:
        assert conn.scalar(select(schema.egress_registration.c.metrics_spki_sha256)) is None
    assert asyncio.run(traffic.poll_once(runtime)) is None and runtime.egress_phase() == "pending"
    assert adapter.calls == []


def test_migration_binds_only_the_successful_metrics_registration(harness):
    with harness.db.write() as conn:
        append_audit(conn, actor_type="service", actor_id="egress-ctl", action="egress-register",
                     target="23", result="ok", detail={"metrics_url": REG_URL, "spki_sha256": PIN}, now=1)
        append_audit(conn, actor_type="service", actor_id="egress-ctl", action="egress-tls-stage",
                     target=HY2, result="ok", detail={"pin_set_size": 2}, now=2)
        conn.execute(schema.egress_tls_pins.insert().values(
            spki_sha256=HY2, status="staged", staged_at=2, updated_at=2
        ))
    path = harness.settings.db.path
    harness.runtime.close()
    migrate.downgrade(path, "0001_initial")
    migrate.upgrade(path)
    runtime = reopen_harness(harness).runtime
    egress.egress_tls_action(runtime, {"action": "stage", "spki_sha256": "A"*43})
    with runtime.db.read() as conn:
        row = conn.execute(select(schema.egress_registration)).one()
        assert row.metrics_spki_sha256 == PIN
        assert row.spki_sha256 == HY2
        assert json.loads(row.pin_set_json) == [HY2, "A" * 43]
        assert not conn.exec_driver_sql("PRAGMA foreign_key_check").all()


@pytest.mark.parametrize("identified", [True, False])
def test_upgrade_oversized_pin_set_recovers_via_verified_stage(harness, identified):
    candidates = [HY2, "A" * 43, "I" * 43]
    with harness.db.write() as conn:
        conn.execute(update(schema.egress_registration).values(
            spki_sha256=HY2 if identified else PIN, pin_set_json=json.dumps([PIN, *candidates])
        ))
        append_audit(conn, actor_type="service", actor_id="egress-ctl", action="egress-register",
                     target="23", result="ok", detail={"metrics_url": REG_URL, "spki_sha256": PIN}, now=1)
        for ts, pin in enumerate(candidates, 2):
            append_audit(conn, actor_type="service", actor_id="egress-ctl", action="egress-tls-stage",
                         target=pin, result="ok", detail={"pin_set_size": ts}, now=ts)
            conn.execute(schema.egress_tls_pins.insert().values(
                spki_sha256=pin, status="active" if identified and pin == HY2 else "staged",
                staged_at=ts, updated_at=ts,
            ))
    path = harness.settings.db.path
    harness.runtime.close()
    migrate.downgrade(path, "0001_initial")
    migrate.upgrade(path)
    runtime = reopen_harness(harness).runtime
    with runtime.db.read() as conn:
        row = conn.execute(select(schema.egress_registration)).one()
        assert json.loads(row.pin_set_json) == ([HY2] if identified else [])
        assert row.spki_sha256 == (HY2 if identified else None)
        assert row.metrics_spki_sha256 == PIN
    result = egress.egress_tls_action(runtime, {"action": "stage", "spki_sha256": candidates[-1]})
    assert result["pin_set"] == ([HY2, candidates[-1]] if identified else [candidates[-1]])
    runtime.close()


def test_disabled_feed_and_incomplete_membership(harness):
    runtime = harness.runtime
    traffic.ingest(runtime, packet(), now=AT)
    tick = packet(AT + 2, 55)
    del tick["counters"]["socks"]
    traffic.ingest(runtime, tick, now=AT+2)
    assert traffic.query(runtime, now=AT+2)["current"]["upload_bps"] is None
    assert traffic.query(runtime, "5m", now=AT+2)["points"][-1]["upload_bps"] is None
    assert traffic.query(runtime, "5m", "hy2", now=AT+2)["points"][-1]["upload_bps"] == 28
    assert traffic.query(runtime, "5m", "socks", now=AT+2)["total"]["upload_bytes"] is None
    runtime.settings.egress.enabled = False
    assert traffic.query(runtime, "5m", now=AT+2)["total"]["upload_bytes"] is None
    with pytest.raises(ProblemError, match="traffic_unavailable"):
        traffic.query(runtime, now=AT+2)


def _hy2(at, amounts, *, earlier=()):
    data = packet(at, earlier=earlier)
    data["counters"] = {"hy2": {label: {"rx": n, "tx": n} for label, n in amounts.items()}}
    return data


def test_reset_and_disappearance_only_affect_their_own_buckets(harness):
    runtime = harness.runtime
    other = "dev_other"
    harness.seed_device("tablet", device_id=other, ipv4="100.64.0.12")

    def receive(seconds, values):
        at = AT + seconds
        traffic.ingest(runtime, _hy2(at, values), now=at)
        return traffic.query(runtime, source="hy2", now=at)["current"]

    receive(0, {DID: 0, other: 100})
    reset = receive(2, {DID: 200, other: 1})
    assert reset["upload_bps"] is None and reset["upload_bytes"] == 200
    assert reset["devices"][DID]["upload_bps"] == 100
    assert reset["devices"][other]["upload_bytes"] is None
    missing = traffic.query(runtime, "5m", "hy2", other, now=AT+2)
    assert missing["total"]["upload_bytes"] is None and not missing["devices"]
    zero = receive(4, {DID: 300, other: 1})
    assert zero["upload_bps"] == 50 and zero["devices"][other]["upload_bps"] == 0
    assert receive(6, {DID: 500})["upload_bps"] is None
    assert receive(8, {DID: 700})["upload_bps"] == 100
    history = traffic.query(runtime, "5m", "hy2", now=AT+8)
    assert [p["upload_bps"] for p in history["points"][-4:]] == [None, 50, None, 100]
    assert history["total"]["upload_bytes"] == 700
    assert traffic.query(runtime, "5m", "hy2", other, now=AT+8)["total"]["upload_bytes"] == 0


def test_missing_membership_persists_in_rollups_after_raw_pruning(harness):
    runtime = harness.runtime
    runtime.settings.traffic.retention_raw_s = 60
    runtime.settings.traffic.cleanup_interval_s = 60
    traffic.ingest(runtime, _hy2(AT, {DID: 0, "unrecognized": 5}), now=AT)
    for sec in range(2, 122, 2):
        traffic.ingest(runtime, _hy2(AT+sec, {DID: sec}), now=AT+sec)
    report = traffic.query(runtime, "24h", "hy2", now=AT+120)
    # In minute one a previously seen member vanished. The following full
    # minute only expects this phone. The current minute is still incomplete.
    assert [p["upload_bps"] for p in report["points"][-3:]] == [None, 1, None]
    assert report["total"]["upload_bytes"] == 120
    with runtime.db.read() as conn:
        assert not conn.scalar(select(schema.traffic_samples.c.at).where(
            schema.traffic_samples.c.width == 2, schema.traffic_samples.c.at < AT + 60))


@pytest.mark.parametrize("values", [
    (0, 5 * 10**18, 10**19),       # Rollup overflow. Both individual deltas fit.
    (0, 0, 2**63),                 # A single interval exceeds SQLite INTEGER.
])
def test_byte_overflow_isolated_per_device_and_interval(harness, values):
    runtime = harness.runtime
    other = "dev_other"
    harness.seed_device("tablet", device_id=other, ipv4="100.64.0.12")
    batch = []
    for i, n in enumerate(values):
        batch.append(_hy2(AT + 2*i, {DID: n, other: 4*i}, earlier=batch))
    assert traffic.ingest(runtime, batch[-1], now=AT+4) == AT+4
    assert traffic.ingest(runtime, batch[-1], now=AT+4) is None
    live = traffic.query(runtime, source="hy2", now=AT+4)["current"]
    assert live["upload_bps"] is None
    assert live["devices"][other]["upload_bps"] == 2
    assert live["devices"][DID]["upload_bytes"] == values[1]
    with runtime.db.read() as conn:
        assert get_setting(conn, "traffic_last_gap")["hy2"] == {"at": AT+4, "reason": "counter_overflow"}
        assert conn.exec_driver_sql(
            "SELECT samples,covered_ms,elapsed_ms FROM traffic_samples WHERE width=2 AND device_id=? AND at=?",
            (DID, AT+4)
        ).one() == (0, 0, 0)
    for period in ("5m", "24h", "7d"):
        hist = traffic.query(runtime, period, "hy2", now=AT+4)
        assert hist["total"]["upload_bytes"] == values[1] + 8
        assert hist["points"][-1]["upload_bps"] is None
    # The dropped interval still advanced its baseline.
    traffic.ingest(runtime, _hy2(AT+6, {DID: values[2]+8, other: 12}), now=AT+6)
    assert traffic.query(runtime, source="hy2", now=AT+6)["current"]["upload_bps"] == 6


def test_cross_hour_extreme_counts_exact_for_live_history_and_rates(harness):
    runtime = harness.runtime
    first = 5 * 10**18 + 1
    second = 5 * 10**18 + 3
    for at, n in [(AT-4, 0), (AT-2, first), (AT, first + second)]:
        assert traffic.ingest(runtime, _hy2(at, {DID: n}), now=at) == at
    live = traffic.query(runtime, source="hy2", now=AT)["current"]
    assert live["upload_bytes"] == first + second
    assert live["upload_bps"] == (second + 1) // 2
    for period in ("5m", "24h", "7d", "30d"):
        report = traffic.query(runtime, period, "hy2", now=AT)
        assert report["total"]["upload_bytes"] == first + second
        assert report["devices"][0]["download_bytes"] == first + second
        if period == "5m":
            assert [p["upload_bps"] for p in report["points"][-2:]] == [(first+1)//2, (second+1)//2]


def test_maximum_signed_integer_is_a_valid_delta(harness):
    runtime = harness.runtime
    n = 2**63 - 1
    labels = [DID, "dev_other", "dev_third"]
    for i in [1, 2]:
        harness.seed_device(f"other{i}", device_id=labels[i], ipv4=f"100.64.0.{11+i}")
    traffic.ingest(runtime, _hy2(AT, dict.fromkeys(labels, 0)), now=AT)
    traffic.ingest(runtime, _hy2(AT+2, dict.fromkeys(labels, n)), now=AT+2)
    history = traffic.query(runtime, "5m", "hy2", now=AT+2)
    assert history["points"][-1]["download_bps"] == 3 * (2**62)
    assert history["total"]["upload_bytes"] == 3 * n


LEGACY_FIXTURE = Path(__file__).parent / "fixtures" / "legacy_traffic.json"


def _legacy_harness(tmp_path, *, transport="both"):
    fixture = json.loads(LEGACY_FIXTURE.read_text(encoding="utf-8"))
    h = make_harness(tmp_path)
    for device in fixture["devices"]:
        h.seed_device(device["name"], device_id=device["device_id"], ipv4=device["ipv4"])
    with h.db.write() as conn:
        conn.execute(update(schema.egress_registration).values(
            phase="active",
            addresses_json=json.dumps(["100.64.0.1"]),
            metrics_url=REG_URL,
            metrics_port=9100,
            node_id="23",
            registered_at=1,
            transport=transport,
            metrics_spki_sha256=PIN,
            spki_sha256=HY2,
            pin_set_json=json.dumps([HY2, PIN]),
        ))
    return h, fixture


def test_legacy_fixture_replay_combined_rollup_and_device_attribution(tmp_path):
    h, fixture = _legacy_harness(tmp_path)
    try:
        runtime = h.runtime
        base = fixture["base_at"]
        packets = fixture["scenarios"]["combined_rollup"]["packets"]
        assert traffic.ingest(runtime, packets[0], now=base) == base
        baseline = traffic.query(runtime, now=base)["current"]
        assert baseline["upload_bps"] is None and baseline["download_bps"] is None
        assert baseline["devices"] == {}

        assert traffic.ingest(runtime, packets[1], now=base + 2) == base + 2
        live = traffic.query(runtime, now=base + 2)["current"]
        assert live["upload_bps"] == 120 and live["download_bps"] == 160
        assert live["unattributed_bytes"] == 0
        assert live["devices"]["dev_legacy_phone_a"]["download_bps"] == 120
        assert live["devices"]["dev_legacy_work_pc"]["upload_bps"] == 40
        assert traffic.ingest(runtime, packets[2], now=base + 4) == base + 4

        history = traffic.query(runtime, "5m", now=base + 4)
        assert history["total"] == {"upload_bytes": 300, "download_bytes": 400}
        by_device = {row["device"]: row for row in history["devices"]}
        assert by_device == {
            "dev_legacy_phone_a": {"device": "dev_legacy_phone_a", "upload_bytes": 200, "download_bytes": 300},
            "dev_legacy_work_pc": {"device": "dev_legacy_work_pc", "upload_bytes": 100, "download_bytes": 100},
        }
        assert history["points"][-3]["download_bps"] is None
        assert [(point["upload_bps"], point["download_bps"]) for point in history["points"][-2:]] == [
            (120, 160), (30, 40),
        ]
        assert traffic.query(runtime, "5m", "socks", "phone-a", now=base + 4)["total"]["upload_bytes"] == 100
        assert traffic.query(runtime, now=base + 33)["stale"] is True
    finally:
        h.runtime.close()


def test_legacy_fixture_replay_resets_gaps_and_partial_source(tmp_path):
    h, fixture = _legacy_harness(tmp_path)
    try:
        runtime = h.runtime
        base = fixture["base_at"]
        packets = fixture["scenarios"]["resets_gaps_partial_source"]["packets"]
        expected_all_rates = {
            0: (None, None),
            2: (None, None),
            4: (None, None),
            20: (None, None),
            22: (None, None),
            24: (None, None),
            26: (0, 0),
        }
        for packet in packets:
            offset = packet["at"] - base
            assert traffic.ingest(runtime, packet, now=packet["at"]) == packet["at"]
            live = traffic.query(runtime, now=packet["at"])["current"]
            assert (live["upload_bps"], live["download_bps"]) == expected_all_rates[offset]
            if offset == 22:
                # Missing socks coverage nulls all-source rates while the
                # fully covered hy2 source and its device remain visible.
                # The legacy source aggregate 101 maps to 102 here because
                # the current collector sums per-device rounded rates
                # (51 + 51 for the two hy2 devices).
                hy2 = traffic.query(runtime, source="hy2", now=packet["at"])["current"]
                assert (hy2["upload_bps"], hy2["download_bps"]) == (102, 152)
                assert traffic.query(runtime, source="socks", now=packet["at"])["current"]["upload_bps"] is None
                assert live["devices"]["dev_legacy_work_pc"]["upload_bps"] == 51
                assert live["devices"]["dev_legacy_work_pc"]["download_bps"] == 51
                assert live["devices"]["dev_legacy_phone_a"]["upload_bps"] is None
            if offset == 24:
                assert traffic.query(runtime, source="hy2", now=packet["at"])["current"]["upload_bps"] == 0
            if offset == 26:
                assert traffic.query(runtime, source="socks", now=packet["at"])["current"]["upload_bps"] == 0

        history = traffic.query(runtime, "5m", now=base + 26)
        assert history["total"] == {"upload_bytes": 202, "download_bytes": 303}
        by_device = {row["device"]: row for row in history["devices"]}
        assert by_device["dev_legacy_phone_a"]["upload_bytes"] == 101
        assert by_device["dev_legacy_phone_a"]["download_bytes"] == 202
        assert by_device["dev_legacy_work_pc"]["upload_bytes"] == 101
        assert by_device["dev_legacy_work_pc"]["download_bytes"] == 101
        assert [point["upload_bps"] for point in history["points"][-8:]] == [
            None, None, None, None, None, None, None, 0,
        ]
    finally:
        h.runtime.close()


def test_legacy_fixture_replay_delayed_batch_once_and_future_rejected(tmp_path):
    h, fixture = _legacy_harness(tmp_path, transport="hy2")
    try:
        runtime = h.runtime
        scenario = fixture["scenarios"]["delayed_replay"]
        now = scenario["now"]
        packet = scenario["packet"]
        assert traffic.ingest(runtime, packet, now=now) == packet["at"]
        assert traffic.ingest(runtime, packet, now=now) is None
        with pytest.raises(MetricsError):
            traffic.ingest(runtime, scenario["future_packet"], now=now)

        report = traffic.query(runtime, "5m", now=scenario["query_at"])
        assert report["total"] == {"upload_bytes": 8, "download_bytes": 16}
        assert report["devices"] == [{
            "device": "dev_legacy_phone_a",
            "upload_bytes": 8,
            "download_bytes": 16,
        }]
        assert report["stale"] is True
        assert sum(point["upload_bps"] is not None for point in report["points"]) == 4
        live = traffic.query(runtime, now=scenario["query_at"])["current"]
        assert live["upload_bytes"] == 8 and live["download_bytes"] == 16
        assert live["upload_bps"] is None and live["download_bps"] is None
    finally:
        h.runtime.close()


def test_legacy_fixture_replay_device_removal_does_not_reassign_bytes(tmp_path):
    h, fixture = _legacy_harness(tmp_path)
    try:
        runtime = h.runtime
        base = fixture["base_at"]
        scenario = fixture["scenarios"]["device_removal"]
        packets = scenario["packets"]
        traffic.ingest(runtime, packets[0], now=base)
        traffic.ingest(runtime, packets[1], now=base + 2)
        before = traffic.query(runtime, now=base + 2)["current"]
        assert before["devices"]["dev_legacy_work_pc"]["upload_bytes"] == 100
        assert before["devices"]["dev_legacy_work_pc"]["download_bytes"] == 100
        assert before["devices"]["dev_legacy_phone_a"]["upload_bytes"] == 200
        assert before["devices"]["dev_legacy_phone_a"]["download_bytes"] == 300

        removed_at = packets[scenario["revoke_before_packet"]]["at"]
        with h.db.write() as conn:
            conn.execute(
                update(schema.devices)
                .where(schema.devices.c.id == scenario["revoke_device_id"])
                .values(status="revoked", revoked_at=removed_at)
            )
        assert traffic.ingest(runtime, packets[2], now=base + 4) == base + 4
        after = traffic.query(runtime, now=base + 4)["current"]
        assert after["upload_bps"] is None and after["download_bps"] is None
        assert after["devices"]["dev_legacy_work_pc"]["upload_bytes"] == 100
        assert after["devices"]["dev_legacy_work_pc"]["download_bytes"] == 100
        assert after["devices"]["dev_legacy_phone_a"]["upload_bytes"] == 202
        assert after["devices"]["dev_legacy_phone_a"]["download_bytes"] == 303
        history = traffic.query(runtime, "5m", "hy2", now=base + 4)
        assert history["total"] == {"upload_bytes": 201, "download_bytes": 302}
        socks_history = traffic.query(runtime, "5m", "socks", now=base + 4)
        assert socks_history["total"] == {"upload_bytes": 101, "download_bytes": 101}
        assert socks_history["devices"] == [{
            "device": "dev_legacy_phone_a",
            "upload_bytes": 101,
            "download_bytes": 101,
        }]
        with pytest.raises(ProblemError, match="not_found"):
            traffic.query(runtime, "5m", "hy2", "work-pc", now=base + 4)
    finally:
        h.runtime.close()


class _FalseyFakeMetricsAdapter(FakeEgressMetricsAdapter):
    def __bool__(self) -> bool:
        return False


def test_falsey_metrics_adapter_is_preserved_and_calls_hold_no_token(tmp_path):
    endpoint = Endpoint("100.64.0.1", 9100, PIN, "23", 1)
    seen = []

    async def handler(ep, token, timeout):
        seen.append((ep, token, timeout))
        return b"{}"

    adapter = _FalseyFakeMetricsAdapter(handler)
    assert asyncio.run(adapter.fetch(endpoint, "synthetic-live-token", 1.25)) == b"{}"
    assert seen == [(endpoint, "synthetic-live-token", 1.25)]
    assert adapter.calls == [(endpoint, 1.25)]
    assert "synthetic-live-token" not in repr(adapter.calls)
    assert not adapter

    h = make_harness(tmp_path)
    try:
        runtime = Runtime.open(h.settings, initialize=False, egress_metrics=adapter)
        try:
            assert runtime.egress_metrics is adapter
        finally:
            runtime.close()
    finally:
        h.runtime.close()
