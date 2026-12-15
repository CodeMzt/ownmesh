"""Go /traffic wire format and deterministic counter deltas for design 03 §5."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import math
import re
from collections import defaultdict

from sqlalchemy import select
from sqlalchemy.dialects.sqlite import insert

from app.db import schema
from app.services.traffic_transport import MAX_BYTES, MetricsError

SOURCES = ("hy2", "socks")
WIDTHS = (2, 60, 3600)
_SAMPLE = {"at", "generation", "clock", "counters"}
_LABEL = re.compile(r"[a-zA-Z0-9_.:-]{1,128}")


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise MetricsError("metrics_duplicate")
        result[key] = value
    return result


def _uint(value, bits=63):
    return type(value) is int and 0 <= value < (1 << bits)


def _sample(data: dict) -> None:
    if not isinstance(data, dict) or set(data) != _SAMPLE or not _uint(data["at"]) or data["at"] % 2:
        raise ValueError
    if not _LABEL.fullmatch(data["generation"]):
        raise ValueError
    clock = data["clock"]
    if type(clock) not in (float, int) or not math.isfinite(clock) or clock < 0:
        raise ValueError
    counters = data["counters"]
    if not isinstance(counters, dict) or not counters.keys() <= set(SOURCES):
        raise ValueError
    for source, group in counters.items():
        if not isinstance(group, dict):
            raise ValueError
        for label, counter in group.items():
            if not _LABEL.fullmatch(label):
                raise ValueError
            if source == "socks" and str(ipaddress.ip_address(label)) != label:
                raise ValueError
            if not isinstance(counter, dict) or set(counter) != {"tx", "rx"}:
                raise ValueError
            if not _uint(counter["tx"], 64) or not _uint(counter["rx"], 64):
                raise ValueError


def decode(packet: bytes | dict, now: int, max_backfill: int) -> tuple[list[dict], dict]:
    try:
        if isinstance(packet, bytes):
            if len(packet) > MAX_BYTES:
                raise MetricsError("metrics_size")
            packet = json.loads(packet.decode("utf-8"), object_pairs_hook=_unique)
        if not isinstance(packet, dict) or set(packet) != _SAMPLE | {"cycle", "earlier"}:
            raise ValueError
        cycle = packet["cycle"]
        if not isinstance(cycle, dict) or set(cycle) != {"start", "end", "quota_bytes"}:
            raise ValueError
        if not all(_uint(v) for v in cycle.values()) or cycle["start"] >= cycle["end"]:
            raise ValueError
        earlier = packet["earlier"]
        if not isinstance(earlier, list) or len(earlier) > 16:
            raise ValueError
        latest = {key: packet[key] for key in _SAMPLE}
        _sample(latest)
        if not now - 20 <= latest["at"] <= now + 2:
            raise MetricsError("clock_jump")
        by_at = {}
        for sample in earlier:
            _sample(sample)
            if now - 20 <= sample["at"] < latest["at"]:
                by_at.setdefault(sample["at"], sample)
        chosen = sorted(by_at)[-max_backfill:] if max_backfill else []
        return [by_at[at] for at in chosen] + [latest], cycle
    except (ValueError, TypeError, KeyError, OverflowError, RecursionError):
        raise MetricsError("metrics_format") from None


def _labels(conn):
    devices = schema.devices
    rows = conn.execute(select(devices.c.id, devices.c.ipv4, devices.c.ipv6, devices.c.headscale_node_id)
                        .where(devices.c.status == "active"))
    owners = {source: {} for source in SOURCES}
    for did, v4, v6, node in rows:
        owners["hy2"][did] = (did, "")
        binding = hashlib.sha256(f"{node}|{v4}|{v6}".encode()).hexdigest()[:32]
        for ip in (v4, v6):
            if ip:
                owners["socks"][ip] = (did, binding)
    return owners


def _interval(previous, sample, generation):
    if previous is None:
        return None, "baseline"
    if generation != previous["generation"]:
        return None, "egress_restart"
    elapsed = sample["clock"] - previous["clock"]
    if not 0.25 < elapsed <= 5 or sample["at"] - previous["last_at"] > 5:
        return None, "clock_jump"
    return round(elapsed * 1000), None


def _deltas(previous, sample, source, owners, generation, now):
    elapsed, reason = _interval(previous, sample, generation)
    before = json.loads(previous["counters_json"]) if previous else {}
    counters = {}
    for label, values in sample["counters"].get(source, {}).items():
        # Keep unknown client labels out of storage and API output. Preserve
        # the binding across restarts so reassignment never transfers bytes.
        did, binding = owners.get(label, ("", ""))
        tag = hashlib.sha256(label.encode("ascii")).hexdigest()
        counters[tag] = [did, binding, values["rx"], values["tx"]]
    state = {
        "generation": generation, "source": source, "clock": sample["clock"], "last_at": sample["at"],
        "counters_json": json.dumps(counters, separators=(",", ":")), "updated_at": now,
    }
    grouped = defaultdict(lambda: [0, 0])
    missing = set()
    if elapsed is None:
        return state, [], reason
    for tag, (did, binding, up, down) in counters.items():
        old = before.get(tag)
        if old is None or old[:2] != [did, binding]:
            reason = "attribution_change"
            missing.add(did)
            if old is not None:
                missing.add(old[0])
            continue
        if up < old[2] or down < old[3]:
            reason = "counter_reset"
            missing.add(did)
            continue
        grouped[did][0] += up - old[2]
        grouped[did][1] += down - old[3]
    for tag in before.keys() - counters.keys():
        missing.add(before[tag][0])
        reason = "attribution_change"
    # Concurrent IPv4 and IPv6 counters share one elapsed interval. A
    # disappeared member is missing for this transition only. Later buckets
    # should no longer expect it unless it appears again.
    deltas = [(did, source, up, down, elapsed, 0 if did in missing else elapsed)
              for did, (up, down) in grouped.items()]
    deltas.extend((did, source, 0, 0, 0, 0) for did in missing - grouped.keys())
    return state, deltas, reason


def _rollup(conn, deltas, diagnostics):
    """Check each delta against all three tiers before binding SQLite integers."""
    empty = (0, 0, 0, 0, 0)
    prior = {}
    # A batch spans at most 22 seconds. Read just the affected primary-key
    # ranges under the writer lock, never a per-device SELECT.
    for width in WIDTHS:
        start = deltas[0][0] // width * width
        end = deltas[-1][0] // width * width
        for row in conn.exec_driver_sql(
            """SELECT at,device_id,source,up_bytes,down_bytes,elapsed_ms,covered_ms,samples
               FROM traffic_samples WHERE width=? AND at BETWEEN ? AND ?""", (width, start, end)
        ):
            prior[(width, *row[:3])] = row[3:]
    pending = {}
    for at, did, src, up, down, elapsed, covered in deltas:
        keys = [(w, at // w * w, did, src) for w in WIDTHS]
        addition = (up, down, elapsed, covered, int(elapsed > 0))
        updates = {}
        for key in keys:
            before = pending.get(key, prior.get(key, empty))
            values = tuple(a + b for a, b in zip(before, addition, strict=True))
            if not all(_uint(v) for v in values):
                # Do not let SQLite promote INTEGER addition to REAL. Preserve
                # the baseline and other devices, and mark this interval missing
                # at every tier, even if only one rollup exceeded storage.
                diagnostics[src] = {"at": at, "reason": "counter_overflow"}
                updates = {k: pending.get(k, prior.get(k, empty)) for k in keys}
                break
            updates[key] = values
        pending.update(updates)
    conn.exec_driver_sql(
        """INSERT INTO traffic_samples
           (width,at,device_id,source,up_bytes,down_bytes,elapsed_ms,covered_ms,samples)
           VALUES (?,?,?,?,?,?,?,?,?)
           ON CONFLICT (width,at,device_id,source) DO UPDATE SET
             up_bytes=excluded.up_bytes, down_bytes=excluded.down_bytes,
             elapsed_ms=excluded.elapsed_ms, covered_ms=excluded.covered_ms, samples=excluded.samples""",
        [key + values for key, values in pending.items()],
    )


def save_batch(conn, samples, endpoint, now):
    states = schema.traffic_collector_state
    previous = {row["source"]: row for row in conn.execute(select(states)).mappings()}
    owners = _labels(conn)
    rows = []
    last = None
    diagnostics = {}
    for sample in samples:
        at = sample["at"]
        generation = hashlib.sha256(
            f"{endpoint.node}|{endpoint.registered_at}|{endpoint.ip}|{endpoint.port}|{endpoint.pin}|{sample['generation']}".encode()
        ).hexdigest()
        for source in SOURCES:
            old = previous.get(source)
            if old and at <= old["last_at"]:
                continue
            state, deltas, reason = _deltas(old, sample, source, owners[source], generation, now)
            if reason:
                diagnostics[source] = {"at": at, "reason": reason}
            previous[source] = state
            last = at
            rows.extend((at, *delta) for delta in deltas)
    if last is None:
        return None, {}
    if rows:
        _rollup(conn, rows, diagnostics)
    conn.execute(insert(states).prefix_with("OR REPLACE"), [dict(s) for s in previous.values()])
    return last, diagnostics
