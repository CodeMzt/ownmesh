"""Snapshot-consistent live and rollup views. Missing coverage never means zero."""

from __future__ import annotations

import json
from collections import defaultdict
from itertools import groupby

from sqlalchemy import select
from sqlalchemy.exc import OperationalError

from app.db import schema
from app.errors import ProblemError
from app.services.store import iso, now_s
from app.services.traffic_data import SOURCES

RANGES = {"5m": (2, 300), "24h": (60, 86400), "7d": (3600, 604800), "30d": (3600, 2592000)}


def retention(config):
    return {2: config.retention_raw_s, 60: config.retention_minute_s, 3600: config.retention_hour_s}


def _bytes(pairs):
    pairs = [p for p in pairs if p[0] is not None]
    if not pairs:
        return {"upload_bytes": None, "download_bytes": None}
    return {"upload_bytes": sum(p[0] for p in pairs), "download_bytes": sum(p[1] for p in pairs)}


def _rate(n, ms):
    return (n * 1000 + ms // 2) // ms


def _rates(values, minimum, incomplete=False):
    # Sources have independent coverage. Summing their elapsed times would
    # divide the aggregate by the number of simultaneous streams.
    rows = [v[2:] for v in values if v[4] is not None]
    if incomplete or not rows or any(row[2] < minimum for row in rows):
        return {"upload_bps": None, "download_bps": None}
    return {"upload_bps": sum(_rate(row[0], row[2]) for row in rows),
            "download_bps": sum(_rate(row[1], row[2]) for row in rows)}


def _totals(conn, where, args):
    # Zero-sample markers affect membership, never observed byte totals.
    where += " AND samples>0"
    try:
        rows = conn.exec_driver_sql(
            "SELECT device_id,source,sum(up_bytes),sum(down_bytes) "
            f"FROM traffic_samples WHERE {where} GROUP BY device_id,source", args
        )
        return {(did, src): (up, down) for did, src, up, down in rows}
    except OperationalError as exc:
        if str(exc.orig) != "integer overflow":
            raise
    # Individual buckets fit SQLite's signed integer, a range may not.
    totals = defaultdict(lambda: [0, 0])
    for did, src, up, down in conn.exec_driver_sql(
        f"SELECT device_id,source,up_bytes,down_bytes FROM traffic_samples WHERE {where}", args
    ):
        totals[did, src][0] += up
        totals[did, src][1] += down
    return totals


def latest_body(conn, config, at, cycle, transport, *, since):
    start = max(since + 2, at - min(config.retention_raw_s, 300) + 2)
    totals = _totals(conn, "width=2 AND at BETWEEN ? AND ?", (start, at))
    current = {
        (did, src): (up, down, ms) for did, src, up, down, ms in conn.exec_driver_sql(
            """SELECT device_id,source,up_bytes,down_bytes,covered_ms
               FROM traffic_samples WHERE width=2 AND at=? AND at>=?""", (at, start)
        )
    }
    sources_now = {src for _, src in current}
    parts = defaultdict(dict)
    for key in totals.keys() | current.keys():
        did, source = key
        parts[source][did] = (*totals.get(key, (None, None)), *current.get(key, (None, None, None)))
    views = {}
    for source in (*SOURCES, "all"):
        selected = SOURCES if source == "all" else (source,)
        members = defaultdict(list)
        for src in selected:
            for did, value in parts[src].items():
                members[did].append(value)
        minimum = config.min_bucket_coverage * 2000
        devices = {}
        for did, values in members.items():
            if did:
                devices[did] = {
                    "source": source, **_bytes(values),
                    **_rates(values, minimum),
                }
        values = [v for group in members.values() for v in group]
        incomplete = source == "all" and transport == "both" and len(sources_now) < len(SOURCES)
        unknown = members.get("", [])
        observed = _bytes(values)
        unattributed = None
        if observed["upload_bytes"] is not None and (not unknown or any(v[0] is not None for v in unknown)):
            unattributed = sum(v[0] + v[1] for v in unknown if v[0] is not None)
        views[source] = {
            "source": source, **observed, "devices": devices,
            **_rates(values, minimum, incomplete),
            "unattributed_bytes": unattributed,
        }
    return {"range": "5m", "devices": views["all"]["devices"], "sources": views, "cycle": cycle}


def _identity(conn, ref):
    if ref is None:
        return None
    if not isinstance(ref, str) or not ref or len(ref) > 128:
        raise ProblemError("validation_failed", "invalid traffic device")
    devices = schema.devices
    value = conn.scalar(select(devices.c.id).where(devices.c.id == ref))
    if value is None:
        value = conn.scalar(select(devices.c.id).where(devices.c.name == ref, devices.c.status != "revoked"))
    if value is None:
        raise ProblemError("not_found", "device not found")
    return value


def _live(latest, source, did, stale):
    body = json.loads(latest.body)
    view = body.get("sources", {}).get(source, {})
    selected = view.get("devices", {}).get(did, {}) if did else view
    current = {
        "at": iso(latest.at), "stale": stale, "source": source, "device": did,
        "upload_bytes": selected.get("upload_bytes"), "download_bytes": selected.get("download_bytes"),
        "upload_bps": None if stale else selected.get("upload_bps"),
        "download_bps": None if stale else selected.get("download_bps"),
    }
    if not did:
        current["unattributed_bytes"] = view.get("unattributed_bytes")
        current["devices"] = view.get("devices", {})
        if stale:
            for device in current["devices"].values():
                device.update(upload_bps=None, download_bps=None)
        current["cycle"] = body.get("cycle")
    return {"range": "live", "generated_at": iso(latest.received_at), "stale": stale, "current": current}


def _bucket_rates(conn, where, args, minimum, require_both):
    # Every expected member has a row in that bucket, including members
    # with no measured delta. No dependency on earlier members in the range.
    having = "min(covered_ms)>=?" + (" AND min(source)<>max(source)" if require_both else "")
    rates = {}
    try:
        rows = conn.exec_driver_sql(
            "SELECT at, sum((up_bytes*1000 + covered_ms/2)/covered_ms), "
            "sum((down_bytes*1000 + covered_ms/2)/covered_ms) "
            f"FROM traffic_samples WHERE {where} GROUP BY at HAVING {having}", (*args, minimum)
        )
        for at, up, down in rows:
            if type(up) is not int or type(down) is not int:
                # Multiplication overflow silently promotes to REAL in SQLite.
                rows.close()
                break
            rates[at] = (up, down)
        else:
            return rates
    except OperationalError as exc:
        if str(exc.orig) != "integer overflow":
            raise
    # Exact, bounded-memory fallback for extreme byte counts only.
    rates.clear()
    rows = conn.exec_driver_sql(
        f"SELECT at,source,up_bytes,down_bytes,covered_ms FROM traffic_samples WHERE {where} ORDER BY at", args
    )
    for at, bucket in groupby(rows, key=lambda r: r[0]):
        sources = set()
        up = down = 0
        for _, src, u, d, ms in bucket:
            if ms < minimum:
                break
            sources.add(src)
            up += _rate(u, ms)
            down += _rate(d, ms)
        else:
            if not require_both or len(sources) == len(SOURCES):
                rates[at] = (up, down)
    return rates


def _history(conn, available, source, did, width, start, end, minimum, require_both):
    # Aggregate inside SQLite. A 24-hour view of 20 devices should materialize
    # 1,440 time rows and 40 totals, not 57,600 Python sample objects.
    where = "width=? AND at BETWEEN ? AND ?"
    args = [width, start, end]
    if did:
        where += " AND device_id=?"
        args.append(did)
    if source != "all":
        where += " AND source=?"
        args.append(source)
    totals = defaultdict(lambda: [0, 0])
    rates = {}
    if available:
        for (owner, _), (up, down) in _totals(conn, where, tuple(args)).items():
            totals[owner][0] += up
            totals[owner][1] += down
        rates = _bucket_rates(conn, where, tuple(args), minimum, require_both)
    points = []
    for at in range(start, end + 1, width):
        up, down = rates.get(at, (None, None))
        points.append({"at": iso(at), "upload_bps": up, "download_bps": down})
    return totals, points


def query(runtime, range_name="live", source="all", device=None, *, now=None):
    if range_name not in ("live", *RANGES) or source not in ("all", *SOURCES):
        raise ProblemError("validation_failed", "invalid traffic range or source")
    if runtime.is_quarantined():
        raise ProblemError("restore_quarantined")
    ts = now_s() if now is None else now
    settings = runtime.settings
    with runtime.db.read() as conn:
        did = _identity(conn, device)
        reg = conn.execute(select(schema.egress_registration)).first()
        available = settings.egress.enabled and reg and reg.phase != "pending"
        latest = conn.execute(select(schema.traffic_latest)).first() if available else None
        stale = latest is None or ts - latest.at > settings.egress.stale_after_s or latest.at > ts + 2
        if range_name == "live":
            if latest is None:
                raise ProblemError("traffic_unavailable")
            return _live(latest, source, did, stale)
        width, span = RANGES[range_name]
        span = min(span, retention(settings.traffic)[width])
        end = ts // width * width
        start = end - (span // width - 1) * width
        totals, points = _history(
            conn, available, source, did, width, start, end, width * 1000 * settings.traffic.min_bucket_coverage,
            require_both=available and source == "all" and not did and reg.transport == "both",
        )
        return {
            "range": range_name, "source": source, "device": did,
            "generated_at": iso(max(end, latest.received_at if latest else 0)),
            "stale": stale, "interval": width, "total": _bytes(list(totals.values())),
            "devices": [{"device": owner, **_bytes([pair])} for owner, pair in sorted(totals.items()) if owner],
            "points": points,
        }


def overview(runtime, *, now=None):
    result = {"available": False, "source": "all", "range": "5m", "upload_bytes": None,
              "download_bytes": None, "stale": True, "at": None}
    try:
        current = query(runtime, now=now)["current"]
    except ProblemError as exc:
        if exc.code != "traffic_unavailable":
            raise
    else:
        result.update(available=True, **{key: current[key] for key in ("at", "stale", "upload_bytes", "download_bytes")})
    return result
