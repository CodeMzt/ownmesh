"""/sub and /usage portal parity acceptance on real FastAPI temporary-DB fixtures."""

from __future__ import annotations

import json
import re

from fastapi.testclient import TestClient
from sqlalchemy import update
from support import Harness, make_harness, mutation_headers

from app.app import create_app
from app.db import schema
from app.logging import configure_logging, reset_logging
from app.services import ops, traffic

XFF_ADMIN = "100.64.0.10"
XFF_PORTAL = "198.51.100.23"
STRONG_ETAG_RE = re.compile(r'^"[A-Za-z0-9_-]{43}"$')


def _admin(h: Harness):
    h.seed_active_admin_source("phone-a", XFF_ADMIN)
    data = h.admin_login()
    return h.admin, data["csrf"]


def _create_proxy(h: Harness, client, csrf: str, name: str) -> dict:
    response = client.post(
        "/api/v1/devices",
        json={"name": name, "kind": "proxy_only", "platform": "test"},
        headers=mutation_headers(h.admin_headers(csrf)),
    )
    assert response.status_code == 201, response.text
    return response.json()


def _action(h: Harness, client, csrf: str, device_id: str, action: str, **payload):
    return client.post(
        f"/api/v1/devices/{device_id}/actions",
        json={"action": action, **payload},
        headers=mutation_headers(h.admin_headers(csrf)),
    )


def _enroll_and_consume_proxy(h: Harness, client, csrf: str, name: str) -> tuple[dict, str]:
    device = _create_proxy(h, client, csrf, name)
    enrolled = _action(h, client, csrf, device["id"], "enroll")
    assert enrolled.status_code == 200, enrolled.text
    out = enrolled.json()
    token = out["bundle"]["token"]
    bootstrap_id = out["bootstrap_id"]
    consumed = h.portal.get(
        f"/sub/{token}",
        headers={"X-Forwarded-For": XFF_PORTAL, "X-OwnMesh-Bootstrap": bootstrap_id},
    )
    assert consumed.status_code == 200, consumed.text
    return device, token


def _activate_egress_and_ingest(h: Harness, now: int) -> None:
    with h.db.write() as conn:
        conn.execute(
            update(schema.egress_registration).values(
                phase="active",
                addresses_json='["100.64.0.1"]',
                metrics_url="https://100.64.0.1:9100/traffic",
                metrics_port=9100,
                node_id="11",
                registered_at=h.now - 60,
                transport="both",
                metrics_spki_sha256="M" * 43,
                spki_sha256="H" * 43,
                pin_set_json='["' + "H" * 43 + '"]',
            )
        )
    packet = {
        "at": now,
        "generation": "gen",
        "clock": float(now),
        "counters": {"socks": {XFF_ADMIN: {"rx": 10, "tx": 20}}},
        "cycle": {"start": now - 60, "end": now + 100, "quota_bytes": 0},
        "earlier": [],
    }
    assert traffic.ingest(h.runtime, packet, now=now) == now


def test_subscription_and_usage_token_states_are_uniform_404(tmp_path):
    h = make_harness(tmp_path)
    try:
        client, csrf = _admin(h)

        disabled_dev, disabled_token = _enroll_and_consume_proxy(h, client, csrf, "proxy-disabled")
        response = _action(h, client, csrf, disabled_dev["id"], "disable")
        assert response.status_code == 200, response.text

        revoked_dev, revoked_token = _enroll_and_consume_proxy(h, client, csrf, "proxy-revoked")
        response = _action(h, client, csrf, revoked_dev["id"], "revoke", confirmation=revoked_dev["name"])
        assert response.status_code == 200, response.text

        expired_dev, expired_token = _enroll_and_consume_proxy(h, client, csrf, "proxy-expired")
        with h.db.write() as conn:
            conn.execute(
                update(schema.subscription_tokens)
                .where(schema.subscription_tokens.c.device_id == expired_dev["id"])
                .values(expires_at=h.now - 1)
            )

        rotated_dev, rotated_old_token = _enroll_and_consume_proxy(h, client, csrf, "proxy-rotated")
        rotated = _action(h, client, csrf, rotated_dev["id"], "rotate-token")
        assert rotated.status_code == 200, rotated.text
        rotated_body = rotated.json()
        assert rotated_body["bundle"]["purpose"] == "reauth"
        assert rotated_body["bundle"]["token"] != rotated_old_token
        # The reauth bundle response carries a token/bundle secret and must not be cached.
        assert rotated.headers["cache-control"] == "no-store"
        assert "etag" not in rotated.headers and "last-modified" not in rotated.headers

        states = [
            ("unknown", "U" * 43),
            ("disabled", disabled_token),
            ("expired", expired_token),
            ("revoked", revoked_token),
            ("rotated_old", rotated_old_token),
        ]
        baseline = None
        for state, token in states:
            for route in ("sub", "usage"):
                path = f"/{route}/{token}"
                headers = {"X-Forwarded-For": XFF_PORTAL}
                response = h.portal.get(path, headers=headers)
                assert response.status_code == 404, (state, route, response.status_code, response.text)
                assert response.headers["cache-control"] == "no-store"
                assert "etag" not in response.headers and "last-modified" not in response.headers
                body = response.json()
                assert body["code"] == "not_found" and body["status"] == 404
                assert body["detail"] == "Not found"
                assert body["instance"] == f"/{route}/{{redacted}}"
                assert token not in response.text
                assert token not in "\n".join(f"{key}:{value}" for key, value in response.headers.items())
                normalized = {key: value for key, value in body.items() if key not in {"request_id", "instance"}}
                if baseline is None:
                    baseline = normalized
                else:
                    assert normalized == baseline, (state, route)
                head = h.portal.head(path, headers=headers)
                assert head.status_code == 404
                assert head.content == b""
                assert head.headers["cache-control"] == "no-store"
                assert "etag" not in head.headers
                assert token not in "\n".join(f"{key}:{value}" for key, value in head.headers.items())
    finally:
        h.runtime.close()


def test_subscription_and_usage_success_cache_headers_etag_and_304(tmp_path):
    h = make_harness(tmp_path, overrides={"egress": {"enabled": True, "hy2_host": "egress.example.test"}})
    try:
        client, csrf = _admin(h)
        _, token = _enroll_and_consume_proxy(h, client, csrf, "proxy-cache")
        now = h.now // 2 * 2
        _activate_egress_and_ingest(h, now)
        headers = {"X-Forwarded-For": XFF_PORTAL}

        sub = h.portal.get(f"/sub/{token}", headers=headers)
        assert sub.status_code == 200, sub.text
        assert sub.headers["cache-control"] == "private, no-cache"
        assert sub.headers["referrer-policy"] == "no-referrer"
        assert "set-cookie" not in sub.headers
        sub_etag = sub.headers["etag"]
        assert STRONG_ETAG_RE.fullmatch(sub_etag)
        sub_304 = h.portal.get(f"/sub/{token}", headers={**headers, "If-None-Match": sub_etag})
        assert sub_304.status_code == 304 and sub_304.content == b""
        assert sub_304.headers["etag"] == sub_etag
        assert sub_304.headers["cache-control"] == "private, no-cache"

        usage = h.portal.get(f"/usage/{token}", headers=headers)
        assert usage.status_code == 200, usage.text
        assert usage.headers["cache-control"] == "private, no-cache"
        assert usage.headers["referrer-policy"] == "no-referrer"
        assert "set-cookie" not in usage.headers
        usage_etag = usage.headers["etag"]
        assert STRONG_ETAG_RE.fullmatch(usage_etag)
        assert usage_etag != sub_etag
        data = usage.json()
        assert {"device", "range", "upload_bytes", "download_bytes", "source", "at", "stale"} <= set(data)
        assert data["device"] == "proxy-cache"
        assert data["range"] == "5m"
        assert data["source"] == "all"
        assert data["stale"] is False
        assert data["upload_bytes"] is None and data["download_bytes"] is None
        usage_304 = h.portal.get(f"/usage/{token}", headers={**headers, "If-None-Match": usage_etag})
        assert usage_304.status_code == 304 and usage_304.content == b""
        assert usage_304.headers["etag"] == usage_etag
        assert usage_304.headers["cache-control"] == "private, no-cache"
        usage_head = h.portal.head(f"/usage/{token}", headers=headers)
        assert usage_head.status_code == 200 and usage_head.content == b""
        assert usage_head.headers["etag"] == usage_etag
        assert usage_head.headers["cache-control"] == "private, no-cache"
    finally:
        h.runtime.close()


def test_usage_exception_redacts_path_and_logs(tmp_path, capsys, monkeypatch):
    h = make_harness(
        tmp_path,
        overrides={
            "egress": {"enabled": True, "hy2_host": "egress.example.test"},
            "logging": {"format": "json", "access_log": True},
        },
    )
    configure_logging(h.settings.logging)
    try:
        client, csrf = _admin(h)
        _, token = _enroll_and_consume_proxy(h, client, csrf, "proxy-exception")
        now = h.now // 2 * 2
        _activate_egress_and_ingest(h, now)

        import app.app as app_module

        def explode(value):
            raise RuntimeError("canary-exception-text " + token)

        monkeypatch.setattr(app_module, "iso", explode)
        secret_header = "canary-header-secret-9f2c"
        capsys.readouterr()
        portal = TestClient(
            create_app(h.runtime, "uds"),
            base_url="https://mesh.example.test",
            raise_server_exceptions=False,
        )
        response = portal.get(
            f"/usage/{token}?token={token}",
            headers={"X-Forwarded-For": XFF_PORTAL, "Authorization": f"Bearer {secret_header}"},
        )
        assert response.status_code == 500
        assert response.headers["cache-control"] == "no-store"
        body = response.json()
        assert body["code"] == "internal_error"
        assert body["instance"] == "/usage/{redacted}"
        for value in (token, secret_header, "canary-exception-text"):
            assert value not in response.text

        captured = capsys.readouterr()
        raw = captured.out + captured.err
        for value in (token, secret_header, "canary-exception-text", "Traceback", "RuntimeError"):
            assert value not in raw
        entries = [json.loads(line) for line in captured.out.splitlines() if line.strip()]
        access = [entry for entry in entries if entry.get("event") == "http_access"]
        assert len(access) == 1
        assert access[0]["logger"] == "ownmesh.control.access"
        assert access[0]["route"] == "/usage/{token}"
        assert access[0]["path"] == "/usage/{token}"
        assert access[0]["status"] == 500
        assert access[0]["error_code"] == "internal_error"
        application = [entry for entry in entries if entry.get("event") == "unhandled_error"]
        assert len(application) == 1
        assert application[0]["route"] == "/usage/{token}"
        assert application[0]["path"] == "/usage/{token}"
        assert application[0]["msg"] == "unhandled control-plane error"
        assert application[0]["error_code"] == "internal_error"
    finally:
        reset_logging()
        h.runtime.close()


def test_usage_serves_existing_snapshot_with_stale_etag_rules(tmp_path):
    h = make_harness(tmp_path, overrides={"egress": {"enabled": True, "hy2_host": "egress.example.test"}})
    try:
        client, csrf = _admin(h)
        _, token = _enroll_and_consume_proxy(h, client, csrf, "proxy-stale")
        now = h.now // 2 * 2
        _activate_egress_and_ingest(h, now)
        headers = {"X-Forwarded-For": XFF_PORTAL}

        fresh = h.portal.get(f"/usage/{token}", headers=headers)
        assert fresh.status_code == 200, fresh.text
        assert fresh.headers["cache-control"] == "private, no-cache"
        fresh_body = fresh.json()
        assert fresh_body["stale"] is False
        assert fresh_body["upload_bytes"] is None and fresh_body["download_bytes"] is None
        fresh_etag = fresh.headers["etag"]
        fresh_304 = h.portal.get(f"/usage/{token}", headers={**headers, "If-None-Match": fresh_etag})
        assert fresh_304.status_code == 304 and fresh_304.content == b""
        assert fresh_304.headers["etag"] == fresh_etag

        # Pending egress still serves an existing snapshot, forcing stale=true.
        with h.db.write() as conn:
            conn.execute(update(schema.egress_registration).values(phase="pending"))
        pending = h.portal.get(f"/usage/{token}", headers=headers)
        assert pending.status_code == 200, pending.text
        assert pending.headers["cache-control"] == "private, no-cache"
        pending_body = pending.json()
        assert pending_body["stale"] is True
        assert pending_body["upload_bytes"] is None and pending_body["download_bytes"] is None
        pending_etag = pending.headers["etag"]
        assert pending_etag != fresh_etag
        assert h.portal.get(f"/usage/{token}", headers=headers).headers["etag"] == pending_etag
        pending_304 = h.portal.get(f"/usage/{token}", headers={**headers, "If-None-Match": pending_etag})
        assert pending_304.status_code == 304 and pending_304.content == b""
        assert pending_304.headers["etag"] == pending_etag

        # Disabling egress while a snapshot exists also serves stale data.
        with h.db.write() as conn:
            conn.execute(update(schema.egress_registration).values(phase="active"))
        h.settings.egress.enabled = False
        disabled = h.portal.get(f"/usage/{token}", headers=headers)
        assert disabled.status_code == 200, disabled.text
        assert disabled.json()["stale"] is True
        assert disabled.headers["etag"] != fresh_etag
        h.settings.egress.enabled = True

        # Active/degraded snapshots keep the normal time-expiry rule.
        active = h.portal.get(f"/usage/{token}", headers=headers)
        assert active.status_code == 200 and active.json()["stale"] is False
        with h.db.write() as conn:
            conn.execute(update(schema.egress_registration).values(phase="degraded"))
        degraded = h.portal.get(f"/usage/{token}", headers=headers)
        assert degraded.status_code == 200 and degraded.json()["stale"] is False

        old_at = h.now - h.settings.egress.stale_after_s - 5
        with h.db.write() as conn:
            conn.execute(update(schema.traffic_latest).values(at=old_at))
        old = h.portal.get(f"/usage/{token}", headers=headers)
        assert old.status_code == 200
        assert old.json()["stale"] is True
        assert old.headers["etag"] != fresh_etag
        with h.db.write() as conn:
            conn.execute(update(schema.egress_registration).values(phase="active"))
        old_active = h.portal.get(f"/usage/{token}", headers=headers)
        assert old_active.status_code == 200
        assert old_active.json()["stale"] is True
    finally:
        h.runtime.close()


def test_usage_precedence_for_missing_snapshot_tokens_and_quarantine(tmp_path):
    h = make_harness(tmp_path, overrides={"egress": {"enabled": True, "hy2_host": "egress.example.test"}})
    try:
        client, csrf = _admin(h)
        _, token = _enroll_and_consume_proxy(h, client, csrf, "proxy-no-snapshot")
        headers = {"X-Forwarded-For": XFF_PORTAL}

        malformed = h.portal.get("/usage/short", headers=headers)
        assert malformed.status_code == 404
        assert malformed.json()["code"] == "not_found"
        assert malformed.json()["instance"] == "/usage/{redacted}"
        assert malformed.headers["cache-control"] == "no-store"
        assert "short" not in malformed.text

        unknown = h.portal.get(f"/usage/{'U' * 43}", headers=headers)
        assert unknown.status_code == 404
        assert unknown.json()["code"] == "not_found"
        assert unknown.headers["cache-control"] == "no-store"

        assert h.portal.get(f"/sub/{token}", headers=headers).status_code == 200
        missing = h.portal.get(f"/usage/{token}", headers=headers)
        assert missing.status_code == 503
        assert missing.headers["cache-control"] == "no-store"
        assert "etag" not in missing.headers
        missing_body = missing.json()
        assert missing_body["code"] == "traffic_unavailable"
        assert missing_body["instance"] == "/usage/{redacted}"
        assert token not in missing.text

        ops.enter_quarantine(h.db, backup_id="backup-usage-parity")
        for target in (token, "U" * 43):
            quarantined = h.portal.get(f"/usage/{target}", headers=headers)
            assert quarantined.status_code == 503
            assert quarantined.headers["cache-control"] == "no-store"
            assert "etag" not in quarantined.headers
            assert quarantined.json()["code"] == "restore_quarantined"
            assert target not in quarantined.text
    finally:
        h.runtime.close()
