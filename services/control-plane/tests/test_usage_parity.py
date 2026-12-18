"""M1 E8 /usage/* and /sub/* portal parity contract regressions."""

from __future__ import annotations

import hashlib
import json
import re

from fastapi.testclient import TestClient
from sqlalchemy import update
from support import PORTAL_ORIGIN, Harness, make_harness, mutation_headers

from app.app import create_app
from app.db import schema
from app.logging import configure_logging, reset_logging
from app.services import ops, traffic
from app.services.store import get_rev

XFF_ADMIN = "100.64.0.10"
XFF_PORTAL = "198.51.100.23"
STRONG_ETAG_RE = re.compile(r'^"[A-Za-z0-9_-]{43}"$')
FAST_PORTAL = {
    "egress": {"enabled": True, "hy2_host": "egress.example.test", "stale_after_s": 3600},
    "rate_limit": {"portal_per_ip": 1000, "portal_per_token": 1000},
}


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
    consumed = h.portal.get(
        f"/sub/{token}",
        headers={"X-Forwarded-For": XFF_PORTAL, "X-OwnMesh-Bootstrap": out["bootstrap_id"]},
    )
    assert consumed.status_code == 200, consumed.text
    return device, token


def _activate_egress_and_ingest(h: Harness) -> None:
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
    now = h.now // 2 * 2
    packet = {
        "at": now,
        "generation": "gen",
        "clock": float(now),
        "counters": {"socks": {XFF_ADMIN: {"rx": 10, "tx": 20}}},
        "cycle": {"start": now - 60, "end": now + 100, "quota_bytes": 0},
        "earlier": [],
    }
    assert traffic.ingest(h.runtime, packet, now=now) == now


def _header_text(response) -> str:
    return "\n".join(f"{key}:{value}" for key, value in response.headers.items())


def _normalized_error(body: dict) -> dict:
    return {key: value for key, value in body.items() if key not in {"request_id", "instance"}}


def _assert_portal_404_no_store(response, token: str, route: str) -> dict:
    assert response.status_code == 404, (route, response.status_code, response.text)
    assert response.status_code not in (401, 403, 410)
    assert response.headers["cache-control"] == "no-store"
    assert "etag" not in response.headers and "last-modified" not in response.headers
    assert "set-cookie" not in response.headers
    assert "www-authenticate" not in response.headers
    body = response.json()
    assert body["code"] == "not_found" and body["status"] == 404
    assert body["detail"] == "Not found"
    assert body["instance"] == f"/{route}/{{redacted}}"
    assert token not in response.text
    assert token not in _header_text(response)
    return body


def test_usage_and_sub_uniform_404_for_token_failure_states(tmp_path):
    h = make_harness(tmp_path, overrides=FAST_PORTAL)
    try:
        client, csrf = _admin(h)

        disabled_dev, disabled_token = _enroll_and_consume_proxy(h, client, csrf, "proxy-disabled")
        response = _action(h, client, csrf, disabled_dev["id"], "disable")
        assert response.status_code == 200, response.text

        revoked_dev, revoked_token = _enroll_and_consume_proxy(h, client, csrf, "proxy-revoked")
        response = _action(h, client, csrf, revoked_dev["id"], "revoke", confirmation=revoked_dev["name"])
        assert response.status_code == 200, response.text

        revoked_token_dev, revoked_token_only = _enroll_and_consume_proxy(
            h, client, csrf, "proxy-token-revoked"
        )
        with h.db.write() as conn:
            conn.execute(
                update(schema.subscription_tokens)
                .where(schema.subscription_tokens.c.device_id == revoked_token_dev["id"])
                .values(revoked_at=h.now)
            )

        expired_dev, expired_token = _enroll_and_consume_proxy(h, client, csrf, "proxy-expired")
        assert expired_dev["id"]
        with h.db.write() as conn:
            conn.execute(
                update(schema.subscription_tokens)
                .where(schema.subscription_tokens.c.device_id == expired_dev["id"])
                .values(expires_at=h.now - 60)
            )

        rotated_dev, rotated_old_token = _enroll_and_consume_proxy(h, client, csrf, "proxy-rotated")
        rotated = _action(h, client, csrf, rotated_dev["id"], "rotate-token")
        assert rotated.status_code == 200, rotated.text
        assert rotated.json()["bundle"]["token"] != rotated_old_token

        pending = _create_proxy(h, client, csrf, "proxy-unactivated")
        orphan_token = "O" * 43
        with h.db.write() as conn:
            conn.execute(
                schema.subscription_tokens.insert().values(
                    id="tok_parity_orphan",
                    device_id=pending["id"],
                    token_hash=hashlib.sha256(orphan_token.encode("ascii")).digest(),
                    label=None,
                    created_at=h.now,
                    last_used_at=None,
                    activated_at=None,
                    revoked_at=None,
                    expires_at=None,
                )
            )

        states = [
            ("unknown", "U" * 43),
            ("revoked_device", revoked_token),
            ("revoked_token", revoked_token_only),
            ("disabled", disabled_token),
            ("expired", expired_token),
            ("rotated_old", rotated_old_token),
            ("unactivated_no_bundle", orphan_token),
        ]
        baseline = None
        headers = {"X-Forwarded-For": XFF_PORTAL}
        for state, token in states:
            for route in ("sub", "usage"):
                path = f"/{route}/{token}"
                response = h.portal.get(path, headers=headers)
                body = _assert_portal_404_no_store(response, token, route)
                normalized = _normalized_error(body)
                if baseline is None:
                    baseline = normalized
                else:
                    assert normalized == baseline, (state, route)

                with_query = h.portal.get(path, params={"token": token}, headers=headers)
                assert _assert_portal_404_no_store(with_query, token, route)

                conditional = h.portal.get(path, headers={**headers, "If-None-Match": '"stale-etag"'})
                assert _assert_portal_404_no_store(conditional, token, route)

                head = h.portal.head(path, headers=headers)
                assert head.status_code == 404 and head.content == b""
                assert head.headers["cache-control"] == "no-store"
                assert "etag" not in head.headers and "last-modified" not in head.headers
                assert token not in _header_text(head)

        # Malformed tokens are still uniform 404 on both portals, never a secondary code.
        for bad in ("short", "A" * 42, "A" * 44):
            for route in ("sub", "usage"):
                response = h.portal.get(f"/{route}/{bad}", headers=headers)
                assert response.status_code == 404, (bad, route)
                assert response.headers["cache-control"] == "no-store"
                assert bad not in response.text
                assert response.json()["instance"] == f"/{route}/{{redacted}}"

        # An unactivated token with an open issued bundle is uniform 404 on /usage while
        # /sub keeps its documented bootstrap_required 403 (never used for state 404s).
        open_dev = _create_proxy(h, client, csrf, "proxy-open-bundle")
        enrolled = _action(h, client, csrf, open_dev["id"], "enroll")
        assert enrolled.status_code == 200, enrolled.text
        open_out = enrolled.json()
        open_token = open_out["bundle"]["token"]
        open_bid = open_out["bootstrap_id"]
        usage_open = h.portal.get(f"/usage/{open_token}", headers=headers)
        assert _assert_portal_404_no_store(usage_open, open_token, "usage")
        sub_open = h.portal.get(f"/sub/{open_token}", headers=headers)
        assert sub_open.status_code == 403
        assert sub_open.json()["code"] == "bootstrap_required"
        assert sub_open.headers["cache-control"] == "no-store"
        assert open_token not in sub_open.text and open_token not in _header_text(sub_open)
        assert open_bid not in sub_open.text
        assert h.portal.get(
            f"/sub/{open_token}", headers={**headers, "X-OwnMesh-Bootstrap": "0" * 32}
        ).json()["code"] == "bootstrap_invalid"
    finally:
        h.runtime.close()


def test_usage_cache_headers_etag_304_head_and_secret_bearing_no_store(tmp_path):
    h = make_harness(tmp_path, overrides=FAST_PORTAL)
    try:
        client, csrf = _admin(h)
        device, token = _enroll_and_consume_proxy(h, client, csrf, "proxy-cache")
        _activate_egress_and_ingest(h)
        headers = {"X-Forwarded-For": XFF_PORTAL}

        sub = h.portal.get(f"/sub/{token}", headers=headers)
        assert sub.status_code == 200, sub.text
        usage = h.portal.get(f"/usage/{token}", headers=headers)
        assert usage.status_code == 200, usage.text
        for response in (sub, usage):
            assert response.headers["cache-control"] == "private, no-cache"
            assert response.headers["referrer-policy"] == "no-referrer"
            assert "set-cookie" not in response.headers
            assert STRONG_ETAG_RE.fullmatch(response.headers["etag"])
            assert token not in response.text
            assert token not in _header_text(response)
        sub_etag = sub.headers["etag"]
        usage_etag = usage.headers["etag"]
        assert usage_etag != sub_etag
        data = usage.json()
        assert {"device", "range", "upload_bytes", "download_bytes", "source", "at", "stale"} <= set(data)
        assert data["device"] == "proxy-cache"
        assert data["range"] == "5m" and data["source"] == "all" and data["stale"] is False

        # Conditional GET/HEAD and validator matching parity on the cacheable private response.
        for validator in (
            usage_etag,
            f"W/{usage_etag}",
            f'"not-current", {usage_etag}',
            "*",
        ):
            not_modified = h.portal.get(
                f"/usage/{token}", headers={**headers, "If-None-Match": validator}
            )
            assert not_modified.status_code == 304, validator
            assert not_modified.content == b""
            assert not_modified.headers["etag"] == usage_etag
            assert not_modified.headers["cache-control"] == "private, no-cache"
            assert not_modified.headers["referrer-policy"] == "no-referrer"
            assert token not in _header_text(not_modified)

        stale_validator = h.portal.get(
            f"/usage/{token}", headers={**headers, "If-None-Match": '"different-etag"'}
        )
        assert stale_validator.status_code == 200
        assert stale_validator.content == usage.content
        assert stale_validator.headers["etag"] == usage_etag
        assert stale_validator.headers["cache-control"] == "private, no-cache"

        usage_head = h.portal.head(f"/usage/{token}", headers=headers)
        assert usage_head.status_code == 200 and usage_head.content == b""
        assert usage_head.headers["etag"] == usage_etag
        assert usage_head.headers["cache-control"] == "private, no-cache"
        assert usage_head.headers["referrer-policy"] == "no-referrer"
        assert int(usage_head.headers["content-length"]) == len(usage.content)
        assert token not in _header_text(usage_head)

        head_304 = h.portal.head(
            f"/usage/{token}", headers={**headers, "If-None-Match": usage_etag}
        )
        assert head_304.status_code == 304 and head_304.content == b""
        assert head_304.headers["etag"] == usage_etag
        assert head_304.headers["cache-control"] == "private, no-cache"

        sub_304 = h.portal.get(
            f"/sub/{token}", headers={**headers, "If-None-Match": sub_etag}
        )
        assert sub_304.status_code == 304 and sub_304.content == b""
        assert sub_304.headers["etag"] == sub_etag
        assert sub_304.headers["cache-control"] == "private, no-cache"
        sub_head = h.portal.head(f"/sub/{token}", headers=headers)
        assert sub_head.status_code == 200 and sub_head.content == b""
        assert sub_head.headers["etag"] == sub_etag
        assert sub_head.headers["cache-control"] == "private, no-cache"

        # Snapshot age/stale transition changes the validator and invalidates old 304s.
        old_at = h.now - h.settings.egress.stale_after_s - 5
        with h.db.write() as conn:
            conn.execute(update(schema.traffic_latest).values(at=old_at))
        stale = h.portal.get(f"/usage/{token}", headers=headers)
        assert stale.status_code == 200, stale.text
        assert stale.json()["stale"] is True
        stale_etag = stale.headers["etag"]
        assert stale_etag != usage_etag
        assert stale.headers["cache-control"] == "private, no-cache"
        old_validator = h.portal.get(
            f"/usage/{token}", headers={**headers, "If-None-Match": usage_etag}
        )
        assert old_validator.status_code == 200
        assert old_validator.headers["etag"] == stale_etag
        new_304 = h.portal.get(
            f"/usage/{token}", headers={**headers, "If-None-Match": stale_etag}
        )
        assert new_304.status_code == 304 and new_304.content == b""
        assert new_304.headers["etag"] == stale_etag

        # Secret-bearing bootstrap bundle lookup and token-rotation responses are no-store.
        other = _create_proxy(h, client, csrf, "proxy-bundle-no-store")
        enrolled = _action(h, client, csrf, other["id"], "enroll")
        assert enrolled.status_code == 200, enrolled.text
        out = enrolled.json()
        bundle_token = out["bundle"]["token"]
        bundle_id = out["bootstrap_id"]
        bundle_response = h.portal.get(
            f"/api/v1/bootstrap/{bundle_id}", headers=headers
        )
        assert bundle_response.status_code == 200
        assert bundle_response.headers["cache-control"] == "no-store"
        assert bundle_response.headers["pragma"] == "no-cache"
        assert "etag" not in bundle_response.headers and "last-modified" not in bundle_response.headers
        assert "set-cookie" not in bundle_response.headers
        assert bundle_token not in _header_text(bundle_response)
        assert bundle_token in bundle_response.text

        consumed = h.portal.get(
            f"/sub/{bundle_token}",
            headers={**headers, "X-OwnMesh-Bootstrap": bundle_id},
        )
        assert consumed.status_code == 200
        assert consumed.headers["cache-control"] == "private, no-cache"
        assert STRONG_ETAG_RE.fullmatch(consumed.headers["etag"])
        assert bundle_token not in consumed.text
        assert bundle_token not in _header_text(consumed)

        rotated = _action(h, client, csrf, device["id"], "rotate-token")
        assert rotated.status_code == 200, rotated.text
        assert rotated.headers["cache-control"] == "no-store"
        assert "etag" not in rotated.headers and "last-modified" not in rotated.headers
        assert "set-cookie" not in rotated.headers
        new_token = rotated.json()["bundle"]["token"]
        assert new_token != token
        assert new_token not in _header_text(rotated)
    finally:
        h.runtime.close()


def test_usage_token_rotation_immediately_invalidates_old_token(tmp_path):
    h = make_harness(tmp_path, overrides=FAST_PORTAL)
    try:
        client, csrf = _admin(h)
        device, old_token = _enroll_and_consume_proxy(h, client, csrf, "proxy-rotate")
        _activate_egress_and_ingest(h)
        headers = {"X-Forwarded-For": XFF_PORTAL}
        old_usage = h.portal.get(f"/usage/{old_token}", headers=headers)
        assert old_usage.status_code == 200, old_usage.text
        old_etag = old_usage.headers["etag"]
        with h.db.read() as conn:
            rev_before = get_rev(conn, "subscription_rev")

        rotated = _action(h, client, csrf, device["id"], "rotate-token")
        assert rotated.status_code == 200, rotated.text
        rotated_body = rotated.json()
        assert rotated_body["bundle"]["purpose"] == "reauth"
        new_token = rotated_body["bundle"]["token"]
        new_bid = rotated_body["bootstrap_id"]
        assert new_token != old_token
        assert rotated.headers["cache-control"] == "no-store"
        assert "etag" not in rotated.headers and "last-modified" not in rotated.headers
        with h.db.read() as conn:
            assert get_rev(conn, "subscription_rev") > rev_before

        for route in ("sub", "usage"):
            for extra in (
                {"If-None-Match": old_etag},
                {"X-OwnMesh-Bootstrap": new_bid},
            ):
                response = h.portal.get(
                    f"/{route}/{old_token}", headers={**headers, **extra}
                )
                _assert_portal_404_no_store(response, old_token, route)
            head = h.portal.head(f"/{route}/{old_token}", headers=headers)
            assert head.status_code == 404 and head.content == b""
            assert head.headers["cache-control"] == "no-store"
            assert old_token not in _header_text(head)

        # The replacement token is unactivated -> uniform 404 on /usage; /sub keeps its
        # documented bootstrap_required 403 until the reauth bundle is consumed.
        usage_new = h.portal.get(f"/usage/{new_token}", headers=headers)
        assert _assert_portal_404_no_store(usage_new, new_token, "usage")
        sub_new = h.portal.get(f"/sub/{new_token}", headers=headers)
        assert sub_new.status_code == 403
        assert sub_new.json()["code"] == "bootstrap_required"
        assert sub_new.headers["cache-control"] == "no-store"
        assert new_token not in sub_new.text
        wrong = h.portal.get(
            f"/sub/{new_token}", headers={**headers, "X-OwnMesh-Bootstrap": "0" * 32}
        )
        assert wrong.status_code == 403 and wrong.json()["code"] == "bootstrap_invalid"
        assert wrong.headers["cache-control"] == "no-store"
        assert new_token not in wrong.text

        consumed = h.portal.get(
            f"/sub/{new_token}", headers={**headers, "X-OwnMesh-Bootstrap": new_bid}
        )
        assert consumed.status_code == 200, consumed.text
        assert consumed.headers["cache-control"] == "private, no-cache"
        assert STRONG_ETAG_RE.fullmatch(consumed.headers["etag"])
        assert new_token not in consumed.text and new_token not in _header_text(consumed)

        new_usage = h.portal.get(f"/usage/{new_token}", headers=headers)
        assert new_usage.status_code == 200, new_usage.text
        assert new_usage.headers["cache-control"] == "private, no-cache"
        new_etag = new_usage.headers["etag"]
        assert STRONG_ETAG_RE.fullmatch(new_etag)
        assert new_token not in new_usage.text and new_token not in _header_text(new_usage)
        new_304 = h.portal.get(
            f"/usage/{new_token}", headers={**headers, "If-None-Match": new_etag}
        )
        assert new_304.status_code == 304 and new_304.content == b""
        assert new_304.headers["etag"] == new_etag
        assert new_304.headers["cache-control"] == "private, no-cache"
        still_old = h.portal.get(
            f"/usage/{old_token}", headers={**headers, "If-None-Match": old_etag}
        )
        assert _assert_portal_404_no_store(still_old, old_token, "usage")
        with h.db.read() as conn:
            rows = {
                row.token_hash: row._mapping
                for row in conn.execute(schema.subscription_tokens.select()).all()
            }
        old_hash = hashlib.sha256(old_token.encode("ascii")).digest()
        new_hash = hashlib.sha256(new_token.encode("ascii")).digest()
        assert rows[old_hash]["revoked_at"] is not None
        assert rows[new_hash]["activated_at"] is not None
    finally:
        h.runtime.close()


def test_usage_structured_logs_never_emit_tokens_queries_or_headers(tmp_path, capsys, monkeypatch):
    h = make_harness(
        tmp_path,
        overrides={
            **FAST_PORTAL,
            "logging": {"format": "json", "access_log": True},
        },
    )
    configure_logging(h.settings.logging)
    try:
        client, csrf = _admin(h)
        device, token = _enroll_and_consume_proxy(h, client, csrf, "proxy-logs")
        _activate_egress_and_ingest(h)
        headers = {"X-Forwarded-For": XFF_PORTAL}
        query_canary = "CANARY-QUERY-usage-9f2c"
        auth_canary = "CANARY-AUTH-usage-7b1e"
        unknown_token = "K" * 43
        capsys.readouterr()

        first = h.portal.get(
            f"/usage/{token}?token={token}&q={query_canary}",
            headers={**headers, "Authorization": f"Bearer {auth_canary}"},
        )
        assert first.status_code == 200
        etag = first.headers["etag"]
        assert h.portal.get(
            f"/usage/{token}",
            headers={**headers, "If-None-Match": etag, "Authorization": f"Bearer {auth_canary}"},
        ).status_code == 304
        assert h.portal.head(
            f"/usage/{token}?q={query_canary}",
            headers={**headers, "Authorization": f"Bearer {auth_canary}"},
        ).status_code == 200
        assert h.portal.get(
            f"/usage/{unknown_token}?token={unknown_token}",
            headers={**headers, "Authorization": f"Bearer {auth_canary}"},
        ).status_code == 404
        assert h.portal.post(
            f"/usage/{token}?q={query_canary}",
            headers={**headers, "Authorization": f"Bearer {auth_canary}"},
        ).status_code == 405

        captured = capsys.readouterr()
        raw = captured.out + captured.err
        for value in (token, unknown_token, query_canary, auth_canary):
            assert value not in raw
        entries = [json.loads(line) for line in captured.out.splitlines() if line.strip()]
        access = [entry for entry in entries if entry.get("event") == "http_access"]
        assert [entry["status"] for entry in access] == [200, 304, 200, 404, 405]
        for entry in access:
            assert "token" not in entry
            assert entry["route"] in ("/usage/{token}", "unmatched")
            if entry["status"] != 405:
                assert entry["route"] == "/usage/{token}"
                assert entry["path"] == "/usage/{token}"
        assert access[3]["error_code"] == "not_found"
        assert access[0]["error_code"] is None and access[1]["error_code"] is None

        # Rotation response contains a fresh token, but neither old nor new tokens reach logs.
        capsys.readouterr()
        rotated = _action(h, client, csrf, device["id"], "rotate-token")
        assert rotated.status_code == 200, rotated.text
        new_token = rotated.json()["bundle"]["token"]
        new_bid = rotated.json()["bootstrap_id"]
        assert h.portal.get(f"/usage/{token}", headers=headers).status_code == 404
        assert h.portal.get(f"/sub/{token}", headers=headers).status_code == 404
        assert h.portal.get(f"/usage/{new_token}", headers=headers).status_code == 404
        captured = capsys.readouterr()
        raw = captured.out + captured.err
        for value in (token, new_token):
            assert value not in raw
        entries = [json.loads(line) for line in captured.out.splitlines() if line.strip()]
        assert all("token" not in entry for entry in entries)
        assert any(
            entry.get("event") == "http_access" and entry.get("route") == "/usage/{token}"
            for entry in entries
        )

        consumed = h.portal.get(
            f"/sub/{new_token}", headers={**headers, "X-OwnMesh-Bootstrap": new_bid}
        )
        assert consumed.status_code == 200, consumed.text
        capsys.readouterr()

        # Unhandled usage errors log only redacted structured events, never exception text/token.
        import app.app as app_module

        exception_canary = "canary-exception-text-" + query_canary

        def explode(_value):
            raise RuntimeError(exception_canary + " " + new_token)

        monkeypatch.setattr(app_module, "iso", explode)
        error_client = TestClient(
            create_app(h.runtime, "uds"),
            base_url=PORTAL_ORIGIN,
            raise_server_exceptions=False,
        )
        failure = error_client.get(
            f"/usage/{new_token}?token={new_token}&q={query_canary}",
            headers={**headers, "Authorization": f"Bearer {auth_canary}"},
        )
        assert failure.status_code == 500
        assert failure.headers["cache-control"] == "no-store"
        body = failure.json()
        assert body["code"] == "internal_error"
        assert body["instance"] == "/usage/{redacted}"
        for value in (new_token, query_canary, auth_canary, exception_canary):
            assert value not in failure.text

        captured = capsys.readouterr()
        raw = captured.out + captured.err
        for value in (
            token,
            new_token,
            unknown_token,
            query_canary,
            auth_canary,
            exception_canary,
            "Traceback",
            "RuntimeError",
        ):
            assert value not in raw
        entries = [json.loads(line) for line in captured.out.splitlines() if line.strip()]
        assert all("token" not in entry for entry in entries)
        access = [entry for entry in entries if entry.get("event") == "http_access"]
        assert len(access) == 1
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


def test_usage_error_cache_semantics_no_snapshot_quarantine_and_rate_limit(tmp_path):
    h = make_harness(tmp_path, overrides=FAST_PORTAL)
    try:
        client, csrf = _admin(h)
        _, token = _enroll_and_consume_proxy(h, client, csrf, "proxy-no-snapshot")
        headers = {"X-Forwarded-For": XFF_PORTAL}

        missing = h.portal.get(f"/usage/{token}", headers=headers)
        assert missing.status_code == 503
        assert missing.headers["cache-control"] == "no-store"
        assert "etag" not in missing.headers and "last-modified" not in missing.headers
        assert token not in missing.text and token not in _header_text(missing)
        missing_body = missing.json()
        assert missing_body["code"] == "traffic_unavailable"
        assert missing_body["instance"] == "/usage/{redacted}"
        missing_head = h.portal.head(f"/usage/{token}", headers=headers)
        assert missing_head.status_code == 503 and missing_head.content == b""
        assert missing_head.headers["cache-control"] == "no-store"
        assert "etag" not in missing_head.headers
        missing_conditional = h.portal.get(
            f"/usage/{token}", headers={**headers, "If-None-Match": '"anything"'}
        )
        assert missing_conditional.status_code == 503
        assert missing_conditional.headers["cache-control"] == "no-store"
        assert "etag" not in missing_conditional.headers

        ops.enter_quarantine(h.db, backup_id="backup-usage-parity")
        for target in (token, "Z" * 43):
            for route in ("sub", "usage"):
                quarantined = h.portal.get(f"/{route}/{target}", headers=headers)
                assert quarantined.status_code == 503
                assert quarantined.headers["cache-control"] == "no-store"
                assert "etag" not in quarantined.headers and "last-modified" not in quarantined.headers
                assert target not in quarantined.text and target not in _header_text(quarantined)
                body = quarantined.json()
                assert body["code"] == "restore_quarantined"
                assert body["instance"] == f"/{route}/{{redacted}}"
                head = h.portal.head(f"/{route}/{target}", headers=headers)
                assert head.status_code == 503 and head.content == b""
                assert head.headers["cache-control"] == "no-store"
                assert "etag" not in head.headers
                assert target not in _header_text(head)
    finally:
        h.runtime.close()

    limited = make_harness(
        tmp_path / "rate-limit",
        overrides={
            **FAST_PORTAL,
            "rate_limit": {"portal_per_ip": 2, "portal_per_token": 10},
        },
    )
    try:
        headers = {"X-Forwarded-For": XFF_PORTAL}
        token = "R" * 43
        for _ in range(2):
            assert limited.portal.get(f"/usage/{token}", headers=headers).status_code == 404
        rate_limited = limited.portal.get(f"/usage/{token}", headers=headers)
        assert rate_limited.status_code == 429
        assert rate_limited.headers["cache-control"] == "no-store"
        assert "etag" not in rate_limited.headers and "last-modified" not in rate_limited.headers
        assert int(rate_limited.headers["retry-after"]) > 0
        assert token not in rate_limited.text and token not in _header_text(rate_limited)
        body = rate_limited.json()
        assert body["code"] == "rate_limited" and body["status"] == 429
        assert body["instance"] == "/usage/{redacted}"
        assert body["retry_after_s"] > 0
        limited_head = limited.portal.head(f"/usage/{token}", headers=headers)
        assert limited_head.status_code == 429 and limited_head.content == b""
        assert limited_head.headers["cache-control"] == "no-store"
        assert "etag" not in limited_head.headers
        assert token not in _header_text(limited_head)
    finally:
        limited.runtime.close()
