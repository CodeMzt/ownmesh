"""Structured application and safe access log canaries over the real ASGI app."""

from __future__ import annotations

import asyncio
import json
import logging as stdlib_logging
import re
from contextlib import suppress

from fastapi.testclient import TestClient
from sqlalchemy import update
from support import make_harness

from app import cli
from app.app import create_app
from app.db import schema
from app.logging import configure_logging, reset_logging
from app.services import auth, bundles

CORE_KEYS = {
    "ts", "level", "logger", "service", "event", "msg", "request_id",
    "route", "path", "method", "status", "duration_ms", "outcome", "error_code",
}
REQUEST_ID_RE = re.compile(r"^[0-9a-f]{32}$")
CANARIES = {
    "QUERY": "CANARY-QUERY-7f3a",
    "TOKEN": "CANARY-TOKEN-91bd",
    "AUTH": "CANARY-AUTHORIZATION-42ac",
    "COOKIE": "CANARY-COOKIE-5d0e",
    "BOOTSTRAP": "CANARY-BOOTSTRAP-8e2f",
    "CSRF": "CANARY-CSRF-3c9b",
    "UA": "CANARY-USER-AGENT-6a1d",
    "BODY": "CANARY-PASSWORD-BODY-2b7e",
    "EXC": "boom-short",
    "SHORT": "pw123",
    "IP": "198.51.100.77",
    "IPV6": "2001:db8::dead:beef",
    "PATH": "CANARY-PATH-9f6c",
}


def _request_headers(**extra: str) -> dict[str, str]:
    headers = {
        "Authorization": "Bearer " + CANARIES["AUTH"],
        "Cookie": f"{auth.SESSION_COOKIE}={CANARIES['COOKIE']}",
        "X-OwnMesh-Bootstrap": CANARIES["BOOTSTRAP"],
        "X-CSRF-Token": CANARIES["CSRF"],
        "User-Agent": CANARIES["UA"],
        "X-Forwarded-For": CANARIES["IP"],
        "X-Request-ID": "f" * 32,
    }
    headers.update(extra)
    return headers


def _json_lines(capsys) -> tuple[list[dict], str, str]:
    captured = capsys.readouterr()
    entries = []
    for line in captured.out.splitlines():
        if line.strip():
            entries.append(json.loads(line))
    return entries, captured.out, captured.err


def _access(entries: list[dict]) -> list[dict]:
    return [entry for entry in entries if entry.get("event") == "http_access"]


def _assert_no_canaries(text: str) -> None:
    for value in CANARIES.values():
        assert value not in text
    assert "Traceback" not in text
    assert "RuntimeError" not in text


def _assert_structured(entry: dict) -> None:
    assert CORE_KEYS <= set(entry)
    assert isinstance(entry["ts"], str) and entry["ts"].endswith("Z")
    assert entry["level"] in {"debug", "info", "warning", "error"}
    assert entry["logger"]
    assert entry["service"] == "control-plane"
    assert isinstance(entry["msg"], str) and entry["msg"]
    if entry["request_id"] is not None:
        assert REQUEST_ID_RE.fullmatch(entry["request_id"])
    for forbidden in ("cookie", "headers", "body", "query", "url", "password", "token", "device_id", "signature"):
        assert forbidden not in entry


def test_success_access_log_is_safe_and_uses_server_request_id(tmp_path, capsys):
    h = make_harness(tmp_path, overrides={"logging": {"format": "json", "access_log": True}})
    configure_logging(h.settings.logging)
    try:
        client = TestClient(create_app(h.runtime, "uds"), base_url="https://mesh.example.test")
        response = client.get(
            f"/api/v1/well-known/mesh?token={CANARIES['QUERY']}&x={CANARIES['TOKEN']}"
            f"&ip={CANARIES['IPV6']}&s={CANARIES['SHORT']}",
            headers=_request_headers(**{"X-Forwarded-For": CANARIES["IPV6"]}),
        )
        assert response.status_code == 200
        entries, out, err = _json_lines(capsys)
        _assert_no_canaries(out + err)
        access = _access(entries)
        assert len(access) == 1
        entry = access[0]
        _assert_structured(entry)
        assert entry["logger"] == "ownmesh.control.access"
        assert entry["msg"] == "http request"
        assert entry["route"] == "/api/v1/well-known/mesh"
        assert entry["path"] == "/api/v1/well-known/mesh"
        assert entry["method"] == "GET"
        assert entry["status"] == 200
        assert entry["level"] == "info"
        assert entry["outcome"] == "ok"
        assert entry["error_code"] is None
        assert isinstance(entry["duration_ms"], (int, float)) and entry["duration_ms"] >= 0
        assert entry["request_id"] != "f" * 32
        assert response.headers["x-request-id"] == entry["request_id"]
    finally:
        reset_logging()
        h.runtime.close()


def test_404_and_unmatched_paths_never_log_raw_paths_or_queries(tmp_path, capsys):
    h = make_harness(tmp_path, overrides={"logging": {"format": "json", "access_log": True}})
    configure_logging(h.settings.logging)
    try:
        client = TestClient(create_app(h.runtime, "uds"), base_url="https://mesh.example.test")
        token = "A" * 43
        response = client.get(
            f"/sub/{token}?q={CANARIES['QUERY']}",
            headers=_request_headers(),
        )
        assert response.status_code == 404
        entries, out, err = _json_lines(capsys)
        _assert_no_canaries(out + err)
        assert token not in out + err
        access = _access(entries)
        assert len(access) == 1
        _assert_structured(access[0])
        assert access[0]["route"] == "/sub/{token}"
        assert access[0]["path"] == "/sub/{token}"
        assert access[0]["status"] == 404
        assert access[0]["error_code"] == "not_found"
        assert access[0]["outcome"] == "error"
        assert access[0]["level"] == "info"

        response = client.get("/" + CANARIES["PATH"] + "/" + CANARIES["TOKEN"])
        assert response.status_code == 404
        entries, out, err = _json_lines(capsys)
        _assert_no_canaries(out + err)
        access = _access(entries)
        assert len(access) == 1
        _assert_structured(access[0])
        assert access[0]["route"] == "unmatched"
        assert access[0]["path"] == "unmatched"
        assert access[0]["status"] == 404
        assert access[0]["error_code"] == "not_found"
    finally:
        reset_logging()
        h.runtime.close()


def test_auth_failure_log_does_not_include_cookie_body_headers_or_ip(tmp_path, capsys):
    h = make_harness(tmp_path, overrides={"logging": {"format": "json", "access_log": True}})
    h.seed_active_admin_source(ipv4=CANARIES["IP"])
    configure_logging(h.settings.logging)
    try:
        client = TestClient(create_app(h.runtime, "uds"), base_url="https://admin.example.test")
        response = client.post(
            "/api/v1/session",
            json={"password": CANARIES["BODY"], "code": CANARIES["SHORT"]},
            headers=_request_headers(**{"Content-Type": "application/json", "Origin": "https://admin.example.test"}),
        )
        assert response.status_code == 401
        assert response.json()["code"] == "invalid_credentials"
        entries, out, err = _json_lines(capsys)
        _assert_no_canaries(out + err)
        access = _access(entries)
        assert len(access) == 1
        _assert_structured(access[0])
        assert access[0]["route"] == "/api/v1/session"
        assert access[0]["path"] == "/api/v1/session"
        assert access[0]["method"] == "POST"
        assert access[0]["status"] == 401
        assert access[0]["error_code"] == "invalid_credentials"
        assert access[0]["outcome"] == "error"

        client = TestClient(create_app(h.runtime, "uds"), base_url="https://admin.example.test")
        response = client.get(f"/api/v1/devices?x={CANARIES['QUERY']}", headers=_request_headers())
        assert response.status_code == 401
        assert response.json()["code"] == "session_invalid"
        entries, out, err = _json_lines(capsys)
        _assert_no_canaries(out + err)
        access = _access(entries)
        assert len(access) == 1
        _assert_structured(access[0])
        assert access[0]["route"] == "/api/v1/devices"
        assert access[0]["status"] == 401
        assert access[0]["error_code"] == "session_invalid"
    finally:
        reset_logging()
        h.runtime.close()


def test_unhandled_exception_logs_safe_access_and_application_events(tmp_path, capsys, monkeypatch):
    h = make_harness(tmp_path, overrides={"logging": {"format": "json", "access_log": True}})
    configure_logging(h.settings.logging)
    try:
        def explode(*args, **kwargs):
            raise RuntimeError(CANARIES["EXC"])

        monkeypatch.setattr(bundles, "handle_subscription", explode)
        client = TestClient(
            create_app(h.runtime, "uds"),
            base_url="https://mesh.example.test",
            raise_server_exceptions=False,
        )
        response = client.get(
            f"/sub/{CANARIES['TOKEN']}?q={CANARIES['QUERY']}",
            headers=_request_headers(),
        )
        assert response.status_code == 500
        assert response.json()["code"] == "internal_error"
        entries, out, err = _json_lines(capsys)
        _assert_no_canaries(out + err)
        assert len(entries) == 2
        access = _access(entries)
        assert len(access) == 1
        _assert_structured(access[0])
        assert access[0]["route"] == "/sub/{token}"
        assert access[0]["path"] == "/sub/{token}"
        assert access[0]["status"] == 500
        assert access[0]["error_code"] == "internal_error"
        assert access[0]["outcome"] == "error"
        assert access[0]["level"] == "info"
        application = [entry for entry in entries if entry.get("event") == "unhandled_error"]
        assert len(application) == 1
        _assert_structured(application[0])
        assert application[0]["msg"] == "unhandled control-plane error"
        assert application[0]["error_code"] == "internal_error"
        assert application[0]["level"] == "error"
        assert application[0]["route"] == "/sub/{token}"
    finally:
        reset_logging()
        h.runtime.close()


def test_sse_stream_logs_before_stream_closes_without_changing_behavior(tmp_path, capsys):
    h = make_harness(tmp_path, overrides={"logging": {"format": "json", "access_log": True}})
    h.login_admin_and_get_csrf()
    with h.db.write() as conn:
        conn.execute(update(schema.egress_registration).values(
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
        ))
    configure_logging(h.settings.logging)
    try:
        token = h.admin.cookies.get(auth.SESSION_COOKIE)
        assert token
        app = create_app(h.runtime, "uds")
        scope = {
            "type": "http",
            "asgi": {"version": "3.0", "spec_version": "2.4"},
            "http_version": "1.1",
            "method": "GET",
            "scheme": "https",
            "server": ("admin.example.test", 443),
            "client": ("127.0.0.1", 0),
            "path": "/api/v1/traffic/stream",
            "query_string": b"",
            "headers": [
                (b"x-forwarded-for", b"100.64.0.10"),
                (b"host", b"admin.example.test"),
                (b"cookie", f"{auth.SESSION_COOKIE}={token}".encode()),
                (b"x-request-id", b"f" * 32),
            ],
        }
        messages = asyncio.Queue()

        async def receive():
            await asyncio.Future()

        async def check():
            task = asyncio.create_task(app(scope, receive, messages.put))
            try:
                start = await asyncio.wait_for(messages.get(), 3)
                assert start["type"] == "http.response.start"
                assert start["status"] == 200
                chunk = await asyncio.wait_for(messages.get(), 3)
                assert chunk["body"] == b"retry: 3000\n\n"
            finally:
                task.cancel()
                with suppress(asyncio.CancelledError):
                    await task

        asyncio.run(check())
        entries, out, err = _json_lines(capsys)
        _assert_no_canaries(out + err)
        assert token not in out + err
        assert "100.64.0.10" not in out + err
        access = _access(entries)
        assert len(access) == 1
        _assert_structured(access[0])
        assert access[0]["route"] == "/api/v1/traffic/stream"
        assert access[0]["path"] == "/api/v1/traffic/stream"
        assert access[0]["method"] == "GET"
        assert access[0]["status"] == 200
        assert access[0]["outcome"] == "ok"
        assert access[0]["request_id"] != "f" * 32
        assert not h.runtime.hub.streams
    finally:
        reset_logging()
        h.runtime.close()


def test_third_party_logs_are_safely_delivered_and_restored(tmp_path, capsys):
    root = stdlib_logging.getLogger()
    root_before = (list(root.handlers), root.level, root.propagate)
    logger_names = ("httpx", "uvicorn.error", "httpcore.connection", "uvicorn.access")
    snapshots = {
        name: (
            list(stdlib_logging.getLogger(name).handlers),
            stdlib_logging.getLogger(name).level,
            stdlib_logging.getLogger(name).propagate,
            stdlib_logging.getLogger(name).disabled,
        )
        for name in logger_names
    }

    h = make_harness(
        tmp_path,
        overrides={"logging": {"format": "json", "access_log": False, "level": "info"}},
    )
    configure_logging(h.settings.logging)
    try:
        assert (list(root.handlers), root.level, root.propagate) == root_before
        stdlib_logging.getLogger("uvicorn.error").error(
            "startup failed %s %s %s", CANARIES["SHORT"], CANARIES["IPV6"], CANARIES["IP"],
        )
        try:
            raise RuntimeError(CANARIES["EXC"])
        except RuntimeError:
            stdlib_logging.getLogger("starlette.middleware.errors").exception(
                "unexpected error %s", CANARIES["SHORT"]
            )
        stdlib_logging.getLogger("httpcore.connection").warning(
            "connect http://10.0.0.1:8000/sub/%s?q=%s", CANARIES["TOKEN"], CANARIES["QUERY"]
        )
        stdlib_logging.getLogger("uvicorn.access").error(
            "GET /sub/%s?q=%s", CANARIES["TOKEN"], CANARIES["QUERY"]
        )
        stdlib_logging.getLogger("app.services.traffic").error("Traffic batch rolled back")
        client = TestClient(create_app(h.runtime, "ops"), base_url="http://ops.invalid")
        assert client.get("/healthz").status_code == 200
        entries, out, err = _json_lines(capsys)
        _assert_no_canaries(out + err)
        assert _access(entries) == []
        third_party = {
            entry["logger"]: entry
            for entry in entries
            if entry["event"] == "third_party_log"
        }
        assert set(third_party) == {
            "uvicorn.error", "starlette.middleware.errors", "httpcore.connection",
        }
        for entry in third_party.values():
            _assert_structured(entry)
            assert entry["msg"] == "third-party log message withheld"
            assert entry["route"] == "unmatched"
            assert entry["path"] == "unmatched"
            assert entry["request_id"] is None
        assert third_party["uvicorn.error"]["level"] == "error"
        assert third_party["starlette.middleware.errors"]["level"] == "error"
        assert third_party["httpcore.connection"]["level"] == "warning"
        application = [entry for entry in entries if entry["logger"] == "app.services.traffic"]
        assert len(application) == 1
        _assert_structured(application[0])
        assert application[0]["level"] == "error"
        assert application[0]["event"] == "traffic_batch_rolled_back"
        assert application[0]["msg"] == "Traffic batch rolled back"
        assert application[0]["route"] == "unmatched"
        assert application[0]["path"] == "unmatched"
    finally:
        reset_logging()
        h.runtime.close()

    assert (list(root.handlers), root.level, root.propagate) == root_before
    for name in logger_names:
        logger = stdlib_logging.getLogger(name)
        assert (
            list(logger.handlers), logger.level, logger.propagate, logger.disabled
        ) == snapshots[name]


def test_unknown_dynamic_messages_and_arguments_are_withheld(tmp_path, capsys):
    h = make_harness(tmp_path, overrides={"logging": {"format": "json", "access_log": True}})
    configure_logging(h.settings.logging)
    try:
        synthetic = stdlib_logging.getLogger("app.services.synthetic")
        synthetic.error("short-credential")
        synthetic.error("failed for %s", "s3cr")
        try:
            raise RuntimeError(CANARIES["EXC"])
        except RuntimeError:
            synthetic.exception("failed %s", CANARIES["SHORT"])
        stdlib_logging.getLogger("app.services.reaper").error(
            "Retention batch failed for %s", CANARIES["SHORT"]
        )
        stdlib_logging.getLogger("app.services.traffic").error("Traffic batch rolled back")

        entries, out, err = _json_lines(capsys)
        raw = out + err
        for value in ("short-credential", "s3cr", CANARIES["SHORT"], CANARIES["EXC"], "Traceback", "RuntimeError"):
            assert value not in raw
        unknown = [entry for entry in entries if entry["logger"] == "app.services.synthetic"]
        assert len(unknown) == 3
        for entry in unknown:
            _assert_structured(entry)
            assert entry["event"] == "application_log"
            assert entry["msg"] == "application log message withheld"
            assert entry["route"] == "unmatched"
            assert entry["level"] == "error"
        reaper = next(
            entry for entry in entries
            if entry["logger"] == "app.services.reaper"
        )
        _assert_structured(reaper)
        assert reaper["event"] == "retention_batch_failed"
        assert reaper["msg"] == "Retention batch failed"
        assert CANARIES["SHORT"] not in json.dumps(reaper)
        traffic = next(
            entry for entry in entries
            if entry["logger"] == "app.services.traffic"
        )
        assert traffic["event"] == "traffic_batch_rolled_back"
        assert traffic["msg"] == "Traffic batch rolled back"
    finally:
        reset_logging()
        h.runtime.close()


def test_headscale_job_failures_use_fixed_events(capsys):
    configure_logging()
    try:
        jobs = stdlib_logging.getLogger("app.services.headscale_jobs")
        jobs.warning("Headscale join check failed")
        jobs.warning("Headscale presence refresh failed")
        jobs.error("Headscale background work failed")
        jobs.warning("Headscale presence refresh failed: %s", CANARIES["IP"])
        entries, out, err = _json_lines(capsys)
        _assert_no_canaries(out + err)
        assert [(e["level"], e["event"], e["msg"]) for e in entries] == [
            ("warning", "headscale_join_check_failed", "Headscale join check failed"),
            ("warning", "headscale_presence_refresh_failed", "Headscale presence refresh failed"),
            ("error", "headscale_background_work_failed", "Headscale background work failed"),
            ("warning", "application_log", "application log message withheld"),
        ]
    finally:
        reset_logging()


def test_text_format(tmp_path, capsys):
    h = make_harness(
        tmp_path,
        overrides={"logging": {"format": "text", "access_log": True, "level": "info"}},
    )
    configure_logging(h.settings.logging)
    try:
        client = TestClient(create_app(h.runtime, "uds"), base_url="https://mesh.example.test")
        assert client.get("/api/v1/well-known/mesh").status_code == 200
        out = capsys.readouterr().out
        _assert_no_canaries(out)
        lines = [line for line in out.splitlines() if line.strip()]
        assert len(lines) == 1
        line = lines[0]
        assert not line.startswith("{")
        assert "INFO" in line
        assert "http_access" in line
        assert "route=/api/v1/well-known/mesh" in line
        assert "status=200" in line
        assert "http request" in line
    finally:
        reset_logging()
        h.runtime.close()


def test_level_filtering_applies_to_application_logs(tmp_path, capsys):
    h = make_harness(
        tmp_path,
        overrides={"logging": {"format": "json", "access_log": True, "level": "warning"}},
    )
    configure_logging(h.settings.logging)
    try:
        client = TestClient(create_app(h.runtime, "uds"), base_url="https://mesh.example.test")
        assert client.get("/api/v1/well-known/mesh").status_code == 200
        assert capsys.readouterr().out == ""
        stdlib_logging.getLogger("app.services.traffic").info("suppressed info")
        stdlib_logging.getLogger("app.services.traffic").warning("Traffic collector tick failed")
        entries, out, err = _json_lines(capsys)
        assert err == ""
        assert len(entries) == 1
        _assert_structured(entries[0])
        assert entries[0]["level"] == "warning"
        assert entries[0]["msg"] == "Traffic collector tick failed"
    finally:
        reset_logging()
        h.runtime.close()


def test_import_and_create_app_do_not_configure_global_logging(tmp_path):
    root = stdlib_logging.getLogger()
    before = (list(root.handlers), root.level, root.propagate)
    access_before = list(stdlib_logging.getLogger("ownmesh.control.access").handlers)
    h = make_harness(tmp_path)
    try:
        create_app(h.runtime, "ops")
        assert (list(root.handlers), root.level, root.propagate) == before
        assert list(stdlib_logging.getLogger("ownmesh.control.access").handlers) == access_before
    finally:
        h.runtime.close()


def test_cli_serve_wires_logging_and_disables_uvicorn_access(tmp_path, monkeypatch, capsys):
    import uvicorn

    h = make_harness(tmp_path, overrides={"logging": {"format": "json", "access_log": True}})
    h.seed_active_admin_source()
    called = {}

    def fake_run(app, **kwargs):
        called["app"] = app
        called.update(kwargs)

    monkeypatch.setattr(cli, "_load", lambda args: h.settings)
    monkeypatch.setattr(cli, "_open_runtime", lambda settings: h.runtime)
    monkeypatch.setattr(uvicorn, "run", fake_run)
    try:
        code = cli.main([
            "--config", "unused.toml",
            "serve", "--listener", "ops",
        ])
        assert code == 0
        assert called["log_config"] is None
        assert called["access_log"] is False
        assert called["log_level"] == "info"
        assert isinstance(called["app"], object)
    finally:
        reset_logging()
        capsys.readouterr()
