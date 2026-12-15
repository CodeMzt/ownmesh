"""Disposable ASGI samples and a loopback-only control plane for Web tests."""

import asyncio
import io
import json
import socket
import sys
from contextlib import redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory

import uvicorn
from sqlalchemy import update

CONTROL = Path(__file__).resolve().parents[3] / "services" / "control-plane"
sys.path[:0] = [str(CONTROL), str(CONTROL / "tests")]

from app.app import create_app
from app.db import schema
from app.services import traffic
from support import make_harness
from test_egress_ops import _register, _setup_infra


def sample(h, device_id):
    at = h.now // 2 * 2

    def reading(tick, count):
        return {
            "at": tick,
            "generation": "web-test",
            "clock": tick,
            "counters": {"hy2": {device_id: {"rx": count * 2048, "tx": count * 8192}}},
        }

    packet = {
        **reading(at, 2),
        "earlier": [reading(at - 2, 1)],
        "cycle": {"start": at - 300, "end": at + 300, "quota_bytes": 0},
    }
    assert traffic.ingest(h.runtime, packet) == at
    h.runtime.hub.sample(at, traffic.query(h.runtime))


def seed(h):
    device = h.seed_active_admin_source()
    infra = _setup_infra(h, None, None)
    response, *_ = _register(h, infra, transport="hy2")
    assert response.status_code == 200
    # Both fixture readings must belong to this registration window.
    with h.db.write() as conn:
        conn.execute(update(schema.egress_registration).values(registered_at=h.now - 10))
    return device


def wire_samples(h):
    device = seed(h)
    client = h.admin
    samples = []

    def capture(response, *, path=None, status=200, replay=False):
        if response.status_code != status:
            raise ValueError("Unexpected sample status")
        request = response.request
        if replay != (response.headers.get("Idempotent-Replayed") == "true"):
            raise ValueError("Incorrect replay marker")
        write = request.method in {"POST", "DELETE"} and request.url.path.startswith("/api/v1/devices")
        samples.append({
            "path": path or request.url.path,
            "method": request.method.lower(),
            "body": json.loads(request.content) if request.content else None,
            "status": status,
            "mediaType": response.headers["content-type"].split(";")[0],
            "result": response.json(),
            "write": write and status < 400,
            "replay": replay,
            "requestHeaders": {
                "Origin": request.headers.get("Origin"),
                "Idempotency-Key": request.headers.get("Idempotency-Key"),
            } if write and status < 400 else None,
        })
        return response.json()

    capture(client.get("/api/v1/session"))
    auth = capture(client.post("/api/v1/session", json={"password": h.admin_password},
                               headers={"X-Forwarded-For": "100.64.0.10"}))
    headers = h.admin_headers(auth["csrf"])
    for name in ("session", "sessions", "overview", "traffic?range=5m"):
        capture(client.get("/api/v1/" + name, headers=headers))
    capture(client.get("/api/v1/traffic", headers=headers), status=503)
    sample(h, device["id"])
    for name in ("traffic", "traffic?range=5m", "overview", "devices", "access", "inventory"):
        capture(client.get("/api/v1/" + name, headers=headers))
    create = "/api/v1/devices"
    draft = {"name": "tablet", "kind": "client"}
    for values in ([], ["short"], ["unsafe/key"], ["a" * 129], ["fixture-key", "other-fixture-key"]):
        invalid = list(headers.items()) + [("Idempotency-Key", value) for value in values]
        error = capture(client.post(create, headers=invalid, json=draft), status=400)
        assert error["code"] == "invalid_request"
    keyed = {**headers, "Idempotency-Key": "fixture-device-create"}
    result = capture(client.post(create, headers=keyed, json=draft), status=201)
    repeated = capture(client.post(create, headers=keyed, json=draft), status=201, replay=True)
    assert repeated == result
    conflict = capture(client.post(create, headers=keyed, json={**draft, "name": "different"}), status=409)
    assert conflict["code"] == "idempotency_conflict"
    path = "/api/v1/devices/{device}/actions"
    for body in ({"action": "rename", "display_title": "Tablet"}, {"action": "enroll"}, {"action": "rotate-token"}):
        url = path.format(device=device["id"] if body["action"] == "rotate-token" else "tablet")
        keyed = {**headers, "Idempotency-Key": "fixture-device-" + body["action"]}
        original = capture(client.post(url, headers=keyed, json=body), path=path)
        replay = capture(client.post(url, headers=keyed, json=body), path=path, replay=True)
        if body["action"] in {"enroll", "rotate-token"}:
            assert "bundle" in original and set(replay) == {"ok", "device", "replay_secret_omitted"}
            assert replay["replay_secret_omitted"] is True
        else:
            assert original == replay
    path = "/api/v1/devices/{device}"
    keyed = {**headers, "Idempotency-Key": "fixture-device-delete"}
    result = capture(client.delete(path.format(device="tablet"), headers=keyed), path=path, status=202)
    repeated = capture(client.delete(path.format(device="tablet"), headers=keyed), path=path, status=202, replay=True)
    assert repeated == result
    return samples


async def serve(h, sock):
    device = seed(h)
    app = create_app(h.runtime, "uds")

    async def edge(scope, receive, send):
        headers = [(k, v) for k, v in scope["headers"] if k not in (b"host", b"x-forwarded-for")]
        headers.extend([(b"host", b"admin.example.test"), (b"x-forwarded-for", b"100.64.0.10")])
        await app({**scope, "headers": headers, "scheme": "https"}, receive, send)

    # No background egress polling. Feed the production ingest and event code on demand.
    config = uvicorn.Config(edge, lifespan="off", access_log=False, log_level="error", timeout_graceful_shutdown=1)
    server = uvicorn.Server(config)
    task = asyncio.create_task(server.serve(sockets=[sock]))
    try:
        while not server.started:
            if task.done():
                await task
                raise RuntimeError("test control plane failed to start")
            await asyncio.sleep(0.02)
        print(f"ready {sock.getsockname()[1]}", flush=True)
        while cmd := await asyncio.to_thread(sys.stdin.readline):
            if cmd.strip() == "sample":
                sample(h, device["id"])
            elif cmd.strip() == "wake":
                # Wake the server's session recheck without waiting for a heartbeat.
                h.runtime.hub.publish(["overview"], {})
    finally:
        h.runtime.hub.shutdown()
        server.should_exit = True
        await task


if __name__ == "__main__":
    wire = sys.argv[1:] == ["--api-wire"]
    if wire and (sys.stdout.isatty() or sys.stdin.isatty()):
        raise SystemExit("Use npm run check:api-wire.")
    with TemporaryDirectory() as tmp:
        harness = make_harness(
            Path(tmp), admin_password=sys.stdin.readline().strip(),
            overrides={"egress": {"enabled": True, "stale_after_s": 60}},
        )
        try:
            if wire:
                # Only the parent checker reads this pipe. No fixture files or payload logs.
                with redirect_stdout(io.StringIO()):
                    cases = wire_samples(harness)
                json.dump(cases, sys.stdout, separators=(",", ":"))
            else:
                with socket.socket() as sock:
                    sock.bind(("127.0.0.1", 0))
                    asyncio.run(serve(harness, sock))
        finally:
            harness.runtime.close()
