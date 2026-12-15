"""Loopback-only control plane with synthetic devices for real Web lifecycle tests."""

import asyncio
import socket
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

import uvicorn
from sqlalchemy import update

CONTROL = Path(__file__).resolve().parents[3] / "services" / "control-plane"
sys.path[:0] = [str(CONTROL), str(CONTROL / "tests")]

from app.app import create_app
from app.db import schema
from support import make_harness


def seed(h):
    h.seed_active_admin_source()
    h.seed_device("proxy-spare", kind="proxy_only", status="active", platform="linux")
    ready = h.seed_device(
        "overlay-ready",
        kind="client",
        status="disabled",
        ipv4="100.64.0.13",
        platform="linux",
    )
    h.runtime.fake_headscale.register_node(ready["id"], "100.64.0.13")
    h.seed_device(
        "overlay-recover",
        kind="client",
        status="disabled",
        ipv4="100.64.0.14",
        platform="linux",
    )
    h.seed_device(
        "revoke-me",
        kind="client",
        status="active",
        ipv4="100.64.0.15",
        platform="linux",
    )


async def serve(h, sock):
    seed(h)
    app = create_app(h.runtime, "uds")

    async def edge(scope, receive, send):
        headers = [(k, v) for k, v in scope["headers"] if k not in (b"host", b"x-forwarded-for")]
        headers.extend([(b"host", b"admin.example.test"), (b"x-forwarded-for", b"100.64.0.10")])
        await app({**scope, "headers": headers, "scheme": "https"}, receive, send)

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
            if cmd.strip() == "expire-fresh":
                with h.db.write() as conn:
                    conn.execute(
                        update(schema.sessions)
                        .where(schema.sessions.c.revoked_at.is_(None))
                        .values(fresh_until=h.now - 1)
                    )
                print("ok", flush=True)
    finally:
        h.runtime.hub.shutdown()
        server.should_exit = True
        await task


if __name__ == "__main__":
    with TemporaryDirectory() as tmp:
        harness = make_harness(Path(tmp), admin_password=sys.stdin.readline().strip())
        try:
            with socket.socket() as sock:
                sock.bind(("127.0.0.1", 0))
                asyncio.run(serve(harness, sock))
        finally:
            harness.runtime.close()
