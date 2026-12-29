"""Traffic SSE on the admin vhost, and background tasks owned by the UDS app."""

from __future__ import annotations

import asyncio
import re
from contextlib import asynccontextmanager, suppress

from starlette.responses import StreamingResponse

from app.errors import ProblemError
from app.services import auth, reaper, traffic
from app.services.events import Stream, frame
from app.services.headscale_jobs import headscale_lifespan
from app.services.store import from_iso


@asynccontextmanager
async def control_lifespan(app):
    runtime = app.state.runtime
    runtime.hub.attach()

    async def publish(epoch: int) -> None:
        serial = runtime.hub.serial
        current = await asyncio.to_thread(_latest, runtime)
        if current and current[0] == epoch and serial == runtime.hub.serial:
            runtime.hub.sample(epoch, current[1])

    async with headscale_lifespan(app):
        workers = [
            asyncio.create_task(traffic.collect_forever(runtime, publish), name="traffic-collector"),
            asyncio.create_task(reaper.run_forever(runtime), name="retention-reaper"),
        ]
        if runtime.settings.egress.enabled:
            workers.append(asyncio.create_task(traffic.kick_forever(runtime), name="egress-kick"))
        try:
            yield
        finally:
            runtime.hub.shutdown()
            for worker in workers:
                worker.cancel()
            for worker in workers:
                with suppress(asyncio.CancelledError):
                    await worker


def _latest(runtime):
    if not runtime.hub.suspended:
        try:
            live = traffic.query(runtime)
        except ProblemError as exc:
            if exc.code != "traffic_unavailable":
                raise
        else:
            return from_iso(live["current"]["at"]), live
    return None


def _valid(runtime, token: str, address: str) -> bool:
    # Recheck all session, verifier, key and device constraints, without touching idle time.
    if runtime.is_quarantined():
        return False
    ctx = auth.resolve_session(runtime, token)
    return bool(ctx and address and address in (ctx["device"]["ipv4"], ctx["device"]["ipv6"]))


async def _events(runtime, stream: Stream, token: str, address: str, replay: list[bytes]):
    yield b"retry: 3000\n\n"
    loop = asyncio.get_running_loop()
    heartbeat = runtime.settings.traffic.heartbeat_s
    next_heartbeat = loop.time() + heartbeat
    while True:
        if stream.reason is not None:
            if stream.reason == "endpoint_changed":
                yield frame("reset", {})
            elif stream.reason == "stream_overflow":
                yield frame("error", {"code": stream.reason})
            return
        if loop.time() >= next_heartbeat:
            data = None
        elif replay:
            data = replay.pop(0)
        else:
            try:
                async with asyncio.timeout_at(next_heartbeat):
                    data = await stream.queue.get()
            except TimeoutError:
                data = None
        if stream.reason:
            continue
        try:
            valid = await asyncio.to_thread(_valid, runtime, token, address)
        except Exception:
            stream.reason = "unavailable"
            yield frame("error", {"code": stream.reason})
            return
        if not valid:
            stream.reason = "session_invalid"
            yield frame("error", {"code": stream.reason})
            return
        if stream.reason:
            continue
        if data is None:
            next_heartbeat = loop.time() + heartbeat
            yield b": heartbeat\n\n"
        elif not runtime.hub.suspended:
            yield data


class TrafficResponse(StreamingResponse):
    """Reserve before sending headers. Free the slot even if the initial send fails."""

    media_type = "text/event-stream"

    @classmethod
    async def prepare(cls, runtime, ctx, last_id: str | None):
        if last_id is not None and not re.fullmatch(r"[0-9]{1,16}", last_id):
            raise ProblemError("invalid_request", "invalid Last-Event-ID")
        # No DB calls on the event loop. Snapshot, replay and reservation must
        # agree if a publication or endpoint replacement races the read.
        for _ in range(3):
            serial = runtime.hub.serial
            current = await asyncio.to_thread(_latest, runtime)
            if serial == runtime.hub.serial:
                replay = runtime.hub.replay(int(last_id) if last_id else None, current)
                return cls(runtime, ctx, replay)
        raise ProblemError("traffic_unavailable", retry_after_s=3)

    def __init__(self, runtime, ctx, replay: list[bytes]) -> None:
        self.session_id = ctx["session"]["id"]
        self.hub = runtime.hub
        stream = self.hub.reserve(self.session_id, runtime.settings.traffic)
        self.stream = stream
        self.send_timeout = runtime.settings.server.request_timeout_s
        super().__init__(
            _events(runtime, stream, ctx["token"], ctx["source_ip"], replay), media_type="text/event-stream",
            headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"},
        )

    async def __call__(self, scope, receive, send):
        async def bounded_send(message):
            # A client that has stopped reading cannot receive a final error frame.
            # Abort a blocked socket write rather than hold one of the global slots.
            try:
                async with asyncio.timeout(self.send_timeout):
                    await send(message)
            except TimeoutError:
                self.stream.close("send_timeout")
                raise

        try:
            await super().__call__(scope, receive, bounded_send)
        finally:
            self.hub.release(self.session_id)
