"""Commit notifications and bounded, loop-owned server-sent event fan-out."""

from __future__ import annotations

import asyncio
import json
from collections import Counter, deque
from dataclasses import dataclass
from typing import Any

from app.errors import ProblemError
from app.services.store import now_s

REV_RESOURCES = {
    "inventory_rev": "inventory",
    "access_rev": "access",
    "policy_rev": "policy",
    "subscription_rev": "subscription",
    "target_rev": "targets",
}


def json_bytes(data: Any) -> bytes:
    """Counters may exceed 2**53 and rates can be fractional. Never used for signatures."""
    return json.dumps(data, allow_nan=False, sort_keys=True, separators=(",", ":")).encode()


def frame(kind: str, data: Any, epoch: int | None = None) -> bytes:
    prefix = f"id: {epoch}\n" if epoch is not None else ""
    return f"{prefix}event: {kind}\ndata: ".encode() + json_bytes(data) + b"\n\n"


@dataclass
class Stream:
    queue: asyncio.Queue[bytes | None]
    reason: str | None = None

    def close(self, reason: str) -> None:
        if self.reason is None:
            self.reason = reason
            while not self.queue.empty():
                self.queue.get_nowait()
            self.queue.put_nowait(None)


class EventHub:
    """One per control process. SQLite writer threads only schedule notifications."""

    def __init__(self, max_events: int = 200) -> None:
        self.events: deque[dict[str, Any]] = deque(maxlen=max_events)
        self.suspended = False
        self.streams: dict[str, Stream] = {}
        self.disconnects: Counter[str] = Counter()
        self._loop: asyncio.AbstractEventLoop | None = None
        self._history: deque[tuple[int, bytes]] = deque()
        self.serial = 0
        self._size = 0

    def attach(self) -> None:
        self._loop = asyncio.get_running_loop()

    def shutdown(self) -> None:
        for stream in self.streams.values():
            stream.close("shutdown")
        self._loop = None

    def _reset_traffic(self) -> None:
        self.serial += 1
        self._history.clear()
        self._size = 0
        for stream in self.streams.values():
            stream.close("endpoint_changed")

    def committed(self, changes: dict[str, int]) -> None:
        loop = self._loop
        if changes.get("traffic_reset"):
            if loop is not None and loop.is_running():
                loop.call_soon_threadsafe(self._reset_traffic)
            else:
                self._reset_traffic()
        revs = {REV_RESOURCES[k]: v for k, v in changes.items() if k in REV_RESOURCES}
        if not revs or self.suspended:
            return
        resources = [*revs, "overview"]
        if "inventory" in revs or "policy" in revs:
            resources.append("devices")
        if loop is not None and loop.is_running():
            loop.call_soon_threadsafe(self.publish, resources, revs)
        else:
            self.publish(resources, revs)

    def publish(self, resources: list[str], revs: dict[str, int], now: int | None = None) -> dict[str, Any] | None:
        if self.suspended:
            return None
        data = {"resources": list(resources), "rev": dict(revs)}
        event = {"type": "invalidate", **data, "at": now_s() if now is None else now}
        self.events.append(event)
        if self.streams:
            self._broadcast(frame("invalidate", data))
        return event

    def recent(self, limit: int = 50) -> list[dict[str, Any]]:
        return list(self.events)[-limit:]

    def reserve(self, session_id: str, settings) -> Stream:
        if session_id in self.streams or len(self.streams) >= settings.max_streams:
            raise ProblemError("stream_limit_reached", retry_after_s=3)
        self.attach()
        stream = Stream(asyncio.Queue(maxsize=settings.stream_queue))
        self.streams[session_id] = stream
        return stream

    def release(self, session_id: str) -> None:
        stream = self.streams.pop(session_id)
        self.disconnects[stream.reason or "client"] += 1

    def _broadcast(self, payload: bytes) -> None:
        for stream in self.streams.values():
            if stream.reason is None:
                try:
                    stream.queue.put_nowait(payload)
                except asyncio.QueueFull:
                    stream.close("stream_overflow")

    def sample(self, epoch: int, snapshot: dict) -> None:
        if self.suspended or (self._history and epoch <= self._history[-1][0]):
            return
        payload = frame("traffic", snapshot, epoch)
        self.serial += 1
        self._history.append((epoch, payload))
        self._size += len(payload)
        while len(self._history) > 32 or self._size > 2 * 1024 * 1024:
            self._size -= len(self._history.popleft()[1])
        self._broadcast(payload)

    def replay(self, last: int | None, current: tuple[int, dict] | None) -> list[bytes]:
        """Use a newly evaluated stale flag for the most recent sample."""
        if self.suspended:
            return []
        result = []
        if last is not None:
            if current and last == current[0]:
                return []
            if not current or not self._history or not self._history[0][0] <= last < current[0]:
                result.append(frame("reset", {}))
            else:
                result.extend(data for epoch, data in self._history if last < epoch < current[0])
        if current:
            result.append(frame("traffic", current[1], current[0]))
        return result
