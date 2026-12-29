"""Injectable egress traffic metrics adapters."""

from __future__ import annotations

import inspect
import json
from collections.abc import Awaitable, Callable
from typing import Protocol, runtime_checkable

from app.services import traffic_transport
from app.services.traffic_transport import Endpoint, MetricsError


@runtime_checkable
class EgressMetricsAdapter(Protocol):
    async def fetch(self, endpoint: Endpoint, token: str, timeout: float) -> bytes:
        """Fetch one bounded traffic metrics packet for an authenticated endpoint."""

    async def kick(self, endpoint: Endpoint, token: str, timeout: float, body: bytes) -> None:
        """Close only the supplied device session generations."""


MetricsHandler = Callable[[Endpoint, str, float], bytes | Awaitable[bytes]]


class HttpEgressMetricsAdapter:
    """Production adapter over the pinned-TLS egress metrics transport.

    ``traffic_transport.fetch`` keeps the real network safety constraints:
    literal adopted IP only, SPKI pin verification before any request or
    credential, IP SAN/validity checks, bounded framing/size (1 MiB), timeout,
    no redirects, no proxy environment, and no connection reuse.
    """

    async def fetch(self, endpoint: Endpoint, token: str, timeout: float) -> bytes:
        return await traffic_transport.fetch(endpoint, token, timeout)

    async def kick(self, endpoint: Endpoint, token: str, timeout: float, body: bytes) -> None:
        reply = await traffic_transport.fetch(endpoint, token, timeout, kick=body)
        try:
            data = json.loads(reply)
        except ValueError:
            raise MetricsError("kick_unconfirmed") from None
        if not isinstance(data, dict) or data.get("ok") is not True:
            raise MetricsError("kick_unconfirmed")


class FakeEgressMetricsAdapter:
    """In-memory test adapter; never performs network I/O."""

    def __init__(self, handler: MetricsHandler | None = None) -> None:
        self._handler = handler
        self.calls: list[tuple[Endpoint, float]] = []
        self.kicks: list[bytes] = []

    async def kick(self, endpoint: Endpoint, token: str, timeout: float, body: bytes) -> None:
        self.kicks.append(body)

    async def fetch(self, endpoint: Endpoint, token: str, timeout: float) -> bytes:
        self.calls.append((endpoint, timeout))
        if self._handler is None:
            raise MetricsError("metrics_transport")
        result = self._handler(endpoint, token, timeout)
        if inspect.isawaitable(result):
            result = await result
        if not isinstance(result, bytes):
            raise TypeError("metrics handler must return bytes")
        return result
