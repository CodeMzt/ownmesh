"""Headscale 0.27 management API. Only non-secret identifiers leave node lookups."""

from __future__ import annotations

import asyncio
import json
import math
import re
import time
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from typing import Any

import httpx

from app.config import Settings
from app.errors import ProblemError
from app.services.secrets import SecretStore

MAX_RESPONSE = 2 * 1024 * 1024


class _AuthRejected(Exception):
    """Headscale rejected the control-plane credential."""


class PreauthSubmission:
    """Per-operation state for the non-idempotent preauth key POST."""

    __slots__ = ("may_have_sent", "intent_id")

    def __init__(self) -> None:
        self.may_have_sent = False
        self.intent_id: str | None = None

    def mark_sent(self) -> None:
        self.may_have_sent = True


def user_for_device(device_id: str) -> str:
    if not re.fullmatch(r"dev_[a-z0-9-]{1,48}", device_id):
        raise ProblemError("headscale_conflict", "device has no valid Headscale identity")
    return "om-dev-" + device_id[4:]


def _identifier(raw: Any) -> str:
    # grpc-gateway serializes uint64 as decimal strings.
    if not isinstance(raw, (int, str)) or not re.fullmatch(r"[1-9]\d{0,19}", str(raw), re.ASCII) or int(raw) >= 2**64:
        raise ValueError
    return str(raw)


def _timestamp(raw: str) -> int:
    value = datetime.fromisoformat(raw)
    if value.tzinfo is None:
        raise ValueError
    return int(value.timestamp())


def _rows(data: dict, name: str) -> list[dict]:
    rows = data[name]
    if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
        raise ValueError
    return rows


def _check_owner(user: dict, name: str) -> str:
    if user["name"] != name or user.get("providerId") or user.get("provider") == "oidc":
        raise ProblemError("headscale_conflict", "unexpected Headscale user")
    return _identifier(user["id"])


def _node(data: dict, *, include_expired: bool = False) -> dict[str, Any] | None:
    owner = data["user"]
    name = owner["name"]
    addresses = data["ipAddresses"]
    if not isinstance(name, str) or not name or not isinstance(addresses, list) or any(
        not isinstance(a, str) for a in addresses
    ):
        raise ValueError
    expiry = data.get("expiry")
    # Headscale uses Go's zero time for no expiry.
    if not include_expired and expiry and expiry != "0001-01-01T00:00:00Z" and _timestamp(expiry) <= time.time():
        return None
    preauth = data.get("preAuthKey")
    return {
        "id": _identifier(data["id"]),
        "user": name,
        "user_id": _check_owner(owner, name),
        "addresses": addresses,
        "preauth_id": _identifier(preauth["id"]) if preauth else None,
        "online": data.get("online") is True,
    }


class HeadscaleClient:
    """One runtime per process. Operations can also be used with an explicit pooled session."""

    def __init__(self, settings: Settings, *, transport: httpx.AsyncBaseTransport | None = None) -> None:
        self.config = settings.headscale
        self._key = SecretStore(settings).read_headscale_api_key() if self.config.base_url else None
        self._transport = transport
        self._client: httpx.AsyncClient | None = None
        self._failures = 0
        self._open_until = 0.0
        self.status = "unknown" if self.config.base_url else "disabled"
        self.last_error: str | None = None

    def _session(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            base_url=self.config.base_url,
            headers={"Authorization": f"Bearer {self._key}", "Accept-Encoding": "identity"},
            timeout=httpx.Timeout(self.config.timeout_s, connect=min(1, self.config.timeout_s)),
            follow_redirects=False,
            trust_env=False,
            transport=self._transport,
        )

    async def __aenter__(self) -> HeadscaleClient:
        self._client = self._session()
        return self

    async def __aexit__(self, *_exc) -> None:
        if self._client:
            await self._client.aclose()
            self._client = None

    @property
    def circuit_retry_after_s(self) -> int:
        return max(0, math.ceil(self._open_until - time.monotonic()))

    @asynccontextmanager
    async def _operation(self, *, write: bool = False):
        delay = self.circuit_retry_after_s
        if not self._key or delay:
            raise ProblemError("headscale_unavailable", retry_after_s=delay or 5)
        code = "headscale_unavailable"
        try:
            async with asyncio.timeout(min(2, self.config.timeout_s) if write else self.config.timeout_s):
                if self._client is not None:
                    yield self._client
                else:
                    async with self._session() as client:
                        yield client
        except _AuthRejected:
            reason = "auth_rejected"
        except (TimeoutError, httpx.TimeoutException):
            code = "headscale_timeout"
            reason = "timeout"
        except httpx.NetworkError:
            reason = "unreachable"
        except (httpx.HTTPError, ValueError, KeyError, TypeError, AttributeError, OverflowError, RecursionError):
            # Never reflect upstream content, bearer tokens or exception text.
            reason = "upstream"
        else:
            self._failures = 0
            self.status = "ok"
            self.last_error = None
            return
        self.status = "degraded"
        self.last_error = reason
        self._failures += 1
        if self._failures >= 3:
            self._open_until = time.monotonic() + self.config.circuit_open_s
        raise ProblemError(code, retry_after_s=self.circuit_retry_after_s or 5)

    async def _request(self, client: httpx.AsyncClient, method: str, path: str, *, absent_ok=False, **kwargs) -> dict:
        retries = self.config.retries if method == "GET" else 0
        for attempt in range(retries + 1):
            try:
                async with client.stream(method, "/api/v1/" + path, **kwargs) as response:
                    if response.status_code in (401, 403):
                        raise _AuthRejected
                    missing = response.status_code == 404 and absent_ok
                    if response.status_code == 409:
                        raise ProblemError("headscale_conflict")
                    if (response.status_code != 200 and not missing) or response.headers.get("content-encoding", "identity") != "identity":
                        raise ValueError
                    buf = bytearray()
                    async for chunk in response.aiter_bytes():
                        if len(buf) + len(chunk) > MAX_RESPONSE:
                            raise ValueError
                        buf.extend(chunk)
                    payload = json.loads(buf)
                    if not isinstance(payload, dict):
                        raise ValueError
                    if missing:
                        # grpc-gateway NotFound, never a generic proxy 404.
                        if payload.get("code") != 5:
                            raise ValueError
                        return {}
                    if not payload and method == "GET":
                        raise ValueError
                    return payload
            except (httpx.ConnectError, httpx.ConnectTimeout):
                if attempt == retries:
                    raise
        raise AssertionError("invalid retry budget")

    async def _user_id(self, client, name: str, *, create: bool = False) -> str | None:
        data = await self._request(client, "GET", "user", params={"name": name})
        users = _rows(data, "users")
        if len(users) > 1:
            raise ProblemError("headscale_conflict", "ambiguous Headscale user")
        if users:
            return _check_owner(users[0], name)
        if not create:
            return None
        data = await self._request(client, "POST", "user", json={"name": name})
        return _check_owner(data["user"], name)

    async def create_preauth_key(
        self,
        device_id: str,
        now: int | None = None,
        ttl_s: int = 900,
        *,
        user: str | None = None,
        submission: PreauthSubmission | None = None,
    ) -> dict[str, Any]:
        name = user or user_for_device(device_id)
        expiration = (int(time.time()) if now is None else now) + ttl_s
        async with self._operation(write=True) as client:
            uid = await self._user_id(client, name, create=True)
            body = {
                "user": uid,
                "reusable": False,
                "ephemeral": False,
                "expiration": datetime.fromtimestamp(expiration, UTC).isoformat().replace("+00:00", "Z"),
            }
            if submission is not None:
                submission.mark_sent()
            data = await self._request(client, "POST", "preauthkey", json=body)
            key = data["preAuthKey"]
            if (
                _check_owner(key["user"], name) != uid
                or any(key.get(k, False) is not False for k in ("reusable", "ephemeral", "used"))
                or key.get("aclTags")
                or _timestamp(key["expiration"]) != expiration
                or not isinstance(key["key"], str)
                or not re.fullmatch(r"[!-~]{16,512}", key["key"])
            ):
                raise ValueError
            return {"id": _identifier(key["id"]), "user": name, "key": key["key"], "expires_at": expiration}

    async def node_for_device(self, device_id: str, *, user: str | None = None) -> dict | None:
        name = user or user_for_device(device_id)
        async with self._operation() as client:
            uid = await self._user_id(client, name)
            if uid is None:
                return None
            data = await self._request(client, "GET", "node", params={"user": name})
            nodes = [node for raw in _rows(data, "nodes") if (node := _node(raw)) is not None]
            if not nodes:
                return None
            if len(nodes) != 1 or nodes[0]["user"] != name or nodes[0]["user_id"] != uid:
                raise ProblemError("headscale_conflict", "ambiguous Headscale device identity")
            return nodes[0]

    async def list_nodes(self) -> list[dict[str, Any]]:
        """Return non-expired nodes with exact identifiers and presence fields."""
        async with self._operation() as client:
            data = await self._request(client, "GET", "node")
            seen_ids: set[str] = set()
            nodes: list[dict[str, Any]] = []
            for raw in _rows(data, "nodes"):
                nid = _identifier(raw["id"])
                if nid in seen_ids:
                    raise ValueError
                seen_ids.add(nid)
                node = _node(raw)
                if node is not None:
                    nodes.append(node)
            return nodes

    async def get_node(self, node_id: str, *, include_expired: bool = False) -> dict | None:
        async with self._operation() as client:
            data = await self._request(client, "GET", "node/" + _identifier(node_id), absent_ok=True)
            if not data:
                return None
            node = _node(data["node"], include_expired=include_expired)
            if node and node["id"] != node_id:
                raise ProblemError("headscale_conflict")
            return node

    async def delete_node(self, node_id: str) -> None:
        async with self._operation(write=True) as client:
            await self._request(client, "DELETE", "node/" + _identifier(node_id), absent_ok=True)

    async def expire_preauth(
        self, user: str, preauth_id: str | None, *, orphan_expiry: int | None = None, keep_id: str | None = None
    ) -> None:
        """Resolve the secret by ID only when needed. Never put it in the outbox."""
        if not user or (not preauth_id and not orphan_expiry):
            raise ProblemError("headscale_conflict")
        async with self._operation(write=True) as client:
            uid = await self._user_id(client, user)
            if uid is None:
                return
            data = await self._request(client, "GET", "preauthkey", params={"user": uid})
            for key in _rows(data, "preAuthKeys"):
                key_id = _identifier(key["id"])
                if key_id == keep_id:
                    continue
                if preauth_id and key_id != preauth_id:
                    continue
                if not preauth_id and _timestamp(key["expiration"]) != orphan_expiry:
                    continue
                if _check_owner(key["user"], user) != uid:
                    raise ProblemError("headscale_conflict")
                # A retry after a dropped acknowledgement is safe. A key
                # already used or expired is terminal.
                if not key.get("used") and _timestamp(key["expiration"]) > time.time():
                    await self._request(client, "POST", "preauthkey/expire", json={"user": uid, "key": key["key"]})
