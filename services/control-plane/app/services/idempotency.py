"""Device mutation receipts. The outcome and its mutation commit together."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import re
from typing import Any

from sqlalchemy import delete, select, update

from app.db.schema import idempotency_keys as receipts
from app.domain.canonical import canonical_bytes
from app.errors import ProblemError


KEY_PATTERN = r"^[A-Za-z0-9_-]{8,128}$"
RETENTION = 24 * 60 * 60
# Synchronous device preparation only performs bounded Headscale I/O (writes
# are capped at 2 s and reads at headscale.timeout_s <= 10 s). A pending
# receipt older than this cannot belong to a live request: it was left behind
# by a crash, so retrying it blindly is unsafe.
PENDING_STALE_AFTER_S = 30


@dataclass(frozen=True)
class Receipt:
    status: int
    body: dict[str, Any]
    etag: str | None = None


@dataclass(frozen=True)
class Mutation:
    scope: str
    key: str
    digest: bytes
    started: int
    omit_secret: bool
    retention_s: int = RETENTION

    @classmethod
    def for_request(
        cls, request, caller_id: str, body: dict, now: int, *, retention_s: int = RETENTION
    ) -> Mutation:
        supplied = request.headers.getlist("idempotency-key")
        if len(supplied) != 1 or re.fullmatch(KEY_PATTERN, supplied[0]) is None:
            raise ProblemError("invalid_request", "one valid Idempotency-Key is required")
        # The scope survives a session refresh but cannot transfer to another
        # device. Do not retain raw headers, session identifiers or input data.
        # Use the same decoded path as the router. Re-parsing it as a URL
        # would truncate a path parameter containing an encoded '?' or '#'.
        path = request.scope["path"]
        payload = [request.method, path, request.headers.get("if-match"), body]
        try:
            digest = hashlib.sha256(canonical_bytes(payload)).digest()
        except (ValueError, RecursionError) as exc:
            raise ProblemError("invalid_request", "invalid device mutation") from exc
        secret = path.endswith("/actions") and body.get("action") in ("enroll", "rotate-token")
        return cls(
            "admin:" + caller_id,
            hashlib.sha256(supplied[0].encode("ascii")).hexdigest(),
            digest,
            now,
            secret,
            retention_s,
        )

    def _identity(self):
        return (receipts.c.scope_key == self.scope) & (receipts.c.key == self.key)

    def _reservation(self):
        return (self._identity() & (receipts.c.request_hash == self.digest)
                & (receipts.c.created_at == self.started) & (receipts.c.state == "pending"))

    def claim(self, conn) -> Receipt | None:
        """Must run in the same BEGIN IMMEDIATE as the write or external intent."""
        row = conn.execute(select(receipts).where(self._identity())).mappings().first()
        if row is not None and row["expires_at"] > self.started:
            if row["request_hash"] != self.digest:
                raise ProblemError("idempotency_conflict")
            if row["state"] == "pending":
                if self.started - int(row["created_at"]) > PENDING_STALE_AFTER_S:
                    # Preserve the reservation until its original expiry: a
                    # crashed request may already have issued a one-time key.
                    raise ProblemError(
                        "idempotency_conflict", "outcome uncertain, refresh the device before retrying"
                    )
                raise ProblemError("idempotency_in_progress", retry_after_s=1)
            if row["state"] != "done":
                raise ProblemError("idempotency_conflict", "outcome uncertain, refresh the device before retrying")
            data = json.loads(row["response_json"])
            return Receipt(row["status_code"], data["body"], data.get("etag"))
        if row is not None:
            conn.execute(delete(receipts).where(self._identity()))
        conn.execute(receipts.insert().values(
            scope_key=self.scope, key=self.key, request_hash=self.digest, state="pending",
            created_at=self.started, expires_at=self.started + self.retention_s,
        ))
        return None

    def complete(self, conn, result: dict, *, status: int = 200, etag: str | None = None) -> None:
        if self.omit_secret:
            # Explicit allowlist. New bundle fields must never enter the receipt.
            result = {"ok": True, "device": result["device"], "replay_secret_omitted": True}
            status = 200
        elif "bundle" in result or "locator" in result:
            raise RuntimeError("unclassified secret-bearing response")
        payload = canonical_bytes({"body": result, "etag": etag}).decode("utf8")
        updated = conn.execute(update(receipts).where(self._reservation()).values(
            state="done", response_json=payload, status_code=status,
        ))
        if updated.rowcount != 1:
            raise ProblemError("idempotency_conflict", "device mutation reservation expired")

    def abort(self, conn, *, uncertain: bool) -> None:
        # An ambiguous external request must not be repeated. A local validation
        # error or read-only failure is safe to retry once the cause is resolved.
        if uncertain:
            conn.execute(update(receipts).where(self._reservation()).values(state="uncertain"))
        else:
            conn.execute(delete(receipts).where(self._reservation()))
