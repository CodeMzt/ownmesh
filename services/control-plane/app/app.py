"""FastAPI application factory, vhost/listener gate middleware, and HTTP routes."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import re
import time
import uuid
from typing import Any
from urllib.parse import urlsplit

from fastapi import FastAPI, Request, Response
from fastapi.exceptions import RequestValidationError
from sqlalchemy import delete, func, select, update
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException as StarletteHTTPException

from app import __version__
from app.adapters.headscale import HeadscaleClient, PreauthSubmission
from app.db import schema
from app.db.migrate import head_revision
from app.domain.canonical import canonical_bytes
from app.domain.crypto import (
    B64URL43_RE,
    HEX32_RE,
    sha256_bytes,
)
from app.errors import ProblemError, problem_payload, problem_response
from app.logging import (
    log_access,
    log_application_event,
    request_log_context,
    route_template,
    safe_method,
)
from app.runtime import Runtime
from app.services import (
    auth,
    bundles,
    devices,
    egress,
    host_agent_config,
    hostpolicy,
    inventory,
    ops,
    traffic,
)
from app.services.events import json_bytes
from app.services.idempotency import Mutation, Receipt
from app.services.store import (
    append_audit,
    bump_rev,
    get_rev,
    get_revisions,
    iso,
    now_s,
)
from app.services.streams import TrafficResponse, control_lifespan

SAFE_METHODS = ("GET", "HEAD", "OPTIONS")
SESSION_COOKIE = auth.SESSION_COOKIE
EGRESS_PATHS = ("/internal/v1/egress/auth", "/internal/v1/egress/register", "/internal/v1/egress/tls")
OPS_PATHS = ("/ops/v1/maintenance/freeze", "/ops/v1/maintenance/thaw", "/ops/v1/egress/join-tokens")
CHALLENGE_HEX_RE = re.compile(r"^[0-9a-f]{32,64}$")

# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------


def _rid(request: Request) -> str:
    return getattr(request.state, "request_id", "")


def _now() -> int:
    return now_s()


def _etag_matches(if_none_match: str | None, etag: str) -> bool:
    if not if_none_match:
        return False
    for part in if_none_match.split(","):
        candidate = part.strip()
        if candidate.startswith("W/"):
            candidate = candidate[2:].strip()
        if candidate == "*" or candidate == etag:
            return True
    return False


def _if_match_ok(if_match: str | None, etag: str) -> bool:
    if not if_match:
        return True
    for part in if_match.split(","):
        candidate = part.strip()
        if candidate.startswith("W/"):
            candidate = candidate[2:].strip()
        if candidate == "*" or candidate == etag:
            return True
    return False


def _api_etag(domain_rev: int, body: bytes) -> str:
    digest = hashlib.sha256(body).hexdigest()[:16]
    return f'"{domain_rev}-{digest}"'


def _json_ok(
    request: Request,
    data: Any,
    *,
    status: int = 200,
    headers: dict[str, str] | None = None,
    cache: str = "no-store",
    etag: str | None = None,
    revision: int | None = None,
) -> Response:
    body = canonical_bytes(data)
    hdrs = {"Cache-Control": cache}
    if headers:
        hdrs.update(headers)
    # Conditional reads hash the exact response. Writes and replays supply their own ETag.
    if revision is not None:
        etag = _api_etag(revision, body)
    if etag is not None:
        hdrs["ETag"] = etag
        if revision is not None and _etag_matches(request.headers.get("if-none-match"), etag):
            return Response(status_code=304, headers=hdrs)
    return Response(content=body, status_code=status, media_type="application/json", headers=hdrs)


def _traffic_response(request: Request, data: Any) -> Response:
    # Use the actual bytes as validator input, independent of signed canonical JSON.
    body = json_bytes(data)
    etag = bundles.etag_for(body)
    headers = {"ETag": etag, "Cache-Control": "private, no-cache"}
    if _etag_matches(request.headers.get("if-none-match"), etag):
        return Response(status_code=304, headers=headers)
    return Response(content=body, media_type="application/json", headers=headers)


def _replayed(request: Request, receipt: Receipt) -> Response:
    headers = {"Idempotent-Replayed": "true"}
    if receipt.status == 201:
        headers["Location"] = f"/api/v1/devices/{receipt.body['id']}"
    return _json_ok(request, receipt.body, status=receipt.status, headers=headers, etag=receipt.etag,
                    cache="private, no-cache" if receipt.status == 201 else "no-store")


def _idempotency_retention(runtime: Runtime) -> int:
    return int(runtime.settings.retention.idempotency_hours) * 3600


def _session_cookie(token: str, max_age: int) -> str:
    return (
        f"{SESSION_COOKIE}={token}; Max-Age={int(max_age)}; Path=/; HttpOnly; Secure; SameSite=Strict"
    )


def _clear_cookie() -> str:
    return f"{SESSION_COOKIE}=; Max-Age=0; Path=/; HttpOnly; Secure; SameSite=Strict"


async def _read_json(request: Request, runtime: Runtime, *, allow_empty: bool = False, require_json: bool = True) -> dict[str, Any]:
    raw = await request.body()
    if len(raw) > int(runtime.settings.server.max_body_bytes):
        raise ProblemError("payload_too_large", "request body exceeds server.max_body_bytes")
    if not raw or not raw.strip():
        if allow_empty:
            return {}
        raise ProblemError("invalid_request", "a JSON object body is required")
    if require_json:
        ctype = (request.headers.get("content-type") or "").split(";")[0].strip().lower()
        if ctype != "application/json":
            raise ProblemError("unsupported_media_type", "Content-Type must be application/json")
    try:
        data = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise ProblemError("invalid_request", "malformed JSON body") from exc
    if not isinstance(data, dict):
        raise ProblemError("invalid_request", "request body must be a JSON object")
    return data


def _check_origin(request: Request, runtime: Runtime) -> None:
    origin = request.headers.get("origin")
    if origin != runtime.settings.server.public_origin:
        raise ProblemError("origin_mismatch", "Origin header must equal server.public_origin")


def _check_csrf(request: Request, ctx: dict[str, Any]) -> None:
    supplied = request.headers.get("x-csrf-token")
    if not supplied or not hmac.compare_digest(supplied.encode("utf-8"), ctx["csrf"].encode("ascii")):
        raise ProblemError("csrf_failed", "missing or invalid X-CSRF-Token")


def _check_write_headers(request: Request, runtime: Runtime, ctx: dict[str, Any]) -> None:
    _check_origin(request, runtime)
    if request.method in ("POST", "PUT", "PATCH"):
        ctype = (request.headers.get("content-type") or "").split(";")[0].strip().lower()
        if ctype != "application/json":
            raise ProblemError("unsupported_media_type", "Content-Type must be application/json")
    _check_csrf(request, ctx)


def _require_auth(
    request: Request,
    runtime: Runtime,
    *,
    write: bool = False,
    fresh: bool = False,
    now: int | None = None,
    activity: bool = True,
) -> dict[str, Any]:
    ts = _now() if now is None else now
    token = request.cookies.get(SESSION_COOKIE)
    ctx = auth.bound_session(runtime, token, _source_ip(request), ts, _rid(request))
    if ctx is None:
        if token:
            raise ProblemError("session_invalid", "session is invalid or expired")
        raise ProblemError("unauthenticated", "authentication is required")
    if write:
        _check_write_headers(request, runtime, ctx)
    if fresh and not auth.session_is_fresh(ctx["session"], ts):
        raise ProblemError("fresh_login_required", "this operation requires a fresh password+TOTP session")
    if activity:
        auth.record_session_activity(runtime, ctx, ts)
    return ctx


def _require_egress_service(request: Request, runtime: Runtime) -> None:
    expected = runtime.secrets.read_egress_service_token()
    if not ops.bearer_ok(request.headers.get("authorization"), expected):
        raise ProblemError("service_auth_failed", "a valid egress service bearer token is required")


def _require_ops_service(request: Request, runtime: Runtime) -> None:
    expected = runtime.secrets.read_ops_token()
    if not ops.bearer_ok(request.headers.get("authorization"), expected):
        raise ProblemError("service_auth_failed", "a valid ops bearer token is required")


def _source_ip(request: Request) -> str | None:
    return getattr(request.state, "source_ip", None)


def _https(runtime: Runtime) -> bool:
    return runtime.settings.server.public_origin.startswith("https://")


# ---------------------------------------------------------------------------
# Vhost / listener gate middleware
# ---------------------------------------------------------------------------


def _xff_rightmost(header_value: str | None) -> str | None:
    if not header_value:
        return None
    parts = [p.strip() for p in header_value.split(",") if p.strip()]
    if not parts:
        return None
    candidate = parts[-1]
    if len(candidate) > 64:
        return None
    return candidate


class FrontMiddleware:
    """Pure ASGI gate: listener/vhost routing, quarantine, freeze, security headers."""

    def __init__(self, app, runtime: Runtime, listener: str) -> None:
        self.app = app
        self.runtime = runtime
        self.listener = listener

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        path = scope.get("path", "/")
        method = scope.get("method", "GET").upper()
        headers: dict[str, str] = {}
        for raw_name, raw_value in scope.get("headers", []):
            name = raw_name.decode("latin-1").lower()
            value = raw_value.decode("latin-1")
            if name in headers:
                headers[name] = headers[name] + "," + value
            else:
                headers[name] = value
        rid = uuid.uuid4().hex
        state = scope.setdefault("state", {})
        state["request_id"] = rid
        state.pop("error_code", None)
        log_method = safe_method(method)
        started = time.perf_counter_ns()
        logged = False

        def emit_access(status: int) -> None:
            nonlocal logged
            if logged:
                return
            logged = True
            try:
                if not self.runtime.settings.logging.access_log:
                    return
                log_access(
                    request_id=rid,
                    route=route_template(scope),
                    method=log_method,
                    status=status,
                    duration_ms=(time.perf_counter_ns() - started) / 1_000_000,
                    error_code=state.get("error_code"),
                )
            except Exception:
                return

        async def observe_send(message):
            if message["type"] == "http.response.start":
                try:
                    status = int(message.get("status", 500))
                except (TypeError, ValueError):
                    status = 500
                emit_access(status)
            await send(message)

        host = (headers.get("host") or "").strip().lower()
        if self.listener == "uds" and host.endswith(":443"):
            host = host[:-4]
        if self.listener == "uds" and host.endswith(":80"):
            host = host[:-3]
        vhost, problem = self._decide(path, method, headers, host, state)
        if problem is not None:
            state["error_code"] = problem["code"]
            await self._send_problem(observe_send, problem, path, rid)
            return

        async def send_wrapper(message):
            if message["type"] == "http.response.start":
                hdrs = list(message.get("headers", []))
                existing = {k.lower() for k, _ in hdrs}
                extra = [
                    (b"x-request-id", rid.encode("latin-1")),
                    (b"x-content-type-options", b"nosniff"),
                    (b"referrer-policy", b"no-referrer"),
                    (b"x-frame-options", b"DENY"),
                ]
                for key, value in extra:
                    if key not in existing:
                        hdrs.append((key, value))
                message = {**message, "headers": hdrs}
            await observe_send(message)

        try:
            with request_log_context(request_id=rid, method=log_method):
                await self.app(scope, receive, send_wrapper)
        except Exception:
            if not logged:
                state["error_code"] = "internal_error"
                emit_access(500)
            raise

    def _decide(self, path: str, method: str, headers: dict[str, str], host: str, state: dict[str, Any]):
        runtime = self.runtime
        listener = self.listener
        safe = method in SAFE_METHODS
        if listener == "egress":
            state["vhost"] = "egress"
            state["source_ip"] = None
            if path in EGRESS_PATHS:
                if method != "POST":
                    return "egress", {"status": 405, "code": "method_not_allowed"}
                if path != "/internal/v1/egress/auth":
                    if runtime.is_quarantined():
                        return "egress", {"status": 503, "code": "restore_quarantined"}
                    if ops.active_freeze(runtime) is not None:
                        return "egress", {"status": 503, "code": "maintenance_in_progress", "retry_after": 5}
                return "egress", None
            return "egress", {"status": 404, "code": "not_found"}

        if listener == "ops":
            state["vhost"] = "ops"
            state["source_ip"] = None
            if path in ("/healthz", "/readyz", "/metrics"):
                if method not in ("GET", "HEAD"):
                    return "ops", {"status": 405, "code": "method_not_allowed"}
                return "ops", None
            if path in OPS_PATHS:
                if method != "POST":
                    return "ops", {"status": 405, "code": "method_not_allowed"}
                if runtime.is_quarantined():
                    return "ops", {"status": 503, "code": "restore_quarantined"}
                return "ops", None
            return "ops", {"status": 404, "code": "not_found"}

        server = runtime.settings.server
        admin_host = urlsplit(server.public_origin).netloc.lower()
        portal_host = urlsplit(server.portal_origin).netloc.lower()
        internal_host = urlsplit(server.internal_origin).netloc.lower()
        if host == admin_host:
            vhost = "admin"
        elif host == portal_host:
            vhost = "portal"
        elif host == internal_host:
            vhost = "internal"
        else:
            return None, {"status": 404, "code": "not_found"}
        state["vhost"] = vhost
        state["source_ip"] = _xff_rightmost(headers.get("x-forwarded-for")) or "127.0.0.1"
        quarantined = runtime.is_quarantined()

        if vhost == "admin":
            if not path.startswith("/api/v1/"):
                return vhost, {"status": 404, "code": "not_found"}
            if path.startswith("/api/v1/bootstrap") or path == "/api/v1/well-known/mesh":
                return vhost, {"status": 404, "code": "not_found"}
            if quarantined and path != "/api/v1/restore/status":
                return vhost, {"status": 503, "code": "restore_quarantined"}
            if not safe and ops.active_freeze(runtime) is not None:
                return vhost, {"status": 503, "code": "maintenance_in_progress", "retry_after": 5}
            return vhost, None

        if vhost == "portal":
            if path.startswith("/sub/") and path.count("/") == 2 and len(path) > len("/sub/"):
                if method not in ("GET", "HEAD"):
                    return vhost, {"status": 405, "code": "method_not_allowed"}
                if quarantined:
                    return vhost, {"status": 503, "code": "restore_quarantined"}
                return vhost, None
            if path.startswith("/usage/") and path.count("/") == 2 and len(path) > len("/usage/"):
                if method not in ("GET", "HEAD"):
                    return vhost, {"status": 405, "code": "method_not_allowed"}
                if quarantined:
                    return vhost, {"status": 503, "code": "restore_quarantined"}
                return vhost, None
            if path == "/api/v1/well-known/mesh":
                if method not in ("GET", "HEAD"):
                    return vhost, {"status": 405, "code": "method_not_allowed"}
                return vhost, None
            if path.startswith("/api/v1/bootstrap/"):
                token = path[len("/api/v1/bootstrap/") :]
                if method != "GET" or not HEX32_RE.fullmatch(token):
                    return vhost, {"status": 404, "code": "not_found"}
                if quarantined:
                    return vhost, {"status": 503, "code": "restore_quarantined"}
                return vhost, None
            return vhost, {"status": 404, "code": "not_found"}

        # internal vhost
        if path == "/internal/v1/host-policy":
            if method != "GET":
                return vhost, {"status": 405, "code": "method_not_allowed"}
            return vhost, None
        if path in EGRESS_PATHS:
            if method != "POST":
                return vhost, {"status": 405, "code": "method_not_allowed"}
            if path != "/internal/v1/egress/auth":
                if quarantined:
                    return vhost, {"status": 503, "code": "restore_quarantined"}
                if ops.active_freeze(runtime) is not None:
                    return vhost, {"status": 503, "code": "maintenance_in_progress", "retry_after": 5}
            return vhost, None
        return vhost, {"status": 404, "code": "not_found"}

    async def _send_problem(self, send, problem: dict[str, Any], path: str, rid: str) -> None:
        status = int(problem["status"])
        code = problem["code"]
        headers = [(b"content-type", b"application/problem+json"), (b"cache-control", b"no-store")]
        retry_after = problem.get("retry_after")
        if retry_after:
            headers.append((b"retry-after", str(int(retry_after)).encode("ascii")))
        headers.append((b"x-request-id", rid.encode("ascii")))
        body = problem_payload(code, instance=path, request_id=rid, retry_after_s=retry_after)
        payload = canonical_bytes(body)
        headers.append((b"content-length", str(len(payload)).encode("ascii")))
        await send({"type": "http.response.start", "status": status, "headers": headers})
        await send({"type": "http.response.body", "body": payload})


# ---------------------------------------------------------------------------
# App factory
# ---------------------------------------------------------------------------


def create_app(runtime: Runtime, listener: str = "uds") -> FastAPI:
    if listener not in ("uds", "egress", "ops"):
        raise ValueError("listener must be uds, egress, or ops")
    app = FastAPI(
        title="OwnMesh control plane", version=__version__, docs_url=None, redoc_url=None, openapi_url=None,
        lifespan=control_lifespan if listener == "uds" else None,
    )
    app.router.redirect_slashes = False
    app.state.runtime = runtime
    app.state.listener = listener
    app.add_middleware(FrontMiddleware, runtime=runtime, listener=listener)

    def _mark_error(request: Request, code: str) -> None:
        state = request.scope.setdefault("state", {})
        state["error_code"] = code

    # -- exception handlers --------------------------------------------------------
    @app.exception_handler(ProblemError)
    async def _problem_error(request: Request, exc: ProblemError):
        _mark_error(request, exc.code)
        return problem_response(exc, instance=request.url.path, request_id=_rid(request))

    @app.exception_handler(StarletteHTTPException)
    async def _http_error(request: Request, exc: StarletteHTTPException):
        code = {404: "not_found", 405: "method_not_allowed", 413: "payload_too_large"}.get(
            exc.status_code, "invalid_request"
        )
        _mark_error(request, code)
        body = problem_payload(code, instance=request.url.path, request_id=_rid(request))
        return Response(
            status_code=exc.status_code,
            content=canonical_bytes(body),
            media_type="application/problem+json",
            headers={"Cache-Control": "no-store"},
        )

    @app.exception_handler(RequestValidationError)
    async def _validation_error(request: Request, exc: RequestValidationError):
        _mark_error(request, "validation_failed")
        body = problem_payload(
            "validation_failed",
            instance=request.url.path,
            request_id=_rid(request),
            errors=[{"pointer": "/", "code": "invalid", "detail": "validation failed"}],
        )
        return Response(
            status_code=422,
            content=canonical_bytes(body),
            media_type="application/problem+json",
            headers={"Cache-Control": "no-store"},
        )

    @app.exception_handler(Exception)
    async def _unhandled(request: Request, exc: Exception):
        _mark_error(request, "internal_error")
        log_application_event(
            "error",
            "unhandled_error",
            "unhandled control-plane error",
            request_id=_rid(request),
            error_code="internal_error",
            outcome="error",
            route=route_template(request.scope),
            method=safe_method(request.scope.get("method", "GET")),
        )
        body = problem_payload("internal_error", instance=request.url.path, request_id=_rid(request))
        return Response(
            status_code=500,
            content=canonical_bytes(body),
            media_type="application/problem+json",
            headers={"Cache-Control": "no-store"},
        )

    # =====================================================================
    # Admin vhost: session / auth
    # =====================================================================

    def _session_payload(runtime: Runtime, ctx: dict[str, Any] | None, now: int) -> dict[str, Any]:
        totp_required = runtime.secrets.read_totp_text() is not None
        if ctx is None:
            return {
                "authenticated": False,
                "totp_required": totp_required,
                "https": _https(runtime),
                "fresh": False,
                "fresh_until": None,
            }
        session = ctx["session"]
        device = ctx["device"]
        fresh = auth.session_is_fresh(session, now)
        fresh_until_value = session["fresh_until"]
        return {
            "authenticated": True,
            "csrf": ctx["csrf"],
            "device": {"id": device["id"], "name": device["name"], "kind": device["kind"], "status": device["status"]},
            "totp_required": totp_required,
            "https": _https(runtime),
            "fresh": fresh,
            "fresh_until": iso(int(fresh_until_value)) if fresh_until_value is not None else None,
            "session": {"id": session["id"], "expires_at": iso(int(session["expires_at"]))},
        }

    @app.get("/api/v1/session")
    async def get_session(request: Request) -> Response:
        runtime: Runtime = request.app.state.runtime
        ts = _now()
        token = request.cookies.get(SESSION_COOKIE)
        ctx = auth.bound_session(runtime, token, _source_ip(request), ts, _rid(request))
        if ctx is not None:
            auth.record_session_activity(runtime, ctx, ts)
        return _json_ok(request, _session_payload(runtime, ctx, ts), cache="no-store")

    async def _password_session(request: Request, device: dict, body: dict, *, step_up: bool) -> dict:
        # One memory-hard check at a time. Include the failure budget in that
        # interval so queued attempts see their predecessor's committed result.
        async with runtime.password_checks:
            ts = _now()
            retry = auth.login_blocked(runtime, device["id"], ts)
            if retry is not None:
                raise ProblemError("rate_limited", "too many failed login or step-up attempts", retry_after_s=retry)
            # Cancellation cannot stop an in-progress hash. Keep its slot until
            # the worker returns, including if the caller is cancelled again.
            check = asyncio.create_task(
                run_in_threadpool(auth.verify_admin_credentials, runtime, body.get("password"), body.get("code"), ts)
            )
            cancelled = None
            while not check.done():
                try:
                    await asyncio.shield(check)
                except asyncio.CancelledError as exc:
                    cancelled = exc
            upgrade = check.result()

            # Device, session and maintenance state may change during verification.
            ts = _now()
            if cancelled is not None:
                # Charge a failed attempt even when the caller abandoned its reply.
                if not upgrade["ok"] and not runtime.is_quarantined() and not ops.active_freeze(runtime, ts):
                    context = "step-up" if step_up else "login"
                    auth.record_login_failure(runtime, device["id"], ts, context=context, reason=upgrade["reason"])
                raise cancelled
            if runtime.is_quarantined():
                raise ProblemError("restore_quarantined")
            if ops.active_freeze(runtime, ts):
                raise ProblemError("maintenance_in_progress", retry_after_s=5)
            if step_up:
                ctx = _require_auth(request, runtime, write=True, now=ts, activity=False)
                return auth.step_up_session(runtime, ctx["session"], ctx["device"], upgrade, now=ts, request_id=_rid(request))

            ip = _source_ip(request)
            current = auth.resolve_source_device(runtime, ip)
            if current is None or current["id"] != device["id"]:
                raise ProblemError("source_not_enrolled", "source address is not an enrolled active device")
            if not upgrade["ok"]:
                auth.record_login_failure(runtime, device["id"], ts, context="login", reason=upgrade["reason"])
                raise ProblemError("invalid_credentials", "invalid credentials")
            try:
                return auth.create_password_session(runtime, current, upgrade, source_addr=ip, now=ts, request_id=_rid(request))
            except auth.TotpRace:
                auth.record_login_failure(runtime, device["id"], ts, context="login", reason="totp_replay")
                raise ProblemError("invalid_credentials", "invalid credentials") from None

    @app.post("/api/v1/session")
    async def post_session(request: Request) -> Response:
        runtime: Runtime = request.app.state.runtime
        ts = _now()
        rid = _rid(request)
        ip = _source_ip(request)
        body = await _read_json(request, runtime)
        extra = set(body) - {"password", "code", "proof"}
        if extra:
            raise ProblemError("invalid_request", f"unknown fields: {sorted(extra)}")
        with runtime.db.read() as conn:
            src = auth._device_by_source_ip(conn, ip)
        if src is None:
            with runtime.db.write() as conn:
                append_audit(
                    conn,
                    actor_type="admin",
                    actor_id=None,
                    action="login-failure",
                    target=None,
                    result="failed",
                    detail={"reason": "source_not_enrolled"},
                    request_id=rid,
                    source_addr=ip,
                    now=ts,
                )
            raise ProblemError("source_not_enrolled", "source address is not an enrolled active device")
        proof = body.get("proof")
        if proof is not None:
            if not isinstance(proof, dict) or set(proof) != {"nonce", "public", "signature"}:
                raise ProblemError("invalid_request", "proof must contain nonce, public and signature")
            created = auth.login_with_proof(
                runtime,
                src,
                proof["nonce"],
                proof["public"],
                proof["signature"],
                now=ts,
                request_id=rid,
                source_addr=ip,
            )
            fresh = False
            fresh_until = None
        else:
            created = await _password_session(request, src, body, step_up=False)
            fresh = True
            fresh_until = iso(int(created["fresh_until"])) if created["fresh_until"] is not None else None
        result = {
            "authenticated": True,
            "csrf": created["csrf"],
            "device": {"id": src["id"], "name": src["name"], "kind": src["kind"]},
            "expires_at": iso(int(created["expires_at"])),
            "fresh": fresh,
            "fresh_until": fresh_until,
        }
        headers = {"Set-Cookie": _session_cookie(created["token"], int(runtime.settings.security.session_ttl_s))}
        return _json_ok(request, result, headers=headers, cache="no-store")

    @app.post("/api/v1/session/step-up")
    async def post_step_up(request: Request) -> Response:
        runtime: Runtime = request.app.state.runtime
        ts = _now()
        token = request.cookies.get(SESSION_COOKIE)
        ctx = auth.bound_session(runtime, token, _source_ip(request), ts, _rid(request))
        if ctx is None:
            # Only an actually invalid/expired session yields 401 from step-up.
            raise ProblemError("session_invalid", "session is invalid or expired")
        _check_write_headers(request, runtime, ctx)
        body = await _read_json(request, runtime, allow_empty=True)
        extra = set(body) - {"password", "code"}
        if extra:
            raise ProblemError("invalid_request", f"unknown fields: {sorted(extra)}")
        result = await _password_session(request, ctx["device"], body, step_up=True)
        return _json_ok(request, {"fresh": True, "fresh_until": result["fresh_until"]}, cache="no-store")

    @app.delete("/api/v1/session")
    async def delete_session(request: Request) -> Response:
        runtime: Runtime = request.app.state.runtime
        ts = _now()
        ctx = _require_auth(request, runtime, write=True, now=ts, activity=False)
        with runtime.db.write() as conn:
            conn.execute(
                update(schema.sessions).where(schema.sessions.c.id == ctx["session"]["id"]).values(revoked_at=ts)
            )
            append_audit(
                conn,
                actor_type="device",
                actor_id=ctx["device"]["id"],
                action="logout",
                target=ctx["session"]["id"],
                result="ok",
                detail={},
                request_id=_rid(request),
                now=ts,
            )
        return Response(status_code=204, headers={"Set-Cookie": _clear_cookie(), "Cache-Control": "no-store"})

    @app.get("/api/v1/sessions")
    async def list_sessions(request: Request) -> Response:
        runtime: Runtime = request.app.state.runtime
        ts = _now()
        ctx = _require_auth(request, runtime, now=ts)
        with runtime.db.read() as conn:
            rows = conn.execute(
                select(schema.sessions)
                .where(
                    schema.sessions.c.device_id == ctx["device"]["id"],
                    schema.sessions.c.revoked_at.is_(None),
                    schema.sessions.c.expires_at > ts,
                )
                .order_by(schema.sessions.c.created_at.desc())
            ).all()
            items = []
            for row in rows:
                m = row._mapping
                fresh = m["fresh_until"] is not None and int(m["fresh_until"]) > ts
                items.append(
                    {
                        "id": m["id"],
                        "address": m["source_addr"],
                        "device": ctx["device"]["name"],
                        "device_id": m["device_id"],
                        "kind": m["auth_method"],
                        "created_at": iso(int(m["created_at"])),
                        "last_used_at": iso(int(m["last_used_at"])),
                        "fresh": fresh,
                        "fresh_until": iso(int(m["fresh_until"])) if fresh else None,
                        "current": m["id"] == ctx["session"]["id"],
                    }
                )
        data = {
            "sessions": items,
            "totp_enabled": runtime.secrets.read_totp_text() is not None,
            "https": _https(runtime),
        }
        return _json_ok(request, data, cache="no-store")

    @app.delete("/api/v1/sessions/{session_id}")
    async def delete_session_by_id(session_id: str, request: Request) -> Response:
        runtime: Runtime = request.app.state.runtime
        ts = _now()
        ctx = _require_auth(request, runtime, write=True, now=ts)
        with runtime.db.write() as conn:
            row = conn.execute(select(schema.sessions).where(schema.sessions.c.id == session_id)).first()
            if row is None or row._mapping["device_id"] != ctx["device"]["id"]:
                raise ProblemError("not_found", "session does not exist")
            if row._mapping["revoked_at"] is None:
                conn.execute(update(schema.sessions).where(schema.sessions.c.id == session_id).values(revoked_at=ts))
            append_audit(
                conn,
                actor_type="device",
                actor_id=ctx["device"]["id"],
                action="session-revoke",
                target=session_id,
                result="ok",
                detail={},
                request_id=_rid(request),
                now=ts,
            )
        headers = {"Cache-Control": "no-store"}
        if session_id == ctx["session"]["id"]:
            headers["Set-Cookie"] = _clear_cookie()
        return Response(status_code=204, headers=headers)

    # -- trusted devices -----------------------------------------------------------
    def _trusted_keys_response(runtime: Runtime, ctx: dict[str, Any]) -> dict[str, Any]:
        with runtime.db.read() as conn:
            rows = conn.execute(
                select(schema.device_keys)
                .where(
                    schema.device_keys.c.device_id == ctx["device"]["id"],
                    schema.device_keys.c.revoked_at.is_(None),
                )
                .order_by(schema.device_keys.c.created_at, schema.device_keys.c.id)
            ).all()
        keys = []
        for row in rows:
            m = row._mapping
            keys.append(
                {
                    "id": m["id"],
                    "device": ctx["device"]["name"],
                    "device_id": m["device_id"],
                    "kind": m["kind"],
                    # A device can have more than one browser and a native app
                    # with the same label. Match a local signer without exporting the key.
                    "public_point_sha256": hashlib.sha256(m["public_point"]).hexdigest(),
                    "label": m["label"],
                    "created_at": iso(int(m["created_at"])),
                    "last_used_at": iso(int(m["last_used_at"])) if m["last_used_at"] is not None else None,
                }
            )
        return {"keys": keys, "limit": int(runtime.settings.security.max_trusted_keys)}

    @app.get("/api/v1/trusted-devices")
    @app.get("/api/v1/pairing")
    async def list_trusted_devices(request: Request) -> Response:
        runtime: Runtime = request.app.state.runtime
        ts = _now()
        ctx = _require_auth(request, runtime, now=ts)
        data = _trusted_keys_response(runtime, ctx)
        with runtime.db.read() as conn:
            rev = get_rev(conn, "policy_rev")
        return _json_ok(request, data, cache="private, no-cache", revision=rev)

    @app.delete("/api/v1/trusted-devices/{key_id}")
    @app.delete("/api/v1/pairing/{key_id}")
    async def delete_trusted_device(key_id: str, request: Request) -> Response:
        runtime: Runtime = request.app.state.runtime
        ts = _now()
        ctx = _require_auth(request, runtime, write=True, fresh=True, now=ts)
        with runtime.db.write() as conn:
            row = conn.execute(select(schema.device_keys).where(schema.device_keys.c.id == key_id)).first()
            if row is None or row._mapping["device_id"] != ctx["device"]["id"]:
                raise ProblemError("not_found", "trusted key does not exist")
            auth.revoke_trusted_key(runtime, conn, key_id, ts, _rid(request))
        return Response(status_code=204, headers={"Cache-Control": "no-store"})

    # =====================================================================
    # Pairing challenges / registration / trusted-key login
    # =====================================================================

    @app.post("/api/v1/pairing/challenge")
    async def pairing_challenge(request: Request) -> Response:
        runtime: Runtime = request.app.state.runtime
        ts = _now()
        rid = _rid(request)
        ip = _source_ip(request)
        body = await _read_json(request, runtime)
        extra = set(body) - {"purpose", "target", "challenge", "sshPublic"}
        if extra:
            raise ProblemError("validation_failed", f"unknown fields: {sorted(extra)}")
        purpose = body.get("purpose")
        if purpose == "login":
            with runtime.db.read() as conn:
                src = auth._device_by_source_ip(conn, ip)
            if src is None:
                raise ProblemError("source_not_enrolled", "source address is not an enrolled active device")
            device = src
            suffix = ""
        elif purpose == "register":
            ctx = _require_auth(request, runtime, write=True, fresh=True, now=ts)
            device = ctx["device"]
            ssh_public = body.get("sshPublic")
            if ssh_public is not None:
                auth.decode_p256_point(ssh_public, field="sshPublic")
            suffix = auth.register_suffix(ssh_public if isinstance(ssh_public, str) else None)
        elif purpose == "desktop-password":
            ctx = _require_auth(request, runtime, write=True, now=ts)
            device = ctx["device"]
            target_ref = body.get("target")
            challenge = body.get("challenge")
            if not isinstance(target_ref, str) or not target_ref:
                raise ProblemError("validation_failed", "target is required for desktop-password challenges")
            if not isinstance(challenge, str) or not CHALLENGE_HEX_RE.fullmatch(challenge):
                raise ProblemError("validation_failed", "challenge must be 32-64 lowercase hex characters")
            with runtime.db.read() as conn:
                target = devices.get_device_row(conn, target_ref)
                eligible = devices.target_eligible(conn, target) if target is not None else False
            if target is None or not eligible:
                raise ProblemError("permission_denied", "target is not an active pinned target")
            suffix = auth.desktop_password_suffix(target["id"], challenge)
        else:
            raise ProblemError("validation_failed", "purpose must be login, register, or desktop-password")
        result = auth.create_challenge(runtime, device=device, purpose=purpose, suffix=suffix, now=ts, request_id=rid)
        return _json_ok(request, result, cache="no-store")

    @app.post("/api/v1/pairing")
    async def pairing(request: Request) -> Response:
        runtime: Runtime = request.app.state.runtime
        ts = _now()
        rid = _rid(request)
        ip = _source_ip(request)
        body = await _read_json(request, runtime)
        purpose = body.get("purpose")
        if purpose == "login":
            extra = set(body) - {"purpose", "nonce", "public", "signature"}
            if extra:
                raise ProblemError("validation_failed", f"unknown fields: {sorted(extra)}")
            with runtime.db.read() as conn:
                src = auth._device_by_source_ip(conn, ip)
            if src is None:
                raise ProblemError("source_not_enrolled", "source address is not an enrolled active device")
            created = auth.login_with_proof(
                runtime,
                src,
                body.get("nonce"),
                body.get("public"),
                body.get("signature"),
                now=ts,
                request_id=rid,
                source_addr=ip,
            )
            result = {
                "authenticated": True,
                "csrf": created["csrf"],
                "device": {"id": src["id"], "name": src["name"], "kind": src["kind"]},
                "expires_at": iso(int(created["expires_at"])),
                "fresh": False,
                "fresh_until": None,
            }
            headers = {"Set-Cookie": _session_cookie(created["token"], int(runtime.settings.security.session_ttl_s))}
            return _json_ok(request, result, cache="no-store", headers=headers)
        if purpose == "register":
            extra = set(body) - {"purpose", "nonce", "public", "signature", "sshPublic", "label"}
            if extra:
                raise ProblemError("validation_failed", f"unknown fields: {sorted(extra)}")
            ctx = _require_auth(request, runtime, write=True, fresh=True, now=ts)
            result = auth.register_trusted_key(
                runtime,
                ctx["device"],
                nonce=body.get("nonce"),
                public=body.get("public"),
                signature=body.get("signature"),
                ssh_public=body.get("sshPublic"),
                label=body.get("label"),
                now=ts,
                request_id=rid,
            )
            return _json_ok(request, result, status=201, cache="no-store")
        raise ProblemError("validation_failed", "purpose must be login or register")

    # =====================================================================
    # Restore status / overview
    # =====================================================================

    @app.get("/api/v1/restore/status")
    async def restore_status(request: Request) -> Response:
        runtime: Runtime = request.app.state.runtime
        data = ops.restore_status(runtime.db, env_override=runtime.restore_env)
        data["quarantined"] = runtime.is_quarantined()
        return _json_ok(request, data, cache="no-store")

    @app.get("/api/v1/traffic")
    async def get_traffic(request: Request) -> Response:
        await asyncio.to_thread(_require_auth, request, runtime)
        params = request.query_params
        if set(params) - {"range", "source", "device"} or len(params.multi_items()) != len(params):
            raise ProblemError("invalid_request", "unknown or repeated traffic filter")
        snapshot = await asyncio.to_thread(
            traffic.query, runtime, params.get("range", "live"), params.get("source", "all"), params.get("device")
        )
        return _traffic_response(request, snapshot)

    @app.get("/api/v1/traffic/stream", response_class=TrafficResponse, status_code=200)
    async def traffic_stream(request: Request) -> Response:
        ctx = await asyncio.to_thread(_require_auth, request, runtime)
        ids = request.headers.getlist("last-event-id")
        if request.query_params or len(ids) > 1:
            raise ProblemError("invalid_request", "stream does not accept filters or duplicate event IDs")
        return await TrafficResponse.prepare(runtime, ctx, ids[0] if ids else None)

    @app.get("/api/v1/overview")
    async def overview(request: Request) -> Response:
        runtime: Runtime = request.app.state.runtime
        ts = _now()
        _require_auth(request, runtime, now=ts)
        with runtime.db.read() as conn:
            counts = {status: 0 for status in ("pending", "active", "disabled", "revoked")}
            for row in conn.execute(
                select(schema.devices.c.status).where(schema.devices.c.status != "revoked")
            ).all():
                counts[row[0]] = counts.get(row[0], 0) + 1
            inv_rev = get_rev(conn, "inventory_rev")
            eg = egress.egress_state(conn)
            audit_rows = conn.execute(
                select(schema.audit_log).order_by(schema.audit_log.c.seq.desc()).limit(10)
            ).all()
        activity = [
            {
                "seq": r._mapping["seq"],
                "at": iso(int(r._mapping["at"])),
                "actor_type": r._mapping["actor_type"],
                "actor_id": r._mapping["actor_id"],
                "action": r._mapping["action"],
                "target": r._mapping["target"],
                "result": r._mapping["result"],
            }
            for r in audit_rows
        ]
        summary = traffic.overview(runtime, now=ts)
        collector = "unavailable" if not summary["available"] else ("degraded" if summary["stale"] else "ok")
        data = {
            "collected_at": iso(ts),
            "services": [
                {"id": "headscale", "status": runtime.headscale.status},
                {"id": "egress", "status": eg["phase"]},
                {"id": "traffic_collector", "status": collector},
                {"id": "database", "status": "ok"},
            ],
            "egress": {
                "phase": eg["phase"],
                "registered_at": iso(int(eg["registered_at"])) if eg.get("registered_at") else None,
                "metrics_url": eg.get("metrics_url"),
                "selected_pin": eg.get("spki_sha256"),
            },
            "traffic": summary,
            "inventory": {"revision": inv_rev, "stale": False, "counts": counts},
            "activity": activity,
        }
        return _traffic_response(request, data)

    # =====================================================================
    # Devices
    # =====================================================================

    @app.get("/api/v1/devices")
    async def list_devices(request: Request) -> Response:
        runtime: Runtime = request.app.state.runtime
        ts = _now()
        ctx = _require_auth(request, runtime, now=ts)
        with runtime.db.read() as conn:
            listed = devices.list_devices(runtime, conn, ctx["device"]["id"])
            inv_rev = get_rev(conn, "inventory_rev")
        data = {"devices": listed, "inventory": {"revision": inv_rev, "stale": False}, "activity": []}
        return _json_ok(request, data, cache="private, no-cache", revision=inv_rev)

    async def _create_device(request: Request) -> Response:
        runtime: Runtime = request.app.state.runtime
        ts = _now()
        ctx = _require_auth(request, runtime, write=True, fresh=True, now=ts)
        body = await _read_json(request, runtime)
        operation = Mutation.for_request(
            request, ctx["device"]["id"], body, ts, retention_s=_idempotency_retention(runtime)
        )
        with runtime.db.write() as conn:
            if receipt := operation.claim(conn):
                return _replayed(request, receipt)
            created = devices.create_device(runtime, conn, body, ts, _rid(request))
            etag = _api_etag(get_rev(conn, "policy_rev"), canonical_bytes(created))
            operation.complete(conn, created, status=201, etag=etag)
        return _json_ok(
            request,
            created,
            status=201,
            headers={"Location": f"/api/v1/devices/{created['id']}"},
            cache="private, no-cache",
            etag=etag,
        )

    app.add_api_route("/api/v1/devices", _create_device, methods=["POST"])

    def _device_etag(runtime: Runtime, conn, device: dict[str, Any], caller_id: str) -> str:
        data = devices.device_to_json(runtime, conn, device, caller_id=caller_id, online=runtime.device_online(device))
        return _api_etag(get_rev(conn, "policy_rev"), canonical_bytes(data))

    @app.get("/api/v1/devices/{device}")
    async def get_device(device: str, request: Request) -> Response:
        runtime: Runtime = request.app.state.runtime
        ts = _now()
        ctx = _require_auth(request, runtime, now=ts)
        with runtime.db.read() as conn:
            row = devices.get_device_row(conn, device)
            if row is None:
                raise ProblemError("not_found", "device not found")
            data = devices.device_to_json(runtime, conn, row, caller_id=ctx["device"]["id"], online=runtime.device_online(row))
            rev = get_rev(conn, "policy_rev")
        return _json_ok(request, data, cache="private, no-cache", revision=rev)

    @app.get("/api/v1/devices/{device}/host-agent-config")
    async def get_host_agent_config(device: str, request: Request) -> Response:
        runtime: Runtime = request.app.state.runtime
        ts = _now()
        _require_auth(request, runtime, now=ts)
        params = request.query_params
        if set(params) - {"platform", "files_root", "resolve_internal"} or len(params.multi_items()) != len(params):
            raise ProblemError("invalid_request", "unknown or repeated host config parameter")
        if params.get("resolve_internal") not in (None, "1"):
            raise ProblemError("invalid_request", "resolve_internal must be 1 when provided")
        with runtime.db.read() as conn:
            row = devices.get_device_row(conn, device)
            if row is None:
                raise ProblemError("not_found", "device not found")
            data = host_agent_config.render(
                runtime, conn, row, platform=params.get("platform"), files_root=params.get("files_root"),
                resolve_internal="resolve_internal" in params,
            )
        # Carries a host folder path; keep it out of shared caches.
        return _json_ok(request, data, cache="no-store")

    @app.patch("/api/v1/devices/{device}")
    async def patch_device(device: str, request: Request) -> Response:
        runtime: Runtime = request.app.state.runtime
        ts = _now()
        ctx = _require_auth(request, runtime, write=True, now=ts)
        body = await _read_json(request, runtime)
        with runtime.db.write() as conn:
            row = devices.get_device_row(conn, device)
            if row is None:
                raise ProblemError("not_found", "device not found")
            if_match = request.headers.get("if-match")
            if if_match is not None:
                current_etag = _device_etag(runtime, conn, row, ctx["device"]["id"])
                if not _if_match_ok(if_match, current_etag):
                    raise ProblemError("precondition_failed", "If-Match is stale; re-read the device")
            updated = devices.patch_device(runtime, conn, row, body, ts, _rid(request))
            etag = _device_etag(runtime, conn, devices.get_device_row(conn, updated["id"]), ctx["device"]["id"])
        return _json_ok(request, updated, cache="private, no-cache", etag=etag)

    @app.delete("/api/v1/devices/{device}")
    async def delete_device(device: str, request: Request) -> Response:
        runtime: Runtime = request.app.state.runtime
        ts = _now()
        ctx = _require_auth(request, runtime, write=True, fresh=True, now=ts)
        max_body = int(runtime.settings.server.max_body_bytes)
        length_header = request.headers.get("content-length")
        if length_header is not None:
            try:
                declared_too_large = int(length_header) > max_body
            except ValueError:
                declared_too_large = False
            if declared_too_large:
                raise ProblemError("payload_too_large", "request body exceeds server.max_body_bytes")
        seen = 0
        async for chunk in request.stream():
            seen += len(chunk)
            if seen > max_body:
                raise ProblemError("payload_too_large", "request body exceeds server.max_body_bytes")
        if seen:
            raise ProblemError("invalid_request", "device deletion does not take a request body")
        operation = Mutation.for_request(
            request, ctx["device"]["id"], {}, ts, retention_s=_idempotency_retention(runtime)
        )
        with runtime.db.write() as conn:
            if receipt := operation.claim(conn):
                return _replayed(request, receipt)
            row = devices.get_device_row(conn, device)
            if row is None:
                raise ProblemError("not_found", "device not found")
            if_match = request.headers.get("if-match")
            if if_match is not None:
                current_etag = _device_etag(runtime, conn, row, ctx["device"]["id"])
                if not _if_match_ok(if_match, current_etag):
                    raise ProblemError("precondition_failed", "If-Match is stale; re-read the device")
            result = devices.action_revoke(runtime, conn, row, {"confirmation": row["name"]}, ts, _rid(request))
            operation.complete(conn, result["device"], status=202)
        return _json_ok(request, result["device"], status=202, cache="no-store")

    @app.post("/api/v1/devices/{device}/actions")
    async def device_action(device: str, request: Request) -> Response:
        runtime: Runtime = request.app.state.runtime
        ts = _now()
        rid = _rid(request)
        ctx = _require_auth(request, runtime, write=True, now=ts, activity=False)
        body = await _read_json(request, runtime)
        operation = Mutation.for_request(
            request, ctx["device"]["id"], body, ts, retention_s=_idempotency_retention(runtime)
        )
        action = body.get("action")
        if not isinstance(action, str) or action not in devices.ACTIONS:
            raise ProblemError("action_not_allowed", "unknown or unsupported device action")
        if action in devices.FRESH_ACTIONS and not auth.session_is_fresh(ctx["session"], ts):
            raise ProblemError("fresh_login_required", "this operation requires a fresh password+TOTP session")
        payload = {k: v for k, v in body.items() if k != "action"}
        if ops.active_freeze(runtime):
            raise ProblemError("maintenance_in_progress", retry_after_s=5)
        auth.record_session_activity(runtime, ctx, ts)
        handler = devices.ACTION_HANDLERS[action]
        external = False
        submission = PreauthSubmission()
        try:
            with runtime.db.write() as conn:
                if receipt := operation.claim(conn):
                    return _replayed(request, receipt)
                snapshot = devices.get_device_row(conn, device)
                if snapshot is None:
                    raise ProblemError("not_found", "device not found")
                if not devices.needs_preparation(snapshot, action):
                    result = handler(runtime, conn, snapshot, payload, ts, rid)
                    operation.complete(conn, result)
                    return _json_ok(request, result, cache="no-store")

            # The reservation commits before bounded Headscale I/O. Never
            # hold the SQLite write lock across a request to another service.
            external = True
            async with devices.prepare_action(runtime, snapshot, action, ts, submission) as prepared:
                if prepared:
                    ts = _now()
                    if runtime.is_quarantined():
                        raise ProblemError("restore_quarantined")
                    if ops.active_freeze(runtime, ts):
                        raise ProblemError("maintenance_in_progress", retry_after_s=5)
                    _require_auth(
                        request,
                        runtime,
                        write=True,
                        fresh=action in devices.FRESH_ACTIONS,
                        now=ts,
                        activity=False,
                    )
                with runtime.db.write() as conn:
                    row = devices.get_device_row(conn, device)
                    if row != snapshot:
                        raise ProblemError("conflict", "device changed during operation")
                    result = handler(runtime, conn, row, payload, ts, rid, **prepared)
                    operation.complete(conn, result)
        except BaseException as exc:
            from app.services.store import SigningUnavailable

            if external and not runtime.is_quarantined() and not ops.active_freeze(runtime):
                # A preauth POST that may have left the process can still
                # mean a key was issued even when a later step fails. A failure
                # proven to happen before that POST releases the reservation
                # and removes compensation that has no remote key to expire.
                uncertain = action == "enroll" and submission.may_have_sent
                with runtime.db.write() as conn:
                    operation.abort(conn, uncertain=uncertain)
                    if action == "enroll" and not submission.may_have_sent and submission.intent_id:
                        conn.execute(
                            delete(schema.outbox_jobs).where(
                                schema.outbox_jobs.c.id == submission.intent_id
                            )
                        )
            if isinstance(exc, SigningUnavailable):
                raise ProblemError("signing_unavailable", "signing key is unavailable") from exc
            raise
        return _json_ok(request, result, cache="no-store")

    # =====================================================================
    # Signed inventory
    # =====================================================================

    @app.get("/api/v1/inventory")
    async def get_inventory(request: Request) -> Response:
        runtime: Runtime = request.app.state.runtime
        ts = _now()
        ctx = _require_auth(request, runtime, now=ts)
        try:
            result = inventory.get_inventory(
                runtime,
                ctx["device"]["id"],
                if_none_match=request.headers.get("if-none-match"),
                now=ts,
                request_id=_rid(request),
            )
        except Exception as exc:
            from app.services.store import SigningUnavailable

            if isinstance(exc, SigningUnavailable):
                raise ProblemError("signing_unavailable", "signing key is unavailable") from exc
            raise
        etag = result["etag"]
        headers = {"ETag": etag, "Cache-Control": "private, no-cache"}
        if result["status"] == 304:
            return Response(status_code=304, headers=headers)
        return Response(content=canonical_bytes(result["envelope"]), media_type="application/json", headers=headers)

    # =====================================================================
    # Access control
    # =====================================================================

    def _access_matrix(conn) -> dict[str, Any]:
        # Only identity and eligibility affect the matrix and its If-Match digest.
        dev, target = schema.devices.c, schema.targets.c
        query = select(dev.id, dev.name, dev.kind, dev.status, target.ssh_host_fingerprint).outerjoin(
            schema.targets, dev.id == target.device_id
        )
        sources, targets = {}, {}
        for row in conn.execute(query).mappings():
            if not devices.source_eligible(row):
                continue
            ref = {"id": row["id"], "name": row["name"], "kind": row["kind"]}
            sources[row["id"]] = ref
            if row["ssh_host_fingerprint"]:
                targets[row["id"]] = ref

        access = schema.access_rules.c
        query = select(access.source_id, access.target_id, access.remote, access.files, access.clipboard).order_by(
            access.source_id, access.target_id
        )
        rules = []
        for rule in conn.execute(query).mappings():
            src = sources.get(rule["source_id"])
            tgt = targets.get(rule["target_id"])
            if src is not None and tgt is not None:
                rules.append({
                    "source": src["name"], "target": tgt["name"],
                    "source_id": src["id"], "target_id": tgt["id"],
                    **devices.grant_from_row(rule),
                })
        return {
            "sources": list(sources.values()),
            "targets": list(targets.values()),
            "rules": rules,
            "policy_revision": get_rev(conn, "policy_rev"),
        }

    @app.get("/api/v1/access")
    async def get_access(request: Request) -> Response:
        runtime: Runtime = request.app.state.runtime
        ts = _now()
        _require_auth(request, runtime, now=ts)
        with runtime.db.read() as conn:
            data = _access_matrix(conn)
        return _json_ok(request, data, cache="private, no-cache", revision=data["policy_revision"])

    def _validate_grant_payload(payload: dict[str, Any]) -> tuple[str, str, bool]:
        extra = set(payload) - {"source", "target", "remote", "files", "clipboard"}
        if extra:
            raise ProblemError("validation_failed", f"unknown fields: {sorted(extra)}")
        remote = payload.get("remote")
        files = payload.get("files")
        if remote not in ("deny", "view", "control"):
            raise ProblemError("validation_failed", "remote must be deny, view, or control")
        if files not in ("deny", "read", "write"):
            raise ProblemError("validation_failed", "files must be deny, read, or write")
        clipboard = payload.get("clipboard", remote == "control")
        if not isinstance(clipboard, bool):
            raise ProblemError("validation_failed", "clipboard must be a boolean")
        if clipboard and remote != "control":
            raise ProblemError("validation_failed", "clipboard is allowed only when remote=control")
        return remote, files, clipboard

    def _set_access_rule(
        runtime: Runtime,
        request: Request,
        source_ref: str,
        target_ref: str,
        payload: dict[str, Any],
        ts: int,
    ) -> dict[str, Any]:
        remote, files, clipboard = _validate_grant_payload(payload)
        rid = _rid(request)
        with runtime.db.write() as conn:
            src = devices.get_device_row(conn, source_ref)
            tgt = devices.get_device_row(conn, target_ref)
            if src is None or tgt is None:
                raise ProblemError("not_found", "source or target device not found")
            if src["id"] == tgt["id"]:
                raise ProblemError("validation_failed", "source and target must differ")
            if not devices.source_eligible(src):
                raise ProblemError("permission_denied", "source is not an active eligible client or target")
            if not devices.target_eligible(conn, tgt):
                raise ProblemError("permission_denied", "target is not an active pinned target")
            if_match = request.headers.get("if-match") if request.method in ("PUT", "POST") else None
            if if_match is not None:
                matrix = _access_matrix(conn)
                current_etag = _api_etag(matrix["policy_revision"], canonical_bytes(matrix))
                if not _if_match_ok(if_match, current_etag):
                    raise ProblemError("precondition_failed", "If-Match is stale; re-read the access matrix")
            existing = conn.execute(
                select(schema.access_rules).where(
                    schema.access_rules.c.source_id == src["id"], schema.access_rules.c.target_id == tgt["id"]
                )
            ).mappings().first()
            unchanged = False
            if existing is None:
                conn.execute(
                    schema.access_rules.insert().values(
                        source_id=src["id"],
                        target_id=tgt["id"],
                        remote=remote,
                        files=files,
                        clipboard=1 if clipboard else 0,
                        updated_at=ts,
                        updated_by="admin",
                    )
                )
            elif (
                existing["remote"] == remote
                and existing["files"] == files
                and bool(existing["clipboard"]) == clipboard
            ):
                unchanged = True
            else:
                conn.execute(
                    schema.access_rules.update()
                    .where(
                        schema.access_rules.c.source_id == src["id"], schema.access_rules.c.target_id == tgt["id"]
                    )
                    .values(remote=remote, files=files, clipboard=1 if clipboard else 0, updated_at=ts, updated_by="admin")
                )
            if unchanged:
                policy_rev = get_rev(conn, "policy_rev")
                inv_rev = get_rev(conn, "inventory_rev")
            else:
                bump_rev(conn, "access_rev", ts)
                policy_rev = bump_rev(conn, "policy_rev", ts)
                inv_rev = bump_rev(conn, "inventory_rev", ts)
            append_audit(
                conn,
                actor_type="admin",
                actor_id="admin",
                action="set-access",
                target=f"{src['id']}->{tgt['id']}",
                result="ok",
                detail={"remote": remote, "files": files, "clipboard": clipboard},
                request_id=rid,
                now=ts,
            )
            rule = {
                "source": src["name"],
                "target": tgt["name"],
                "source_id": src["id"],
                "target_id": tgt["id"],
                "remote": remote,
                "files": files,
                "clipboard": clipboard,
            }
        return {"rule": rule, "policy_revision": policy_rev, "inventory_revision": inv_rev}

    @app.put("/api/v1/access/rules/{source}/{target}")
    async def put_access_rule(source: str, target: str, request: Request) -> Response:
        runtime: Runtime = request.app.state.runtime
        ts = _now()
        _require_auth(request, runtime, write=True, fresh=True, now=ts)
        body = await _read_json(request, runtime)
        result = _set_access_rule(runtime, request, source, target, body, ts)
        return _json_ok(request, result, cache="no-store")

    @app.delete("/api/v1/access/rules/{source}/{target}")
    async def delete_access_rule(source: str, target: str, request: Request) -> Response:
        runtime: Runtime = request.app.state.runtime
        ts = _now()
        _require_auth(request, runtime, write=True, fresh=True, now=ts)
        with runtime.db.write() as conn:
            src = devices.get_device_row(conn, source)
            tgt = devices.get_device_row(conn, target)
            deleted = 0
            if src is not None and tgt is not None:
                result = conn.execute(
                    schema.access_rules.delete().where(
                        schema.access_rules.c.source_id == src["id"], schema.access_rules.c.target_id == tgt["id"]
                    )
                )
                deleted = int(result.rowcount or 0)
            if deleted:
                bump_rev(conn, "access_rev", ts)
                bump_rev(conn, "policy_rev", ts)
                bump_rev(conn, "inventory_rev", ts)
                append_audit(
                    conn,
                    actor_type="admin",
                    actor_id="admin",
                    action="delete-access",
                    target=f"{src['id']}->{tgt['id']}",
                    result="ok",
                    detail={},
                    request_id=_rid(request),
                    now=ts,
                )
        return Response(status_code=204, headers={"Cache-Control": "no-store"})

    @app.post("/api/v1/access")
    async def post_access_legacy(request: Request) -> Response:
        runtime: Runtime = request.app.state.runtime
        ts = _now()
        _require_auth(request, runtime, write=True, fresh=True, now=ts)
        body = await _read_json(request, runtime)
        source = body.get("source")
        target = body.get("target")
        if not isinstance(source, str) or not isinstance(target, str):
            raise ProblemError("validation_failed", "source and target are required")
        result = _set_access_rule(runtime, request, source, target, body, ts)
        return _json_ok(request, result, cache="no-store")

    @app.get("/api/v1/capabilities")
    async def capabilities(request: Request) -> Response:
        runtime: Runtime = request.app.state.runtime
        ts = _now()
        ctx = _require_auth(request, runtime, now=ts)
        with runtime.db.read() as conn:
            matrix = _access_matrix(conn)
            caller = ctx["device"]
            effective = {
                rule["target"]: devices.grant_from_row(rule)
                for rule in matrix["rules"]
                if rule["source_id"] == caller["id"] and rule["remote"] != "deny"
            } if devices.source_eligible(caller) else {}
            data = {
                "sources": matrix["sources"],
                "targets": matrix["targets"],
                "rules": matrix["rules"],
                "caller": {
                    "device_id": caller["id"],
                    "name": caller["name"],
                    "kind": caller["kind"],
                    "platform": caller.get("platform") or "",
                    "features": [],
                },
                "effective": effective,
                "limits": {"max_targets": 64, "max_sessions": runtime.settings.security.max_sessions},
                "protocol_versions": {"ownmesh_transfer": "v1", "ownmesh_rfb": "v1"},
            }
        return _json_ok(request, data, cache="private, no-cache", revision=matrix["policy_revision"])

    # =====================================================================
    # Desktop password authorize
    # =====================================================================

    @app.post("/api/v1/desktop-password/authorize")
    async def desktop_password_authorize(request: Request) -> Response:
        runtime: Runtime = request.app.state.runtime
        ts = _now()
        ctx = _require_auth(request, runtime, write=True, now=ts)
        body = await _read_json(request, runtime)
        result = hostpolicy.authorize_desktop_password(
            runtime, ctx["device"], body, now=ts, request_id=_rid(request), source_addr=_source_ip(request)
        )
        return _json_ok(request, result, cache="no-store")

    # =====================================================================
    # Portal vhost
    # =====================================================================

    def _well_known(runtime: Runtime) -> dict[str, Any]:
        server = runtime.settings.server
        with runtime.db.read() as conn:
            authority = runtime.keys.authority_key_objects(conn)
            hp = runtime.keys.host_policy_key_objects(conn)
            pt = runtime.keys.password_ticket_key_objects(conn)
            instance_id = runtime.instance_id
        return {
            "instance_id": instance_id,
            "api_base": f"{server.public_origin}/api/v1",
            "origin": server.public_origin,
            "portal_origin": server.portal_origin,
            "internal_origin": server.internal_origin,
            "headscale_url": server.headscale_url,
            "authority_keys": authority,
            "host_policy_keys": hp,
            "password_ticket_keys": pt,
            "endpoints": {
                "admin": server.public_origin,
                "portal": server.portal_origin,
                "internal": server.internal_origin,
            },
            "contract_version": "1",
            "min_client_version": "1.0.0",
            "updated_at": iso(runtime.started_at),
        }

    @app.get("/api/v1/well-known/mesh")
    async def well_known(request: Request) -> Response:
        runtime: Runtime = request.app.state.runtime
        return _json_ok(request, _well_known(runtime), cache="public, max-age=300", revision=1)

    @app.get("/api/v1/bootstrap/{bootstrap_id}")
    async def bootstrap_lookup(bootstrap_id: str, request: Request) -> Response:
        runtime: Runtime = request.app.state.runtime
        ts = _now()
        if list(request.query_params.keys()):
            raise ProblemError("invalid_request", "unexpected query parameters")
        ip = _source_ip(request) or "unknown"
        cfg = runtime.settings.rate_limit
        ok, retry = runtime.limiter.hit(f"bootstrap:{ip}", int(cfg.bootstrap_per_ip), int(cfg.window_s), ts)
        if not ok:
            raise ProblemError("rate_limited", "bootstrap lookup is rate limited", retry_after_s=retry)
        body = bundles.get_public_bundle(runtime, bootstrap_id, ts)
        if body is None:
            raise ProblemError("not_found", "Not found")
        return Response(
            content=body,
            media_type="application/json",
            headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
        )

    def _portal_limit(request: Request, token: str, ts: int) -> None:
        ip = _source_ip(request) or "unknown"
        cfg = runtime.settings.rate_limit
        ok, retry = runtime.limiter.hit(f"portal:ip:{ip}", int(cfg.portal_per_ip), int(cfg.window_s), ts)
        if not ok:
            raise ProblemError("rate_limited", "portal is rate limited", retry_after_s=retry)
        ok, retry = runtime.limiter.hit(
            f"portal:token:{hashlib.sha256(token.encode('utf-8', 'replace')).hexdigest()}",
            int(cfg.portal_per_token),
            int(cfg.window_s),
            ts,
        )
        if not ok:
            raise ProblemError("rate_limited", "portal is rate limited", retry_after_s=retry)

    @app.api_route("/sub/{token}", methods=["GET", "HEAD"])
    async def subscription(token: str, request: Request) -> Response:
        runtime: Runtime = request.app.state.runtime
        ts = _now()
        _portal_limit(request, token, ts)
        result = bundles.handle_subscription(
            runtime,
            token,
            request.headers.get("x-ownmesh-bootstrap"),
            head=request.method == "HEAD",
            request_id=_rid(request),
            now=ts,
            if_none_match=request.headers.get("if-none-match"),
        )
        headers = dict(result["headers"])
        if result["status"] == 304:
            return Response(status_code=304, headers=headers)
        body = result["body"]
        ctype = result["content_type"] or "application/octet-stream"
        if request.method == "HEAD":
            headers["Content-Length"] = str(len(body))
            return Response(status_code=result["status"], content=b"", media_type=ctype.split(";")[0], headers=headers)
        return Response(status_code=result["status"], content=body, media_type=ctype.split(";")[0], headers=headers)

    @app.api_route("/usage/{token}", methods=["GET", "HEAD"])
    async def usage(token: str, request: Request) -> Response:
        runtime: Runtime = request.app.state.runtime
        ts = _now()
        _portal_limit(request, token, ts)
        if not B64URL43_RE.fullmatch(token):
            raise ProblemError("not_found", "Not found")
        if runtime.is_quarantined():
            raise ProblemError("restore_quarantined")
        token_hash = sha256_bytes(token.encode("ascii"))
        with runtime.db.read() as conn:
            row = conn.execute(
                select(schema.subscription_tokens, schema.devices.c.status.label("device_status"), schema.devices.c.name.label("device_name"))
                .join(schema.devices, schema.devices.c.id == schema.subscription_tokens.c.device_id)
                .where(schema.subscription_tokens.c.token_hash == token_hash)
            ).first()
            if row is None:
                raise ProblemError("not_found", "Not found")
            m = row._mapping
            if m["revoked_at"] is not None or m["device_status"] not in ("active", "pending"):
                raise ProblemError("not_found", "Not found")
            if m["expires_at"] is not None and int(m["expires_at"]) <= ts:
                raise ProblemError("not_found", "Not found")
            if m["activated_at"] is None:
                raise ProblemError("not_found", "Not found")
            phase = conn.scalar(select(schema.egress_registration.c.phase))
            latest = conn.execute(select(schema.traffic_latest).where(schema.traffic_latest.c.id == 1)).first()
        if latest is None:
            raise ProblemError("traffic_unavailable", "no traffic snapshot is available yet")
        latest_at = int(latest._mapping["at"])
        stale = not -2 <= ts - latest_at <= runtime.settings.egress.stale_after_s
        if not runtime.settings.egress.enabled or phase not in ("active", "degraded"):
            stale = True
        body = json.loads(latest._mapping["body"])
        devices_body = body.get("devices") if isinstance(body, dict) else None
        entry = None
        if isinstance(devices_body, dict):
            entry = devices_body.get(m["device_id"])
        entry = entry if isinstance(entry, dict) else {}
        data = {
            "device": m["device_name"],
            "range": body.get("range", "5m") if isinstance(body, dict) else "5m",
            "upload_bytes": entry.get("upload_bytes"),
            "download_bytes": entry.get("download_bytes"),
            "source": entry.get("source", "all"),
            "at": iso(latest_at),
            "stale": stale,
        }
        if isinstance(body, dict) and "cycle" in body:
            data["cycle"] = body["cycle"]
        return _traffic_response(request, data)

    # =====================================================================
    # Internal vhost / egress-service routes
    # =====================================================================

    @app.get("/internal/v1/host-policy")
    async def host_policy(request: Request) -> Response:
        runtime: Runtime = request.app.state.runtime
        ts = _now()
        params = dict(request.query_params)
        if set(params) - {"nonce"}:
            raise ProblemError("invalid_request", "unknown query parameters")
        nonce = params.get("nonce")
        if not isinstance(nonce, str) or not HEX32_RE.fullmatch(nonce):
            raise ProblemError("invalid_request", "nonce must be 32 lowercase hex characters")
        target = hostpolicy.resolve_target_by_source(runtime, _source_ip(request), ts)
        if target is None:
            raise ProblemError("forbidden", "source address does not map to an active or draining target")
        target_device, trow, drain = target
        try:
            with runtime.db.write() as conn:
                envelope = hostpolicy.issue_host_policy(
                    runtime, conn, target_device, trow, nonce, drain=drain, now=ts, request_id=_rid(request)
                )
        except Exception as exc:
            from app.services.store import SigningUnavailable

            if isinstance(exc, SigningUnavailable):
                raise ProblemError("signing_unavailable", "signing key is unavailable") from exc
            raise
        return Response(content=canonical_bytes(envelope), media_type="application/json", headers={"Cache-Control": "no-store"})

    @app.post("/internal/v1/egress/auth")
    async def egress_auth_endpoint(request: Request) -> Response:
        runtime: Runtime = request.app.state.runtime
        _require_egress_service(request, runtime)
        ts = _now()
        cfg = runtime.settings.rate_limit
        ok, retry = runtime.limiter.hit("internal-auth", int(cfg.internal_auth_per_service), int(cfg.window_s), ts)
        if not ok:
            raise ProblemError("rate_limited", "egress auth is rate limited", retry_after_s=retry)
        body = await _read_json(request, runtime)
        result = egress.egress_auth(runtime, body, now=ts)
        generation = result.pop("generation", None)
        response = _json_ok(request, result, cache="no-store")
        if generation is not None:
            response.headers["X-OwnMesh-Egress-Generation"] = generation
        return response

    @app.post("/internal/v1/egress/register")
    async def egress_register(request: Request) -> Response:
        runtime: Runtime = request.app.state.runtime
        _require_egress_service(request, runtime)
        ts = _now()
        body = await _read_json(request, runtime)
        result = await egress.register_egress(runtime, body, request_id=_rid(request), now=ts)
        return _json_ok(request, result, cache="no-store")

    @app.post("/internal/v1/egress/tls")
    async def egress_tls(request: Request) -> Response:
        runtime: Runtime = request.app.state.runtime
        _require_egress_service(request, runtime)
        ts = _now()
        body = await _read_json(request, runtime)
        result = egress.egress_tls_action(runtime, body, request_id=_rid(request), now=ts)
        return _json_ok(request, result, cache="no-store")

    # =====================================================================
    # Ops listener routes
    # =====================================================================

    @app.get("/healthz")
    async def healthz(request: Request) -> Response:
        return _json_ok(request, {"status": "ok", "service": "ownmesh-control", "version": __version__}, cache="no-store")

    @app.get("/readyz")
    async def readyz(request: Request) -> Response:
        runtime: Runtime = request.app.state.runtime
        deps: dict[str, Any] = {}
        ok = True
        try:
            with runtime.db.read() as conn:
                inv_rev = get_rev(conn, "inventory_rev")
                eg = egress.egress_state(conn)
                active_keys = conn.execute(
                    select(schema.signing_keys.c.kid).where(schema.signing_keys.c.status == "active")
                ).all()
            deps["database"] = "ok"
            deps["signing"] = "ok" if active_keys else "missing"
            if not active_keys:
                ok = False
            deps["egress"] = {"phase": eg["phase"]}
            deps["inventory"] = {"revision": inv_rev, "stale": False}
        except Exception:  # noqa: BLE001
            ok = False
            deps["database"] = "error"
        deps["headscale"] = runtime.headscale.status
        if isinstance(runtime.headscale, HeadscaleClient) and runtime.headscale.last_error:
            deps["headscale_error"] = runtime.headscale.last_error
        quarantined = runtime.is_quarantined()
        if quarantined:
            restore = ops.restore_status(runtime.db, env_override=runtime.restore_env)
            body = {
                "status": "not_ready",
                "mode": "quarantined",
                "version": __version__,
                "dependencies": deps,
                "restore": {"backup_id": restore.get("backup_id"), "restored_at": restore.get("restored_at")},
            }
            return Response(
                content=canonical_bytes(body),
                status_code=503,
                media_type="application/json",
                headers={"Cache-Control": "no-store"},
            )
        if not ok:
            body = {"status": "not_ready", "mode": "normal", "version": __version__, "dependencies": deps}
            return Response(
                content=canonical_bytes(body),
                status_code=503,
                media_type="application/json",
                headers={"Cache-Control": "no-store"},
            )
        body = {
            "status": "ok",
            "mode": "normal",
            "version": __version__,
            "schema_version": head_revision(),
            "dependencies": deps,
        }
        return _json_ok(request, body, cache="no-store")

    @app.get("/metrics")
    async def metrics(request: Request) -> Response:
        runtime: Runtime = request.app.state.runtime
        lines: list[str] = [
            "# HELP ownmesh_info Control-plane build information.",
            "# TYPE ownmesh_info gauge",
            f'ownmesh_info{{version="{__version__}"}} 1',
        ]
        try:
            with runtime.db.read() as conn:
                revs = get_revisions(conn)
                eg = egress.egress_state(conn)
                counts = {s: 0 for s in ("pending", "active", "disabled", "revoked")}
                for row in conn.execute(select(schema.devices.c.status)).all():
                    counts[row[0]] = counts.get(row[0], 0) + 1
                audit_count = conn.scalar(select(func.count()).select_from(schema.audit_log))
            lines += [
                "# TYPE ownmesh_inventory_rev gauge",
                f"ownmesh_inventory_rev {revs['inventory_rev']}",
                "# TYPE ownmesh_subscription_rev gauge",
                f"ownmesh_subscription_rev {revs['subscription_rev']}",
                "# TYPE ownmesh_policy_rev gauge",
                f"ownmesh_policy_rev {revs['policy_rev']}",
                "# TYPE ownmesh_audit_rows_total counter",
                f"ownmesh_audit_rows_total {audit_count}",
                "# TYPE ownmesh_sse_streams gauge",
                f"ownmesh_sse_streams {len(runtime.hub.streams)}",
                "# TYPE ownmesh_sse_disconnects_total counter",
                *(f'ownmesh_sse_disconnects_total{{reason="{reason}"}} {count}'
                  for reason, count in sorted(runtime.hub.disconnects.items())),
                "# TYPE ownmesh_quarantined gauge",
                f"ownmesh_quarantined {1 if runtime.is_quarantined() else 0}",
            ]
            for status, value in counts.items():
                lines.append(f'ownmesh_devices{{status="{status}"}} {value}')
            lines.append(f'ownmesh_egress_phase{{phase="{eg["phase"]}"}} 1')
        except Exception:  # noqa: BLE001
            lines.append("ownmesh_metrics_error 1")
        body = "\n".join(lines) + "\n"
        return Response(content=body, media_type="text/plain; version=0.0.4; charset=utf-8", headers={"Cache-Control": "no-store"})

    @app.post("/ops/v1/maintenance/freeze")
    async def ops_freeze(request: Request) -> Response:
        runtime: Runtime = request.app.state.runtime
        _require_ops_service(request, runtime)
        body = await _read_json(request, runtime)
        extra = set(body) - {"freeze_id", "ttl_s"}
        if extra:
            raise ProblemError("validation_failed", f"unknown fields: {sorted(extra)}")
        result = ops.freeze(runtime, body.get("freeze_id"), body.get("ttl_s"), request_id=_rid(request), now=_now())
        return _json_ok(request, result, cache="no-store")

    @app.post("/ops/v1/maintenance/thaw")
    async def ops_thaw(request: Request) -> Response:
        runtime: Runtime = request.app.state.runtime
        _require_ops_service(request, runtime)
        body = await _read_json(request, runtime)
        extra = set(body) - {"freeze_id"}
        if extra:
            raise ProblemError("validation_failed", f"unknown fields: {sorted(extra)}")
        result = ops.thaw(runtime, body.get("freeze_id"), request_id=_rid(request), now=_now())
        return _json_ok(request, result, cache="no-store")

    @app.post("/ops/v1/egress/join-tokens")
    async def ops_join_tokens(request: Request) -> Response:
        runtime: Runtime = request.app.state.runtime
        _require_ops_service(request, runtime)
        await _read_json(request, runtime, allow_empty=True, require_json=False)
        result = ops.create_egress_join_token(runtime, request_id=_rid(request), now=_now())
        return _json_ok(request, result, cache="no-store")

    return app
