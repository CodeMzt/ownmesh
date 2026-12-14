"""RFC 9457 problem-details errors aligned with contracts/protocol/errors.json."""

from __future__ import annotations

import re
from typing import Any

from fastapi.responses import JSONResponse

# Mirrors contracts/protocol/errors.json (verified by tests/test_contracts.py).
ERROR_STATUS: dict[str, int] = {
    "invalid_request": 400,
    "challenge_invalid": 400,
    "unauthenticated": 401,
    "session_expired": 401,
    "session_invalid": 401,
    "invalid_credentials": 401,
    "service_auth_failed": 401,
    "forbidden": 403,
    "csrf_failed": 403,
    "origin_mismatch": 403,
    "source_not_enrolled": 403,
    "untrusted_proxy": 403,
    "fresh_login_required": 403,
    "step_up_failed": 403,
    "permission_denied": 403,
    "action_not_allowed": 403,
    "join_token_invalid": 403,
    "bootstrap_required": 403,
    "bootstrap_invalid": 403,
    "not_found": 404,
    "method_not_allowed": 405,
    "payload_too_large": 413,
    "unsupported_media_type": 415,
    "name_taken": 409,
    "device_state_invalid": 409,
    "key_limit_reached": 409,
    "duplicate_key": 409,
    "conflict": 409,
    "headscale_conflict": 409,
    "challenge_used": 409,
    "idempotency_conflict": 409,
    "idempotency_in_progress": 409,
    "bootstrap_consumed": 409,
    "precondition_failed": 412,
    "validation_failed": 422,
    "rate_limited": 429,
    "stream_limit_reached": 429,
    "internal_error": 500,
    "unavailable": 503,
    "not_ready": 503,
    "database_busy": 503,
    "database_full": 503,
    "headscale_unavailable": 503,
    "egress_unavailable": 503,
    "traffic_unavailable": 503,
    "subscription_template_unavailable": 503,
    "signing_unavailable": 503,
    "restore_quarantined": 503,
    "verifier_upgrade_failed": 503,
    "maintenance_in_progress": 503,
    "headscale_timeout": 504,
    "egress_timeout": 504,
}

RETRYABLE: dict[str, bool] = {
    "invalid_request": False,
    "challenge_invalid": False,
    "unauthenticated": False,
    "session_expired": False,
    "session_invalid": False,
    "invalid_credentials": False,
    "service_auth_failed": False,
    "forbidden": False,
    "csrf_failed": False,
    "origin_mismatch": False,
    "source_not_enrolled": False,
    "untrusted_proxy": False,
    "fresh_login_required": True,
    "step_up_failed": True,
    "permission_denied": False,
    "action_not_allowed": False,
    "join_token_invalid": False,
    "bootstrap_required": False,
    "bootstrap_invalid": False,
    "not_found": False,
    "method_not_allowed": False,
    "payload_too_large": False,
    "unsupported_media_type": False,
    "name_taken": False,
    "device_state_invalid": False,
    "key_limit_reached": False,
    "duplicate_key": False,
    "conflict": False,
    "headscale_conflict": False,
    "challenge_used": False,
    "idempotency_conflict": False,
    "idempotency_in_progress": True,
    "bootstrap_consumed": False,
    "precondition_failed": True,
    "validation_failed": False,
    "rate_limited": True,
    "stream_limit_reached": True,
    "internal_error": True,
    "unavailable": True,
    "not_ready": True,
    "database_busy": True,
    "database_full": True,
    "headscale_unavailable": True,
    "egress_unavailable": True,
    "traffic_unavailable": True,
    "subscription_template_unavailable": True,
    "signing_unavailable": True,
    "restore_quarantined": True,
    "verifier_upgrade_failed": True,
    "maintenance_in_progress": True,
    "headscale_timeout": True,
    "egress_timeout": True,
}

TITLES: dict[str, str] = {
    "invalid_request": "Invalid request",
    "challenge_invalid": "Challenge invalid",
    "unauthenticated": "Unauthenticated",
    "session_expired": "Session expired",
    "session_invalid": "Session invalid",
    "invalid_credentials": "Invalid credentials",
    "service_auth_failed": "Service authentication failed",
    "forbidden": "Forbidden",
    "csrf_failed": "CSRF check failed",
    "origin_mismatch": "Origin mismatch",
    "source_not_enrolled": "Source not enrolled",
    "untrusted_proxy": "Untrusted proxy",
    "fresh_login_required": "Fresh login required",
    "step_up_failed": "Step-up failed",
    "permission_denied": "Permission denied",
    "action_not_allowed": "Action not allowed",
    "join_token_invalid": "Join token invalid",
    "bootstrap_required": "Bootstrap required",
    "bootstrap_invalid": "Bootstrap invalid",
    "not_found": "Not found",
    "method_not_allowed": "Method not allowed",
    "payload_too_large": "Payload too large",
    "unsupported_media_type": "Unsupported media type",
    "name_taken": "Name taken",
    "device_state_invalid": "Device state invalid",
    "key_limit_reached": "Key limit reached",
    "duplicate_key": "Duplicate key",
    "conflict": "Conflict",
    "headscale_conflict": "Headscale conflict",
    "challenge_used": "Challenge used",
    "idempotency_conflict": "Idempotency conflict",
    "idempotency_in_progress": "Idempotency request in progress",
    "bootstrap_consumed": "Bootstrap consumed",
    "precondition_failed": "Precondition failed",
    "validation_failed": "Validation failed",
    "rate_limited": "Rate limited",
    "stream_limit_reached": "Stream limit reached",
    "internal_error": "Internal error",
    "unavailable": "Unavailable",
    "not_ready": "Not ready",
    "database_busy": "Database busy",
    "database_full": "Database full",
    "headscale_unavailable": "Headscale unavailable",
    "egress_unavailable": "Egress unavailable",
    "traffic_unavailable": "Traffic unavailable",
    "subscription_template_unavailable": "Subscription template unavailable",
    "signing_unavailable": "Signing unavailable",
    "restore_quarantined": "Restore quarantined",
    "verifier_upgrade_failed": "Verifier upgrade failed",
    "maintenance_in_progress": "Maintenance in progress",
    "headscale_timeout": "Headscale timeout",
    "egress_timeout": "Egress timeout",
}


class ProblemError(Exception):
    """Structured error that renders as application/problem+json."""

    def __init__(
        self,
        code: str,
        detail: str | None = None,
        *,
        headers: dict[str, str] | None = None,
        extra: dict[str, Any] | None = None,
        errors: list[dict[str, Any]] | None = None,
        retry_after_s: int | None = None,
        status: int | None = None,
    ) -> None:
        if code not in ERROR_STATUS:
            raise ValueError(f"unknown problem code: {code}")
        self.code = code
        self.status = status or ERROR_STATUS[code]
        self.detail = detail or TITLES.get(code, code.replace("_", " ").capitalize())
        self.headers = dict(headers or {})
        self.extra = dict(extra or {})
        self.errors = errors
        self.retry_after_s = retry_after_s
        if retry_after_s is not None and "Retry-After" not in self.headers:
            self.headers["Retry-After"] = str(int(retry_after_s))
        super().__init__(f"{code}: {self.detail}")


_SUB_RE = re.compile(r"^/sub/[^/]+")
_USAGE_RE = re.compile(r"^/usage/[^/]+")
_BOOTSTRAP_RE = re.compile(r"^/api/v1/bootstrap/[^/]+")


def redact_instance(path: str) -> str:
    """Never place subscription tokens or bootstrap ids in problem.instance."""

    path = _SUB_RE.sub("/sub/{redacted}", path)
    path = _USAGE_RE.sub("/usage/{redacted}", path)
    path = _BOOTSTRAP_RE.sub("/api/v1/bootstrap/{redacted}", path)
    return path


def problem_payload(
    code: str,
    *,
    detail: str | None = None,
    instance: str = "/",
    request_id: str = "",
    errors: list[dict[str, Any]] | None = None,
    extra: dict[str, Any] | None = None,
    retry_after_s: int | None = None,
) -> dict[str, Any]:
    body: dict[str, Any] = {
        "type": f"urn:ownmesh:problem:{code}",
        "title": TITLES.get(code, code),
        "status": ERROR_STATUS[code],
        "detail": detail or TITLES.get(code, code),
        "instance": redact_instance(instance),
        "code": code,
        "request_id": request_id,
        "retryable": RETRYABLE[code],
        "error": TITLES.get(code, code),
    }
    if errors is not None:
        body["errors"] = errors
    if retry_after_s is not None:
        body["retry_after_s"] = retry_after_s
    if extra:
        body.update(extra)
    return body


def problem_response(
    exc: ProblemError,
    *,
    instance: str = "/",
    request_id: str = "",
) -> JSONResponse:
    headers = {
        "Cache-Control": "no-store",
        "Content-Type": "application/problem+json",
    }
    headers.update(exc.headers)
    return JSONResponse(
        status_code=exc.status,
        content=problem_payload(
            exc.code,
            detail=exc.detail,
            instance=instance,
            request_id=request_id,
            errors=exc.errors,
            extra=exc.extra,
            retry_after_s=exc.retry_after_s,
        ),
        headers=headers,
    )


def problem_json(
    code: str,
    *,
    detail: str | None = None,
    instance: str = "/",
    request_id: str = "",
    headers: dict[str, str] | None = None,
    errors: list[dict[str, Any]] | None = None,
    extra: dict[str, Any] | None = None,
    retry_after_s: int | None = None,
) -> JSONResponse:
    exc = ProblemError(
        code,
        detail,
        headers=headers,
        errors=errors,
        extra=extra,
        retry_after_s=retry_after_s,
    )
    return problem_response(exc, instance=instance, request_id=request_id)
