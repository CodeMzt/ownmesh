"""Structured application and safe HTTP access logging for the control plane.

Only the service loggers and the known dependency logger families are
configured; the root logger and unrelated libraries are never touched, and
``reset_logging`` restores every changed logger. Application messages are
rendered from an explicit fixed-event allowlist: arguments are never
interpolated and unknown dynamic text is withheld. Third-party framework
records are delivered with a fixed event and their original level, but never
with their message, arguments, traceback, or addresses.
"""

from __future__ import annotations

import json
import logging
import math
import re
import sys
import threading
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

SERVICE_NAME = "control-plane"
UNMATCHED_ROUTE = "unmatched"
ACCESS_LOGGER_NAME = "ownmesh.control.access"
APP_LOGGER_NAME = "ownmesh.control"

_EXTRA_KEY = "_ownmesh_structured_fields"
_REQUEST_ID_RE = re.compile(r"^[0-9a-f]{32}$")
_ROUTE_RE = re.compile(r"^/[A-Za-z0-9_./:{}-]{0,255}$")
_LABEL_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{0,63}$")
_LOGGER_RE = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")

_ALLOWED_METHODS = frozenset({"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE", "CONNECT"})
_LEVELS = {
    "debug": logging.DEBUG,
    "info": logging.INFO,
    "warning": logging.WARNING,
    "error": logging.ERROR,
}
_SERVICE_LOGGER_ROOTS = ("ownmesh", "app")
_FRAMEWORK_LOGGER_ROOTS = ("uvicorn", "starlette", "fastapi", "httpx", "httpcore", "h11", "urllib3")
_FRAMEWORK_PREFIXES = tuple(f"{root}." for root in _FRAMEWORK_LOGGER_ROOTS)
_UVI_ACCESS_LOGGER = "uvicorn.access"

# Every ordinary application log must be one of these fixed, reviewed events.
# The raw message template is looked up without formatting or interpolating args.
_ALLOWED_MESSAGES: dict[str, tuple[str, str]] = {
    "http request": ("http_access", "http request"),
    "unhandled control-plane error": ("unhandled_error", "unhandled control-plane error"),
    "Post-commit notification failed": ("post_commit_notification_failed", "Post-commit notification failed"),
    "session activity update skipped after operational database error": (
        "session_activity_skipped",
        "session activity update skipped after operational database error",
    ),
    "Headscale outbox dispatch failed": ("headscale_outbox_dispatch_failed", "Headscale outbox dispatch failed"),
    "Headscale join check failed": ("headscale_join_check_failed", "Headscale join check failed"),
    "Headscale presence refresh failed": ("headscale_presence_refresh_failed", "Headscale presence refresh failed"),
    "Headscale background work failed": ("headscale_background_work_failed", "Headscale background work failed"),
    "Retention batch failed for %s": ("retention_batch_failed", "Retention batch failed"),
    "Retention pass interrupted": ("retention_pass_interrupted", "Retention pass interrupted"),
    "Traffic batch rolled back": ("traffic_batch_rolled_back", "Traffic batch rolled back"),
    "Traffic collector tick failed": ("traffic_collector_tick_failed", "Traffic collector tick failed"),
}


@dataclass(frozen=True)
class _RequestContext:
    request_id: str | None
    method: str


_REQUEST_CONTEXT: ContextVar[_RequestContext | None] = ContextVar(
    "ownmesh_request_log_context", default=None
)


def successful_request_id(value: Any) -> str | None:
    """Return a server-generated request id only if it has the expected shape."""

    if isinstance(value, str) and _REQUEST_ID_RE.fullmatch(value):
        return value
    return None


def _safe_route(value: Any) -> str:
    if isinstance(value, str) and _ROUTE_RE.fullmatch(value):
        return value
    return UNMATCHED_ROUTE


def _safe_label(value: Any) -> str | None:
    if isinstance(value, str) and _LABEL_RE.fullmatch(value):
        return value
    return None


def safe_method(value: Any) -> str:
    """Normalize a method without allowing arbitrary request text into logs."""

    if isinstance(value, str):
        method = value.upper()
        if method in _ALLOWED_METHODS:
            return method
    return "OTHER"


def _utc_now() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _safe_logger_name(value: Any) -> str:
    if isinstance(value, str) and _LOGGER_RE.fullmatch(value):
        return value
    return "ownmesh.control"


def _safe_level(record: logging.LogRecord) -> str:
    if isinstance(record.levelno, int):
        if record.levelno >= logging.ERROR:
            return "error"
        if record.levelno >= logging.WARNING:
            return "warning"
        if record.levelno >= logging.INFO:
            return "info"
        return "debug"
    return "info"


def _safe_status(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int) and 100 <= value <= 599:
        return value
    return None


def _safe_duration(value: Any) -> int | float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if not math.isfinite(value) or value < 0:
        return None
    return round(float(value), 3)


def _safe_nonnegative_int(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int) and value >= 0:
        return value
    return None


def _outcome_for_level(levelno: int) -> str:
    if levelno >= logging.ERROR:
        return "error"
    if levelno >= logging.WARNING:
        return "warning"
    return "ok"


def _is_framework_logger(name: Any) -> bool:
    return isinstance(name, str) and any(
        name == root or name.startswith(prefix)
        for root, prefix in zip(_FRAMEWORK_LOGGER_ROOTS, _FRAMEWORK_PREFIXES, strict=True)
    )


def _apply_field(payload: dict[str, Any], key: str, value: Any) -> None:
    if value is None:
        return
    if key == "request_id":
        payload["request_id"] = successful_request_id(value)
    elif key == "route":
        route = _safe_route(value)
        payload["route"] = route
        payload["path"] = route
    elif key == "path":
        payload["path"] = _safe_route(value)
    elif key == "method":
        payload["method"] = safe_method(value)
    elif key == "status":
        payload["status"] = _safe_status(value)
    elif key == "duration_ms":
        payload["duration_ms"] = _safe_duration(value)
    elif key in ("event", "outcome", "error_code", "task", "dependency"):
        payload[key] = _safe_label(value)
    elif key in ("attempt", "lag_ms"):
        payload[key] = _safe_nonnegative_int(value)


def _base_payload(record: logging.LogRecord) -> dict[str, Any]:
    return {
        "ts": _utc_now(),
        "level": _safe_level(record),
        "logger": _safe_logger_name(record.name),
        "service": SERVICE_NAME,
        "event": "application_log",
        "msg": "application log message withheld",
        "request_id": None,
        "route": UNMATCHED_ROUTE,
        "path": UNMATCHED_ROUTE,
        "method": None,
        "status": None,
        "duration_ms": None,
        "outcome": _outcome_for_level(record.levelno),
        "error_code": None,
    }


def _record_payload(record: logging.LogRecord) -> dict[str, Any]:
    if _is_framework_logger(record.name):
        payload = _base_payload(record)
        payload["event"] = "third_party_log"
        payload["msg"] = "third-party log message withheld"
        return payload

    payload = _base_payload(record)
    raw_message = record.msg if isinstance(record.msg, str) else None
    allowed = _ALLOWED_MESSAGES.get(raw_message) if raw_message is not None else None
    if allowed is None:
        context = _REQUEST_CONTEXT.get()
        if context is not None:
            payload["request_id"] = context.request_id
            payload["method"] = context.method
        return payload

    event, message = allowed
    payload["event"] = event
    payload["msg"] = message
    context = _REQUEST_CONTEXT.get()
    if context is not None:
        payload["request_id"] = context.request_id
        payload["method"] = context.method
    explicit = getattr(record, _EXTRA_KEY, None)
    if isinstance(explicit, Mapping):
        for key in (
            "event",
            "outcome",
            "error_code",
            "request_id",
            "route",
            "path",
            "method",
            "status",
            "duration_ms",
            "task",
            "attempt",
            "lag_ms",
            "dependency",
        ):
            if key in explicit:
                _apply_field(payload, key, explicit[key])
    if payload["outcome"] is None:
        payload["outcome"] = _outcome_for_level(record.levelno)
    return payload


def _format_text(payload: Mapping[str, Any]) -> str:
    parts = [
        str(payload.get("ts", "")),
        str(payload.get("level", "info")).upper(),
        str(payload.get("service", SERVICE_NAME)),
        str(payload.get("event", "application_log")),
        str(payload.get("logger", "")),
    ]
    if payload.get("request_id"):
        parts.append(f"request_id={payload['request_id']}")
    if payload.get("route") is not None:
        parts.append(f"route={payload['route']}")
    if payload.get("method"):
        parts.append(f"method={payload['method']}")
    if payload.get("status") is not None:
        parts.append(f"status={payload['status']}")
    if payload.get("duration_ms") is not None:
        parts.append(f"duration_ms={payload['duration_ms']}")
    if payload.get("error_code"):
        parts.append(f"error_code={payload['error_code']}")
    parts.append(str(payload.get("msg", "")))
    return " ".join(parts)


class _StructuredFormatter(logging.Formatter):
    def __init__(self, style: str) -> None:
        super().__init__()
        self.style = style if style in ("json", "text") else "json"

    def format(self, record: logging.LogRecord) -> str:
        try:
            payload = _record_payload(record)
            if self.style == "text":
                return _format_text(payload)
            return json.dumps(
                payload,
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
                allow_nan=False,
            )
        except Exception:
            fallback = {
                "ts": _utc_now(),
                "level": "error",
                "logger": "ownmesh.control",
                "service": SERVICE_NAME,
                "event": "application_log",
                "msg": "application log message withheld",
            }
            if self.style == "text":
                return _format_text(fallback)
            return json.dumps(fallback, sort_keys=True, separators=(",", ":"))


class _StdoutHandler(logging.Handler):
    """Write complete lines to the current stdout without emitting tracebacks."""

    def __init__(self, formatter: _StructuredFormatter) -> None:
        super().__init__()
        self.setFormatter(formatter)
        self._write_lock = threading.Lock()

    def emit(self, record: logging.LogRecord) -> None:
        try:
            line = self.format(record)
            if not isinstance(line, str):
                return
            stream = sys.stdout
            if stream is None:
                return
            with self._write_lock:
                stream.write(line + "\n")
                stream.flush()
        except Exception:
            return

    def handleError(self, record: logging.LogRecord) -> None:
        return


@contextmanager
def request_log_context(*, request_id: str, method: str) -> Iterator[None]:
    """Correlate application logs with the current server-generated request."""

    token = _REQUEST_CONTEXT.set(
        _RequestContext(
            request_id=successful_request_id(request_id),
            method=safe_method(method),
        )
    )
    try:
        yield
    finally:
        _REQUEST_CONTEXT.reset(token)


def route_template(scope: Mapping[str, Any]) -> str:
    """Use only the route matched by the server, otherwise the fixed marker."""

    route = scope.get("route")
    value = getattr(route, "path_format", None) or getattr(route, "path", None)
    if isinstance(value, str) and _ROUTE_RE.fullmatch(value):
        return value
    return UNMATCHED_ROUTE


def log_access(
    *,
    request_id: str,
    route: str,
    method: str,
    status: Any,
    duration_ms: Any,
    error_code: Any = None,
    outcome: Any = None,
) -> None:
    """Emit one safe access record. Never accepts request data or headers."""

    if not _ACCESS_LOG_ENABLED:
        return
    safe_status = _safe_status(status)
    if safe_status is None:
        safe_status = 500
    safe_route = _safe_route(route)
    fields: dict[str, Any] = {
        "event": "http_access",
        "request_id": successful_request_id(request_id),
        "route": safe_route,
        "path": safe_route,
        "method": safe_method(method),
        "status": safe_status,
        "duration_ms": _safe_duration(duration_ms),
        "outcome": outcome if outcome is not None else ("ok" if safe_status < 400 else "error"),
    }
    if error_code is not None:
        fields["error_code"] = error_code
    try:
        logging.getLogger(ACCESS_LOGGER_NAME).info("http request", extra={_EXTRA_KEY: fields})
    except Exception:
        return


def log_application_event(
    level: str,
    event: str,
    message: str,
    **fields: Any,
) -> None:
    """Emit a static application event without exception or request data."""

    logger = logging.getLogger(APP_LOGGER_NAME)
    payload = {"event": _safe_label(event) or "application_log", **fields}
    level_value = _LEVELS.get(level.lower() if isinstance(level, str) else "", logging.INFO)
    text = message if isinstance(message, str) else "application log message withheld"
    try:
        logger.log(level_value, text, extra={_EXTRA_KEY: payload})
    except Exception:
        return


def _snapshot(logger: logging.Logger) -> tuple[list[logging.Handler], int, bool, bool]:
    return (list(logger.handlers), logger.level, logger.propagate, logger.disabled)


_LOGGING_LOCK = threading.RLock()
_SAVED_LOGGERS: dict[str, tuple[list[logging.Handler], int, bool, bool]] | None = None
_ACCESS_LOG_ENABLED = True


def _restore_locked() -> None:
    global _SAVED_LOGGERS, _ACCESS_LOG_ENABLED
    if _SAVED_LOGGERS is not None:
        for name, (handlers, level, propagate, disabled) in _SAVED_LOGGERS.items():
            logger = logging.getLogger(name)
            logger.handlers = handlers
            logger.setLevel(level)
            logger.propagate = propagate
            logger.disabled = disabled
        _SAVED_LOGGERS = None
    _ACCESS_LOG_ENABLED = True


def _remember(saved: dict[str, tuple[list[logging.Handler], int, bool, bool]], logger: logging.Logger) -> None:
    if logger.name not in saved:
        saved[logger.name] = _snapshot(logger)


def _configure_family(
    saved: dict[str, tuple[list[logging.Handler], int, bool, bool]],
    root: str,
    handler: _StdoutHandler,
    level: int,
) -> None:
    logger = logging.getLogger(root)
    _remember(saved, logger)
    logger.handlers = [handler]
    logger.setLevel(level)
    logger.propagate = False
    logger.disabled = False
    prefix = root + "."
    for name, child in list(logging.Logger.manager.loggerDict.items()):
        if not isinstance(child, logging.Logger) or not name.startswith(prefix):
            continue
        _remember(saved, child)
        child.handlers = []
        child.setLevel(level)
        if name == _UVI_ACCESS_LOGGER:
            # Uvicorn access logging is replaced by the app access log and its
            # own Config disables the handler; keep it fully disabled so a
            # stray record cannot reach logging.lastResort.
            child.propagate = False
            child.disabled = True
        else:
            # Propagate to the configured family root handler instead of
            # leaving an empty logger to fall through to lastResort.
            child.propagate = True
            child.disabled = False


def configure_logging(settings: Any = None) -> None:
    """Configure only control-plane and known dependency logger families.

    ``settings`` may be a ``LoggingSettings`` instance, a full ``Settings``
    instance, or ``None`` for the documented defaults. Root logging is not
    touched, and ``reset_logging`` restores the previous logger state.
    """

    global _SAVED_LOGGERS, _ACCESS_LOG_ENABLED

    if settings is not None and hasattr(settings, "logging"):
        settings = settings.logging
    level_name = getattr(settings, "level", "info") if settings is not None else "info"
    level = _LEVELS.get(level_name.lower() if isinstance(level_name, str) else "", logging.INFO)
    style = getattr(settings, "format", "json") if settings is not None else "json"
    if style not in ("json", "text"):
        style = "json"
    access_enabled = bool(getattr(settings, "access_log", True)) if settings is not None else True

    with _LOGGING_LOCK:
        _restore_locked()
        handler = _StdoutHandler(_StructuredFormatter(style))
        saved: dict[str, tuple[list[logging.Handler], int, bool, bool]] = {}
        for root in _SERVICE_LOGGER_ROOTS:
            _configure_family(saved, root, handler, level)
        for root in _FRAMEWORK_LOGGER_ROOTS:
            # Keep framework startup failures/warnings without emitting noisy
            # per-request info lines from HTTP clients.
            _configure_family(saved, root, handler, max(level, logging.WARNING))
        _SAVED_LOGGERS = saved
        _ACCESS_LOG_ENABLED = access_enabled


def reset_logging() -> None:
    """Restore loggers to their pre-``configure_logging`` state."""

    with _LOGGING_LOCK:
        _restore_locked()
