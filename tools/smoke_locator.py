"""Real-Caddy bootstrap locator smoke (isolated, fail-closed).

This module is intentionally self-contained and does not touch product code or
Compose definitions.  The host side drives a disposable smoke stack through
injected ``dc``/``run`` callables; the control-plane image is used for
one-shot, network-isolated helper containers that call the product service/CLI
layer.  Nothing in this file writes SQL directly: state checks are read-only,
and issuance/revocation/rotation use the existing product services.

Flow (opt-in, run only after the other smoke checks have completed):
  1. create an isolated pending ``proxy_only`` fixture device and issue its
     real sealed bootstrap bundle through the supported enrollment service;
  2. fetch the public lookup twice through Caddy's real HTTPS portal vhost,
     verifying signature, exact stored bytes, locator binding, cache headers,
     and Caddy route boundaries; no raw response is emitted;
  3. restart the control-plane service and verify identical bytes again;
  4. announce and promote a real successor target authority (overlap), verify
     the original stored bundle is unchanged, issue a second isolated bundle
     during overlap, and verify it through Caddy;
  5. revoke the first isolated fixture and verify ciphertext/nonce/membership
     key erasure and the uniform 404 body/cache behavior;
  6. when ``OWNMESH_SMOKE_LOCATOR_MASTER`` is enabled (default), rotate the
     instance master key via the supported bundle-store service, verify the
     remaining fixture's blob is erased and returns 404 after recreating the
     control-plane container to pick up the new key file.  The helper refuses
     if any non-locator issued bundle exists, so it cannot erase another
     subject's open bundle.  Set the flag to ``0`` to skip this global step.

Controlled environment:
  OWNMESH_SMOKE_LOCATOR=1        opt in (default off; rejects restore mode)
  OWNMESH_SMOKE_LOCATOR_MASTER   "1" (default) or "0" for the master rotation

Recommended smoke_compose.py hook (outside this task's scope): parse both flags
near the other mode checks and call ``run_locator_smoke`` immediately after
``check_clients(...)`` returns, before the final restore-quarantine block.
Pass ``dc``, ``run``, ``IMAGES["MESH_IMAGE_CONTROL"]``, ``work`` and the
existing synthetic portal host/port.  The module builds its own isolated
helper containers and mounts; no service/Compose volume changes are required.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import socket
import ssl
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

DEFAULT_PORTAL_HOST = "mesh.example.test"
DEFAULT_HTTPS_PORT = 443
CONTROL_CONFIG_PATH = "/etc/ownmesh/control.toml"
CADDY_CA_PATH = "/data/caddy/pki/authorities/local/root.crt"
HELPER_REPO_PATH = "/repo"
HELPER_ACTOR_PATH = "/repo/tools/smoke_locator.py"

DEVICE_NAME_RE = re.compile(r"^smoke-locator-[0-9a-f]{8}(?:-[ab])?$")
HEX32_RE = re.compile(r"^[0-9a-f]{32}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
KID_RE = re.compile(r"^ta_[0-9a-f]{8}$")
UUID64_RE = re.compile(r"^[0-9a-f]{64}$")
HOST_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*$")

MAX_ACTOR_STDIN = 65536
MAX_ACTOR_STDOUT = 16384
MAX_HTTP_HEADER = 16384
MAX_HTTP_BODY = 16384
MAX_BUNDLE_BYTES = 8192
MAX_LOCATOR_BYTES = 512
REQUEST_TIMEOUT_S = 5.0
ACTOR_TIMEOUT_S = 30
READY_TIMEOUT_S = 30.0
READY_INTERVAL_S = 0.25

SAFE_ACTOR_ERRORS = {
    "invalid_payload": "locator helper request invalid",
    "issue_failed": "locator fixture issuance failed",
    "lookup_verification_failed": "locator Caddy lookup verification failed",
    "signature_invalid": "locator bundle signature verification failed",
    "bytes_mismatch": "locator bundle bytes mismatch",
    "cache_headers_invalid": "locator cache behavior invalid",
    "route_check_failed": "locator Caddy route boundary check failed",
    "caddy_request_failed": "locator Caddy HTTPS request failed",
    "caddy_not_found_invalid": "locator 404 response invalid",
    "revoke_failed": "locator fixture termination failed",
    "authority_rotation_failed": "locator authority overlap rotation failed",
    "master_rotation_failed": "locator master rotation failed",
    "master_rotation_unsafe": "locator master rotation refused because other issued bundles exist",
    "internal_error": "locator helper failed",
}

READY_SCRIPT = """
import urllib.request
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
for path in ('/healthz', '/readyz'):
    with opener.open('http://127.0.0.1:8003' + path, timeout=2) as response:
        assert response.status == 200
print('ready')
"""


class LocatorSmokeError(RuntimeError):
    """Fixed, privacy-safe failure for the locator smoke."""


class _ActorError(Exception):
    def __init__(self, code: str) -> None:
        self.code = code if code in SAFE_ACTOR_ERRORS else "internal_error"
        super().__init__(self.code)


def _fail(message: str) -> None:
    raise LocatorSmokeError(message)


def _require(condition: bool, code: str = "internal_error") -> None:
    if not condition:
        raise _ActorError(code)


def _require_host_value(value: Any, code: str) -> str:
    if not isinstance(value, str) or not HOST_RE.fullmatch(value) or len(value) > 253:
        _require(False, code)
    return value


def _require_port(value: Any, code: str = "invalid_payload") -> int:
    if not isinstance(value, int) or isinstance(value, bool) or not 1 <= value <= 65535:
        _require(False, code)
    return value


# ---------------------------------------------------------------------------
# Opt-in environment contract
# ---------------------------------------------------------------------------


def locator_mode_from_env(env: dict[str, str] | None = None) -> bool:
    """Validate the opt-in flag without touching Docker or the network."""

    values = os.environ if env is None else env
    raw = values.get("OWNMESH_SMOKE_LOCATOR", "")
    if raw in ("", "0"):
        return False
    if raw != "1":
        raise RuntimeError("OWNMESH_SMOKE_LOCATOR must be 0 or 1")
    if values.get("OWNMESH_SMOKE_RESTORE") == "1":
        raise RuntimeError("locator smoke cannot run with OWNMESH_SMOKE_RESTORE=1")
    locator_master_from_env(values)
    return True


def locator_master_from_env(env: dict[str, str] | None = None) -> bool:
    """Return whether the optional global master-key rotation step runs."""

    values = os.environ if env is None else env
    raw = values.get("OWNMESH_SMOKE_LOCATOR_MASTER", "")
    if raw in ("", "1"):
        return True
    if raw == "0":
        return False
    raise RuntimeError("OWNMESH_SMOKE_LOCATOR_MASTER must be 0 or 1")


# ---------------------------------------------------------------------------
# Actor-side bounded HTTPS / response handling
# ---------------------------------------------------------------------------


def _request_bytes(host: str, path: str, *, method: str = "GET") -> bytes:
    _require_host_value(host, "invalid_payload")
    _require(
        isinstance(path, str)
        and path.startswith("/")
        and len(path) <= 256
        and "\r" not in path
        and "\n" not in path,
        "invalid_payload",
    )
    _require(method in ("GET", "HEAD"), "invalid_payload")
    return (
        f"{method} {path} HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        "Connection: close\r\n"
        "Accept-Encoding: identity\r\n\r\n"
    ).encode("ascii")


def _read_http_response(read_chunk: Any) -> tuple[int, dict[str, str], bytes]:
    """Parse one bounded HTTP/1.1 response from a chunk reader."""

    buffer = bytearray()
    header_bytes = 0

    def fill(count: int) -> None:
        while len(buffer) < count:
            chunk = read_chunk()
            _require(isinstance(chunk, (bytes, bytearray)), "caddy_request_failed")
            if not chunk:
                _require(False, "caddy_request_failed")
            buffer.extend(chunk)
            _require(len(buffer) <= MAX_HTTP_HEADER + MAX_HTTP_BODY + 1024, "caddy_request_failed")

    def read_line(limit: int) -> bytes:
        while True:
            index = buffer.find(b"\r\n")
            if index >= 0:
                if index > limit:
                    _require(False, "caddy_request_failed")
                line = bytes(buffer[:index])
                del buffer[: index + 2]
                return line
            _require(len(buffer) <= limit, "caddy_request_failed")
            chunk = read_chunk()
            _require(isinstance(chunk, (bytes, bytearray)) and bool(chunk), "caddy_request_failed")
            buffer.extend(chunk)
            _require(len(buffer) <= MAX_HTTP_HEADER + MAX_HTTP_BODY + 1024, "caddy_request_failed")

    def read_exact(count: int) -> bytes:
        fill(count)
        data = bytes(buffer[:count])
        del buffer[:count]
        return data

    status_line = read_line(MAX_HTTP_HEADER)
    header_bytes += len(status_line) + 2
    try:
        status_text = status_line.decode("ascii")
    except UnicodeDecodeError:
        _require(False, "caddy_request_failed")
    match = re.fullmatch(r"HTTP/1\.[01] ([0-9]{3})(?: .*)?", status_text)
    _require(match is not None, "caddy_request_failed")
    status = int(match.group(1), 10)

    headers: dict[str, str] = {}
    while True:
        line = read_line(MAX_HTTP_HEADER)
        header_bytes += len(line) + 2
        _require(header_bytes <= MAX_HTTP_HEADER, "caddy_request_failed")
        if not line:
            break
        _require(b":" in line, "caddy_request_failed")
        raw_name, raw_value = line.split(b":", 1)
        try:
            name = raw_name.decode("ascii").strip().lower()
            value = raw_value.decode("ascii").strip()
        except UnicodeDecodeError:
            _require(False, "caddy_request_failed")
        _require(
            re.fullmatch(r"[!#$%&'*+.^_`|~0-9a-z-]+", name) is not None,
            "caddy_request_failed",
        )
        _require(name not in headers, "caddy_request_failed")
        _require(all(ord(ch) >= 32 and ord(ch) != 127 for ch in value), "caddy_request_failed")
        headers[name] = value

    if "transfer-encoding" in headers:
        _require(headers["transfer-encoding"].strip().lower() == "chunked", "caddy_request_failed")
        _require("content-length" not in headers, "caddy_request_failed")
        body = bytearray()
        while True:
            size_line = read_line(256).split(b";", 1)[0]
            _require(re.fullmatch(rb"[0-9a-fA-F]{1,16}", size_line) is not None, "caddy_request_failed")
            size = int(size_line, 16)
            if size == 0:
                while True:
                    trailer = read_line(MAX_HTTP_HEADER)
                    header_bytes += len(trailer) + 2
                    _require(header_bytes <= MAX_HTTP_HEADER, "caddy_request_failed")
                    if not trailer:
                        break
                break
            _require(len(body) + size <= MAX_HTTP_BODY, "caddy_request_failed")
            body.extend(read_exact(size))
            _require(read_exact(2) == b"\r\n", "caddy_request_failed")
        return status, headers, bytes(body)

    if "content-length" in headers:
        raw_length = headers["content-length"]
        _require(re.fullmatch(r"[0-9]{1,6}", raw_length) is not None, "caddy_request_failed")
        length = int(raw_length, 10)
        _require(0 <= length <= MAX_HTTP_BODY, "caddy_request_failed")
        return status, headers, read_exact(length)

    body = bytearray(buffer)
    buffer.clear()
    _require(len(body) <= MAX_HTTP_BODY, "caddy_request_failed")
    while True:
        chunk = read_chunk()
        if not chunk:
            break
        _require(isinstance(chunk, (bytes, bytearray)), "caddy_request_failed")
        _require(len(body) + len(chunk) <= MAX_HTTP_BODY, "caddy_request_failed")
        body.extend(chunk)
    return status, headers, bytes(body)


def _https_get(host: str, port: int, path: str, ca_pem: str) -> tuple[int, dict[str, str], bytes]:
    _require_host_value(host, "invalid_payload")
    _require_port(port)
    _require(
        isinstance(ca_pem, str)
        and 64 <= len(ca_pem) <= 65536
        and "-----BEGIN CERTIFICATE-----" in ca_pem
        and "-----END CERTIFICATE-----" in ca_pem,
        "invalid_payload",
    )
    request = _request_bytes(host, path)
    context = ssl.create_default_context(cadata=ca_pem)
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.set_alpn_protocols(["http/1.1"])
    raw = None
    try:
        raw = socket.create_connection(("127.0.0.1", port), timeout=REQUEST_TIMEOUT_S)
        raw.settimeout(REQUEST_TIMEOUT_S)
        with context.wrap_socket(raw, server_hostname=host) as tls:
            raw = None
            tls.settimeout(REQUEST_TIMEOUT_S)
            tls.sendall(request)
            return _read_http_response(lambda: tls.recv(4096))
    except _ActorError:
        raise
    except Exception:
        raise _ActorError("caddy_request_failed") from None
    finally:
        if raw is not None:
            try:
                raw.close()
            except OSError:
                pass


def _cache_headers_valid(headers: dict[str, str]) -> bool:
    control = headers.get("cache-control")
    if not isinstance(control, str) or control.strip().lower() != "no-store":
        return False
    for forbidden in (
        "etag",
        "last-modified",
        "set-cookie",
        "access-control-allow-origin",
        "content-encoding",
        "age",
    ):
        if forbidden in headers:
            return False
    return True


def _verify_problem_body(body: bytes, *, code: str, expected_status: int, secret_id: str) -> dict[str, Any]:
    _require(isinstance(body, bytes) and 0 < len(body) <= MAX_BUNDLE_BYTES, "lookup_verification_failed")
    _require(secret_id.encode("ascii") not in body, "lookup_verification_failed")
    try:
        parsed = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        _require(False, "lookup_verification_failed")
    _require(isinstance(parsed, dict), "lookup_verification_failed")
    _require(parsed.get("code") == code, "lookup_verification_failed")
    _require(parsed.get("status") == expected_status, "lookup_verification_failed")
    _require(parsed.get("instance") == "/api/v1/bootstrap/{redacted}", "lookup_verification_failed")
    return {key: value for key, value in parsed.items() if key != "request_id"}


def _verify_issued_response(
    response: tuple[int, dict[str, str], bytes],
    context: dict[str, Any],
    *,
    now: float | int,
) -> bool:
    status, headers, body = response
    _require(status == 200, "lookup_verification_failed")
    _require(
        headers.get("content-type", "").split(";", 1)[0].strip().lower() == "application/json",
        "lookup_verification_failed",
    )
    _require(_cache_headers_valid(headers), "cache_headers_invalid")
    _require(isinstance(body, bytes) and 0 < len(body) <= MAX_BUNDLE_BYTES, "bytes_mismatch")
    _require(len(body) == context["bundle_len"], "bytes_mismatch")
    _require(hashlib.sha256(body).hexdigest() == context["bundle_sha256"], "bytes_mismatch")

    from app.domain.canonical import canonical_bytes
    from app.domain.crypto import parse_bootstrap_locator
    from app.domain.trust import verify_bootstrap_bundle

    try:
        parsed = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        _require(False, "lookup_verification_failed")
    _require(isinstance(parsed, dict), "lookup_verification_failed")
    try:
        canonical = canonical_bytes(parsed)
    except Exception:
        _require(False, "lookup_verification_failed")
    _require(canonical == body, "bytes_mismatch")
    try:
        verified = verify_bootstrap_bundle(parsed, now=now, require_unexpired=True)
    except Exception:
        _require(False, "signature_invalid")
    _require(isinstance(verified, dict) and verified.get("valid") is True, "signature_invalid")
    _require(verified.get("fingerprint") == context["fingerprint"], "lookup_verification_failed")
    _require(verified.get("bundle_bytes") == len(body), "bytes_mismatch")
    _require(parsed.get("bootstrap_id") == context["bootstrap_id"], "lookup_verification_failed")
    _require(parsed.get("portal_origin") == context["portal_origin"], "lookup_verification_failed")
    _require(parsed.get("purpose") == "enroll", "lookup_verification_failed")
    locator = verified.get("locator")
    _require(
        isinstance(locator, str)
        and 0 < len(locator.encode("ascii")) <= MAX_LOCATOR_BYTES,
        "lookup_verification_failed",
    )
    try:
        parsed_locator = parse_bootstrap_locator(locator)
    except Exception:
        _require(False, "lookup_verification_failed")
    _require(parsed_locator.portal_origin == context["portal_origin"], "lookup_verification_failed")
    _require(parsed_locator.bootstrap_id == context["bootstrap_id"], "lookup_verification_failed")
    _require(parsed_locator.fingerprint == context["fingerprint"], "lookup_verification_failed")
    _require(
        hashlib.sha256(locator.encode("ascii")).hexdigest() == context["locator_sha256"],
        "lookup_verification_failed",
    )
    return True


def _verify_gone_response(
    response: tuple[int, dict[str, str], bytes],
    *,
    bootstrap_id: str,
) -> dict[str, Any]:
    status, headers, body = response
    _require(status == 404, "caddy_not_found_invalid")
    _require(
        headers.get("content-type", "").split(";", 1)[0].strip().lower() == "application/problem+json",
        "caddy_not_found_invalid",
    )
    _require(_cache_headers_valid(headers), "cache_headers_invalid")
    normalized = _verify_problem_body(
        body, code="not_found", expected_status=404, secret_id=bootstrap_id
    )
    return normalized


def _route_checks(
    *,
    portal_host: str,
    admin_host: str,
    internal_host: str,
    headscale_host: str,
    port: int,
    bootstrap_id: str,
    ca_pem: str,
) -> bool:
    malformed = _https_get(portal_host, port, f"/api/v1/bootstrap/{bootstrap_id[:-1]}", ca_pem)
    _require(malformed[0] == 404, "route_check_failed")
    _require(len(malformed[2]) <= MAX_HTTP_BODY, "route_check_failed")
    _require(bootstrap_id.encode("ascii") not in malformed[2], "route_check_failed")

    query = _https_get(portal_host, port, f"/api/v1/bootstrap/{bootstrap_id}?x=1", ca_pem)
    _require(query[0] == 400, "route_check_failed")
    _require(_cache_headers_valid(query[1]), "route_check_failed")
    _verify_problem_body(
        query[2], code="invalid_request", expected_status=400, secret_id=bootstrap_id
    )

    for host in (admin_host, internal_host, headscale_host):
        response = _https_get(host, port, f"/api/v1/bootstrap/{bootstrap_id}", ca_pem)
        _require(response[0] == 404, "route_check_failed")
        _require(len(response[2]) <= MAX_HTTP_BODY, "route_check_failed")
        _require(bootstrap_id.encode("ascii") not in response[2], "route_check_failed")
    return True


# ---------------------------------------------------------------------------
# Embedded actor entry points (executed in the control-plane helper container)
# ---------------------------------------------------------------------------


def _actor_validate_payload(payload: Any, keys: set[str]) -> dict[str, Any]:
    _require(isinstance(payload, dict) and set(payload) == keys, "invalid_payload")
    return payload


def _actor_open_runtime(config_path: str, env: dict[str, str] | None = None) -> Any:
    from app.config import load_config
    from app.runtime import Runtime

    settings = load_config(config_path, env=os.environ if env is None else env)
    return Runtime.open(settings, initialize=False)


def _actor_issue(
    config_path: str, payload: dict[str, Any], env: dict[str, str] | None = None
) -> dict[str, Any]:
    from app.domain.crypto import (
        bootstrap_fingerprint,
        canonical_bytes,
        parse_bootstrap_locator,
    )
    from app.domain.trust import verify_bootstrap_bundle
    from app.services import devices
    from app.services.store import now_s

    payload = _actor_validate_payload(payload, {"name"})
    name = payload.get("name")
    _require(
        isinstance(name, str) and DEVICE_NAME_RE.fullmatch(name) is not None,
        "invalid_payload",
    )
    runtime = _actor_open_runtime(config_path, env)
    try:
        now = now_s()
        with runtime.db.write() as conn:
            created = devices.create_device(
                runtime,
                conn,
                {"name": name, "kind": "proxy_only", "platform": "linux"},
                now,
                "smoke-locator-issue",
            )
            row = devices.get_device_row(conn, created["id"])
            _require(row is not None, "issue_failed")
            issued = devices.action_enroll(
                runtime, conn, row, {}, now, "smoke-locator-enroll"
            )
        bundle = issued.get("bundle")
        locator = issued.get("locator")
        bootstrap_id = issued.get("bootstrap_id")
        fingerprint = issued.get("fingerprint")
        _require(isinstance(bundle, dict) and isinstance(locator, str), "issue_failed")
        _require(isinstance(bootstrap_id, str) and HEX32_RE.fullmatch(bootstrap_id) is not None, "issue_failed")
        _require(isinstance(fingerprint, str) and HEX64_RE.fullmatch(fingerprint) is not None, "issue_failed")
        verified = verify_bootstrap_bundle(bundle, now=now, require_unexpired=True)
        _require(isinstance(verified, dict) and verified.get("valid") is True, "issue_failed")
        _require(verified.get("fingerprint") == fingerprint, "issue_failed")
        _require(bootstrap_fingerprint(bundle) == fingerprint, "issue_failed")
        _require(bundle.get("bootstrap_id") == bootstrap_id, "issue_failed")
        _require(bundle.get("purpose") == "enroll", "issue_failed")
        device = bundle.get("device")
        _require(
            isinstance(device, dict)
            and isinstance(device.get("id"), str)
            and device.get("name") == name
            and device.get("kind") == "proxy_only",
            "issue_failed",
        )
        body = canonical_bytes(bundle)
        _require(0 < len(body) <= MAX_BUNDLE_BYTES, "issue_failed")
        locator_bytes = locator.encode("ascii")
        _require(0 < len(locator_bytes) <= MAX_LOCATOR_BYTES, "issue_failed")
        parsed_locator = parse_bootstrap_locator(locator)
        portal_origin = bundle.get("portal_origin")
        _require(isinstance(portal_origin, str), "issue_failed")
        _require(parsed_locator.portal_origin == portal_origin, "issue_failed")
        _require(parsed_locator.bootstrap_id == bootstrap_id, "issue_failed")
        _require(parsed_locator.fingerprint == fingerprint, "issue_failed")
        authorities = bundle.get("authority_keys")
        _require(isinstance(authorities, list) and authorities, "issue_failed")
        active = sum(1 for key in authorities if isinstance(key, dict) and key.get("status") == "active")
        retiring = sum(1 for key in authorities if isinstance(key, dict) and key.get("status") == "retiring")
        _require(active >= 1, "issue_failed")
        return {
            "ok": True,
            "device_id": device["id"],
            "device_name": name,
            "bootstrap_id": bootstrap_id,
            "fingerprint": fingerprint,
            "bundle_sha256": hashlib.sha256(body).hexdigest(),
            "bundle_len": len(body),
            "locator_sha256": hashlib.sha256(locator_bytes).hexdigest(),
            "portal_origin": portal_origin,
            "authority_active": active,
            "authority_retiring": retiring,
        }
    finally:
        runtime.close()


def _actor_revoke(
    config_path: str, payload: dict[str, Any], env: dict[str, str] | None = None
) -> dict[str, Any]:
    from app.db import schema
    from app.services import devices
    from app.services.store import now_s
    from sqlalchemy import select

    payload = _actor_validate_payload(payload, {"device_id", "device_name", "bootstrap_id"})
    device_id = payload.get("device_id")
    name = payload.get("device_name")
    bootstrap_id = payload.get("bootstrap_id")
    _require(isinstance(device_id, str) and 0 < len(device_id) <= 64, "invalid_payload")
    _require(isinstance(name, str) and DEVICE_NAME_RE.fullmatch(name) is not None, "invalid_payload")
    _require(isinstance(bootstrap_id, str) and HEX32_RE.fullmatch(bootstrap_id) is not None, "invalid_payload")
    runtime = _actor_open_runtime(config_path, env)
    try:
        now = now_s()
        with runtime.db.write() as conn:
            device = devices.get_device_row(conn, device_id)
            _require(
                device is not None
                and device.get("name") == name
                and device.get("kind") == "proxy_only"
                and name.startswith("smoke-locator-"),
                "revoke_failed",
            )
            if device.get("status") != "revoked":
                devices.action_revoke(
                    runtime,
                    conn,
                    device,
                    {"confirmation": name},
                    now,
                    "smoke-locator-revoke",
                )
        with runtime.db.read() as conn:
            bundle = conn.execute(
                select(schema.bootstrap_bundles).where(
                    schema.bootstrap_bundles.c.bootstrap_id == bootstrap_id,
                    schema.bootstrap_bundles.c.device_id == device_id,
                )
            ).first()
            device = devices.get_device_row(conn, device_id)
        _require(bundle is not None and device is not None, "revoke_failed")
        mapping = bundle._mapping
        status_superseded = mapping["status"] == "superseded"
        erased = mapping["erased_at"] is not None
        ciphertext_cleared = mapping["bundle_ciphertext"] is None
        nonce_cleared = mapping["bundle_nonce"] is None
        membership_key_cleared = mapping["membership_key_enc"] is None
        device_revoked = device.get("status") == "revoked"
        _require(
            status_superseded
            and erased
            and ciphertext_cleared
            and nonce_cleared
            and membership_key_cleared
            and device_revoked
            and mapping["bundle_sha256"] is not None,
            "revoke_failed",
        )
        return {
            "ok": True,
            "status_superseded": True,
            "erased": True,
            "ciphertext_cleared": True,
            "nonce_cleared": True,
            "membership_key_cleared": True,
            "device_revoked": True,
        }
    finally:
        runtime.close()


def _actor_authority_announce(
    config_path: str, payload: dict[str, Any], env: dict[str, str] | None = None
) -> dict[str, Any]:
    from app.db import schema
    from app.services import keys
    from app.services.store import now_s
    from sqlalchemy import select

    payload = _actor_validate_payload(payload, set())
    del payload
    runtime = _actor_open_runtime(config_path, env)
    try:
        now = now_s()
        kid = keys.announce_next_authority(runtime.db, runtime.secrets, now)
        _require(isinstance(kid, str) and KID_RE.fullmatch(kid) is not None, "authority_rotation_failed")
        with runtime.db.read() as conn:
            rows = conn.execute(
                select(schema.signing_keys).where(
                    schema.signing_keys.c.purpose == "target_certificate"
                )
            ).all()
        statuses = [row._mapping["status"] for row in rows]
        active = statuses.count("active")
        next_count = statuses.count("next")
        new_status = next(
            row._mapping["status"] for row in rows if row._mapping["kid"] == kid
        )
        _require(active >= 1 and next_count >= 1 and new_status == "next", "authority_rotation_failed")
        return {"ok": True, "kid": kid, "active": active, "next": next_count}
    finally:
        runtime.close()


def _actor_authority_promote(
    config_path: str, payload: dict[str, Any], env: dict[str, str] | None = None
) -> dict[str, Any]:
    from app.db import schema
    from app.services import keys
    from app.services.store import now_s
    from sqlalchemy import select

    payload = _actor_validate_payload(payload, {"kid"})
    kid = payload.get("kid")
    _require(isinstance(kid, str) and KID_RE.fullmatch(kid) is not None, "invalid_payload")
    runtime = _actor_open_runtime(config_path, env)
    try:
        now = now_s()
        keys.promote_authority(runtime.db, runtime.secrets, kid, now)
        with runtime.db.read() as conn:
            rows = conn.execute(
                select(schema.signing_keys).where(
                    schema.signing_keys.c.purpose == "target_certificate"
                )
            ).all()
        by_kid = {row._mapping["kid"]: row._mapping["status"] for row in rows}
        active = list(by_kid.values()).count("active")
        retiring = list(by_kid.values()).count("retiring")
        _require(
            by_kid.get(kid) == "active" and active >= 1 and retiring >= 1,
            "authority_rotation_failed",
        )
        return {"ok": True, "active": active, "retiring": retiring}
    finally:
        runtime.close()


def _actor_master_rotate(
    config_path: str, payload: dict[str, Any], env: dict[str, str] | None = None
) -> dict[str, Any]:
    from app.db import schema
    from app.services import bundles
    from app.services.store import get_setting, now_s
    from sqlalchemy import select

    payload = _actor_validate_payload(payload, {"bootstrap_id"})
    bootstrap_id = payload.get("bootstrap_id")
    _require(isinstance(bootstrap_id, str) and HEX32_RE.fullmatch(bootstrap_id) is not None, "invalid_payload")
    runtime = _actor_open_runtime(config_path, env)
    try:
        with runtime.db.read() as conn:
            old_epoch = int(get_setting(conn, "master_key_epoch", 1))
            rows = conn.execute(
                select(schema.bootstrap_bundles, schema.devices.c.name)
                .join(schema.devices, schema.devices.c.id == schema.bootstrap_bundles.c.device_id)
                .where(
                    schema.bootstrap_bundles.c.status == "issued",
                    schema.bootstrap_bundles.c.erased_at.is_(None),
                )
            ).all()
        if not rows or any(
            not isinstance(row._mapping["name"], str)
            or DEVICE_NAME_RE.fullmatch(row._mapping["name"]) is None
            for row in rows
        ):
            raise _ActorError("master_rotation_unsafe")
        if not any(row._mapping["bootstrap_id"] == bootstrap_id for row in rows):
            raise _ActorError("master_rotation_failed")
        new_epoch = bundles.rotate_master_key(runtime, now=now_s())
        with runtime.db.read() as conn:
            current_epoch = int(get_setting(conn, "master_key_epoch", 1))
            target = conn.execute(
                select(schema.bootstrap_bundles).where(
                    schema.bootstrap_bundles.c.bootstrap_id == bootstrap_id
                )
            ).first()
        _require(
            isinstance(new_epoch, int)
            and not isinstance(new_epoch, bool)
            and current_epoch == old_epoch + 1
            and new_epoch == current_epoch,
            "master_rotation_failed",
        )
        _require(target is not None, "master_rotation_failed")
        mapping = target._mapping
        flags = {
            "epoch_advanced": True,
            "bundle_erased": mapping["status"] == "superseded" and mapping["erased_at"] is not None,
            "ciphertext_cleared": mapping["bundle_ciphertext"] is None,
            "nonce_cleared": mapping["bundle_nonce"] is None,
            "membership_key_cleared": mapping["membership_key_enc"] is None,
        }
        _require(all(flags.values()), "master_rotation_failed")
        return {"ok": True, **flags}
    finally:
        runtime.close()


def _actor_lookup(_config_path: str, payload: dict[str, Any], env: dict[str, str] | None = None) -> dict[str, Any]:
    del _config_path, env
    keys = {
        "mode",
        "portal_host",
        "admin_host",
        "internal_host",
        "headscale_host",
        "https_port",
        "ca_pem",
        "bootstrap_id",
        "fingerprint",
        "bundle_sha256",
        "bundle_len",
        "locator_sha256",
        "portal_origin",
    }
    payload = _actor_validate_payload(payload, keys)
    mode = payload.get("mode")
    _require(mode in ("issued", "gone"), "invalid_payload")
    portal_host = _require_host_value(payload.get("portal_host"), "invalid_payload")
    admin_host = _require_host_value(payload.get("admin_host"), "invalid_payload")
    internal_host = _require_host_value(payload.get("internal_host"), "invalid_payload")
    headscale_host = _require_host_value(payload.get("headscale_host"), "invalid_payload")
    port = _require_port(payload.get("https_port"))
    ca_pem = payload.get("ca_pem")
    _require(
        isinstance(ca_pem, str)
        and 64 <= len(ca_pem) <= 65536
        and "-----BEGIN CERTIFICATE-----" in ca_pem
        and "-----END CERTIFICATE-----" in ca_pem,
        "invalid_payload",
    )
    bootstrap_id = payload.get("bootstrap_id")
    fingerprint = payload.get("fingerprint")
    bundle_sha256 = payload.get("bundle_sha256")
    locator_sha256 = payload.get("locator_sha256")
    bundle_len = payload.get("bundle_len")
    portal_origin = payload.get("portal_origin")
    _require(isinstance(bootstrap_id, str) and HEX32_RE.fullmatch(bootstrap_id) is not None, "invalid_payload")
    _require(isinstance(fingerprint, str) and HEX64_RE.fullmatch(fingerprint) is not None, "invalid_payload")
    _require(isinstance(bundle_sha256, str) and HEX64_RE.fullmatch(bundle_sha256) is not None, "invalid_payload")
    _require(isinstance(locator_sha256, str) and HEX64_RE.fullmatch(locator_sha256) is not None, "invalid_payload")
    _require(
        isinstance(bundle_len, int)
        and not isinstance(bundle_len, bool)
        and 0 < bundle_len <= MAX_BUNDLE_BYTES,
        "invalid_payload",
    )
    _require(isinstance(portal_origin, str) and 0 < len(portal_origin) <= 256, "invalid_payload")
    context = {
        "bootstrap_id": bootstrap_id,
        "fingerprint": fingerprint,
        "bundle_sha256": bundle_sha256,
        "bundle_len": bundle_len,
        "locator_sha256": locator_sha256,
        "portal_origin": portal_origin,
    }
    path = f"/api/v1/bootstrap/{bootstrap_id}"
    first = _https_get(portal_host, port, path, ca_pem)
    second = _https_get(portal_host, port, path, ca_pem)
    route_ok = _route_checks(
        portal_host=portal_host,
        admin_host=admin_host,
        internal_host=internal_host,
        headscale_host=headscale_host,
        port=port,
        bootstrap_id=bootstrap_id,
        ca_pem=ca_pem,
    )
    if mode == "issued":
        now = time.time()
        _verify_issued_response(first, context, now=now)
        _verify_issued_response(second, context, now=now)
        _require(first[2] == second[2], "lookup_verification_failed")
        return {
            "ok": True,
            "mode": "issued",
            "status": 200,
            "exact_bytes": True,
            "signature_valid": True,
            "cache_headers": True,
            "repeated_identical": True,
            "route_checks": route_ok,
        }
    normalized_first = _verify_gone_response(first, bootstrap_id=bootstrap_id)
    normalized_second = _verify_gone_response(second, bootstrap_id=bootstrap_id)
    _require(normalized_first == normalized_second, "caddy_not_found_invalid")
    unknown = _https_get(portal_host, port, "/api/v1/bootstrap/" + "0" * 32, ca_pem)
    normalized_unknown = _verify_gone_response(unknown, bootstrap_id="0" * 32)
    _require(normalized_unknown == normalized_first, "caddy_not_found_invalid")
    return {
        "ok": True,
        "mode": "gone",
        "status": 404,
        "erased_404": True,
        "uniform": True,
        "cache_headers": True,
        "repeated_gone": True,
        "route_checks": route_ok,
    }


_ACTOR_TASKS = {
    "issue": _actor_issue,
    "lookup": _actor_lookup,
    "revoke": _actor_revoke,
    "authority-announce": _actor_authority_announce,
    "authority-promote": _actor_authority_promote,
    "master-rotate": _actor_master_rotate,
}


def _actor_read_stdin() -> bytes:
    data = sys.stdin.buffer.read(MAX_ACTOR_STDIN + 1)
    if len(data) > MAX_ACTOR_STDIN:
        raise _ActorError("invalid_payload")
    return data


def _actor_entry(argv: list[str]) -> int:
    if len(argv) != 2 or argv[1] not in _ACTOR_TASKS:
        sys.stdout.write('{"error":"internal_error","ok":false}\n')
        sys.stdout.flush()
        return 1
    task = argv[1]
    try:
        raw = _actor_read_stdin()
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            raise _ActorError("invalid_payload") from None
        if not isinstance(payload, dict):
            raise _ActorError("invalid_payload")
        if task == "lookup":
            result = _actor_lookup("", payload)
        else:
            result = _ACTOR_TASKS[task](CONTROL_CONFIG_PATH, payload)
        if not isinstance(result, dict) or result.get("ok") is not True:
            raise _ActorError("internal_error")
    except _ActorError as exc:
        result = {"ok": False, "error": exc.code}
    except Exception:
        result = {"ok": False, "error": "internal_error"}
    sys.stdout.write(json.dumps(result, sort_keys=True, separators=(",", ":")) + "\n")
    sys.stdout.flush()
    return 0


# ---------------------------------------------------------------------------
# Host-side helper container and protocol validation
# ---------------------------------------------------------------------------


def _helper_command(
    task: str,
    *,
    control_image: str,
    repo_root: Path,
    work: Path,
    caddy_cid: str | None = None,
    state_mounts: str = "none",
) -> list[str]:
    if task not in _ACTOR_TASKS:
        raise ValueError("unknown locator actor task")
    if not isinstance(control_image, str) or not control_image or " " in control_image:
        raise ValueError("invalid control-plane image")
    if state_mounts not in ("none", "read", "write", "signing"):
        raise ValueError("invalid locator mount mode")
    repo = Path(repo_root)
    work_path = Path(work)
    state = work_path / "state"
    repo_text = repo.as_posix()
    state_text = state.as_posix()
    command = [
        "docker",
        "run",
        "--rm",
        "-i",
        "--pull=never",
        "--read-only",
        "--user=10001:10001",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        "--tmpfs=/tmp",
    ]
    if task == "lookup":
        if not isinstance(caddy_cid, str) or UUID64_RE.fullmatch(caddy_cid) is None:
            raise ValueError("invalid Caddy container id")
        command.extend(["--network=container:" + caddy_cid])
    else:
        command.append("--network=none")
    command.extend(["-v", f"{repo_text}:{HELPER_REPO_PATH}:ro"])
    if state_mounts != "none":
        command.extend(
            [
                "-v",
                f"{state_text}/config:/etc/ownmesh:ro",
                "-v",
                f"{state_text}/volumes/control-data:/var/lib/ownmesh:rw",
                "-v",
                f"{state_text}/volumes/auth-secrets:/var/lib/ownmesh/secrets:ro",
            ]
        )
    if state_mounts in ("read", "signing"):
        command.extend(
            [
                "-v",
                f"{state_text}/secrets/master.key:/run/secrets/master.key:ro",
                "-v",
                f"{state_text}/secrets/ops.token:/run/secrets/ops.token:ro",
                "-v",
                f"{state_text}/secrets/control/egress.service_token:/run/secrets/egress.service_token:ro",
                "-v",
                f"{state_text}/secrets/control/egress.metrics_token:/run/secrets/egress.metrics_token:ro",
                "-v",
                f"{state_text}/secrets/headscale.api_key:/run/secrets/headscale.api_key:ro",
            ]
        )
    if state_mounts in ("read", "signing"):
        signing_mode = "rw" if task == "authority-announce" and state_mounts == "signing" else "ro"
        command.extend(
            ["-v", f"{state_text}/secrets/signing:/run/secrets/signing:{signing_mode}"]
        )
    if state_mounts == "write":
        command.extend(["-v", f"{state_text}/secrets:/run/secrets:rw"])
    command.extend(
        [
            "--entrypoint",
            "python",
            control_image,
            "-B",
            HELPER_ACTOR_PATH,
            task,
        ]
    )
    return command


def _decode_stdout(result: Any) -> bytes:
    data = getattr(result, "stdout", b"") or b""
    if isinstance(data, str):
        data = data.encode("utf-8")
    if not isinstance(data, (bytes, bytearray)):
        _fail("locator helper failed")
    return bytes(data)


def _run_actor(
    task: str,
    payload: dict[str, Any],
    *,
    run: Any,
    control_image: str,
    repo_root: Path,
    work: Path,
    caddy_cid: str | None = None,
    state_mounts: str = "none",
) -> dict[str, Any]:
    try:
        command = _helper_command(
            task,
            control_image=control_image,
            repo_root=repo_root,
            work=work,
            caddy_cid=caddy_cid,
            state_mounts=state_mounts,
        )
    except ValueError:
        _fail("locator helper configuration failed")
    raw_input = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    if len(raw_input) > MAX_ACTOR_STDIN:
        _fail("locator helper request invalid")
    try:
        result = run(
            *command,
            input=raw_input,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=ACTOR_TIMEOUT_S,
        )
    except Exception:
        _fail("locator helper failed")
    if getattr(result, "returncode", 0) not in (0, None):
        _fail("locator helper failed")
    output = _decode_stdout(result)
    if not output or len(output) > MAX_ACTOR_STDOUT:
        _fail("locator helper failed")
    try:
        parsed = json.loads(output.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        _fail("locator helper failed")
    if not isinstance(parsed, dict):
        _fail("locator helper failed")
    if parsed.get("ok") is False:
        code = parsed.get("error")
        if set(parsed) != {"ok", "error"} or not isinstance(code, str) or code not in SAFE_ACTOR_ERRORS:
            _fail("locator helper failed")
        _fail(SAFE_ACTOR_ERRORS[code])
    if parsed.get("ok") is not True:
        _fail("locator helper failed")
    return parsed


def _validate_actor_result(task: str, result: dict[str, Any], *, expected_mode: str | None = None) -> None:
    if task == "issue":
        required = {
            "ok",
            "device_id",
            "device_name",
            "bootstrap_id",
            "fingerprint",
            "bundle_sha256",
            "bundle_len",
            "locator_sha256",
            "portal_origin",
            "authority_active",
            "authority_retiring",
        }
        if set(result) != required:
            _fail("locator helper protocol failed")
        if (
            not isinstance(result["device_id"], str)
            or not 0 < len(result["device_id"]) <= 64
            or not isinstance(result["device_name"], str)
            or DEVICE_NAME_RE.fullmatch(result["device_name"]) is None
            or not isinstance(result["bootstrap_id"], str)
            or HEX32_RE.fullmatch(result["bootstrap_id"]) is None
            or not isinstance(result["fingerprint"], str)
            or HEX64_RE.fullmatch(result["fingerprint"]) is None
            or not isinstance(result["bundle_sha256"], str)
            or HEX64_RE.fullmatch(result["bundle_sha256"]) is None
            or not isinstance(result["locator_sha256"], str)
            or HEX64_RE.fullmatch(result["locator_sha256"]) is None
            or not isinstance(result["bundle_len"], int)
            or isinstance(result["bundle_len"], bool)
            or not 0 < result["bundle_len"] <= MAX_BUNDLE_BYTES
            or not isinstance(result["portal_origin"], str)
            or not 0 < len(result["portal_origin"]) <= 256
            or not isinstance(result["authority_active"], int)
            or isinstance(result["authority_active"], bool)
            or not 1 <= result["authority_active"] <= 16
            or not isinstance(result["authority_retiring"], int)
            or isinstance(result["authority_retiring"], bool)
            or not 0 <= result["authority_retiring"] <= 16
        ):
            _fail("locator helper protocol failed")
        return
    if task == "lookup":
        mode = expected_mode
        if mode == "issued":
            required = {
                "ok",
                "mode",
                "status",
                "exact_bytes",
                "signature_valid",
                "cache_headers",
                "repeated_identical",
                "route_checks",
            }
            if (
                set(result) != required
                or result.get("mode") != "issued"
                or result.get("status") != 200
                or any(
                    result.get(key) is not True
                    for key in (
                        "exact_bytes",
                        "signature_valid",
                        "cache_headers",
                        "repeated_identical",
                        "route_checks",
                    )
                )
            ):
                _fail("locator helper protocol failed")
            return
        if mode == "gone":
            required = {
                "ok",
                "mode",
                "status",
                "erased_404",
                "uniform",
                "cache_headers",
                "repeated_gone",
                "route_checks",
            }
            if (
                set(result) != required
                or result.get("mode") != "gone"
                or result.get("status") != 404
                or any(
                    result.get(key) is not True
                    for key in ("erased_404", "uniform", "cache_headers", "repeated_gone", "route_checks")
                )
            ):
                _fail("locator helper protocol failed")
            return
        _fail("locator helper protocol failed")
    if task == "revoke":
        required = {
            "ok",
            "status_superseded",
            "erased",
            "ciphertext_cleared",
            "nonce_cleared",
            "membership_key_cleared",
            "device_revoked",
        }
        if set(result) != required or not all(
            result.get(key) is True
            for key in (
                "status_superseded",
                "erased",
                "ciphertext_cleared",
                "nonce_cleared",
                "membership_key_cleared",
                "device_revoked",
            )
        ):
            _fail("locator helper protocol failed")
        return
    if task == "authority-announce":
        if (
            set(result) != {"ok", "kid", "active", "next"}
            or not isinstance(result.get("kid"), str)
            or KID_RE.fullmatch(result["kid"]) is None
            or not isinstance(result.get("active"), int)
            or isinstance(result.get("active"), bool)
            or result["active"] < 1
            or not isinstance(result.get("next"), int)
            or isinstance(result.get("next"), bool)
            or result["next"] < 1
        ):
            _fail("locator helper protocol failed")
        return
    if task == "authority-promote":
        if (
            set(result) != {"ok", "active", "retiring"}
            or not isinstance(result.get("active"), int)
            or isinstance(result.get("active"), bool)
            or result["active"] < 1
            or not isinstance(result.get("retiring"), int)
            or isinstance(result.get("retiring"), bool)
            or result["retiring"] < 1
        ):
            _fail("locator helper protocol failed")
        return
    if task == "master-rotate":
        required = {
            "ok",
            "epoch_advanced",
            "bundle_erased",
            "ciphertext_cleared",
            "nonce_cleared",
            "membership_key_cleared",
        }
        if set(result) != required or not all(
            result.get(key) is True
            for key in (
                "epoch_advanced",
                "bundle_erased",
                "ciphertext_cleared",
                "nonce_cleared",
                "membership_key_cleared",
            )
        ):
            _fail("locator helper protocol failed")
        return
    _fail("locator helper protocol failed")


def _actor_context(result: dict[str, Any]) -> dict[str, Any]:
    return {
        "device_id": result["device_id"],
        "device_name": result["device_name"],
        "bootstrap_id": result["bootstrap_id"],
        "fingerprint": result["fingerprint"],
        "bundle_sha256": result["bundle_sha256"],
        "bundle_len": result["bundle_len"],
        "locator_sha256": result["locator_sha256"],
        "portal_origin": result["portal_origin"],
        "authority_active": result["authority_active"],
        "authority_retiring": result["authority_retiring"],
    }


def _lookup_payload(
    *,
    mode: str,
    portal_host: str,
    admin_host: str,
    internal_host: str,
    headscale_host: str,
    https_port: int,
    ca_pem: str,
    context: dict[str, Any],
) -> dict[str, Any]:
    return {
        "mode": mode,
        "portal_host": portal_host,
        "admin_host": admin_host,
        "internal_host": internal_host,
        "headscale_host": headscale_host,
        "https_port": https_port,
        "ca_pem": ca_pem,
        "bootstrap_id": context["bootstrap_id"],
        "fingerprint": context["fingerprint"],
        "bundle_sha256": context["bundle_sha256"],
        "bundle_len": context["bundle_len"],
        "locator_sha256": context["locator_sha256"],
        "portal_origin": context["portal_origin"],
    }


def _call_dc(dc: Any, *args: str) -> Any:
    try:
        result = dc(*args, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    except Exception:
        _fail("locator control-plane operation failed")
    if getattr(result, "returncode", 0) not in (0, None):
        _fail("locator control-plane operation failed")
    return result


def _caddy_cid(dc: Any) -> str:
    result = _call_dc(dc, "ps", "-q", "caddy")
    text = _decode_stdout(result).decode("ascii", "replace").strip()
    if UUID64_RE.fullmatch(text) is None:
        _fail("locator Caddy container unavailable")
    return text


def _caddy_ca(dc: Any) -> str:
    result = _call_dc(dc, "exec", "-T", "caddy", "cat", CADDY_CA_PATH)
    raw = _decode_stdout(result)
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError:
        _fail("locator Caddy CA unavailable")
    if (
        not 64 <= len(text) <= 65536
        or "-----BEGIN CERTIFICATE-----" not in text
        or "-----END CERTIFICATE-----" not in text
    ):
        _fail("locator Caddy CA unavailable")
    return text


def _wait_ready(dc: Any, *, clock: Any, sleep: Any) -> None:
    deadline = clock() + READY_TIMEOUT_S
    while True:
        try:
            result = dc(
                "exec",
                "-T",
                "control-plane",
                "python",
                "-c",
                READY_SCRIPT,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
            )
            if (
                getattr(result, "returncode", 0) in (0, None)
                and _decode_stdout(result).strip() == b"ready"
            ):
                return
        except Exception:
            pass
        if clock() >= deadline:
            _fail("locator control-plane readiness timed out")
        sleep(READY_INTERVAL_S)


def _restart_control_plane(dc: Any, *, clock: Any, sleep: Any) -> None:
    _call_dc(dc, "restart", "control-plane")
    _wait_ready(dc, clock=clock, sleep=sleep)


def _recreate_control_plane(dc: Any, *, clock: Any, sleep: Any) -> None:
    _call_dc(
        dc,
        "up",
        "--force-recreate",
        "--no-deps",
        "-d",
        "--pull",
        "never",
        "--wait",
        "--wait-timeout",
        "30",
        "control-plane",
    )
    _wait_ready(dc, clock=clock, sleep=sleep)


def _related_hosts(portal_host: str) -> tuple[str, str, str]:
    if not isinstance(portal_host, str) or not HOST_RE.fullmatch(portal_host):
        _fail("locator portal host invalid")
    parts = portal_host.split(".", 1)
    if len(parts) != 2 or parts[0] != "mesh" or not parts[1]:
        _fail("locator portal host invalid")
    domain = parts[1]
    return f"admin.{domain}", f"internal.{domain}", f"hs.{domain}"


def run_locator_smoke(
    dc: Any,
    *,
    run: Any,
    control_image: str,
    work: Path | str,
    portal_host: str = DEFAULT_PORTAL_HOST,
    https_port: int = DEFAULT_HTTPS_PORT,
    master_rotation: bool | None = None,
    repo_root: Path | str | None = None,
    clock: Any = time.monotonic,
    sleep: Any = time.sleep,
) -> dict[str, Any]:
    """Run the isolated real-Caddy locator smoke against a disposable stack."""

    if not callable(dc) or not callable(run):
        _fail("locator smoke requires dc and run callables")
    if not isinstance(control_image, str) or not control_image:
        _fail("locator control-plane image invalid")
    admin_host, internal_host, headscale_host = _related_hosts(portal_host)
    port = _require_port_host(https_port)
    if master_rotation is None:
        master_rotation = locator_master_from_env(os.environ)
    if not isinstance(master_rotation, bool):
        _fail("locator master rotation flag invalid")
    work_path = Path(work)
    repo = Path(repo_root) if repo_root is not None else Path(__file__).resolve().parents[1]

    caddy_cid = _caddy_cid(dc)
    ca_pem = _caddy_ca(dc)
    expected_origin = f"https://{portal_host}" if port == 443 else f"https://{portal_host}:{port}"
    run_id = secrets.token_hex(4)
    names = [f"smoke-locator-{run_id}-a", f"smoke-locator-{run_id}-b"]
    contexts: list[dict[str, Any]] = []
    revoked: set[str] = set()
    failure: BaseException | None = None

    def actor(task: str, payload: dict[str, Any], *, state_mounts: str) -> dict[str, Any]:
        result = _run_actor(
            task,
            payload,
            run=run,
            control_image=control_image,
            repo_root=repo,
            work=work_path,
            caddy_cid=caddy_cid if task == "lookup" else None,
            state_mounts=state_mounts,
        )
        _validate_actor_result(task, result)
        return result

    def lookup(context: dict[str, Any], mode: str) -> None:
        payload = _lookup_payload(
            mode=mode,
            portal_host=portal_host,
            admin_host=admin_host,
            internal_host=internal_host,
            headscale_host=headscale_host,
            https_port=port,
            ca_pem=ca_pem,
            context=context,
        )
        result = _run_actor(
            "lookup",
            payload,
            run=run,
            control_image=control_image,
            repo_root=repo,
            work=work_path,
            caddy_cid=caddy_cid,
            state_mounts="none",
        )
        _validate_actor_result("lookup", result, expected_mode=mode)

    def revoke(context: dict[str, Any]) -> None:
        result = actor(
            "revoke",
            {
                "device_id": context["device_id"],
                "device_name": context["device_name"],
                "bootstrap_id": context["bootstrap_id"],
            },
            state_mounts="read",
        )
        _validate_actor_result("revoke", result)
        revoked.add(context["device_name"])

    try:
        issued_a = actor("issue", {"name": names[0]}, state_mounts="read")
        _validate_actor_result("issue", issued_a)
        if (
            issued_a["portal_origin"] != expected_origin
            or issued_a["device_name"] != names[0]
            or issued_a["authority_active"] < 1
            or issued_a["authority_retiring"] != 0
        ):
            _fail("locator helper protocol failed")
        context_a = _actor_context(issued_a)
        contexts.append(context_a)
        lookup(context_a, "issued")
        print("PASS locator issued bundle read through Caddy HTTPS with verified signature/bytes/cache")

        _restart_control_plane(dc, clock=clock, sleep=sleep)
        lookup(context_a, "issued")
        print("PASS locator lookup identical after control-plane restart")

        announce = actor("authority-announce", {}, state_mounts="signing")
        _validate_actor_result("authority-announce", announce)
        promote = actor(
            "authority-promote",
            {"kid": announce["kid"]},
            state_mounts="read",
        )
        _validate_actor_result("authority-promote", promote)
        lookup(context_a, "issued")
        print("PASS locator lookup identical across authority overlap rotation")

        issued_b = actor("issue", {"name": names[1]}, state_mounts="read")
        _validate_actor_result("issue", issued_b)
        if (
            issued_b["portal_origin"] != expected_origin
            or issued_b["device_name"] != names[1]
            or issued_b["authority_active"] < 1
            or issued_b["authority_retiring"] < 1
        ):
            _fail("locator helper protocol failed")
        context_b = _actor_context(issued_b)
        contexts.append(context_b)
        lookup(context_b, "issued")
        print("PASS locator overlap-issued bundle verified through Caddy HTTPS")

        revoke(context_a)
        lookup(context_a, "gone")
        print("PASS locator terminal bundle erasure and uniform 404")

        if master_rotation:
            rotated = actor(
                "master-rotate",
                {"bootstrap_id": context_b["bootstrap_id"]},
                state_mounts="write",
            )
            _validate_actor_result("master-rotate", rotated)
            _recreate_control_plane(dc, clock=clock, sleep=sleep)
            lookup(context_b, "gone")
            revoke(context_b)
            print("PASS locator master rotation erased remaining bundle and returned 404")
            master_status = "performed"
        else:
            revoke(context_b)
            lookup(context_b, "gone")
            print("PASS locator secondary bundle terminal erasure and 404")
            master_status = "skipped"
        return {"master_rotation": master_status, "steps": 7 if master_rotation else 6}
    except BaseException as exc:
        failure = exc
        raise
    finally:
        cleanup_errors = 0
        for context in contexts:
            if context["device_name"] in revoked:
                continue
            try:
                result = _run_actor(
                    "revoke",
                    {
                        "device_id": context["device_id"],
                        "device_name": context["device_name"],
                        "bootstrap_id": context["bootstrap_id"],
                    },
                    run=run,
                    control_image=control_image,
                    repo_root=repo,
                    work=work_path,
                    state_mounts="read",
                )
                _validate_actor_result("revoke", result)
                revoked.add(context["device_name"])
            except BaseException:
                cleanup_errors += 1
        if failure is None and cleanup_errors:
            _fail("locator fixture cleanup failed")


def _require_port_host(value: Any) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or not 1 <= value <= 65535:
        _fail("locator HTTPS port invalid")
    return value


def _actor_main() -> int:
    return _actor_entry(sys.argv)


if __name__ == "__main__":
    if __debug__:
        raise SystemExit(_actor_main())
    raise RuntimeError("locator actor requires assertions enabled")
