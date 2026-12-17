"""Offline synthetic tests for tools/smoke_locator.py (no Docker/network/VM)."""

from __future__ import annotations

import copy
import hashlib
import json
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
TOOLS_ROOT = REPO_ROOT / "tools"
for path in (TOOLS_ROOT, REPO_ROOT / "services" / "control-plane"):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))

import smoke_locator  # noqa: E402

NOW_ISO = "2026-01-01T00:00:00Z"
VECTOR_PATH = REPO_ROOT / "contracts" / "protocol" / "vectors" / "bootstrap.json"
ADMIN_PASSWORD = "synthetic-locator-admin-marker"
CA_PEM = (
    "-----BEGIN CERTIFICATE-----\n"
    + "A" * 64
    + "\n-----END CERTIFICATE-----\n"
)
PORTAL_HOST = "mesh.example.test"
ADMIN_HOST = "admin.example.test"
INTERNAL_HOST = "internal.example.test"
HS_HOST = "hs.example.test"
CADDY_CID = "c" * 64


def _completed(stdout: bytes = b"", returncode: int = 0) -> subprocess.CompletedProcess:
    return subprocess.CompletedProcess(["fake"], returncode, stdout=stdout, stderr=b"")


def _golden_bundle() -> dict[str, Any]:
    vector = json.loads(VECTOR_PATH.read_text(encoding="utf-8"))["vectors"][0]
    body = vector["canonical_signed_bundle"].encode("ascii")
    return {
        "vector": vector,
        "body": body,
        "context": {
            "bootstrap_id": vector["bundle"]["bootstrap_id"],
            "fingerprint": vector["fingerprint"],
            "bundle_sha256": hashlib.sha256(body).hexdigest(),
            "bundle_len": len(body),
            "locator_sha256": hashlib.sha256(vector["locator"].encode("ascii")).hexdigest(),
            "portal_origin": vector["bundle"]["portal_origin"],
        },
        "headers": {
            "content-type": "application/json",
            "cache-control": "no-store",
            "pragma": "no-cache",
        },
        "now": 1767225660.0,
    }


def _problem_body(code: str = "not_found", status: int = 404, instance: str | None = None) -> bytes:
    return json.dumps(
        {
            "type": "about:blank",
            "title": "Not Found" if status == 404 else "Bad Request",
            "status": status,
            "detail": "Not found" if status == 404 else "Unexpected query parameters",
            "instance": instance or "/api/v1/bootstrap/{redacted}",
            "code": code,
            "request_id": "req_synthetic",
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


# ---------------------------------------------------------------------------
# Environment contract and helper command/mount isolation
# ---------------------------------------------------------------------------


def test_locator_env_contract() -> None:
    assert smoke_locator.locator_mode_from_env({}) is False
    assert smoke_locator.locator_mode_from_env({"OWNMESH_SMOKE_LOCATOR": "0"}) is False
    assert smoke_locator.locator_mode_from_env({"OWNMESH_SMOKE_LOCATOR": "1"}) is True
    with pytest.raises(RuntimeError, match="OWNMESH_SMOKE_LOCATOR must be 0 or 1"):
        smoke_locator.locator_mode_from_env({"OWNMESH_SMOKE_LOCATOR": "2"})
    with pytest.raises(RuntimeError, match="OWNMESH_SMOKE_RESTORE=1"):
        smoke_locator.locator_mode_from_env(
            {"OWNMESH_SMOKE_LOCATOR": "1", "OWNMESH_SMOKE_RESTORE": "1"}
        )
    assert smoke_locator.locator_master_from_env({}) is True
    assert smoke_locator.locator_master_from_env({"OWNMESH_SMOKE_LOCATOR_MASTER": "1"}) is True
    assert smoke_locator.locator_master_from_env({"OWNMESH_SMOKE_LOCATOR_MASTER": "0"}) is False
    with pytest.raises(RuntimeError, match="OWNMESH_SMOKE_LOCATOR_MASTER must be 0 or 1"):
        smoke_locator.locator_mode_from_env(
            {"OWNMESH_SMOKE_LOCATOR": "1", "OWNMESH_SMOKE_LOCATOR_MASTER": "yes"}
        )


def test_related_hosts_and_invalid_inputs() -> None:
    assert smoke_locator._related_hosts("mesh.example.test") == (
        "admin.example.test",
        "internal.example.test",
        "hs.example.test",
    )
    for bad in ("admin.example.test", "mesh.", "mesh.example.test/", "mesh..test", "MESH.example.test"):
        with pytest.raises(smoke_locator.LocatorSmokeError, match="portal host invalid"):
            smoke_locator._related_hosts(bad)
    with pytest.raises(smoke_locator.LocatorSmokeError):
        smoke_locator.run_locator_smoke(None, run=lambda *a, **k: None, control_image="img", work="/tmp")


def test_helper_commands_use_least_privilege_mounts_and_never_put_secrets_in_argv(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    work = tmp_path / "work"
    state = work / "state"
    repo_text = repo.as_posix()
    state_text = state.as_posix()
    base = dict(control_image="ownmesh-ci/control-plane:test", repo_root=repo, work=work)

    issue = smoke_locator._helper_command("issue", state_mounts="read", **base)
    assert issue[0:3] == ["docker", "run", "--rm"]
    assert "--pull=never" in issue and "--read-only" in issue
    assert "--user=10001:10001" in issue
    assert "--cap-drop=ALL" in issue
    assert "--security-opt=no-new-privileges:true" in issue
    assert "--tmpfs=/tmp" in issue
    assert "--network=none" in issue
    assert f"{repo_text}:/repo:ro" in issue
    assert f"{state_text}/config:/etc/ownmesh:ro" in issue
    assert f"{state_text}/volumes/control-data:/var/lib/ownmesh:rw" in issue
    assert f"{state_text}/volumes/auth-secrets:/var/lib/ownmesh/secrets:ro" in issue
    assert f"{state_text}/secrets/master.key:/run/secrets/master.key:ro" in issue
    assert f"{state_text}/secrets/signing:/run/secrets/signing:ro" in issue
    assert not any("docker.sock" in part for part in issue)
    assert not any("rw" in part and "/run/secrets" in part for part in issue)
    assert issue[-4:] == [
        "ownmesh-ci/control-plane:test",
        "-B",
        "/repo/tools/smoke_locator.py",
        "issue",
    ]

    announce = smoke_locator._helper_command(
        "authority-announce", state_mounts="signing", **base
    )
    assert f"{state_text}/secrets/signing:/run/secrets/signing:rw" in announce
    promote = smoke_locator._helper_command(
        "authority-promote", state_mounts="read", **base
    )
    assert f"{state_text}/secrets/signing:/run/secrets/signing:ro" in promote
    master = smoke_locator._helper_command(
        "master-rotate", state_mounts="write", **base
    )
    assert f"{state_text}/secrets:/run/secrets:rw" in master
    assert f"{state_text}/volumes/control-data:/var/lib/ownmesh:rw" in master

    lookup = smoke_locator._helper_command(
        "lookup", state_mounts="none", caddy_cid=CADDY_CID, **base
    )
    assert f"--network=container:{CADDY_CID}" in lookup
    assert f"{repo_text}:/repo:ro" in lookup
    assert not any("/work/state" in part or "state/" in part for part in lookup)
    assert not any("/run/secrets" in part for part in lookup)
    with pytest.raises(ValueError):
        smoke_locator._helper_command("lookup", state_mounts="none", **base)
    with pytest.raises(ValueError):
        smoke_locator._helper_command("bogus", state_mounts="none", **base)


# ---------------------------------------------------------------------------
# Bounded HTTP parser and request safety
# ---------------------------------------------------------------------------


def _chunks(data: bytes, size: int = 7) -> Any:
    offset = 0

    def reader() -> bytes:
        nonlocal offset
        if offset >= len(data):
            return b""
        chunk = data[offset : offset + size]
        offset += len(chunk)
        return chunk

    return reader


def test_request_bytes_are_minimal_get_without_credentials_or_body() -> None:
    request = smoke_locator._request_bytes("mesh.example.test", "/api/v1/bootstrap/" + "a" * 32)
    assert request.startswith(b"GET /api/v1/bootstrap/" + b"a" * 32 + b" HTTP/1.1\r\n")
    assert b"Host: mesh.example.test\r\n" in request
    assert b"Connection: close\r\n" in request
    assert b"Accept-Encoding: identity\r\n" in request
    assert request.endswith(b"\r\n\r\n")
    lowered = request.lower()
    for forbidden in (b"authorization", b"cookie", b"content-length", b"body"):
        assert forbidden not in lowered
    with pytest.raises(smoke_locator._ActorError):
        smoke_locator._request_bytes("mesh.example.test", "/x\r\nInjected: 1")
    with pytest.raises(smoke_locator._ActorError):
        smoke_locator._request_bytes("mesh.example.test", "/x", method="POST")


def test_http_response_parser_content_length_chunked_and_fail_closed() -> None:
    raw = (
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
        b"Cache-Control: no-store\r\nContent-Length: 5\r\n\r\nhello"
    )
    status, headers, body = smoke_locator._read_http_response(_chunks(raw))
    assert status == 200 and headers["content-type"] == "application/json" and body == b"hello"

    chunked = (
        b"HTTP/1.1 404 Not Found\r\nContent-Type: application/problem+json\r\n"
        b"Transfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n"
    )
    status, headers, body = smoke_locator._read_http_response(_chunks(chunked, 3))
    assert status == 404 and headers["transfer-encoding"] == "chunked" and body == b"{}"

    close_delimited = b"HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\nabc"
    status, _, body = smoke_locator._read_http_response(_chunks(close_delimited))
    assert status == 200 and body == b"abc"

    invalid = [
        b"HTTP/1.1 20 OK\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nBadHeader\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nX: 1\r\nX: 2\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 999999\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 1\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nab",
    ]
    for index, payload in enumerate(invalid):
        if index == len(invalid) - 1:
            # The bounded reader accepts a complete exact length; trailing bytes are ignored.
            assert smoke_locator._read_http_response(_chunks(payload))[2] == b"ab"
            continue
        with pytest.raises(smoke_locator._ActorError) as excinfo:
            smoke_locator._read_http_response(_chunks(payload))
        assert excinfo.value.code == "caddy_request_failed"


# ---------------------------------------------------------------------------
# Signature / exact bytes / locator / cache verification (offline vectors)
# ---------------------------------------------------------------------------


def test_golden_bundle_verification_exact_bytes_signature_locator_and_cache() -> None:
    fixture = _golden_bundle()
    response = (200, dict(fixture["headers"]), fixture["body"])
    assert smoke_locator._verify_issued_response(
        response, fixture["context"], now=fixture["now"]
    ) is True


@pytest.mark.parametrize(
    ("mutate", "code"),
    [
        (lambda b: b + b" ", "bytes_mismatch"),
        (lambda b: b.replace(b"ta_k0", b"ta_k9"), "bytes_mismatch"),
        (lambda b: json.dumps(json.loads(b), separators=(", ", ": ")).encode(), "bytes_mismatch"),
        (lambda b: b[:-1], "bytes_mismatch"),
    ],
)
def test_issued_verification_rejects_byte_tampering(mutate, code: str) -> None:
    fixture = _golden_bundle()
    body = mutate(fixture["body"])
    context = fixture["context"]
    with pytest.raises(smoke_locator._ActorError) as excinfo:
        smoke_locator._verify_issued_response(
            (200, dict(fixture["headers"]), body), context, now=fixture["now"]
        )
    assert excinfo.value.code == code
    assert str(excinfo.value) == code


@pytest.mark.parametrize(
    ("header_change", "expected_code"),
    [
        ({"cache-control": "public, max-age=300"}, "cache_headers_invalid"),
        ({"cache-control": "no-store", "etag": '"abc"'}, "cache_headers_invalid"),
        ({"cache-control": "no-store", "last-modified": NOW_ISO}, "cache_headers_invalid"),
        ({"cache-control": "no-store", "set-cookie": "session=x"}, "cache_headers_invalid"),
        ({"cache-control": "no-store", "access-control-allow-origin": "*"}, "cache_headers_invalid"),
        ({"cache-control": "no-store", "content-encoding": "gzip"}, "cache_headers_invalid"),
        ({"cache-control": "no-store", "content-type": "text/plain"}, "lookup_verification_failed"),
    ],
)
def test_issued_verification_requires_no_store_headers(header_change, expected_code: str) -> None:
    fixture = _golden_bundle()
    headers = dict(fixture["headers"])
    headers.update(header_change)
    with pytest.raises(smoke_locator._ActorError) as excinfo:
        smoke_locator._verify_issued_response(
            (200, headers, fixture["body"]), fixture["context"], now=fixture["now"]
        )
    assert excinfo.value.code == expected_code


def test_issued_verification_binding_and_expiry_fail_closed() -> None:
    fixture = _golden_bundle()
    base_context = fixture["context"]
    for key, value, code in [
        ("bootstrap_id", "b" * 32, "lookup_verification_failed"),
        ("fingerprint", "c" * 64, "lookup_verification_failed"),
        ("portal_origin", "https://other.example.test", "lookup_verification_failed"),
        ("locator_sha256", "d" * 64, "lookup_verification_failed"),
    ]:
        context = dict(base_context, **{key: value})
        with pytest.raises(smoke_locator._ActorError) as excinfo:
            smoke_locator._verify_issued_response(
                (200, dict(fixture["headers"]), fixture["body"]), context, now=fixture["now"]
            )
        assert excinfo.value.code == code
    with pytest.raises(smoke_locator._ActorError) as excinfo:
        smoke_locator._verify_issued_response(
            (200, dict(fixture["headers"]), fixture["body"]),
            base_context,
            now=fixture["now"] + 3600,
        )
    assert excinfo.value.code == "signature_invalid"
    with pytest.raises(smoke_locator._ActorError):
        smoke_locator._verify_issued_response(
            (200, dict(fixture["headers"]), fixture["body"]),
            dict(base_context, bundle_len=len(fixture["body"]) + 1),
            now=fixture["now"],
        )
    with pytest.raises(smoke_locator._ActorError) as excinfo:
        smoke_locator._verify_issued_response(
            (302, dict(fixture["headers"]), b""), base_context, now=fixture["now"]
        )
    assert excinfo.value.code == "lookup_verification_failed"


def test_gone_response_uniform_404_and_cache_checks() -> None:
    fixture = _golden_bundle()
    bid = fixture["context"]["bootstrap_id"]
    headers = {
        "content-type": "application/problem+json",
        "cache-control": "no-store",
    }
    body = _problem_body()
    normalized = smoke_locator._verify_gone_response((404, headers, body), bootstrap_id=bid)
    assert normalized["code"] == "not_found"
    assert "request_id" not in normalized

    leak = _problem_body(instance="/api/v1/bootstrap/" + bid)
    with pytest.raises(smoke_locator._ActorError) as excinfo:
        smoke_locator._verify_gone_response((404, headers, leak), bootstrap_id=bid)
    assert excinfo.value.code == "lookup_verification_failed"
    for changed_headers, code in [
        (dict(headers, **{"cache-control": "public"}), "cache_headers_invalid"),
        (dict(headers, **{"etag": '"x"'}), "cache_headers_invalid"),
        (dict(headers, **{"set-cookie": "x=y"}), "cache_headers_invalid"),
        (dict(headers, **{"content-type": "application/json"}), "caddy_not_found_invalid"),
    ]:
        with pytest.raises(smoke_locator._ActorError) as excinfo:
            smoke_locator._verify_gone_response((404, changed_headers, body), bootstrap_id=bid)
        assert excinfo.value.code == code
    with pytest.raises(smoke_locator._ActorError):
        smoke_locator._verify_gone_response((200, headers, body), bootstrap_id=bid)
    with pytest.raises(smoke_locator._ActorError):
        smoke_locator._verify_problem_body(
            _problem_body(code="invalid_request", status=400),
            code="not_found",
            expected_status=404,
            secret_id=bid,
        )


# ---------------------------------------------------------------------------
# Actor service flow against a real temporary SQLite runtime (offline)
# ---------------------------------------------------------------------------


def _prepare_temp_runtime(tmp_path: Path) -> str:
    from app.config import make_test_config, write_test_config
    from app.runtime import Runtime

    cfg_path = write_test_config(tmp_path, {"development": {"fake_headscale": True}})
    settings = make_test_config(tmp_path, {"development": {"fake_headscale": True}})
    runtime = Runtime.open(settings, initialize=True, admin_password=ADMIN_PASSWORD)
    runtime.close()
    return str(cfg_path)


def test_actor_issue_revoke_authority_master_flow_offline(tmp_path: Path) -> None:
    cfg_path = _prepare_temp_runtime(tmp_path)
    actor = smoke_locator

    issued_a = actor._actor_issue(
        cfg_path, {"name": "smoke-locator-0123abcd-a"}, env={}
    )
    assert set(issued_a) == {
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
    assert issued_a["ok"] is True
    assert issued_a["device_name"] == "smoke-locator-0123abcd-a"
    assert issued_a["authority_active"] == 1 and issued_a["authority_retiring"] == 0
    assert "ownmesh://join" not in repr(issued_a)
    assert "bundle" not in repr(issued_a).lower() or issued_a["bundle_sha256"]

    issued_b = actor._actor_issue(
        cfg_path, {"name": "smoke-locator-0123abcd-b"}, env={}
    )
    assert issued_b["ok"] is True

    announce = actor._actor_authority_announce(cfg_path, {}, env={})
    assert set(announce) == {"ok", "kid", "active", "next"}
    assert announce["active"] == 1 and announce["next"] == 1
    promote = actor._actor_authority_promote(cfg_path, {"kid": announce["kid"]}, env={})
    assert promote == {"ok": True, "active": 1, "retiring": 1}

    issued_overlap = actor._actor_issue(
        cfg_path, {"name": "smoke-locator-0123abc1-a"}, env={}
    )
    assert issued_overlap["authority_active"] == 1
    assert issued_overlap["authority_retiring"] == 1

    revoked = actor._actor_revoke(
        cfg_path,
        {
            "device_id": issued_a["device_id"],
            "device_name": issued_a["device_name"],
            "bootstrap_id": issued_a["bootstrap_id"],
        },
        env={},
    )
    assert revoked["ok"] is True and revoked["erased"] is True

    # Safety: a non-locator device/bundle must not be revoked or master-erased.
    from app.config import make_test_config
    from app.runtime import Runtime
    from app.services import devices
    from app.services.store import now_s

    settings = make_test_config(tmp_path, {"development": {"fake_headscale": True}})
    runtime = Runtime.open(settings, initialize=False)
    try:
        ts = now_s()
        with runtime.db.write() as conn:
            other = devices.create_device(
                runtime,
                conn,
                {"name": "smoke-0", "kind": "proxy_only", "platform": "linux"},
                ts,
                "synthetic-other",
            )
            row = devices.get_device_row(conn, other["id"])
            assert row is not None
            other_issued = devices.action_enroll(
                runtime, conn, row, {}, ts, "synthetic-other-enroll"
            )
    finally:
        runtime.close()
    with pytest.raises(actor._ActorError) as excinfo:
        actor._actor_revoke(
            cfg_path,
            {
                "device_id": other["id"],
                "device_name": "smoke-0",
                "bootstrap_id": other_issued["bootstrap_id"],
            },
            env={},
        )
    assert excinfo.value.code == "invalid_payload"
    with pytest.raises(actor._ActorError) as excinfo:
        actor._actor_master_rotate(
            cfg_path, {"bootstrap_id": issued_overlap["bootstrap_id"]}, env={}
        )
    assert excinfo.value.code == "master_rotation_unsafe"

    # Remove the simulated other subject, then master rotation must erase the
    # remaining locator fixture and advance the sealed-store epoch.
    runtime = Runtime.open(settings, initialize=False)
    try:
        ts = now_s()
        with runtime.db.write() as conn:
            row = devices.get_device_row(conn, other["id"])
            assert row is not None
            devices.action_revoke(
                runtime, conn, row, {"confirmation": "smoke-0"}, ts, "synthetic-other-revoke"
            )
    finally:
        runtime.close()
    rotated = actor._actor_master_rotate(
        cfg_path, {"bootstrap_id": issued_overlap["bootstrap_id"]}, env={}
    )
    assert rotated == {
        "ok": True,
        "epoch_advanced": True,
        "bundle_erased": True,
        "ciphertext_cleared": True,
        "nonce_cleared": True,
        "membership_key_cleared": True,
    }
    revoked_after_master = actor._actor_revoke(
        cfg_path,
        {
            "device_id": issued_overlap["device_id"],
            "device_name": issued_overlap["device_name"],
            "bootstrap_id": issued_overlap["bootstrap_id"],
        },
        env={},
    )
    assert revoked_after_master["ok"] is True
    assert "ownmesh://join" not in repr(issued_overlap)


def test_actor_error_protocol_never_echoes_input(monkeypatch, capsys) -> None:
    secret_marker = "SYNTHETIC-SECRET-MARKER"
    monkeypatch.setattr(sys, "argv", ["smoke_locator.py", "bogus"])
    assert smoke_locator._actor_entry(["smoke_locator.py", "bogus"]) == 1
    output = capsys.readouterr().out
    assert secret_marker not in output
    assert json.loads(output) == {"error": "internal_error", "ok": False}

    good = {"name": "smoke-locator-0123abcd-a", "extra": secret_marker}
    raw = json.dumps(good).encode()

    class StubBuffer:
        def read(self, size: int) -> bytes:
            del size
            return raw

    monkeypatch.setattr(sys, "stdin", SimpleNamespace(buffer=StubBuffer()))
    assert smoke_locator._actor_entry(["smoke_locator.py", "issue"]) == 0
    output = capsys.readouterr().out
    assert json.loads(output) == {"error": "invalid_payload", "ok": False}
    assert secret_marker not in output
    assert "Traceback" not in output


# ---------------------------------------------------------------------------
# Orchestration flow with fake dc/run (no Docker or network)
# ---------------------------------------------------------------------------


class FakeStack:
    def __init__(self, *, fail_lookup: bool = False, master: bool = True) -> None:
        self.fail_lookup = fail_lookup
        self.master = master
        self.events: list[str] = []
        self.dc_calls: list[tuple[str, ...]] = []
        self.run_calls: list[tuple[list[str], dict[str, Any]]] = []
        self.issued: list[dict[str, Any]] = []
        self.kids: list[str] = []
        self.lookup_count = 0

    def dc(self, *args: str, **kwargs: Any):
        del kwargs
        self.dc_calls.append(tuple(args))
        self.events.append("dc:" + " ".join(args))
        if args[:2] == ("ps", "-q"):
            return _completed((CADDY_CID + "\n").encode())
        if args[:4] == ("exec", "-T", "caddy", "cat"):
            return _completed(CA_PEM.encode())
        if args[:3] == ("restart", "control-plane",) or args[:1] == ("restart",):
            return _completed(b"")
        if args[:3] == ("up", "--force-recreate", "--no-deps"):
            return _completed(b"")
        if args[:3] == ("exec", "-T", "control-plane") and "ready" in " ".join(args):
            return _completed(b"ready\n")
        raise AssertionError(f"unexpected dc call: {args!r}")

    def run(self, *command: str, **kwargs: Any):
        self.run_calls.append((list(command), dict(kwargs)))
        task = command[-1]
        self.events.append("run:" + task)
        payload = json.loads(kwargs["input"].decode("utf-8"))
        assert "STDIN-SECRET" not in " ".join(command)
        if task == "issue":
            index = len(self.issued)
            letter = "a" if index == 0 else "b"
            result = {
                "ok": True,
                "device_id": f"dev_synth{index}",
                "device_name": payload["name"],
                "bootstrap_id": (f"{index + 1:02d}" + "a" * 30),
                "fingerprint": "f" * 64,
                "bundle_sha256": "e" * 64,
                "bundle_len": 1000,
                "locator_sha256": "d" * 64,
                "portal_origin": "https://mesh.example.test",
                "authority_active": 1,
                "authority_retiring": 1 if self.kids else 0,
            }
            assert letter
            self.issued.append(result)
            return _completed((json.dumps(result) + "\n").encode())
        if task == "lookup":
            self.lookup_count += 1
            mode = payload["mode"]
            if self.fail_lookup and mode == "issued" and self.lookup_count == 2:
                return _completed(b'{"error":"cache_headers_invalid","ok":false}\n')
            if mode == "issued":
                result = {
                    "ok": True,
                    "mode": "issued",
                    "status": 200,
                    "exact_bytes": True,
                    "signature_valid": True,
                    "cache_headers": True,
                    "repeated_identical": True,
                    "route_checks": True,
                }
            else:
                result = {
                    "ok": True,
                    "mode": "gone",
                    "status": 404,
                    "erased_404": True,
                    "uniform": True,
                    "cache_headers": True,
                    "repeated_gone": True,
                    "route_checks": True,
                }
            return _completed((json.dumps(result) + "\n").encode())
        if task == "revoke":
            result = {
                "ok": True,
                "status_superseded": True,
                "erased": True,
                "ciphertext_cleared": True,
                "nonce_cleared": True,
                "membership_key_cleared": True,
                "device_revoked": True,
            }
            return _completed((json.dumps(result) + "\n").encode())
        if task == "authority-announce":
            result = {"ok": True, "kid": "ta_abcdef01", "active": 1, "next": 1}
            self.kids.append(result["kid"])
            return _completed((json.dumps(result) + "\n").encode())
        if task == "authority-promote":
            result = {"ok": True, "active": 1, "retiring": 1}
            return _completed((json.dumps(result) + "\n").encode())
        if task == "master-rotate":
            result = {
                "ok": True,
                "epoch_advanced": True,
                "bundle_erased": True,
                "ciphertext_cleared": True,
                "nonce_cleared": True,
                "membership_key_cleared": True,
            }
            return _completed((json.dumps(result) + "\n").encode())
        raise AssertionError(f"unexpected actor task {task}")


def test_run_locator_smoke_flow_orders_steps_without_leaking_markers(capsys, tmp_path: Path) -> None:
    stack = FakeStack()
    result = smoke_locator.run_locator_smoke(
        stack.dc,
        run=stack.run,
        control_image="ownmesh-ci/control-plane:test",
        work=tmp_path / "work",
        portal_host=PORTAL_HOST,
        https_port=443,
        master_rotation=True,
        clock=lambda: 0.0,
        sleep=lambda _: None,
    )
    assert result == {"master_rotation": "performed", "steps": 7}
    tasks = [event.split(":", 1)[1] for event in stack.events if event.startswith("run:")]
    assert tasks.count("issue") == 2
    assert tasks.count("lookup") == 6
    assert tasks.count("revoke") == 2
    assert tasks.count("authority-announce") == 1
    assert tasks.count("authority-promote") == 1
    assert tasks.count("master-rotate") == 1
    assert stack.events.index("run:issue") < stack.events.index("run:lookup")
    assert stack.events.index("dc:restart control-plane") < stack.events.index("run:authority-announce")
    assert any(call[:3] == ("up", "--force-recreate", "--no-deps") for call in stack.dc_calls)
    # Lookup helpers never receive state mounts; authority announce gets a
    # writable signing directory; master rotation gets a writable secrets root.
    for command, kwargs in stack.run_calls:
        task = command[-1]
        payload = json.loads(kwargs["input"].decode("utf-8"))
        if task == "lookup":
            assert f"--network=container:{CADDY_CID}" in command
            assert not any("/work/state" in part for part in command)
            assert payload["bootstrap_id"] not in " ".join(command)
        if task == "authority-announce":
            assert any("secrets/signing:/run/secrets/signing:rw" in part for part in command)
        if task == "master-rotate":
            assert any("secrets:/run/secrets:rw" in part for part in command)
        assert all("docker.sock" not in part for part in command)
    output = capsys.readouterr()
    for marker in (
        "a" * 30,
        "f" * 64,
        "e" * 64,
        "d" * 64,
        "ownmesh://join",
        "STDIN-SECRET",
        "ta_abcdef01",
        "dev_synth",
    ):
        assert marker not in output.out
        assert marker not in output.err


def test_run_locator_smoke_master_skip_still_erases_both_subjects(capsys, tmp_path: Path) -> None:
    stack = FakeStack()
    result = smoke_locator.run_locator_smoke(
        stack.dc,
        run=stack.run,
        control_image="ownmesh-ci/control-plane:test",
        work=tmp_path / "work",
        master_rotation=False,
        clock=lambda: 0.0,
        sleep=lambda _: None,
    )
    assert result == {"master_rotation": "skipped", "steps": 6}
    tasks = [event.split(":", 1)[1] for event in stack.events if event.startswith("run:")]
    assert tasks.count("master-rotate") == 0
    assert tasks.count("revoke") == 2
    assert not any(call[:3] == ("up", "--force-recreate", "--no-deps") for call in stack.dc_calls)
    assert "master rotation" not in capsys.readouterr().out


def test_run_locator_smoke_failure_is_fixed_and_cleans_up_fixture(capsys, tmp_path: Path) -> None:
    stack = FakeStack(fail_lookup=True)
    with pytest.raises(smoke_locator.LocatorSmokeError) as excinfo:
        smoke_locator.run_locator_smoke(
            stack.dc,
            run=stack.run,
            control_image="ownmesh-ci/control-plane:test",
            work=tmp_path / "work",
            master_rotation=False,
            clock=lambda: 0.0,
            sleep=lambda _: None,
        )
    assert str(excinfo.value) == "locator cache behavior invalid"
    tasks = [event.split(":", 1)[1] for event in stack.events if event.startswith("run:")]
    assert tasks[-1] == "revoke"
    output = capsys.readouterr()
    assert "f" * 64 not in output.out + output.err
    assert "dev_synth" not in output.out + output.err


def test_actor_protocol_rejects_malformed_extra_fields_and_nonzero(
    monkeypatch, tmp_path: Path
) -> None:
    issue_template = None

    def malformed_run(*command: str, **kwargs: Any):
        nonlocal issue_template
        del command
        raw = kwargs.get("stdout")
        assert raw == subprocess.PIPE
        issue_template = _completed(
            b'{"ok":true,"device_id":"dev_x","device_name":"smoke-locator-0123abcd-a",'
            b'"bootstrap_id":"' + b"a" * 32 + b'","fingerprint":"' + b"f" * 64
            + b'","bundle_sha256":"' + b"e" * 64 + b'","bundle_len":1,'
            b'"locator_sha256":"' + b"d" * 64 + b'","portal_origin":"https://mesh.example.test",'
            b'"authority_active":1,"authority_retiring":0,"secret":"LEAK-DO-NOT-ECHO"}\n'
        )
        return issue_template

    with pytest.raises(smoke_locator.LocatorSmokeError) as excinfo:
        malformed = smoke_locator._run_actor(
            "issue",
            {"name": "smoke-locator-0123abcd-a"},
            run=malformed_run,
            control_image="ownmesh-ci/control-plane:test",
            repo_root=tmp_path / "repo",
            work=tmp_path / "work",
            state_mounts="read",
        )
        smoke_locator._validate_actor_result("issue", malformed)
    assert str(excinfo.value) == "locator helper protocol failed"
    assert "LEAK" not in str(excinfo.value)

    with pytest.raises(smoke_locator.LocatorSmokeError) as excinfo:
        smoke_locator._run_actor(
            "issue",
            {"name": "smoke-locator-0123abcd-a"},
            run=lambda *a, **k: _completed(b"not json"),
            control_image="ownmesh-ci/control-plane:test",
            repo_root=tmp_path / "repo",
            work=tmp_path / "work",
            state_mounts="read",
        )
    assert str(excinfo.value) == "locator helper failed"

    with pytest.raises(smoke_locator.LocatorSmokeError) as excinfo:
        smoke_locator._run_actor(
            "issue",
            {"name": "smoke-locator-0123abcd-a"},
            run=lambda *a, **k: _completed(b"", returncode=7),
            control_image="ownmesh-ci/control-plane:test",
            repo_root=tmp_path / "repo",
            work=tmp_path / "work",
            state_mounts="read",
        )
    assert str(excinfo.value) == "locator helper failed"

    def raising_run(*args, **kwargs):
        raise RuntimeError("SYNTHETIC-RUNNER-LEAK")

    with pytest.raises(smoke_locator.LocatorSmokeError) as excinfo:
        smoke_locator._run_actor(
            "issue",
            {"name": "smoke-locator-0123abcd-a"},
            run=raising_run,
            control_image="ownmesh-ci/control-plane:test",
            repo_root=tmp_path / "repo",
            work=tmp_path / "work",
            state_mounts="read",
        )
    assert str(excinfo.value) == "locator helper failed"
    assert "SYNTHETIC" not in str(excinfo.value)


def test_lookup_payload_never_carries_raw_bundle_or_token() -> None:
    context = {
        "bootstrap_id": "a" * 32,
        "fingerprint": "f" * 64,
        "bundle_sha256": "e" * 64,
        "bundle_len": 1000,
        "locator_sha256": "d" * 64,
        "portal_origin": "https://mesh.example.test",
    }
    payload = smoke_locator._lookup_payload(
        mode="issued",
        portal_host=PORTAL_HOST,
        admin_host=ADMIN_HOST,
        internal_host=INTERNAL_HOST,
        headscale_host=HS_HOST,
        https_port=443,
        ca_pem=CA_PEM,
        context=context,
    )
    assert set(payload) == {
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
    assert "bundle" not in payload and "token" not in payload and "locator" not in payload
    assert copy.deepcopy(payload) == payload
