"""Shared fixtures/helpers for meshctl tests (real files/SQLite/HTTP servers; no mocks of the unit under test)."""

from __future__ import annotations

import copy
import json
import os
import sqlite3
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from meshctl.bootstrap import bootstrap
from meshctl.config import load_deployment
from meshctl.util import repo_root

ADMIN_PASSWORD = "Correct-Horse-Battery-9"
NEW_PASSWORD = "Quarantine-New-Password-7"


@pytest.fixture(scope="session")
def repo() -> Path:
    return repo_root()


@pytest.fixture(scope="session")
def example_dep(repo: Path) -> dict[str, Any]:
    return load_deployment(repo / "deploy" / "deployment.example.toml")


@pytest.fixture()
def dep_copy(example_dep: dict[str, Any]) -> dict[str, Any]:
    return copy.deepcopy(example_dep)


class StateEnv:
    """A fully bootstrapped temp state root plus host-side backup key dir and runtime root."""

    def __init__(self, tmp_path: Path, *, with_egress: bool = True, with_totp: bool = True):
        self.tmp = tmp_path
        self.state = tmp_path / "state"
        self.backup_key_dir = tmp_path / "etc-ownmesh"
        self.runtime = tmp_path / "run"
        self.dep_file = repo_root() / "deploy" / "deployment.example.toml"
        self.dep = load_deployment(self.dep_file)
        self.report = bootstrap(
            deployment_path=self.dep_file,
            deployment=self.dep,
            state_root=self.state,
            backup_key_dir=self.backup_key_dir,
            runtime_root=self.runtime,
            apply=True,
            admin_password=ADMIN_PASSWORD,
            with_egress=with_egress,
            with_totp=with_totp,
            profile="single-host",
        ).report
        self.secrets = self.state / "secrets"
        self.auth = self.state / "volumes" / "auth-secrets"
        self.control_db_dir = self.state / "volumes" / "control-data"
        self.headscale_db_dir = self.state / "volumes" / "headscale-data"
        self.control_db = self.control_db_dir / "control.db"


@pytest.fixture()
def state_env(tmp_path: Path) -> StateEnv:
    return StateEnv(tmp_path)


def make_control_db(db_path: Path, *, inventory_rev: int = 7, master_epoch: int = 1) -> dict[str, Any]:
    """Create a synthetic control DB with the contract tables/columns used by backup/quarantine."""
    db_path = Path(db_path)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    if db_path.exists():
        db_path.unlink()
    conn = sqlite3.connect(str(db_path))
    try:
        conn.executescript(
            """
            CREATE TABLE alembic_version (version_num TEXT PRIMARY KEY);
            CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT);
            CREATE TABLE signing_keys (
              kid TEXT PRIMARY KEY, purpose TEXT NOT NULL CHECK (purpose IN ('host_policy','password_ticket','target_certificate','audit_archive','backup')),
              public_key BLOB NOT NULL, status TEXT NOT NULL CHECK (status IN ('pending','next','active','retiring','verify_only','retired')),
              not_before TEXT, not_after TEXT, retired_at TEXT, created_at TEXT
            );
            CREATE TABLE devices (
              id TEXT PRIMARY KEY, name TEXT NOT NULL, kind TEXT NOT NULL, platform TEXT NOT NULL, status TEXT NOT NULL,
              ipv4 TEXT, ipv6 TEXT, address_conflict TEXT, headscale_user TEXT, headscale_node_id TEXT,
              headscale_preauth_id TEXT, preauth_expires_at TEXT, updated_at TEXT, revoked_at TEXT
            );
            CREATE TABLE subscription_tokens (id TEXT PRIMARY KEY, device_id TEXT, token_hash BLOB, activated_at TEXT, revoked_at TEXT);
            CREATE TABLE bootstrap_bundles (
              bootstrap_id TEXT PRIMARY KEY, device_id TEXT, purpose TEXT NOT NULL, status TEXT NOT NULL,
              issued_at TEXT, expires_at TEXT, consumed_at TEXT, consumed_request_id TEXT, payload_hash BLOB,
              membership_key_enc BLOB, bundle_ciphertext BLOB, bundle_nonce BLOB, bundle_aead TEXT NOT NULL,
              bundle_key_epoch INTEGER NOT NULL, bundle_sha256 BLOB NOT NULL, bundle_bytes INTEGER NOT NULL,
              erased_at TEXT
            );
            CREATE TABLE device_keys (id TEXT PRIMARY KEY, device_id TEXT, public_point BLOB, revoked_at TEXT);
            CREATE TABLE sessions (id TEXT PRIMARY KEY, device_id TEXT, token_hash BLOB, expires_at TEXT, revoked_at TEXT);
            CREATE TABLE pairing_challenges (nonce_hash BLOB PRIMARY KEY, device_id TEXT, purpose TEXT, consumed_at TEXT);
            CREATE TABLE password_tickets (id TEXT PRIMARY KEY, target_id TEXT, source_id TEXT, expires_at TEXT);
            CREATE TABLE idempotency_keys (scope_key TEXT, key TEXT, state TEXT, PRIMARY KEY (scope_key, key));
            CREATE TABLE host_policies (nonce_hash BLOB PRIMARY KEY, target_id TEXT, policy_revision INTEGER);
            CREATE TABLE targets (device_id TEXT PRIMARY KEY, transport TEXT, ssh_host_fingerprint TEXT, certificate_revision INTEGER NOT NULL DEFAULT 0, updated_at TEXT);
            CREATE TABLE target_certificates (id TEXT PRIMARY KEY, target_id TEXT, revision INTEGER, certificate_id TEXT, revoked_at TEXT);
            CREATE TABLE inventory_documents (subject_device_id TEXT, sequence INTEGER, revision INTEGER, document_json TEXT, PRIMARY KEY (subject_device_id, sequence));
            CREATE TABLE subject_inventory_state (subject_device_id TEXT PRIMARY KEY, last_sequence INTEGER NOT NULL DEFAULT 0, last_revision INTEGER NOT NULL DEFAULT 0, updated_at TEXT);
            CREATE TABLE egress_credentials (device_id TEXT, epoch INTEGER, status TEXT, PRIMARY KEY (device_id, epoch));
            CREATE TABLE egress_join_tokens (token_hash BLOB PRIMARY KEY, created_at INTEGER, expires_at INTEGER, consumed_at INTEGER);
            CREATE TABLE egress_registration (
              id INTEGER PRIMARY KEY CHECK (id = 1), phase TEXT NOT NULL, node_id TEXT, addresses_json TEXT,
              metrics_port INTEGER, metrics_url TEXT, spki_sha256 TEXT, pin_set_json TEXT, last_error TEXT, updated_at TEXT
            );
            CREATE TABLE restore_state (
              id INTEGER PRIMARY KEY CHECK (id = 1), restore_id TEXT NOT NULL, backup_id TEXT NOT NULL,
              manifest_json TEXT NOT NULL, schema_version INTEGER NOT NULL, inventory_rev INTEGER NOT NULL,
              quarantined INTEGER NOT NULL CHECK (quarantined IN (0,1)), restored_at TEXT NOT NULL,
              reconciled_at TEXT, reconciliation_json TEXT
            );
            """
        )
        with conn:
            conn.execute("INSERT INTO alembic_version VALUES ('0001_initial')")
            conn.executemany(
                "INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?)",
                [
                    ("master_key_epoch", str(master_epoch), "2026-01-01T00:00:00Z"),
                    ("inventory_rev", str(inventory_rev), "2026-01-01T00:00:00Z"),
                    ("instance_id", '"11111111-2222-3333-4444-555555555555"', "2026-01-01T00:00:00Z"),
                    ("maintenance_freeze", '{"freeze_id":"deadbeef","expires_at":"2026-01-01T00:00:00Z"}', "2026-01-01T00:00:00Z"),
                ],
            )
            conn.executemany(
                "INSERT INTO devices (id, name, kind, platform, status, ipv4, ipv6, headscale_user, headscale_node_id, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
                [
                    ("dev-active", "laptop", "client", "linux", "active", "100.64.0.5", "fd7a:115c:a1e0::5", "hs-user-1", "node-1", "2026-01-01T00:00:00Z"),
                    ("dev-pending", "tablet", "client", "android", "pending", None, None, None, None, "2026-01-01T00:00:00Z"),
                    ("dev-disabled", "oldpc", "target", "windows", "disabled", "100.64.0.9", "fd7a:115c:a1e0::9", "hs-user-2", "node-2", "2026-01-01T00:00:00Z"),
                    ("dev-revoked", "stolen", "client", "linux", "revoked", None, None, None, None, "2026-01-01T00:00:00Z"),
                ],
            )
            conn.execute("UPDATE devices SET revoked_at='2026-01-02T00:00:00Z' WHERE id='dev-revoked'")
            conn.executemany(
                "INSERT INTO bootstrap_bundles VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                [
                    (
                        "b" * 32, "dev-active", "enroll", "issued", "2026-01-01T00:00:00Z", "2026-01-01T00:15:00Z", None, None,
                        b"\x01" * 32, b"\x02" * 48, b"\x03" * 96, b"\x04" * 12, "aes-256-gcm", 1, b"\x05" * 32, 1234, None,
                    ),
                    (
                        "c" * 32, "dev-active", "reauth", "consumed", "2026-01-01T00:00:00Z", "2026-01-01T00:15:00Z", "2026-01-01T00:05:00Z", "req-1",
                        b"\x11" * 32, b"\x12" * 48, b"\x13" * 96, b"\x14" * 12, "aes-256-gcm", 1, b"\x15" * 32, 1200, "2026-01-01T00:05:00Z",
                    ),
                ],
            )
            conn.executemany(
                "INSERT INTO subscription_tokens VALUES (?,?,?,?,?)",
                [("tok-1", "dev-active", b"\x21" * 32, "2026-01-01T00:00:00Z", None), ("tok-2", "dev-active", b"\x22" * 32, None, None)],
            )
            conn.executemany("INSERT INTO device_keys VALUES (?,?,?,?)", [("dk-1", "dev-active", b"\x31" * 65, None)])
            conn.executemany("INSERT INTO sessions VALUES (?,?,?,?,?)", [("s-1", "dev-active", b"\x41" * 32, "2026-01-01T08:00:00Z", None)])
            conn.execute("INSERT INTO pairing_challenges VALUES (?,?,?,?)", (b"\x51" * 32, "dev-active", "login", None))
            conn.execute("INSERT INTO password_tickets VALUES ('pt-1','dev-active','dev-active','2026-01-01T00:02:00Z')")
            conn.execute("INSERT INTO idempotency_keys VALUES ('scope','key-1','done')")
            conn.execute("INSERT INTO host_policies VALUES (?,?,?)", (b"\x61" * 32, "dev-active", 3))
            conn.executemany(
                "INSERT INTO targets (device_id, transport, ssh_host_fingerprint, certificate_revision, updated_at) VALUES (?,?,?,?,?)",
                [("dev-active", "linux-ssh", "SHA256:abc", 4, "2026-01-01T00:00:00Z"), ("dev-disabled", "exchange", "SHA256:def", 2, "2026-01-01T00:00:00Z")],
            )
            conn.executemany(
                "INSERT INTO target_certificates (id, target_id, revision, certificate_id, revoked_at) VALUES (?,?,?,?,?)",
                [("cert-1", "dev-active", 4, "a" * 32, None), ("cert-2", "dev-disabled", 2, "b" * 32, None)],
            )
            conn.executemany(
                "INSERT INTO subject_inventory_state (subject_device_id, last_sequence, last_revision, updated_at) VALUES (?,?,?,?)",
                [("dev-active", 9, inventory_rev, "2026-01-01T00:00:00Z"), ("dev-pending", 2, inventory_rev, "2026-01-01T00:00:00Z")],
            )
            conn.execute("INSERT INTO inventory_documents VALUES ('dev-active', 9, ?, '{}')", (inventory_rev,))
            conn.executemany(
                "INSERT INTO egress_credentials (device_id, epoch, status) VALUES (?,?,?)",
                [("dev-active", 1, "active"), ("dev-pending", 1, "retired")],
            )
            conn.execute("INSERT INTO egress_join_tokens VALUES (?,?,?,?)", (b"\x71" * 32, 100, 200, None))
            conn.execute(
                "INSERT INTO egress_registration VALUES (1,'active','node-1','[\"100.64.0.5\",\"fd7a:115c:a1e0::5\"]',9100,'https://100.64.0.5:9100/metrics',?,?,NULL,'2026-01-01T00:00:00Z')",
                ("A" * 43, json.dumps(["A" * 43])),
            )
        return {
            "devices": ["dev-active", "dev-pending", "dev-disabled", "dev-revoked"],
            "inventory_rev": inventory_rev,
            "master_epoch": master_epoch,
        }
    finally:
        conn.close()


def seed_old_signing_rows(db_path: Path, secrets_dir: Path) -> dict[str, str]:
    """Insert signing_keys rows for the currently active manifest keys so quarantine retirement is testable."""
    from meshctl.keys import load_manifest

    manifest = load_manifest(secrets_dir)
    purpose_map = {"host-policy": "host_policy", "password-ticket": "password_ticket", "target-authority": "target_certificate", "audit-archive": "audit_archive"}
    kids: dict[str, str] = {}
    conn = sqlite3.connect(str(db_path))
    try:
        with conn:
            for entry in manifest.get("keys", []):
                p = entry.get("purpose")
                if p in purpose_map and entry.get("status") == "active":
                    kids[p] = entry["kid"]
                    conn.execute(
                        "INSERT OR REPLACE INTO signing_keys (kid, purpose, public_key, status, not_before, created_at) VALUES (?,?,?,?,?,?)",
                        (entry["kid"], purpose_map[p], bytes(32), "active", "2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z"),
                    )
    finally:
        conn.close()
    return kids


def make_headscale_db(db_path: Path) -> None:
    db_path = Path(db_path)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute("CREATE TABLE IF NOT EXISTS nodes (id INTEGER PRIMARY KEY, given_name TEXT)")
        conn.execute("DELETE FROM nodes")
        conn.executemany("INSERT INTO nodes (id, given_name) VALUES (?, ?)", [(1, "control"), (2, "device-a")])
        conn.commit()
    finally:
        conn.close()


class FakeOpsServer:
    """Local HTTP server implementing the loopback ops freeze/thaw/join-token routes for tests."""

    def __init__(self, expected_token: str = "ops-token-for-tests", freeze_response: dict[str, Any] | None = None):
        self.expected_token = expected_token
        self.calls: list[dict[str, Any]] = []
        self.freeze_status = 200
        self.freeze_error: dict[str, Any] | None = None
        self.freeze_response = freeze_response or {
            "freeze_id": None,
            "expires_at": "2026-12-31T00:10:00Z",
            "inventory_rev": 7,
            "high_water": {"subjects": {"dev-active": 9}, "targets": {"dev-active": 4}},
            "schema_version": 1,
        }
        self.thaw_status = 200
        self.join_status = 200
        self.join_response = {"token": "j" * 43, "expires_at": "2026-12-31T00:15:00Z"}
        self.lock = threading.Lock()
        server_self = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: Any) -> None:  # silence test output
                return

            def _read(self) -> Any:
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length else b""
                try:
                    return json.loads(raw.decode("utf-8")) if raw else None
                except ValueError:
                    return raw.decode("utf-8", errors="replace")

            def _send(self, status: int, body: dict[str, Any], headers: dict[str, str] | None = None) -> None:
                data = json.dumps(body).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                for k, v in (headers or {}).items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(data)

            def _authorized(self) -> bool:
                return self.headers.get("Authorization") == f"Bearer {server_self.expected_token}"

            def do_POST(self) -> None:  # noqa: N802
                body = self._read()
                with server_self.lock:
                    server_self.calls.append({"path": self.path, "auth": self.headers.get("Authorization"), "body": body})
                if not self._authorized():
                    self._send(401, {"code": "service_auth_failed"})
                    return
                if self.path == "/ops/v1/maintenance/freeze":
                    if server_self.freeze_status != 200:
                        self._send(server_self.freeze_status, server_self.freeze_error or {"code": "maintenance_in_progress"}, {"Retry-After": "5"} if server_self.freeze_status == 503 else None)
                        return
                    resp = dict(server_self.freeze_response)
                    if isinstance(body, dict):
                        resp["freeze_id"] = body.get("freeze_id")
                    # expiration derived from optional ttl
                    self._send(200, resp)
                    return
                if self.path == "/ops/v1/maintenance/thaw":
                    if server_self.thaw_status != 200:
                        self._send(server_self.thaw_status, {"code": "maintenance_in_progress"}, {"Retry-After": "5"})
                        return
                    self._send(200, {"thawed": True, "freeze_id": (body or {}).get("freeze_id")})
                    return
                if self.path == "/ops/v1/egress/join-tokens":
                    if server_self.join_status != 200:
                        self._send(server_self.join_status, {"code": "unavailable"})
                        return
                    self._send(200, server_self.join_response)
                    return
                self._send(404, {"code": "not_found"})

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.httpd.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def __enter__(self) -> "FakeOpsServer":
        self.thread.start()
        return self

    def __exit__(self, *exc: Any) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=5)

    def paths(self) -> list[str]:
        with self.lock:
            return [c["path"] for c in self.calls]


class FakeHeadscaleServer:
    """Minimal Headscale loopback HTTP API fake for quarantine reconciliation tests."""

    def __init__(self, nodes: list[dict[str, Any]] | None = None, *, delete_status: int = 200, list_status: int = 200, expected_key: str = "hs-api-key"):
        self.nodes = nodes if nodes is not None else [{"id": 1, "given_name": "control-node"}, {"id": 2, "given_name": "laptop-node"}, {"id": 3, "given_name": "tablet-node"}]
        self.delete_status = delete_status
        self.list_status = list_status
        self.expected_key = expected_key
        self.requests: list[tuple[str, str]] = []
        server_self = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: Any) -> None:
                return

            def _send(self, status: int, body: dict[str, Any]) -> None:
                data = json.dumps(body).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def _auth(self) -> bool:
                return self.headers.get("Authorization") == f"Bearer {server_self.expected_key}"

            def do_GET(self) -> None:  # noqa: N802
                server_self.requests.append(("GET", self.path))
                if not self._auth():
                    self._send(401, {"code": "unauthorized"})
                    return
                if self.path == "/api/v1/node":
                    if server_self.list_status != 200:
                        self._send(server_self.list_status, {"code": "error"})
                        return
                    self._send(200, {"nodes": list(server_self.nodes)})
                    return
                self._send(404, {"code": "not_found"})

            def do_DELETE(self) -> None:  # noqa: N802
                server_self.requests.append(("DELETE", self.path))
                if not self._auth():
                    self._send(401, {"code": "unauthorized"})
                    return
                if server_self.delete_status != 200:
                    self._send(server_self.delete_status, {"code": "error"})
                    return
                node_id = self.path.rsplit("/", 1)[-1]
                server_self.nodes = [n for n in server_self.nodes if str(n.get("id")) != node_id]
                self._send(200, {"node": {"id": node_id}})

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def __enter__(self) -> "FakeHeadscaleServer":
        self.thread.start()
        return self

    def __exit__(self, *exc: Any) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=5)
