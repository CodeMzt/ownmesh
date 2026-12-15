"""Test harness: builds a real Runtime (Alembic-migrated SQLite, real secrets,
real Ed25519/Argon2/TOTP) and sync ASGI clients for each listener/vhost."""

from __future__ import annotations

import secrets
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient
from cryptography.hazmat.primitives import serialization

from app.app import create_app
from app.config import make_test_config
from app.db import migrate, schema
from app.runtime import Runtime
from app.services.store import now_s

ADMIN_ORIGIN = "https://admin.example.test"
PORTAL_ORIGIN = "https://mesh.example.test"
INTERNAL_ORIGIN = "https://internal.example.test"
ADMIN_PASSWORD = "correct-horse-battery-staple"

# Deterministic test keys from contracts/protocol/vectors/test-keys.json
TA_K0_SEED = "10" * 32
TA_K1_SEED = "11" * 32
TA_K2_SEED = "12" * 32
TA_K3_SEED = "13" * 32
TA_K4_SEED = "14" * 32
HP_K0_SEED = "20" * 32
HP_K1_SEED = "21" * 32
PT_K0_SEED = "30" * 32
PT_K1_SEED = "31" * 32


def make_settings(tmp_path: Path, overrides: dict[str, Any] | None = None):
    base = {
        "server": {
            "public_origin": ADMIN_ORIGIN,
            "portal_origin": PORTAL_ORIGIN,
            "internal_origin": INTERNAL_ORIGIN,
            "headscale_url": "https://hs.example.test",
        },
        "mesh": {"cidrs": ["100.64.0.0/16", "fd7a:115c:a1e0::/48"]},
        "development": {"insecure_http": True, "fake_headscale": True},
    }
    if overrides:
        base = _deep_merge(base, overrides)
    return make_test_config(tmp_path, base)


def _deep_merge(a: dict, b: dict) -> dict:
    out = dict(a)
    for k, v in b.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _deep_merge(out[k], v)
        else:
            out[k] = v
    return out


@dataclass
class Harness:
    tmp_path: Path
    settings: Any
    runtime: Runtime
    admin_password: str = ADMIN_PASSWORD
    totp_secret: str | None = None
    _clients: dict[str, TestClient] = field(default_factory=dict)

    @property
    def db(self):
        return self.runtime.db

    @property
    def now(self) -> int:
        return now_s()

    # -- clients ------------------------------------------------------------------
    def uds_client(self, host: str) -> TestClient:
        key = f"uds:{host}"
        if key not in self._clients:
            app = create_app(self.runtime, "uds")
            self._clients[key] = TestClient(app, base_url=f"https://{host}")
        return self._clients[key]

    @property
    def admin(self) -> TestClient:
        return self.uds_client("admin.example.test")

    @property
    def portal(self) -> TestClient:
        return self.uds_client("mesh.example.test")

    @property
    def internal(self) -> TestClient:
        return self.uds_client("internal.example.test")

    @property
    def egress(self) -> TestClient:
        key = "egress"
        if key not in self._clients:
            self._clients[key] = TestClient(create_app(self.runtime, "egress"), base_url="http://egress.invalid")
        return self._clients[key]

    @property
    def ops(self) -> TestClient:
        key = "ops"
        if key not in self._clients:
            self._clients[key] = TestClient(create_app(self.runtime, "ops"), base_url="http://ops.invalid")
        return self._clients[key]

    def fresh_uds_client(self, host: str) -> TestClient:
        """A new client with an empty cookie jar (separate browser/session)."""
        return TestClient(create_app(self.runtime, "uds"), base_url=f"https://{host}")

    # -- secrets --------------------------------------------------------------------
    @property
    def ops_token(self) -> str:
        token = self.runtime.secrets.read_ops_token()
        assert token is not None
        return token

    @property
    def service_token(self) -> str:
        token = self.runtime.secrets.read_egress_service_token()
        assert token is not None
        return token

    @property
    def metrics_token(self) -> str:
        token = self.runtime.secrets.read_egress_metrics_token()
        assert token is not None
        return token

    # -- seeding helpers -------------------------------------------------------------
    def seed_device(
        self,
        name: str,
        *,
        kind: str = "client",
        status: str = "active",
        ipv4: str | None = None,
        ipv6: str | None = None,
        platform: str = "test",
        transport: str | None = None,
        fingerprint: str | None = None,
        device_id: str | None = None,
        egress_pref: str = "hy2",
    ) -> dict[str, Any]:
        """Directly insert a device row (simulates Headscale adoption / seed state)."""

        ts = self.now
        did = device_id or ("dev_" + secrets.token_hex(6))
        with self.db.write() as conn:
            conn.execute(
                schema.devices.insert().values(
                    id=did,
                    name=name,
                    kind=kind,
                    platform=platform,
                    status=status,
                    ipv4=ipv4,
                    ipv6=ipv6,
                    address_conflict=None,
                    headscale_user=None,
                    headscale_node_id=None,
                    headscale_preauth_id=None,
                    preauth_expires_at=None,
                    egress_pref=egress_pref,
                    display_title=None,
                    display_model=None,
                    display_order=0,
                    created_at=ts,
                    updated_at=ts,
                    disabled_at=status == "disabled" and ts or None,
                    revoked_at=status == "revoked" and ts or None,
                    purge_after=None,
                )
            )
            if transport is not None:
                conn.execute(
                    schema.targets.insert().values(
                        device_id=did,
                        transport=transport,
                        ssh_host_fingerprint=fingerprint,
                        certificate_revision=0,
                        updated_at=ts,
                    )
                )
        return {"id": did, "name": name, "kind": kind, "status": status, "ipv4": ipv4, "ipv6": ipv6}

    def seed_active_admin_source(self, name: str = "phone-a", ipv4: str = "100.64.0.10") -> dict[str, Any]:
        return self.seed_device(name, kind="client", status="active", ipv4=ipv4, platform="test")

    def admin_login(self, *, client: TestClient | None = None, ipv4: str = "100.64.0.10", password: str | None = None,
                    code: str | None = None, expect_status: int = 200) -> dict[str, Any]:
        client = client or self.admin
        body: dict[str, Any] = {"password": self.admin_password if password is None else password}
        if code is not None:
            body["code"] = code
        resp = client.post(
            "/api/v1/session",
            json=body,
            headers={"X-Forwarded-For": ipv4, "Content-Type": "application/json"},
        )
        assert resp.status_code == expect_status, resp.text
        if resp.status_code == 200:
            client.headers["X-Forwarded-For"] = ipv4
        return resp.json()

    # -- convenience ----------------------------------------------------------------
    def admin_headers(self, csrf: str, *, ipv4: str = "100.64.0.10", origin: str = ADMIN_ORIGIN) -> dict[str, str]:
        return {
            "X-Forwarded-For": ipv4,
            "Origin": origin,
            "X-CSRF-Token": csrf,
            "Content-Type": "application/json",
        }

    def login_admin_and_get_csrf(self) -> tuple[TestClient, dict[str, Any]]:
        self.seed_active_admin_source()
        data = self.admin_login()
        return self.admin, data


def overwrite_secret(path: Path, content: str) -> None:
    """Test helper: overwrite a 0400 secret file (Windows read-only aware)."""

    import os

    path = Path(path)
    if path.exists():
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    path.write_text(content, encoding="utf-8")


def make_p256():
    """Return (public_b64url, sign_fn) for a fresh P-256 key (raw r||s signatures)."""

    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

    from app.domain.crypto import b64url_encode

    key = ec.generate_private_key(ec.SECP256R1())
    point = key.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )
    public_b64 = b64url_encode(point)

    def sign(message: str | bytes) -> str:
        data = message.encode("ascii") if isinstance(message, str) else message
        der = key.sign(data, ec.ECDSA(hashes.SHA256()))
        r, s = decode_dss_signature(der)
        return b64url_encode(r.to_bytes(32, "big") + s.to_bytes(32, "big"))

    def sign_der(message: str | bytes) -> str:
        data = message.encode("ascii") if isinstance(message, str) else message
        return b64url_encode(key.sign(data, ec.ECDSA(hashes.SHA256())))

    return public_b64, sign, sign_der


def totp_now(harness: Harness, offset_steps: int = 0) -> str:
    from app.domain.totp import current_step, totp_code

    assert harness.totp_secret is not None
    from app.domain.totp import decode_totp_seed

    seed = decode_totp_seed(harness.totp_secret)
    return totp_code(seed, current_step(now_s()) + offset_steps)


def reopen_harness(harness: Harness, **kwargs) -> Harness:
    """Simulate a service restart on the same database/secrets."""

    runtime = Runtime.open(harness.settings, initialize=False, **kwargs)
    return Harness(tmp_path=harness.tmp_path, settings=harness.settings, runtime=runtime,
                   admin_password=harness.admin_password, totp_secret=harness.totp_secret)


def make_harness(tmp_path: Path, *, totp: bool = False, overrides: dict[str, Any] | None = None,
                 admin_password: str = ADMIN_PASSWORD) -> Harness:
    settings = make_settings(tmp_path, overrides)
    db_path = Path(settings.db.path)
    migrate.upgrade(db_path)
    totp_secret = None
    if totp:
        import base64

        totp_secret = base64.b32encode(bytes(range(1, 21))).decode("ascii").rstrip("=")
    runtime = Runtime.open(
        settings,
        initialize=True,
        admin_password=admin_password,
        totp_secret=totp_secret,
    )
    return Harness(
        tmp_path=tmp_path,
        settings=settings,
        runtime=runtime,
        admin_password=admin_password,
        totp_secret=totp_secret,
    )


def mutation_headers(headers: dict[str, str]) -> dict[str, str]:
    """One fresh intent for a normal client write. Replay tests explicitly reuse this result."""
    return {**headers, "Idempotency-Key": secrets.token_urlsafe(18)}
