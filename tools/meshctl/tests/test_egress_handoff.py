"""Offline tests for protected egress handoff, adoption, and identity documents."""

from __future__ import annotations

import json
import os
import stat
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from meshctl import egress_handoff as h
from meshctl.util import MeshctlError

JOIN = "J" * 43
SERVICE = "S" * 43
METRICS = "M" * 43
OPS = "ops-secret-value-" + "o" * 32
MASTER = "master-secret-value-" + "m" * 32
HS_KEY = "hskey-api-" + "k" * 32
PREAUTH = "hskey-auth-" + "p" * 32
NOW = datetime(2025, 1, 1, 0, 0, 0, tzinfo=UTC)


def _public_cert() -> bytes:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ownmesh-test-ca")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime(2024, 1, 1, tzinfo=UTC))
        .not_valid_after(datetime(2030, 1, 1, tzinfo=UTC))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM)


def _write(path: Path, value: str | bytes, mode: int = 0o400) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    data = value.encode("utf-8") if isinstance(value, str) else value
    path.write_bytes(data)
    if os.name != "nt":
        path.chmod(mode)


class FakeHeadscale:
    def __init__(self) -> None:
        self.users: dict[str, dict] = {}
        self.nodes: dict[str, dict] = {}
        self.calls: list[tuple[str, str, Any]] = []
        self.preauth_bodies: list[dict] = []

    def add_user(self, user_id: str, name: str) -> None:
        self.users[name] = {"id": user_id, "name": name}

    def add_node(self, node_id: str, user: str, ipv4: str, ipv6: str | None) -> None:
        addresses = [ipv4] + ([ipv6] if ipv6 else [])
        self.nodes[node_id] = {
            "id": node_id,
            "user": self.users[user],
            "ipAddresses": addresses,
            "name": "node",
        }

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.calls.append((request.method, request.url.path, request.url.params.get("name")))
        if request.headers.get("authorization") != f"Bearer {HS_KEY}":
            return httpx.Response(401, text="bad")
        if request.method == "GET" and request.url.path == "/api/v1/user":
            name = request.url.params.get("name")
            user = self.users.get(name)
            return httpx.Response(200, json={"users": [user] if user else []})
        if request.method == "POST" and request.url.path == "/api/v1/user":
            body = json.loads(request.content)
            user = {"id": str(10 + len(self.users)), "name": body["name"]}
            self.users[body["name"]] = user
            return httpx.Response(201, json={"user": user})
        if request.method == "POST" and request.url.path == "/api/v1/preauthkey":
            body = json.loads(request.content)
            self.preauth_bodies.append(body)
            uid = body["user"]
            name = next((k for k, v in self.users.items() if str(v["id"]) == str(uid)), None)
            owner = self.users.get(name) if name else None
            if owner is None:
                return httpx.Response(404, json={})
            return httpx.Response(
                200,
                json={
                    "preAuthKey": {
                        "id": "2",
                        "user": owner,
                        "key": PREAUTH,
                        "expiration": body["expiration"],
                        "reusable": False,
                        "ephemeral": False,
                        "used": False,
                    }
                },
            )
        if request.method == "GET" and request.url.path.startswith("/api/v1/node/"):
            node_id = request.url.path.rsplit("/", 1)[-1]
            raw = self.nodes.get(node_id)
            if raw is None:
                return httpx.Response(404, json={})
            return httpx.Response(200, json={"node": raw})
        if request.method == "GET" and request.url.path == "/api/v1/node":
            name = request.url.params.get("user")
            return httpx.Response(
                200,
                json={"nodes": [n for n in self.nodes.values() if n["user"]["name"] == name]},
            )
        return httpx.Response(404, json={})


def _control_state(tmp_path: Path, *, profile: str = "control") -> Path:
    root = tmp_path / "control"
    config = root / "config"
    _write(
        config / "control.toml",
        '[mesh]\ncidrs = ["100.64.0.0/16", "fd7a:115c:a1e0::/48"]\n'
        '[headscale]\nbase_url = "http://127.0.0.1:8080"\n',
        mode=0o640,
    )
    _write(config / ".env", f"MESH_PROFILE={profile}\nMESH_STATE_ROOT={root}\n", mode=0o640)
    compose_name = "compose.single-host.yml" if profile == "single-host" else "compose.split-control.yml"
    _write(config / "compose" / compose_name, "services: {}\n", mode=0o640)
    _write(root / "secrets" / "headscale.api_key", HS_KEY + "\n")
    _write(root / "secrets" / "control" / "egress.service_token", SERVICE + "\n")
    _write(root / "secrets" / "control" / "egress.metrics_token", METRICS + "\n")
    _write(root / "secrets" / "ops.token", OPS + "\n")
    _write(root / "secrets" / "master.key", MASTER + "\n")
    _write(root / "secrets" / "overlay" / "ca.crt", _public_cert())
    return root


def _read_bundle(path: Path) -> dict[str, str]:
    result = {}
    for child in path.iterdir():
        result[child.name] = child.read_text(encoding="ascii")
    return result


def test_bundle_is_minimal_private_and_atomic(tmp_path: Path):
    root = _control_state(tmp_path)
    fake = FakeHeadscale()
    bundle_dir = tmp_path / "handoff"
    result = h.build_bundle(
        state_root=root,
        bundle_dir=bundle_dir,
        join_token=JOIN,
        ttl_s=900,
        transport=httpx.MockTransport(fake.handler),
        now=NOW,
    )
    assert result["bundle_dir"] == str(bundle_dir)
    assert result["files"] == sorted(
        ["join.token", "overlay.auth_key", "egress.service_token", "egress.metrics_token", "control.ca.crt"]
    )
    assert result["ca_included"] is True
    assert fake.preauth_bodies and fake.preauth_bodies[0]["user"] == "10"
    assert fake.preauth_bodies[0]["reusable"] is False
    assert fake.preauth_bodies[0]["ephemeral"] is False
    names = {p.name for p in bundle_dir.iterdir()}
    assert names == set(result["files"])
    files = _read_bundle(bundle_dir)
    assert files["join.token"] == JOIN + "\n"
    assert files["egress.service_token"] == SERVICE + "\n"
    assert files["egress.metrics_token"] == METRICS + "\n"
    assert files["overlay.auth_key"] == PREAUTH + "\n"
    assert "BEGIN CERTIFICATE" in files["control.ca.crt"]
    joined = "".join(files.values())
    assert HS_KEY not in joined
    assert OPS not in joined
    assert MASTER not in joined
    if os.name != "nt":
        assert stat.S_IMODE(bundle_dir.stat().st_mode) == 0o700
        for child in bundle_dir.iterdir():
            assert stat.S_IMODE(child.stat().st_mode) == 0o400
    with pytest.raises(MeshctlError) as exc:
        h.build_bundle(
            state_root=root,
            bundle_dir=bundle_dir,
            join_token="N" * 43,
            transport=httpx.MockTransport(fake.handler),
            now=NOW,
        )
    assert exc.value.code == "EGH033"
    assert not [p for p in tmp_path.iterdir() if p.name.startswith(".ownmesh-egress-handoff-")]


def test_bundle_generation_rejects_private_ca_and_rehashes(tmp_path: Path):
    root = _control_state(tmp_path)
    bad_ca = tmp_path / "private.pem"
    _write(bad_ca, b"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n", mode=0o600)
    with pytest.raises(MeshctlError) as exc:
        h.build_bundle(
            state_root=root,
            bundle_dir=tmp_path / "bundle",
            join_token=JOIN,
            control_ca_file=bad_ca,
            transport=httpx.MockTransport(FakeHeadscale().handler),
            now=NOW,
        )
    assert exc.value.code in ("EGH022", "EGH027")
    assert not (tmp_path / "bundle").exists()


def test_install_bundle_idempotent_and_active_guard(tmp_path: Path):
    root = _control_state(tmp_path)
    fake = FakeHeadscale()
    bundle_dir = tmp_path / "handoff"
    h.build_bundle(
        state_root=root, bundle_dir=bundle_dir, join_token=JOIN,
        transport=httpx.MockTransport(fake.handler), now=NOW,
    )
    egress = tmp_path / "egress"
    (egress / "volumes" / "egress-state").mkdir(parents=True)
    result = h.install_bundle(bundle_dir=bundle_dir, state_root=egress)
    assert set(result["installed"]) >= {
        "egress.service_token", "egress.metrics_token", "join.token",
        "overlay.auth_key", "overlay.hostname",
    }
    assert (egress / "secrets" / "overlay" / "hostname").read_text("ascii") == "ownmesh-egress\n"
    assert (egress / "secrets" / "overlay" / "ca.crt").read_bytes() == (bundle_dir / "control.ca.crt").read_bytes()
    assert (egress / "secrets" / "egress" / "control.ca.crt").read_bytes() == (bundle_dir / "control.ca.crt").read_bytes()
    again = h.install_bundle(bundle_dir=bundle_dir, state_root=egress)
    assert again["installed"] == []
    _write(
        egress / "volumes" / "egress-state" / "state.json",
        json.dumps({"schema": 1, "registration": {"active": True, "phase": "registered"}}),
        mode=0o600,
    )
    token_path = egress / "secrets" / "egress" / "egress.service_token"
    if os.name != "nt":
        token_path.chmod(0o600)
    token_path.write_text("X" * 43 + "\n", encoding="ascii")
    if os.name != "nt":
        token_path.chmod(0o400)
    with pytest.raises(MeshctlError) as exc:
        h.install_bundle(bundle_dir=bundle_dir, state_root=egress)
    assert exc.value.code == "EGH031"
    extra = tmp_path / "bundle-extra"
    extra.mkdir(mode=0o700)
    for child in bundle_dir.iterdir():
        target = extra / child.name
        target.write_bytes(child.read_bytes())
        if os.name != "nt":
            target.chmod(0o400)
    _write(extra / "ops.token", OPS + "\n")
    if os.name != "nt":
        extra.chmod(0o700)
    with pytest.raises(MeshctlError) as extra_exc:
        h.install_bundle(bundle_dir=extra, state_root=tmp_path / "fresh-egress")
    assert extra_exc.value.code == "EGH034"


def test_adopt_egress_validates_headscale_and_strict_cli_output(tmp_path: Path):
    root = _control_state(tmp_path)
    fake = FakeHeadscale()
    fake.add_user("1", "om-dev-control")
    fake.add_user("2", "om-dev-egress")
    fake.add_node("7", "om-dev-control", "100.64.0.3", "fd7a:115c:a1e0::3")
    fake.add_node("23", "om-dev-egress", "100.64.0.5", "fd7a:115c:a1e0::5")
    runner_calls: list[list[str]] = []

    def runner(argv, *, timeout_s, env):
        runner_calls.append(list(argv))
        role = argv[argv.index("--role") + 1]
        node = argv[argv.index("--node-id") + 1]
        return SimpleNamespace(
            returncode=0,
            stdout=json.dumps(
                {"status": "adopted" if role == "control" else "unchanged", "device_id": "dev_" + role, "node_id": node},
                separators=(",", ":"),
            ) + "\n",
            stderr="",
        )

    identity_out = tmp_path / "identity" / "egress.json"
    report = h.adopt_and_export_identity(
        state_root=root,
        role="egress",
        node_id="23",
        ipv4="100.64.0.5",
        ipv6="fd7a:115c:a1e0::5",
        identity_out=identity_out,
        runner=runner,
        transport=httpx.MockTransport(fake.handler),
        now=NOW,
    )
    assert report["status"] == "adopted"
    assert report["node_id"] == "23"
    assert report["control"]["node_id"] == "7"
    assert report["adoption"] == {"control": "adopted", "egress": "unchanged"}
    assert len(runner_calls) == 2
    for argv in runner_calls:
        assert "app.adopt_infrastructure" in argv
        assert "--config" in argv and argv[argv.index("--config") + 1] == "/etc/ownmesh/control.toml"
        assert SERVICE not in " ".join(argv)
        assert METRICS not in " ".join(argv)
        assert HS_KEY not in " ".join(argv)
        assert OPS not in " ".join(argv)
    assert runner_calls[0][runner_calls[0].index("--role") + 1] == "control"
    assert runner_calls[1][runner_calls[1].index("--role") + 1] == "egress"
    raw = identity_out.read_text(encoding="utf-8")
    for forbidden in (JOIN, SERVICE, METRICS, HS_KEY, OPS, MASTER):
        assert forbidden not in raw
    identity = h.read_identity_file(
        identity_out,
        service_token=SERVICE,
        expected_role="egress",
        networks=[
            __import__("ipaddress").ip_network("100.64.0.0/16"),
            __import__("ipaddress").ip_network("fd7a:115c:a1e0::/48"),
        ],
    )
    assert identity["node_id"] == "23"
    assert identity["control"]["node_id"] == "7"
    with pytest.raises(MeshctlError) as tamper:
        obj = json.loads(raw)
        obj["node_id"] = "24"
        identity_out.write_text(json.dumps(obj), encoding="utf-8")
        h.read_identity_file(identity_out, service_token=SERVICE, expected_role="egress")
    assert tamper.value.code == "EGH037"


def test_adopt_rejects_invalid_cli_result_and_single_host_egress_role(tmp_path: Path):
    root = _control_state(tmp_path, profile="single-host")
    single = tmp_path / "single"
    # _control_state's profile is control, so rebuild only the relevant profile marker.
    _write(single / "config" / ".env", "MESH_PROFILE=single-host\n", mode=0o640)
    for rel in ("config/control.toml", "config/compose/compose.single-host.yml", "secrets/headscale.api_key",
                "secrets/control/egress.service_token", "secrets/control/egress.metrics_token",
                "secrets/ops.token", "secrets/master.key", "secrets/overlay/ca.crt"):
        src = root / rel
        target = single / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(src.read_bytes())
        if os.name != "nt":
            target.chmod(0o640 if rel.endswith(("toml", "yml", ".env")) else 0o400)
    fake = FakeHeadscale()
    fake.add_user("1", "om-dev-control")
    fake.add_user("2", "om-dev-egress")
    fake.add_node("7", "om-dev-control", "100.64.0.3", "fd7a:115c:a1e0::3")
    fake.add_node("23", "om-dev-egress", "100.64.0.5", "fd7a:115c:a1e0::5")
    with pytest.raises(MeshctlError) as exc:
        h.adopt_and_export_identity(
            state_root=single, role="egress", node_id="23", ipv4="100.64.0.5",
            runner=lambda *a, **k: None, transport=httpx.MockTransport(fake.handler), now=NOW,
        )
    assert exc.value.code == "EGH040"
    bad_runner = lambda argv, **kw: SimpleNamespace(returncode=0, stdout='{"status":"adopted","device_id":"dev_control","node_id":"7","extra":1}', stderr="")
    with pytest.raises(MeshctlError) as bad:
        h.invoke_adopt_infrastructure(
            state_root=single, profile="single-host", role="control", node_id="7",
            ipv4="100.64.0.3", ipv6="fd7a:115c:a1e0::3", runner=bad_runner,
        )
    assert bad.value.code == "EGH041"
    # Single-host control identity is valid and contains only the control row.
    good_runner = lambda argv, **kw: SimpleNamespace(
        returncode=0,
        stdout=json.dumps(
            {"status": "unchanged", "device_id": "dev_control", "node_id": "7"},
            separators=(",", ":"),
        ) + "\n",
        stderr="",
    )
    out = tmp_path / "control-identity.json"
    control_report = h.adopt_and_export_identity(
        state_root=single, role="control", node_id="7",
        runner=good_runner, transport=httpx.MockTransport(fake.handler), now=NOW,
        identity_out=out,
    )
    assert control_report["adoption"] == {"control": "unchanged"}
    identity = h.read_identity_file(out, service_token=SERVICE, expected_role="control")
    assert identity["role"] == "control"
    assert identity["node_id"] == "7"


def test_identity_tamper_and_role_checks(tmp_path: Path):
    node = {"node_id": "23", "ipv4": "100.64.0.5", "ipv6": "fd7a:115c:a1e0::5"}
    control = {"node_id": "7", "ipv4": "100.64.0.3", "ipv6": "fd7a:115c:a1e0::3"}
    doc = h.build_identity_document(role="egress", target=node, control=control, service_token=SERVICE)
    path = tmp_path / "identity.json"
    h.write_identity_file(path=path, document=doc)
    verified = h.read_identity_file(path, service_token=SERVICE, expected_role="egress")
    assert verified["node_id"] == "23"
    with pytest.raises(MeshctlError) as exc:
        h.read_identity_file(path, service_token="T" * 43, expected_role="egress")
    assert exc.value.code == "EGH037"
    with pytest.raises(MeshctlError) as exc2:
        h.verify_identity_document(doc, service_token=SERVICE, expected_role="control")
    assert exc2.value.code == "EGH037"
    tampered = json.loads(json.dumps(doc))
    tampered["control"]["ipv4"] = "100.64.0.9"
    with pytest.raises(MeshctlError) as exc3:
        h.verify_identity_document(tampered, service_token=SERVICE, expected_role="egress")
    assert exc3.value.code == "EGH037"


def test_cli_join_token_bundle_mode_does_not_print_token(tmp_path: Path, monkeypatch):
    from meshctl import backup
    from meshctl.cli import app
    from typer.testing import CliRunner

    calls: list[dict] = []

    class FakeClient:
        def __init__(self, **kwargs):
            self.kwargs = kwargs

        def join_token(self, ttl):
            return {"token": JOIN, "expires_at": 1234567890}

    def fake_build_bundle(**kwargs):
        calls.append(kwargs)
        return {"bundle_dir": str(kwargs["bundle_dir"]), "files": ["join.token"], "ca_included": False}

    monkeypatch.setattr(backup, "MaintenanceClient", FakeClient)
    monkeypatch.setattr(h, "build_bundle", fake_build_bundle)
    res = CliRunner().invoke(
        app,
        ["egress", "join-token", "--state-root", str(tmp_path), "--bundle-dir", str(tmp_path / "bundle"), "--json"],
    )
    assert res.exit_code == 0, res.output
    assert calls and calls[0]["join_token"] == JOIN
    assert "expires_at" in json.loads(res.stdout)
    assert JOIN not in res.stdout
    assert SERVICE not in res.stdout and METRICS not in res.stdout
