"""Offline synthetic tests for egress join preflight/start/registration checks."""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import os
from datetime import UTC, datetime
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from meshctl import egress_handoff as handoff
from meshctl import egress_join as join
from meshctl.config import load_deployment
from meshctl.render import render_all, write_render
from meshctl.util import MeshctlError, sha256_hex

SERVICE = "S" * 43
METRICS = "M" * 43
JOIN = "J" * 43
CONTROL_NODE = {"node_id": "7", "ipv4": "100.64.0.3", "ipv6": "fd7a:115c:a1e0::3"}
EGRESS_NODE = {"node_id": "23", "ipv4": "100.64.0.5", "ipv6": "fd7a:115c:a1e0::5"}


def _write(path: Path, value: str | bytes, mode: int = 0o400) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    data = value.encode("utf-8") if isinstance(value, str) else value
    path.write_bytes(data)
    if os.name != "nt":
        path.chmod(mode)


def _make_state(tmp_path: Path, repo: Path, profile: str) -> Path:
    root = tmp_path / "state"
    config = root / "config"
    config.mkdir(parents=True)
    raw = (repo / "deploy" / "deployment.example.toml").read_text(encoding="utf-8")
    if profile != "single-host":
        raw = "\n".join(line for line in raw.splitlines() if not line.lstrip().startswith("egress_auth_url")) + "\n"
    _write(config / "deployment.toml", raw, mode=0o640)
    dep = load_deployment(config / "deployment.toml")
    rendered = render_all(dep, profile=profile, out_dir=config)
    assert not [i for i in rendered.issues if i.severity == "error"]
    write_render(rendered, config)
    (root / "secrets" / "egress").mkdir(parents=True)
    (root / "secrets" / "overlay").mkdir(parents=True)
    (root / "secrets" / "control").mkdir(parents=True)
    for name, value in (
        ("egress.service_token", SERVICE),
        ("egress.metrics_token", METRICS),
        ("join.token", JOIN),
    ):
        _write(root / "secrets" / "egress" / name, value + "\n")
    if profile == "single-host":
        _write(root / "secrets" / "control" / "egress.service_token", SERVICE + "\n")
        _write(root / "secrets" / "control" / "egress.metrics_token", METRICS + "\n")
    _write(root / "secrets" / "overlay" / "control_url", "https://hs.example.test\n")
    _write(root / "secrets" / "overlay" / "auth_key", "hskey-auth-" + "p" * 32 + "\n")
    if profile == "egress":
        _write(root / "secrets" / "overlay" / "hostname", "ownmesh-egress\n")
    (root / "volumes" / "egress-state").mkdir(parents=True)
    (root / "volumes" / "overlay-state").mkdir(parents=True)
    (root / "egress-tls" / "metrics").mkdir(parents=True)
    if os.name != "nt" and os.geteuid() == 0:
        os.chown(root / "secrets" / "egress", 10003, 10003)
        os.chmod(root / "secrets" / "egress", 0o700)
        for child in (root / "secrets" / "egress").iterdir():
            os.chown(child, 10003, 10003)
        os.chown(root / "secrets" / "overlay", 20003, 20003)
        os.chmod(root / "secrets" / "overlay", 0o700)
        for child in (root / "secrets" / "overlay").iterdir():
            os.chown(child, 20003, 20003)
    return root


def _identity_for(profile: str, path: Path, *, service_token: str = SERVICE) -> dict:
    role = "control" if profile == "single-host" else "egress"
    target = CONTROL_NODE if role == "control" else EGRESS_NODE
    doc = handoff.build_identity_document(
        role=role,
        target=target,
        control=CONTROL_NODE,
        service_token=service_token,
    )
    handoff.write_identity_file(path=path, document=doc)
    return doc


def _make_metrics_cert(root: Path) -> str:
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "egress-metrics")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime(2024, 1, 1, tzinfo=UTC))
        .not_valid_after(datetime(2030, 1, 1, tzinfo=UTC))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
        .sign(key, hashes.SHA256())
    )
    cert_dir = root / "egress-tls" / "metrics"
    cert_dir.mkdir(parents=True, exist_ok=True)
    (cert_dir / "cert.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (cert_dir / "key.pem").write_bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )
    der = cert.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return base64.urlsafe_b64encode(hashlib.sha256(der).digest()).decode("ascii").rstrip("=")


def _runtime_dirs(tmp_path: Path, root: Path) -> Path:
    runtime = tmp_path / "run"
    egress = runtime / "egress"
    proxy = egress / "proxy"
    proxy.mkdir(parents=True)
    if os.name != "nt":
        egress.chmod(0o750)
        proxy.chmod(0o750)
        if os.geteuid() == 0:
            gid = 21002
            env = (root / "config" / ".env").read_text()
            for line in env.splitlines():
                if line.startswith("MESH_EGRESS_GID="):
                    gid = int(line.split("=", 1)[1])
            os.chown(egress, 10003, gid)
            os.chown(proxy, 10002, gid)
    return runtime


def _render_recorder(monkeypatch, calls: list[dict]):
    original = render_all

    def fake_render(dep, **kwargs):
        calls.append(kwargs)
        clean = dict(kwargs)
        clean["egress_ctl_bin"] = None
        result = original(dep, **clean)
        result.firewall = {"plan": "rendered", "kernel": "not_checked", "sha256": sha256_hex(b"fake-nft")}
        result.files["egress/firewall.nft"] = "# fake but rendered test plan\n"
        return result

    monkeypatch.setattr(join, "render_all", fake_render)
    return fake_render


class FakeRunner:
    def __init__(self, root: Path, identity: dict, *, write_state: bool = True, pin: str | None = None):
        self.root = root
        self.identity = identity
        self.write_state = write_state
        self.pin = pin
        self.calls: list[list[str]] = []

    def __call__(self, argv, *, timeout_s, env):
        self.calls.append(list(argv))
        if "exec" in argv and "overlay-client" in argv and "status" in argv:
            return join.CommandResult(
                0,
                json.dumps(
                    {
                        "BackendState": "Running",
                        "Self": {
                            "Online": True,
                            "TailscaleIPs": [
                                x for x in (self.identity["ipv4"], self.identity.get("ipv6")) if x
                            ],
                        },
                    }
                ),
                "",
            )
        if "up" in argv and "egress-ctl" in argv and self.write_state:
            metrics_port = 9100
            pin = self.pin or ""
            state = {
                "schema": 1,
                "registration": {
                    "phase": "registered",
                    "active": True,
                    "node_id": self.identity["node_id"],
                    "overlay_ipv4": self.identity["ipv4"],
                    "overlay_ipv6": self.identity.get("ipv6") or "",
                    "metrics_port": metrics_port,
                    "metrics_pin": pin,
                    "hy2_pin_staged": True,
                    "metrics_url": f"https://{self.identity['ipv4']}:{metrics_port}/traffic",
                    "subscription_rev": 4,
                },
                "tls": {"metrics_pin": pin},
            }
            _write(self.root / "volumes" / "egress-state" / "state.json", json.dumps(state), mode=0o600)
        return join.CommandResult(0, "", "")


def test_split_join_requires_firewall_proof_and_never_starts_egress_on_failure(tmp_path, repo, monkeypatch):
    root = _make_state(tmp_path, repo, "egress")
    identity_path = tmp_path / "egress-identity.json"
    _identity_for("egress", identity_path)
    runtime = _runtime_dirs(tmp_path, root)
    calls: list[dict] = []
    _render_recorder(monkeypatch, calls)
    pin = _make_metrics_cert(root)
    runner = FakeRunner(root, EGRESS_NODE, pin=pin)
    binary = tmp_path / "egress-ctl"
    _write(binary, "fake", mode=0o755)
    with pytest.raises(MeshctlError) as exc:
        join.egress_join(
            state_root=root,
            identity_file=identity_path,
            egress_ctl_bin=binary,
            dns_resolvers=["1.1.1.1:53"],
            runtime_root=runtime,
            timeout_s=5,
            runner=runner,
            firewall_verifier=lambda *a: ("fail", "verifier unavailable"),
        )
    assert exc.value.code == "EGJ021"
    assert not any("up" in argv and "egress-ctl" in argv for argv in runner.calls)


def test_split_join_renders_preflights_starts_and_verifies(tmp_path, repo, monkeypatch):
    root = _make_state(tmp_path, repo, "egress")
    identity_path = tmp_path / "egress-identity.json"
    _identity_for("egress", identity_path)
    runtime = _runtime_dirs(tmp_path, root)
    calls: list[dict] = []
    _render_recorder(monkeypatch, calls)
    pin = _make_metrics_cert(root)
    runner = FakeRunner(root, EGRESS_NODE, pin=pin)
    binary = tmp_path / "egress-ctl"
    _write(binary, "fake", mode=0o755)
    verdicts: list[tuple] = []

    def verifier(state_root, run_root, profile):
        verdicts.append((state_root, run_root, profile))
        return "ok", "synthetic proof"

    result = join.egress_join(
        state_root=root,
        identity_file=identity_path,
        egress_ctl_bin=binary,
        dns_resolvers=["1.1.1.1:53"],
        runtime_root=runtime,
        timeout_s=10,
        runner=runner,
        firewall_verifier=verifier,
        join_token_provider=lambda: (_ for _ in ()).throw(AssertionError("split join must not request a new token")),
    )
    assert result["status"] == "active"
    assert result["registration"]["hy2_pin_staged"] is True
    assert result["registration"]["node_id"] == "23"
    assert verdicts == [(root, runtime, "egress")]
    assert len(calls) == 1
    kwargs = calls[0]
    assert kwargs["profile"] == "egress"
    assert kwargs["egress_node_id"] == "23"
    assert kwargs["adopted_overlay_ipv4"] == "100.64.0.5"
    assert kwargs["adopted_overlay_ipv6"] == "fd7a:115c:a1e0::5"
    assert kwargs["dns_resolvers"] == ("1.1.1.1:53",)
    assert kwargs["control_ips"] == ("100.64.0.3", "fd7a:115c:a1e0::3")
    assert kwargs["egress_ctl_bin"] == binary
    overlay_up = [a for a in runner.calls if "up" in a and "overlay-client" in a]
    egress_up = [a for a in runner.calls if "up" in a and "egress-ctl" in a]
    assert overlay_up and "--no-deps" in overlay_up[0]
    assert egress_up and "egress-proxy" in egress_up[0]
    assert egress_up[0].index("--wait") >= 0


def test_split_join_registration_failure_retries_then_active_restart_keeps_state(
    tmp_path, repo, monkeypatch
):
    root = _make_state(tmp_path, repo, "egress")
    identity_path = tmp_path / "egress-identity.json"
    _identity_for("egress", identity_path)
    runtime = _runtime_dirs(tmp_path, root)
    calls: list[dict] = []
    _render_recorder(monkeypatch, calls)
    pin = _make_metrics_cert(root)
    binary = tmp_path / "egress-ctl"
    _write(binary, "fake", mode=0o755)

    pending_state = {
        "schema": 1,
        "registration": {
            "phase": "pending",
            "active": False,
            "attempts": 1,
            "last_error": "control_unavailable",
            "node_id": EGRESS_NODE["node_id"],
            "overlay_ipv4": EGRESS_NODE["ipv4"],
            "overlay_ipv6": EGRESS_NODE["ipv6"],
        },
        "tls": {"metrics_pin": pin},
    }
    state = root / "volumes" / "egress-state" / "state.json"
    _write(state, json.dumps(pending_state), mode=0o600)
    runner = FakeRunner(root, EGRESS_NODE, write_state=False, pin=pin)
    tick = 0.0

    def fake_sleep(seconds: float) -> None:
        nonlocal tick
        tick += seconds

    def attempt():
        return join.egress_join(
            state_root=root,
            identity_file=identity_path,
            egress_ctl_bin=binary,
            dns_resolvers=["1.1.1.1:53"],
            runtime_root=runtime,
            timeout_s=2,
            runner=runner,
            firewall_verifier=lambda *a: ("ok", "synthetic proof"),
            clock=lambda: tick,
            sleep=fake_sleep,
            poll_interval_s=0.5,
        )

    with pytest.raises(MeshctlError) as exc:
        attempt()
    assert exc.value.code == "EGJ019"
    assert "phase=pending" in exc.value.message
    assert "attempts=1" in exc.value.message
    assert "control_unavailable" in exc.value.message
    assert json.loads(state.read_bytes()) == pending_state

    runner.write_state = True
    active = attempt()
    assert active["status"] == "active"
    assert active["node_id"] == EGRESS_NODE["node_id"]
    assert active["ipv4"] == EGRESS_NODE["ipv4"]
    assert active["registration"]["subscription_rev"] == 4
    assert active["registration"]["metrics_pin"] == pin
    assert active["registration"]["hy2_pin_staged"] is True
    assert active["registration"]["metrics_url"] == f"https://{EGRESS_NODE['ipv4']}:9100/traffic"
    assert len(calls) == 2

    # Restart after activation with the consumed one-time join token absent:
    # no new token is requested or fabricated and the active subscription stays put.
    token_path = root / "secrets" / "egress" / "join.token"
    assert token_path.exists()
    token_path.unlink()
    rendered_before = (root / "config" / "egress" / "egress-ctl.toml").read_bytes()
    # No fresh state from the runner: the existing registration must suffice.
    runner.write_state = False
    registered = state.read_bytes()
    restarted = attempt()
    assert restarted["status"] == "active"
    assert restarted["registration"] == active["registration"]
    assert state.read_bytes() == registered
    assert restarted["node_id"] == EGRESS_NODE["node_id"]
    assert not token_path.exists()
    assert (root / "config" / "egress" / "egress-ctl.toml").read_bytes() == rendered_before
    assert len([args for args in runner.calls if "up" in args and "egress-ctl" in args]) == 3


def test_split_join_rejects_tampered_identity_and_wrong_role(tmp_path, repo):
    root = _make_state(tmp_path, repo, "egress")
    identity_path = tmp_path / "egress-identity.json"
    doc = _identity_for("egress", identity_path)
    runtime = _runtime_dirs(tmp_path, root)
    binary = tmp_path / "egress-ctl"
    _write(binary, "fake", mode=0o755)
    tampered = json.loads(identity_path.read_text("utf-8"))
    tampered["ipv4"] = "100.64.0.9"
    identity_path.write_text(json.dumps(tampered), encoding="utf-8")
    with pytest.raises(MeshctlError) as exc:
        join.egress_join(
            state_root=root, identity_file=identity_path, egress_ctl_bin=binary,
            dns_resolvers=["1.1.1.1:53"], runtime_root=runtime, timeout_s=2,
            runner=FakeRunner(root, EGRESS_NODE), firewall_verifier=lambda *a: ("ok", "test"),
        )
    assert exc.value.code == "EGH037"
    wrong = handoff.build_identity_document(
        role="control", target=CONTROL_NODE, control=CONTROL_NODE, service_token=SERVICE,
    )
    handoff.write_identity_file(path=identity_path, document=wrong)
    with pytest.raises(MeshctlError) as exc2:
        join.egress_join(
            state_root=root, identity_file=identity_path, egress_ctl_bin=binary,
            dns_resolvers=["1.1.1.1:53"], runtime_root=runtime, timeout_s=2,
            runner=FakeRunner(root, EGRESS_NODE), firewall_verifier=lambda *a: ("ok", "test"),
        )
    assert exc2.value.code == "EGH037"
    assert doc["node_id"] == "23"


def test_split_phase1_bundle_installs_and_starts_only_overlay(tmp_path, repo, monkeypatch):
    root = _make_state(tmp_path, repo, "egress")
    # Simulate a fresh egress secret tree before the bundle is installed.
    for name in ("egress.service_token", "egress.metrics_token", "join.token"):
        (root / "secrets" / "egress" / name).unlink()
    (root / "secrets" / "overlay" / "auth_key").unlink()
    bundle = tmp_path / "bundle"
    _write_bundle(bundle, root)
    runtime = _runtime_dirs(tmp_path, root)
    runner = FakeRunner(root, EGRESS_NODE)
    result = join.egress_join(
        state_root=root, bundle_dir=bundle, runtime_root=runtime,
        timeout_s=5, runner=runner,
    )
    assert result["status"] == "overlay_ready"
    assert result["overlay"]["ips"] == ["100.64.0.5", "fd7a:115c:a1e0::5"]
    assert (root / "secrets" / "egress" / "join.token").read_text("ascii") == JOIN + "\n"
    assert (root / "secrets" / "overlay" / "hostname").read_text("ascii") == "ownmesh-egress\n"
    assert all("egress-ctl" not in " ".join(argv) for argv in runner.calls)
    assert any("overlay-client" in argv and "up" in argv for argv in runner.calls)


def _write_bundle(path: Path, root: Path) -> None:
    path.mkdir(mode=0o700)
    values = {
        "join.token": JOIN + "\n",
        "overlay.auth_key": "hskey-auth-" + "p" * 32 + "\n",
        "egress.service_token": SERVICE + "\n",
        "egress.metrics_token": METRICS + "\n",
    }
    for name, text in values.items():
        _write(path / name, text)
    if os.name != "nt":
        path.chmod(0o700)
    del root


def test_single_host_generates_loopback_token_and_uses_control_identity(tmp_path, repo, monkeypatch):
    root = _make_state(tmp_path, repo, "single-host")
    (root / "secrets" / "ops.token").write_text("ops-token-" + "x" * 32 + "\n", encoding="ascii")
    identity_path = tmp_path / "control-identity.json"
    _identity_for("single-host", identity_path)
    (root / "secrets" / "egress" / "join.token").unlink()
    runtime = _runtime_dirs(tmp_path, root)
    calls: list[dict] = []
    _render_recorder(monkeypatch, calls)
    pin = _make_metrics_cert(root)
    runner = FakeRunner(root, CONTROL_NODE, pin=pin)
    binary = tmp_path / "egress-ctl"
    _write(binary, "fake", mode=0o755)
    token_calls = []

    def provider():
        token_calls.append(True)
        return {"token": JOIN}

    result = join.egress_join(
        state_root=root,
        identity_file=identity_path,
        egress_ctl_bin=binary,
        runtime_root=runtime,
        timeout_s=10,
        runner=runner,
        firewall_verifier=lambda *a: ("ok", "synthetic proof"),
        join_token_provider=provider,
    )
    assert result["status"] == "active"
    assert result["role"] == "control"
    assert result["device_id"] == "dev_control"
    assert token_calls == [True]
    assert (root / "secrets" / "egress" / "join.token").read_text("ascii") == JOIN + "\n"
    assert calls[0]["profile"] == "single-host"
    assert calls[0]["control_ips"] == ()
    egress_up = next(a for a in runner.calls if "up" in a and "egress-ctl" in a)
    assert "--profile" in egress_up and "egress" in egress_up
    # An active matching local state can restart without consuming/requesting a new token.
    second = join.egress_join(
        state_root=root,
        identity_file=identity_path,
        egress_ctl_bin=binary,
        runtime_root=runtime,
        timeout_s=10,
        runner=runner,
        firewall_verifier=lambda *a: ("ok", "synthetic proof"),
        join_token_provider=lambda: (_ for _ in ()).throw(AssertionError("active restart must not request a new join token")),
    )
    assert second["status"] == "active"


def test_single_host_identity_conflict_preserves_adopted_identity(tmp_path, repo, monkeypatch):
    root = _make_state(tmp_path, repo, "single-host")
    (root / "secrets" / "ops.token").write_text("ops-token-" + "x" * 32 + "\n", encoding="ascii")
    identity_path = tmp_path / "control-identity.json"
    _identity_for("single-host", identity_path)
    runtime = _runtime_dirs(tmp_path, root)
    # Pre-render a different adopted identity to simulate an already adopted node.
    dep = load_deployment(root / "config" / "deployment.toml")
    rendered = render_all(
        dep, profile="single-host", out_dir=root / "config",
        egress_node_id="99", adopted_overlay_ipv4="100.64.0.99",
    )
    write_render(rendered, root / "config")
    _render_recorder(monkeypatch, [])
    binary = tmp_path / "egress-ctl"
    _write(binary, "fake", mode=0o755)
    runner = FakeRunner(root, CONTROL_NODE, write_state=False)
    with pytest.raises(MeshctlError) as exc:
        join.egress_join(
            state_root=root, identity_file=identity_path, egress_ctl_bin=binary,
            runtime_root=runtime, timeout_s=3, runner=runner,
            firewall_verifier=lambda *a: ("ok", "test"),
            join_token_provider=lambda: {"token": JOIN},
        )
    assert exc.value.code == "EGJ017"
    assert not any("up" in argv and "egress-ctl" in argv for argv in runner.calls)


def test_cli_egress_adopt_and_join_wiring(tmp_path, repo, monkeypatch):
    from meshctl.cli import app
    from typer.testing import CliRunner

    runner = CliRunner()
    monkeypatch.setattr(
        handoff, "adopt_and_export_identity",
        lambda **kw: {
            "status": "adopted", "role": kw["role"], "node_id": "23", "ipv4": "100.64.0.5",
            "ipv6": None, "adoption": {"control": "unchanged", "egress": "adopted"},
            "identity_file": str(tmp_path / "id.json"),
        },
    )
    out = runner.invoke(app, ["egress", "adopt", "--state-root", str(tmp_path), "--role", "egress", "--json"])
    assert out.exit_code == 0, out.output
    assert json.loads(out.stdout)["node_id"] == "23"
    monkeypatch.setattr(
        join, "egress_join",
        lambda **kw: {"status": "overlay_ready", "profile": "egress", "overlay": {"ips": ["100.64.0.5"]}, "next": "adopt"},
    )
    out2 = runner.invoke(app, ["egress", "join", "--state-root", str(tmp_path), "--bundle-dir", str(tmp_path / "b"), "--json"])
    assert out2.exit_code == 0, out2.output
    assert json.loads(out2.stdout)["status"] == "overlay_ready"


def test_split_internal_ca_configures_public_ca_file(example_dep):
    from meshctl.services import egress_ctl_config

    dep = copy.deepcopy(example_dep)
    dep["tls"]["provider"] = "internal-ca"
    cfg = egress_ctl_config(dep, profile="egress", node_id="23", overlay_ipv4="100.64.0.5")
    assert cfg["control"]["ca_file"] == "/run/secrets/egress/control.ca.crt"
    single = egress_ctl_config(dep, profile="single-host", node_id="7", overlay_ipv4="100.64.0.3")
    assert "ca_file" not in single["control"]


def test_split_join_token_replacement_recreates_egress_ctl(tmp_path, repo, monkeypatch):
    root = _make_state(tmp_path, repo, "egress")
    identity_path = tmp_path / "egress-identity.json"
    _identity_for("egress", identity_path)
    runtime = _runtime_dirs(tmp_path, root)
    _render_recorder(monkeypatch, [])
    pin = _make_metrics_cert(root)
    binary = tmp_path / "egress-ctl"
    _write(binary, "fake", mode=0o755)
    runner = FakeRunner(root, EGRESS_NODE, write_state=True, pin=pin)
    token_file = tmp_path / "new-join-token"
    new_token = "K" * 43
    _write(token_file, new_token + "\n", mode=0o600)

    result = join.egress_join(
        state_root=root,
        identity_file=identity_path,
        join_token=token_file,
        egress_ctl_bin=binary,
        dns_resolvers=["1.1.1.1:53"],
        runtime_root=runtime,
        timeout_s=3,
        runner=runner,
        firewall_verifier=lambda *a: ("ok", "synthetic proof"),
        clock=lambda: 0.0,
        sleep=lambda _s: None,
        poll_interval_s=0.5,
    )
    assert result["status"] == "active"
    assert (root / "secrets" / "egress" / "join.token").read_text("ascii") == new_token + "\n"
    recreate = [a for a in runner.calls if "up" in a and "egress-ctl" in a and "--force-recreate" in a]
    assert len(recreate) == 1
    assert "--no-deps" in recreate[0]
    assert "egress-proxy" not in recreate[0]
    assert any("up" in a and "--wait" in a and "egress-proxy" in a for a in runner.calls)


def test_split_join_emits_dropin_before_egj021_and_references_it(tmp_path, repo, monkeypatch):
    import subprocess as _subprocess
    import tempfile

    from meshctl import render as render_mod

    root = _make_state(tmp_path, repo, "egress")
    identity_path = tmp_path / "egress-identity.json"
    _identity_for("egress", identity_path)
    runtime = _runtime_dirs(tmp_path, root)
    pin = _make_metrics_cert(root)
    runner = FakeRunner(root, EGRESS_NODE, pin=pin)
    fake_nft = b"#!/usr/sbin/nft -f\n# OwnMesh egress per-UID OUTPUT policy,\ntable inet ownmesh_egress {\n}\n"
    monkeypatch.setattr(
        render_mod.subprocess, "run", lambda *a, **kw: _subprocess.CompletedProcess([], 0, fake_nft)
    )
    expected_dropin = root / "config" / render_mod.SPLIT_FIREWALL_DROPIN_REL
    seen_before_verify: list[bool] = []

    def failing_verifier(state_root, run_root, profile):
        seen_before_verify.append(expected_dropin.is_file())
        return "fail", "verifier socket missing"

    def raising_verifier(state_root, run_root, profile):
        raise RuntimeError("boom")

    with tempfile.TemporaryDirectory(prefix="ownmesh-join-bin-") as bin_dir:
        binary = Path(bin_dir) / "egress-ctl"
        _write(binary, "fake", mode=0o755)

        with pytest.raises(MeshctlError) as exc:
            join.egress_join(
                state_root=root,
                identity_file=identity_path,
                egress_ctl_bin=binary,
                dns_resolvers=["1.1.1.1:53", "9.9.9.9:53"],
                runtime_root=runtime,
                timeout_s=5,
                runner=runner,
                firewall_verifier=failing_verifier,
            )
        assert exc.value.code == "EGJ021"
        assert seen_before_verify == [True]
        assert expected_dropin.is_file()
        assert str(expected_dropin) in exc.value.hint
        dropin_text = expected_dropin.read_text(encoding="utf-8")
        assert dropin_text == render_mod.render_split_firewall_dropin(
            egress_ctl_bin=binary,
            ctl_config="/srv/ownmesh/config/egress/egress-ctl.toml",
            proxy_config="/srv/ownmesh/config/egress/egress-proxy.toml",
            dns_resolvers=("1.1.1.1:53", "9.9.9.9:53"),
            control_ips=(CONTROL_NODE["ipv4"], CONTROL_NODE["ipv6"]),
        )
        assert not any("up" in argv and "egress-ctl" in argv for argv in runner.calls)

        with pytest.raises(MeshctlError) as exc2:
            join.egress_join(
                state_root=root,
                identity_file=identity_path,
                egress_ctl_bin=binary,
                dns_resolvers=["1.1.1.1:53", "9.9.9.9:53"],
                runtime_root=runtime,
                timeout_s=5,
                runner=runner,
                firewall_verifier=raising_verifier,
            )
        assert exc2.value.code == "EGJ021"
        assert str(expected_dropin) in exc2.value.hint

        ok_result = join.egress_join(
            state_root=root,
            identity_file=identity_path,
            egress_ctl_bin=binary,
            dns_resolvers=["1.1.1.1:53", "9.9.9.9:53"],
            runtime_root=runtime,
            timeout_s=5,
            runner=runner,
            firewall_verifier=lambda *a: ("ok", "synthetic proof"),
        )
        assert ok_result["status"] == "active"
        assert ok_result["render"]["firewall_dropin"] == str(expected_dropin)
