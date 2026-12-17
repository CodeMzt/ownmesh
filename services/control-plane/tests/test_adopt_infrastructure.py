"""Local operator infrastructure adoption against the real Headscale adapter."""

from __future__ import annotations

import asyncio
from pathlib import Path

import httpx
import pytest
from sqlalchemy import select, update
from support import make_harness

from app import adopt_infrastructure as adopt_cli
from app.adapters.headscale import HeadscaleClient
from app.config import write_test_config
from app.db import schema
from app.runtime import FakeHeadscale
from app.services import bundles, ops
from app.services.store import get_rev, verify_audit_chain

REAL = {
    "development": {"fake_headscale": False},
    "headscale": {"base_url": "http://127.0.0.1:8080"},
}
AUTH = "synthetic-adopt-test-" + "a" * 24
TS = 1_800_000_000
REVISION_KEYS = (
    "inventory_rev",
    "access_rev",
    "policy_rev",
    "subscription_rev",
    "target_rev",
    "config_rev",
    "verifier_rev",
)


def _write_key(root: Path) -> None:
    path = root / "secrets" / "headscale.api_key"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(AUTH + "\n", encoding="ascii")
    path.chmod(0o400)


class Gateway:
    def __init__(self) -> None:
        self.nodes: dict[str, dict] = {}
        self.calls: list[tuple[str, str]] = []
        self.fail_status: int | None = None

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.calls.append((request.method, request.url.path))
        if request.headers.get("Authorization") != f"Bearer {AUTH}":
            return httpx.Response(401, text=AUTH)
        if self.fail_status is not None:
            return httpx.Response(self.fail_status, text=AUTH)
        if request.method == "GET" and request.url.path.startswith("/api/v1/node/"):
            node_id = request.url.path.rsplit("/", 1)[-1]
            raw = self.nodes.get(node_id)
            if raw is None:
                return httpx.Response(404, json={"code": 5, "message": "node not found"})
            return httpx.Response(200, json={"node": raw})
        return httpx.Response(404, json={"code": 5, "message": "not found"})


def _node_raw(
    *,
    node_id: str = "23",
    user: str = "om-dev-control",
    user_id: str = "7",
    ipv4: str | None = "100.64.0.10",
    ipv6: str | None = "fd7a:115c:a1e0::10",
    expiry: str | None = None,
) -> dict:
    owner: dict = {"id": user_id, "name": user}
    addresses = []
    if ipv4 is not None:
        addresses.append(ipv4)
    if ipv6 is not None:
        addresses.append(ipv6)
    raw = {
        "id": node_id,
        "user": owner,
        "ipAddresses": addresses,
        "preAuthKey": None,
        "name": "headscale-normalized-name",
    }
    if expiry is not None:
        raw["expiry"] = expiry
    return raw


def _real_harness(tmp_path: Path, gateway: Gateway):
    _write_key(tmp_path)
    h = make_harness(tmp_path, overrides=REAL)
    assert isinstance(h.runtime.headscale, HeadscaleClient)
    h.runtime.headscale = HeadscaleClient(h.settings, transport=httpx.MockTransport(gateway))
    return h


def _adopt(h, **overrides):
    kwargs = {
        "role": "control",
        "node_id": "23",
        "ipv4": "100.64.0.10",
        "ipv6": "fd7a:115c:a1e0::10",
        "now": TS,
    }
    kwargs.update(overrides)
    return asyncio.run(adopt_cli.adopt_infrastructure(h.runtime, **kwargs))


def _device(h, device_id: str) -> dict | None:
    with h.runtime.db.read() as conn:
        row = conn.execute(select(schema.devices).where(schema.devices.c.id == device_id)).first()
    return dict(row._mapping) if row is not None else None


def _revisions(h) -> dict[str, int]:
    with h.runtime.db.read() as conn:
        return {key: get_rev(conn, key) for key in REVISION_KEYS}


def _audits(h, action: str = adopt_cli.AUDIT_ACTION) -> list[dict]:
    with h.runtime.db.read() as conn:
        rows = conn.execute(
            select(schema.audit_log).where(schema.audit_log.c.action == action).order_by(schema.audit_log.c.seq)
        ).all()
    return [dict(row._mapping) for row in rows]


def test_adopt_control_then_egress_is_idempotent_and_dns_prefers_control(tmp_path):
    gateway = Gateway()
    gateway.nodes["23"] = _node_raw(
        node_id="23",
        user="om-dev-control",
        user_id="7",
        ipv4="100.64.0.10",
        ipv6="fd7a:115c:a1e0::10",
    )
    gateway.nodes["24"] = _node_raw(
        node_id="24",
        user="om-dev-egress",
        user_id="8",
        ipv4="100.64.0.11",
        ipv6=None,
    )
    h = _real_harness(tmp_path, gateway)
    revs_before = _revisions(h)

    adopted = _adopt(h)
    assert adopted == {"status": "adopted", "device_id": "dev_control", "node_id": "23"}
    row = _device(h, "dev_control")
    assert row is not None
    assert row["name"] == "dev-control"
    assert row["kind"] == "infrastructure" and row["status"] == "active"
    assert row["headscale_user"] == "om-dev-control" and row["headscale_node_id"] == "23"
    assert row["ipv4"] == "100.64.0.10" and row["ipv6"] == "fd7a:115c:a1e0::10"
    assert row["address_conflict"] is None
    revs_after = _revisions(h)
    assert revs_after["subscription_rev"] == revs_before["subscription_rev"] + 1
    for key in REVISION_KEYS:
        if key != "subscription_rev":
            assert revs_after[key] == revs_before[key]
    audits = _audits(h)
    assert len(audits) == 1 and audits[0]["target"] == "dev_control"
    with h.runtime.db.read() as conn:
        assert verify_audit_chain(conn) is True
    assert any("subscription" in event.get("resources", []) for event in h.runtime.hub.events)

    calls_before = len(gateway.calls)
    unchanged = _adopt(h)
    assert unchanged == {"status": "unchanged", "device_id": "dev_control", "node_id": "23"}
    assert len(gateway.calls) == calls_before + 1
    assert _revisions(h) == revs_after
    assert len(_audits(h)) == 1

    egress = _adopt(h, role="egress", node_id="24", ipv4="100.64.0.11", ipv6=None)
    assert egress == {"status": "adopted", "device_id": "dev_egress", "node_id": "24"}
    egress_row = _device(h, "dev_egress")
    assert egress_row is not None
    assert egress_row["name"] == "dev-egress"
    assert egress_row["headscale_user"] == "om-dev-egress" and egress_row["headscale_node_id"] == "24"
    assert egress_row["ipv4"] == "100.64.0.11" and egress_row["ipv6"] is None
    assert _revisions(h)["subscription_rev"] == revs_after["subscription_rev"] + 1
    assert len(_audits(h)) == 2
    with h.runtime.db.read() as conn:
        assert bundles.dns_rules(h.runtime, conn) == [
            {"name": "admin.example.test", "address": "100.64.0.10"},
            {"name": "internal.example.test", "address": "100.64.0.10"},
        ]


def test_dns_rules_prefers_exact_control_and_rejects_split_egress_as_control(tmp_path):
    h = make_harness(tmp_path)
    h.seed_device(
        "legacy-egress",
        kind="infrastructure",
        status="active",
        ipv4="100.64.0.6",
        platform="linux",
        device_id="dev_egress",
    )
    with h.runtime.db.write() as conn:
        conn.execute(
            update(schema.devices)
            .where(schema.devices.c.id == "dev_egress")
            .values(headscale_user="om-dev-egress", headscale_node_id="24")
        )
    with h.runtime.db.read() as conn:
        assert bundles.dns_rules(h.runtime, conn) == []

    h.seed_device(
        "legacy-control",
        kind="infrastructure",
        status="active",
        ipv4="100.64.0.9",
        platform="linux",
        device_id="legacy_control",
    )
    with h.runtime.db.read() as conn:
        assert bundles.dns_rules(h.runtime, conn) == [
            {"name": "admin.example.test", "address": "100.64.0.9"},
            {"name": "internal.example.test", "address": "100.64.0.9"},
        ]

    h.seed_device(
        "dev-control",
        kind="infrastructure",
        status="active",
        ipv4="100.64.0.5",
        platform="linux",
        device_id="dev_control",
    )
    with h.runtime.db.read() as conn:
        assert bundles.dns_rules(h.runtime, conn) == [
            {"name": "admin.example.test", "address": "100.64.0.5"},
            {"name": "internal.example.test", "address": "100.64.0.5"},
        ]

    with h.runtime.db.write() as conn:
        conn.execute(
            update(schema.devices)
            .where(schema.devices.c.id == "dev_control")
            .values(status="disabled", disabled_at=TS)
        )
    with h.runtime.db.read() as conn:
        assert bundles.dns_rules(h.runtime, conn) == []


def test_accepts_normalized_headscale_node_id_user_and_addresses(tmp_path):
    gateway = Gateway()
    raw = _node_raw(ipv4="100.64.0.10", ipv6="FD7A:115C:A1E0::10")
    raw["id"] = 23
    gateway.nodes["23"] = raw
    h = _real_harness(tmp_path, gateway)
    result = _adopt(h)
    assert result == {"status": "adopted", "device_id": "dev_control", "node_id": "23"}
    row = _device(h, "dev_control")
    assert row is not None
    assert row["headscale_user"] == "om-dev-control" and row["headscale_node_id"] == "23"
    assert row["ipv4"] == "100.64.0.10" and row["ipv6"] == "fd7a:115c:a1e0::10"


@pytest.mark.parametrize(
    ("node", "overrides", "expected_code"),
    [
        (None, {}, adopt_cli.ERR_NODE),
        (_node_raw(expiry="2020-01-01T00:00:00Z"), {}, adopt_cli.ERR_NODE),
        (_node_raw(user="om-dev-egress"), {}, adopt_cli.ERR_IDENTITY),
        (_node_raw(node_id="24"), {}, adopt_cli.ERR_IDENTITY),
        (_node_raw(ipv4="100.64.0.12"), {}, adopt_cli.ERR_ADDRESS),
        (_node_raw(ipv4="100.64.0.10", ipv6="fd7a:115c:a1e0::10"), {"ipv6": None}, adopt_cli.ERR_ADDRESS),
        (_node_raw(ipv4="100.64.0.10", ipv6=None), {"ipv6": "fd7a:115c:a1e0::10"}, adopt_cli.ERR_ADDRESS),
        (_node_raw(ipv4="192.0.2.1", ipv6=None), {"ipv6": None}, adopt_cli.ERR_PREFIX),
        (_node_raw(ipv4="100.64.0.10", ipv6=None), {"ipv4": "192.0.2.1", "ipv6": None}, adopt_cli.ERR_PREFIX),
        (_node_raw(ipv4="100.64.0.10", ipv6=None), {"node_id": "023"}, adopt_cli.ERR_NODE_ID),
        (_node_raw(ipv4="100.64.0.10", ipv6=None), {"node_id": "0"}, adopt_cli.ERR_NODE_ID),
        (_node_raw(ipv4="100.64.0.10", ipv6=None), {"ipv4": "100.64.0.010", "ipv6": None}, adopt_cli.ERR_IPV4),
        (_node_raw(ipv4="100.64.0.10", ipv6=None), {"ipv6": "FD7A:115C:A1E0::10"}, adopt_cli.ERR_IPV6),
        (_node_raw(ipv4="100.64.0.10", ipv6=None), {"role": "bogus"}, adopt_cli.ERR_ROLE),
    ],
)
def test_rejects_unverified_wrong_owner_expired_or_invalid_node(tmp_path, node, overrides, expected_code):
    gateway = Gateway()
    gateway.nodes["23"] = node if node is not None else {}
    if node is None:
        gateway.nodes.clear()
    h = _real_harness(tmp_path, gateway)
    before_revs = _revisions(h)
    before_audits = _audits(h)
    with pytest.raises(adopt_cli.AdoptError) as exc:
        _adopt(h, **overrides)
    assert exc.value.code == expected_code
    assert _device(h, "dev_control") is None
    assert _revisions(h) == before_revs
    assert _audits(h) == before_audits


def test_rejects_fake_runtime_and_headscale_failure_without_mutation(tmp_path):
    fake = make_harness(tmp_path / "fake")
    before_revs = _revisions(fake)
    before_audits = _audits(fake)
    with pytest.raises(adopt_cli.AdoptError) as exc:
        _adopt(fake)
    assert exc.value.code == adopt_cli.ERR_FAKE_RUNTIME
    assert _device(fake, "dev_control") is None
    assert _revisions(fake) == before_revs and _audits(fake) == before_audits

    swapped_dir = tmp_path / "swapped"
    _write_key(swapped_dir)
    swapped = make_harness(swapped_dir, overrides=REAL)
    swapped.runtime.headscale = FakeHeadscale(swapped.runtime.settings)
    with pytest.raises(adopt_cli.AdoptError) as exc2:
        _adopt(swapped)
    assert exc2.value.code == adopt_cli.ERR_FAKE_RUNTIME
    assert _device(swapped, "dev_control") is None

    gateway = Gateway()
    gateway.fail_status = 502
    broken = _real_harness(tmp_path / "broken", gateway)
    before_revs = _revisions(broken)
    before_audits = _audits(broken)
    with pytest.raises(adopt_cli.AdoptError) as exc3:
        _adopt(broken)
    assert exc3.value.code == adopt_cli.ERR_HEADSCALE
    assert _device(broken, "dev_control") is None
    assert _revisions(broken) == before_revs and _audits(broken) == before_audits


def test_rejects_ip_conflict_and_non_active_or_mismatched_bindings_without_overwrite(tmp_path):
    gateway = Gateway()
    gateway.nodes["23"] = _node_raw()

    conflict = _real_harness(tmp_path / "ip-conflict", gateway)
    conflict.seed_device("occupied", kind="client", status="active", ipv4="100.64.0.10")
    before_revs = _revisions(conflict)
    before_audits = _audits(conflict)
    with pytest.raises(adopt_cli.AdoptError) as exc:
        _adopt(conflict)
    assert exc.value.code == adopt_cli.ERR_CONFLICT
    assert _device(conflict, "dev_control") is None
    assert _revisions(conflict) == before_revs and _audits(conflict) == before_audits

    for status, expected in (
        ("disabled", adopt_cli.ERR_DEVICE_DISABLED),
        ("revoked", adopt_cli.ERR_DEVICE_REVOKED),
        ("pending", adopt_cli.ERR_DEVICE_STATE),
    ):
        gate = Gateway()
        gate.nodes["23"] = _node_raw()
        h = _real_harness(tmp_path / f"state-{status}", gate)
        h.seed_device(
            "existing-control",
            device_id="dev_control",
            kind="infrastructure",
            status=status,
            ipv4="100.64.0.50",
            platform="linux",
        )
        before = _device(h, "dev_control")
        with pytest.raises(adopt_cli.AdoptError) as state_exc:
            _adopt(h)
        assert state_exc.value.code == expected
        assert _device(h, "dev_control") == before
        assert gate.calls == []

    kind_dir = tmp_path / "wrong-kind"
    kind_gate = Gateway()
    kind_gate.nodes["23"] = _node_raw()
    kind_h = _real_harness(kind_dir, kind_gate)
    kind_h.seed_device(
        "existing-control",
        device_id="dev_control",
        kind="client",
        status="active",
        ipv4="100.64.0.50",
    )
    with pytest.raises(adopt_cli.AdoptError) as kind_exc:
        _adopt(kind_h)
    assert kind_exc.value.code == adopt_cli.ERR_CONFLICT
    assert _device(kind_h, "dev_control")["kind"] == "client"

    mismatch_dir = tmp_path / "mismatch"
    mismatch_gate = Gateway()
    mismatch_gate.nodes["23"] = _node_raw()
    mismatch_h = _real_harness(mismatch_dir, mismatch_gate)
    mismatch_h.seed_device(
        "existing-control",
        device_id="dev_control",
        kind="infrastructure",
        status="active",
        ipv4="100.64.0.50",
        ipv6="fd7a:115c:a1e0::50",
        platform="linux",
    )
    with mismatch_h.runtime.db.write() as conn:
        conn.execute(
            update(schema.devices)
            .where(schema.devices.c.id == "dev_control")
            .values(headscale_user="om-dev-control", headscale_node_id="23")
        )
    before = _device(mismatch_h, "dev_control")
    with pytest.raises(adopt_cli.AdoptError) as mismatch_exc:
        _adopt(mismatch_h)
    assert mismatch_exc.value.code == adopt_cli.ERR_CONFLICT
    assert _device(mismatch_h, "dev_control") == before
    assert mismatch_gate.calls == []

    route_dir = tmp_path / "node-conflict"
    route_gate = Gateway()
    route_gate.nodes["23"] = _node_raw()
    route_h = _real_harness(route_dir, route_gate)
    route_h.seed_device(
        "other-owner",
        device_id="other-owner",
        kind="client",
        status="active",
        ipv4="100.64.0.60",
    )
    with route_h.runtime.db.write() as conn:
        conn.execute(
            update(schema.devices)
            .where(schema.devices.c.id == "other-owner")
            .values(headscale_node_id="23")
        )
    with pytest.raises(adopt_cli.AdoptError) as route_exc:
        _adopt(route_h)
    assert route_exc.value.code == adopt_cli.ERR_CONFLICT
    assert _device(route_h, "dev_control") is None


def test_rejects_quarantine_and_active_maintenance_freeze_before_network(tmp_path):
    quarantine_gate = Gateway()
    quarantine_gate.nodes["23"] = _node_raw()
    quarantined = _real_harness(tmp_path / "quarantine", quarantine_gate)
    ops.enter_quarantine(quarantined.runtime.db, now=TS)
    before_revs = _revisions(quarantined)
    before_audits = _audits(quarantined)
    with pytest.raises(adopt_cli.AdoptError) as exc:
        _adopt(quarantined)
    assert exc.value.code == adopt_cli.ERR_QUARANTINED
    assert quarantine_gate.calls == []
    assert _device(quarantined, "dev_control") is None
    assert _revisions(quarantined) == before_revs and _audits(quarantined) == before_audits

    freeze_gate = Gateway()
    freeze_gate.nodes["23"] = _node_raw()
    frozen = _real_harness(tmp_path / "freeze", freeze_gate)
    ops.freeze(frozen.runtime, "a" * 32, 600, now=TS)
    before_revs = _revisions(frozen)
    before_audits = _audits(frozen)
    with pytest.raises(adopt_cli.AdoptError) as freeze_exc:
        _adopt(frozen)
    assert freeze_exc.value.code == adopt_cli.ERR_FROZEN
    assert freeze_gate.calls == []
    assert _device(frozen, "dev_control") is None
    assert _revisions(frozen) == before_revs and _audits(frozen) == before_audits


def test_transaction_rolls_back_device_audit_and_revision_on_commit_failure(tmp_path, monkeypatch):
    gateway = Gateway()
    gateway.nodes["23"] = _node_raw()
    h = _real_harness(tmp_path, gateway)
    before_revs = _revisions(h)
    before_audits = _audits(h)

    def broken_bump(*args, **kwargs):
        raise RuntimeError("raw-secret-material")

    monkeypatch.setattr(adopt_cli, "bump_rev", broken_bump)
    with pytest.raises(adopt_cli.AdoptError) as exc:
        _adopt(h)
    assert exc.value.code == adopt_cli.ERR_INTERNAL
    assert "raw-secret-material" not in str(exc.value)
    assert _device(h, "dev_control") is None
    assert _revisions(h) == before_revs
    assert _audits(h) == before_audits


def test_cli_emits_fixed_json_or_stderr_code_without_raw_secrets(tmp_path, monkeypatch, capsys):
    gateway = Gateway()
    gateway.nodes["23"] = _node_raw()
    h = _real_harness(tmp_path, gateway)
    config_path = write_test_config(tmp_path, REAL)
    monkeypatch.setattr(adopt_cli, "_open_runtime", lambda _settings: h.runtime)
    rc = adopt_cli.main(
        [
            "--config",
            str(config_path),
            "--role",
            "control",
            "--node-id",
            "23",
            "--ipv4",
            "100.64.0.10",
            "--ipv6",
            "fd7a:115c:a1e0::10",
        ]
    )
    captured = capsys.readouterr()
    assert rc == 0 and captured.err == ""
    assert captured.out == '{"status":"adopted","device_id":"dev_control","node_id":"23"}\n'
    assert AUTH not in captured.out

    error_gate = Gateway()
    error_gate.nodes["23"] = _node_raw(user="om-dev-egress")
    error_harness = _real_harness(tmp_path / "cli-error", error_gate)
    error_config = write_test_config(tmp_path / "cli-error", REAL)
    monkeypatch.setattr(adopt_cli, "_open_runtime", lambda _settings: error_harness.runtime)
    rc_error = adopt_cli.main(
        [
            "--config",
            str(error_config),
            "--role",
            "control",
            "--node-id",
            "23",
            "--ipv4",
            "100.64.0.10",
        ]
    )
    captured_error = capsys.readouterr()
    assert rc_error != 0 and captured_error.out == ""
    assert captured_error.err.strip() == adopt_cli.ERR_IDENTITY
    assert AUTH not in captured_error.err


def test_cli_rejects_fake_runtime_unknown_secret_args_and_bad_config(tmp_path, capsys):
    fake_config = write_test_config(tmp_path / "fake", {"development": {"fake_headscale": True}})
    rc = adopt_cli.main(
        [
            "--config",
            str(fake_config),
            "--role",
            "control",
            "--node-id",
            "23",
            "--ipv4",
            "100.64.0.10",
        ]
    )
    out = capsys.readouterr()
    assert rc != 0 and out.out == ""
    assert out.err.strip() == adopt_cli.ERR_FAKE_RUNTIME

    rc_usage = adopt_cli.main(
        [
            "--config",
            str(tmp_path / "unused.toml"),
            "--role",
            "control",
            "--node-id",
            "23",
            "--ipv4",
            "100.64.0.10",
            "--headscale-api-key",
            AUTH,
        ]
    )
    usage = capsys.readouterr()
    assert rc_usage != 0 and usage.out == ""
    assert usage.err.strip() == adopt_cli.ERR_USAGE
    assert AUTH not in usage.err

    rc_config = adopt_cli.main(
        [
            "--config",
            str(tmp_path / "missing.toml"),
            "--role",
            "control",
            "--node-id",
            "23",
            "--ipv4",
            "100.64.0.10",
        ]
    )
    config_out = capsys.readouterr()
    assert rc_config != 0 and config_out.out == ""
    assert config_out.err.strip() == adopt_cli.ERR_CONFIG
