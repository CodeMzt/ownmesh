from __future__ import annotations

from pathlib import Path

import pytest
from conftest import NOW

from ownmesh_guards.errors import PLATFORM_MISMATCH, PRIVILEGE_REQUIRED, RULESET_INVALID, GuardError
from ownmesh_guards.planner import (
    build_plan,
    build_status,
    probe_interfaces,
    probe_linux_interfaces,
    write_plan_file,
    write_rules_file,
)
from ownmesh_guards.privileges import is_admin, require_admin
from ownmesh_guards.windows_wfp import build_persistent_install_plan, build_recovery_dynamic_plan


def test_probe_linux_interfaces(tmp_path: Path) -> None:
    (tmp_path / "ownmesh0").mkdir()
    result = probe_linux_interfaces(["ownmesh0", "tun0"], sysfs_root=tmp_path)
    assert result["probe"] == "performed"
    assert result["missing"] == ["tun0"]
    assert result["items"] == [
        {"interface": "ownmesh0", "exists": True},
        {"interface": "tun0", "exists": False},
    ]
    assert probe_linux_interfaces(["ownmesh0"], sysfs_root=tmp_path)["missing"] == []


def test_probe_interfaces_windows_is_explicitly_unavailable(linux_policy, windows_policy) -> None:
    res = probe_interfaces(windows_policy)
    assert res["probe"] == "unavailable_unverified"
    assert res["missing"] == []
    assert all(item["exists"] is None for item in res["items"])
    with pytest.raises(GuardError) as exc:
        probe_interfaces(linux_policy, platform="windows")
    assert exc.value.code == PLATFORM_MISMATCH


def test_build_status_marks_missing_interfaces_and_rescue_state(linux_policy) -> None:
    interfaces = {"method": "sysfs:/fake", "items": [], "missing": ["tun0"], "probe": "performed"}
    installed = {"status": "unknown", "detail": "not probed"}
    status = build_status(
        linux_policy,
        store_snapshot={"active_recovery": None, "consumed_count": 2, "state_file": "/tmp/state.json"},
        interfaces=interfaces,
        installed=installed,
        now=NOW,
    )
    assert status["kind"] == "status" and status["ok"] is False
    assert status["interface_missing"] == ["tun0"]
    assert status["rescue_endpoint"]["allowed"] is False
    assert status["consumed_nonces"] == 2
    assert status["default_policy"]["rescue_endpoint"]["status"] == "BLOCKED"
    active = {
        "active_recovery": {
            "nonce": "00" * 16,
            "expires_at": "2026-06-01T00:02:00Z",
            "endpoint": "100.64.0.10:22",
            "policy_sha256": linux_policy.fingerprint,
            "expired": False,
        },
        "consumed_count": 1,
        "state_file": "/tmp/state.json",
    }
    status_active = build_status(
        linux_policy,
        store_snapshot=active,
        interfaces={**interfaces, "missing": []},
        installed=installed,
        now=NOW,
    )
    assert status_active["ok"] is True and status_active["rescue_endpoint"]["allowed"] is True
    # an expired window or one bound to another policy fingerprint never counts as allowed
    active["active_recovery"]["expired"] = True
    assert build_status(linux_policy, store_snapshot=active, interfaces={**interfaces, "missing": []}, installed=installed, now=NOW)["rescue_endpoint"]["allowed"] is False
    active["active_recovery"]["expired"] = False
    active["active_recovery"]["policy_sha256"] = "f" * 64
    assert build_status(linux_policy, store_snapshot=active, interfaces={**interfaces, "missing": []}, installed=installed, now=NOW)["rescue_endpoint"]["allowed"] is False


def test_build_plan_platform_validation(linux_policy) -> None:
    with pytest.raises(GuardError) as exc:
        build_plan(linux_policy, platform="windows")
    assert exc.value.code == PLATFORM_MISMATCH
    with pytest.raises(GuardError) as exc2:
        build_plan(linux_policy, platform="solaris")
    assert exc2.value.code == PLATFORM_MISMATCH
    plan = build_plan(linux_policy, now=NOW)
    assert plan["system_changed"] is False and plan["applied"] is False
    assert plan["nft"]["never"][1] == "flush table"
    assert any("ct direction reply" in line for line in plan["summary"])


def test_plan_writers_are_atomic(tmp_path: Path, linux_policy) -> None:
    plan = build_plan(linux_policy, now=NOW)
    plan_path = write_plan_file(plan, tmp_path / "out" / "plan.json")
    rules_path = write_rules_file(plan, tmp_path / "out" / "guard.nft")
    assert plan_path.exists() and rules_path.exists()
    assert rules_path.read_text(encoding="utf-8") == plan["ruleset"]
    assert sorted(p.name for p in plan_path.parent.iterdir()) == ["guard.nft", "plan.json"]
    assert write_rules_file({"nft": {"ruleset": "table inet ownmesh_guard\n"}}, tmp_path / "r2.nft").exists()
    with pytest.raises(GuardError) as exc:
        write_rules_file({"ruleset": None, "nft": None}, tmp_path / "none.nft")
    assert exc.value.code == RULESET_INVALID


def test_privilege_helpers(monkeypatch) -> None:
    assert isinstance(is_admin(), bool)
    monkeypatch.setattr("ownmesh_guards.privileges.is_admin", lambda: True)
    require_admin("apply")  # no raise
    monkeypatch.setattr("ownmesh_guards.privileges.is_admin", lambda: False)
    with pytest.raises(GuardError) as exc:
        require_admin("apply")
    assert exc.value.code == PRIVILEGE_REQUIRED and exc.value.exit_code == 3
    assert "administrator" in exc.value.hint and "dry-run" in exc.value.hint


def test_windows_plan_builders_reject_non_windows_policy(linux_policy) -> None:
    with pytest.raises(GuardError) as exc:
        build_persistent_install_plan(linux_policy)
    assert exc.value.code == RULESET_INVALID
    from ownmesh_guards.models import RecoveryWindow, recovery_mark

    window = RecoveryWindow(
        nonce="00" * 16, subject=1000, ip="100.64.0.10", port=22, mark=recovery_mark("00" * 16),
        issued_at=NOW, expires_at=NOW.replace(minute=2), policy_sha256=linux_policy.fingerprint,
        grant_sha256="a" * 64, key_id=linux_policy.key_id, platform="linux",
    )
    with pytest.raises(GuardError) as exc2:
        build_recovery_dynamic_plan(linux_policy, window, now=NOW)
    assert exc2.value.code == RULESET_INVALID
