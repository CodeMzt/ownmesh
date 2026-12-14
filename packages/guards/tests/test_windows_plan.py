from __future__ import annotations

import pytest
from conftest import NOW, WINDOWS_GUID, WINDOWS_SUBJECT

from ownmesh_guards.errors import RULESET_INVALID, GuardError
from ownmesh_guards.grants import verify_grant
from ownmesh_guards.planner import build_cleanup_plan, build_plan
from ownmesh_guards.recovery import make_recovery_window
from ownmesh_guards.windows_wfp import (
    BLOCK_WEIGHT,
    LAYER_AUTH_CONNECT_V4,
    LAYER_AUTH_CONNECT_V6,
    PERMIT_WEIGHT,
    PROVIDER_KEY,
    RECOVERY_PERMIT_WEIGHT,
    RESCUE_BLOCK_WEIGHT,
    SUBLAYER_KEY,
    build_persistent_install_plan,
    build_recovery_dynamic_plan,
    build_removal_plan,
)


def test_persistent_plan_objects_are_persistent_not_dynamic(windows_policy) -> None:
    plan = build_persistent_install_plan(windows_policy)
    assert plan["kind"] == "windows-wfp-persistent-install"
    assert plan["persistent"] is True and plan["dynamic_session"] is False
    assert plan["engine_session"]["dynamic"] is False and plan["engine_session"]["flags"] == "0 (non-dynamic)"
    provider = plan["objects"]["provider"]
    sublayer = plan["objects"]["sublayer"]
    assert provider["name"] == "OwnMesh Guard" and provider["flags"] == "FWPM_PROVIDER_FLAG_PERSISTENT" and provider["persistent"] is True
    assert provider["key"] == PROVIDER_KEY
    assert sublayer["flags"] == "FWPM_SUBLAYER_FLAG_PERSISTENT" and sublayer["persistent"] is True
    assert sublayer["key"] == SUBLAYER_KEY and sublayer["provider_key"] == PROVIDER_KEY
    filters = plan["objects"]["filters"]
    assert len(filters) == 8  # 1 subject x 2 families x (loopback permit + interface permit + catch-all block + rescue block)
    for filt in filters:
        assert filt["persistent"] is True and filt["session"] == "persistent"
        assert filt["provider_key"] == PROVIDER_KEY and filt["sublayer_key"] == SUBLAYER_KEY
        assert filt["filter_key"] and len(filt["filter_key"]) == 36
        assert filt["layer"] in (LAYER_AUTH_CONNECT_V4, LAYER_AUTH_CONNECT_V6)
        assert filt["flags"] == []
        assert filt["conditions"][0]["field"] == "FWPM_CONDITION_ALE_APP_ID"
        assert filt["conditions"][0]["executable_path"] == WINDOWS_SUBJECT
        assert filt["conditions"][0]["resolved_at_apply"] == "FwpmGetAppIdFromFileName0"
    # No filter is marked dynamic or added in a dynamic session
    assert all("dynamic" not in filt["session"] for filt in filters)
    # Every filter key is unique
    assert len({f["filter_key"] for f in filters}) == len(filters)


def test_persistent_filter_weights_permits_outrank_block_and_rescue_blocked(windows_policy) -> None:
    plan = build_persistent_install_plan(windows_policy)
    filters = plan["objects"]["filters"]
    permits = [f for f in filters if f["action"] == "FWP_ACTION_PERMIT"]
    blocks = [f for f in filters if f["action"] == "FWP_ACTION_BLOCK"]
    assert len(permits) == 4 and len(blocks) == 4
    assert all(f["weight"] == PERMIT_WEIGHT for f in permits)
    catch_all = [f for f in blocks if "block-outbound" in f["name"]]
    rescue_blocks = [f for f in blocks if "block-rescue" in f["name"]]
    assert len(catch_all) == 2 and len(rescue_blocks) == 2
    assert all(f["weight"] == BLOCK_WEIGHT for f in catch_all)
    assert all(f["weight"] == RESCUE_BLOCK_WEIGHT for f in rescue_blocks)
    assert PERMIT_WEIGHT > BLOCK_WEIGHT == plan["weights"]["block"]
    assert RECOVERY_PERMIT_WEIGHT > RESCUE_BLOCK_WEIGHT > PERMIT_WEIGHT > BLOCK_WEIGHT
    # Loopback permit conditions
    loop_v4 = next(f for f in permits if "loopback-v4" in f["name"])
    assert loop_v4["weight"] == PERMIT_WEIGHT
    remote = loop_v4["conditions"][1]
    assert remote["field"] == "FWPM_CONDITION_IP_REMOTE_ADDRESS"
    assert remote["value"] == {"address": "127.0.0.0", "prefix_length": 8}
    loop_v6 = next(f for f in permits if "loopback-v6" in f["name"])
    assert loop_v6["conditions"][1]["value"] == {"address": "::1", "prefix_length": 128}
    # Interface permit condition resolves the configured adapter GUID to a LUID
    iface_v4 = next(f for f in permits if "interface-v4" in f["name"])
    cond = iface_v4["conditions"][1]
    assert cond["field"] == "FWPM_CONDITION_IP_LOCAL_INTERFACE"
    assert cond["value"]["adapter_guid"] == WINDOWS_GUID
    assert cond["value"]["resolve_at_apply"] == "ConvertInterfaceGuidToLuid"
    # Catch-all block filters are app-id only.
    for block in catch_all:
        assert len(block["conditions"]) == 1 and block["conditions"][0]["field"] == "FWPM_CONDITION_ALE_APP_ID"
    # Explicit rescue block filters outrank loopback/interface permits and target only the
    # configured rescue address/port for the configured subject.
    for block in rescue_blocks:
        fields = [c["field"] for c in block["conditions"]]
        assert fields == ["FWPM_CONDITION_ALE_APP_ID", "FWPM_CONDITION_IP_REMOTE_ADDRESS", "FWPM_CONDITION_IP_REMOTE_PORT"]
        assert block["conditions"][1]["value"] == "100.64.0.10"
        assert block["conditions"][2]["value"] == 443
        assert block["weight"] > PERMIT_WEIGHT
    assert not any(f["action"] == "FWP_ACTION_PERMIT" and "rescue" in f["name"].lower() for f in filters)
    rescue = plan["default_allow"]["rescue"]
    assert rescue["allowed"] is False and rescue["ip"] == "100.64.0.10" and rescue["port"] == 443
    assert rescue["subject"] == WINDOWS_SUBJECT
    assert plan["default_allow"]["loopback"] is True
    assert "127.0.0.0/8" in plan["default_allow"]["loopback_ranges"]
    assert "::1/128" in plan["default_allow"]["loopback_ranges"]
    assert plan["default_allow"]["interfaces"] == [WINDOWS_GUID]


def test_preflight_resolved_interface_luid_and_no_loopback(policy_factory) -> None:
    policy = policy_factory("windows", allow_loopback=False)
    plan = build_persistent_install_plan(policy, interface_luids={WINDOWS_GUID: 42})
    assert plan["default_allow"]["loopback"] is False and plan["default_allow"]["loopback_ranges"] == []
    filters = plan["objects"]["filters"]
    assert all("loopback" not in f["name"] for f in filters)
    iface = next(f for f in filters if "interface-v4" in f["name"])
    assert iface["conditions"][1]["value"]["luid"] == 42
    assert iface["conditions"][1]["value"]["resolve_at_apply"] == "preflight-resolved"
    assert len(filters) == 6  # per family: interface permit + catch-all block + rescue block


def test_persistent_transaction_structure_and_verification(windows_policy) -> None:
    plan = build_persistent_install_plan(windows_policy)
    tx = plan["transaction"]
    assert tx["atomic"] is True and tx["persistent"] is True
    assert tx["begin"] == "FwpmTransactionBegin0(engineHandle, 0)"
    assert tx["commit"] == "FwpmTransactionCommit0(engineHandle)"
    assert any("FwpmTransactionAbort0" in step for step in tx["on_failure"])
    assert any("previous persistent rules remain active" in step for step in tx["on_failure"])
    assert tx["on_success"][0] == "verify_persisted_by_query_back"
    seq = tx["api_sequence"]

    def pos(prefix: str) -> int:
        return next(i for i, s in enumerate(seq) if s.startswith(prefix))
    assert pos("FwpmEngineOpen0") == 0
    assert "flags=0 non-dynamic" in seq[0]
    assert pos("FwpmTransactionBegin0") < pos("FwpmProviderAdd0") < pos("FwpmSublayerAdd0") < pos("FwpmGetAppIdFromFileName0")
    assert pos("FwpmSublayerAdd0") < pos("FwpmFilterAdd0") < pos("FwpmTransactionCommit0") < pos("FwpmProviderGetByKey0")
    assert pos("FwpmTransactionCommit0") < pos("FwpmSublayerGetByKey0") < pos("FwpmFilterEnum0") < pos("FwpmEngineClose0")
    assert sum(1 for s in seq if s.startswith("FwpmFilterAdd0")) == len(plan["objects"]["filters"])
    verify = plan["verify_persisted"]
    assert verify["required"] is True
    assert any("FwpmProviderGetByKey0" in q for q in verify["queries"])
    assert any("FwpmSublayerGetByKey0" in q for q in verify["queries"])
    assert any("FwpmFilterEnum0" in q for q in verify["queries"])
    assert any(PROVIDER_KEY in a for a in verify["assertions"])
    assert any(SUBLAYER_KEY in a for a in verify["assertions"])
    assert any("no recovery filters" in a for a in verify["assertions"])


def test_persistence_checklist_covers_process_exit_crash_reboot_and_existing_connections(windows_policy) -> None:
    plan = build_persistent_install_plan(windows_policy)
    checklist = "\n".join(plan["verification_checklist"]).lower()
    for keyword in ("exits", "installer process", "supervisor", "reboot", "rescue endpoint", "blocked", "setTcpEntry".lower()):
        assert keyword.lower() in checklist, keyword
    assert "BLOCKED" in "\n".join(plan["verification_checklist"])
    assert "not terminated" in plan["existing_connections"].lower()
    assert plan["verify_persisted"]["required"] is True
    # plan/dry-run step never claims to have changed WFP state
    full = build_plan(windows_policy, now=NOW)
    assert full["system_changed"] is False and full["applied"] is False and full["dry_run"] is True
    assert full["wfp"]["kind"] == "windows-wfp-persistent-install"


def test_removal_plan_only_targets_own_provider(windows_policy) -> None:
    plan = build_removal_plan()
    assert plan["kind"] == "windows-wfp-remove" and plan["touches_only_own_provider"] is True
    tx = plan["transaction"]
    assert tx["begin"] == "FwpmTransactionBegin0(engineHandle, 0)" and tx["commit"] == "FwpmTransactionCommit0(engineHandle)"
    seq = "\n".join(tx["api_sequence"])
    assert "FwpmFilterEnum0" in seq and "FwpmFilterDeleteById0" in seq
    assert seq.index("FwpmFilterEnum0") < seq.index("FwpmFilterDeleteById0") < seq.index("FwpmSublayerDeleteByKey0") < seq.index("FwpmProviderDeleteByKey0")
    assert any("providerKey=OwnMesh Guard" in s for s in tx["api_sequence"])
    assert "FwpmTransactionAbort0" in "\n".join(tx["on_failure"])
    assert any("not the OwnMesh Guard provider key" in item for item in plan["never_deletes"])
    assert plan["targets"]["provider_key"] == PROVIDER_KEY and plan["targets"]["sublayer_key"] == SUBLAYER_KEY
    cleanup = build_cleanup_plan(windows_policy, platform="windows", now=NOW)
    assert cleanup["kind"] == "cleanup" and cleanup["wfp"]["kind"] == "windows-wfp-remove"
    assert cleanup["system_changed"] is False


def test_recovery_dynamic_plan_structure(windows_policy, grant_factory) -> None:
    grant = grant_factory(windows_policy)
    verified = verify_grant(grant, windows_policy, now=NOW)
    window = make_recovery_window(verified)
    plan = build_recovery_dynamic_plan(windows_policy, window, now=NOW)
    assert plan["kind"] == "windows-wfp-recovery-dynamic"
    session = plan["dynamic_session"]
    assert session["dynamic"] is True and session["session_flags"] == "FWPM_SESSION_FLAG_DYNAMIC"
    assert session["persistent_objects_created"] is False
    assert any("FwpmEngineClose0" in item for item in session["auto_removed_on"])
    assert any("process exit" in item for item in session["auto_removed_on"])
    assert session["provider_key"] == PROVIDER_KEY and session["sublayer_key"] == SUBLAYER_KEY
    filters = plan["filters"]
    assert len(filters) == 2
    protos = set()
    for filt in filters:
        assert filt["persistent"] is False and filt["session"] == "dynamic"
        assert filt["action"] == "FWP_ACTION_PERMIT"
        assert filt["weight"] == RECOVERY_PERMIT_WEIGHT > RESCUE_BLOCK_WEIGHT > PERMIT_WEIGHT > BLOCK_WEIGHT
        assert filt["layer"] == LAYER_AUTH_CONNECT_V4
        values = {c["field"]: c["value"] for c in filt["conditions"] if c["field"] not in ("FWPM_CONDITION_ALE_APP_ID",)}
        assert values["FWPM_CONDITION_IP_REMOTE_ADDRESS"] == "100.64.0.10"
        assert values["FWPM_CONDITION_IP_REMOTE_PORT"] == 443
        protos.add(values["FWPM_CONDITION_IP_PROTOCOL"])
    assert protos == {6, 17}
    assert all(f["persistent"] is False for f in filters) and plan["dynamic_session"]["persistent_objects_created"] is False
    teardown = plan["teardown_plan"]
    assert teardown["order"][0].startswith("FwpmEngineClose0")
    tracking = teardown["tcp_connection_tracking"]
    assert tracking["poll_interval_s"] > 0
    assert tracking["match"]["remote_address"] == "100.64.0.10" and tracking["match"]["remote_port"] == 443
    assert tracking["match"]["owner_executable"] == WINDOWS_SUBJECT
    assert tracking["ipv4_teardown"]["api"] == "SetTcpEntry"
    assert tracking["ipv4_teardown"]["state"] == "MIB_TCP_STATE_DELETE_TCB (12)"
    assert tracking["ipv6_teardown"]["verification_required"] is True
    udp = teardown["udp_residual"]
    assert udp["instant_teardown_claimed"] is False and udp["reported"] is True
    assert "bounded" in udp["residual_bound"].lower()
    assert plan["window"]["nonce"] == grant["nonce"]
    assert plan["window"]["expires_at"] == "2026-06-01T00:02:00Z"


def test_recovery_dynamic_plan_rejects_wrong_policy_or_expired_window(windows_policy, policy_factory, grant_factory) -> None:
    grant = grant_factory(windows_policy)
    window = make_recovery_window(verify_grant(grant, windows_policy, now=NOW))
    other = policy_factory("windows", device="workstation-2")
    with pytest.raises(GuardError) as exc:
        build_recovery_dynamic_plan(other, window, now=NOW)
    assert exc.value.code == RULESET_INVALID
    with pytest.raises(GuardError) as exc2:
        build_recovery_dynamic_plan(windows_policy, window, now=window.expires_at)
    assert exc2.value.code == RULESET_INVALID


def test_windows_policy_with_two_subjects_expands_filters(policy_factory) -> None:
    second = r"C:\Program Files\OwnMesh\helper.exe"
    policy = policy_factory("windows", subjects=[WINDOWS_SUBJECT, second])
    plan = build_persistent_install_plan(policy)
    filters = plan["objects"]["filters"]
    assert len(filters) == 16  # 2 subjects x 2 families x 4
    paths = {f["conditions"][0]["executable_path"] for f in filters}
    assert paths == {WINDOWS_SUBJECT, second}
    # Purely relative/nonexistent subject paths are rejected before planning by config validation.
    from conftest import base_policy_dict

    from ownmesh_guards.config import validate_policy_dict

    data = base_policy_dict("windows", policy.recovery_key.hex())
    data["subjects"] = [WINDOWS_SUBJECT, "relative.exe"]
    with pytest.raises(GuardError):
        validate_policy_dict(data)
