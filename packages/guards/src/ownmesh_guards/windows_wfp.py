"""Windows Filtering Platform (WFP) plan generation (15-guards.md 3.1, G1-20).

This module produces declarative, JSON-serializable plans. It does not call the WFP API
itself; native persistent installation/removal and the dynamic recovery session require
a Windows administrator backend that is intentionally not shipped unverified. Every
functional WFP step is recorded as an explicit API call, condition and invariant so the
Windows self-hosted kernel job can implement/verify the backend against this plan.

Key design decisions (mirrored by unit tests):

* Persistent baseline: provider + sublayer with ``*_PERSISTENT`` flags and ALE_AUTH_CONNECT
  V4/V6 filters added inside ``FwpmTransactionBegin0`` / ``FwpmTransactionCommit0`` in a
  non-dynamic engine session. Objects are not members of a dynamic session, so they
  survive installer exit, guard service stop/crash and reboot. Permits (loopback,
  configured adapter LUIDs) carry higher sublayer weight than the per-app block catch-all.
* The rescue endpoint never gets a baseline permit; the per-app block covers it.
* Recovery: a dynamic engine session (``FWPM_SESSION_FLAG_DYNAMIC``) holds only temporary
  permit filters for granted subject -> rescue IP:port; closing the handle/process exit
  or expiry removes them automatically. The expiry supervisor polls TCP connections for
  the granted subject/endpoint by 5-tuple and tears IPv4 connections down with
  ``SetTcpEntry`` (``MIB_TCP_STATE_DELETE_TCB``); IPv6 has no verified public per-TCB
  teardown equivalent, so the plan records a fail-closed packet-layer block fallback and
  marks kernel verification as required. UDP residual state is bounded by OS timeouts and
  reported, never claimed as instantly torn down.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from .errors import RULESET_INVALID, GuardError
from .models import GuardPolicy, RecoveryWindow
from .timeutil import format_utc

PROVIDER_NAME = "OwnMesh Guard"
PROVIDER_DESCRIPTION = "OwnMesh optional egress guard provider (docs/design/15-guards.md)"
SUBLayer_NAME = "OwnMesh Guard Sublayer"
SUBLayer_DESCRIPTION = "OwnMesh optional egress guard sublayer; permits outrank block by weight"

_NS = uuid.uuid5(uuid.NAMESPACE_URL, "https://ownmesh.dev/guards/wfp/v1")
PROVIDER_KEY = str(uuid.uuid5(_NS, "provider/ownmesh-guard"))
SUBLAYER_KEY = str(uuid.uuid5(_NS, "sublayer/ownmesh-guard"))

PERMIT_WEIGHT = 0x2000
BLOCK_WEIGHT = 0x1000
RESCUE_BLOCK_WEIGHT = 0x2800
RECOVERY_PERMIT_WEIGHT = 0x5000

LAYER_AUTH_CONNECT_V4 = "FWPM_LAYER_ALE_AUTH_CONNECT_V4"
LAYER_AUTH_CONNECT_V6 = "FWPM_LAYER_ALE_AUTH_CONNECT_V6"

TCP_IP_PROTOCOL = 6
UDP_IP_PROTOCOL = 17

LOOPBACK_V4 = {"address": "127.0.0.0", "prefix_length": 8, "kind": "v4_addr_and_mask"}
LOOPBACK_V6 = {"address": "::1", "prefix_length": 128, "kind": "v6_addr_and_mask"}

WINDOWS_PERSISTENCE_CHECKLIST = [
    "After `apply --apply` exits, run scripts/verify_wfp_persistence.ps1 (or `netsh wfp show state`) and confirm the OwnMesh Guard provider, sublayer and every filter key are still present: objects must outlive the installer process.",
    "Stop/kill any guard supervisor process and re-run the verification: persistent filters must remain because they are not members of a dynamic session.",
    "Reboot Windows, do NOT start the installer, and re-run the verification script: persistent provider/sublayer/filters must still be present across reboot.",
    "With the tunnel/proxy down, run the fixture executable: direct outbound connect to a non-allowed destination is blocked; loopback and connects through a configured adapter GUID succeed; the rescue endpoint is denied without a signed grant.",
    "Open a TCP connection during an active recovery window, keep it open past expires_at, and confirm it is closed by the supervisor (SetTcpEntry IPv4; IPv6 fallback verified separately); new flows are blocked afterwards.",
    "Recreate a network adapter and confirm plan/status report the configured adapter GUID as missing; install refuses and existing rules remain until removed.",
    "Existing connections established before baseline install are NOT terminated: reconnect protected applications after install.",
    "Record results as M5 Windows WFP kernel evidence; until this runs on a self-hosted Windows runner the evidence status is BLOCKED and this checklist alone is not a pass.",
]

WINDOWS_EXISTING_CONNECTIONS_NOTE = (
    "Connections established before the persistent guard is installed are not terminated by ALE_AUTH_CONNECT "
    "filters; the operator reconnects protected applications after install. Recovery expiry tears down TCP "
    "connections established during the recovery window via SetTcpEntry/5-tuple teardown."
)


def provider_key() -> str:
    return PROVIDER_KEY


def sublayer_key() -> str:
    return SUBLAYER_KEY


def _filter_key(policy_fingerprint: str, name: str) -> str:
    return str(uuid.uuid5(_NS, f"filter/{policy_fingerprint}/{name}"))


def _app_id_condition(subject: str) -> dict[str, Any]:
    return {
        "field": "FWPM_CONDITION_ALE_APP_ID",
        "match_type": "FWP_MATCH_EQUAL",
        "value_kind": "FWP_BYTE_BLOB (app-id from FwpmGetAppIdFromFileName0)",
        "executable_path": subject,
        "resolved_at_apply": "FwpmGetAppIdFromFileName0",
    }


def _base_filter(
    policy: GuardPolicy,
    *,
    name: str,
    layer: str,
    action: str,
    weight: int,
    conditions: list[dict[str, Any]],
    persistent: bool,
    session: str,
) -> dict[str, Any]:
    return {
        "name": name,
        "filter_key": _filter_key(policy.fingerprint, name),
        "provider_key": PROVIDER_KEY,
        "sublayer_key": SUBLAYER_KEY,
        "layer": layer,
        "action": action,
        "weight": weight,
        "persistent": persistent,
        "flags": [],
        "session": session,
        "conditions": conditions,
    }


def _subject_index(policy: GuardPolicy, subject: int | str) -> int:
    return list(policy.subjects).index(subject)


def _family_specs(policy: GuardPolicy) -> list[tuple[str, str]]:
    return [("v4", LAYER_AUTH_CONNECT_V4), ("v6", LAYER_AUTH_CONNECT_V6)]


def build_persistent_install_plan(
    policy: GuardPolicy, *, interface_luids: dict[str, int] | None = None
) -> dict[str, Any]:
    """Build the transactional persistent WFP install plan for *policy*."""

    if policy.platform != "windows":
        raise GuardError(RULESET_INVALID, "windows WFP plan requested for a non-windows guard policy")
    interface_luids = interface_luids or {}
    filters: list[dict[str, Any]] = []
    permits_over_block = True

    for idx, subject in enumerate(policy.subjects):
        for fam, layer in _family_specs(policy):
            if policy.allow_loopback:
                loopback = dict(LOOPBACK_V4 if fam == "v4" else LOOPBACK_V6)
                filters.append(
                    _base_filter(
                        policy,
                        name=f"ownmesh-guard-permit-loopback-{fam}-{idx}",
                        layer=layer,
                        action="FWP_ACTION_PERMIT",
                        weight=PERMIT_WEIGHT,
                        conditions=[
                            _app_id_condition(str(subject)),
                            {
                                "field": "FWPM_CONDITION_IP_REMOTE_ADDRESS",
                                "match_type": "FWP_MATCH_EQUAL",
                                "value_kind": loopback["kind"],
                                "value": {"address": loopback["address"], "prefix_length": loopback["prefix_length"]},
                            },
                        ],
                        persistent=True,
                        session="persistent",
                    )
                )
            for iface_idx, adapter_guid in enumerate(policy.interfaces):
                value: dict[str, Any] = {
                    "adapter_guid": adapter_guid,
                    "resolve_at_apply": "ConvertInterfaceGuidToLuid",
                }
                if adapter_guid in interface_luids:
                    value["luid"] = int(interface_luids[adapter_guid])
                    value["resolve_at_apply"] = "preflight-resolved"
                filters.append(
                    _base_filter(
                        policy,
                        name=f"ownmesh-guard-permit-interface-{fam}-{idx}-{iface_idx}",
                        layer=layer,
                        action="FWP_ACTION_PERMIT",
                        weight=PERMIT_WEIGHT,
                        conditions=[
                            _app_id_condition(str(subject)),
                            {
                                "field": "FWPM_CONDITION_IP_LOCAL_INTERFACE",
                                "match_type": "FWP_MATCH_EQUAL",
                                "value_kind": "FWP_UINT64 (interface LUID)",
                                "value": value,
                            },
                        ],
                        persistent=True,
                        session="persistent",
                    )
                )
            block = _base_filter(
                policy,
                name=f"ownmesh-guard-block-outbound-{fam}-{idx}",
                layer=layer,
                action="FWP_ACTION_BLOCK",
                weight=BLOCK_WEIGHT,
                conditions=[_app_id_condition(str(subject))],
                persistent=True,
                session="persistent",
            )
            filters.append(block)
            filters.append(
                _base_filter(
                    policy,
                    name=f"ownmesh-guard-block-rescue-{fam}-{idx}",
                    layer=layer,
                    action="FWP_ACTION_BLOCK",
                    weight=RESCUE_BLOCK_WEIGHT,
                    conditions=[
                        _app_id_condition(str(subject)),
                        {
                            "field": "FWPM_CONDITION_IP_REMOTE_ADDRESS",
                            "match_type": "FWP_MATCH_EQUAL",
                            "value_kind": "FWP_UINT32" if fam == "v4" else "FWP_BYTE_ARRAY16",
                            "value": policy.rescue.ip,
                        },
                        {
                            "field": "FWPM_CONDITION_IP_REMOTE_PORT",
                            "match_type": "FWP_MATCH_EQUAL",
                            "value_kind": "FWP_UINT16",
                            "value": policy.rescue.port,
                        },
                    ],
                    persistent=True,
                    session="persistent",
                )
            )
            if not (PERMIT_WEIGHT > BLOCK_WEIGHT):
                permits_over_block = False

    if not permits_over_block:  # pragma: no cover - constant invariant
        raise GuardError(RULESET_INVALID, "permit filters must outrank the block filter by weight")

    filter_add_calls = [f"FwpmFilterAdd0(engineHandle, &filter[{i}], NULL, &filterId)" for i in range(len(filters))]
    app_id_calls = [f"FwpmGetAppIdFromFileName0({subject!r}, &appIdBlob)" for subject in policy.subjects]
    api_sequence = [
        "FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, &session{flags=0 non-dynamic}, &engineHandle)",
        "FwpmTransactionBegin0(engineHandle, 0)",
        "FwpmProviderAdd0(engineHandle, &provider{FWPM_PROVIDER_FLAG_PERSISTENT}, NULL)",
        "FwpmSublayerAdd0(engineHandle, &sublayer{FWPM_SUBLAYER_FLAG_PERSISTENT}, NULL)",
        *app_id_calls,
        *filter_add_calls,
        "FwpmTransactionCommit0(engineHandle)",
        "FwpmProviderGetByKey0(engineHandle, &providerKey, &provider)",
        "FwpmSublayerGetByKey0(engineHandle, &sublayerKey, &sublayer)",
        "FwpmFilterCreateEnumHandle0(engineHandle, &enumTemplate{providerKey=OwnMesh Guard}, &enumHandle)",
        "FwpmFilterEnum0(engineHandle, enumHandle, ...) -> assert every planned filter_key present",
        "FwpmFilterDestroyEnumHandle0(engineHandle, enumHandle)",
        "FwpmEngineClose0(engineHandle)",
    ]

    return {
        "kind": "windows-wfp-persistent-install",
        "platform": "windows",
        "device": policy.device,
        "policy_sha256": policy.fingerprint,
        "key_id": policy.key_id,
        "persistent": True,
        "dynamic_session": False,
        "engine_session": {
            "call": "FwpmEngineOpen0",
            "flags": "0 (non-dynamic)",
            "dynamic": False,
            "rationale": "filters added in a non-dynamic session are persistent and survive engine close, process exit and reboot",
        },
        "objects": {
            "provider": {
                "key": PROVIDER_KEY,
                "name": PROVIDER_NAME,
                "description": PROVIDER_DESCRIPTION,
                "flags": "FWPM_PROVIDER_FLAG_PERSISTENT",
                "persistent": True,
                "display_data": "OwnMesh Guard",
            },
            "sublayer": {
                "key": SUBLAYER_KEY,
                "name": SUBLayer_NAME,
                "description": SUBLayer_DESCRIPTION,
                "flags": "FWPM_SUBLAYER_FLAG_PERSISTENT",
                "persistent": True,
                "weight": 0,
                "provider_key": PROVIDER_KEY,
            },
            "filters": filters,
        },
        "weights": {
            "permit": PERMIT_WEIGHT,
            "block": BLOCK_WEIGHT,
            "rescue_block": RESCUE_BLOCK_WEIGHT,
            "recovery_permit": RECOVERY_PERMIT_WEIGHT,
            "rule": "higher weight wins inside the OwnMesh Guard sublayer: recovery permit > rescue block > interface/loopback permit > catch-all block",
        },
        "transaction": {
            "atomic": True,
            "persistent": True,
            "engine_session": "non-dynamic (persistent objects)",
            "begin": "FwpmTransactionBegin0(engineHandle, 0)",
            "steps": [
                "FwpmProviderAdd0(engineHandle, &provider, NULL)",
                "FwpmSublayerAdd0(engineHandle, &sublayer, NULL)",
                *app_id_calls,
                *filter_add_calls,
            ],
            "commit": "FwpmTransactionCommit0(engineHandle)",
            "on_failure": [
                "FwpmTransactionAbort0(engineHandle)",
                "FwpmEngineClose0(engineHandle)",
                "return non-zero with the failing step; previous persistent rules remain active",
            ],
            "on_success": [
                "verify_persisted_by_query_back",
                "FwpmEngineClose0(engineHandle)",
                "return zero only after every planned object/filter key has been read back",
            ],
            "api_sequence": api_sequence,
        },
        "verify_persisted": {
            "required": True,
            "queries": [
                "FwpmProviderGetByKey0(engineHandle, &providerKey)",
                "FwpmSublayerGetByKey0(engineHandle, &sublayerKey)",
                "FwpmFilterCreateEnumHandle0(engineHandle, &template{providerKey}, &enumHandle) + FwpmFilterEnum0",
            ],
            "assertions": [
                f"provider key {PROVIDER_KEY} exists with persistent flag",
                f"sublayer key {SUBLAYER_KEY} exists with persistent flag",
                f"all {len(filters)} planned filter keys exist and are enabled",
                "no recovery filters are present in the persistent installation",
            ],
        },
        "default_allow": {
            "loopback": bool(policy.allow_loopback),
            "loopback_ranges": (["127.0.0.0/8"] if policy.allow_loopback else []) + (["::1/128"] if policy.allow_loopback else []),
            "interfaces": list(policy.interfaces),
            "interface_condition": "FWPM_CONDITION_IP_LOCAL_INTERFACE (resolved interface LUID from adapter GUID)",
            "reply_traffic": "ALE_AUTH_CONNECT only authorizes outbound connect initiation; replies to inbound connections are not granted outbound connect permission by these filters",
            "rescue": {
                "subject": policy.rescue.subject,
                "ip": policy.rescue.ip,
                "port": policy.rescue.port,
                "allowed": False,
                "blocked_by": "ownmesh-guard-block-rescue-* filters (weight above permits) plus the ownmesh-guard-block-outbound-* catch-all; no permit filter exists",
                "reason": "the rescue endpoint is never permitted by the baseline policy (even via allowed interfaces); only a signed recovery grant opens a dynamic session whose permits outrank the rescue block",
            },
            "other_subjects": "filters are scoped by FWPM_CONDITION_ALE_APP_ID to configured executable paths; other executables are unaffected",
        },
        "existing_connections": WINDOWS_EXISTING_CONNECTIONS_NOTE,
        "preflight": [
            "process is elevated administrator",
            "each subject path exists, is not a reparse point (FILE_ATTRIBUTE_REPARSE_POINT on file and every parent), has no ADS and is owned by Administrators/SYSTEM/TrustedInstaller",
            "each configured adapter GUID resolves to a local interface LUID; missing adapter => interface_missing and install refuses",
        ],
        "verification_checklist": list(WINDOWS_PERSISTENCE_CHECKLIST),
        "notes": [
            "Plan only in this package: native transactional WFP apply/remove is not implemented unverified; see README verification status (BLOCKED).",
            "Transactional rollback: FwpmTransactionAbort0 on any failing step keeps the previous rules active.",
        ],
    }


def build_removal_plan() -> dict[str, Any]:
    """Build the removal plan that deletes only OwnMesh Guard WFP objects."""

    api_sequence = [
        "FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, &session{flags=0 non-dynamic}, &engineHandle)",
        "FwpmTransactionBegin0(engineHandle, 0)",
        "FwpmFilterCreateEnumHandle0(engineHandle, &template{providerKey=OwnMesh Guard}, &enumHandle)",
        "FwpmFilterEnum0(engineHandle, enumHandle, ...) -> for each filter: FwpmFilterDeleteById0(engineHandle, filterId)",
        "FwpmFilterDestroyEnumHandle0(engineHandle, enumHandle)",
        "FwpmSublayerDeleteByKey0(engineHandle, &sublayerKey)",
        "FwpmProviderDeleteByKey0(engineHandle, &providerKey)",
        "FwpmTransactionCommit0(engineHandle)",
        "FwpmEngineClose0(engineHandle)",
    ]
    return {
        "kind": "windows-wfp-remove",
        "platform": "windows",
        "targets": {"provider_key": PROVIDER_KEY, "provider_name": PROVIDER_NAME, "sublayer_key": SUBLAYER_KEY, "sublayer_name": SUBLayer_NAME},
        "transaction": {
            "atomic": True,
            "begin": "FwpmTransactionBegin0(engineHandle, 0)",
            "steps": [
                "enumerate filters where providerKey == OwnMesh Guard provider key and delete each with FwpmFilterDeleteById0",
                "FwpmSublayerDeleteByKey0(engineHandle, &sublayerKey)",
                "FwpmProviderDeleteByKey0(engineHandle, &providerKey)",
            ],
            "commit": "FwpmTransactionCommit0(engineHandle)",
            "on_failure": ["FwpmTransactionAbort0(engineHandle)", "FwpmEngineClose0(engineHandle)"],
            "api_sequence": api_sequence,
        },
        "touches_only_own_provider": True,
        "never_deletes": [
            "filters whose providerKey is not the OwnMesh Guard provider key",
            "other providers or sublayers, Windows Defender Firewall rules, or global WFP state",
        ],
        "dynamic_recovery_state": "closing the active dynamic recovery session handle removes recovery objects automatically; cleanup also closes any supervisor-held handle",
        "notes": ["Plan only: native WFP removal is not implemented unverified (see README verification status)."],
    }


def build_recovery_dynamic_plan(
    policy: GuardPolicy, window: RecoveryWindow, *, now: datetime | None = None
) -> dict[str, Any]:
    """Build the dynamic-session WFP recovery plan, 5-tuple teardown and UDP residual plan."""

    if policy.platform != "windows":
        raise GuardError(RULESET_INVALID, "windows WFP recovery plan requested for a non-windows guard policy")
    if window.policy_sha256 != policy.fingerprint:
        raise GuardError(RULESET_INVALID, "recovery window does not belong to this policy fingerprint")
    if window.subject != policy.rescue.subject or window.ip != policy.rescue.ip or window.port != policy.rescue.port:
        raise GuardError(RULESET_INVALID, "recovery window does not match the configured rescue endpoint")
    now = (now or datetime.now(UTC)).astimezone(UTC)
    if now >= window.expires_at:
        raise GuardError(RULESET_INVALID, "recovery window has already expired")
    if window.family == "ipv4":
        layer = LAYER_AUTH_CONNECT_V4
        family = "v4"
    else:
        layer = LAYER_AUTH_CONNECT_V6
        family = "v6"

    filters: list[dict[str, Any]] = []
    for proto_name, proto_value in (("tcp", TCP_IP_PROTOCOL), ("udp", UDP_IP_PROTOCOL)):
        name = f"ownmesh-guard-recovery-allow-{family}-{proto_name}"
        filters.append(
            _base_filter(
                policy,
                name=name,
                layer=layer,
                action="FWP_ACTION_PERMIT",
                weight=RECOVERY_PERMIT_WEIGHT,
                persistent=False,
                session="dynamic",
                conditions=[
                    _app_id_condition(str(window.subject)),
                    {
                        "field": "FWPM_CONDITION_IP_REMOTE_ADDRESS",
                        "match_type": "FWP_MATCH_EQUAL",
                        "value_kind": "FWP_UINT32" if family == "v4" else "FWP_BYTE_ARRAY16",
                        "value": window.ip,
                    },
                    {
                        "field": "FWPM_CONDITION_IP_REMOTE_PORT",
                        "match_type": "FWP_MATCH_EQUAL",
                        "value_kind": "FWP_UINT16",
                        "value": window.port,
                    },
                    {
                        "field": "FWPM_CONDITION_IP_PROTOCOL",
                        "match_type": "FWP_MATCH_EQUAL",
                        "value_kind": "FWP_UINT8",
                        "value": proto_value,
                        "protocol": proto_name,
                    },
                ],
            )
        )

    return {
        "kind": "windows-wfp-recovery-dynamic",
        "platform": "windows",
        "device": policy.device,
        "policy_sha256": policy.fingerprint,
        "key_id": window.key_id,
        "dynamic_session": {
            "call": "FwpmEngineOpen0",
            "session_flags": "FWPM_SESSION_FLAG_DYNAMIC",
            "dynamic": True,
            "provider_key": PROVIDER_KEY,
            "sublayer_key": SUBLAYER_KEY,
            "handle_held_by": "expiry supervisor for the whole grant window",
            "persistent_objects_created": False,
            "auto_removed_on": [
                "FwpmEngineClose0(engineHandle) at expires_at",
                "supervisor process exit or crash (OS closes the handle and removes dynamic objects)",
                "explicit close on policy fingerprint change or teardown failure",
            ],
        },
        "preflight": [
            "expiry supervisor must hold the only handle to the dynamic session",
            "persistent baseline provider/sublayer/block filters must already be installed (verify_persisted_by_query_back); otherwise recovery is refused",
            "grant already verified, nonce consumed atomically and matched to the installed policy fingerprint",
        ],
        "filters": filters,
        "window": {
            "nonce": window.nonce,
            "subject": window.subject,
            "ip": window.ip,
            "port": window.port,
            "endpoint": window.endpoint,
            "issued_at": format_utc(window.issued_at),
            "expires_at": format_utc(window.expires_at),
            "grant_sha256": window.grant_sha256,
            "policy_sha256": window.policy_sha256,
            "correlation_mark": window.mark_hex,
        },
        "existing_connections_before_install": "not terminated by baseline install; baseline permit removal at expiry blocks new flows only",
        "teardown_plan": {
            "trigger": "expires_at, policy fingerprint change, or supervisor failure",
            "order": [
                "FwpmEngineClose0(dynamicEngineHandle): removes the temporary recovery permit filters immediately (new flows blocked by persistent baseline)",
                "final sweep: enumerate tracked TCP connections for the granted subject and granted remote endpoint (one last poll after closing the permit)",
                "for each tracked IPv4 TCP connection: SetTcpEntry(&MIB_TCPROW{state=MIB_TCP_STATE_DELETE_TCB})",
                "for each tracked IPv6 TCP connection: apply fail-closed packet-layer drop filters for the tracked 5-tuples (no verified public SetTcp6Entry equivalent); mark Windows kernel verification required",
                "report UDP residual state; do not claim instant UDP teardown",
            ],
            "tcp_connection_tracking": {
                "poll_interval_s": 0.5,
                "enumeration_api": "GetExtendedTcpTable(AF_INET | AF_INET6, TCP_TABLE_OWNER_PID_ALL)",
                "match": {
                    "owner_executable": str(window.subject),
                    "remote_address": window.ip,
                    "remote_port": window.port,
                    "established_during_window": "track any matching TCP tuple first observed while the window is active (issued_at <= now < expires_at) and keep it in the tracked set until closed or torn down",
                },
                "tuple_fields": ["local_addr", "local_port", "remote_addr", "remote_port", "pid", "protocol"],
                "ipv4_teardown": {
                    "api": "SetTcpEntry",
                    "struct": "MIB_TCPROW",
                    "state": "MIB_TCP_STATE_DELETE_TCB (12)",
                    "fields": ["dwState=12", "dwLocalAddr", "dwLocalPort", "dwRemoteAddr", "dwRemotePort"],
                    "port_encoding": "low 16 bits in network byte order per MIB_TCPROW documentation; confirm on Windows kernel runner",
                },
                "ipv6_teardown": {
                    "api": "no verified public per-TCB IPv6 equivalent (SetTcpEntry is IPv4-only)",
                    "fallback": "dynamic packet-layer drop filters for tracked IPv6 5-tuples in FWPM_LAYER_OUTBOUND_TRANSPORT_V6 / FWPM_LAYER_INBOUND_TRANSPORT_V6 plus permit removal (connection is blackholed, not reset)",
                    "verification_required": True,
                },
            },
            "udp_residual": {
                "instant_teardown_claimed": False,
                "new_flows_after_expiry": "blocked once the dynamic permit session is closed",
                "residual_bound": "WFP has no per-UDP-flow teardown; residual endpoint/state-table state is bounded by OS UDP timeouts and reported in the expiry audit event",
                "reported": True,
            },
        },
        "notes": [
            "Recovery enforcement is dynamic, never persistent; the baseline persistent block remains in force.",
            "Plan only: native dynamic-session WFP apply/teardown is not implemented unverified (see README verification status, BLOCKED).",
        ],
    }


def build_cleanup_plan() -> dict[str, Any]:
    return build_removal_plan()


def windows_plan_summary(plan: dict[str, Any]) -> list[str]:
    """Human-readable summary lines shared by CLI and tests."""

    kind = plan.get("kind")
    lines = [f"Windows WFP plan: {kind}"]
    if kind == "windows-wfp-persistent-install":
        objects = plan["objects"]
        lines.append(f"  provider: {objects['provider']['name']} ({objects['provider']['key']}) persistent")
        lines.append(f"  sublayer: {objects['sublayer']['name']} ({objects['sublayer']['key']}) persistent")
        lines.append(f"  filters: {len(objects['filters'])} persistent (ALE_AUTH_CONNECT_V4/V6, app-id scoped)")
        lines.append("  installed in one WFP transaction: FwpmTransactionBegin0 -> Add provider/sublayer/filters -> FwpmTransactionCommit0")
        rescue = plan["default_allow"]["rescue"]
        lines.append(f"  rescue endpoint {rescue['ip']}:{rescue['port']} (subject {rescue['subject']}): BLOCKED by default")
    elif kind == "windows-wfp-recovery-dynamic":
        lines.append("  session: FWPM_SESSION_FLAG_DYNAMIC (auto-removed on handle close / process exit / expiry)")
        lines.append(f"  temporary allow: {plan['window']['subject']} -> {plan['window']['endpoint']} until {plan['window']['expires_at']}")
        lines.append("  expiry: close dynamic session, tear down tracked TCP 5-tuples via SetTcpEntry (IPv4), report UDP residual")
    elif kind == "windows-wfp-remove":
        lines.append("  removes only the OwnMesh Guard provider/sublayer/filters in one transaction")
    return lines
