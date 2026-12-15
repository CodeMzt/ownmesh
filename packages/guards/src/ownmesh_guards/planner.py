"""Platform-neutral guard plan builders (baseline install, cleanup, status, outputs)."""

from __future__ import annotations

import json
import os
import secrets
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from . import PLAN_SCHEMA
from .errors import PLATFORM_MISMATCH, RULESET_INVALID, GuardError
from .models import GuardPolicy
from .nftables import render_baseline_ruleset, render_cleanup_ruleset
from .timeutil import format_utc, now_utc
from .windows_wfp import build_persistent_install_plan, build_removal_plan, windows_plan_summary

KERNEL_EVIDENCE_NOTE = (
    "Generated and structurally checked by unit tests only; real nftables/kernel/WFP execution "
    "is not performed by plan/dry-run and requires the privileged self-hosted M5 runners"
)


def _check_platform(policy: GuardPolicy, platform: str | None) -> str:
    if platform is None:
        return policy.platform
    if platform not in ("linux", "windows"):
        raise GuardError(PLATFORM_MISMATCH, "--platform must be 'linux' or 'windows'")
    if platform != policy.platform:
        raise GuardError(
            PLATFORM_MISMATCH,
            f"--platform {platform} does not match policy platform {policy.platform}",
            hint="a guard policy is only valid for the platform recorded inside its signed-fingerprint JSON",
        )
    return platform


def _baseline_summary(policy: GuardPolicy) -> dict[str, Any]:
    return {
        "mode": policy.mode,
        "platform": policy.platform,
        "subjects": list(policy.subjects),
        "subjects_scope": (
            "whole UID (browser and background tasks) for configured UIDs; other UIDs return before any guard verdict"
            if policy.platform == "linux"
            else "configured executable paths (ALE_APP_ID); other executables are unaffected"
        ),
        "allowed_by_default": {
            "loopback": bool(policy.allow_loopback),
            "loopback_interfaces": ["lo"] if policy.platform == "linux" and policy.allow_loopback else [],
            "interfaces": list(policy.interfaces),
            "reply_direction_only": True,
            "reply_rule": (
                "ct direction reply (accepts inbound replies of tracked connections only; never accepts established outbound flows)"
                if policy.platform == "linux"
                else "outbound connect authorization only; replies to inbound connections are not new outbound connects"
            ),
        },
        "rescue_endpoint": {
            "subject": policy.rescue.subject,
            "ip": policy.rescue.ip,
            "port": policy.rescue.port,
            "endpoint": policy.rescue.display,
            "allowed": False,
            "status": "BLOCKED",
            "reason": "rescue endpoint is never allowed by default; only a valid signed single-use grant (<=300s) may temporarily allow it",
        },
        "other_subjects": (
            "other UIDs are unaffected: guard rules return immediately for UIDs not in subjects"
            if policy.platform == "linux"
            else "other executables are unaffected: WFP filters are scoped by FWPM_CONDITION_ALE_APP_ID"
        ),
    }


def build_plan(
    policy: GuardPolicy,
    *,
    platform: str | None = None,
    now: datetime | None = None,
    dry_run: bool = True,
) -> dict[str, Any]:
    """Build the baseline persistent install plan for *policy* (never mutates the host)."""

    platform = _check_platform(policy, platform)
    now = (now or now_utc()).astimezone(UTC)
    plan: dict[str, Any] = {
        "schema": PLAN_SCHEMA,
        "kind": "install",
        "platform": platform,
        "device": policy.device,
        "generated_at": format_utc(now),
        "policy_sha256": policy.fingerprint,
        "key_id": policy.key_id,
        "mode": policy.mode,
        "dry_run": bool(dry_run),
        "applied": False,
        "system_changed": False,
        "default_policy": _baseline_summary(policy),
        "kernel_verification_note": KERNEL_EVIDENCE_NOTE,
    }
    if platform == "linux":
        ruleset = render_baseline_ruleset(policy)
        plan["ruleset"] = ruleset
        plan["nft"] = {
            "table": "inet ownmesh_guard",
            "table_ref": "inet ownmesh_guard",
            "owned_chain": "output",
            "ruleset": ruleset,
            "atomic_update": "one nft -f - batch: declare+delete only inet ownmesh_guard, then the table block",
            "commands": {
                "check": ["nft", "--check", "--file", "-"],
                "apply": ["nft", "-f", "-"],
                "status": ["nft", "list", "table", "inet", "ownmesh_guard"],
            },
            "persistence": "runtime table is not persistent across reboots unless the provided systemd unit is enabled by the operator",
            "never": ["flush ruleset", "flush table", "ct state established,related accept", "accept rescue endpoint by default"],
            "interface_rules": [f'oifname "{iface}" accept' for iface in policy.interfaces],
            "reply_rule": "ct direction reply accept",
            "drop_rule": "counter drop",
        }
        plan["wfp"] = None
        plan["post_install_checks"] = [
            "nft list table inet ownmesh_guard shows the output chain with ct direction reply and default drop",
            "from a configured UID, direct outbound connect to a public IP is blocked while loopback and configured interfaces work",
            "from an unconfigured UID, outbound connectivity is unaffected",
            "rescue endpoint connect is blocked without an active signed grant",
            "nftables namespace/kernel tests must run on the privileged self-hosted Linux runner (BLOCKED here)",
        ]
    else:
        wfp = build_persistent_install_plan(policy)
        plan["ruleset"] = None
        plan["nft"] = None
        plan["wfp"] = wfp
        plan["post_install_checks"] = list(wfp["verification_checklist"])

    plan["summary"] = baseline_summary_lines(plan)
    return plan


def baseline_summary_lines(plan: dict[str, Any]) -> list[str]:
    default = plan["default_policy"]
    allowed = default["allowed_by_default"]
    rescue = default["rescue_endpoint"]
    lines = [
        f"Guard plan ({plan['platform']}): {plan['kind']} | device {plan['device']} | policy_sha256 {plan['policy_sha256']}",
        f"  mode: {plan['mode']} (opt-in; nothing is installed or enabled by default)",
        f"  subjects: {default['subjects']}",
        f"  allowed by default: loopback={allowed['loopback']} interfaces={allowed['interfaces']} reply_direction_only={allowed['reply_direction_only']}",
        f"  rescue endpoint {rescue['endpoint']} (subject {rescue['subject']}): BLOCKED by default; only a signed single-use grant (<=300s) can temporarily allow it",
        f"  other UIDs/apps: {default['other_subjects']}",
    ]
    if plan["platform"] == "linux":
        lines.append("  nftables table: inet ownmesh_guard (only this table is replaced atomically; no global flush)")
        lines.append("  reply rule: ct direction reply (no broad established/related accept)")
        lines.append("  runtime ruleset is not persistent across reboot unless the systemd unit is enabled by the operator")
    else:
        lines.extend("  " + line for line in windows_plan_summary(plan["wfp"]))
    lines.append("  dry-run: no system change; pass --apply with administrator/root privileges on the target platform to install")
    return lines


def build_cleanup_plan(
    policy: GuardPolicy | None = None,
    *,
    platform: str | None = None,
    now: datetime | None = None,
    dry_run: bool = True,
) -> dict[str, Any]:
    """Build the removal plan: delete only OwnMesh guard objects/rules."""

    if policy is not None:
        platform = _check_platform(policy, platform)
    elif platform not in ("linux", "windows"):
        raise GuardError(PLATFORM_MISMATCH, "cleanup requires a policy or --platform linux|windows")
    now = (now or now_utc()).astimezone(UTC)
    plan: dict[str, Any] = {
        "schema": PLAN_SCHEMA,
        "kind": "cleanup",
        "platform": platform,
        "generated_at": format_utc(now),
        "dry_run": bool(dry_run),
        "applied": False,
        "system_changed": False,
        "state_cleanup": {
            "clear_active_recovery_marker": True,
            "consumed_nonces_retained": True,
            "note": (
                "cleanup --apply requires the exclusive state-directory operation lock; "
                "a concurrent recover/apply/cleanup or active recovery supervisor holding it causes "
                "cleanup to be refused without changing rules or the active marker; when acquired, "
                "it deletes the guard table and clears the active marker (consumed nonces are retained); "
                "a running supervisor does not observe or reinstall rules on a later tick"
            ),
        },
        "never_touches": [
            "other nftables tables/chains/rules or a global flush (Linux)",
            "WFP providers, sublayers or filters not owned by the OwnMesh Guard provider key (Windows)",
            "routes, DNS settings, or application data",
        ],
    }
    if policy is not None:
        plan["device"] = policy.device
        plan["policy_sha256"] = policy.fingerprint
        plan["key_id"] = policy.key_id
    if platform == "linux":
        ruleset = render_cleanup_ruleset()
        plan["ruleset"] = ruleset
        plan["nft"] = {
            "table": "inet ownmesh_guard",
            "ruleset": ruleset,
            "commands": {"check": ["nft", "--check", "--file", "-"], "apply": ["nft", "-f", "-"]},
            "atomic_update": "declare+delete only inet ownmesh_guard in one batch (no-op if absent)",
        }
        plan["wfp"] = None
        plan["summary"] = [
            "Cleanup plan (linux): delete only table inet ownmesh_guard",
            "  no global flush; other tables/chains and other UIDs are untouched",
            "  requires the exclusive state-directory operation lock; concurrent guard mutations are refused without changes",
            "  clears the active recovery marker; consumed nonces are retained",
            "  dry-run: no system change; pass --apply as root to remove",
        ]
    else:
        wfp = build_removal_plan()
        plan["ruleset"] = None
        plan["nft"] = None
        plan["wfp"] = wfp
        plan["summary"] = [
            "Cleanup plan (windows): delete only OwnMesh Guard provider/sublayer/filters",
            "  enumerates filters by OwnMesh provider key inside one WFP transaction; other providers untouched",
            "  closes any dynamic recovery session (objects auto-removed on handle close)",
            "  dry-run: no system change; pass --apply as administrator to remove",
        ]
    return plan


def probe_linux_interfaces(interfaces: tuple[str, ...] | list[str], *, sysfs_root: str | Path = "/sys/class/net") -> dict[str, Any]:
    root = Path(sysfs_root)
    items: list[dict[str, Any]] = []
    missing: list[str] = []
    for iface in interfaces:
        exists = (root / iface).exists()
        items.append({"interface": iface, "exists": exists})
        if not exists:
            missing.append(iface)
    return {"method": f"sysfs:{root}", "items": items, "missing": missing, "probe": "performed"}


def probe_interfaces(
    policy: GuardPolicy, *, platform: str | None = None, sysfs_root: str | Path = "/sys/class/net"
) -> dict[str, Any]:
    target = _check_platform(policy, platform)
    if target == "linux":
        return probe_linux_interfaces(policy.interfaces, sysfs_root=sysfs_root)
    return {
        "method": "adapter GUID lookup on a Windows host (not available offline / not implemented unverified)",
        "items": [{"interface": guid, "exists": None} for guid in policy.interfaces],
        "missing": [],
        "probe": "unavailable_unverified",
    }


def build_status(
    policy: GuardPolicy,
    *,
    store_snapshot: dict[str, Any],
    interfaces: dict[str, Any],
    installed: dict[str, Any],
    platform: str | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    target = _check_platform(policy, platform)
    now = (now or now_utc()).astimezone(UTC)
    missing = list(interfaces.get("missing", []))
    return {
        "schema": PLAN_SCHEMA,
        "kind": "status",
        "platform": target,
        "device": policy.device,
        "generated_at": format_utc(now),
        "policy_sha256": policy.fingerprint,
        "key_id": policy.key_id,
        "mode": policy.mode,
        "default_policy": _baseline_summary(policy),
        "interfaces": interfaces,
        "interface_missing": missing,
        "ok": not missing,
        "installed_rules": installed,
        "recovery_window": store_snapshot.get("active_recovery"),
        "consumed_nonces": store_snapshot.get("consumed_count", 0),
        "state_file": store_snapshot.get("state_file"),
        "rescue_endpoint": {
            "subject": policy.rescue.subject,
            "ip": policy.rescue.ip,
            "port": policy.rescue.port,
            "allowed": bool(
                store_snapshot.get("active_recovery")
                and not store_snapshot["active_recovery"].get("expired")
                and store_snapshot["active_recovery"].get("policy_sha256") == policy.fingerprint
            ),
            "reason": "active signed grant window" if store_snapshot.get("active_recovery") and not store_snapshot["active_recovery"].get("expired") else "blocked by default; no active signed grant",
        },
        "summary": status_summary_lines(policy, interfaces, installed, store_snapshot, missing),
    }


def status_summary_lines(
    policy: GuardPolicy,
    interfaces: dict[str, Any],
    installed: dict[str, Any],
    store_snapshot: dict[str, Any],
    missing: list[str],
) -> list[str]:
    lines = [
        f"Guard status ({policy.platform}): device {policy.device} | policy_sha256 {policy.fingerprint}",
        f"  subjects: {list(policy.subjects)}; interfaces: {list(policy.interfaces)}; loopback allowed: {policy.allow_loopback}",
        f"  interface probe: {interfaces.get('probe')} ({interfaces.get('method')})" + (f"; MISSING: {missing}" if missing else ""),
        f"  installed rules: {installed.get('status')} ({installed.get('detail', '')})",
    ]
    active = store_snapshot.get("active_recovery")
    if active:
        lines.append(
            f"  recovery window: ACTIVE until {active.get('expires_at')} for {active.get('subject')} -> {active.get('endpoint')} "
            f"(expired={active.get('expired')})"
        )
    else:
        lines.append("  recovery window: none active; rescue endpoint BLOCKED")
    lines.append(f"  consumed nonces recorded: {store_snapshot.get('consumed_count', 0)}")
    return lines


def write_plan_file(plan: dict[str, Any], path: str | Path) -> Path:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    data = (json.dumps(plan, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")
    tmp = target.with_name(f".{target.name}.tmp-{os.getpid()}-{secrets.token_hex(4)}")
    tmp.write_bytes(data)
    os.replace(tmp, target)
    return target


def write_rules_file(plan: dict[str, Any], path: str | Path) -> Path:
    ruleset = plan.get("ruleset")
    if not ruleset and isinstance(plan.get("nft"), dict):
        ruleset = plan["nft"].get("ruleset")
    if not ruleset:
        raise GuardError(RULESET_INVALID, "this plan has no nftables ruleset to write")
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(f".{target.name}.tmp-{os.getpid()}-{secrets.token_hex(4)}")
    tmp.write_text(ruleset, encoding="utf-8")
    os.replace(tmp, target)
    return target
