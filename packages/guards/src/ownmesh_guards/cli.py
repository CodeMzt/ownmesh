"""``python -m ownmesh_guards`` command line interface.

Safety defaults: every command is a dry-run unless ``--apply`` is passed. ``--apply``
requires administrator/root privileges on the matching platform and only then touches
host firewall state (Linux: ``nft --check`` + ``nft -f -`` with the dedicated table).
Windows native WFP apply/remove/recover are explicitly reported as unverified/blocked in
this package build; plans and JSON output remain available offline.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
from collections.abc import Sequence
from contextlib import nullcontext
from datetime import datetime
from pathlib import Path
from typing import Any

from . import __version__
from .audit import AuditLogger, append_best_effort
from .canonical import key_id
from .config import load_policy, parse_policy_text
from .errors import (
    INTERFACE_MISSING,
    POLICY_FILE_MISSING,
    RECOVERY_TEARDOWN_FAILED,
    SIGN_REQUEST_INVALID,
    USAGE_ERROR,
    WFP_NATIVE_APPLY_UNVERIFIED,
    GuardError,
)
from .grants import (
    ACTIVE_KEY_STATUS,
    create_signed_grant,
    generate_recovery_key,
    load_grant,
    load_private_key,
    public_key_hex,
    write_grant_file,
    write_private_key_pem,
)
from .nftables import apply_ruleset_atomic, subprocess_runner
from .planner import (
    build_cleanup_plan,
    build_plan,
    build_status,
    probe_interfaces,
    write_plan_file,
    write_rules_file,
)
from .privileges import require_admin
from .recovery import build_recovery_plan, prepare_recovery_apply
from .timeutil import format_utc, now_utc, parse_utc_timestamp

_DEFAULT_STATE_ENV = "OWNMESH_GUARDS_STATE_DIR"


# --------------------------------------------------------------------------- helpers
def default_state_dir() -> Path:
    override = os.environ.get(_DEFAULT_STATE_ENV)
    if override:
        return Path(override)
    if sys.platform == "win32":
        program_data = os.environ.get("ProgramData", r"C:\ProgramData")
        return Path(program_data) / "OwnMesh" / "guards"
    return Path("/var/lib/ownmesh/guards")


def default_installed_policy_path() -> Path:
    if sys.platform == "win32":
        program_data = os.environ.get("ProgramData", r"C:\ProgramData")
        return Path(program_data) / "OwnMesh" / "guard-policy.json"
    return Path("/etc/ownmesh/guard-policy.json")


def _state_dir(args: argparse.Namespace) -> Path:
    return Path(args.state_dir) if getattr(args, "state_dir", None) else default_state_dir()


def _audit_path(args: argparse.Namespace) -> Path:
    return Path(args.audit_log) if getattr(args, "audit_log", None) else _state_dir(args) / "audit.jsonl"


def _state_file(args: argparse.Namespace) -> Path:
    return _state_dir(args) / "recovery-state.json"


def _parse_now(args: argparse.Namespace) -> datetime:
    value = getattr(args, "now", None)
    if value:
        return parse_utc_timestamp(value, field="--now")
    return now_utc()


def _print_json(obj: Any) -> None:
    print(json.dumps(obj, ensure_ascii=False, indent=2, sort_keys=True))


def _print_lines(lines: Sequence[str]) -> None:
    for line in lines:
        print(line)


def _best_effort_audit(args: argparse.Namespace, event: str, *, now: datetime | None = None, **fields: Any) -> dict[str, Any]:
    path = _audit_path(args)
    explicit = bool(getattr(args, "audit_log", None) or getattr(args, "state_dir", None))
    if not explicit and not path.parent.exists():
        # Dry-run/plan/sign without an explicit state location must never create system
        # directories; audit is reported as not written instead.
        return {
            "log": str(path),
            "written": False,
            "error": "default guard state directory does not exist; audit not written (pass --state-dir or --audit-log)",
        }
    ok, error = append_best_effort(path, event, now=now, **fields)
    return {"log": str(path), "written": ok, "error": error}


def _strict_audit(args: argparse.Namespace, event: str, *, now: datetime | None = None, **fields: Any) -> AuditLogger:
    logger = AuditLogger(_audit_path(args))
    logger.append(event, now=now, **fields)
    return logger


def _parse_port(value: str) -> int:
    try:
        return int(value, 10)
    except (TypeError, ValueError) as exc:
        raise argparse.ArgumentTypeError("port must be an integer") from exc


def _parse_seconds(value: str) -> int:
    try:
        return int(value, 10)
    except (TypeError, ValueError) as exc:
        raise argparse.ArgumentTypeError("--seconds must be an integer") from exc


def _parse_subject_arg(raw: str, platform: str) -> int | str:
    if platform == "linux":
        if not raw.isdigit():
            raise GuardError(SIGN_REQUEST_INVALID, "--subject must be a numeric UID for a Linux policy")
        return int(raw)
    return raw


def _write_outputs(args: argparse.Namespace, plan: dict[str, Any]) -> dict[str, Any]:
    written: dict[str, Any] = {}
    out = getattr(args, "out", None)
    if out:
        written["plan"] = str(write_plan_file(plan, out))
    rules_out = getattr(args, "rules_out", None)
    if rules_out:
        written["rules"] = str(write_rules_file(plan, rules_out))
    return written


def probe_installed_rules(platform: str, *, nft: str | None = None, runner: Any = None) -> dict[str, Any]:
    """Read-only installed-state probe used by ``status`` (never mutates)."""

    if platform != "linux":
        return {
            "status": "unknown",
            "detail": "native WFP query backend is not implemented unverified; run scripts/verify_wfp_persistence.ps1 on a Windows host",
        }
    binary = nft or shutil.which("nft")
    if not binary:
        return {"status": "unknown", "detail": "nft binary not found on PATH; installed rules were not verified"}
    run = runner or subprocess_runner
    argv = [binary, "-j", "list", "table", "inet", "ownmesh_guard"]
    try:
        result = run(argv, input_text=None, timeout=10.0)
    except FileNotFoundError:
        return {"status": "unknown", "detail": "nft binary could not be executed"}
    except subprocess.TimeoutExpired:
        return {"status": "unknown", "detail": "nft list timed out"}
    if result.returncode == 0:
        present = "ownmesh_guard" in (result.stdout or "")
        return {
            "status": "present" if present else "unknown",
            "detail": "table inet ownmesh_guard exists" if present else "nft succeeded but the guard table was not listed",
        }
    tail = (result.stderr or "").strip()[-300:]
    return {"status": "absent_or_unreadable", "detail": tail or "nft list returned non-zero (table absent or permission denied)"}


def _policy_fingerprint_provider(policy_path: Path):
    def provider() -> str:
        try:
            text = policy_path.read_text(encoding="utf-8")
            return parse_policy_text(text).fingerprint
        except Exception:
            return "policy_unreadable"

    return provider


# --------------------------------------------------------------------------- commands
def cmd_plan(args: argparse.Namespace) -> int:
    policy = load_policy(args.policy)
    now = _parse_now(args)
    plan = build_plan(policy, platform=args.platform, now=now, dry_run=True)
    written = _write_outputs(args, plan)
    plan["outputs_written"] = written
    plan["audit"] = _best_effort_audit(
        args, "plan_generated", now=now, policy_sha256=policy.fingerprint, platform=policy.platform, subject_count=len(policy.subjects), rescue_blocked=True
    )
    if args.json:
        _print_json(plan)
    else:
        _print_lines(plan["summary"])
        for kind, path in written.items():
            print(f"  wrote {kind}: {path}")
        print(f"  audit: {'written' if plan['audit']['written'] else 'not written'} ({plan['audit']['log']})")
    return 0


def cmd_apply(args: argparse.Namespace) -> int:
    if args.apply and args.dry_run:
        raise GuardError(USAGE_ERROR, "--apply and --dry-run are mutually exclusive", exit_code=2)
    policy = load_policy(args.policy)
    now = _parse_now(args)
    dry_run = not args.apply
    plan = build_plan(policy, platform=args.platform, now=now, dry_run=dry_run)
    if dry_run:
        written = _write_outputs(args, plan)
        plan["outputs_written"] = written
        plan["audit"] = _best_effort_audit(
            args, "apply_dry_run", now=now, policy_sha256=policy.fingerprint, platform=policy.platform
        )
        if args.json:
            _print_json(plan)
        else:
            _print_lines(plan["summary"])
            for kind, path in written.items():
                print(f"  wrote {kind}: {path}")
            print(f"  audit: {'written' if plan['audit']['written'] else 'not written'} ({plan['audit']['log']})")
        return 0

    require_admin("apply")
    if policy.platform == "linux":
        interfaces = probe_interfaces(policy, sysfs_root=args.sysfs_root)
        if interfaces["missing"]:
            _best_effort_audit(args, "apply_refused", now=now, error_code=INTERFACE_MISSING, missing=interfaces["missing"], policy_sha256=policy.fingerprint)
            raise GuardError(
                INTERFACE_MISSING,
                f"configured interface(s) missing: {', '.join(interfaces['missing'])}",
                hint="re-check interface names on the host; no firewall change was made",
                details={"missing": interfaces["missing"]},
            )
        from .nonce_store import guard_operation_lock

        ruleset = plan["ruleset"]
        assert isinstance(ruleset, str)
        with guard_operation_lock(_state_file(args)):
            executed = apply_ruleset_atomic(ruleset, runner=None, nft=None)
            plan["applied"] = True
            plan["system_changed"] = True
            plan["executed"] = executed
            plan["interfaces"] = interfaces
            _strict_audit(
                args, "apply_installed", now=now, policy_sha256=policy.fingerprint, platform="linux", table="inet ownmesh_guard"
            )
            plan["audit"] = {"log": str(_audit_path(args)), "written": True, "error": None}
            plan["audit_status"] = "written"
            plan["summary"] = [
                line for line in plan["summary"] if "dry-run: no system change" not in line
            ] + ["  APPLIED: persistent guard installed (table inet ownmesh_guard)"]
            written = _write_outputs(args, plan)
            plan["outputs_written"] = written
    else:
        _best_effort_audit(args, "apply_blocked", now=now, error_code=WFP_NATIVE_APPLY_UNVERIFIED, policy_sha256=policy.fingerprint)
        raise GuardError(
            WFP_NATIVE_APPLY_UNVERIFIED,
            "Windows persistent WFP transactional install is not available in this package build (native backend unverified)",
            hint="no system change was made; use plan/--out and scripts/verify_wfp_persistence.ps1 on the self-hosted Windows runner (BLOCKED M5 evidence)",
        )
    if args.json:
        _print_json(plan)
    else:
        _print_lines(plan["summary"])
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    from .nonce_store import RecoveryStateStore

    policy = load_policy(args.policy)
    now = _parse_now(args)
    store = RecoveryStateStore(_state_file(args))
    snapshot = store.snapshot(now)
    interfaces = probe_interfaces(policy, platform=args.platform, sysfs_root=args.sysfs_root)
    installed = probe_installed_rules(policy.platform)
    status = build_status(
        policy, store_snapshot=snapshot, interfaces=interfaces, installed=installed, platform=args.platform, now=now
    )
    written = _write_outputs(args, status)
    status["outputs_written"] = written
    status["audit"] = _best_effort_audit(
        args, "status_checked", now=now, policy_sha256=policy.fingerprint, platform=policy.platform, interface_missing=status["interface_missing"]
    )
    exit_code = 0
    error: GuardError | None = None
    if status["interface_missing"]:
        error = GuardError(
            INTERFACE_MISSING,
            f"configured interface(s) missing: {', '.join(status['interface_missing'])}",
            hint="the interface may have been renamed or removed; re-check policy interfaces; existing rules are unchanged",
            details={"missing": status["interface_missing"]},
        )
        status["ok"] = False
        status["error"] = error.to_dict()
        exit_code = error.exit_code
    if args.json:
        _print_json(status)
    else:
        _print_lines(status["summary"])
        print(f"  audit: {'written' if status['audit']['written'] else 'not written'} ({status['audit']['log']})")
        if error is not None:
            print(str(error), file=sys.stderr)
            if error.hint:
                print(f"hint: {error.hint}", file=sys.stderr)
    return exit_code


def cmd_cleanup(args: argparse.Namespace) -> int:
    if args.apply and args.dry_run:
        raise GuardError(USAGE_ERROR, "--apply and --dry-run are mutually exclusive", exit_code=2)
    from .nonce_store import RecoveryStateStore, guard_operation_lock

    policy = None
    if args.policy:
        policy = load_policy(args.policy)
    platform = args.platform or (policy.platform if policy is not None else None)
    now = _parse_now(args)
    dry_run = not args.apply
    plan = build_cleanup_plan(policy, platform=platform, now=now, dry_run=dry_run)
    if dry_run:
        written = _write_outputs(args, plan)
        plan["outputs_written"] = written
        plan["audit"] = _best_effort_audit(
            args, "cleanup_dry_run", now=now, platform=plan["platform"], policy_sha256=plan.get("policy_sha256")
        )
        if args.json:
            _print_json(plan)
        else:
            _print_lines(plan["summary"])
            for kind, path in written.items():
                print(f"  wrote {kind}: {path}")
        return 0

    require_admin("cleanup")
    if plan["platform"] == "windows":
        _best_effort_audit(args, "cleanup_blocked", now=now, error_code=WFP_NATIVE_APPLY_UNVERIFIED)
        raise GuardError(
            WFP_NATIVE_APPLY_UNVERIFIED,
            "Windows WFP removal is not available in this package build (native backend unverified)",
            hint="no system change was made; removal plan is available via cleanup --json (BLOCKED M5 evidence)",
        )
    ruleset = plan["ruleset"]
    assert isinstance(ruleset, str)
    with guard_operation_lock(_state_file(args)):
        executed = apply_ruleset_atomic(ruleset, runner=None, nft=None)
        cleared = False
        state_path = _state_file(args)
        if state_path.exists():
            cleared = RecoveryStateStore(state_path).clear_active()
        plan["applied"] = True
        plan["system_changed"] = True
        plan["executed"] = executed
        plan["active_recovery_cleared"] = cleared
        _strict_audit(args, "cleanup_applied", now=now, platform="linux", table="inet ownmesh_guard", active_recovery_cleared=cleared)
        plan["audit"] = {"log": str(_audit_path(args)), "written": True, "error": None}
        written = _write_outputs(args, plan)
        plan["outputs_written"] = written
    if args.json:
        _print_json(plan)
    else:
        _print_lines(plan["summary"])
        print("  APPLIED: removed table inet ownmesh_guard only")
    return 0


def _resolve_recover_policy_path(args: argparse.Namespace) -> Path:
    explicit = args.policy_opt or args.policy
    if explicit:
        return Path(explicit)
    return default_installed_policy_path()


def cmd_recover(args: argparse.Namespace) -> int:
    if args.apply and args.dry_run:
        raise GuardError(USAGE_ERROR, "--apply and --dry-run are mutually exclusive", exit_code=2)
    if args.apply and getattr(args, "now", None) is not None:
        raise GuardError(
            USAGE_ERROR,
            "--now (simulated clock) cannot be used with recover --apply; real wall-clock time governs grant expiry",
            exit_code=2,
        )
    policy_path = _resolve_recover_policy_path(args)
    if not policy_path.exists():
        raise GuardError(
            POLICY_FILE_MISSING,
            f"guard policy file not found: {policy_path}",
            hint="pass the installed policy path explicitly or use --policy",
        )
    policy = load_policy(policy_path)
    if args.platform and args.platform != policy.platform:
        from .errors import PLATFORM_MISMATCH

        raise GuardError(PLATFORM_MISMATCH, f"--platform {args.platform} does not match policy platform {policy.platform}")
    grant_obj = load_grant(args.grant)

    if not args.apply:
        now = _parse_now(args)
        try:
            plan = build_recovery_plan(
                grant_obj, policy, now=now, expected_kid=args.key_id, key_status=ACTIVE_KEY_STATUS, dry_run=True
            )
        except GuardError as exc:
            safe_fields: dict[str, Any] = {"error_code": exc.code, "policy_sha256": policy.fingerprint, "key_id": policy.key_id}
            if isinstance(grant_obj, dict) and isinstance(grant_obj.get("nonce"), str) and len(grant_obj["nonce"]) <= 64:
                safe_fields["nonce"] = grant_obj["nonce"]
            _best_effort_audit(args, "recovery_grant_rejected", now=now, **safe_fields)
            raise
        written = _write_outputs(args, plan)
        plan["outputs_written"] = written
        plan["audit"] = _best_effort_audit(
            args,
            "recovery_dry_run_verified",
            now=now,
            policy_sha256=policy.fingerprint,
            key_id=plan["key_id"],
            nonce=plan["window"]["nonce"],
            expires_at=plan["window"]["expires_at"],
            subject=plan["window"]["subject"],
            endpoint=plan["window"]["endpoint"],
        )
        if args.json:
            _print_json(plan)
        else:
            _print_lines(plan["summary"])
            for kind, path in written.items():
                print(f"  wrote {kind}: {path}")
            print(f"  audit: {'written' if plan['audit']['written'] else 'not written'} ({plan['audit']['log']})")
        return 0

    require_admin("recover")
    from .nonce_store import RecoveryStateStore, guard_operation_lock

    lock = guard_operation_lock(_state_file(args)) if policy.platform == "linux" else nullcontext()
    with lock:
        now = now_utc()
        audit = _strict_audit(
            args, "recover_requested", now=now, policy_sha256=policy.fingerprint, key_id=policy.key_id, platform=policy.platform
        )
        store = RecoveryStateStore(_state_file(args))
        try:
            session = prepare_recovery_apply(
                grant_obj,
                policy,
                store=store,
                expected_kid=args.key_id,
                key_status=ACTIVE_KEY_STATUS,
                audit=audit,
                policy_fingerprint=_policy_fingerprint_provider(policy_path),
            )
        except GuardError as exc:
            append_best_effort(
                _audit_path(args),
                "recovery_apply_failed",
                now=now,
                error_code=exc.code,
                policy_sha256=policy.fingerprint,
                key_id=policy.key_id,
            )
            raise
        window = session.window
        print(
            f"recovery active: subject {window.subject} -> {window.endpoint} until {format_utc(window.expires_at)} "
            f"(single-use nonce consumed; expiry supervisor running)",
            file=sys.stderr if args.json else sys.stdout,
            flush=True,
        )
        summary = session.supervisor.run(now_fn=now_utc, sleep_fn=__import__("time").sleep)
        if args.json:
            _print_json(summary)
        else:
            if summary.get("ok"):
                print(
                    f"recovery ended ({summary['reason']}): allow removed, {summary['tracked_count']} tracked connection(s) torn down, baseline guard restored"
                )
            else:
                print(f"recovery teardown incomplete ({summary['reason']}): {summary.get('errors')}", file=sys.stderr)
        if not summary.get("ok"):
            raise GuardError(
                RECOVERY_TEARDOWN_FAILED,
                "recovery expiry teardown did not complete cleanly; fail-closed guards were kept active",
                details={"errors": summary.get("errors", [])},
            )
        return 0


def cmd_sign(args: argparse.Namespace) -> int:
    policy = load_policy(args.policy)
    now = _parse_now(args)
    issued_at = parse_utc_timestamp(args.issued_at, field="--issued-at") if args.issued_at else now.replace(microsecond=0)
    private_key = load_private_key(args.recovery_key)
    subject = _parse_subject_arg(args.subject, policy.platform)
    grant = create_signed_grant(
        private_key,
        policy,
        subject=subject,
        ip=args.ip,
        port=args.port,
        seconds=args.seconds,
        issued_at=issued_at,
        nonce=args.nonce,
        expected_kid=args.key_id,
    )
    out = write_grant_file(args.grant_out, grant, force=args.force)
    kid = key_id(bytes.fromhex(public_key_hex(private_key)))
    audit_info = _best_effort_audit(
        args,
        "grant_signed",
        now=now,
        policy_sha256=policy.fingerprint,
        key_id=kid,
        nonce=grant["nonce"],
        issued_at=grant["issued_at"],
        expires_at=grant["expires_at"],
        subject=grant["subject"],
        endpoint=f"{grant['ip']}:{grant['port']}",
    )
    result = {
        "grant_file": str(out),
        "key_id": kid,
        "policy_sha256": policy.fingerprint,
        "issued_at": grant["issued_at"],
        "expires_at": grant["expires_at"],
        "validity_seconds": args.seconds,
        "nonce": grant["nonce"],
        "subject": grant["subject"],
        "ip": grant["ip"],
        "port": grant["port"],
        "endpoint": f"{grant['ip']}:{grant['port']}",
        "audit": audit_info,
    }
    if args.json:
        _print_json({**result, "grant": grant})
    else:
        print(f"Signed recovery grant written: {out}")
        print(f"  key_id: {kid} (derived from pinned recovery_key)")
        print(f"  policy_sha256: {policy.fingerprint}")
        print(f"  subject {grant['subject']} -> {grant['ip']}:{grant['port']} | valid {grant['issued_at']} .. {grant['expires_at']} ({args.seconds}s, max 300)")
        print(f"  nonce: {grant['nonce']} (single-use; consumed only on `recover --apply`)")
        print(f"  audit: {'written' if audit_info['written'] else 'not written'} ({audit_info['log']})")
    return 0


def cmd_keygen(args: argparse.Namespace) -> int:
    private_key = generate_recovery_key()
    out = Path(args.out)
    write_private_key_pem(out, private_key)
    pub_hex = public_key_hex(private_key)
    kid = key_id(bytes.fromhex(pub_hex))
    result = {
        "key_file": str(out),
        "algorithm": "Ed25519",
        "format": "PKCS#8 PEM (unencrypted)",
        "public_key": pub_hex,
        "key_id": kid,
        "warning": "offline administrator key: move it off this host, never store it on guarded hosts, the control plane, or CI; file mode 0600 best effort",
    }
    if args.json:
        _print_json(result)
    else:
        print(f"Generated offline Ed25519 guard recovery key: {out} (mode 0600)")
        print(f"  public_key (hex, put in policy recovery_key): {pub_hex}")
        print(f"  key_id: {kid}")
        print("  WARNING: unencrypted PKCS#8 PEM; move offline immediately. Do not generate or keep the private key on guarded hosts/control plane/CI.")
    return 0


# --------------------------------------------------------------------------- parser
def _add_common(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    parser.add_argument("--now", metavar="YYYY-MM-DDTHH:MM:SSZ", help="override current UTC time (dry-run/tests)")
    parser.add_argument("--state-dir", metavar="DIR", help="override guard state directory (nonce/audit state; testing)")
    parser.add_argument("--audit-log", metavar="FILE", help="override audit JSONL path")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m ownmesh_guards", description="OwnMesh optional egress guards (dry-run by default)")
    parser.add_argument("--version", action="version", version=f"ownmesh-guards {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_plan = sub.add_parser("plan", help="validate policy and render the baseline plan (no system change)")
    p_plan.add_argument("policy")
    p_plan.add_argument("--platform", choices=["linux", "windows"])
    p_plan.add_argument("--dry-run", action="store_true", help="explicit no-op: plan never changes system state")
    p_plan.add_argument("--out", metavar="FILE", help="write plan JSON to FILE")
    p_plan.add_argument("--rules-out", metavar="FILE", help="write generated nftables ruleset to FILE")
    _add_common(p_plan)
    p_plan.set_defaults(func=cmd_plan)

    p_apply = sub.add_parser("apply", help="install persistent guard rules (dry-run unless --apply; admin/root)")
    p_apply.add_argument("policy")
    p_apply.add_argument("--platform", choices=["linux", "windows"])
    p_apply.add_argument("--apply", action="store_true", help="actually install (requires administrator/root)")
    p_apply.add_argument("--dry-run", action="store_true", help="force dry-run (default)")
    p_apply.add_argument("--out", metavar="FILE")
    p_apply.add_argument("--rules-out", metavar="FILE")
    p_apply.add_argument("--sysfs-root", default="/sys/class/net", help=argparse.SUPPRESS)
    _add_common(p_apply)
    p_apply.set_defaults(func=cmd_apply)

    p_status = sub.add_parser("status", help="show policy, interfaces, installed state and recovery window")
    p_status.add_argument("policy")
    p_status.add_argument("--platform", choices=["linux", "windows"])
    p_status.add_argument("--dry-run", action="store_true", help="explicit no-op: status is read-only")
    p_status.add_argument("--out", metavar="FILE")
    p_status.add_argument("--rules-out", metavar="FILE")
    p_status.add_argument("--sysfs-root", default="/sys/class/net", help=argparse.SUPPRESS)
    _add_common(p_status)
    p_status.set_defaults(func=cmd_status)

    p_recover = sub.add_parser("recover", help="verify a signed recovery grant and (with --apply) run the expiry supervisor")
    p_recover.add_argument("grant")
    p_recover.add_argument("policy", nargs="?", help="guard policy (defaults to installed policy path)")
    p_recover.add_argument("--policy", dest="policy_opt", metavar="FILE", help="guard policy path")
    p_recover.add_argument("--platform", choices=["linux", "windows"])
    p_recover.add_argument("--apply", action="store_true", help="consume nonce, install temporary allow and supervise expiry (admin/root)")
    p_recover.add_argument("--dry-run", action="store_true", help="verify and print plan without consuming the nonce (default)")
    p_recover.add_argument("--key-id", metavar="KID", help="require the pinned recovery key id to equal KID")
    p_recover.add_argument("--out", metavar="FILE")
    p_recover.add_argument("--rules-out", metavar="FILE")
    _add_common(p_recover)
    p_recover.set_defaults(func=cmd_recover)

    p_cleanup = sub.add_parser("cleanup", help="remove only OwnMesh guard rules/objects (dry-run unless --apply)")
    p_cleanup.add_argument("policy", nargs="?", help="optional guard policy")
    p_cleanup.add_argument("--platform", choices=["linux", "windows"])
    p_cleanup.add_argument("--apply", action="store_true", help="actually remove (requires administrator/root)")
    p_cleanup.add_argument("--dry-run", action="store_true", help="force dry-run (default)")
    p_cleanup.add_argument("--out", metavar="FILE")
    p_cleanup.add_argument("--rules-out", metavar="FILE")
    _add_common(p_cleanup)
    p_cleanup.set_defaults(func=cmd_cleanup)

    p_sign = sub.add_parser("sign", help="offline-admin: sign a short-lived recovery grant for the configured rescue endpoint")
    p_sign.add_argument("policy")
    p_sign.add_argument("recovery_key")
    p_sign.add_argument("grant_out")
    p_sign.add_argument("--subject", required=True)
    p_sign.add_argument("--ip", required=True)
    p_sign.add_argument("--port", required=True, type=_parse_port)
    p_sign.add_argument("--seconds", required=True, type=_parse_seconds)
    p_sign.add_argument("--issued-at", metavar="YYYY-MM-DDTHH:MM:SSZ")
    p_sign.add_argument("--nonce", metavar="32-HEX")
    p_sign.add_argument("--key-id", metavar="KID", help="assert the signing key id equals KID")
    p_sign.add_argument("--force", action="store_true", help="overwrite an existing grant file")
    _add_common(p_sign)
    p_sign.set_defaults(func=cmd_sign)

    p_keygen = sub.add_parser("keygen", help="offline-admin: generate a new Ed25519 recovery key (PKCS#8 PEM, mode 0600)")
    p_keygen.add_argument("--out", required=True, metavar="FILE")
    p_keygen.add_argument("--json", action="store_true")
    p_keygen.set_defaults(func=cmd_keygen)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    argv_list = list(sys.argv[1:] if argv is None else argv)
    parser = build_parser()
    args = parser.parse_args(argv_list)
    try:
        return int(args.func(args))
    except GuardError as exc:
        if "--json" in argv_list:
            _print_json({"ok": False, "error": exc.to_dict()})
        else:
            print(str(exc), file=sys.stderr)
            if exc.hint:
                print(f"hint: {exc.hint}", file=sys.stderr)
        return exc.exit_code


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
