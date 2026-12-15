"""Signed recovery verification, recovery plans, expiry supervisor and platform adapters.

The supervisor is pure orchestration with injected clock, policy-fingerprint provider,
audit sink and platform adapter, so expiry/teardown semantics are fully unit-testable.
Linux adapters execute real ``nft``/``conntrack`` commands only with ``--apply`` on a real
Linux host; Windows recovery requires a native dynamic-session WFP backend that is not
shipped unverified (explicit BLOCKED error before any nonce is consumed).
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Protocol

from . import PLAN_SCHEMA
from .audit import AuditLogger
from .errors import (
    CONNTRACK_DELETE_FAILED,
    RECOVERY_TEARDOWN_FAILED,
    RECOVERY_WINDOW_TOO_SHORT,
    WFP_NATIVE_RECOVERY_UNVERIFIED,
    GuardError,
)
from .grants import VerifiedGrant, verify_grant
from .models import GuardPolicy, RecoveryWindow, recovery_mark
from .nftables import (
    CommandRunner,
    apply_ruleset_atomic,
    delete_marked_connections,
    list_marked_connections,
    remaining_timeout_seconds,
    render_baseline_ruleset,
    render_expiry_drop_ruleset,
    render_recovery_ruleset,
    require_conntrack,
    require_nft,
    udp_residual_note,
)
from .nonce_store import RecoveryStateStore
from .timeutil import format_utc, now_utc, utc_epoch_seconds
from .windows_wfp import build_recovery_dynamic_plan

DEFAULT_POLL_INTERVAL_S = 0.25


def make_recovery_window(verified: VerifiedGrant) -> RecoveryWindow:
    return RecoveryWindow(
        nonce=verified.nonce,
        subject=verified.subject,
        ip=verified.ip,
        port=verified.port,
        mark=recovery_mark(verified.nonce),
        issued_at=verified.issued_at,
        expires_at=verified.expires_at,
        policy_sha256=verified.policy_sha256,
        grant_sha256=verified.grant_sha256,
        key_id=verified.key_id,
        platform=str(verified.payload["platform"]),
    )


def _window_public(window: RecoveryWindow) -> dict[str, Any]:
    return {
        "nonce": window.nonce,
        "subject": window.subject,
        "ip": window.ip,
        "port": window.port,
        "endpoint": window.endpoint,
        "issued_at": format_utc(window.issued_at),
        "expires_at": format_utc(window.expires_at),
        "mark": window.mark_hex,
        "policy_sha256": window.policy_sha256,
        "grant_sha256": window.grant_sha256,
        "key_id": window.key_id,
    }


def _default_policy_summary(policy: GuardPolicy, *, rescue_allowed: bool, reason: str) -> dict[str, Any]:
    return {
        "mode": policy.mode,
        "platform": policy.platform,
        "subjects": list(policy.subjects),
        "default_allowed": {
            "loopback": bool(policy.allow_loopback),
            "interfaces": list(policy.interfaces),
            "reply_direction_only": True,
        },
        "rescue_endpoint": {
            "subject": policy.rescue.subject,
            "ip": policy.rescue.ip,
            "port": policy.rescue.port,
            "endpoint": policy.rescue.display,
            "allowed": rescue_allowed,
            "temporary": rescue_allowed,
            "reason": reason,
        },
        "other_uids_or_apps": (
            "unaffected: nft rules return for non-configured UIDs before any guard verdict; "
            "WFP filters are scoped by ALE_APP_ID to configured executables"
            if policy.platform == "linux"
            else "unaffected: WFP filters are scoped by ALE_APP_ID to configured executable paths"
        ),
    }


def build_recovery_plan(
    grant: Any,
    policy: GuardPolicy,
    *,
    now: datetime | None = None,
    expected_kid: str | None = None,
    key_status: str = "active",
    dry_run: bool = True,
) -> dict[str, Any]:
    """Verify a signed grant and render the platform recovery plan (no state mutation)."""

    now = (now or now_utc()).astimezone(UTC)
    verified = verify_grant(grant, policy, now=now, expected_kid=expected_kid, key_status=key_status)
    window = make_recovery_window(verified)
    remaining = (window.expires_at - now).total_seconds()
    if remaining <= 0:
        raise GuardError(RECOVERY_WINDOW_TOO_SHORT, "recovery window has already expired")
    if policy.platform == "linux":
        timeout_floor = remaining_timeout_seconds(window, now)
    else:
        timeout_floor = max(1, int(remaining))

    plan: dict[str, Any] = {
        "schema": PLAN_SCHEMA,
        "kind": "recovery",
        "platform": policy.platform,
        "device": policy.device,
        "mode": "signed-recovery-grant",
        "policy_sha256": policy.fingerprint,
        "key_id": window.key_id,
        "dry_run": bool(dry_run),
        "applied": False,
        "grant": verified.public_record(),
        "window": {
            **_window_public(window),
            "remaining_seconds": remaining,
            "validity_seconds": verified.validity_seconds,
            "kernel_timeout_seconds": timeout_floor,
        },
        "default_policy": _default_policy_summary(
            policy,
            rescue_allowed=True,
            reason="temporary allow for this signed single-use grant window only; baseline blocks the rescue endpoint before and after",
        ),
        "nonce": {
            "consumed": False,
            "value": window.nonce,
            "will_consume_on_apply": True,
            "dry_run_does_not_consume": True,
            "single_use": True,
        },
        "supervisor": {
            "poll_interval_s": DEFAULT_POLL_INTERVAL_S,
            "holds": "recovery allow (Linux nft timeout set) or dynamic WFP session handle (Windows)",
            "at_expiry": [
                "remove temporary allow (fail closed for new flows)",
                "tear down tracked TCP connections established during the window",
                "clean up marked conntrack entries / report bounded UDP residual",
                "restore baseline guard rules and clear active recovery state",
            ],
            "policy_fingerprint_recheck": "if the installed policy fingerprint changes during the window, revoke and tear down immediately",
        },
    }

    if policy.platform == "linux":
        expires_epoch = utc_epoch_seconds(window.expires_at)
        active_ruleset = render_recovery_ruleset(policy, window, now=now)
        expiry_ruleset = render_expiry_drop_ruleset(policy, window.mark)
        baseline_ruleset = render_baseline_ruleset(policy)
        plan["nft"] = {
            "table": "inet ownmesh_guard",
            "ruleset": active_ruleset,
            "expiry_mark_drop_ruleset": expiry_ruleset,
            "baseline_ruleset": baseline_ruleset,
            "atomic_update": "single nft -f - batch containing table+delete table+table block (only the guard table)",
            "commands": {
                "install": ["nft", "--check", "--file", "-"],  # then nft -f -
                "install_apply": ["nft", "-f", "-"],
                "poll_connections": ["conntrack", "-L", "-f", window.family, "-m", str(window.mark)],
                "expiry_guard": ["nft", "-f", "-"],  # stdin expiry_mark_drop_ruleset
                "delete_marked": ["conntrack", "-D", "-f", window.family, "-m", str(window.mark)],
                "restore_baseline": ["nft", "-f", "-"],  # stdin baseline_ruleset
            },
            "mark": window.mark_hex,
            "kernel_timeout_seconds": timeout_floor,
            "expires_at_epoch": expires_epoch,
            "absolute_time_guard": f"meta time < {expires_epoch}",
            "udp_residual": udp_residual_note(),
        }
        plan["wfp"] = None
        plan["teardown_plan"] = {
            "tcp": f"remove allow; conntrack -D -f {window.family} -m <mark> deletes marked entries; if deletion fails keep the ct-mark drop guard active until it succeeds",
            "udp": udp_residual_note(),
            "tracking": ["conntrack", "-L", "-f", window.family, "-m", str(window.mark)],
            "expiry_guard_rule": f"ct mark {window.mark_hex} drop (rendered before reply-direction accept)",
        }
    elif policy.platform == "windows":
        plan["wfp"] = build_recovery_dynamic_plan(policy, window, now=now)
        plan["nft"] = None
        plan["teardown_plan"] = plan["wfp"]["teardown_plan"]
    else:  # pragma: no cover - validation restricts platforms
        raise GuardError(RECOVERY_WINDOW_TOO_SHORT, f"unsupported platform {policy.platform!r}")

    plan["summary"] = recovery_summary_lines(plan)
    return plan


def recovery_summary_lines(plan: dict[str, Any]) -> list[str]:
    window = plan["window"]
    lines = [
        f"Recovery plan ({plan['platform']}): signed grant VERIFIED for subject {window['subject']} -> {window['endpoint']}",
        f"  window: {window['issued_at']} .. {window['expires_at']} ({window['validity_seconds']}s, max 300s), nonce {window['nonce']} single-use",
        f"  key: {plan['key_id']} (pinned recovery_key), policy_sha256 {plan['policy_sha256']}",
        f"  baseline: loopback={plan['default_policy']['default_allowed']['loopback']} interfaces={plan['default_policy']['default_allowed']['interfaces']} reply-only; rescue endpoint BLOCKED outside this window",
        "  dry-run: nonce NOT consumed, no firewall change",
    ]
    if plan["platform"] == "linux":
        lines.append(
            f"  nftables: temporary allow with kernel timeout {window['kernel_timeout_seconds']}s, "
            f"absolute {plan['nft']['absolute_time_guard']}, and ct mark {window['mark']}; "
            "expiry drops marked flows and deletes marked conntrack entries"
        )
    else:
        lines.append("  WFP: dynamic session (FWPM_SESSION_FLAG_DYNAMIC) holds temporary permits; expiry closes handle and tears down tracked TCP 5-tuples")
    lines.append("  expiry supervisor: removes allow first, then tears down tracked TCP connections; UDP residual bounded/reported, no instant UDP close claimed")
    return lines


# --------------------------------------------------------------------------- supervisor
class RecoveryAdapter(Protocol):
    name: str

    def preflight(self, window: RecoveryWindow) -> None: ...

    def begin(self, window: RecoveryWindow, now: datetime) -> None: ...

    def poll_connections(self, window: RecoveryWindow) -> list[dict[str, Any]]: ...

    def revoke(self, window: RecoveryWindow) -> None: ...

    def teardown(self, window: RecoveryWindow, tracked: list[dict[str, Any]]) -> dict[str, Any]: ...

    def finish(self, window: RecoveryWindow) -> None: ...


class RecoverySocketCloser(Protocol):
    """Linux TCP socket snapshot and precise post-revoke close dependency."""

    def snapshot(self, window: RecoveryWindow) -> None: ...

    def close_marked(self, window: RecoveryWindow, entries: list[dict[str, Any]]) -> int: ...


class LinuxRecoveryAdapter:
    """Real nftables + conntrack adapter used by ``recover --apply`` on Linux."""

    name = "linux-nftables"

    def __init__(
        self,
        policy: GuardPolicy,
        *,
        runner: CommandRunner | None = None,
        nft: str | None = None,
        conntrack: str | None = None,
        sockets: RecoverySocketCloser | None = None,
    ) -> None:
        self.policy = policy
        self.runner = runner
        self.nft = nft
        self.conntrack = conntrack
        self.sockets = sockets
        self.phases: list[str] = []
        self._revoked = False
        self._final_entries: list[dict[str, Any]] | None = None

    def _recovery_sockets(self) -> RecoverySocketCloser:
        if self.sockets is None:
            from .tcp_diag import RecoverySockets

            self.sockets = RecoverySockets()
        return self.sockets

    def preflight(self, window: RecoveryWindow) -> None:
        if self.nft is None:
            self.nft = require_nft()
        if self.conntrack is None:
            self.conntrack = require_conntrack()

    def begin(self, window: RecoveryWindow, now: datetime) -> None:
        self._revoked = False
        self._final_entries = None
        self._recovery_sockets().snapshot(window)
        rules = render_recovery_ruleset(self.policy, window, now=now)
        apply_ruleset_atomic(rules, runner=self.runner, nft=self.nft)
        self.phases.append("recovery_allow_installed")

    def poll_connections(self, window: RecoveryWindow) -> list[dict[str, Any]]:
        entries = list_marked_connections(
            window.mark,
            family=window.family,
            runner=self.runner,
            conntrack=self.conntrack,
        )
        if self._revoked:
            self._final_entries = [dict(entry) for entry in entries]
        return entries

    def revoke(self, window: RecoveryWindow) -> None:
        rules = render_expiry_drop_ruleset(self.policy, window.mark)
        apply_ruleset_atomic(rules, runner=self.runner, nft=self.nft)
        self._revoked = True
        self._final_entries = None
        self.phases.append("recovery_allow_revoked_mark_drop_active")

    def teardown(self, window: RecoveryWindow, tracked: list[dict[str, Any]]) -> dict[str, Any]:
        final_entries = self._final_entries
        if final_entries is None:
            raise GuardError(
                RECOVERY_TEARDOWN_FAILED,
                "final conntrack sweep after revoke is missing; refusing to close sockets from stale tuples",
                details={"stage": "final_sweep_required"},
            )
        self._final_entries = None
        try:
            closed_sockets = self._recovery_sockets().close_marked(window, [dict(entry) for entry in final_entries])
        except GuardError as exc:
            details = dict(exc.details)
            details.setdefault("stage", "tcp_socket_close")
            raise GuardError(
                exc.code,
                exc.message,
                hint=exc.hint,
                exit_code=exc.exit_code,
                details=details,
            ) from exc
        delete_marked_connections(
            window.mark,
            family=window.family,
            runner=self.runner,
            conntrack=self.conntrack,
        )
        remaining = list_marked_connections(
            window.mark,
            family=window.family,
            runner=self.runner,
            conntrack=self.conntrack,
        )
        if remaining:
            delete_marked_connections(
                window.mark,
                family=window.family,
                runner=self.runner,
                conntrack=self.conntrack,
            )
            remaining = list_marked_connections(
                window.mark,
                family=window.family,
                runner=self.runner,
                conntrack=self.conntrack,
            )
        if remaining:
            raise GuardError(
                CONNTRACK_DELETE_FAILED,
                "marked conntrack entries remain after conntrack -D; keeping the ct-mark drop guard active",
                details={"remaining": len(remaining)},
            )
        self.phases.append("marked_conntrack_deleted")
        return {
            "tracked_tcp": [entry for entry in tracked if entry.get("proto") == "tcp"],
            "tracked_udp": [entry for entry in tracked if entry.get("proto") == "udp"],
            "marked_deleted": True,
            "marked_remaining": 0,
            "tcp_sockets_closed": closed_sockets,
            "udp_residual": udp_residual_note(),
            "phases": list(self.phases),
        }

    def finish(self, window: RecoveryWindow) -> None:
        rules = render_baseline_ruleset(self.policy)
        apply_ruleset_atomic(rules, runner=self.runner, nft=self.nft)
        self.phases.append("baseline_restored")


class UnavailableWindowsRecoveryAdapter:
    """Explicit BLOCKED adapter: native dynamic-session WFP recovery is unverified/unshipped."""

    name = "windows-wfp-blocked"

    def preflight(self, window: RecoveryWindow) -> None:
        raise GuardError(
            WFP_NATIVE_RECOVERY_UNVERIFIED,
            "Windows dynamic-session WFP recovery is not available in this package build (native backend unverified)",
            hint="dry-run the recovery plan; native Windows kernel implementation/testing is tracked as BLOCKED M5 evidence",
        )

    def begin(self, window: RecoveryWindow, now: datetime) -> None:  # pragma: no cover - blocked
        self.preflight(window)

    def poll_connections(self, window: RecoveryWindow) -> list[dict[str, Any]]:  # pragma: no cover - blocked
        self.preflight(window)
        return []

    def revoke(self, window: RecoveryWindow) -> None:  # pragma: no cover - blocked
        self.preflight(window)

    def teardown(self, window: RecoveryWindow, tracked: list[dict[str, Any]]) -> dict[str, Any]:  # pragma: no cover - blocked
        self.preflight(window)
        return {}

    def finish(self, window: RecoveryWindow) -> None:  # pragma: no cover - blocked
        self.preflight(window)


def _connection_key(entry: dict[str, Any]) -> str:
    return json.dumps(entry, sort_keys=True, ensure_ascii=True, default=str)


class ExpirySupervisor:
    """Owns one recovery window: install, poll/track connections, expire and tear down."""

    def __init__(
        self,
        adapter: RecoveryAdapter,
        window: RecoveryWindow,
        *,
        policy_fingerprint: Callable[[], str],
        audit: AuditLogger | None = None,
        poll_interval_s: float = DEFAULT_POLL_INTERVAL_S,
        clear_active_state: Callable[[], Any] | None = None,
    ) -> None:
        self.adapter = adapter
        self.window = window
        self.policy_fingerprint = policy_fingerprint
        self.audit = audit
        self.poll_interval_s = poll_interval_s
        self.clear_active_state = clear_active_state
        self.started = False
        self.finalized = False
        self._tracked: dict[str, dict[str, Any]] = {}
        self._phases: list[str] = []

    @property
    def tracked_connections(self) -> list[dict[str, Any]]:
        return [dict(entry) for entry in self._tracked.values()]

    def _log(self, event: str, *, now: datetime, **fields: Any) -> None:
        if self.audit is not None:
            self.audit.append(event, now=now, **fields)

    def _track(self, entries: list[dict[str, Any]]) -> None:
        for entry in entries:
            self._tracked.setdefault(_connection_key(entry), dict(entry))

    def start(self, now: datetime) -> None:
        if self.started:
            raise RuntimeError("supervisor already started")
        self._log("recovery_starting", now=now, **self._audit_base())
        self.adapter.begin(self.window, now)
        self.started = True
        self._phases.append("allow_installed")
        self._log("recovery_started", now=now, **self._audit_base())

    def _audit_base(self) -> dict[str, Any]:
        return {
            "nonce": self.window.nonce,
            "policy_sha256": self.window.policy_sha256,
            "key_id": self.window.key_id,
            "subject": self.window.subject,
            "endpoint": self.window.endpoint,
            "expires_at": format_utc(self.window.expires_at),
            "mark": self.window.mark_hex,
        }

    def tick(self, now: datetime) -> dict[str, Any]:
        if not self.started:
            raise RuntimeError("supervisor not started")
        now = now.astimezone(UTC)
        if self.finalized:
            return {"event": "already_finalized", "finalized": True}
        current_fp = self.policy_fingerprint()
        if current_fp != self.window.policy_sha256:
            self._log("recovery_policy_changed", now=now, current_policy_sha256=current_fp, **self._audit_base())
            return self.finalize(now, reason="policy_changed")
        if now >= self.window.expires_at:
            return self.finalize(now, reason="expired")
        try:
            entries = self.adapter.poll_connections(self.window)
            self._track(entries)
        except GuardError as exc:
            # Polling failure is recorded; expiry still runs and its final sweep is authoritative.
            self._log("recovery_poll_failed", now=now, error_code=exc.code, **self._audit_base())
        return {
            "event": "poll",
            "tracked_count": len(self._tracked),
            "remaining_seconds": (self.window.expires_at - now).total_seconds(),
        }

    @staticmethod
    def _error_entry(phase: str, exc: GuardError) -> dict[str, Any]:
        entry: dict[str, Any] = {"phase": phase, "code": exc.code, "message": exc.message}
        if exc.hint:
            entry["hint"] = exc.hint
        if exc.details:
            entry["details"] = dict(exc.details)
        return entry

    def finalize(self, now: datetime, *, reason: str) -> dict[str, Any]:
        now = now.astimezone(UTC)
        if not self.started:
            raise RuntimeError("supervisor not started")
        if self.finalized:
            return self.summary
        errors: list[dict[str, Any]] = []
        teardown_result: dict[str, Any] = {}
        base = self._audit_base()

        # 1. Remove the temporary allow / close the dynamic session first (fail closed).
        try:
            self.adapter.revoke(self.window)
            self._phases.append("allow_revoked")
        except GuardError as exc:
            errors.append(self._error_entry("revoke", exc))
            self._log("recovery_teardown_failed", now=now, reason=reason, phase="revoke", error_code=exc.code, **base)
            return self._finish_summary(now, reason, errors, teardown_result)

        # 2. Final sweep catches connections opened between the last poll and expiry.
        try:
            self._track(self.adapter.poll_connections(self.window))
        except GuardError as exc:
            errors.append(self._error_entry("final_sweep", exc))
            self._log(
                "recovery_final_sweep_failed",
                now=now,
                reason=reason,
                phase="final_sweep",
                error_code=exc.code,
                **base,
            )
            return self._finish_summary(now, reason, errors, teardown_result)

        # 3. Force teardown of tracked flows / delete marked conntrack entries.
        try:
            teardown_result = self.adapter.teardown(self.window, list(self._tracked.values()))
            self._phases.append("connections_torn_down")
        except GuardError as exc:
            errors.append(self._error_entry("teardown", exc))
            self._log("recovery_teardown_failed", now=now, reason=reason, phase="teardown", error_code=exc.code, **base)
            return self._finish_summary(now, reason, errors, teardown_result)

        # 4. Restore baseline rules / release residual guards and clear the active marker.
        try:
            self.adapter.finish(self.window)
            self._phases.append("baseline_restored")
        except GuardError as exc:
            errors.append(self._error_entry("finish", exc))
            self._log("recovery_teardown_failed", now=now, reason=reason, phase="finish", error_code=exc.code, **base)
            return self._finish_summary(now, reason, errors, teardown_result)

        if self.clear_active_state is not None:
            try:
                self.clear_active_state()
                self._phases.append("state_cleared")
            except Exception as exc:  # pragma: no cover - defensive
                errors.append({"phase": "state_clear", "code": "state_clear_failed", "message": str(exc)})

        summary = self._finish_summary(now, reason, errors, teardown_result)
        self._log(
            "recovery_teardown_complete",
            now=now,
            reason=reason,
            tracked_count=len(self._tracked),
            teardown=teardown_result,
            ok=summary["ok"],
            phases=list(self._phases),
            **base,
        )
        return summary

    def _finish_summary(
        self, now: datetime, reason: str, errors: list[dict[str, Any]], teardown_result: dict[str, Any]
    ) -> dict[str, Any]:
        self.finalized = True
        summary = {
            "event": "finalized",
            "finalized": True,
            "ok": not errors,
            "reason": reason,
            "finalized_at": format_utc(now),
            "window": _window_public(self.window),
            "tracked_connections": self.tracked_connections,
            "tracked_count": len(self._tracked),
            "teardown": teardown_result,
            "phases": list(self._phases),
            "errors": errors,
            "udp_residual": udp_residual_note(),
        }
        self.summary = summary
        return summary

    def run(
        self,
        *,
        now_fn: Callable[[], datetime] = now_utc,
        sleep_fn: Callable[[float], None] = time.sleep,
        max_ticks: int | None = None,
    ) -> dict[str, Any]:
        """Start and run until expiry/policy change; returns the finalize summary."""

        if not self.started:
            self.start(now_fn())
        ticks = 0
        while True:
            now = now_fn()
            result = self.tick(now)
            if self.finalized:
                return result
            ticks += 1
            if max_ticks is not None and ticks >= max_ticks:
                return {"event": "still_active", "finalized": False, "tracked_count": len(self._tracked)}
            sleep_fn(self.poll_interval_s)


# --------------------------------------------------------------------------- apply flow
@dataclass
class RecoveryApplySession:
    plan: dict[str, Any]
    window: RecoveryWindow
    supervisor: ExpirySupervisor
    replaced_stale_active: dict[str, Any] | None = None
    store: RecoveryStateStore | None = None


def prepare_recovery_apply(
    grant: Any,
    policy: GuardPolicy,
    *,
    store: RecoveryStateStore,
    now: datetime | None = None,
    clock: Callable[[], datetime] | None = None,
    expected_kid: str | None = None,
    key_status: str = "active",
    audit: AuditLogger | None = None,
    runner: CommandRunner | None = None,
    adapter: RecoveryAdapter | None = None,
    sockets: RecoverySocketCloser | None = None,
    policy_fingerprint: Callable[[], str] | None = None,
) -> RecoveryApplySession:
    """Verify, check platform backend, atomically consume nonce and install recovery.

    Nonce is consumed only after verification and backend preflight succeed. If
    installation fails, the nonce stays consumed (single-use burn) and the active window
    marker is cleared.
    """

    clock = clock or now_utc
    requested_now = (now if now is not None else clock()).astimezone(UTC)
    plan = build_recovery_plan(
        grant, policy, now=requested_now, expected_kid=expected_kid, key_status=key_status, dry_run=False
    )
    verified = verify_grant(grant, policy, now=requested_now, expected_kid=expected_kid, key_status=key_status)
    window = make_recovery_window(verified)
    if policy.platform == "linux":
        adapter = adapter or LinuxRecoveryAdapter(policy, runner=runner, sockets=sockets)
    else:
        adapter = adapter or UnavailableWindowsRecoveryAdapter()
    adapter.preflight(window)

    consume = store.consume_and_activate(
        nonce=window.nonce,
        now=requested_now,
        issued_at=window.issued_at,
        expires_at=window.expires_at,
        grant_sha256=window.grant_sha256,
        key_id=window.key_id,
        subject=window.subject,
        endpoint=window.endpoint,
        policy_sha256=window.policy_sha256,
    )
    if audit is not None:
        try:
            audit.append(
                "recovery_nonce_consumed",
                now=requested_now,
                nonce=window.nonce,
                policy_sha256=window.policy_sha256,
                key_id=window.key_id,
                grant_sha256=window.grant_sha256,
                endpoint=window.endpoint,
                subject=window.subject,
                replaced_stale_active=consume.replaced_stale_active is not None,
            )
        except GuardError:
            # The nonce stays burned (single-use), but no allow was installed: release the
            # active-window marker so it cannot block future grants for the whole window.
            store.clear_active(nonce=window.nonce)
            raise

    # Production callers pass now=None: sample the wall clock again after
    # preflight, nonce persistence and audit so the relative nft timeout is not
    # computed from a stale pre-install time. Tests/dry-run may inject a clock.
    install_now = requested_now if now is not None else clock().astimezone(UTC)
    fp_provider = policy_fingerprint or (lambda: policy.fingerprint)
    supervisor = ExpirySupervisor(
        adapter,
        window,
        policy_fingerprint=fp_provider,
        audit=audit,
        clear_active_state=lambda: store.clear_active(nonce=window.nonce),
    )
    try:
        installed_ruleset: str | None = None
        installed_timeout: int | None = None
        if policy.platform == "linux" and install_now != requested_now:
            installed_ruleset = render_recovery_ruleset(policy, window, now=install_now)
            installed_timeout = remaining_timeout_seconds(window, install_now)
        supervisor.start(install_now)
        if installed_ruleset is not None:
            assert installed_timeout is not None
            plan["nft"]["ruleset"] = installed_ruleset
            plan["nft"]["kernel_timeout_seconds"] = installed_timeout
            plan["window"]["kernel_timeout_seconds"] = installed_timeout
            plan["window"]["remaining_seconds"] = (window.expires_at - install_now).total_seconds()
            plan["installed_at"] = format_utc(install_now)
    except GuardError as exc:
        # Installation failed: no allow was installed, release the active marker; nonce stays burned.
        store.clear_active(nonce=window.nonce)
        if audit is not None:
            audit.append(
                "recovery_install_failed",
                now=requested_now,
                error_code=exc.code,
                nonce=window.nonce,
                policy_sha256=window.policy_sha256,
                key_id=window.key_id,
                endpoint=window.endpoint,
            )
        raise
    plan["applied"] = True
    plan["dry_run"] = False
    plan["nonce"]["consumed"] = True
    return RecoveryApplySession(
        plan=plan,
        window=window,
        supervisor=supervisor,
        replaced_stale_active=consume.replaced_stale_active,
        store=store,
    )
