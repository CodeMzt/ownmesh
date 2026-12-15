from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from conftest import NOW

from ownmesh_guards.audit import AuditLogger
from ownmesh_guards.errors import (
    CONNTRACK_DELETE_FAILED,
    CONNTRACK_UNAVAILABLE,
    GRANT_EXPIRED,
    GRANT_KEY_NOT_ACTIVE,
    NFT_APPLY_FAILED,
    NFT_UNAVAILABLE,
    NONCE_REPLAYED,
    RECOVERY_ALREADY_ACTIVE,
    RECOVERY_TEARDOWN_FAILED,
    RECOVERY_WINDOW_TOO_SHORT,
    WFP_NATIVE_RECOVERY_UNVERIFIED,
    GuardError,
)
from ownmesh_guards.models import RecoveryWindow, recovery_mark
from ownmesh_guards.nftables import CompletedCommand
from ownmesh_guards.nonce_store import RecoveryStateStore
from ownmesh_guards.recovery import (
    ExpirySupervisor,
    LinuxRecoveryAdapter,
    UnavailableWindowsRecoveryAdapter,
    build_recovery_plan,
    prepare_recovery_apply,
)


class FakeAdapter:
    name = "fake"

    def __init__(self, poll_script=None, *, begin_fail=False, revoke_fail=False, teardown_fail=False, finish_fail=False):
        self.events: list[str] = []
        self.poll_script = list(poll_script or [])
        self.begin_fail = begin_fail
        self.revoke_fail = revoke_fail
        self.teardown_fail = teardown_fail
        self.finish_fail = finish_fail
        self.allow_active = False
        self.tracked_seen: list[list[dict]] = []
        self.teardown_allow_state: bool | None = None
        self.preflight_called = False

    def preflight(self, window):
        self.preflight_called = True

    def begin(self, window, now):
        self.events.append("begin")
        if self.begin_fail:
            raise GuardError(NFT_APPLY_FAILED, "injected install failure")
        self.allow_active = True

    def poll_connections(self, window):
        self.events.append("poll")
        if self.poll_script:
            return list(self.poll_script.pop(0))
        return []

    def revoke(self, window):
        self.events.append("revoke")
        if self.revoke_fail:
            raise GuardError("injected_revoke_failure", "injected revoke failure")
        self.allow_active = False

    def teardown(self, window, tracked):
        self.events.append("teardown")
        self.tracked_seen.append(list(tracked))
        self.teardown_allow_state = self.allow_active
        if self.teardown_fail:
            raise GuardError(CONNTRACK_DELETE_FAILED, "injected teardown failure")
        return {
            "tracked_tcp": [e for e in tracked if e.get("proto") == "tcp"],
            "tracked_udp": [e for e in tracked if e.get("proto") == "udp"],
            "marked_deleted": True,
            "udp_residual": {"instant_teardown_claimed": False},
        }

    def finish(self, window):
        self.events.append("finish")
        if self.finish_fail:
            raise GuardError("injected_finish_failure", "injected finish failure")
        self.allow_active = False


def conn(proto="tcp", sport=50000, dport=22, src="100.64.0.2", dst="100.64.0.10"):
    return {"proto": proto, "src": src, "sport": sport, "dst": dst, "dport": dport, "state": "ESTABLISHED"}


def tcp_conntrack_line(
    sport=50000,
    dport=22,
    src="100.64.0.2",
    dst="100.64.0.10",
    *,
    mark: int | str = "{mark}",
):
    return (
        f"tcp 6 431999 ESTABLISHED src={src} dst={dst} sport={sport} dport={dport} "
        f"src={dst} dst={src} sport={dport} dport={sport} [ASSURED] mark={mark} use=1\n"
    )


class FakeRecoverySockets:
    def __init__(self, *, runner=None, snapshot_fail=False, close_fail=False, events=None):
        self.events = events if events is not None else []
        self.runner = runner
        self.snapshot_fail = snapshot_fail
        self.close_fail = close_fail
        self.snapshots: list[RecoveryWindow] = []
        self.snapshot_runner_calls: list[int] = []
        self.close_calls: list[tuple[RecoveryWindow, list[dict]]] = []

    def snapshot(self, window):
        self.events.append("snapshot")
        self.snapshots.append(window)
        if self.runner is not None:
            self.snapshot_runner_calls.append(len(self.runner.calls))
        if self.snapshot_fail:
            raise GuardError("tcp_diag_snapshot_failed", "injected socket snapshot failure")

    def close_marked(self, window, entries):
        self.events.append("close_marked")
        copied = [dict(entry) for entry in entries]
        self.close_calls.append((window, copied))
        if self.close_fail:
            raise GuardError(
                "tcp_socket_close_failed",
                "injected socket close failure",
                details={"failed": len(copied)},
            )
        return sum(1 for entry in copied if entry.get("proto") == "tcp")


class FakeLinuxRunner:
    """Unit-level command runner; records argv/stdin without claiming kernel validation."""

    def __init__(self, events=None):
        self.calls: list[tuple[list[str], str | None]] = []
        self.events = events if events is not None else []
        self.conntrack_output = ""
        self.conntrack_outputs: list[str] = []
        self.fail_conntrack_delete = False
        self.fail_conntrack_list_calls: set[int] = set()
        self.conntrack_list_calls = 0
        self.clear_outputs_on_delete = True

    def __call__(self, argv, *, input_text=None, timeout=15.0):
        argv = list(argv)
        self.calls.append((argv, input_text))
        self.events.append("cmd:" + " ".join(argv))
        if argv[0] == "conntrack" and "-L" in argv:
            self.conntrack_list_calls += 1
            if self.conntrack_list_calls in self.fail_conntrack_list_calls:
                return CompletedCommand(argv=list(argv), returncode=1, stderr="list failed")
            template = self.conntrack_outputs.pop(0) if self.conntrack_outputs else self.conntrack_output
            stdout = self._render_requested_mark(template, argv)
            return CompletedCommand(argv=list(argv), returncode=0, stdout=stdout)
        if argv[0] == "conntrack" and "-D" in argv:
            if self.fail_conntrack_delete:
                return CompletedCommand(argv=list(argv), returncode=1, stderr="delete failed")
            if self.clear_outputs_on_delete:
                self.conntrack_output = ""
                self.conntrack_outputs.clear()
            return CompletedCommand(argv=list(argv), returncode=0, stdout="1 flow entries have been deleted")
        return CompletedCommand(argv=list(argv), returncode=0)

    @staticmethod
    def _render_requested_mark(template: str, argv: list[str]) -> str:
        if "-m" not in argv:
            return template
        index = argv.index("-m")
        if index + 1 >= len(argv):
            return template
        # Fake conntrack -L/-m replies carry the exact mark requested by the command.
        return template.replace("{mark}", argv[index + 1])

    def inputs_for(self, flag: str, value: str | None = None) -> list[str]:
        out = []
        for argv, stdin in self.calls:
            if flag in argv and (value is None or value in argv) and stdin is not None:
                out.append(stdin)
        return out


def _window(policy, grant, now=NOW) -> RecoveryWindow:
    from ownmesh_guards.grants import verify_grant
    from ownmesh_guards.recovery import make_recovery_window

    return make_recovery_window(verify_grant(grant, policy, now=now))


# --------------------------------------------------------------------------- plans
def test_linux_recovery_plan_dry_run_contains_timeout_mark_and_teardown(linux_policy, grant_factory, tmp_path: Path) -> None:
    grant = grant_factory(linux_policy)
    plan = build_recovery_plan(grant, linux_policy, now=NOW, dry_run=True)
    assert plan["kind"] == "recovery" and plan["platform"] == "linux"
    assert plan["dry_run"] is True and plan["applied"] is False
    assert plan["default_policy"]["rescue_endpoint"]["allowed"] is True
    assert plan["default_policy"]["rescue_endpoint"]["temporary"] is True
    assert plan["window"]["expires_at"] == "2026-06-01T00:02:00Z"
    assert plan["window"]["kernel_timeout_seconds"] == 60
    assert plan["nft"]["expires_at_epoch"] == 1780272120
    assert plan["nft"]["absolute_time_guard"] == "meta time < 1780272120"
    assert plan["window"]["mark"] == f"0x{recovery_mark(grant['nonce']):08x}"
    assert plan["nonce"]["consumed"] is False and plan["nonce"]["dry_run_does_not_consume"] is True
    nft = plan["nft"]
    assert "flags timeout;" in nft["ruleset"] and "timeout 60s;" in nft["ruleset"]
    assert "meta time < 1780272120" in nft["ruleset"]
    assert "elements = { 100.64.0.10 . 22 };" in nft["ruleset"]
    assert "ct direction reply" in nft["ruleset"] and "ct state" not in nft["ruleset"]
    assert "ownmesh-guard-recovery-expired-marked-drop" in nft["expiry_mark_drop_ruleset"]
    assert "recovery_allow" not in nft["expiry_mark_drop_ruleset"]
    assert "recovery_allow" not in nft["baseline_ruleset"]
    assert nft["commands"]["poll_connections"] == [
        "conntrack",
        "-L",
        "-f",
        "ipv4",
        "-m",
        str(recovery_mark(grant["nonce"])),
    ]
    assert nft["commands"]["delete_marked"] == [
        "conntrack",
        "-D",
        "-f",
        "ipv4",
        "-m",
        str(recovery_mark(grant["nonce"])),
    ]
    assert plan["teardown_plan"]["tracking"] == nft["commands"]["poll_connections"]
    assert plan["teardown_plan"]["udp"]["instant_teardown_claimed"] is False
    assert plan["wfp"] is None
    assert any("VERIFIED" in line for line in plan["summary"])
    assert any("nonce NOT consumed" in line for line in plan["summary"])


def test_linux_recovery_plan_does_not_inflate_subsecond_window(linux_policy, grant_factory) -> None:
    grant = grant_factory(linux_policy)
    # 0.5s remaining: verify_grant accepts now < expires_at, but the plan must not
    # round the window up to a full second.
    with pytest.raises(GuardError) as exc:
        build_recovery_plan(grant, linux_policy, now=datetime(2026, 6, 1, 0, 1, 59, 500000, tzinfo=UTC))
    assert exc.value.code == RECOVERY_WINDOW_TOO_SHORT
    # 1.5s remaining floors to a 1s kernel timeout; the absolute meta time guard
    # still cuts traffic exactly at expires_at.
    plan = build_recovery_plan(grant, linux_policy, now=datetime(2026, 6, 1, 0, 1, 58, 500000, tzinfo=UTC))
    assert plan["window"]["remaining_seconds"] == pytest.approx(1.5)
    assert plan["window"]["kernel_timeout_seconds"] == 1
    assert "timeout 1s;" in plan["nft"]["ruleset"]
    assert "meta time < 1780272120" in plan["nft"]["ruleset"]


def test_windows_recovery_plan_uses_dynamic_session_and_teardown(windows_policy, grant_factory) -> None:
    grant = grant_factory(windows_policy)
    plan = build_recovery_plan(grant, windows_policy, now=NOW, dry_run=True)
    wfp = plan["wfp"]
    assert plan["platform"] == "windows" and plan["nft"] is None
    assert wfp["kind"] == "windows-wfp-recovery-dynamic"
    assert wfp["dynamic_session"]["dynamic"] is True
    assert wfp["dynamic_session"]["session_flags"] == "FWPM_SESSION_FLAG_DYNAMIC"
    assert wfp["dynamic_session"]["persistent_objects_created"] is False
    assert len(wfp["filters"]) == 2
    for filt in wfp["filters"]:
        assert filt["persistent"] is False and filt["session"] == "dynamic"
        assert filt["action"] == "FWP_ACTION_PERMIT"
        assert filt["provider_key"] == wfp["dynamic_session"]["provider_key"]
        fields = {c["field"] for c in filt["conditions"]}
        assert fields == {
            "FWPM_CONDITION_ALE_APP_ID",
            "FWPM_CONDITION_IP_REMOTE_ADDRESS",
            "FWPM_CONDITION_IP_REMOTE_PORT",
            "FWPM_CONDITION_IP_PROTOCOL",
        }
    teardown = wfp["teardown_plan"]
    assert teardown["tcp_connection_tracking"]["enumeration_api"].startswith("GetExtendedTcpTable")
    assert teardown["tcp_connection_tracking"]["ipv4_teardown"]["api"] == "SetTcpEntry"
    assert "MIB_TCP_STATE_DELETE_TCB" in teardown["tcp_connection_tracking"]["ipv4_teardown"]["state"]
    assert teardown["tcp_connection_tracking"]["ipv6_teardown"]["verification_required"] is True
    assert teardown["udp_residual"]["instant_teardown_claimed"] is False
    assert "FwpmEngineClose0" in teardown["order"][0]


def test_recovery_plan_rejects_expired_and_non_active_key(linux_policy, grant_factory) -> None:
    grant = grant_factory(linux_policy)
    with pytest.raises(GuardError) as exc:
        build_recovery_plan(grant, linux_policy, now=NOW + timedelta(minutes=1))
    assert exc.value.code == GRANT_EXPIRED
    with pytest.raises(GuardError) as exc2:
        build_recovery_plan(grant, linux_policy, now=NOW, key_status="verify_only")
    assert exc2.value.code == GRANT_KEY_NOT_ACTIVE


# --------------------------------------------------------------------------- supervisor
def test_supervisor_tracks_connections_and_tears_down_at_expiry(tmp_path: Path, linux_policy, grant_factory) -> None:
    window = _window(linux_policy, grant_factory(linux_policy))
    a, b, c = conn(sport=50001), conn(sport=50002), conn(sport=50003)
    adapter = FakeAdapter(poll_script=[[a], [a, b], [c]])
    audit = AuditLogger(tmp_path / "audit.jsonl")
    cleared: list[str] = []
    supervisor = ExpirySupervisor(
        adapter, window, policy_fingerprint=lambda: linux_policy.fingerprint, audit=audit,
        clear_active_state=lambda: cleared.append("cleared"),
    )
    supervisor.start(NOW)
    first = supervisor.tick(NOW + timedelta(seconds=10))
    assert first["event"] == "poll" and first["tracked_count"] == 1
    second = supervisor.tick(NOW + timedelta(seconds=20))
    assert second["tracked_count"] == 2
    # At expires_at: final sweep catches c, allow is revoked BEFORE teardown/finish.
    summary = supervisor.tick(window.expires_at)
    assert summary["event"] == "finalized" and summary["ok"] is True
    assert summary["reason"] == "expired"
    assert summary["tracked_count"] == 3
    assert adapter.events == ["begin", "poll", "poll", "revoke", "poll", "teardown", "finish"]
    assert adapter.teardown_allow_state is False  # allow removed before teardown
    tracked_ports = sorted(e["sport"] for e in adapter.tracked_seen[0])
    assert tracked_ports == [50001, 50002, 50003]
    assert cleared == ["cleared"]
    assert summary["phases"] == ["allow_installed", "allow_revoked", "connections_torn_down", "baseline_restored", "state_cleared"]
    events = [e["event"] for e in audit.read_events()]
    assert events == [
        "recovery_starting",
        "recovery_started",
        "recovery_teardown_complete",
    ]
    complete = audit.read_events()[-1]
    assert complete["ok"] is True and complete["tracked_count"] == 3 and complete["nonce"] == window.nonce
    # further ticks after finalize are idempotent
    again = supervisor.tick(window.expires_at + timedelta(seconds=5))
    assert again["event"] == "already_finalized"


def test_supervisor_udp_entries_are_tracked_and_residual_reported(linux_policy, grant_factory) -> None:
    window = _window(linux_policy, grant_factory(linux_policy))
    tcp, udp = conn(proto="tcp"), conn(proto="udp", dport=22, sport=41000)
    adapter = FakeAdapter(poll_script=[[udp], [tcp]])
    supervisor = ExpirySupervisor(adapter, window, policy_fingerprint=lambda: window.policy_sha256)
    supervisor.start(NOW)
    supervisor.tick(NOW + timedelta(seconds=5))
    summary = supervisor.tick(window.expires_at)
    assert summary["ok"] is True
    tracked = adapter.tracked_seen[0]
    assert {e["proto"] for e in tracked} == {"tcp", "udp"}
    assert summary["udp_residual"]["instant_teardown_claimed"] is False
    assert summary["teardown"]["tracked_udp"][0]["sport"] == 41000


def test_supervisor_policy_fingerprint_change_revokes_immediately(tmp_path: Path, linux_policy, grant_factory) -> None:
    window = _window(linux_policy, grant_factory(linux_policy))
    adapter = FakeAdapter()
    audit = AuditLogger(tmp_path / "audit.jsonl")
    cleared: list[bool] = []
    current = {"fp": linux_policy.fingerprint}
    supervisor = ExpirySupervisor(
        adapter, window, policy_fingerprint=lambda: current["fp"], audit=audit, clear_active_state=lambda: cleared.append(True)
    )
    supervisor.start(NOW)
    current["fp"] = "f" * 64  # simulated policy reinstall during recovery
    summary = supervisor.tick(NOW + timedelta(seconds=5))
    assert summary["ok"] is True and summary["reason"] == "policy_changed"
    assert adapter.events == ["begin", "revoke", "poll", "teardown", "finish"]
    assert cleared == [True]
    names = [e["event"] for e in audit.read_events()]
    assert "recovery_policy_changed" in names and names[-1] == "recovery_teardown_complete"


@pytest.mark.parametrize("failure", ["revoke", "teardown", "finish"])
def test_supervisor_failure_paths_keep_fail_closed_state(linux_policy, grant_factory, failure) -> None:
    window = _window(linux_policy, grant_factory(linux_policy))
    kwargs = {f"{failure}_fail": True}
    adapter = FakeAdapter(poll_script=[[conn()]], **kwargs)
    cleared: list[bool] = []
    supervisor = ExpirySupervisor(adapter, window, policy_fingerprint=lambda: window.policy_sha256, clear_active_state=lambda: cleared.append(True))
    supervisor.start(NOW)
    supervisor.tick(NOW + timedelta(seconds=5))
    summary = supervisor.tick(window.expires_at)
    assert summary["ok"] is False
    assert summary["errors"][0]["phase"] == failure
    assert cleared == []  # active marker is only cleared after every teardown step succeeds
    if failure == "revoke":
        assert adapter.events == ["begin", "poll", "revoke"]
    elif failure == "teardown":
        assert adapter.events == ["begin", "poll", "revoke", "poll", "teardown"]
    else:
        assert adapter.events == ["begin", "poll", "revoke", "poll", "teardown", "finish"]


def test_supervisor_run_loop_with_injected_clock(linux_policy, grant_factory) -> None:
    window = _window(linux_policy, grant_factory(linux_policy))
    adapter = FakeAdapter(poll_script=[[conn()]])
    times = [NOW, NOW + timedelta(seconds=30), NOW + timedelta(seconds=60)]
    slept: list[float] = []
    supervisor = ExpirySupervisor(adapter, window, policy_fingerprint=lambda: window.policy_sha256, poll_interval_s=1.0)
    summary = supervisor.run(now_fn=lambda: times.pop(0), sleep_fn=slept.append)
    assert summary["ok"] is True and summary["reason"] == "expired"
    assert slept == [1.0]  # slept between the first poll and expiry tick
    assert adapter.events[0] == "begin" and adapter.events[-1] == "finish"


def test_supervisor_run_after_prepare_start_does_not_restart(linux_policy, grant_factory) -> None:
    window = _window(linux_policy, grant_factory(linux_policy))
    adapter = FakeAdapter()
    supervisor = ExpirySupervisor(adapter, window, policy_fingerprint=lambda: window.policy_sha256)
    supervisor.start(NOW)
    times = iter([NOW + timedelta(seconds=10), window.expires_at])
    summary = supervisor.run(now_fn=lambda: next(times), sleep_fn=lambda _: None)
    assert summary["ok"] is True and summary["reason"] == "expired"
    assert adapter.events.count("begin") == 1
    assert adapter.events[-1] == "finish"


# --------------------------------------------------------------------------- Linux adapter + apply path
def test_linux_adapter_real_command_plan_with_fake_runner(linux_policy, grant_factory) -> None:
    window = _window(linux_policy, grant_factory(linux_policy))
    events: list[str] = []
    runner = FakeLinuxRunner(events=events)
    runner.conntrack_output = tcp_conntrack_line()
    sockets = FakeRecoverySockets(runner=runner, events=events)
    adapter = LinuxRecoveryAdapter(
        linux_policy, runner=runner, nft="nft", conntrack="conntrack", sockets=sockets
    )
    adapter.preflight(window)
    supervisor = ExpirySupervisor(adapter, window, policy_fingerprint=lambda: window.policy_sha256)
    summary = supervisor.run(now_fn=iter([NOW, NOW + timedelta(seconds=30), window.expires_at]).__next__, sleep_fn=lambda _: None)
    assert summary["ok"] is True
    assert summary["tracked_count"] == 1 and summary["teardown"]["marked_deleted"] is True
    assert summary["teardown"]["tcp_sockets_closed"] == 1
    assert sockets.snapshots == [window]
    assert sockets.snapshot_runner_calls == [0]  # snapshot is taken before installing the allow
    assert len(sockets.close_calls) == 1 and sockets.close_calls[0][0] == window
    assert [entry["sport"] for entry in sockets.close_calls[0][1]] == [50000]

    argvs = [c[0] for c in runner.calls]
    # snapshot; begin check+apply; tick poll; revoke check+apply; final sweep; close; delete; verify; finish check+apply
    assert argvs[0] == ["nft", "--check", "--file", "-"]
    assert argvs[1] == ["nft", "-f", "-"]
    install_rules = runner.calls[1][1]
    assert "elements = { 100.64.0.10 . 22 };" in install_rules and "ct mark set" in install_rules
    list_argv = ["conntrack", "-L", "-f", "ipv4", "-m", str(window.mark)]
    delete_argv = ["conntrack", "-D", "-f", "ipv4", "-m", str(window.mark)]
    assert list_argv in argvs
    # One tick poll, one post-revoke final sweep and one post-delete verification only.
    assert argvs.count(list_argv) == 3
    assert delete_argv in argvs
    conntrack_argvs = [argv for argv in argvs if argv[0] == "conntrack"]
    assert conntrack_argvs and all(
        argv[argv.index("-f") + 1] == "ipv4" and "ipv6" not in argv for argv in conntrack_argvs
    )
    delete_idx = argvs.index(delete_argv)
    revoke_apply_idx = max(i for i, a in enumerate(argvs[:delete_idx]) if a == ["nft", "-f", "-"])
    revoke_rules = runner.calls[revoke_apply_idx][1]
    assert f"ct mark {window.mark_hex} drop" in revoke_rules and "recovery_allow" not in revoke_rules
    delete_event = "cmd:conntrack -D -f ipv4 -m " + str(window.mark)
    assert events[0] == "snapshot"
    assert events.index("snapshot") < events.index("cmd:nft --check --file -")
    assert events.index("close_marked") < events.index(delete_event)
    final_rules = runner.calls[-1][1]
    assert "recovery_allow" not in final_rules and "recovery-expired-marked-drop" not in final_rules
    assert "ct direction reply accept" in final_rules
    assert adapter.phases == [
        "recovery_allow_installed",
        "recovery_allow_revoked_mark_drop_active",
        "marked_conntrack_deleted",
        "baseline_restored",
    ]


def test_linux_adapter_ipv6_window_uses_only_ipv6_family_for_conntrack(
    policy_factory, grant_factory
) -> None:
    policy = policy_factory("linux", rescue={"ip": "fd00::10", "port": 443})
    window = _window(policy, grant_factory(policy))
    assert window.family == "ipv6"
    runner = FakeLinuxRunner()
    runner.conntrack_output = tcp_conntrack_line(
        src="fd00::2", dst="fd00::10", sport=50000, dport=443
    )
    sockets = FakeRecoverySockets(runner=runner)
    adapter = LinuxRecoveryAdapter(
        policy, runner=runner, nft="nft", conntrack="conntrack", sockets=sockets
    )
    supervisor = ExpirySupervisor(adapter, window, policy_fingerprint=lambda: window.policy_sha256)
    summary = supervisor.run(
        now_fn=iter([NOW, NOW + timedelta(seconds=30), window.expires_at]).__next__,
        sleep_fn=lambda _: None,
    )
    assert summary["ok"] is True
    assert summary["tracked_count"] == 1 and summary["teardown"]["tcp_sockets_closed"] == 1
    list_argv = ["conntrack", "-L", "-f", "ipv6", "-m", str(window.mark)]
    delete_argv = ["conntrack", "-D", "-f", "ipv6", "-m", str(window.mark)]
    argvs = [argv for argv, _ in runner.calls]
    assert argvs.count(list_argv) == 3
    assert delete_argv in argvs
    conntrack_argvs = [argv for argv in argvs if argv[0] == "conntrack"]
    assert conntrack_argvs and all(
        argv[argv.index("-f") + 1] == "ipv6" and "ipv4" not in argv for argv in conntrack_argvs
    )
    assert runner.conntrack_list_calls == 3


@pytest.mark.parametrize("window_family", ["ipv4", "ipv6"])
def test_linux_adapter_rejects_conntrack_record_from_wrong_family(
    window_family, policy_factory, grant_factory
) -> None:
    if window_family == "ipv6":
        policy = policy_factory("linux", rescue={"ip": "fd00::10", "port": 443})
        wrong_line = tcp_conntrack_line(
            src="100.64.0.2", dst="100.64.0.10", sport=50000, dport=443
        )
    else:
        policy = policy_factory("linux")
        wrong_line = tcp_conntrack_line(
            src="fd00::2", dst="fd00::10", sport=50000, dport=22
        )
    window = _window(policy, grant_factory(policy))
    assert window.family == window_family
    runner = FakeLinuxRunner()
    runner.conntrack_output = wrong_line
    sockets = FakeRecoverySockets(runner=runner)
    adapter = LinuxRecoveryAdapter(
        policy, runner=runner, nft="nft", conntrack="conntrack", sockets=sockets
    )
    cleared: list[bool] = []
    supervisor = ExpirySupervisor(
        adapter,
        window,
        policy_fingerprint=lambda: window.policy_sha256,
        clear_active_state=lambda: cleared.append(True),
    )
    supervisor.start(NOW)
    summary = supervisor.tick(window.expires_at)
    assert summary["ok"] is False and summary["event"] == "finalized"
    assert summary["errors"][0]["phase"] == "final_sweep"
    assert summary["errors"][0]["code"] == CONNTRACK_DELETE_FAILED
    assert summary["errors"][0]["details"] == {"line": 1, "reason": "family_mismatch"}
    assert "src=" not in str(summary["errors"][0])
    assert sockets.close_calls == []
    assert cleared == []
    assert not any(argv[0] == "conntrack" and "-D" in argv for argv, _ in runner.calls)
    conntrack_argvs = [argv for argv, _ in runner.calls if argv[0] == "conntrack"]
    assert conntrack_argvs and all(
        argv[argv.index("-f") + 1] == window_family for argv in conntrack_argvs
    )


def test_linux_adapter_family_used_on_delete_retry_and_verification(
    policy_factory, grant_factory
) -> None:
    policy = policy_factory("linux", rescue={"ip": "fd00::10", "port": 443})
    window = _window(policy, grant_factory(policy))
    runner = FakeLinuxRunner()
    runner.clear_outputs_on_delete = False
    runner.conntrack_outputs = [
        tcp_conntrack_line(src="fd00::2", dst="fd00::10", sport=50001, dport=443),
        tcp_conntrack_line(src="fd00::2", dst="fd00::10", sport=50002, dport=443),
        tcp_conntrack_line(src="fd00::2", dst="fd00::10", sport=50002, dport=443),
        "",
    ]
    sockets = FakeRecoverySockets(runner=runner)
    adapter = LinuxRecoveryAdapter(
        policy, runner=runner, nft="nft", conntrack="conntrack", sockets=sockets
    )
    supervisor = ExpirySupervisor(adapter, window, policy_fingerprint=lambda: window.policy_sha256)
    supervisor.start(NOW)
    first = supervisor.tick(NOW + timedelta(seconds=10))
    assert first["tracked_count"] == 1
    summary = supervisor.tick(window.expires_at)
    assert summary["ok"] is True
    assert runner.conntrack_list_calls == 4
    conntrack_argvs = [argv for argv, _ in runner.calls if argv[0] == "conntrack"]
    list_argv = ["conntrack", "-L", "-f", "ipv6", "-m", str(window.mark)]
    delete_argv = ["conntrack", "-D", "-f", "ipv6", "-m", str(window.mark)]
    assert conntrack_argvs.count(list_argv) == 4
    assert conntrack_argvs.count(delete_argv) == 2
    assert all(argv[argv.index("-f") + 1] == "ipv6" for argv in conntrack_argvs)


def test_linux_adapter_keeps_mark_drop_guard_when_conntrack_delete_fails(linux_policy, grant_factory) -> None:
    window = _window(linux_policy, grant_factory(linux_policy))
    runner = FakeLinuxRunner()
    runner.conntrack_output = tcp_conntrack_line()
    runner.fail_conntrack_delete = True
    sockets = FakeRecoverySockets()
    adapter = LinuxRecoveryAdapter(
        linux_policy, runner=runner, nft="nft", conntrack="conntrack", sockets=sockets
    )
    cleared: list[bool] = []
    supervisor = ExpirySupervisor(adapter, window, policy_fingerprint=lambda: window.policy_sha256, clear_active_state=lambda: cleared.append(True))
    supervisor.start(NOW)
    summary = supervisor.tick(window.expires_at)
    assert summary["ok"] is False
    assert summary["errors"][0]["phase"] == "teardown" and summary["errors"][0]["code"] == CONNTRACK_DELETE_FAILED
    assert cleared == []
    assert len(sockets.close_calls) == 1
    # The final nft apply was the mark-drop guard, not the baseline restore.
    nft_applies = [stdin for argv, stdin in runner.calls if argv == ["nft", "-f", "-"]]
    assert len(nft_applies) == 2
    assert "recovery_allow" not in nft_applies[-1] and f"ct mark {window.mark_hex} drop" in nft_applies[-1]
    conntrack_argvs = [argv for argv, _ in runner.calls if argv[0] == "conntrack"]
    assert conntrack_argvs and all(
        argv[argv.index("-f") + 1] == "ipv4" for argv in conntrack_argvs
    )


def test_linux_adapter_snapshot_failure_blocks_install(linux_policy, grant_factory) -> None:
    window = _window(linux_policy, grant_factory(linux_policy))
    runner = FakeLinuxRunner()
    sockets = FakeRecoverySockets(runner=runner, snapshot_fail=True)
    adapter = LinuxRecoveryAdapter(
        linux_policy, runner=runner, nft="nft", conntrack="conntrack", sockets=sockets
    )
    adapter.preflight(window)
    with pytest.raises(GuardError) as exc:
        adapter.begin(window, NOW)
    assert exc.value.code == "tcp_diag_snapshot_failed"
    assert len(sockets.snapshots) == 1
    assert runner.calls == []
    assert adapter.phases == []


@pytest.mark.parametrize(
    ("final_output", "expected_sports"),
    [
        ("", []),
        (tcp_conntrack_line(sport=50002), [50002]),
    ],
)
def test_linux_adapter_closes_only_latest_post_revoke_sweep_entries(
    linux_policy, grant_factory, final_output, expected_sports
) -> None:
    window = _window(linux_policy, grant_factory(linux_policy))
    runner = FakeLinuxRunner()
    runner.conntrack_outputs = [tcp_conntrack_line(sport=50001), final_output]
    sockets = FakeRecoverySockets()
    adapter = LinuxRecoveryAdapter(
        linux_policy, runner=runner, nft="nft", conntrack="conntrack", sockets=sockets
    )
    supervisor = ExpirySupervisor(adapter, window, policy_fingerprint=lambda: window.policy_sha256)
    supervisor.start(NOW)
    first = supervisor.tick(NOW + timedelta(seconds=10))
    assert first["tracked_count"] == 1  # stale tuple observed during the window
    summary = supervisor.tick(window.expires_at)
    assert summary["ok"] is True
    assert summary["tracked_count"] == (2 if expected_sports else 1)
    assert len(sockets.close_calls) == 1
    assert sockets.close_calls[0][0] == window
    assert [entry["sport"] for entry in sockets.close_calls[0][1]] == expected_sports
    assert runner.conntrack_list_calls == 3  # tick poll, final sweep, post-delete verify
    conntrack_argvs = [argv for argv, _ in runner.calls if argv[0] == "conntrack"]
    assert conntrack_argvs and all(
        argv[argv.index("-f") + 1] == "ipv4" for argv in conntrack_argvs
    )


def test_linux_adapter_teardown_rejects_stale_tracked_tuples(linux_policy, grant_factory) -> None:
    window = _window(linux_policy, grant_factory(linux_policy))
    runner = FakeLinuxRunner()
    sockets = FakeRecoverySockets()
    adapter = LinuxRecoveryAdapter(
        linux_policy, runner=runner, nft="nft", conntrack="conntrack", sockets=sockets
    )
    adapter.preflight(window)
    adapter.begin(window, NOW)
    adapter.revoke(window)
    with pytest.raises(GuardError) as exc:
        adapter.teardown(window, [conn(sport=50000)])
    assert exc.value.code == RECOVERY_TEARDOWN_FAILED
    assert sockets.close_calls == []
    assert not any(argv[0] == "conntrack" and "-D" in argv for argv, _ in runner.calls)
    assert adapter.phases == ["recovery_allow_installed", "recovery_allow_revoked_mark_drop_active"]
    assert f"ct mark {window.mark_hex} drop" in runner.calls[-1][1]


def test_final_sweep_failure_keeps_mark_drop_and_active_state(
    tmp_path: Path, linux_policy, grant_factory
) -> None:
    window = _window(linux_policy, grant_factory(linux_policy))
    runner = FakeLinuxRunner()
    runner.fail_conntrack_list_calls = {1}
    sockets = FakeRecoverySockets()
    adapter = LinuxRecoveryAdapter(
        linux_policy, runner=runner, nft="nft", conntrack="conntrack", sockets=sockets
    )
    audit = AuditLogger(tmp_path / "audit.jsonl")
    cleared: list[bool] = []
    supervisor = ExpirySupervisor(
        adapter,
        window,
        policy_fingerprint=lambda: window.policy_sha256,
        audit=audit,
        clear_active_state=lambda: cleared.append(True),
    )
    supervisor.start(NOW)
    summary = supervisor.tick(window.expires_at)
    assert summary["ok"] is False and summary["event"] == "finalized"
    assert summary["errors"][0]["phase"] == "final_sweep"
    assert summary["errors"][0]["code"] == CONNTRACK_UNAVAILABLE
    assert summary["errors"][0]["details"] == {"stderr": "list failed"}
    assert summary["phases"] == ["allow_installed", "allow_revoked"]
    assert cleared == []
    assert sockets.close_calls == []
    assert runner.conntrack_list_calls == 1  # no redundant pre-revoke poll at expiry
    assert not any(argv[0] == "conntrack" and "-D" in argv for argv, _ in runner.calls)
    nft_applies = [stdin for argv, stdin in runner.calls if argv == ["nft", "-f", "-"]]
    assert len(nft_applies) == 2
    assert "recovery_allow" not in nft_applies[-1] and f"ct mark {window.mark_hex} drop" in nft_applies[-1]
    events = audit.read_events()
    names = [event["event"] for event in events]
    assert "recovery_final_sweep_failed" in names and "recovery_teardown_complete" not in names
    failed = next(event for event in events if event["event"] == "recovery_final_sweep_failed")
    assert failed["reason"] == "expired" and failed["phase"] == "final_sweep"
    assert failed["error_code"] == CONNTRACK_UNAVAILABLE
    conntrack_argvs = [argv for argv, _ in runner.calls if argv[0] == "conntrack"]
    assert conntrack_argvs == [["conntrack", "-L", "-f", "ipv4", "-m", str(window.mark)]]


def test_linux_adapter_rejects_wrong_conntrack_mark_without_destroying(
    linux_policy, grant_factory
) -> None:
    window = _window(linux_policy, grant_factory(linux_policy))
    wrong_mark = window.mark ^ 1
    runner = FakeLinuxRunner()
    runner.conntrack_output = tcp_conntrack_line(mark=wrong_mark)
    sockets = FakeRecoverySockets()
    adapter = LinuxRecoveryAdapter(
        linux_policy, runner=runner, nft="nft", conntrack="conntrack", sockets=sockets
    )
    cleared: list[bool] = []
    supervisor = ExpirySupervisor(
        adapter,
        window,
        policy_fingerprint=lambda: window.policy_sha256,
        clear_active_state=lambda: cleared.append(True),
    )
    supervisor.start(NOW)
    summary = supervisor.tick(window.expires_at)
    assert summary["ok"] is False and summary["event"] == "finalized"
    assert summary["errors"][0]["phase"] == "final_sweep"
    assert summary["errors"][0]["code"] == CONNTRACK_DELETE_FAILED
    assert summary["errors"][0]["details"] == {"line": 1, "reason": "mark_mismatch"}
    assert "100.64.0.2" not in str(summary["errors"][0])
    assert "src=" not in str(summary["errors"][0])
    assert sockets.close_calls == []
    assert cleared == []
    assert runner.conntrack_list_calls == 1
    assert not any(argv[0] == "conntrack" and "-D" in argv for argv, _ in runner.calls)
    list_argv = ["conntrack", "-L", "-f", "ipv4", "-m", str(window.mark)]
    assert list_argv in [argv for argv, _ in runner.calls]
    nft_applies = [stdin for argv, stdin in runner.calls if argv == ["nft", "-f", "-"]]
    assert len(nft_applies) == 2
    assert "recovery_allow" not in nft_applies[-1] and f"ct mark {window.mark_hex} drop" in nft_applies[-1]


def test_socket_close_failure_keeps_mark_drop_and_active_state(
    tmp_path: Path, linux_policy, grant_factory
) -> None:
    grant = grant_factory(linux_policy)
    store = RecoveryStateStore(tmp_path / "state" / "recovery-state.json")
    audit = AuditLogger(tmp_path / "state" / "audit.jsonl")
    runner = FakeLinuxRunner()
    runner.conntrack_output = tcp_conntrack_line()
    sockets = FakeRecoverySockets(close_fail=True)
    adapter = LinuxRecoveryAdapter(
        linux_policy, runner=runner, nft="nft", conntrack="conntrack", sockets=sockets
    )
    session = prepare_recovery_apply(grant, linux_policy, store=store, now=NOW, audit=audit, adapter=adapter)
    summary = session.supervisor.tick(session.window.expires_at)
    assert summary["ok"] is False
    assert summary["errors"][0]["phase"] == "teardown"
    assert summary["errors"][0]["code"] == "tcp_socket_close_failed"
    assert summary["errors"][0]["details"] == {"failed": 1, "stage": "tcp_socket_close"}
    assert summary["phases"] == ["allow_installed", "allow_revoked"]
    assert len(sockets.close_calls) == 1
    assert [entry["sport"] for entry in sockets.close_calls[0][1]] == [50000]
    assert not any(argv[0] == "conntrack" and "-D" in argv for argv, _ in runner.calls)
    nft_applies = [stdin for argv, stdin in runner.calls if argv == ["nft", "-f", "-"]]
    assert len(nft_applies) == 2
    assert "recovery_allow" not in nft_applies[-1] and f"ct mark {session.window.mark_hex} drop" in nft_applies[-1]
    snapshot = store.snapshot(NOW + timedelta(minutes=2))
    assert snapshot["active_recovery"] is not None
    assert snapshot["active_recovery"]["nonce"] == grant["nonce"]
    events = audit.read_events()
    names = [event["event"] for event in events]
    assert "recovery_teardown_complete" not in names
    failed = next(event for event in events if event["event"] == "recovery_teardown_failed")
    assert failed["phase"] == "teardown" and failed["error_code"] == "tcp_socket_close_failed"
    conntrack_argvs = [argv for argv, _ in runner.calls if argv[0] == "conntrack"]
    assert conntrack_argvs == [
        ["conntrack", "-L", "-f", "ipv4", "-m", str(session.window.mark)]
    ]


def test_prepare_recovery_apply_end_to_end_with_fake_runner(tmp_path: Path, linux_policy, grant_factory) -> None:
    grant = grant_factory(linux_policy)
    store = RecoveryStateStore(tmp_path / "state" / "recovery-state.json")
    runner = FakeLinuxRunner()
    audit = AuditLogger(tmp_path / "state" / "audit.jsonl")
    sockets = FakeRecoverySockets()
    adapter = LinuxRecoveryAdapter(
        linux_policy, runner=runner, nft="nft", conntrack="conntrack", sockets=sockets
    )
    session = prepare_recovery_apply(grant, linux_policy, store=store, now=NOW, audit=audit, adapter=adapter)
    assert session.plan["applied"] is True and session.plan["nonce"]["consumed"] is True
    snapshot = store.snapshot(NOW + timedelta(seconds=1))
    assert snapshot["active_recovery"]["nonce"] == grant["nonce"]
    assert snapshot["consumed_count"] == 1
    assert session.supervisor.started is True
    # While the window is active, a fresh grant and a replay are both rejected before install.
    runner2 = FakeLinuxRunner()
    sockets2 = FakeRecoverySockets()
    adapter2 = LinuxRecoveryAdapter(
        linux_policy, runner=runner2, nft="nft", conntrack="conntrack", sockets=sockets2
    )
    with pytest.raises(GuardError) as exc:
        prepare_recovery_apply(grant, linux_policy, store=store, now=NOW + timedelta(seconds=5), adapter=adapter2)
    assert exc.value.code == NONCE_REPLAYED
    assert runner2.calls == [] and adapter2.phases == []
    assert sockets2.snapshots == []
    # Finish the active window through the supervisor, then confirm state cleared and nonce stays consumed.
    summary = session.supervisor.tick(session.window.expires_at)
    assert summary["ok"] is True
    assert store.snapshot(NOW + timedelta(minutes=3))["active_recovery"] is None
    assert store.is_consumed(grant["nonce"]) is True
    names = [e["event"] for e in audit.read_events()]
    assert "recovery_nonce_consumed" in names and "recovery_started" in names and names[-1] == "recovery_teardown_complete"


def test_prepare_recovery_apply_samples_install_clock_after_persistence(
    tmp_path: Path, linux_policy, grant_factory
) -> None:
    grant = grant_factory(linux_policy)
    store = RecoveryStateStore(tmp_path / "state" / "recovery-state.json")
    runner = FakeLinuxRunner()
    adapter = LinuxRecoveryAdapter(
        linux_policy, runner=runner, nft="nft", conntrack="conntrack", sockets=FakeRecoverySockets()
    )
    samples = iter(
        [
            NOW + timedelta(milliseconds=400),  # verification/plan: 59.6s left -> 59s floor
            NOW + timedelta(milliseconds=1800),  # after persist/audit: 58.2s left -> 58s floor
        ]
    )
    seen: list[datetime] = []

    def clock() -> datetime:
        sample = next(samples)
        seen.append(sample)
        return sample

    session = prepare_recovery_apply(grant, linux_policy, store=store, clock=clock, adapter=adapter)
    assert len(seen) == 2
    install_rules = runner.inputs_for("-f", "-")
    assert len(install_rules) == 1
    assert "timeout 58s;" in install_rules[0]
    assert "timeout 59s;" not in install_rules[0]
    assert "meta time < 1780272120" in install_rules[0]
    assert session.plan["window"]["kernel_timeout_seconds"] == 58
    assert session.plan["nft"]["kernel_timeout_seconds"] == 58
    assert session.plan["nft"]["ruleset"] == install_rules[0]
    assert session.plan["window"]["remaining_seconds"] == pytest.approx(58.2)


def test_prepare_recovery_apply_rechecks_subsecond_window_at_install(
    tmp_path: Path, linux_policy, grant_factory
) -> None:
    grant = grant_factory(linux_policy)
    store = RecoveryStateStore(tmp_path / "state" / "recovery-state.json")
    runner = FakeLinuxRunner()
    sockets = FakeRecoverySockets()
    adapter = LinuxRecoveryAdapter(
        linux_policy, runner=runner, nft="nft", conntrack="conntrack", sockets=sockets
    )
    samples = iter(
        [
            NOW + timedelta(milliseconds=58500),  # 1.5s left: plan still valid
            NOW + timedelta(milliseconds=59500),  # 0.5s left at install: refuse, never round up
        ]
    )
    with pytest.raises(GuardError) as exc:
        prepare_recovery_apply(grant, linux_policy, store=store, clock=lambda: next(samples), adapter=adapter)
    assert exc.value.code == RECOVERY_WINDOW_TOO_SHORT
    assert runner.calls == []  # no nft apply was attempted
    assert sockets.snapshots == []
    snap = store.snapshot(NOW + timedelta(seconds=60))
    assert snap["active_recovery"] is None
    assert snap["consumed_count"] == 1  # single-use nonce stays burned


def test_second_grant_rejected_while_window_active(tmp_path: Path, linux_policy, grant_factory, recovery_private) -> None:
    grant1 = grant_factory(linux_policy, nonce="11" * 16)
    grant2 = grant_factory(linux_policy, nonce="22" * 16, issued_at="2026-06-01T00:00:30Z", expires_at="2026-06-01T00:02:30Z")
    store = RecoveryStateStore(tmp_path / "state" / "recovery-state.json")
    adapter1 = FakeAdapter()
    prepare_recovery_apply(grant1, linux_policy, store=store, now=NOW, adapter=adapter1)
    adapter2 = FakeAdapter()
    with pytest.raises(GuardError) as exc:
        prepare_recovery_apply(grant2, linux_policy, store=store, now=NOW + timedelta(seconds=10), adapter=adapter2)
    assert exc.value.code == RECOVERY_ALREADY_ACTIVE
    assert adapter2.events == [] and adapter2.preflight_called is True
    # A different nonce after expiry is accepted once the old window was cleared.
    store.clear_active()
    adapter3 = FakeAdapter()
    session = prepare_recovery_apply(grant2, linux_policy, store=store, now=NOW + timedelta(seconds=89), adapter=adapter3)
    assert session.plan["applied"] is True
    assert session.window.nonce == "22" * 16


def test_prepare_recovery_apply_install_failure_burns_nonce_and_clears_active(tmp_path: Path, linux_policy, grant_factory) -> None:
    grant = grant_factory(linux_policy)
    store = RecoveryStateStore(tmp_path / "state" / "recovery-state.json")
    audit = AuditLogger(tmp_path / "state" / "audit.jsonl")
    adapter = FakeAdapter(begin_fail=True)
    with pytest.raises(GuardError) as exc:
        prepare_recovery_apply(grant, linux_policy, store=store, now=NOW, audit=audit, adapter=adapter)
    assert exc.value.code == NFT_APPLY_FAILED
    snap = store.snapshot(NOW + timedelta(seconds=1))
    assert snap["active_recovery"] is None
    assert snap["consumed_count"] == 1
    events = [e["event"] for e in audit.read_events()]
    assert "recovery_nonce_consumed" in events and "recovery_install_failed" in events
    with pytest.raises(GuardError) as exc2:
        prepare_recovery_apply(grant, linux_policy, store=store, now=NOW + timedelta(seconds=2), adapter=FakeAdapter())
    assert exc2.value.code == NONCE_REPLAYED


def test_prepare_recovery_apply_audit_failure_after_consume_releases_active_marker(tmp_path: Path, linux_policy, grant_factory) -> None:
    grant = grant_factory(linux_policy)
    store = RecoveryStateStore(tmp_path / "state" / "recovery-state.json")

    class FailingAudit:
        def __init__(self):
            self.events: list[str] = []

        def append(self, event, *, now=None, **fields):
            self.events.append(event)
            if event == "recovery_nonce_consumed":
                raise GuardError("audit_unavailable", "injected audit failure")

    adapter = FakeAdapter()
    audit = FailingAudit()
    with pytest.raises(GuardError) as exc:
        prepare_recovery_apply(grant, linux_policy, store=store, now=NOW, audit=audit, adapter=adapter)
    assert exc.value.code == "audit_unavailable"
    assert adapter.events == []  # no allow installed
    snap = store.snapshot(NOW + timedelta(seconds=1))
    assert snap["active_recovery"] is None
    assert snap["consumed_count"] == 1
    assert audit.events == ["recovery_nonce_consumed"]


def test_prepare_recovery_apply_windows_blocked_before_nonce_consumed(tmp_path: Path, windows_policy, grant_factory) -> None:
    grant = grant_factory(windows_policy)
    store = RecoveryStateStore(tmp_path / "state" / "recovery-state.json")
    with pytest.raises(GuardError) as exc:
        prepare_recovery_apply(grant, windows_policy, store=store, now=NOW)
    assert exc.value.code == WFP_NATIVE_RECOVERY_UNVERIFIED
    assert not store.path.exists()
    assert store.snapshot(NOW)["consumed_count"] == 0
    with pytest.raises(GuardError) as exc2:
        UnavailableWindowsRecoveryAdapter().preflight(None)
    assert exc2.value.code == WFP_NATIVE_RECOVERY_UNVERIFIED


def test_prepare_recovery_apply_linux_missing_nft_before_nonce(monkeypatch, tmp_path: Path, linux_policy, grant_factory) -> None:
    import ownmesh_guards.nftables as nft_mod

    monkeypatch.setattr(nft_mod.shutil, "which", lambda name: None)
    grant = grant_factory(linux_policy)
    store = RecoveryStateStore(tmp_path / "state" / "recovery-state.json")
    with pytest.raises(GuardError) as exc:
        prepare_recovery_apply(
            grant, linux_policy, store=store, now=NOW, sockets=FakeRecoverySockets()
        )
    assert exc.value.code == NFT_UNAVAILABLE
    assert not store.path.exists()
