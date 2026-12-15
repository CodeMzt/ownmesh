from __future__ import annotations

import json
import re
from datetime import timedelta

import pytest
from conftest import NONCE, NOW

from ownmesh_guards.errors import (
    CONNTRACK_DELETE_FAILED,
    NFT_APPLY_FAILED,
    NFT_CHECK_FAILED,
    RECOVERY_WINDOW_TOO_SHORT,
    RULESET_INVALID,
    GuardError,
)
from ownmesh_guards.grants import verify_grant
from ownmesh_guards.models import RecoveryWindow, recovery_mark
from ownmesh_guards.nftables import (
    CompletedCommand,
    apply_ruleset_atomic,
    check_ruleset,
    delete_marked_connections,
    list_marked_connections,
    parse_conntrack_output,
    remaining_timeout_seconds,
    render_baseline_ruleset,
    render_cleanup_ruleset,
    render_expiry_drop_ruleset,
    render_recovery_ruleset,
    render_runtime_ruleset,
    validate_ruleset_text,
)
from ownmesh_guards.planner import build_plan
from ownmesh_guards.recovery import make_recovery_window
from ownmesh_guards.timeutil import utc_epoch_seconds


def _window(policy, grant_factory) -> RecoveryWindow:
    grant = grant_factory(policy)
    verified = verify_grant(grant, policy, now=NOW)
    return make_recovery_window(verified)


def test_baseline_contains_table_chain_gate_loopback_interfaces_reply_drop(linux_policy) -> None:
    text = render_baseline_ruleset(linux_policy)
    assert "table inet ownmesh_guard {" in text
    assert "\ntable inet ownmesh_guard\n" in text
    assert "\ndelete table inet ownmesh_guard\n" in text
    assert "chain output {" in text
    assert "type filter hook output priority filter; policy accept;" in text
    assert "meta skuid != 1000 return" in text
    assert 'oifname "lo" accept' in text
    assert 'oifname "ownmesh0" accept' in text
    assert 'oifname "tun0" accept' in text
    assert "ip daddr 100.64.0.10 tcp dport 22 drop" in text
    assert "ip daddr 100.64.0.10 udp dport 22 drop" in text
    assert "ownmesh-guard-rescue-default-deny" in text
    assert "ct direction reply accept" in text
    assert 'counter drop comment "ownmesh-guard-default-drop";' in text
    # order: gate -> loopback/interfaces -> reply -> default drop
    assert text.index("meta skuid != 1000") < text.index('oifname "lo"') < text.index("ct direction reply") < text.index("ownmesh-guard-default-drop")
    validate_ruleset_text(text)


def test_baseline_never_uses_broad_state_accepts_or_global_flush(linux_policy) -> None:
    text = render_baseline_ruleset(linux_policy)
    for forbidden in ("ct state", "established", "related", "flush ruleset", "flush table", "iif", "accept"):
        if forbidden == "accept":
            continue
        assert forbidden not in text.lower()
    assert not re.search(r"ct\s+state", text, re.IGNORECASE)
    # Default rescue endpoint is explicitly denied and never an accept rule; the deny is
    # placed before loopback/interface/reply accepts so allowed paths cannot bypass it.
    assert not re.search(r"100\.64\.0\.10[^;\n]*accept", text, re.IGNORECASE)
    assert not re.search(r"accept[^;\n]*100\.64\.0\.10", text, re.IGNORECASE)
    deny_pos = text.index("ip daddr 100.64.0.10 tcp dport 22 drop")
    assert text.index("meta skuid != 1000") < deny_pos < text.index('oifname "lo" accept') < text.index("ct direction reply accept")
    # plan text explicitly states rescue blocked by default
    plan = build_plan(linux_policy, now=NOW)
    assert plan["default_policy"]["rescue_endpoint"]["allowed"] is False
    assert plan["default_policy"]["rescue_endpoint"]["status"] == "BLOCKED"
    assert "BLOCKED" in plan["ruleset"]


def test_baseline_loopback_can_be_disabled_and_interfaces_empty(policy_factory) -> None:
    policy = policy_factory("linux", allow_loopback=False, interfaces=[])
    text = render_baseline_ruleset(policy)
    assert 'oifname "lo"' not in text
    assert "ct direction reply accept" in text
    assert 'counter drop comment "ownmesh-guard-default-drop";' in text
    validate_ruleset_text(text)


def test_other_uids_are_explicitly_unaffected(policy_factory) -> None:
    policy = policy_factory("linux", subjects=[1000, 1001, 65534], rescue={"subject": 1000})
    text = render_baseline_ruleset(policy)
    gate = [line.strip() for line in text.splitlines() if line.strip().startswith("meta skuid") and "return" in line][0]
    assert gate.startswith("meta skuid != 1000 meta skuid != 1001 meta skuid != 65534 return")
    # The gate precedes every accept and drop rule, so other UIDs return to the
    # base-chain accept policy before any guard verdict.
    first_accept = text.index('oifname "lo" accept')
    assert text.index(gate) < first_accept
    # A recovery allow for one UID is still scoped by skuid and sits behind the gate.
    plan = build_plan(policy, now=NOW)
    assert plan["default_policy"]["other_subjects"].startswith("other UIDs are unaffected")


def test_baseline_is_atomic_and_only_touches_own_table(linux_policy) -> None:
    text = render_baseline_ruleset(linux_policy)
    tables = re.findall(r"^\s*(?:delete\s+)?table\s+(\S+)\s+(\S+)", text, re.MULTILINE)
    assert tables, "expected table declarations"
    assert all((family, name.rstrip("{").strip()) == ("inet", "ownmesh_guard") for family, name in tables)
    assert "flush" not in text.lower()
    own_table_lines = re.findall(r"^(?:table inet ownmesh_guard|delete table inet ownmesh_guard)", text, re.MULTILINE)
    assert len(own_table_lines) == 3  # declare, delete, block


def test_cleanup_ruleset_only_deletes_guard_table() -> None:
    text = render_cleanup_ruleset()
    assert "table inet ownmesh_guard" in text
    assert "delete table inet ownmesh_guard" in text
    assert "flush" not in text.lower()
    assert "ownmesh0" not in text
    validate_ruleset_text(text)


def test_recovery_ruleset_has_timeout_set_ct_mark_and_accept_only_for_rescue(linux_policy, grant_factory) -> None:
    window = _window(linux_policy, grant_factory)
    now = NOW
    text = render_recovery_ruleset(linux_policy, window, now=now)
    assert "set recovery_allow {" in text
    assert "type ipv4_addr . inet_service;" in text
    assert "flags timeout;" in text
    assert "timeout 60s;" in text  # expires 00:02:00, now 00:01:00 exactly 60s
    assert "elements = { 100.64.0.10 . 22 };" in text
    assert window.mark_hex in text
    assert f"ct mark set {window.mark_hex} accept" in text
    expires_epoch = utc_epoch_seconds(window.expires_at)
    assert expires_epoch == 1780272120
    assert f"meta time < {expires_epoch}" in text
    assert 'meta time < "' not in text  # numeric UTC epoch, never local-date text parsing
    allow_rule_lines = [
        line.strip()
        for line in text.splitlines()
        if "ownmesh-guard-recovery-allow" in line and not line.lstrip().startswith("#")
    ]
    assert len(allow_rule_lines) == 2
    assert all(f"meta time < {expires_epoch}" in line for line in allow_rule_lines)
    assert all("meta skuid 1000 " in line for line in allow_rule_lines)
    assert all("ip daddr . " in line for line in allow_rule_lines)
    assert any("tcp dport @recovery_allow" in line for line in allow_rule_lines)
    assert any("udp dport @recovery_allow" in line for line in allow_rule_lines)
    # Recovery allow rules are rendered before the explicit rescue default-deny.
    assert text.index("ownmesh-guard-recovery-allow-tcp") < text.index("ownmesh-guard-rescue-default-deny")
    assert text.count("ownmesh-guard-rescue-default-deny") == 2
    assert "meta skuid 1000 meta time < 1780272120 ip daddr . tcp dport @recovery_allow ct mark set" in text
    assert "meta skuid 1000 meta time < 1780272120 ip daddr . udp dport @recovery_allow ct mark set" in text
    assert "ownmesh-guard-recovery-allow-tcp" in text
    assert "ownmesh-guard-recovery-allow-udp" in text
    assert "ct direction reply accept" in text
    assert text.count("ownmesh-guard-recovery-allow") == 2
    # Only two accept rules mention the rescue destination, both scoped by subject + set.
    assert not re.search(r"^[^#\n]*ip daddr 100\.64\.0\.10[^@\n]*accept", text, re.MULTILINE)
    validate_ruleset_text(text)
    # Kernel set timeout rounds down and never exceeds the remaining window.
    later = now + timedelta(seconds=1, milliseconds=900)
    text_later = render_recovery_ruleset(linux_policy, window, now=later)
    assert "timeout 58s;" in text_later
    assert "meta time < 1780272120" in text_later


def test_recovery_ruleset_timeout_bounds_and_expiry(linux_policy, grant_factory) -> None:
    window = _window(linux_policy, grant_factory)
    with pytest.raises(GuardError) as exc:
        render_recovery_ruleset(linux_policy, window, now=window.expires_at)
    assert exc.value.code == RECOVERY_WINDOW_TOO_SHORT
    # Less than one full second remaining is never rounded up to a 1s allow window.
    with pytest.raises(GuardError) as exc_short:
        render_recovery_ruleset(linux_policy, window, now=window.expires_at - timedelta(milliseconds=200))
    assert exc_short.value.code == RECOVERY_WINDOW_TOO_SHORT
    with pytest.raises(GuardError) as exc_direct:
        remaining_timeout_seconds(window, window.expires_at - timedelta(milliseconds=1))
    assert exc_direct.value.code == RECOVERY_WINDOW_TOO_SHORT
    # Exactly one second remaining renders a 1s timeout plus the absolute expiry guard.
    text = render_recovery_ruleset(linux_policy, window, now=window.expires_at - timedelta(seconds=1))
    assert "timeout 1s;" in text
    assert "meta time < 1780272120" in text
    assert remaining_timeout_seconds(window, window.expires_at - timedelta(seconds=1)) == 1
    assert remaining_timeout_seconds(window, window.expires_at - timedelta(milliseconds=1200)) == 1


def test_recovery_ruleset_ipv6_uses_ip6_and_v6_set(policy_factory, grant_factory) -> None:
    policy = policy_factory("linux", rescue={"ip": "fd00::10"})
    window = _window(policy, grant_factory)
    text = render_recovery_ruleset(policy, window, now=NOW)
    assert "type ipv6_addr . inet_service;" in text
    assert "elements = { fd00::10 . 22 };" in text
    assert "meta skuid 1000 meta time < 1780272120 ip6 daddr . tcp dport @recovery_allow" in text
    assert "ip daddr" not in text
    assert window.family == "ipv6"
    validate_ruleset_text(text)


def test_expiry_drop_ruleset_removes_allow_and_drops_mark_before_reply(linux_policy, grant_factory) -> None:
    window = _window(linux_policy, grant_factory)
    text = render_expiry_drop_ruleset(linux_policy, window.mark)
    assert "recovery_allow" not in text
    assert "ct mark set" not in text
    assert f"ct mark {window.mark_hex} drop" in text
    assert "ownmesh-guard-recovery-expired-marked-drop" in text
    assert "ct direction reply accept" in text
    # mark drop must precede loopback/interface/reply accepts and be behind the UID gate.
    gate_pos = text.index("meta skuid != 1000 return")
    drop_pos = text.index(f"ct mark {window.mark_hex} drop")
    assert gate_pos < drop_pos < text.index('oifname "lo" accept') < text.index("ct direction reply accept")
    assert "100.64.0.10 . 22" not in text
    validate_ruleset_text(text)


def test_runtime_ruleset_rejects_allow_plus_expired(linux_policy, grant_factory) -> None:
    window = _window(linux_policy, grant_factory)
    with pytest.raises(GuardError) as exc:
        render_runtime_ruleset(linux_policy, recovery=window, expired_mark=window.mark, now=NOW)
    assert exc.value.code == RULESET_INVALID


def test_runtime_ruleset_rejects_window_from_other_policy(linux_policy, policy_factory, grant_factory) -> None:
    other = policy_factory("linux", device="workstation-2")
    window = _window(linux_policy, grant_factory)
    with pytest.raises(GuardError) as exc:
        render_recovery_ruleset(other, window, now=NOW)
    assert exc.value.code == RULESET_INVALID


def test_mark_is_deterministic_and_namespaced() -> None:
    mark = recovery_mark(NONCE)
    assert mark == recovery_mark(NONCE)
    assert mark & 0xFF000000 == 0x4F000000
    assert recovery_mark("ff" * 16) != mark


@pytest.mark.parametrize(
    "bad_text,fragment",
    [
        ("table inet ownmesh_guard {\n    chain output {\n", "unbalanced braces"),
        ("table inet other {\n}\n", "outside dedicated guard table"),
        ("flush ruleset\n", "global flush"),
        ("table inet ownmesh_guard {\n    chain output {\n        ct state established,related accept;\n    }\n}\n", "ct state"),
        ("table inet ownmesh_guard {\n    chain output {\n        type filter hook output priority 0;\n", "unbalanced braces"),
        ("table inet ownmesh_guard {\n    chain output {\n        meta skuid 1000 accept\n    }\n}\n", "not terminated"),
        ("table inet ownmesh_guard {\n    chain output {\n        meta skuid 1000 accept;\n", "unbalanced braces"),
        ("inet ownmesh_guard\n", "outside dedicated guard table"),
        ("table inet ownmesh_guard {\n    chain output {\n        oifname \"lo accept;\n    }\n}\n", "unterminated quoted string"),
        ("table inet ownmesh_guard {\n    chain output {\n        iifname \"eth0\" accept;\n    }\n}\n", "input interface"),
    ],
)
def test_validate_ruleset_text_rejects_bad_structure(bad_text: str, fragment: str) -> None:
    with pytest.raises(GuardError) as exc:
        validate_ruleset_text(bad_text)
    assert exc.value.code == RULESET_INVALID
    assert fragment in exc.value.message.lower() or any(fragment in e.lower() for e in exc.value.details.get("errors", []))


def test_check_and_apply_ruleset_command_sequence(linux_policy) -> None:
    rules = render_baseline_ruleset(linux_policy)
    calls: list[tuple[list[str], str | None]] = []

    def runner(argv, *, input_text=None, timeout=15.0):
        calls.append((list(argv), input_text))
        return CompletedCommand(argv=list(argv), returncode=0)

    executed = apply_ruleset_atomic(rules, runner=runner, nft="nft")
    assert calls[0][0] == ["nft", "--check", "--file", "-"]
    assert calls[1][0] == ["nft", "-f", "-"]
    assert calls[0][1] == rules and calls[1][1] == rules
    assert executed == [["nft", "--check", "--file", "-"], ["nft", "-f", "-"]]


def test_check_failure_prevents_apply_and_apply_failure_is_reported(linux_policy) -> None:
    rules = render_baseline_ruleset(linux_policy)
    calls: list[list[str]] = []

    def fail_check(argv, *, input_text=None, timeout=15.0):
        calls.append(list(argv))
        return CompletedCommand(argv=list(argv), returncode=1, stderr="syntax error, unexpected newline")

    with pytest.raises(GuardError) as exc:
        apply_ruleset_atomic(rules, runner=fail_check, nft="nft")
    assert exc.value.code == NFT_CHECK_FAILED
    assert calls == [["nft", "--check", "--file", "-"]]  # apply was never attempted

    def fail_apply(argv, *, input_text=None, timeout=15.0):
        calls.append(list(argv))
        if "--check" in argv:
            return CompletedCommand(argv=list(argv), returncode=0)
        return CompletedCommand(argv=list(argv), returncode=1, stderr="Operation not permitted")

    with pytest.raises(GuardError) as exc2:
        apply_ruleset_atomic(rules, runner=fail_apply, nft="nft")
    assert exc2.value.code == NFT_APPLY_FAILED
    assert "Operation not permitted" in exc2.value.details["stderr"]


def test_missing_nft_binary_is_reported(monkeypatch, linux_policy) -> None:
    import ownmesh_guards.nftables as nft_mod

    monkeypatch.setattr(nft_mod.shutil, "which", lambda name: None)
    with pytest.raises(GuardError) as exc:
        check_ruleset(render_baseline_ruleset(linux_policy))
    assert exc.value.code == "nft_unavailable"


def test_conntrack_parsing_and_commands() -> None:
    sample = (
        "tcp      6 431999 ESTABLISHED src=100.64.0.10 dst=100.64.0.10 sport=22 dport=50000 "
        "src=100.64.0.10 dst=100.64.0.10 sport=50000 dport=22 [ASSURED] mark=123456 use=1\n"
        "udp      17 29 src=100.64.0.10 dst=100.64.0.20 sport=40000 dport=22 dst=100.64.0.20 sport=22 dport=40000 mark=99 use=1\n"
        "not a valid line\n"
    )
    entries = parse_conntrack_output(sample)
    assert len(entries) == 2
    assert entries[0] == {"proto": "tcp", "state": "ESTABLISHED", "src": "100.64.0.10", "dst": "100.64.0.10", "sport": 22, "dport": 50000, "mark": 123456}
    assert entries[1]["proto"] == "udp" and entries[1]["mark"] == 99 and entries[1]["dport"] == 22

    strict_sample = (
        "tcp      6 431999 ESTABLISHED src=100.64.0.10 dst=100.64.0.10 sport=22 dport=50000 "
        "src=100.64.0.10 dst=100.64.0.10 sport=50000 dport=22 [ASSURED] mark=123456 use=1\n"
        "udp      17 29 src=100.64.0.10 dst=100.64.0.20 sport=40000 dport=22 dst=100.64.0.20 sport=22 dport=40000 mark=123456 use=1\n"
    )
    calls: list[list[str]] = []
    outputs = [strict_sample, "", ""]

    def runner(argv, *, input_text=None, timeout=15.0):
        calls.append(list(argv))
        out = outputs.pop(0) if outputs else ""
        return CompletedCommand(argv=list(argv), returncode=0, stdout=out)

    listed = list_marked_connections(123456, runner=runner, conntrack="conntrack")
    assert len(listed) == 2 and calls[0] == ["conntrack", "-L", "-m", "123456"]
    assert listed[0] == {
        "proto": "tcp",
        "state": "ESTABLISHED",
        "src": "100.64.0.10",
        "dst": "100.64.0.10",
        "sport": 22,
        "dport": 50000,
        "mark": 123456,
    }
    assert listed[1]["proto"] == "udp" and listed[1]["mark"] == 123456 and listed[1]["state"] == "UNREPLIED"
    argv = delete_marked_connections(123456, runner=runner, conntrack="conntrack")
    assert argv == ["conntrack", "-D", "-m", "123456"]

    def failing(argv, *, input_text=None, timeout=15.0):
        return CompletedCommand(argv=list(argv), returncode=1, stderr="permission denied")

    with pytest.raises(GuardError) as exc:
        delete_marked_connections(123456, runner=failing, conntrack="conntrack")
    assert exc.value.code == CONNTRACK_DELETE_FAILED


@pytest.mark.parametrize(
    ("family", "line", "expected_src", "expected_dst"),
    [
        (
            "ipv4",
            "tcp 6 431999 ESTABLISHED src=100.64.0.2 dst=100.64.0.10 sport=50000 dport=22 "
            "src=100.64.0.10 dst=100.64.0.2 sport=22 dport=50000 [ASSURED] mark=123456 use=1",
            "100.64.0.2",
            "100.64.0.10",
        ),
        (
            "ipv4",
            "udp 17 29 src=100.64.0.2 dst=100.64.0.10 sport=50000 dport=53 mark=123456 use=1",
            "100.64.0.2",
            "100.64.0.10",
        ),
        (
            "ipv6",
            "tcp 6 431999 ESTABLISHED src=fd00::2 dst=fd00::10 sport=50000 dport=443 "
            "src=fd00::10 dst=fd00::2 sport=443 dport=50000 [ASSURED] mark=123456 use=1",
            "fd00::2",
            "fd00::10",
        ),
        (
            "ipv6",
            "udp 17 29 src=2001:db8::2 dst=2001:db8::10 sport=50000 dport=53 mark=123456 use=1",
            "2001:db8::2",
            "2001:db8::10",
        ),
    ],
)
def test_list_marked_connections_explicit_family_argv_and_matching_records(
    family: str, line: str, expected_src: str, expected_dst: str
) -> None:
    calls: list[list[str]] = []

    def runner(argv, *, input_text=None, timeout=15.0):
        calls.append(list(argv))
        return CompletedCommand(argv=list(argv), returncode=0, stdout=line + "\n")

    entries = list_marked_connections(123456, family=family, runner=runner, conntrack="conntrack")
    assert calls == [["conntrack", "-L", "-f", family, "-m", "123456"]]
    assert len(entries) == 1
    assert entries[0]["src"] == expected_src and entries[0]["dst"] == expected_dst
    assert entries[0]["mark"] == 123456


def test_delete_marked_connections_explicit_family_argv() -> None:
    def make_runner(recorded: list[list[str]]):
        def runner(argv, *, input_text=None, timeout=15.0):
            recorded.append(list(argv))
            return CompletedCommand(argv=list(argv), returncode=0, stdout="1 flow entries have been deleted")

        return runner

    for family in ("ipv4", "ipv6"):
        calls: list[list[str]] = []
        argv = delete_marked_connections(
            123456, family=family, runner=make_runner(calls), conntrack="conntrack"
        )
        assert argv == ["conntrack", "-D", "-f", family, "-m", "123456"]
        assert calls == [argv]


@pytest.mark.parametrize(
    ("family", "line"),
    [
        (
            "ipv4",
            "tcp 6 431999 ESTABLISHED src=fd00::2 dst=fd00::10 sport=50000 dport=22 "
            "src=fd00::10 dst=fd00::2 sport=22 dport=50000 [ASSURED] mark=123456 use=1",
        ),
        (
            "ipv6",
            "tcp 6 431999 ESTABLISHED src=100.64.0.2 dst=100.64.0.10 sport=50000 dport=22 "
            "src=100.64.0.10 dst=100.64.0.2 sport=22 dport=50000 [ASSURED] mark=123456 use=1",
        ),
        (
            "ipv6",
            "udp 17 29 src=100.64.0.2 dst=100.64.0.10 sport=50000 dport=53 mark=123456 use=1",
        ),
        (
            "ipv4",
            "udp 17 29 src=2001:db8::2 dst=2001:db8::10 sport=50000 dport=53 mark=123456 use=1",
        ),
    ],
)
def test_list_marked_connections_rejects_family_mismatch(family: str, line: str) -> None:
    def runner(argv, *, input_text=None, timeout=15.0):
        return CompletedCommand(argv=list(argv), returncode=0, stdout=line + "\n")

    with pytest.raises(GuardError) as exc:
        list_marked_connections(123456, family=family, runner=runner, conntrack="conntrack")
    error = exc.value
    assert error.code == CONNTRACK_DELETE_FAILED
    assert error.details == {"line": 1, "reason": "family_mismatch"}
    assert "src=" not in str(error)
    assert "src=" not in repr(error.details)


def test_list_marked_connections_family_is_all_or_nothing() -> None:
    ipv4_line = (
        "tcp 6 431999 ESTABLISHED src=100.64.0.2 dst=100.64.0.10 sport=50000 dport=22 "
        "src=100.64.0.10 dst=100.64.0.2 sport=22 dport=50000 [ASSURED] mark=123456 use=1"
    )
    ipv6_line = (
        "tcp 6 431999 ESTABLISHED src=fd00::2 dst=fd00::10 sport=50000 dport=443 "
        "src=fd00::10 dst=fd00::2 sport=443 dport=50000 [ASSURED] mark=123456 use=1"
    )

    def runner(argv, *, input_text=None, timeout=15.0):
        return CompletedCommand(argv=list(argv), returncode=0, stdout=ipv4_line + "\n" + ipv6_line + "\n")

    with pytest.raises(GuardError) as exc:
        list_marked_connections(123456, family="ipv4", runner=runner, conntrack="conntrack")
    assert exc.value.code == CONNTRACK_DELETE_FAILED
    assert exc.value.details == {"line": 2, "reason": "family_mismatch"}


def test_list_marked_connections_rejects_mixed_reply_tuple_family() -> None:
    line = (
        "tcp 6 431999 ESTABLISHED src=100.64.0.2 dst=100.64.0.10 sport=50000 dport=22 "
        "src=fd00::10 dst=100.64.0.2 sport=22 dport=50000 [ASSURED] mark=123456 use=1"
    )

    def runner(argv, *, input_text=None, timeout=15.0):
        return CompletedCommand(argv=list(argv), returncode=0, stdout=line + "\n")

    with pytest.raises(GuardError) as exc:
        list_marked_connections(123456, family="ipv4", runner=runner, conntrack="conntrack")
    assert exc.value.code == CONNTRACK_DELETE_FAILED
    assert exc.value.details == {"line": 1, "reason": "mixed_record_address_families"}


@pytest.mark.parametrize("bad_family", ["ip", "IPv4", "ipv6 ", "", 4, True, ["ipv4"]])
def test_conntrack_family_validation_rejects_invalid_values(bad_family) -> None:
    calls: list[list[str]] = []

    def runner(argv, *, input_text=None, timeout=15.0):
        calls.append(list(argv))
        return CompletedCommand(argv=list(argv), returncode=0, stdout="")

    with pytest.raises(GuardError) as exc:
        list_marked_connections(123456, family=bad_family, runner=runner, conntrack="conntrack")
    assert exc.value.code == CONNTRACK_DELETE_FAILED
    assert exc.value.details == {"reason": "invalid_requested_family"}
    with pytest.raises(GuardError) as exc2:
        delete_marked_connections(123456, family=bad_family, runner=runner, conntrack="conntrack")
    assert exc2.value.code == CONNTRACK_DELETE_FAILED
    assert exc2.value.details == {"reason": "invalid_requested_family"}
    assert calls == []


@pytest.mark.parametrize(
    "line,expected_proto,expected_state",
    [
        (
            "tcp      6 431999 ESTABLISHED src=100.64.0.2 dst=100.64.0.10 sport=50000 dport=22 "
            "src=100.64.0.10 dst=100.64.0.2 sport=22 dport=50000 [ASSURED] mark=123456 use=1",
            "tcp",
            "ESTABLISHED",
        ),
        (
            "tcp 6 119 SYN_SENT src=100.64.0.2 dst=100.64.0.10 sport=50000 dport=22 [UNREPLIED] mark=123456 use=1",
            "tcp",
            "SYN_SENT",
        ),
        (
            "udp      17 29 src=100.64.0.2 dst=100.64.0.10 sport=50000 dport=22 "
            "packets=3 bytes=180 mark=123456 use=1 zone=0 secmark=5 id=7",
            "udp",
            "UNREPLIED",
        ),
        (
            "tcp 6 431999 ESTABLISHED src=fd00::2 dst=fd00::1 sport=50000 dport=443 "
            "src=fd00::1 dst=fd00::2 sport=443 dport=50000 [ASSURED] mark=123456 use=1",
            "tcp",
            "ESTABLISHED",
        ),
        (
            "udp 17 29 src=2001:db8::2 dst=2001:db8::10 sport=50000 dport=53 "
            "use=1 mark=123456 delta-time=12",
            "udp",
            "UNREPLIED",
        ),
        (
            "tcp 6 29 ESTABLISHED src=100.64.0.2 dst=100.64.0.10 sport=50000 dport=22 mark=123456",
            "tcp",
            "ESTABLISHED",
        ),
    ],
)
def test_list_marked_connections_accepts_real_conntrack_default_lines(
    line: str, expected_proto: str, expected_state: str
) -> None:
    def runner(argv, *, input_text=None, timeout=15.0):
        return CompletedCommand(argv=list(argv), returncode=0, stdout=line + "\n")

    entries = list_marked_connections(123456, runner=runner, conntrack="conntrack")
    assert len(entries) == 1
    entry = entries[0]
    assert entry["proto"] == expected_proto and entry["state"] == expected_state
    assert entry["mark"] == 123456
    assert entry["sport"] == 50000
    assert entry["dst"].startswith(("100.64.0.10", "fd00::1", "2001:db8::10"))


def test_list_marked_connections_accepts_empty_output_and_ignores_blank_lines() -> None:
    def empty_runner(argv, *, input_text=None, timeout=15.0):
        return CompletedCommand(argv=list(argv), returncode=0, stdout="\n   \n\t\n")

    assert list_marked_connections(123456, runner=empty_runner, conntrack="conntrack") == []


def _strict_line_with_tail(tail: str, *, head: str | None = None) -> str:
    prefix = head or (
        "tcp      6 431999 ESTABLISHED src=192.0.2.123 dst=100.64.0.10 sport=50000 dport=22 "
        "src=100.64.0.10 dst=192.0.2.123 sport=22 dport=50000 [ASSURED]"
    )
    return f"{prefix} {tail}".strip()


@pytest.mark.parametrize(
    "bad_line",
    [
        # Missing, duplicate, malformed or mismatched mark.
        _strict_line_with_tail("use=1"),
        _strict_line_with_tail("mark=654321 use=1"),
        _strict_line_with_tail("mark=123456 mark=123456 use=1"),
        _strict_line_with_tail("mark= use=1"),
        _strict_line_with_tail("mark use=1"),
        _strict_line_with_tail("mark=abc use=1"),
        _strict_line_with_tail("mark=123x use=1"),
        _strict_line_with_tail("mark=0x10 use=1"),
        _strict_line_with_tail("mark=-1 use=1"),
        _strict_line_with_tail("mark=123/255 use=1"),
        _strict_line_with_tail("mark=4294967296 use=1"),
        _strict_line_with_tail("mark=0123 use=1"),
        # Non-TCP/UDP and malformed headers/trailers.
        (
            "icmp 1 29 src=192.0.2.123 dst=100.64.0.10 type=8 code=0 id=1 "
            "src=100.64.0.10 dst=192.0.2.123 type=0 code=0 id=1 mark=123456 use=1"
        ),
        "sctp 132 29 CLOSED src=192.0.2.123 dst=100.64.0.10 sport=50000 dport=22 mark=123456 use=1",
        "tcp 17 29 ESTABLISHED src=192.0.2.123 dst=100.64.0.10 sport=50000 dport=22 mark=123456 use=1",
        "tcp 6 29 src=192.0.2.123 dst=100.64.0.10 sport=50000 dport=22 mark=123456 use=1",
        "tcp 6 29 NOT-A-STATE src=192.0.2.123 dst=100.64.0.10 sport=50000 dport=22 mark=123456 use=1",
        "tcp 6 29 ESTABLISHED src=192.0.2.123 dst=100.64.0.10 sport=50000 mark=123456 use=1",
        "tcp 6 29 ESTABLISHED src=192.0.2.123 dst=100.64.0.10 mark=123456 use=1",
        _strict_line_with_tail("mark=123456 use="),
        _strict_line_with_tail("mark=123456 garbage"),
        _strict_line_with_tail("mark=123456 [ASSURED"),
        _strict_line_with_tail("mark=123456 unknown"),
        # Invalid original addresses/ports.
        _strict_line_with_tail(
            "mark=123456 use=1",
            head="tcp 6 29 ESTABLISHED src=192.0.2.999 dst=100.64.0.10 sport=50000 dport=22",
        ),
        _strict_line_with_tail(
            "mark=123456 use=1",
            head="tcp 6 29 ESTABLISHED src=192.0.2.123 dst=100.64.0.10 sport=0 dport=22",
        ),
        _strict_line_with_tail(
            "mark=123456 use=1",
            head="tcp 6 29 ESTABLISHED src=192.0.2.123 dst=100.64.0.10 sport=50000 dport=65536",
        ),
        _strict_line_with_tail(
            "mark=123456 use=1",
            head="tcp 6 29 ESTABLISHED src=192.0.2.123 dst=100.64.0.10 sport=abc dport=22",
        ),
        _strict_line_with_tail(
            "mark=123456 use=1",
            head="tcp 6 29 ESTABLISHED src=0.0.0.0 dst=100.64.0.10 sport=50000 dport=22",
        ),
        _strict_line_with_tail(
            "mark=123456 use=1",
            head="tcp 6 29 ESTABLISHED src=fd00::2 dst=100.64.0.10 sport=50000 dport=22",
        ),
        _strict_line_with_tail(
            "mark=123456 use=1",
            head="tcp 6 29 ESTABLISHED src=fd00:::1 dst=fd00::2 sport=50000 dport=22",
        ),
    ],
)
def test_list_marked_connections_rejects_unparseable_or_unmarked_records_without_leaking_line(
    bad_line: str,
) -> None:
    def runner(argv, *, input_text=None, timeout=15.0):
        return CompletedCommand(argv=list(argv), returncode=0, stdout=bad_line + "\n")

    with pytest.raises(GuardError) as exc:
        list_marked_connections(123456, runner=runner, conntrack="conntrack")
    error = exc.value
    assert error.code == CONNTRACK_DELETE_FAILED
    assert "192.0.2.123" not in str(error)
    assert "192.0.2.123" not in repr(error.details)
    assert "src=" not in str(error)
    assert "src=" not in repr(error.details)
    assert bad_line not in str(error)
    assert bad_line not in repr(error.details)
    assert error.details.get("line") == 1


def test_list_marked_connections_is_all_or_nothing_after_malformed_line() -> None:
    valid = (
        "tcp      6 431999 ESTABLISHED src=100.64.0.2 dst=100.64.0.10 sport=50000 dport=22 "
        "src=100.64.0.10 dst=100.64.0.2 sport=22 dport=50000 [ASSURED] mark=123456 use=1"
    )
    malformed = (
        "tcp      6 431999 ESTABLISHED src=100.64.0.2 dst=100.64.0.10 sport=50000 dport=22 "
        "src=100.64.0.10 dst=100.64.0.2 sport=22 dport=50000 [ASSURED] use=1"
    )
    calls: list[list[str]] = []

    def runner(argv, *, input_text=None, timeout=15.0):
        calls.append(list(argv))
        return CompletedCommand(argv=list(argv), returncode=0, stdout=valid + "\n" + malformed + "\n")

    with pytest.raises(GuardError) as exc:
        list_marked_connections(123456, runner=runner, conntrack="conntrack")
    assert exc.value.code == CONNTRACK_DELETE_FAILED
    assert exc.value.details["line"] == 2
    assert calls == [["conntrack", "-L", "-m", "123456"]]


def test_list_marked_connections_rejects_invalid_request_mark_before_running() -> None:
    calls: list[list[str]] = []

    def runner(argv, *, input_text=None, timeout=15.0):
        calls.append(list(argv))
        return CompletedCommand(argv=list(argv), returncode=0, stdout="")

    for bad_mark in (True, False, -1, 0, 0x100000000, "123456", None):
        with pytest.raises(GuardError) as exc:
            list_marked_connections(bad_mark, runner=runner, conntrack="conntrack")
        assert exc.value.code == CONNTRACK_DELETE_FAILED
    assert calls == []


def test_zero_mark_rejected_before_runner_or_conntrack_lookup(monkeypatch) -> None:
    import ownmesh_guards.nftables as nft_mod

    calls: list[list[str]] = []

    def runner(argv, *, input_text=None, timeout=15.0):
        calls.append(list(argv))
        return CompletedCommand(argv=list(argv), returncode=0, stdout="")

    def forbidden_which(name):
        raise AssertionError("conntrack binary lookup must not run for zero mark")

    def forbidden_require():
        raise AssertionError("require_conntrack must not run for zero mark")

    monkeypatch.setattr(nft_mod.shutil, "which", forbidden_which)
    monkeypatch.setattr(nft_mod, "require_conntrack", forbidden_require)
    for helper in (list_marked_connections, delete_marked_connections):
        with pytest.raises(GuardError) as exc:
            helper(0, runner=runner)
        assert exc.value.code == CONNTRACK_DELETE_FAILED
        assert exc.value.details == {"reason": "invalid_requested_mark"}
    assert calls == []


def test_list_marked_connections_rejects_invalid_output_type() -> None:
    def runner(argv, *, input_text=None, timeout=15.0):
        return CompletedCommand(argv=list(argv), returncode=0, stdout=None)  # type: ignore[arg-type]

    with pytest.raises(GuardError) as exc:
        list_marked_connections(123456, runner=runner, conntrack="conntrack")
    assert exc.value.code == CONNTRACK_DELETE_FAILED


@pytest.mark.parametrize(
    "line",
    [
        (
            "tcp 6 431999 ESTABLISHED src=192.0.2.123 dst=100.64.0.10 sport={huge} dport=22 "
            "src=100.64.0.10 dst=192.0.2.123 sport=22 dport=50000 [ASSURED] mark=123456 use=1"
        ),
        (
            "tcp 6 431999 ESTABLISHED src=192.0.2.123 dst=100.64.0.10 sport=50000 dport={huge} "
            "src=100.64.0.10 dst=192.0.2.123 sport=22 dport=50000 [ASSURED] mark=123456 use=1"
        ),
        (
            "tcp 6 431999 ESTABLISHED src=192.0.2.123 dst=100.64.0.10 sport=50000 dport=22 "
            "src=100.64.0.10 dst=192.0.2.123 sport={huge} dport=50000 [ASSURED] mark=123456 use=1"
        ),
        (
            "tcp 6 431999 ESTABLISHED src=192.0.2.123 dst=100.64.0.10 sport=50000 dport=22 "
            "src=100.64.0.10 dst=192.0.2.123 sport=22 dport={huge} [ASSURED] mark=123456 use=1"
        ),
        (
            "tcp 6 431999 ESTABLISHED src=192.0.2.123 dst=100.64.0.10 sport=50000 dport=22 "
            "src=100.64.0.10 dst=192.0.2.123 sport=22 dport=50000 [ASSURED] mark={huge} use=1"
        ),
        (
            "tcp 6 {huge} ESTABLISHED src=192.0.2.123 dst=100.64.0.10 sport=50000 dport=22 "
            "src=100.64.0.10 dst=192.0.2.123 sport=22 dport=50000 [ASSURED] mark=123456 use=1"
        ),
    ],
)
def test_list_marked_connections_rejects_oversized_digit_fields_before_int_conversion(line: str) -> None:
    huge = "9" * 5000
    bad_line = line.format(huge=huge)

    def runner(argv, *, input_text=None, timeout=15.0):
        return CompletedCommand(argv=list(argv), returncode=0, stdout=bad_line + "\n")

    with pytest.raises(GuardError) as exc:
        list_marked_connections(123456, runner=runner, conntrack="conntrack")
    error = exc.value
    assert error.code == CONNTRACK_DELETE_FAILED
    assert error.details["line"] == 1
    # Recovery failure summaries must be constructible/serializable from this error
    # without any huge raw token or original record content.
    summary = {"ok": False, "error": error.to_dict()}
    serialized = json.dumps(summary, sort_keys=True)
    assert huge not in serialized
    assert "192.0.2.123" not in serialized
    assert "src=" not in serialized
    assert len(serialized) < 1000
