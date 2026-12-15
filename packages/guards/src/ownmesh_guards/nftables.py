"""Linux nftables ruleset rendering, structural lint, atomic apply and conntrack helpers.

Design invariants (15-guards.md 3.2, G1-20):

* A single dedicated table ``inet ownmesh_guard`` is created/replaced atomically via
  ``table inet ownmesh_guard`` + ``delete table inet ownmesh_guard`` + the table block in
  one ``nft -f`` batch. No global ruleset flush is ever generated.
* Rules for non-configured UIDs return immediately; only configured subjects are
  evaluated, so other UIDs are unaffected.
* Allowed by default for guarded subjects: loopback (when ``allow_loopback``), configured
  interfaces, and reply-direction traffic only (``ct direction reply``). A blanket
  established/related state accept is never emitted (see ``validate_ruleset_text``).
* The rescue endpoint is never accepted by the baseline ruleset.
* Recovery adds a timeout set + allow rules carrying a window-specific conntrack mark.
  Expiry swaps to a ruleset with the allow removed and a mark drop rule, deletes marked
  conntrack entries (``conntrack -D -m <mark>``), then swaps back to the baseline.

Unit tests here only validate rendered text structure and command sequencing; they
never invoke ``nft`` or touch a host firewall. Real-kernel verification is tracked
separately: an isolated Linux 6.8 probe with nftables 1.0.6 and 1.0.9 exercised the
generated recovery rules (including the numeric UTC ``meta time`` absolute cut-off)
and observed post-expiry data blocking plus marked-conntrack cleanup. That evidence
covers packet blocking and conntrack cleanup only; it does not claim that an existing
application socket is forcibly closed, and other kernels/nftables versions remain
unverified.
"""

from __future__ import annotations

import ipaddress
import math
import re
import shutil
import subprocess
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Protocol

from . import GUARD_TABLE
from .errors import (
    CONNTRACK_DELETE_FAILED,
    CONNTRACK_UNAVAILABLE,
    NFT_APPLY_FAILED,
    NFT_CHECK_FAILED,
    NFT_UNAVAILABLE,
    RECOVERY_WINDOW_TOO_SHORT,
    RULESET_INVALID,
    GuardError,
)
from .models import GuardPolicy, RecoveryWindow
from .timeutil import format_utc, utc_epoch_seconds

TABLE_FAMILY = "inet"
TABLE_REF = f"{TABLE_FAMILY} {GUARD_TABLE}"
_FORBIDDEN_RULESET_PATTERNS = (
    (re.compile(r"\bflush\s+ruleset\b", re.IGNORECASE), "global flush ruleset is forbidden"),
    (re.compile(r"\bflush\s+table\b", re.IGNORECASE), "flush table is not generated; only own table is replaced"),
    (re.compile(r"\bct\s+state\b", re.IGNORECASE), "ct state accepts are forbidden in guard rules"),
    (re.compile(r"\bestablished\b", re.IGNORECASE), "broad established accept is forbidden"),
    (re.compile(r"\brelated\b", re.IGNORECASE), "broad related accept is forbidden"),
    (re.compile(r"\biif(?:name)?\b", re.IGNORECASE), "input interface matching is not part of the output guard"),
    (re.compile(r"\bdelete\s+table\s+(?!inet\s+" + GUARD_TABLE + r"\b)", re.IGNORECASE), "only the guard table may be deleted"),
)
_TABLE_DECL_RE = re.compile(r"^\s*(?:table|delete\s+table)\s+([A-Za-z0-9_]+)\s+([A-Za-z0-9_]+)\s*(\{)?\s*$")


# --------------------------------------------------------------------------- rendering
def _rescue_comment(policy: GuardPolicy) -> str:
    return (
        f"# Rescue endpoint {policy.rescue.ip}:{policy.rescue.port} (subject {policy.rescue.subject}) "
        "is BLOCKED by default; it is allowed only while a valid signed recovery grant is active."
    )


def _subject_gate_rule(policy: GuardPolicy) -> str:
    # AND of inequalities: only packets whose skuid is one of the configured subjects
    # fall through; every other UID executes `return` (base-chain policy accept).
    parts = [f"meta skuid != {subject}" for subject in policy.subjects]
    return " ".join(parts) + ' return comment "ownmesh-guard-other-uids-unaffected";'


def _default_accept_rules(policy: GuardPolicy) -> list[str]:
    rules: list[str] = []
    if policy.allow_loopback:
        rules.append('oifname "lo" accept comment "ownmesh-guard-loopback";')
    for iface in policy.interfaces:
        rules.append(f'oifname "{iface}" accept comment "ownmesh-guard-interface";')
    rules.append('ct direction reply accept comment "ownmesh-guard-reply-only";')
    return rules


def _recovery_set_lines(window: RecoveryWindow, timeout_s: int) -> list[str]:
    if window.family == "ipv4":
        addr_type = "ipv4_addr"
    else:
        addr_type = "ipv6_addr"
    return [
        "    set recovery_allow {",
        f"        type {addr_type} . inet_service;",
        "        flags timeout;",
        f"        timeout {timeout_s}s;",
        f"        elements = {{ {window.ip} . {window.port} }};",
        "    }",
    ]


def _recovery_allow_rules(window: RecoveryWindow) -> list[str]:
    addr_key = "ip" if window.family == "ipv4" else "ip6"
    expires_epoch = utc_epoch_seconds(window.expires_at)
    rules: list[str] = []
    for proto in ("tcp", "udp"):
        rules.append(
            f"meta skuid {window.subject} meta time < {expires_epoch} "
            f"{addr_key} daddr . {proto} dport @recovery_allow "
            f"ct mark set {window.mark_hex} accept comment \"ownmesh-guard-recovery-allow-{proto}\";"
        )
    return rules


def _rescue_default_deny_rules(policy: GuardPolicy) -> list[str]:
    """Explicitly deny the rescue endpoint for guarded subjects before any accept rule.

    This guarantees the rescue endpoint is unreachable through the guard even when it
    happens to route via loopback/configured interface or reply direction; only the
    recovery allow rules (rendered before these drops) can match during a valid grant.
    """

    addr_key = "ip" if policy.addresses_version == 4 else "ip6"
    rules: list[str] = []
    for proto in ("tcp", "udp"):
        rules.append(
            f"{addr_key} daddr {policy.rescue.ip} {proto} dport {policy.rescue.port} "
            'drop comment "ownmesh-guard-rescue-default-deny";'
        )
    return rules


def remaining_timeout_seconds(window: RecoveryWindow, now: datetime) -> int:
    """Whole seconds left, rounded down; requires at least one full second remaining."""

    if now.tzinfo is None:
        raise GuardError(RULESET_INVALID, "recovery verification time must be timezone-aware")
    remaining = (window.expires_at - now.astimezone(UTC)).total_seconds()
    if remaining <= 0:
        raise GuardError(RECOVERY_WINDOW_TOO_SHORT, "recovery window has expired")
    whole = int(math.floor(remaining))
    if whole < 1:
        raise GuardError(RECOVERY_WINDOW_TOO_SHORT, "recovery window has less than 1 second remaining")
    return whole


def render_runtime_ruleset(
    policy: GuardPolicy,
    *,
    recovery: RecoveryWindow | None = None,
    now: datetime | None = None,
    expired_mark: int | None = None,
    header_note: str = "runtime ruleset",
) -> str:
    """Render the guard table for the baseline, active recovery, or expiry-teardown phase."""

    now = (now or datetime.now(UTC)).astimezone(UTC)
    if recovery is not None and expired_mark is not None:
        raise GuardError(RULESET_INVALID, "recovery allow and expired-mark drop cannot be rendered together")
    timeout_s: int | None = None
    if recovery is not None:
        if recovery.policy_sha256 != policy.fingerprint:
            raise GuardError(RULESET_INVALID, "recovery window does not belong to this policy fingerprint")
        timeout_s = remaining_timeout_seconds(recovery, now)

    lines: list[str] = [
        "#!/usr/sbin/nft -f",
        f"# OwnMesh guard {header_note} | policy_sha256 {policy.fingerprint} | device {policy.device}",
        "# Only the dedicated table inet ownmesh_guard is managed; no global ruleset is touched.",
    ]
    if policy.allow_loopback:
        lines.append("# Default allow: loopback oifname lo, configured interfaces, reply direction only.")
    else:
        lines.append("# Default allow: configured interfaces and reply direction only (loopback disabled by policy).")
    if policy.interfaces:
        lines.append(f"# Configured interfaces: {', '.join(policy.interfaces)}")
    else:
        lines.append("# Configured interfaces: none")
    lines.append(_rescue_comment(policy))
    if recovery is not None:
        expires_epoch = utc_epoch_seconds(recovery.expires_at)
        lines.append(
            f"# ACTIVE RECOVERY WINDOW: subject {recovery.subject} -> {recovery.endpoint} "
            f"until {format_utc(recovery.expires_at)} (UTC epoch {expires_epoch}); ct mark {recovery.mark_hex}; "
            f"kernel set timeout {timeout_s}s (fail-closed if the supervisor dies)."
        )
        lines.append(
            f"# Recovery allow rules also require meta time < {expires_epoch} (numeric Unix epoch seconds in UTC; "
            "nft 1.0.6 interprets integers as epoch seconds, independent of local timezone)."
        )
        lines.append(f"# Recovery nonce {recovery.nonce} (single-use); policy_sha256 {recovery.policy_sha256}.")
    if expired_mark is not None:
        lines.append(
            f"# RECOVERY EXPIRED: allow removed; conntrack mark 0x{expired_mark:08x} is dropped "
            "until marked conntrack entries are deleted."
        )
    lines.append("# Other UIDs execute an immediate return before any guard accept/drop rule.")
    lines.append(f"table {TABLE_FAMILY} {GUARD_TABLE}")
    lines.append(f"delete table {TABLE_REF}")
    lines.append(f"table {TABLE_REF} {{")

    if recovery is not None:
        assert timeout_s is not None
        lines.extend(_recovery_set_lines(recovery, timeout_s))
        lines.append("")

    lines.append("    chain output {")
    lines.append("        type filter hook output priority filter; policy accept;")
    lines.append("        # Subject gate: other UIDs return immediately and are unaffected by guard rules.")
    lines.append(f"        {_subject_gate_rule(policy)}")
    if expired_mark is not None:
        lines.append(
            f"        ct mark 0x{expired_mark:08x} drop comment \"ownmesh-guard-recovery-expired-marked-drop\";"
        )
    if recovery is not None:
        assert timeout_s is not None
        lines.append("        # Temporary signed-grant allow (subject -> rescue endpoint only).")
        for rule in _recovery_allow_rules(recovery):
            lines.append(f"        {rule}")
    lines.append("        # The rescue endpoint is denied by default for every guarded subject (even via allowed paths).")
    for rule in _rescue_default_deny_rules(policy):
        lines.append(f"        {rule}")
    lines.append("        # Loopback / configured interfaces / reply direction only.")
    for rule in _default_accept_rules(policy):
        lines.append(f"        {rule}")
    lines.append("        # Default drop for guarded subjects (the rescue endpoint is explicitly denied above).")
    lines.append('        counter drop comment "ownmesh-guard-default-drop";')
    lines.append("    }")
    lines.append("}")
    text = "\n".join(lines) + "\n"
    validate_ruleset_text(text)
    return text


def render_baseline_ruleset(policy: GuardPolicy) -> str:
    return render_runtime_ruleset(policy, header_note="baseline persistent ruleset")


def render_recovery_ruleset(policy: GuardPolicy, window: RecoveryWindow, *, now: datetime) -> str:
    return render_runtime_ruleset(policy, recovery=window, now=now, header_note="signed recovery window")


def render_expiry_drop_ruleset(policy: GuardPolicy, mark: int) -> str:
    return render_runtime_ruleset(policy, expired_mark=mark, header_note="recovery expiry mark-drop")


def render_cleanup_ruleset() -> str:
    """Atomically delete only the guard table (no-op if it never existed)."""

    lines = [
        "#!/usr/sbin/nft -f",
        "# OwnMesh guard cleanup: delete only the dedicated guard table; other tables are untouched.",
        f"table {TABLE_REF}",
        f"delete table {TABLE_REF}",
    ]
    text = "\n".join(lines) + "\n"
    validate_ruleset_text(text)
    return text


# --------------------------------------------------------------------------- lint
def _strip_comment(line: str) -> str:
    in_quote = False
    escaped = False
    for index, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_quote:
            escaped = True
            continue
        if ch == '"':
            in_quote = not in_quote
            continue
        if ch == "#" and not in_quote:
            return line[:index]
    return line


def validate_ruleset_text(text: str) -> list[str]:
    """Structural validation of rendered nftables text; raises ``ruleset_invalid``.

    Checks delimiter/quote balance, table declarations, statement terminators, and
    forbidden constructs (global flush, broad state accepts, input-interface rules).
    This is a renderer lint, not an nft grammar parser; ``nft --check`` on the pinned
    Linux nftables version remains required evidence.
    """

    errors: list[str] = []
    brace = paren = bracket = 0
    in_quote = False
    escaped = False
    statements: list[tuple[int, str]] = []
    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        if lineno == 1 and raw_line.startswith("#!"):
            continue
        code_line = _strip_comment(raw_line)
        for ch in code_line:
            if escaped:
                escaped = False
                continue
            if in_quote:
                if ch == "\\":
                    escaped = True
                elif ch == '"':
                    in_quote = False
                continue
            if ch == '"':
                in_quote = True
            elif ch == "{":
                brace += 1
            elif ch == "}":
                brace -= 1
                if brace < 0:
                    errors.append(f"line {lineno}: unexpected closing brace")
            elif ch == "(":
                paren += 1
            elif ch == ")":
                paren -= 1
                if paren < 0:
                    errors.append(f"line {lineno}: unexpected closing parenthesis")
            elif ch == "[":
                bracket += 1
            elif ch == "]":
                bracket -= 1
                if bracket < 0:
                    errors.append(f"line {lineno}: unexpected closing bracket")
        code = code_line.strip()
        if not code:
            continue
        for pattern, reason in _FORBIDDEN_RULESET_PATTERNS:
            if pattern.search(code):
                errors.append(f"line {lineno}: {reason}")
        if code.startswith(("table ", "delete table ")):
            match = _TABLE_DECL_RE.match(code)
            if not match:
                errors.append(f"line {lineno}: bare table declarations must reference the guard table only")
            elif (match.group(1), match.group(2)) != (TABLE_FAMILY, GUARD_TABLE):
                errors.append(f"line {lineno}: table declaration outside dedicated guard table")
        statements.append((lineno, code))
    if in_quote:
        errors.append("unterminated quoted string")
    if brace != 0:
        errors.append(f"unbalanced braces: final depth {brace}")
    if paren != 0:
        errors.append(f"unbalanced parentheses: final depth {paren}")
    if bracket != 0:
        errors.append(f"unbalanced brackets: final depth {bracket}")

    # Statement terminator check inside the table block (header lines end with '{').
    depth = 0
    for lineno, code in statements:
        starts_closing = code.startswith("}")
        before = depth
        depth += code.count("{") - code.count("}")
        if depth < 0:
            break
        if starts_closing and code == "}":
            continue
        if before == 0:
            # Outside the table block only guard-table declarations are legal.
            if not (
                code.startswith("table ")
                or code.startswith("delete table ")
            ):
                errors.append(f"line {lineno}: unexpected top-level statement outside dedicated guard table")
            continue
        if code.endswith(("{", "}", ";")):
            continue
        errors.append(f"line {lineno}: statement is not terminated with ';'")
    if errors:
        raise GuardError(RULESET_INVALID, "rendered nftables ruleset failed structural validation: " + errors[0], details={"errors": errors[:8]})
    return errors


# --------------------------------------------------------------------------- commands
class CommandRunner(Protocol):
    def __call__(self, argv: Sequence[str], *, input_text: str | None = None, timeout: float = 15.0) -> Any: ...


@dataclass
class CompletedCommand:
    argv: list[str]
    returncode: int
    stdout: str = ""
    stderr: str = ""


def subprocess_runner(argv: Sequence[str], *, input_text: str | None = None, timeout: float = 15.0) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        list(argv),
        input=input_text,
        text=True,
        capture_output=True,
        timeout=timeout,
        check=False,
    )


def require_nft() -> str:
    path = shutil.which("nft")
    if not path:
        raise GuardError(
            NFT_UNAVAILABLE,
            "nft binary not found on PATH",
            hint="install nftables; kernel namespace tests must run on the pinned Linux runner",
        )
    return path


def require_conntrack() -> str:
    path = shutil.which("conntrack")
    if not path:
        raise GuardError(
            CONNTRACK_UNAVAILABLE,
            "conntrack binary not found on PATH",
            hint="install conntrack-tools for forced teardown of marked recovery connections",
        )
    return path


def _tail(text: str, limit: int = 600) -> str:
    text = (text or "").strip()
    return text[-limit:]


def check_ruleset(rules_text: str, *, runner: CommandRunner | None = None, nft: str | None = None) -> None:
    validate_ruleset_text(rules_text)
    binary = nft or require_nft()
    run = runner or subprocess_runner
    try:
        result = run([binary, "--check", "--file", "-"], input_text=rules_text, timeout=15.0)
    except FileNotFoundError as exc:
        raise GuardError(NFT_UNAVAILABLE, "nft binary could not be executed") from exc
    except subprocess.TimeoutExpired as exc:
        raise GuardError(NFT_CHECK_FAILED, "nft --check timed out") from exc
    if result.returncode != 0:
        raise GuardError(NFT_CHECK_FAILED, "nft --check rejected the generated ruleset", details={"stderr": _tail(result.stderr)})


def apply_ruleset_atomic(
    rules_text: str, *, runner: CommandRunner | None = None, nft: str | None = None, verify_check: bool = True
) -> list[list[str]]:
    """Optionally ``nft --check`` then apply one atomic ``nft -f -`` batch.

    Returns the executed argv list for the plan/audit trail. The batch itself is a
    single nftables transaction, so a failed load leaves the previous table active.
    """

    validate_ruleset_text(rules_text)
    binary = nft or require_nft()
    run = runner or subprocess_runner
    executed: list[list[str]] = []
    if verify_check:
        check_ruleset(rules_text, runner=run, nft=binary)
        executed.append([binary, "--check", "--file", "-"])
    try:
        result = run([binary, "-f", "-"], input_text=rules_text, timeout=20.0)
    except FileNotFoundError as exc:
        raise GuardError(NFT_UNAVAILABLE, "nft binary could not be executed") from exc
    except subprocess.TimeoutExpired as exc:
        raise GuardError(NFT_APPLY_FAILED, "nft -f timed out") from exc
    executed.append([binary, "-f", "-"])
    if result.returncode != 0:
        raise GuardError(NFT_APPLY_FAILED, "nft -f failed; previous guard table remains active", details={"stderr": _tail(result.stderr)})
    return executed


# --------------------------------------------------------------------------- conntrack
_CONNTRACK_TUPLE_RE = re.compile(
    r"^(?P<proto>tcp|udp)\s+\d+\s+\d+(?:\s+(?P<state>[A-Z_]+))?\s+"
    r"src=(?P<src>\S+)\s+dst=(?P<dst>\S+)\s+sport=(?P<sport>\d+)\s+dport=(?P<dport>\d+)"
    r".*?(?:mark=(?P<mark>\d+))?$"
)
_CONNTRACK_DECIMAL_RE = re.compile(r"^(?:0|[1-9][0-9]*)$")
_CONNTRACK_KEY_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]*$")
_CONNTRACK_FLAG_RE = re.compile(r"^\[[A-Z0-9_]+\]$")
_CONNTRACK_STATE_RE = re.compile(r"^[A-Z][A-Z0-9_]*$")
_CONNTRACK_MAX_PORT_DIGITS = 5
_CONNTRACK_MAX_U32_DIGITS = 10
_CONNTRACK_FAMILIES = frozenset({"ipv4", "ipv6"})
_CONNTRACK_NUMERIC_FIELDS = frozenset(
    {"packets", "bytes", "use", "zone", "secmark", "id", "expires", "delta-time"}
)


def parse_conntrack_output(text: str) -> list[dict[str, Any]]:
    """Parse ``conntrack -L`` lines into outbound 5-tuples (best-effort, no kernel claim)."""

    entries: list[dict[str, Any]] = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        match = _CONNTRACK_TUPLE_RE.match(line)
        if not match:
            continue
        mark_match = re.search(r"\bmark=(\d+)\b", line)
        entries.append(
            {
                "proto": match.group("proto"),
                "state": match.group("state") or "UNREPLIED",
                "src": match.group("src"),
                "dst": match.group("dst"),
                "sport": int(match.group("sport")),
                "dport": int(match.group("dport")),
                "mark": int(mark_match.group(1)) if mark_match else None,
            }
        )
    return entries


def _conntrack_record_error(line_no: int, reason: str) -> GuardError:
    # Never include the raw conntrack record (addresses, ports, tokens) in logs.
    return GuardError(
        CONNTRACK_DELETE_FAILED,
        "conntrack listing contains an invalid or incomplete record",
        details={"line": line_no, "reason": reason},
    )


def _validate_conntrack_mark(mark: object) -> int:
    if isinstance(mark, bool) or not isinstance(mark, int) or not 1 <= mark <= 0xFFFFFFFF:
        raise GuardError(
            CONNTRACK_DELETE_FAILED,
            "conntrack mark filter must be a non-zero unsigned 32-bit integer",
            details={"reason": "invalid_requested_mark"},
        )
    return mark


def _validate_conntrack_family(family: object) -> str | None:
    if family is None:
        return None
    if not isinstance(family, str) or family not in _CONNTRACK_FAMILIES:
        raise GuardError(
            CONNTRACK_DELETE_FAILED,
            "conntrack family must be 'ipv4' or 'ipv6'",
            details={"reason": "invalid_requested_family"},
        )
    return family


def _strict_conntrack_ip(value: str, line_no: int, reason: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    if not value or "%" in value or "[" in value or "]" in value:
        raise _conntrack_record_error(line_no, reason)
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        # Do not chain the ValueError message: it may echo the raw record.
        raise _conntrack_record_error(line_no, reason) from None
    if address.is_unspecified:
        raise _conntrack_record_error(line_no, reason)
    return address


def _strict_conntrack_port(value: str, line_no: int, reason: str, *, allow_zero: bool = False) -> int:
    if len(value) > _CONNTRACK_MAX_PORT_DIGITS or not _CONNTRACK_DECIMAL_RE.fullmatch(value):
        raise _conntrack_record_error(line_no, reason)
    port = int(value)
    minimum = 0 if allow_zero else 1
    if not minimum <= port <= 65535:
        raise _conntrack_record_error(line_no, reason)
    return port


def _parse_strict_marked_conntrack_line(
    line: str,
    *,
    expected_mark: int,
    line_no: int,
    expected_family: str | None = None,
) -> dict[str, Any]:
    if "\x00" in line:
        raise _conntrack_record_error(line_no, "control_character")
    tokens = line.split()
    if not tokens:
        raise _conntrack_record_error(line_no, "empty_record")
    proto = tokens[0]
    if proto not in ("tcp", "udp"):
        raise _conntrack_record_error(line_no, "unsupported_protocol")
    if len(tokens) < 4:
        raise _conntrack_record_error(line_no, "truncated_header")
    expected_proto_num = "6" if proto == "tcp" else "17"
    if tokens[1] != expected_proto_num:
        raise _conntrack_record_error(line_no, "invalid_protocol_number")
    if len(tokens[2]) > _CONNTRACK_MAX_U32_DIGITS or not _CONNTRACK_DECIMAL_RE.fullmatch(tokens[2]):
        raise _conntrack_record_error(line_no, "invalid_timeout")

    index = 3
    state = "UNREPLIED"
    if proto == "tcp":
        if "=" in tokens[index] or tokens[index].startswith("["):
            raise _conntrack_record_error(line_no, "missing_tcp_state")
        if not _CONNTRACK_STATE_RE.fullmatch(tokens[index]):
            raise _conntrack_record_error(line_no, "invalid_tcp_state")
        state = tokens[index]
        index += 1
    elif "=" not in tokens[index] and not tokens[index].startswith("["):
        if not _CONNTRACK_STATE_RE.fullmatch(tokens[index]):
            raise _conntrack_record_error(line_no, "invalid_udp_state")
        state = tokens[index]
        index += 1

    if index + 4 > len(tokens):
        raise _conntrack_record_error(line_no, "truncated_original_tuple")
    original: dict[str, str] = {}
    for offset, key in enumerate(("src", "dst", "sport", "dport")):
        token = tokens[index + offset]
        prefix = f"{key}="
        if not token.startswith(prefix):
            raise _conntrack_record_error(line_no, f"missing_original_{key}")
        value = token[len(prefix) :]
        if not value or "=" in value:
            raise _conntrack_record_error(line_no, f"invalid_original_{key}")
        original[key] = value
    index += 4

    src_addr = _strict_conntrack_ip(original["src"], line_no, "invalid_original_src")
    dst_addr = _strict_conntrack_ip(original["dst"], line_no, "invalid_original_dst")
    if src_addr.version != dst_addr.version:
        raise _conntrack_record_error(line_no, "mixed_original_address_families")
    record_family = "ipv4" if src_addr.version == 4 else "ipv6"
    if expected_family is not None and record_family != expected_family:
        raise _conntrack_record_error(line_no, "family_mismatch")
    sport = _strict_conntrack_port(original["sport"], line_no, "invalid_original_sport")
    dport = _strict_conntrack_port(original["dport"], line_no, "invalid_original_dport")

    observed_mark: int | None = None
    while index < len(tokens):
        token = tokens[index]
        index += 1
        if token.startswith("["):
            if not _CONNTRACK_FLAG_RE.fullmatch(token):
                raise _conntrack_record_error(line_no, "invalid_status_flag")
            continue
        if "=" not in token:
            raise _conntrack_record_error(line_no, "malformed_trailing_token")
        key, value = token.split("=", 1)
        if not _CONNTRACK_KEY_RE.fullmatch(key) or not value:
            raise _conntrack_record_error(line_no, "malformed_trailing_token")
        if key == "mark":
            if observed_mark is not None:
                raise _conntrack_record_error(line_no, "duplicate_mark")
            if len(value) > _CONNTRACK_MAX_U32_DIGITS or not _CONNTRACK_DECIMAL_RE.fullmatch(value):
                raise _conntrack_record_error(line_no, "invalid_mark")
            parsed_mark = int(value)
            if parsed_mark > 0xFFFFFFFF:
                raise _conntrack_record_error(line_no, "invalid_mark")
            if parsed_mark != expected_mark:
                raise _conntrack_record_error(line_no, "mark_mismatch")
            observed_mark = parsed_mark
        elif key in ("src", "dst"):
            address = _strict_conntrack_ip(value, line_no, f"invalid_{key}")
            if address.version != src_addr.version:
                raise _conntrack_record_error(line_no, "mixed_record_address_families")
        elif key in ("sport", "dport"):
            _strict_conntrack_port(value, line_no, f"invalid_{key}", allow_zero=True)
        elif key in _CONNTRACK_NUMERIC_FIELDS:
            if not _CONNTRACK_DECIMAL_RE.fullmatch(value):
                raise _conntrack_record_error(line_no, f"invalid_{key.replace('-', '_')}")
    if observed_mark is None:
        raise _conntrack_record_error(line_no, "missing_mark")
    return {
        "proto": proto,
        "state": state,
        "src": original["src"],
        "dst": original["dst"],
        "sport": sport,
        "dport": dport,
        "mark": observed_mark,
    }


def list_marked_connections(
    mark: int,
    *,
    family: str | None = None,
    runner: CommandRunner | None = None,
    conntrack: str | None = None,
) -> list[dict[str, Any]]:
    """Enumerate and strictly validate conntrack entries carrying *mark*.

    Unlike :func:`parse_conntrack_output` (useful for arbitrary diagnostic text),
    this verification path fails closed on any non-empty line that is not a
    complete TCP/UDP record with valid original addresses/ports and exactly one
    matching integer ``mark=`` field. Raw records are never included in errors.
    """

    _validate_conntrack_mark(mark)
    family = _validate_conntrack_family(family)
    binary = conntrack or require_conntrack()
    run = runner or subprocess_runner
    argv = [binary, "-L"]
    if family is not None:
        argv.extend(["-f", family])
    argv.extend(["-m", str(mark)])
    try:
        result = run(argv, input_text=None, timeout=10.0)
    except FileNotFoundError as exc:
        raise GuardError(CONNTRACK_UNAVAILABLE, "conntrack binary could not be executed") from exc
    except subprocess.TimeoutExpired as exc:
        raise GuardError(CONNTRACK_UNAVAILABLE, "conntrack listing timed out") from exc
    if result.returncode != 0:
        raise GuardError(CONNTRACK_UNAVAILABLE, "conntrack listing failed", details={"stderr": _tail(result.stderr)})
    if not isinstance(result.stdout, str):
        raise GuardError(
            CONNTRACK_DELETE_FAILED,
            "conntrack listing returned invalid output",
            details={"reason": "invalid_stdout"},
        )
    entries: list[dict[str, Any]] = []
    for line_no, raw_line in enumerate(result.stdout.splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        entries.append(
            _parse_strict_marked_conntrack_line(
                line,
                expected_mark=mark,
                line_no=line_no,
                expected_family=family,
            )
        )
    return entries


def delete_marked_connections(
    mark: int,
    *,
    family: str | None = None,
    runner: CommandRunner | None = None,
    conntrack: str | None = None,
) -> list[str]:
    """Delete all conntrack entries carrying *mark* (forces marked flows to be torn down)."""

    _validate_conntrack_mark(mark)
    family = _validate_conntrack_family(family)
    binary = conntrack or require_conntrack()
    run = runner or subprocess_runner
    argv = [binary, "-D"]
    if family is not None:
        argv.extend(["-f", family])
    argv.extend(["-m", str(mark)])
    try:
        result = run(argv, input_text=None, timeout=10.0)
    except FileNotFoundError as exc:
        raise GuardError(CONNTRACK_UNAVAILABLE, "conntrack binary could not be executed") from exc
    except subprocess.TimeoutExpired as exc:
        raise GuardError(CONNTRACK_DELETE_FAILED, "conntrack delete timed out") from exc
    if result.returncode != 0:
        raise GuardError(CONNTRACK_DELETE_FAILED, "conntrack delete failed", details={"stderr": _tail(result.stderr)})
    return argv


def udp_residual_note() -> dict[str, Any]:
    return {
        "instant_teardown_claimed": False,
        "mechanism": "marked UDP conntrack entries are deleted with conntrack -D -m <mark> after the allow is removed",
        "fallback_bound": "remaining marked UDP conntrack entries expire within nf_conntrack_udp_timeout / nf_conntrack_udp_timeout_stream (sysctl)",
        "new_flows_after_expiry": "blocked by the baseline default-drop ruleset",
    }
