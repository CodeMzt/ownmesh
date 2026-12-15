from __future__ import annotations

import ipaddress
import struct
import types
from collections import deque
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

import pytest

from ownmesh_guards import tcp_diag
from ownmesh_guards.errors import CONNTRACK_DELETE_FAILED, GuardError
from ownmesh_guards.models import RecoveryWindow, recovery_mark
from ownmesh_guards.tcp_diag import (
    AF_INET,
    AF_INET6,
    INET_DIAG_MARK,
    INET_DIAG_NOCOOKIE,
    NLM_F_ACK,
    NLM_F_DUMP,
    NLM_F_DUMP_INTR,
    NLM_F_MULTI,
    NLM_F_REQUEST,
    NLMSG_DONE,
    NLMSG_ERROR,
    NLMSG_OVERRUN,
    SOCK_DESTROY,
    SOCK_DIAG_BY_FAMILY,
    TCP_TIME_WAIT,
    NetlinkSockDiagTransport,
    RecoverySockets,
)

NOW = datetime(2026, 6, 1, 0, 1, 0, tzinfo=UTC)
NONCE = "11" * 16
MARK = recovery_mark(NONCE)
COOKIE_A = (0x11111111, 0x22222222)
COOKIE_B = (0x33333333, 0x44444444)
_OMIT = object()

_NLMSG_HDR = struct.Struct("=IHHII")
_REQ_PREFIX = struct.Struct("=BBBBI")


def make_window(**overrides: Any) -> RecoveryWindow:
    values: dict[str, Any] = {
        "nonce": NONCE,
        "subject": 1000,
        "ip": "100.64.0.10",
        "port": 22,
        "mark": MARK,
        "issued_at": NOW,
        "expires_at": datetime(2026, 6, 1, 0, 2, 0, tzinfo=UTC),
        "policy_sha256": "a" * 64,
        "grant_sha256": "b" * 64,
        "key_id": "kid",
        "platform": "linux",
    }
    values.update(overrides)
    return RecoveryWindow(**values)


def encode_addr(address: str, family: int) -> bytes:
    parsed = ipaddress.ip_address(address)
    if family == AF_INET:
        if isinstance(parsed, ipaddress.IPv6Address):
            if parsed.ipv4_mapped is None:
                raise ValueError("not IPv4-mapped")
            parsed = parsed.ipv4_mapped
        return parsed.packed + b"\x00" * 12
    if isinstance(parsed, ipaddress.IPv4Address):
        parsed = ipaddress.IPv6Address(f"::ffff:{parsed}")
    return parsed.packed


def make_sockid(
    family: int,
    src: str,
    sport: int,
    dst: str,
    dport: int,
    *,
    ifindex: int = 0,
    cookie: tuple[int, int] = COOKIE_A,
) -> bytes:
    return (
        struct.pack("!HH", sport, dport)
        + encode_addr(src, family)
        + encode_addr(dst, family)
        + struct.pack("=I", ifindex)
        + struct.pack("=II", *cookie)
    )


def make_diag_payload(
    *,
    family: int = AF_INET,
    src: str = "100.64.0.2",
    sport: int = 50000,
    dst: str = "100.64.0.10",
    dport: int = 22,
    ifindex: int = 0,
    cookie: tuple[int, int] = COOKIE_A,
    uid: int = 1000,
    mark: Any = 0,
    state: int = 1,
    timer: int = 0,
    inode: int = 12345,
    extra_attrs: bytes = b"",
) -> bytes:
    sockid = make_sockid(
        family, src, sport, dst, dport, ifindex=ifindex, cookie=cookie
    )
    attrs = b""
    if mark is not _OMIT:
        attrs += struct.pack("=HH", 8, INET_DIAG_MARK) + struct.pack("=I", int(mark))
    attrs += extra_attrs
    return (
        struct.pack("=BBBB", family, state, timer, 0)
        + sockid
        + struct.pack("=IIIII", 0, 0, 0, uid, inode)
        + attrs
    )


def wrap_nlmsg(
    msg_type: int, payload: bytes, seq: int, flags: int = 0, pid: int = 0
) -> bytes:
    raw = _NLMSG_HDR.pack(16 + len(payload), msg_type, flags, seq, pid) + payload
    return raw + b"\x00" * ((-len(raw)) % 4)


def ack_datagram(seq: int, error: int = 0) -> bytes:
    return wrap_nlmsg(NLMSG_ERROR, struct.pack("=i", error), seq)


def done_message(seq: int, error: int = 0, flags: int = NLM_F_MULTI) -> bytes:
    return wrap_nlmsg(NLMSG_DONE, struct.pack("=i", error), seq, flags)


def decode_request(data: bytes) -> dict[str, Any]:
    msg_len, msg_type, msg_flags, msg_seq, msg_pid = _NLMSG_HDR.unpack_from(data, 0)
    payload = data[16:msg_len]
    family, protocol, ext, _pad, states = _REQ_PREFIX.unpack_from(payload, 0)
    return {
        "type": msg_type,
        "flags": msg_flags,
        "seq": msg_seq,
        "pid": msg_pid,
        "family": family,
        "protocol": protocol,
        "ext": ext,
        "states": states,
        "sockid": payload[8:56],
    }


class FakeTransport:
    def __init__(self, responder: Callable[[dict[str, Any], FakeTransport], None] | None = None):
        self.responder = responder
        self.responses: deque[bytes | BaseException] = deque()
        self.requests: list[dict[str, Any]] = []
        self.send_timeouts: list[float] = []
        self.recv_timeouts: list[float] = []
        self.recv_interrupts = 0
        self.send_error: BaseException | None = None

    def queue(self, data: bytes | BaseException) -> None:
        self.responses.append(data)

    def send(self, data: bytes, timeout_s: float) -> None:
        self.send_timeouts.append(timeout_s)
        request = decode_request(data)
        self.requests.append(request)
        if self.send_error is not None:
            raise self.send_error
        if self.responder is not None:
            self.responder(request, self)

    def recv(self, timeout_s: float) -> bytes:
        self.recv_timeouts.append(timeout_s)
        if self.recv_interrupts:
            self.recv_interrupts -= 1
            raise InterruptedError("injected interruption")
        if not self.responses:
            raise TimeoutError("injected timeout")
        item = self.responses.popleft()
        if isinstance(item, BaseException):
            raise item
        return item


class FakeNetlinkSocket:
    def __init__(
        self,
        *,
        recv_items: list[Any] | None = None,
        send_error: BaseException | None = None,
        send_result: int | None = None,
    ) -> None:
        self.events: list[tuple[Any, ...]] = []
        self.bind_address: Any = None
        self.recv_items: deque[Any] = deque(recv_items or [])
        self.send_error = send_error
        self.send_result = send_result
        self.closed = False

    def bind(self, address: Any) -> None:
        self.bind_address = address
        self.events.append(("bind", address))

    def settimeout(self, timeout: float) -> None:
        self.events.append(("settimeout", timeout))

    def sendto(self, data: bytes, address: Any) -> int:
        self.events.append(("sendto", data, address))
        if self.send_error is not None:
            raise self.send_error
        return len(data) if self.send_result is None else self.send_result

    def recvmsg(self, size: int, flags: int) -> tuple[bytes, list[Any], int, Any]:
        self.events.append(("recvmsg", size, flags))
        item = self.recv_items.popleft()
        if isinstance(item, BaseException):
            raise item
        return item

    def close(self) -> None:
        self.closed = True


class KernelTransport(FakeTransport):
    """Offline in-memory SOCK_DIAG kernel model for unit tests."""

    def __init__(
        self,
        *,
        chunk_size: int | None = None,
        dump_intr: bool = False,
        dump_error: int | None = None,
        drop_done: bool = False,
        destroy_error: int | None = None,
        keep_after_destroy: bool = False,
        drop_ack: bool = False,
        reuse_cookie: tuple[int, int] | None = None,
        reuse_state: int | None = None,
        dump_transform: Callable[[bytes, dict[str, Any]], bytes] | None = None,
    ):
        super().__init__(self._respond)
        self.sockets: list[dict[str, Any]] = []
        self.chunk_size = chunk_size
        self.dump_intr = dump_intr
        self.dump_error = dump_error
        self.drop_done = drop_done
        self.destroy_error = destroy_error
        self.keep_after_destroy = keep_after_destroy
        self.drop_ack = drop_ack
        self.reuse_cookie = reuse_cookie
        self.reuse_state = reuse_state
        self.dump_transform = dump_transform

    def add_socket(self, **overrides: Any) -> dict[str, Any]:
        spec: dict[str, Any] = {
            "family": AF_INET,
            "src": "100.64.0.2",
            "sport": 50000,
            "dst": "100.64.0.10",
            "dport": 22,
            "ifindex": 0,
            "cookie": COOKIE_A,
            "uid": 1000,
            "mark": 0,
            "state": 1,
            "timer": 0,
            "inode": 12345,
            "extra_attrs": b"",
        }
        spec.update(overrides)
        self.sockets.append(spec)
        return spec

    def _dump_payload(self, family: int) -> list[bytes]:
        return [
            make_diag_payload(
                family=spec["family"],
                src=spec["src"],
                sport=spec["sport"],
                dst=spec["dst"],
                dport=spec["dport"],
                ifindex=spec["ifindex"],
                cookie=spec["cookie"],
                uid=spec["uid"],
                mark=spec["mark"],
                state=spec["state"],
                timer=spec["timer"],
                inode=spec["inode"],
                extra_attrs=spec["extra_attrs"],
            )
            for spec in self.sockets
            if spec["family"] == family
        ]

    def _respond(self, request: dict[str, Any], transport: FakeTransport) -> None:
        seq = request["seq"]
        if request["type"] == SOCK_DIAG_BY_FAMILY and request["flags"] & NLM_F_DUMP:
            if self.dump_error is not None:
                transport.queue(ack_datagram(seq, self.dump_error))
                return
            payloads = self._dump_payload(request["family"])
            flags = NLM_F_MULTI | (NLM_F_DUMP_INTR if self.dump_intr else 0)
            messages = [
                wrap_nlmsg(SOCK_DIAG_BY_FAMILY, payload, seq, flags)
                for payload in payloads
            ]
            chunk = self.chunk_size or max(1, len(messages))
            if not messages:
                messages = [wrap_nlmsg(SOCK_DIAG_BY_FAMILY, self.dump_transform(b"", request) if self.dump_transform else b"", seq, flags)] if self.dump_transform else []
            groups: list[list[bytes]] = [messages[i : i + chunk] for i in range(0, len(messages), chunk)]
            if not groups:
                groups = [[]]
            for index, group in enumerate(groups):
                datagram = b"".join(group)
                if index == len(groups) - 1 and not self.drop_done:
                    datagram += done_message(seq)
                if datagram:
                    transport.queue(datagram)
            return
        if request["type"] == SOCK_DESTROY:
            if self.destroy_error is not None:
                transport.queue(ack_datagram(seq, self.destroy_error))
                return
            if self.drop_ack:
                return
            matched_index = None
            for index, spec in enumerate(self.sockets):
                if spec["family"] != request["family"]:
                    continue
                candidate = make_sockid(
                    spec["family"],
                    spec["src"],
                    spec["sport"],
                    spec["dst"],
                    spec["dport"],
                    ifindex=spec["ifindex"],
                    cookie=spec["cookie"],
                )
                if candidate == request["sockid"]:
                    matched_index = index
                    break
            if matched_index is None:
                transport.queue(ack_datagram(seq, -2))
                return
            if not self.keep_after_destroy:
                old = self.sockets.pop(matched_index)
                if self.reuse_cookie is not None:
                    replacement = {**old, "cookie": self.reuse_cookie}
                    if self.reuse_state is not None:
                        replacement["state"] = self.reuse_state
                    self.sockets.append(replacement)
            transport.queue(ack_datagram(seq, 0))
            return
        raise AssertionError(f"unexpected request {request['type']}")


def entry(**overrides: Any) -> dict[str, Any]:
    record: dict[str, Any] = {
        "proto": "tcp",
        "state": "ESTABLISHED",
        "src": "100.64.0.2",
        "dst": "100.64.0.10",
        "sport": 50000,
        "dport": 22,
        "mark": MARK,
    }
    record.update(overrides)
    return record


def assert_guard_error(exc_info: pytest.ExceptionInfo[GuardError]) -> GuardError:
    error = exc_info.value
    assert isinstance(error, GuardError)
    assert error.code == CONNTRACK_DELETE_FAILED
    return error


def test_snapshot_excludes_existing_connection_and_closes_only_marked_target() -> None:
    window = make_window()
    old_cookie = (0x01020304, 0x05060708)
    new_cookie = COOKIE_B
    transport = KernelTransport()
    transport.add_socket(cookie=old_cookie, sport=40000)
    sockets = RecoverySockets(transport=transport)
    sockets.snapshot(window)
    assert len(transport.requests) == 2
    assert all(r["type"] == SOCK_DIAG_BY_FAMILY for r in transport.requests)

    transport.add_socket(cookie=new_cookie, sport=50000)
    closed = sockets.close_marked(window, [entry(sport=40000, mark=0), entry(sport=50000)])
    assert closed == 1
    destroy_requests = [r for r in transport.requests if r["type"] == SOCK_DESTROY]
    assert len(destroy_requests) == 1
    assert destroy_requests[0]["family"] == AF_INET
    assert destroy_requests[0]["protocol"] == 6
    assert destroy_requests[0]["flags"] == NLM_F_REQUEST | NLM_F_ACK
    assert struct.unpack_from("=II", destroy_requests[0]["sockid"], 40) == new_cookie
    assert [s["cookie"] for s in transport.sockets] == [old_cookie]


def test_snapshot_excludes_existing_connection_even_if_marked_during_window() -> None:
    window = make_window()
    old_cookie = (0x01020304, 0x05060708)
    new_cookie = COOKIE_B
    transport = KernelTransport()
    transport.add_socket(cookie=old_cookie, sport=40000)
    sockets = RecoverySockets(transport=transport)
    sockets.snapshot(window)
    transport.add_socket(cookie=new_cookie, sport=50001)
    closed = sockets.close_marked(
        window,
        [entry(sport=40000), entry(sport=50001)],
    )
    assert closed == 1
    destroy_cookies = [
        struct.unpack_from("=II", r["sockid"], 40)
        for r in transport.requests
        if r["type"] == SOCK_DESTROY
    ]
    assert destroy_cookies == [new_cookie]
    assert old_cookie in [s["cookie"] for s in transport.sockets]


def test_close_marked_requires_snapshot_and_empty_entries_returns_zero() -> None:
    window = make_window()
    transport = KernelTransport()
    transport.add_socket()
    sockets = RecoverySockets(transport=transport)
    assert sockets.close_marked(window, []) == 0
    assert transport.requests == []
    with pytest.raises(GuardError) as exc:
        sockets.close_marked(window, [entry()])
    assert_guard_error(exc)
    assert transport.requests == []


def test_repeated_snapshot_does_not_absorb_post_install_sockets() -> None:
    window = make_window()
    old_cookie = (0x01020304, 0x05060708)
    transport = KernelTransport()
    transport.add_socket(cookie=old_cookie, sport=40000)
    sockets = RecoverySockets(transport=transport)
    sockets.snapshot(window)
    transport.add_socket(cookie=COOKIE_B, sport=50000)
    sockets.snapshot(window)  # idempotent: keeps only pre-install snapshot
    closed = sockets.close_marked(window, [entry(sport=40000), entry(sport=50000)])
    assert closed == 1
    destroy_cookies = [
        struct.unpack_from("=II", r["sockid"], 40)
        for r in transport.requests
        if r["type"] == SOCK_DESTROY
    ]
    assert destroy_cookies == [COOKIE_B]


def test_close_marked_matches_full_tuple_exact_mark_uid_endpoint_protocol() -> None:
    window = make_window()
    transport = KernelTransport()
    sockets = RecoverySockets(transport=transport)
    sockets.snapshot(window)
    transport.add_socket(cookie=COOKIE_A, sport=50000)
    # None of these entries may authorize closing the marked socket.
    ignored = [
        entry(proto="udp"),
        entry(mark=MARK ^ 1),
        entry(mark=None),
        entry(dst="100.64.0.11"),
        entry(dport=443),
        entry(src="100.64.0.3"),
        entry(sport=50001),
    ]
    assert sockets.close_marked(window, ignored) == 0
    assert not any(r["type"] == SOCK_DESTROY for r in transport.requests)
    # Exact tuple/endpoint/mark matches and closes the socket.
    assert sockets.close_marked(window, [entry()]) == 1
    assert len([r for r in transport.requests if r["type"] == SOCK_DESTROY]) == 1
    assert transport.sockets == []


def test_close_marked_cookie_filters_and_socket_mark() -> None:
    window = make_window()
    transport = KernelTransport()
    sockets = RecoverySockets(transport=transport)
    sockets.snapshot(window)
    transport.add_socket(cookie=COOKIE_A, sport=50000, mark=0)
    transport.add_socket(cookie=COOKIE_B, sport=50001, mark=0xDEADBEEF)
    transport.add_socket(cookie=(0x55555555, 0x66666666), sport=50002, uid=1001)
    entries = [entry(sport=50000), entry(sport=50002)]
    closed = sockets.close_marked(window, entries)
    assert closed == 1
    destroy_cookies = [
        struct.unpack_from("=II", r["sockid"], 40)
        for r in transport.requests
        if r["type"] == SOCK_DESTROY
    ]
    assert destroy_cookies == [COOKIE_A]
    # The conflicting-mark socket was not in the entry targets and stays untouched.
    assert COOKIE_B in [s["cookie"] for s in transport.sockets]


def test_close_marked_so_mark_conflict_fails_closed_without_destroy() -> None:
    window = make_window()
    transport = KernelTransport()
    sockets = RecoverySockets(transport=transport)
    sockets.snapshot(window)
    transport.add_socket(cookie=COOKIE_A, sport=50000, mark=0xDEADBEEF)
    with pytest.raises(GuardError) as exc:
        sockets.close_marked(window, [entry(sport=50000)])
    error = assert_guard_error(exc)
    assert "SO_MARK" in error.message
    assert error.details["socket_mark"] == 0xDEADBEEF
    assert error.details["recovery_mark"] == MARK
    assert not [r for r in transport.requests if r["type"] == SOCK_DESTROY]
    assert [s["cookie"] for s in transport.sockets] == [COOKIE_A]


def test_so_mark_conflict_fails_closed_before_destroying_other_matches() -> None:
    window = make_window()
    transport = KernelTransport()
    sockets = RecoverySockets(transport=transport)
    sockets.snapshot(window)
    transport.add_socket(cookie=COOKIE_A, sport=50000, mark=0)
    transport.add_socket(cookie=COOKIE_B, sport=50001, mark=0xDEADBEEF)
    with pytest.raises(GuardError) as exc:
        sockets.close_marked(window, [entry(sport=50001), entry(sport=50000)])
    assert_guard_error(exc)
    # Validation completes before any destroy is sent: no partial cleanup.
    assert not [r for r in transport.requests if r["type"] == SOCK_DESTROY]
    assert [s["cookie"] for s in transport.sockets] == [COOKIE_A, COOKIE_B]


def test_so_mark_conflict_on_preexisting_snapshot_cookie_is_excluded_not_failed() -> None:
    window = make_window()
    old_cookie = (0x01020304, 0x05060708)
    transport = KernelTransport()
    transport.add_socket(cookie=old_cookie, sport=40000, mark=0xDEADBEEF)
    sockets = RecoverySockets(transport=transport)
    sockets.snapshot(window)
    # The pre-existing same-UID socket is excluded by snapshot before the
    # SO_MARK conflict check; it is neither destroyed nor reported as failure.
    assert sockets.close_marked(window, [entry(sport=40000)]) == 0
    assert not [r for r in transport.requests if r["type"] == SOCK_DESTROY]
    assert [s["cookie"] for s in transport.sockets] == [old_cookie]


def test_close_marked_accepts_exact_socket_mark_and_missing_mark_attr() -> None:
    window = make_window()
    transport = KernelTransport()
    sockets = RecoverySockets(transport=transport)
    sockets.snapshot(window)
    transport.add_socket(cookie=COOKIE_A, sport=50000, mark=MARK)
    transport.add_socket(cookie=COOKIE_B, sport=50001, mark=_OMIT)
    closed = sockets.close_marked(window, [entry(sport=50000), entry(sport=50001)])
    assert closed == 2
    assert transport.sockets == []


def test_rejects_wildcard_or_zero_cookie_before_destroy() -> None:
    window = make_window()
    for bad_cookie in ((INET_DIAG_NOCOOKIE, INET_DIAG_NOCOOKIE), (0, 0)):
        transport = KernelTransport()
        transport.add_socket(cookie=bad_cookie)
        sockets = RecoverySockets(transport=transport)
        # Snapshot must fail closed when a matching existing socket has no usable cookie.
        with pytest.raises(GuardError) as snap_exc:
            sockets.snapshot(window)
        assert_guard_error(snap_exc)
        # A wildcard cookie on a matched recovery socket must also fail closed.
        sockets2 = RecoverySockets(transport=transport)
        sockets2._snapshots[(window.nonce, window.policy_sha256, 1000, "100.64.0.10", 22, MARK)] = set()
        with pytest.raises(GuardError) as close_exc:
            sockets2.close_marked(window, [entry()])
        assert_guard_error(close_exc)
        assert not any(r["type"] == SOCK_DESTROY for r in transport.requests)


def test_invalid_marked_entries_fail_closed() -> None:
    window = make_window()
    sockets = RecoverySockets(transport=KernelTransport())
    for bad_entries in (
        ["not-a-dict"],
        [entry(src="*")],
        [entry(dst="0.0.0.0")],
        [entry(sport=0)],
        [entry(sport=True)],
        [entry(dst=None)],
    ):
        with pytest.raises(GuardError) as exc:
            sockets.close_marked(window, bad_entries)
        assert_guard_error(exc)


def test_destroy_request_reuses_exact_kernel_sockid_and_cookie() -> None:
    window = make_window()
    transport = KernelTransport()
    sockets = RecoverySockets(transport=transport)
    sockets.snapshot(window)
    transport.add_socket(
        cookie=(0xAABBCCDD, 0x01020304),
        ifindex=7,
        src="100.64.0.2",
        sport=51234,
        dst="100.64.0.10",
        dport=22,
    )
    assert sockets.close_marked(window, [entry(sport=51234)]) == 1
    destroy = next(r for r in transport.requests if r["type"] == SOCK_DESTROY)
    expected_sockid = make_sockid(
        AF_INET,
        "100.64.0.2",
        51234,
        "100.64.0.10",
        22,
        ifindex=7,
        cookie=(0xAABBCCDD, 0x01020304),
    )
    assert destroy["sockid"] == expected_sockid
    assert struct.unpack_from("=I", destroy["sockid"], 36)[0] == 7
    assert struct.unpack_from("=II", destroy["sockid"], 40) == (0xAABBCCDD, 0x01020304)


def test_destroy_failure_ack_errno_raises_and_does_not_claim_success() -> None:
    window = make_window()
    transport = KernelTransport(destroy_error=-13)
    sockets = RecoverySockets(transport=transport)
    sockets.snapshot(window)
    transport.add_socket()
    with pytest.raises(GuardError) as exc:
        sockets.close_marked(window, [entry()])
    error = assert_guard_error(exc)
    assert error.details["errno"] == -13


def test_destroy_missing_ack_times_out_with_guard_error() -> None:
    window = make_window()
    transport = KernelTransport(drop_ack=True)
    sockets = RecoverySockets(transport=transport)
    sockets.snapshot(window)
    transport.add_socket()
    with pytest.raises(GuardError) as exc:
        sockets.close_marked(window, [entry()])
    assert_guard_error(exc)


def test_final_disappearance_is_verified() -> None:
    window = make_window()
    transport = KernelTransport(keep_after_destroy=True)
    sockets = RecoverySockets(transport=transport)
    sockets.snapshot(window)
    transport.add_socket()
    with pytest.raises(GuardError) as exc:
        sockets.close_marked(window, [entry()])
    error = assert_guard_error(exc)
    assert "still present" in error.message


def test_destroy_old_cookie_does_not_hit_reused_4tuple() -> None:
    window = make_window()
    transport = KernelTransport(reuse_cookie=COOKIE_B)
    sockets = RecoverySockets(transport=transport)
    sockets.snapshot(window)
    transport.add_socket(cookie=COOKIE_A, sport=50000)
    assert sockets.close_marked(window, [entry(sport=50000)]) == 1
    destroy = [r for r in transport.requests if r["type"] == SOCK_DESTROY]
    assert len(destroy) == 1
    assert struct.unpack_from("=II", destroy[0]["sockid"], 40) == COOKIE_A
    assert [s["cookie"] for s in transport.sockets] == [COOKIE_B]


def test_multiple_marked_sockets_returns_actual_closed_count() -> None:
    window = make_window()
    transport = KernelTransport()
    sockets = RecoverySockets(transport=transport)
    sockets.snapshot(window)
    transport.add_socket(cookie=COOKIE_A, sport=50000)
    transport.add_socket(cookie=COOKIE_B, sport=50001)
    closed = sockets.close_marked(
        window,
        [entry(sport=50000), entry(sport=50001), entry(sport=50001)],
    )
    assert closed == 2
    assert transport.sockets == []
    assert len([r for r in transport.requests if r["type"] == SOCK_DESTROY]) == 2


def test_ipv6_native_socket_and_entry_are_supported() -> None:
    window = make_window(ip="fd00::10", port=443)
    transport = KernelTransport()
    sockets = RecoverySockets(transport=transport)
    sockets.snapshot(window)
    transport.add_socket(
        family=AF_INET6,
        src="fd00::2",
        sport=51000,
        dst="fd00::10",
        dport=443,
        cookie=COOKIE_B,
    )
    closed = sockets.close_marked(
        window,
        [entry(src="fd00::2", dst="fd00::10", sport=51000, dport=443)],
    )
    assert closed == 1
    destroy = next(r for r in transport.requests if r["type"] == SOCK_DESTROY)
    assert destroy["family"] == AF_INET6
    assert destroy["protocol"] == 6
    assert struct.unpack_from("=II", destroy["sockid"], 40) == COOKIE_B


def test_ipv4_mapped_ipv6_socket_matches_ipv4_entry_and_endpoint() -> None:
    window = make_window(ip="100.64.0.10", port=22)
    transport = KernelTransport()
    sockets = RecoverySockets(transport=transport)
    sockets.snapshot(window)
    transport.add_socket(
        family=AF_INET6,
        src="::ffff:100.64.0.2",
        sport=52000,
        dst="::ffff:100.64.0.10",
        dport=22,
        cookie=COOKIE_B,
    )
    closed = sockets.close_marked(
        window,
        [entry(src="100.64.0.2", dst="100.64.0.10", sport=52000)],
    )
    assert closed == 1
    destroy = next(r for r in transport.requests if r["type"] == SOCK_DESTROY)
    assert destroy["family"] == AF_INET6
    assert struct.unpack_from("=II", destroy["sockid"], 40) == COOKIE_B
    assert transport.sockets == []


def test_multipart_dump_across_datagrams_and_stale_sequence_is_ignored() -> None:
    window = make_window()
    transport = KernelTransport(chunk_size=1)
    for sport in (50000, 50001, 50002):
        transport.add_socket(cookie=(sport, 1), sport=sport)
    original_send = transport.send

    def send_with_stale(data: bytes, timeout_s: float) -> None:
        original_send(data, timeout_s)
        request = transport.requests[-1]
        if request["type"] == SOCK_DIAG_BY_FAMILY:
            stale = wrap_nlmsg(
                SOCK_DIAG_BY_FAMILY,
                make_diag_payload(cookie=COOKIE_A, sport=59999, uid=1000),
                request["seq"] + 7,
                NLM_F_MULTI,
            )
            transport.responses.appendleft(stale)

    transport.send = send_with_stale  # type: ignore[method-assign]
    sockets = RecoverySockets(transport=transport)
    sockets.snapshot(window)
    transport.add_socket(cookie=(50003, 1), sport=50003)
    closed = sockets.close_marked(window, [entry(sport=50003)])
    assert closed == 1


def test_dump_interrupt_overrun_error_and_truncation_fail_closed() -> None:
    window = make_window()
    cases: list[tuple[KernelTransport, str]] = []

    intr = KernelTransport(dump_intr=True)
    intr.add_socket()
    cases.append((intr, "interrupted"))

    overrun = KernelTransport()

    def overrun_responder(request: dict[str, Any], tr: FakeTransport) -> None:
        if request["type"] == SOCK_DIAG_BY_FAMILY:
            tr.queue(wrap_nlmsg(NLMSG_OVERRUN, b"", request["seq"]))

    overrun.responder = overrun_responder
    cases.append((overrun, "overrun"))

    error = KernelTransport(dump_error=-5)
    cases.append((error, "failed"))

    for transport, fragment in cases:
        sockets = RecoverySockets(transport=transport)
        with pytest.raises(GuardError) as exc:
            sockets.snapshot(window)
        error_obj = assert_guard_error(exc)
        assert fragment in error_obj.message.lower()


def test_truncated_netlink_message_and_attribute_fail_closed() -> None:
    window = make_window()

    def truncated_header(request: dict[str, Any], tr: FakeTransport) -> None:
        if request["type"] == SOCK_DIAG_BY_FAMILY:
            tr.queue(b"\x10\x00")

    transport = FakeTransport(truncated_header)
    with pytest.raises(GuardError) as exc:
        RecoverySockets(transport=transport).snapshot(window)
    assert_guard_error(exc)

    def truncated_message(request: dict[str, Any], tr: FakeTransport) -> None:
        if request["type"] == SOCK_DIAG_BY_FAMILY:
            header = _NLMSG_HDR.pack(200, SOCK_DIAG_BY_FAMILY, NLM_F_MULTI, request["seq"], 0)
            tr.queue(header + b"\x00" * 10)

    with pytest.raises(GuardError) as exc2:
        RecoverySockets(transport=FakeTransport(truncated_message)).snapshot(window)
    assert_guard_error(exc2)

    bad_attr_payload = make_diag_payload(
        extra_attrs=struct.pack("=HH", 8, INET_DIAG_MARK) + b"\x01",
    )

    def truncated_attr(request: dict[str, Any], tr: FakeTransport) -> None:
        if request["type"] == SOCK_DIAG_BY_FAMILY:
            item = wrap_nlmsg(SOCK_DIAG_BY_FAMILY, bad_attr_payload, request["seq"], NLM_F_MULTI)
            tr.queue(item + done_message(request["seq"]))

    with pytest.raises(GuardError) as exc3:
        RecoverySockets(transport=FakeTransport(truncated_attr)).snapshot(window)
    assert_guard_error(exc3)


def test_done_with_negative_status_fails_closed() -> None:
    window = make_window()

    def responder(request: dict[str, Any], tr: FakeTransport) -> None:
        if request["type"] == SOCK_DIAG_BY_FAMILY:
            tr.queue(done_message(request["seq"], -5))

    with pytest.raises(GuardError) as exc:
        RecoverySockets(transport=FakeTransport(responder)).snapshot(window)
    assert_guard_error(exc)


def test_interrupted_receive_retries_within_deadline() -> None:
    window = make_window()
    transport = KernelTransport()
    transport.add_socket()
    transport.recv_interrupts = 2
    sockets = RecoverySockets(transport=transport)
    sockets.snapshot(window)
    assert len(transport.recv_timeouts) >= 2
    assert all(timeout > 0 for timeout in transport.recv_timeouts)


def test_timeout_and_monotonic_deadline_are_enforced() -> None:
    window = make_window()
    ticks = iter([100.0, 100.0, 106.0])
    transport = KernelTransport()
    transport.add_socket()
    sockets = RecoverySockets(
        transport=transport,
        timeout_s=5.0,
        clock=lambda: next(ticks),
    )
    with pytest.raises(GuardError) as exc:
        sockets.snapshot(window)
    error = assert_guard_error(exc)
    assert "timed out" in error.message.lower()

    transport2 = FakeTransport(lambda _request, _tr: None)
    sockets2 = RecoverySockets(transport=transport2, timeout_s=0.5)
    with pytest.raises(GuardError) as exc2:
        sockets2.snapshot(window)
    assert_guard_error(exc2)
    assert transport2.recv_timeouts and transport2.recv_timeouts[0] <= 0.5


def test_other_platform_imports_and_default_transport_fails_closed_without_netlink(monkeypatch) -> None:
    monkeypatch.setattr(tcp_diag, "sys", types.SimpleNamespace(platform="win32"))
    window = make_window()
    sockets = RecoverySockets()
    with pytest.raises(GuardError) as exc:
        sockets.snapshot(window)
    error = assert_guard_error(exc)
    assert "Linux" in error.message


def test_non_linux_window_rejected_before_transport() -> None:
    transport = FakeTransport()
    with pytest.raises(GuardError) as exc:
        RecoverySockets(transport=transport).snapshot(make_window(platform="windows"))
    assert_guard_error(exc)
    assert transport.requests == []


@pytest.mark.parametrize("bad_mark", [0, 1, 0x12345678, 0x4EFFFFFF, 0x50000000, -1])
def test_zero_and_non_recovery_marks_are_rejected_before_transport(bad_mark: int) -> None:
    window = make_window(mark=bad_mark)
    transport = FakeTransport()
    sockets = RecoverySockets(transport=transport)
    with pytest.raises(GuardError) as exc:
        sockets.snapshot(window)
    assert_guard_error(exc)
    with pytest.raises(GuardError) as exc2:
        sockets.close_marked(window, [entry(mark=bad_mark)])
    assert_guard_error(exc2)
    assert transport.requests == []
    assert transport.send_timeouts == []


def test_minimal_recovery_mark_prefix_is_accepted() -> None:
    window = make_window(mark=recovery_mark("00" * 16))
    transport = KernelTransport()
    RecoverySockets(transport=transport).snapshot(window)
    assert len(transport.requests) == 2


def test_time_wait_socket_is_not_active_fd_for_snapshot_or_close() -> None:
    window = make_window()
    transport = KernelTransport()
    transport.add_socket(cookie=COOKIE_A, sport=50000, state=TCP_TIME_WAIT)
    sockets = RecoverySockets(transport=transport)
    # TIME_WAIT is ignored by snapshot, so it does not whitelist a later active
    # socket that happens to carry the same cookie/4-tuple.
    sockets.snapshot(window)
    transport.sockets = []
    transport.add_socket(cookie=COOKIE_A, sport=50000, state=1)
    assert sockets.close_marked(window, [entry(sport=50000)]) == 1
    assert transport.sockets == []

    transport2 = KernelTransport()
    sockets2 = RecoverySockets(transport=transport2)
    sockets2.snapshot(window)
    # A TIME_WAIT entry, even with a matching tuple, UID, endpoint and a
    # conflicting SO_MARK, is not a live fd and is neither destroyed nor failed.
    transport2.add_socket(cookie=COOKIE_A, sport=50000, state=TCP_TIME_WAIT, mark=0xDEADBEEF)
    assert sockets2.close_marked(window, [entry(sport=50000)]) == 0
    assert not [r for r in transport2.requests if r["type"] == SOCK_DESTROY]
    assert len(transport2.sockets) == 1

    transport3 = KernelTransport()
    sockets3 = RecoverySockets(transport=transport3)
    sockets3.snapshot(window)
    # inet_twsk_diag_fill() uses timer=3 and tw_substate for timewait entries.
    transport3.add_socket(cookie=COOKIE_A, sport=50000, state=5, timer=3)
    assert sockets3.close_marked(window, [entry(sport=50000)]) == 0
    assert not [r for r in transport3.requests if r["type"] == SOCK_DESTROY]


def test_time_wait_after_destroy_is_not_reported_as_lingering_active_socket() -> None:
    window = make_window()
    transport = KernelTransport(reuse_cookie=COOKIE_A, reuse_state=TCP_TIME_WAIT)
    sockets = RecoverySockets(transport=transport)
    sockets.snapshot(window)
    transport.add_socket(cookie=COOKIE_A, sport=50000, state=1)
    assert sockets.close_marked(window, [entry(sport=50000)]) == 1
    assert transport.sockets[0]["state"] == TCP_TIME_WAIT


def test_default_transport_recvmsg_requires_kernel_pid0_source() -> None:
    for bad_address in ((1234, 0), (0, 1), None, ("0", 0), (0,), (False, 0)):
        sock = FakeNetlinkSocket(recv_items=[(b"payload", [], 0, bad_address)])
        transport = NetlinkSockDiagTransport(socket_factory=lambda s=sock: s)
        with pytest.raises(GuardError) as exc:
            transport.recv(1.0)
        assert_guard_error(exc)
        assert ("settimeout", 1.0) in sock.events
        transport.close()
        assert sock.closed is True

    ok_sock = FakeNetlinkSocket(recv_items=[(b"kernel-payload", [], 0, (0, 0))])
    ok_transport = NetlinkSockDiagTransport(socket_factory=lambda: ok_sock)
    assert ok_transport.recv(0.75) == b"kernel-payload"
    assert ok_sock.bind_address == (0, 0)
    event_names = [event[0] for event in ok_sock.events]
    assert event_names == ["bind", "settimeout", "recvmsg"]
    ok_transport.close()

    trunc_sock = FakeNetlinkSocket(recv_items=[(b"payload", [], 0x20, (0, 0))])
    trunc_transport = NetlinkSockDiagTransport(socket_factory=lambda: trunc_sock)
    with pytest.raises(GuardError) as trunc_exc:
        trunc_transport.recv(0.5)
    assert_guard_error(trunc_exc)


def test_default_transport_sets_timeout_before_first_and_every_send() -> None:
    sock = FakeNetlinkSocket()
    transport = NetlinkSockDiagTransport(socket_factory=lambda: sock)
    transport.send(b"request-1", 1.25)
    transport.send(b"request-2", 0.5)
    assert sock.bind_address == (0, 0)
    event_names = [event[0] for event in sock.events]
    assert event_names == ["bind", "settimeout", "sendto", "settimeout", "sendto"]
    assert ("settimeout", 1.25) in sock.events
    assert ("sendto", b"request-1", (0, 0)) in sock.events
    assert ("settimeout", 0.5) in sock.events
    assert ("sendto", b"request-2", (0, 0)) in sock.events
    transport.close()

    timeout_sock = FakeNetlinkSocket(send_error=TimeoutError("injected send timeout"))
    timeout_transport = NetlinkSockDiagTransport(socket_factory=lambda: timeout_sock)
    with pytest.raises(TimeoutError):
        timeout_transport.send(b"request", 0.25)
    timeout_transport.close()


def test_all_sends_are_bounded_by_remaining_operation_deadline() -> None:
    ticks = iter([10.0] + [10.0 + i * 0.1 for i in range(1, 40)])
    transport = KernelTransport()
    sockets = RecoverySockets(transport=transport, timeout_s=5.0, clock=lambda: next(ticks))
    sockets.snapshot(make_window())
    assert len(transport.send_timeouts) == 2
    assert all(0 < timeout <= 5.0 for timeout in transport.send_timeouts)
    assert transport.send_timeouts == sorted(transport.send_timeouts, reverse=True)

    # Once the total deadline has elapsed, no send is attempted.
    expired_transport = FakeTransport()
    expired_ticks = iter([0.0, 6.0])
    with pytest.raises(GuardError) as exc:
        RecoverySockets(
            transport=expired_transport,
            timeout_s=5.0,
            clock=lambda: next(expired_ticks),
        ).snapshot(make_window())
    assert_guard_error(exc)
    assert expired_transport.requests == []
    assert expired_transport.send_timeouts == []

    # A blocked send timeout is converted to the stable GuardError code.
    blocked = FakeTransport(lambda _request, _transport: None)
    blocked.send_error = TimeoutError("injected blocked send")
    with pytest.raises(GuardError) as exc2:
        RecoverySockets(transport=blocked, timeout_s=1.0).snapshot(make_window())
    assert_guard_error(exc2)
    assert blocked.send_timeouts
    assert all(0 < timeout <= 1.0 for timeout in blocked.send_timeouts)
