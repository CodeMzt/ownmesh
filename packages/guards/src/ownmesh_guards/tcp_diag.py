"""Linux ``NETLINK_SOCK_DIAG`` TCP enumeration and cookie-scoped socket destroy.

This module is pure standard library and keeps all kernel interaction behind an
injectable transport so unit tests never open a netlink socket or touch host
connections. Importing the module is safe on non-Linux platforms; the default
Linux transport fails closed with ``GuardError(CONNTRACK_DELETE_FAILED, ...)``
when used anywhere else or when any dump/destroy verification step fails.

Safety invariants:

* Sockets are matched only on the complete TCP 4-tuple, the recovery window's
  exact conntrack mark, the exact granted UID, and the exact granted endpoint.
* ``snapshot(window)`` records existing same-UID socket cookies before the
  allow is installed; those cookies are never targeted by ``close_marked``.
* ``SOCK_DESTROY`` reuses the exact ``inet_diag_sockid`` bytes returned by the
  kernel (including family, addresses, ports, interface index and cookie) so a
  kernel cookie mismatch cannot destroy a socket that reused the 4-tuple.
* Wildcard/unknown cookies (``INET_DIAG_NOCOOKIE`` or all-zero) are rejected.
* Netlink dumps are bounded by a monotonic deadline and must terminate with
  ``NLMSG_DONE``. Truncated messages/attributes, ``NLM_F_DUMP_INTR``,
  ``NLMSG_OVERRUN``, negative dump status, nonzero destroy errno, missing ACK
  and sockets that remain after destroy all fail closed.
"""

from __future__ import annotations

import contextlib
import errno
import ipaddress
import os
import socket as _socket
import struct
import sys
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from typing import Any, Protocol

from .errors import CONNTRACK_DELETE_FAILED, GuardError
from .models import RECOVERY_MARK_MASK, RECOVERY_MARK_PREFIX, RecoveryWindow

AF_INET = 2
AF_INET6 = 10
IPPROTO_TCP = 6
NETLINK_SOCK_DIAG = 4
SOCK_DIAG_BY_FAMILY = 20
SOCK_DESTROY = 21

NLM_F_REQUEST = 0x01
NLM_F_MULTI = 0x02
NLM_F_ACK = 0x04
NLM_F_DUMP_INTR = 0x10
NLM_F_DUMP = 0x300
MSG_TRUNC = 0x20

NLMSG_NOOP = 1
NLMSG_ERROR = 2
NLMSG_DONE = 3
NLMSG_OVERRUN = 4

INET_DIAG_MARK = 15
INET_DIAG_NOCOOKIE = 0xFFFFFFFF
NLA_TYPE_MASK = 0x3FFF
TCP_TIME_WAIT = 6

NLMSG_HEADER_SIZE = 16
INET_DIAG_SOCKID_SIZE = 48
INET_DIAG_REQ_V2_SIZE = 56
INET_DIAG_MSG_SIZE = 72

DEFAULT_TIMEOUT_S = 5.0
MAX_NETLINK_MESSAGES = 65536
MAX_DUMP_SOCKETS = 65536
MAX_INTERRUPT_RETRIES = 8

_NLMSG_HEADER = struct.Struct("=IHHII")
_REQ_V2_PREFIX = struct.Struct("=BBBBI")
_NLA_HEADER = struct.Struct("=HH")
_DIAG_FIXED = struct.Struct("=BBBB")
_DIAG_TAIL = struct.Struct("=IIIII")
_NET_PORTS = struct.Struct("!HH")
_U32 = struct.Struct("=I")
_S32 = struct.Struct("=i")
_NLA_U32 = struct.Struct("=I")


def _fail(message: str, *, details: dict[str, Any] | None = None) -> GuardError:
    return GuardError(CONNTRACK_DELETE_FAILED, message, details=details)


def _canonical_ip(value: str) -> str:
    address = ipaddress.ip_address(value)
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return str(address)


def _decode_ip(family: int, raw: bytes) -> str:
    if family == AF_INET:
        address = ipaddress.IPv4Address(raw[:4])
    elif family == AF_INET6:
        address = ipaddress.IPv6Address(raw)
    else:
        raise _fail("socket diagnostic entry has an unsupported address family", details={"family": family})
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return str(address)


def _valid_port(value: object) -> bool:
    return not isinstance(value, bool) and isinstance(value, int) and 1 <= value <= 0xFFFF


def _cookie_is_valid(cookie: tuple[int, int]) -> bool:
    if cookie == (INET_DIAG_NOCOOKIE, INET_DIAG_NOCOOKIE):
        return False
    return cookie != (0, 0)


def _cookie_label(cookie: tuple[int, int]) -> str:
    return f"0x{cookie[0]:08x}{cookie[1]:08x}"


def _is_unspecified_ip(value: str) -> bool:
    return ipaddress.ip_address(value).is_unspecified


@dataclass(frozen=True)
class DiagSocket:
    """One parsed TCP socket from an ``INET_DIAG`` dump response."""

    family: int
    src: str
    sport: int
    dst: str
    dport: int
    ifindex: int
    uid: int
    inode: int
    state: int
    timer: int
    mark: int | None
    cookie: tuple[int, int]
    raw_sockid: bytes


def _is_active_tcp_socket(sock: DiagSocket) -> bool:
    """TIME_WAIT entries are not live application file descriptors."""

    # Full sockets use timer 0/1/2/4; inet_twsk_diag_fill() marks timewait
    # sockets with idiag_timer=3 (and state TCP_TIME_WAIT, or tw_substate).
    return sock.state != TCP_TIME_WAIT and sock.timer != 3


@dataclass(frozen=True)
class _NetlinkMessage:
    msg_type: int
    flags: int
    seq: int
    payload: bytes


class SockDiagTransport(Protocol):
    """Injectable byte-transport used for all netlink exchanges."""

    def send(self, data: bytes, timeout_s: float) -> None: ...

    def recv(self, timeout_s: float) -> bytes: ...


def _validate_kernel_netlink_address(address: object) -> None:
    if not isinstance(address, tuple) or len(address) != 2:
        raise _fail("NETLINK_SOCK_DIAG datagram has no valid netlink source address")
    pid, groups = address
    if isinstance(pid, bool) or not isinstance(pid, int) or pid != 0:
        raise _fail(
            "NETLINK_SOCK_DIAG datagram source is not kernel PID 0",
            details={"pid": pid if isinstance(pid, int) and not isinstance(pid, bool) else None},
        )
    if isinstance(groups, bool) or not isinstance(groups, int) or groups != 0:
        raise _fail(
            "NETLINK_SOCK_DIAG datagram source groups must be 0",
            details={"groups": groups if isinstance(groups, int) and not isinstance(groups, bool) else None},
        )


class NetlinkSockDiagTransport:
    """Default Linux transport using a lazily-opened ``NETLINK_SOCK_DIAG`` socket."""

    def __init__(self, socket_factory: Callable[[], Any] | None = None) -> None:
        self._socket: Any = None
        self._socket_factory = socket_factory

    def _ensure_socket(self) -> Any:
        if self._socket is not None:
            return self._socket
        if self._socket_factory is not None:
            try:
                sock = self._socket_factory()
            except Exception as exc:
                raise _fail("cannot create NETLINK_SOCK_DIAG socket", details={"error": str(exc)}) from exc
        else:
            if sys.platform != "linux":
                raise _fail("NETLINK_SOCK_DIAG TCP diagnostics are only available on Linux")
            af_netlink = getattr(_socket, "AF_NETLINK", None)
            if af_netlink is None:
                raise _fail("this Python build does not expose AF_NETLINK")
            try:
                sock = _socket.socket(af_netlink, _socket.SOCK_RAW, NETLINK_SOCK_DIAG)
            except OSError as exc:
                raise _fail(
                    "cannot open NETLINK_SOCK_DIAG socket",
                    details={"errno": exc.errno, "error": str(exc)},
                ) from exc
        try:
            sock.bind((0, 0))
        except Exception as exc:
            try:
                sock.close()
            except Exception:
                pass
            raise _fail(
                "cannot bind NETLINK_SOCK_DIAG socket",
                details={"error": str(exc)},
            ) from exc
        self._socket = sock
        return sock

    def send(self, data: bytes, timeout_s: float) -> None:
        if timeout_s <= 0:
            raise TimeoutError("sock_diag send deadline expired")
        sock = self._ensure_socket()
        try:
            # Configure a timeout before the very first send so a blocked
            # netlink send can never hang past the supervisor deadline.
            sock.settimeout(timeout_s)
            sent = sock.sendto(data, (0, 0))
        except InterruptedError:
            raise
        except TimeoutError as exc:
            raise TimeoutError("NETLINK_SOCK_DIAG send timed out") from exc
        except OSError as exc:
            if exc.errno == errno.EINTR:
                raise InterruptedError from exc
            raise _fail(
                "NETLINK_SOCK_DIAG send failed",
                details={"errno": exc.errno, "error": str(exc)},
            ) from exc
        if sent != len(data):
            raise _fail("short NETLINK_SOCK_DIAG send")

    def recv(self, timeout_s: float) -> bytes:
        sock = self._ensure_socket()
        if timeout_s <= 0:
            raise TimeoutError("sock_diag receive deadline expired")
        try:
            sock.settimeout(timeout_s)
            data, _ancdata, flags, _address = sock.recvmsg(262144, 0)
        except InterruptedError:
            raise
        except TimeoutError:
            raise
        except OSError as exc:
            if exc.errno == errno.EINTR:
                raise InterruptedError from exc
            raise _fail(
                "NETLINK_SOCK_DIAG receive failed",
                details={"errno": exc.errno, "error": str(exc)},
            ) from exc
        _validate_kernel_netlink_address(_address)
        if flags & MSG_TRUNC:
            raise _fail("truncated NETLINK_SOCK_DIAG datagram")
        return bytes(data)

    def close(self) -> None:
        sock, self._socket = self._socket, None
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass

    def __enter__(self) -> NetlinkSockDiagTransport:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()


def _parse_netlink_datagram(data: bytes) -> list[_NetlinkMessage]:
    if not data:
        raise _fail("empty netlink datagram")
    messages: list[_NetlinkMessage] = []
    offset = 0
    total = len(data)
    while offset < total:
        if total - offset < NLMSG_HEADER_SIZE:
            raise _fail("truncated netlink header", details={"offset": offset})
        msg_len, msg_type, msg_flags, msg_seq, _msg_pid = _NLMSG_HEADER.unpack_from(data, offset)
        if msg_len < NLMSG_HEADER_SIZE:
            raise _fail("invalid netlink message length", details={"length": msg_len})
        if offset + msg_len > total:
            raise _fail("truncated netlink message", details={"length": msg_len, "available": total - offset})
        payload = data[offset + NLMSG_HEADER_SIZE : offset + msg_len]
        messages.append(_NetlinkMessage(msg_type=msg_type, flags=msg_flags, seq=msg_seq, payload=payload))
        aligned_end = offset + ((msg_len + 3) & ~3)
        if aligned_end > total:
            if offset + msg_len != total:
                raise _fail("truncated netlink message padding")
            offset = total
        else:
            offset = aligned_end
    return messages


def _parse_sockid(raw: bytes) -> tuple[int, int, bytes, bytes, int, tuple[int, int]]:
    if len(raw) != INET_DIAG_SOCKID_SIZE:
        raise _fail("invalid inet_diag_sockid size")
    sport, dport = _NET_PORTS.unpack_from(raw, 0)
    src_raw = raw[4:20]
    dst_raw = raw[20:36]
    ifindex = _U32.unpack_from(raw, 36)[0]
    cookie = (_U32.unpack_from(raw, 40)[0], _U32.unpack_from(raw, 44)[0])
    return sport, dport, src_raw, dst_raw, ifindex, cookie


def _parse_diag_socket(payload: bytes, expected_family: int) -> DiagSocket:
    if len(payload) < INET_DIAG_MSG_SIZE:
        raise _fail("truncated inet_diag_msg", details={"length": len(payload)})
    family, state, timer, _retrans = _DIAG_FIXED.unpack_from(payload, 0)
    if family != expected_family or family not in (AF_INET, AF_INET6):
        raise _fail(
            "inet_diag_msg family does not match the dump request",
            details={"family": family, "expected_family": expected_family},
        )
    raw_sockid = bytes(payload[4:52])
    sport, dport, src_raw, dst_raw, ifindex, cookie = _parse_sockid(raw_sockid)
    src = _decode_ip(family, src_raw)
    dst = _decode_ip(family, dst_raw)
    _expires, _rqueue, _wqueue, uid, inode = _DIAG_TAIL.unpack_from(payload, 52)

    mark: int | None = None
    offset = INET_DIAG_MSG_SIZE
    while offset < len(payload):
        if len(payload) - offset < 4:
            raise _fail("truncated netlink attribute header")
        nla_len, nla_type = _NLA_HEADER.unpack_from(payload, offset)
        if nla_len < 4:
            raise _fail("invalid netlink attribute length", details={"length": nla_len})
        if offset + nla_len > len(payload):
            raise _fail("truncated netlink attribute", details={"length": nla_len, "available": len(payload) - offset})
        attr_type = nla_type & NLA_TYPE_MASK
        attr_data = payload[offset + 4 : offset + nla_len]
        if attr_type == INET_DIAG_MARK:
            if len(attr_data) != _NLA_U32.size:
                raise _fail("invalid INET_DIAG_MARK attribute length", details={"length": len(attr_data)})
            if mark is not None:
                raise _fail("duplicate INET_DIAG_MARK attribute")
            mark = _NLA_U32.unpack_from(attr_data, 0)[0]
        aligned_end = offset + ((nla_len + 3) & ~3)
        if aligned_end > len(payload):
            if offset + nla_len != len(payload):
                raise _fail("truncated netlink attribute padding")
            offset = len(payload)
        else:
            offset = aligned_end
    return DiagSocket(
        family=family,
        src=src,
        sport=sport,
        dst=dst,
        dport=dport,
        ifindex=ifindex,
        uid=uid,
        inode=inode,
        state=state,
        timer=timer,
        mark=mark,
        cookie=cookie,
        raw_sockid=raw_sockid,
    )


@dataclass(frozen=True)
class _WindowTarget:
    uid: int
    ip: str
    port: int
    mark: int


def _window_target(window: RecoveryWindow) -> _WindowTarget:
    if window.platform != "linux":
        raise _fail("tcp_diag recovery socket cleanup is only for Linux recovery windows")
    subject = window.subject
    if isinstance(subject, bool) or not isinstance(subject, int) or not 0 <= subject <= 0xFFFFFFFF:
        raise _fail("recovery window subject must be a Linux UID integer")
    if not _valid_port(window.port):
        raise _fail("recovery window port is invalid")
    mark = window.mark
    if isinstance(mark, bool) or not isinstance(mark, int) or not 0 <= mark <= 0xFFFFFFFF:
        raise _fail("recovery window mark is invalid")
    if mark == 0 or (mark & ~RECOVERY_MARK_MASK) != RECOVERY_MARK_PREFIX:
        raise _fail(
            "recovery window mark must be an exact non-zero recovery mark",
            details={"mark": mark},
        )
    try:
        ip = _canonical_ip(window.ip)
    except (TypeError, ValueError) as exc:
        raise _fail("recovery window endpoint IP is invalid") from exc
    return _WindowTarget(uid=subject, ip=ip, port=window.port, mark=mark)


def _window_key(window: RecoveryWindow, target: _WindowTarget) -> tuple[str, str, int, str, int, int]:
    return (window.nonce, window.policy_sha256, target.uid, target.ip, target.port, target.mark)


def _collect_entry_targets(
    target: _WindowTarget, entries: object
) -> set[tuple[str, int, str, int]]:
    if not isinstance(entries, (list, tuple)):
        raise _fail("entries must be a list of real conntrack records")
    targets: set[tuple[str, int, str, int]] = set()
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict):
            raise _fail("conntrack entry must be a mapping", details={"index": index})
        # Only TCP entries marked with this exact recovery window mark can be
        # candidates. UDP/other protocols and other marks are never touched.
        if entry.get("proto") != "tcp":
            continue
        mark = entry.get("mark")
        if isinstance(mark, bool) or not isinstance(mark, int) or mark < 0 or mark > 0xFFFFFFFF:
            continue
        if mark != target.mark:
            continue
        try:
            src = _canonical_ip(entry["src"])
            dst = _canonical_ip(entry["dst"])
        except (KeyError, TypeError, ValueError) as exc:
            raise _fail(
                "marked conntrack entry has invalid or missing addresses",
                details={"index": index},
            ) from exc
        sport = entry.get("sport")
        dport = entry.get("dport")
        if not _valid_port(sport) or not _valid_port(dport):
            raise _fail(
                "marked conntrack entry has invalid or missing ports",
                details={"index": index},
            )
        if _is_unspecified_ip(src) or _is_unspecified_ip(dst):
            raise _fail(
                "marked conntrack entry contains a wildcard address",
                details={"index": index},
            )
        if dst != target.ip or dport != target.port:
            continue
        targets.add((src, int(sport), dst, int(dport)))
    return targets


class RecoverySockets:
    """Snapshot and cookie-scoped destroy of recovery-window TCP sockets."""

    def __init__(
        self,
        transport: SockDiagTransport | None = None,
        *,
        timeout_s: float = DEFAULT_TIMEOUT_S,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if isinstance(timeout_s, bool) or not isinstance(timeout_s, (int, float)) or timeout_s <= 0:
            raise ValueError("timeout_s must be positive")
        self._transport = transport
        self.timeout_s = float(timeout_s)
        self._clock = clock
        self._seq = 0
        self._snapshots: dict[tuple[str, str, int, str, int, int], set[tuple[int, tuple[int, int]]]] = {}

    @contextlib.contextmanager
    def _transport_scope(self) -> Iterator[SockDiagTransport]:
        if self._transport is not None:
            yield self._transport
            return
        transport = NetlinkSockDiagTransport()
        try:
            yield transport
        finally:
            transport.close()

    def _new_deadline(self) -> float:
        return self._clock() + self.timeout_s

    def _remaining(self, deadline: float) -> float:
        remaining = deadline - self._clock()
        if remaining <= 0:
            raise _fail("NETLINK_SOCK_DIAG operation timed out")
        return remaining

    def _next_seq(self) -> int:
        self._seq = (self._seq + 1) & 0xFFFFFFFF
        if self._seq == 0:
            self._seq = 1
        return self._seq

    def _send(self, transport: SockDiagTransport, data: bytes, deadline: float) -> None:
        attempts = 0
        while True:
            timeout = self._remaining(deadline)
            try:
                transport.send(data, timeout)
                return
            except InterruptedError as exc:
                attempts += 1
                if attempts >= MAX_INTERRUPT_RETRIES:
                    raise _fail("NETLINK_SOCK_DIAG send interrupted repeatedly") from exc
            except GuardError:
                raise
            except TimeoutError as exc:
                raise _fail("NETLINK_SOCK_DIAG send timed out") from exc
            except OSError as exc:
                raise _fail(
                    "NETLINK_SOCK_DIAG send failed",
                    details={"errno": exc.errno, "error": str(exc)},
                ) from exc
            except Exception as exc:
                raise _fail("NETLINK_SOCK_DIAG transport send failed", details={"error": str(exc)}) from exc

    def _recv(self, transport: SockDiagTransport, deadline: float) -> bytes:
        attempts = 0
        while True:
            timeout = self._remaining(deadline)
            try:
                data = transport.recv(timeout)
            except InterruptedError as exc:
                attempts += 1
                if attempts >= MAX_INTERRUPT_RETRIES:
                    raise _fail("NETLINK_SOCK_DIAG receive interrupted repeatedly") from exc
                continue
            except GuardError:
                raise
            except TimeoutError as exc:
                raise _fail("NETLINK_SOCK_DIAG receive timed out", details={"timeout_s": self.timeout_s}) from exc
            except OSError as exc:
                if exc.errno == errno.EINTR:
                    attempts += 1
                    if attempts >= MAX_INTERRUPT_RETRIES:
                        raise _fail("NETLINK_SOCK_DIAG receive interrupted repeatedly") from exc
                    continue
                raise _fail(
                    "NETLINK_SOCK_DIAG receive failed",
                    details={"errno": exc.errno, "error": str(exc)},
                ) from exc
            except Exception as exc:
                raise _fail("NETLINK_SOCK_DIAG transport receive failed", details={"error": str(exc)}) from exc
            if not isinstance(data, (bytes, bytearray, memoryview)):
                raise _fail("NETLINK_SOCK_DIAG transport returned non-bytes data")
            if not data:
                raise _fail("NETLINK_SOCK_DIAG transport returned an empty datagram")
            return bytes(data)

    def _build_dump_request(self, family: int, seq: int) -> bytes:
        payload = _REQ_V2_PREFIX.pack(family, IPPROTO_TCP, 0, 0, 0xFFFFFFFF) + b"\x00" * INET_DIAG_SOCKID_SIZE
        header = _NLMSG_HEADER.pack(
            NLMSG_HEADER_SIZE + len(payload), SOCK_DIAG_BY_FAMILY, NLM_F_REQUEST | NLM_F_DUMP, seq, 0
        )
        return header + payload

    def _build_destroy_request(self, sock: DiagSocket, seq: int) -> bytes:
        if sock.family not in (AF_INET, AF_INET6):
            raise _fail("refusing to destroy socket with an unsupported family", details={"family": sock.family})
        if not _cookie_is_valid(sock.cookie):
            raise _fail(
                "refusing to destroy socket with a wildcard or unknown cookie",
                details={"cookie": _cookie_label(sock.cookie)},
            )
        if len(sock.raw_sockid) != INET_DIAG_SOCKID_SIZE:
            raise _fail("refusing to destroy socket without the exact kernel inet_diag_sockid")
        payload = _REQ_V2_PREFIX.pack(sock.family, IPPROTO_TCP, 0, 0, 0) + sock.raw_sockid
        header = _NLMSG_HEADER.pack(
            NLMSG_HEADER_SIZE + len(payload), SOCK_DESTROY, NLM_F_REQUEST | NLM_F_ACK, seq, 0
        )
        return header + payload

    def _dump_family(
        self, transport: SockDiagTransport, family: int, deadline: float
    ) -> list[DiagSocket]:
        seq = self._next_seq()
        self._send(transport, self._build_dump_request(family, seq), deadline)
        sockets: list[DiagSocket] = []
        done = False
        messages_seen = 0
        datagrams_seen = 0
        while not done:
            datagram = self._recv(transport, deadline)
            datagrams_seen += 1
            if datagrams_seen > MAX_NETLINK_MESSAGES:
                raise _fail("NETLINK_SOCK_DIAG dump exceeded the datagram limit")
            for message in _parse_netlink_datagram(datagram):
                if message.seq != seq:
                    continue
                if done:
                    raise _fail("unexpected netlink message after NLMSG_DONE")
                if message.flags & NLM_F_DUMP_INTR:
                    raise _fail("NETLINK_SOCK_DIAG dump interrupted (NLM_F_DUMP_INTR); refusing partial result")
                messages_seen += 1
                if messages_seen > MAX_NETLINK_MESSAGES:
                    raise _fail("NETLINK_SOCK_DIAG dump exceeded the message limit")
                if message.msg_type == NLMSG_ERROR:
                    if len(message.payload) < 4:
                        raise _fail("truncated NLMSG_ERROR")
                    error = _S32.unpack_from(message.payload, 0)[0]
                    if error != 0:
                        raise _fail(
                            "NETLINK_SOCK_DIAG dump failed",
                            details={"errno": error, "error": os.strerror(abs(error))},
                        )
                    continue
                if message.msg_type == NLMSG_DONE:
                    if message.payload:
                        if len(message.payload) < 4:
                            raise _fail("truncated NLMSG_DONE")
                        error = _S32.unpack_from(message.payload, 0)[0]
                        if error != 0:
                            raise _fail(
                                "NETLINK_SOCK_DIAG dump did not complete",
                                details={"errno": error, "error": os.strerror(abs(error))},
                            )
                    done = True
                    continue
                if message.msg_type == NLMSG_OVERRUN:
                    raise _fail("NETLINK_SOCK_DIAG dump overrun/truncated")
                if message.msg_type == NLMSG_NOOP:
                    continue
                if message.msg_type == SOCK_DIAG_BY_FAMILY:
                    sockets.append(_parse_diag_socket(message.payload, family))
                    if len(sockets) > MAX_DUMP_SOCKETS:
                        raise _fail("NETLINK_SOCK_DIAG dump exceeded the socket limit")
                    continue
                raise _fail(
                    "unexpected netlink message in socket dump",
                    details={"type": message.msg_type},
                )
        return sockets

    def _dump_all(self, transport: SockDiagTransport, deadline: float) -> list[DiagSocket]:
        sockets: list[DiagSocket] = []
        for family in (AF_INET, AF_INET6):
            sockets.extend(self._dump_family(transport, family, deadline))
        return sockets

    def _destroy_socket(self, transport: SockDiagTransport, sock: DiagSocket, deadline: float) -> None:
        seq = self._next_seq()
        self._send(transport, self._build_destroy_request(sock, seq), deadline)
        acknowledged = False
        messages_seen = 0
        datagrams_seen = 0
        while not acknowledged:
            datagram = self._recv(transport, deadline)
            datagrams_seen += 1
            if datagrams_seen > MAX_NETLINK_MESSAGES:
                raise _fail("NETLINK_SOCK_DIAG destroy exceeded the datagram limit")
            for message in _parse_netlink_datagram(datagram):
                if message.seq != seq:
                    continue
                if message.flags & NLM_F_DUMP_INTR:
                    raise _fail("NETLINK_SOCK_DIAG destroy response interrupted")
                messages_seen += 1
                if messages_seen > MAX_NETLINK_MESSAGES:
                    raise _fail("NETLINK_SOCK_DIAG destroy exceeded the message limit")
                if message.msg_type == NLMSG_ERROR:
                    if len(message.payload) < 4:
                        raise _fail("truncated NLMSG_ERROR for SOCK_DESTROY")
                    error = _S32.unpack_from(message.payload, 0)[0]
                    if error != 0:
                        raise _fail(
                            "SOCK_DESTROY failed",
                            details={
                                "errno": error,
                                "error": os.strerror(abs(error)),
                                "cookie": _cookie_label(sock.cookie),
                            },
                        )
                    acknowledged = True
                    continue
                if message.msg_type == NLMSG_OVERRUN:
                    raise _fail("NETLINK_SOCK_DIAG destroy response overrun/truncated")
                if message.msg_type == NLMSG_NOOP:
                    continue
                raise _fail(
                    "unexpected netlink response to SOCK_DESTROY",
                    details={"type": message.msg_type},
                )

    def snapshot(self, window: RecoveryWindow) -> None:
        """Record existing UID->endpoint TCP socket cookies before allow install."""

        target = _window_target(window)
        key = _window_key(window, target)
        if key in self._snapshots:
            return
        with self._transport_scope() as transport:
            deadline = self._new_deadline()
            sockets = self._dump_all(transport, deadline)
        existing: set[tuple[int, tuple[int, int]]] = set()
        for sock in sockets:
            if sock.uid != target.uid:
                continue
            if sock.dst != target.ip or sock.dport != target.port:
                continue
            if not _is_active_tcp_socket(sock):
                continue
            if not _cookie_is_valid(sock.cookie):
                raise _fail(
                    "existing same-UID socket in recovery scope has a wildcard or unknown cookie",
                    details={
                        "uid": sock.uid,
                        "dst": sock.dst,
                        "dport": sock.dport,
                        "cookie": _cookie_label(sock.cookie),
                    },
                )
            existing.add((sock.family, sock.cookie))
        self._snapshots[key] = existing

    def close_marked(self, window: RecoveryWindow, entries: list[dict]) -> int:
        """Close TCP sockets that exactly match this window and marked conntrack entries."""

        target = _window_target(window)
        entry_targets = _collect_entry_targets(target, entries)
        if not entry_targets:
            return 0
        key = _window_key(window, target)
        snapshot_cookies = self._snapshots.get(key)
        if snapshot_cookies is None:
            raise _fail("snapshot(window) must be taken before close_marked; refusing without pre-existing exclusion")

        with self._transport_scope() as transport:
            deadline = self._new_deadline()
            initial = self._dump_all(transport, deadline)
            targets: list[DiagSocket] = []
            seen_identities: set[tuple[int, tuple[int, int]]] = set()
            seen_tuples: dict[tuple[int, tuple[int, int]], tuple[str, int, str, int]] = {}
            for sock in initial:
                if sock.family not in (AF_INET, AF_INET6):
                    continue
                if sock.uid != target.uid:
                    continue
                if sock.dst != target.ip or sock.dport != target.port:
                    continue
                if not _is_active_tcp_socket(sock):
                    continue
                tuple_key = (sock.src, sock.sport, sock.dst, sock.dport)
                if tuple_key not in entry_targets:
                    continue
                if not _cookie_is_valid(sock.cookie):
                    raise _fail(
                        "matched recovery socket has a wildcard or unknown cookie; refusing destroy",
                        details={"cookie": _cookie_label(sock.cookie)},
                    )
                identity = (sock.family, sock.cookie)
                if identity in snapshot_cookies:
                    continue
                # Recovery nft rules set the conntrack mark, not SO_MARK.
                # An unset socket mark (0) or exact window mark is acceptable,
                # but a conflicting nonzero SO_MARK is a scope conflict: never
                # destroy that socket and fail closed instead of reporting
                # cleanup success.
                if sock.mark is not None and sock.mark not in (0, target.mark):
                    raise _fail(
                        "matched recovery socket has a conflicting SO_MARK; refusing to destroy and failing closed",
                        details={
                            "socket_mark": sock.mark,
                            "recovery_mark": target.mark,
                            "cookie": _cookie_label(sock.cookie),
                        },
                    )
                if identity in seen_identities:
                    previous = seen_tuples.get(identity)
                    if previous is not None and previous != tuple_key:
                        raise _fail(
                            "inconsistent duplicate socket diagnostic identity",
                            details={"cookie": _cookie_label(sock.cookie)},
                        )
                    continue
                seen_identities.add(identity)
                seen_tuples[identity] = tuple_key
                targets.append(sock)

            if not targets:
                return 0

            for sock in targets:
                self._destroy_socket(transport, sock, deadline)

            target_identities = {(sock.family, sock.cookie) for sock in targets}
            final = self._dump_all(transport, deadline)
            lingering = [
                sock
                for sock in final
                if _is_active_tcp_socket(sock) and (sock.family, sock.cookie) in target_identities
            ]
            if lingering:
                raise _fail(
                    "target socket(s) are still present after SOCK_DESTROY",
                    details={
                        "remaining": [
                            {
                                "family": sock.family,
                                "src": sock.src,
                                "sport": sock.sport,
                                "dst": sock.dst,
                                "dport": sock.dport,
                                "cookie": _cookie_label(sock.cookie),
                            }
                            for sock in lingering
                        ]
                    },
                )
            return len(targets)
