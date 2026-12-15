from __future__ import annotations

import errno
import importlib.util
import ipaddress
import json
import os
import shutil
import socket
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT_PATH = Path(__file__).resolve().parents[1] / "scripts" / "nft_probe.py"
SHELL_SCRIPT_PATH = Path(__file__).resolve().parents[1] / "scripts" / "verify_nft_namespace.sh"
NAME = "om-nft-00000000-0000-0000-0000-000000000000"
NET_ADMIN_HEX = format(1 << 12, "x")


def _load_probe():
    spec = importlib.util.spec_from_file_location("ownmesh_nft_probe_under_test", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


PROBE = _load_probe()


def _status(**overrides):
    status = {
        "NoNewPrivs": "1",
        "CapEff": NET_ADMIN_HEX,
        "CapPrm": NET_ADMIN_HEX,
        "CapBnd": NET_ADMIN_HEX,
    }
    status.update(overrides)
    return status


def _isolated_args(**overrides):
    args = {
        "host": "net:[4026531992]",
        "name": NAME,
        "net": "net:[4026532000]",
        "hostname": NAME,
        "status": _status(),
        "interfaces": ["eth0", "lo"],
        "routes": ["0000A8C0"],
        "pid": 1,
        "uid": 0,
        "docker": True,
    }
    args.update(overrides)
    return args


def test_check_isolation_accepts_valid_dedicated_probe() -> None:
    assert PROBE.check_isolation(**_isolated_args()) == "eth0"
    assert PROBE.check_isolation(**_isolated_args(interfaces=["lo", "ownmesh0"])) == "ownmesh0"


@pytest.mark.parametrize(
    ("field", "value", "message"),
    [
        ("docker", False, "dedicated Docker probe"),
        ("pid", 2, "dedicated Docker probe"),
        ("uid", 1000, "dedicated Docker probe"),
        ("name", "om-nft-not-a-uuid", "unexpected probe hostname"),
        ("name", "om-nft-00000000-0000-0000-0000-00000000000A", "unexpected probe hostname"),
        ("hostname", "other-host", "unexpected probe hostname"),
        ("host", "net:[not-a-number]", "network namespace"),
        ("net", "not-a-netns", "network namespace"),
        ("net", "net:[4026531992]", "network namespace"),
        ("status.NoNewPrivs", "0", "no-new-privileges"),
        ("status.CapEff", "0", "NET_ADMIN only"),
        ("status.CapEff", format((1 << 12) | (1 << 10), "x"), "NET_ADMIN only"),
        ("status.CapPrm", format((1 << 12) | (1 << 10), "x"), "NET_ADMIN only"),
        ("status.CapBnd", format(1 << 10, "x"), "NET_ADMIN only"),
        ("interfaces", ["eth0"], "unexpected interfaces"),
        ("interfaces", ["lo"], "unexpected interfaces"),
        ("interfaces", ["eth0", "eth1"], "unexpected interfaces"),
        ("interfaces", ["eth0", "eth1", "lo"], "unexpected interfaces"),
        ("routes", [], "unexpected default route"),
        ("routes", ["0000A8C0", "00000000"], "unexpected default route"),
    ],
)
def test_check_isolation_rejects_failed_probe_environment(field, value, message) -> None:
    args = _isolated_args()
    if field.startswith("status."):
        args["status"][field.split(".", 1)[1]] = value
    else:
        args[field] = value
    with pytest.raises(RuntimeError, match=message):
        PROBE.check_isolation(**args)


@pytest.mark.parametrize("key", ["NoNewPrivs", "CapEff", "CapPrm", "CapBnd"])
def test_check_isolation_rejects_missing_status_field(key: str) -> None:
    args = _isolated_args()
    del args["status"][key]
    with pytest.raises(RuntimeError, match="incomplete isolation status"):
        PROBE.check_isolation(**args)


def test_check_isolation_rejects_invalid_capability_encoding() -> None:
    args = _isolated_args(status=_status(CapEff="zz"))
    with pytest.raises(RuntimeError, match="invalid capability status"):
        PROBE.check_isolation(**args)


def test_delayed_install_runner_delegates_and_delays_only_first_apply() -> None:
    calls = []
    sleeps = []
    clock = [100.0]
    result = object()

    def real_runner(argv, *, input_text=None, timeout=15.0):
        calls.append((list(argv), input_text, timeout))
        return result

    def fake_sleep(seconds):
        sleeps.append(seconds)
        clock[0] += seconds

    runner = PROBE.DelayedInstallRunner(real_runner, sleep=fake_sleep, clock=lambda: clock[0])
    check_argv = ["/usr/sbin/nft", "--check", "--file", "-"]
    conntrack_argv = ["conntrack", "-L", "-m", "1"]
    apply_argv = ["/usr/sbin/nft", "-f", "-"]

    assert runner(check_argv, input_text="check rules", timeout=15.0) is result
    assert runner(conntrack_argv, input_text=None, timeout=10.0) is result
    assert sleeps == []
    assert runner.delayed == 0 and runner.delay_elapsed == 0.0

    assert runner(apply_argv, input_text="recovery rules", timeout=20.0) is result
    assert sleeps == [PROBE.RECOVERY_APPLY_DELAY_S]
    assert runner.delayed == 1
    assert runner.delay_elapsed == pytest.approx(PROBE.RECOVERY_APPLY_DELAY_S)

    assert runner(apply_argv, input_text="expiry rules", timeout=20.0) is result
    assert sleeps == [PROBE.RECOVERY_APPLY_DELAY_S]
    assert calls == [
        (check_argv, "check rules", 15.0),
        (conntrack_argv, None, 10.0),
        (apply_argv, "recovery rules", 20.0),
        (apply_argv, "expiry rules", 20.0),
    ]


def test_delayed_install_timing_cannot_be_hidden_by_late_expiry_probe() -> None:
    assert 1.4 <= PROBE.RECOVERY_APPLY_DELAY_S <= 1.6
    assert 0.1 <= PROBE.EXPIRY_PROBE_DELAY_S <= 0.4
    assert PROBE.MAX_POST_EXPIRY_PROBE_S > PROBE.EXPIRY_PROBE_DELAY_S
    assert PROBE.MAX_POST_EXPIRY_PROBE_S < PROBE.RECOVERY_APPLY_DELAY_S - PROBE.EXPIRY_PROBE_DELAY_S


def test_control_request_roundtrip_and_validation() -> None:
    assert PROBE.control_request("held", "tcp", 63333) == b"held tcp 63333\n"
    assert PROBE.control_request("state", "tcp", 63333, "pre") == b"state tcp 63333 pre\n"
    for op, proto, port, handle in (
        ("open", "tcp", 63333, "default"),
        ("open-loop", "tcp", 63335, "loop"),
        ("state", "udp", 63333, "pre"),
    ):
        assert PROBE.parse_control_request(PROBE.control_request(op, proto, port, handle)) == (
            op,
            proto,
            port,
            handle,
        )
    for line in (b"\n", b"state tcp 63333 extra more\n", b"state icmp 63333\n", b"state tcp nope\n"):
        with pytest.raises(RuntimeError, match="invalid control request"):
            PROBE.parse_control_request(line)


class FakeFd:
    def __init__(
        self,
        *,
        error=0,
        recv_result=None,
        recv_exc=None,
        so_exc=None,
        peer_exc=None,
        timeout=0.7,
    ):
        self.error = error
        self.recv_result = recv_result
        self.recv_exc = recv_exc
        self.so_exc = so_exc
        self.peer_exc = peer_exc
        self.timeout = timeout
        self.timeout_at_recv = None
        self.timeout_changes = []
        self.recv_flags = None
        self.forbidden = []

    def gettimeout(self):
        return self.timeout

    def settimeout(self, value):
        self.timeout_changes.append(value)
        self.timeout = value

    def getsockopt(self, level, option):
        assert (level, option) == (socket.SOL_SOCKET, socket.SO_ERROR)
        if self.so_exc is not None:
            raise self.so_exc
        return self.error

    def getpeername(self):
        if self.peer_exc is not None:
            raise self.peer_exc
        return ("198.51.100.1", 63333)

    def recv(self, size, flags):
        assert size == 1
        self.recv_flags = flags
        self.timeout_at_recv = self.timeout
        if self.recv_exc is not None:
            raise self.recv_exc
        if self.recv_result is not None:
            return self.recv_result
        if self.timeout is not None and self.timeout > 0:
            raise TimeoutError("simulated CPython select timeout")
        raise BlockingIOError(errno.EAGAIN, "again")

    def close(self):
        self.forbidden.append("close")
        raise AssertionError("probe must not close a held fd")

    def shutdown(self, *_args):
        self.forbidden.append("shutdown")
        raise AssertionError("probe must not shutdown a held fd")

    def send(self, *_args, **_kwargs):
        self.forbidden.append("send")
        raise AssertionError("fd_state must not send data")


def test_fd_state_distinguishes_open_blocked_and_closed() -> None:
    healthy = FakeFd(timeout=0.7)
    assert PROBE.fd_state(healthy) == b"open\n"
    assert healthy.recv_flags == PROBE._MSG_PEEK | PROBE._MSG_DONTWAIT
    assert healthy.timeout_at_recv == 0.0
    assert healthy.timeout_changes == [0.0, 0.7]
    assert healthy.timeout == 0.7
    assert healthy.forbidden == []

    queued = FakeFd(recv_result=b"x", timeout=None)
    assert PROBE.fd_state(queued) == b"open\n"
    assert queued.timeout_changes == [0.0, None]
    assert queued.timeout is None

    timeout = FakeFd(recv_exc=TimeoutError("timed out"), timeout=0.7)
    result = PROBE.fd_state(timeout)
    assert result == b"error:recv_timeout\n"
    assert not result.startswith(b"closed:") and result != b"open\n"
    assert timeout.timeout == 0.7
    assert timeout.forbidden == []

    for sock, prefix in (
        (FakeFd(error=errno.ECONNRESET), b"closed:so_error:"),
        (FakeFd(peer_exc=OSError(errno.ENOTCONN, "not connected")), b"closed:peer:"),
        (FakeFd(recv_result=b""), b"closed:eof"),
        (FakeFd(recv_exc=ConnectionResetError(errno.ECONNRESET, "reset")), b"closed:recv:"),
    ):
        result = PROBE.fd_state(sock)
        assert result.startswith(prefix)
        assert sock.timeout == 0.7
        assert sock.forbidden == []


@pytest.mark.parametrize(
    ("field", "code"),
    [
        ("error", errno.ETIMEDOUT),
        ("error", errno.EBADF),
        ("error", 99999),
        ("recv", errno.ETIMEDOUT),
        ("recv", errno.EBADF),
        ("peer", errno.ETIMEDOUT),
        ("peer", errno.EBADF),
    ],
)
def test_fd_state_does_not_accept_timeout_ebadf_or_unknown_as_closed(field, code) -> None:
    kwargs = {}
    if field == "error":
        kwargs["error"] = code
    elif field == "recv":
        kwargs["recv_exc"] = OSError(code, "injected recv failure")
    else:
        kwargs["peer_exc"] = OSError(code, "injected peer failure")
    sock = FakeFd(timeout=0.7, **kwargs)
    result = PROBE.fd_state(sock)
    assert result.startswith(b"error:")
    assert not result.startswith(b"closed:")
    assert result != b"open\n"
    assert sock.timeout == 0.7
    assert sock.timeout_changes == [0.0, 0.7]
    assert sock.forbidden == []


@pytest.mark.parametrize(
    "code",
    [errno.ECONNRESET, errno.ECONNABORTED, errno.ENOTCONN, errno.EPIPE, errno.ESHUTDOWN],
)
def test_fd_state_accepts_explicit_disconnect_errnos(code) -> None:
    sock = FakeFd(error=code)
    result = PROBE.fd_state(sock)
    assert result.startswith(b"closed:so_error:")
    assert sock.timeout == 0.7
    assert sock.timeout_changes == [0.0, 0.7]


def test_fd_state_restores_timeout_when_inspection_raises() -> None:
    sock = FakeFd(timeout=0.7, recv_exc=RuntimeError("unexpected inspection failure"))
    with pytest.raises(RuntimeError, match="unexpected inspection failure"):
        PROBE.fd_state(sock)
    assert sock.timeout == 0.7
    assert sock.timeout_changes == [0.0, 0.7]


def test_exercise_keeps_held_sockets_separate_and_uses_handles(monkeypatch) -> None:
    pings = []
    dials = []

    class FakeSocket:
        def __init__(self, key):
            self.key = key

    def fake_dial(host, port, proto):
        dials.append((host, port, proto))
        return FakeSocket((host, port, proto))

    monkeypatch.setattr(PROBE, "dial", fake_dial)
    monkeypatch.setattr(PROBE, "ping", lambda conn: pings.append(conn.key))
    held = {}
    assert PROBE.exercise("peer", "open", "tcp", 63333, held) == b"echo\n"
    assert PROBE.exercise("peer", "open", "udp", 63333, held) == b"echo\n"
    assert PROBE.exercise("peer", "open-loop", "tcp", 63335, held, handle="loop") == b"echo\n"
    assert PROBE.exercise("peer", "open", "tcp", 63333, held, handle="pre") == b"echo\n"
    assert PROBE.exercise("peer", "held", "tcp", 63333, held) == b"echo\n"
    assert PROBE.exercise("peer", "held", "udp", 63333, held) == b"echo\n"
    assert PROBE.exercise("peer", "held", "tcp", 63333, held, handle="pre") == b"echo\n"
    assert PROBE.exercise("peer", "held", "tcp", 63335, held, handle="loop") == b"echo\n"
    assert dials == [
        ("peer", 63333, "tcp"),
        ("peer", 63333, "udp"),
        ("127.0.0.1", 63335, "tcp"),
        ("peer", 63333, "tcp"),
    ]
    assert pings == [
        ("peer", 63333, "tcp"),
        ("peer", 63333, "udp"),
        ("127.0.0.1", 63335, "tcp"),
        ("peer", 63333, "tcp"),
        ("peer", 63333, "tcp"),
        ("peer", 63333, "udp"),
        ("peer", 63333, "tcp"),
        ("127.0.0.1", 63335, "tcp"),
    ]
    assert set(held) == {
        ("tcp", 63333, "default"),
        ("udp", 63333, "default"),
        ("tcp", 63335, "loop"),
        ("tcp", 63333, "pre"),
    }


def test_exercise_state_reports_fd_without_data_or_close(monkeypatch) -> None:
    connection = object()
    token = b"closed:so_error:ECONNABORTED\n"

    monkeypatch.setattr(PROBE, "fd_state", lambda conn: token if conn is connection else None)
    monkeypatch.setattr(
        PROBE,
        "ping",
        lambda _conn: (_ for _ in ()).throw(AssertionError("state must not send data")),
    )
    monkeypatch.setattr(
        PROBE,
        "dial",
        lambda *_args: (_ for _ in ()).throw(AssertionError("state must not dial")),
    )
    held = {("tcp", 63333, "pre"): connection}
    assert PROBE.exercise("peer", "state", "tcp", 63333, held, handle="pre") == token


def test_private_address_accepts_only_rfc1918_or_private_ula() -> None:
    assert PROBE.private_address("10.1.2.3") == "10.1.2.3"
    assert PROBE.private_address("172.16.4.5") == "172.16.4.5"
    assert PROBE.private_address("192.168.1.2") == "192.168.1.2"
    assert PROBE.private_address("fd00:0000:0000:0001::0002") == str(ipaddress.IPv6Address("fd00:0:0:1::2"))
    assert PROBE.private_address("fc00::1") == "fc00::1"
    for public in ("8.8.8.8", "100.64.0.1", "2001:db8::1", "fe80::1", "::1", "ff02::1", "::ffff:10.0.0.1", "::"):
        with pytest.raises(RuntimeError):
            PROBE.private_address(public)
    with pytest.raises(RuntimeError, match="zone identifier"):
        PROBE.private_address("fd00::1%eth0")
    with pytest.raises(RuntimeError, match="invalid IPv6"):
        PROBE.private_address("fd00::not-ipv6")


def test_address_family_and_peer_family() -> None:
    assert PROBE.address_family("192.0.2.1") == socket.AF_INET
    assert PROBE.address_family("fd00::1") == socket.AF_INET6
    with pytest.raises(RuntimeError, match="invalid IP"):
        PROBE.address_family("not-an-ip")
    assert PROBE.peer_family("ipv4") == socket.AF_INET
    assert PROBE.peer_family("ipv6") == socket.AF_INET6
    with pytest.raises(RuntimeError, match="unknown fixture mode"):
        PROBE.peer_family("ipv5")


def _ipv6_route(
    dest: str,
    plen: str,
    *,
    src: str = "0" * 32,
    src_plen: str = "00",
    nexthop: str = "0" * 32,
    flags: str = "00200200",
    dev: str = "lo",
) -> str:
    fields = [dest, plen, src, src_plen, nexthop, "00000000", "00000000", "00000000", flags, dev]
    return " ".join(fields)


def test_check_ipv6_routes_allows_only_kernel_unreachable_lo_defaults() -> None:
    zero = "0" * 32
    placeholder = _ipv6_route(zero, "00")
    valid = [
        placeholder,
        placeholder,
        _ipv6_route("fd000000000000000000000000000000", "40", nexthop="0" * 32, flags="00000001", dev="eth0"),
        _ipv6_route("0" * 31 + "1", "80", flags="00000001", dev="lo"),
    ]
    PROBE.check_ipv6_routes(valid)
    with pytest.raises(RuntimeError, match="unexpected IPv6 routes"):
        PROBE.check_ipv6_routes([])


@pytest.mark.parametrize(
    "route",
    [
        _ipv6_route("0" * 32, "00", flags="00000001", dev="eth0"),
        _ipv6_route("0" * 32, "00", nexthop="fd000000000000000000000000000001"),
        _ipv6_route("0" * 32, "00", dev="eth0"),
        _ipv6_route("0" * 32, "00", flags="00200201"),
        _ipv6_route("0" * 32, "00", src="fd000000000000000000000000000001", src_plen="40"),
    ],
)
def test_check_ipv6_routes_rejects_any_routable_or_unknown_default(route: str) -> None:
    with pytest.raises(RuntimeError, match="unexpected IPv6 default route"):
        PROBE.check_ipv6_routes([route])


@pytest.mark.parametrize(
    "route",
    [
        " ".join(_ipv6_route("0" * 32, "00").split()[:9]),
        _ipv6_route("0" * 32, "00") + " extra",
        _ipv6_route("0" * 32, "00").replace("00200200", "zzzzzzzz"),
        "only-one-field",
    ],
)
def test_check_ipv6_routes_rejects_truncated_or_unknown_rows(route: str) -> None:
    with pytest.raises(RuntimeError, match="invalid IPv6 route row"):
        PROBE.check_ipv6_routes([route])


def test_same_address_normalizes_ipv4_and_ipv6() -> None:
    assert PROBE.same_address("10.0.0.2", "10.0.0.2")
    assert PROBE.same_address("fd00:0:0::1", "fd00::1")
    assert not PROBE.same_address("fd00::1", "fd00::2")
    assert not PROBE.same_address("fd00::1", "10.0.0.2")
    assert not PROBE.same_address("invalid", "fd00::1")


def test_dial_selects_ipv4_or_ipv6_family(monkeypatch) -> None:
    created = []

    class FakeSocket:
        def __init__(self, family, kind):
            self.family = family
            self.kind = kind
            self.timeout = None
            self.peer = None
            self.closed = False
            created.append(self)

        def settimeout(self, timeout):
            self.timeout = timeout

        def connect(self, peer):
            self.peer = peer

        def close(self):
            self.closed = True

    monkeypatch.setattr(PROBE.socket, "socket", FakeSocket)
    tcp6 = PROBE.dial("fd00::2", 63333, "tcp")
    assert tcp6.family == socket.AF_INET6
    assert tcp6.kind == socket.SOCK_STREAM
    assert tcp6.peer == ("fd00::2", 63333)
    assert tcp6.timeout == 0.7
    udp4 = PROBE.dial("192.168.1.2", 63334, "udp")
    assert udp4.family == socket.AF_INET
    assert udp4.kind == socket.SOCK_DGRAM
    assert udp4.peer == ("192.168.1.2", 63334)
    assert udp4.timeout == 0.7

    class FailingSocket(FakeSocket):
        def connect(self, _peer):
            raise OSError(errno.ECONNREFUSED, "refused")

    failing = []

    def make_failing(family, kind):
        sock = FailingSocket(family, kind)
        failing.append(sock)
        return sock

    monkeypatch.setattr(PROBE.socket, "socket", make_failing)
    with pytest.raises(OSError):
        PROBE.dial("192.168.1.2", 63333, "tcp")
    assert failing[0].closed is True


def test_listen_uses_ipv6_v6only_and_default_ipv4_bind(monkeypatch) -> None:
    sockets = []

    class FakeListenSocket:
        def __init__(self, family, kind):
            self.family = family
            self.kind = kind
            self.options = []
            self.bound = None
            self.listening = False
            sockets.append(self)

        def setsockopt(self, level, option, value):
            self.options.append((level, option, value))

        def bind(self, address):
            self.bound = address

        def listen(self):
            self.listening = True

    class FakeThread:
        def __init__(self, target, args=None, daemon=None):
            self.target = target
            self.args = args or ()
            self.daemon = daemon

        def start(self):
            return None

    monkeypatch.setattr(PROBE.socket, "socket", FakeListenSocket)
    monkeypatch.setattr(PROBE.threading, "Thread", FakeThread)
    PROBE.listen(63333, "tcp", socket.AF_INET)
    PROBE.listen(63334, "udp", socket.AF_INET6)
    assert (sockets[0].family, sockets[0].kind, sockets[0].bound, sockets[0].listening) == (
        socket.AF_INET,
        socket.SOCK_STREAM,
        ("0.0.0.0", 63333),
        True,
    )
    assert sockets[0].options == []
    assert (sockets[1].family, sockets[1].kind, sockets[1].bound, sockets[1].listening) == (
        socket.AF_INET6,
        socket.SOCK_DGRAM,
        ("::", 63334),
        False,
    )
    assert sockets[1].options == [(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)]


def test_fixture_builds_ipv4_and_ipv6_policies_and_ipv6_baseline_rules() -> None:
    ipv4 = PROBE.fixture("00" * 32, "10.0.0.2", [])
    ipv6 = PROBE.fixture("00" * 32, "fd00:dead:beef::2", [])
    assert ipv4.rescue.family == "ipv4" and ipv4.addresses_version == 4
    assert ipv6.rescue.family == "ipv6" and ipv6.addresses_version == 6
    from ownmesh_guards.nftables import render_baseline_ruleset

    rules = render_baseline_ruleset(ipv6)
    assert "ip6 daddr fd00:dead:beef::2 tcp dport 63333 drop" in rules
    assert "ip6 daddr fd00:dead:beef::2 udp dport 63333 drop" in rules


def test_ipv6_grant_binds_canonical_ula_without_changing_ipv4_shape() -> None:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from ownmesh_guards.grants import public_key_hex, verify_grant

    key = Ed25519PrivateKey.generate()
    policy = PROBE.fixture(public_key_hex(key), "fd00:dead:beef::2", [])
    grant = PROBE.test_grant(policy, key, 8)
    assert grant["ip"] == "fd00:dead:beef::2"
    verified = verify_grant(grant, policy)
    assert verified.payload["ip"] == "fd00:dead:beef::2"
    assert verified.policy_sha256 == policy.fingerprint
    assert verified.validity_seconds == 8


FAKE_DOCKER_SOURCE = r'''
import json
import os
import sys
from pathlib import Path

args = sys.argv[1:]
log = os.environ.get("FAKE_DOCKER_LOG")
if log:
    with open(log, "a", encoding="utf-8") as handle:
        handle.write(json.dumps(args) + "\n")
state = Path(os.environ["FAKE_DOCKER_STATE"])

if args[:2] == ["context", "inspect"]:
    print("unix:///var/run/docker.sock")
elif args[:2] == ["image", "inspect"]:
    print("sha256:" + "a" * 64)
elif args[:2] == ["network", "create"]:
    if os.environ.get("FAKE_IPV6_UNSUPPORTED") == "1" and "--ipv6" in args:
        print("ipv6 unsupported", file=sys.stderr)
        raise SystemExit(1)
    (state / "network_name").write_text(args[-1], encoding="utf-8")
    print("b" * 64)
elif args[:2] == ["network", "inspect"]:
    fmt = args[args.index("--format") + 1]
    if ".EnableIPv6" in fmt:
        print(f"bridge true local {os.environ.get('FAKE_ENABLE_IPV6', 'true')}")
    elif ".IPAM.Config" in fmt:
        print(os.environ.get("FAKE_IPAM", "172.18.0.0/16 172.18.0.1 fd00:dead:beef::/64 fd00:dead:beef::1"))
    else:
        print("bridge true local")
elif args[:2] == ["network", "rm"]:
    pass
elif args[:2] == ["container", "create"]:
    role = "peer" if "peer" in args else "probe"
    print(("c" if role == "peer" else "d") * 64)
elif args[:2] == ["container", "exec"]:
    if os.environ.get("FAKE_EXEC_FAIL") == "1":
        print("container not running", file=sys.stderr)
        raise SystemExit(1)
elif args[:2] == ["container", "logs"]:
    print("PROBE_DIAGNOSTIC")
elif args[:2] in (["container", "start"], ["container", "rm"]):
    pass
elif args[:2] == ["container", "inspect"]:
    fmt = args[args.index("--format") + 1]
    if "GlobalIPv6Address" in fmt:
        print(os.environ.get("FAKE_PEER_IPV6", "fd00:dead:beef::2"))
    elif "IPAddress" in fmt:
        print(os.environ.get("FAKE_PEER_IPV4", "172.18.0.2"))
    elif "HostConfig.NetworkMode" in fmt:
        print(f"{(state / 'network_name').read_text(encoding='utf-8')} false true 0 0 0")
    else:
        raise SystemExit(1)
elif args[:2] == ["container", "wait"]:
    print("0")
else:
    raise SystemExit(1)
'''


def _write_executable(path: Path, body: str) -> None:
    path.write_text(f"#!{sys.executable}\n{body}", encoding="utf-8")
    path.chmod(0o755)


def _run_launcher(tmp_path: Path, args: list[str], extra_env: dict[str, str] | None = None):
    if sys.platform != "linux":
        pytest.skip("launcher mock test requires Linux bash")
    bash = shutil.which("bash")
    if bash is None:
        pytest.skip("bash unavailable")
    case = tmp_path / f"case-{len(list(tmp_path.iterdir()))}"
    bin_dir = case / "bin"
    state_dir = case / "state"
    bin_dir.mkdir(parents=True)
    state_dir.mkdir()
    _write_executable(bin_dir / "docker", FAKE_DOCKER_SOURCE)
    _write_executable(bin_dir / "uname", "print('Linux')\n")
    _write_executable(bin_dir / "readlink", "print('net:[4026531992]')\n")
    _write_executable(
        bin_dir / "timeout",
        "import subprocess, sys\nraise SystemExit(subprocess.run(sys.argv[2:]).returncode)\n",
    )
    log = case / "docker.log"
    env = os.environ.copy()
    env.pop("DOCKER_HOST", None)
    env["PATH"] = f"{bin_dir}{os.pathsep}{env.get('PATH', '')}"
    env["FAKE_DOCKER_LOG"] = str(log)
    env["FAKE_DOCKER_STATE"] = str(state_dir)
    if extra_env:
        env.update(extra_env)
    proc = subprocess.run(
        [bash, str(SHELL_SCRIPT_PATH), *args],
        cwd=case,
        env=env,
        text=True,
        capture_output=True,
        timeout=15,
        check=False,
    )
    calls = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()] if log.exists() else []
    return proc, calls


def _assert_safe_containers(peer_create: list[str], probe_create: list[str]) -> None:
    for create in (peer_create, probe_create):
        assert "--read-only" in create
        assert create[create.index("--cap-drop") + 1] == "ALL"
        network_value = create[create.index("--network") + 1]
        assert network_value.startswith("om-nft-")
        assert network_value != "host"
        for forbidden in ("--privileged", "--publish", "-p", "--mount", "--volume", "-v", "--ip", "--ip6"):
            assert forbidden not in create
    assert create_cap_add(probe_create, "NET_ADMIN")
    assert not any(arg == "--cap-add" for arg in peer_create)


def create_cap_add(create: list[str], capability: str) -> bool:
    return any(
        create[index] == "--cap-add" and create[index + 1] == capability
        for index in range(len(create) - 1)
    )


def test_launcher_default_ipv4_preserves_behavior_and_security(tmp_path: Path) -> None:
    proc, calls = _run_launcher(tmp_path, ["ownmesh-guards-nft:test"])
    assert proc.returncode == 0, proc.stderr
    network_create = next(c for c in calls if c[:2] == ["network", "create"])
    assert "--ipv6" not in network_create
    assert network_create[:5] == ["network", "create", "--driver", "bridge", "--internal"]
    creates = [c for c in calls if c[:2] == ["container", "create"]]
    peer_create = next(c for c in creates if "peer" in c)
    probe_create = next(c for c in creates if "probe" in c)
    assert peer_create[-1] == "peer"
    assert probe_create[-1] == "172.18.0.2"
    _assert_safe_containers(peer_create, probe_create)
    execs = [c for c in calls if c[:2] == ["container", "exec"]]
    assert len(execs) == 3
    assert all(c[-2:] == ["client", "172.18.0.2"] for c in execs)
    assert len([c for c in calls if c[:2] == ["container", "logs"]]) == 1
    assert "PROBE_DIAGNOSTIC" in proc.stdout
    assert any(c[:2] == ["network", "rm"] for c in calls)


def test_launcher_ipv6_uses_internal_auto_ula_and_ipv6_probe(tmp_path: Path) -> None:
    proc, calls = _run_launcher(tmp_path, ["ownmesh-guards-nft:test", "ipv6"])
    assert proc.returncode == 0, proc.stderr
    network_create = next(c for c in calls if c[:2] == ["network", "create"])
    assert network_create[:5] == ["network", "create", "--driver", "bridge", "--internal"]
    assert "--ipv6" in network_create
    for forbidden in ("--subnet", "--gateway", "--ip-range", "--aux-address", "--opt"):
        assert forbidden not in network_create
    creates = [c for c in calls if c[:2] == ["container", "create"]]
    peer_create = next(c for c in creates if "peer" in c)
    probe_create = next(c for c in creates if "probe" in c)
    assert peer_create[-2:] == ["peer", "ipv6"]
    assert probe_create[-1] == "fd00:dead:beef::2"
    _assert_safe_containers(peer_create, probe_create)
    execs = [c for c in calls if c[:2] == ["container", "exec"]]
    assert len(execs) == 3
    assert all(c[-2:] == ["client", "fd00:dead:beef::2"] for c in execs)
    assert len([c for c in calls if c[:2] == ["container", "logs"]]) == 1
    assert any(c[:2] == ["network", "rm"] for c in calls)


def test_launcher_ipv6_unsupported_fails_blocked_and_cleans_up(tmp_path: Path) -> None:
    proc, calls = _run_launcher(
        tmp_path, ["ownmesh-guards-nft:test", "ipv6"], {"FAKE_IPV6_UNSUPPORTED": "1"}
    )
    assert proc.returncode == 2
    assert "BLOCKED:" in proc.stderr and "IPv6" in proc.stderr
    network_create = next(c for c in calls if c[:2] == ["network", "create"])
    assert "--ipv6" in network_create and "--subnet" not in network_create
    assert not any(c[:2] == ["container", "create"] for c in calls)
    assert not any(c[:2] == ["container", "logs"] for c in calls)


def test_launcher_ipv6_rejects_public_ula_configuration_and_cleans_up(tmp_path: Path) -> None:
    proc, calls = _run_launcher(
        tmp_path,
        ["ownmesh-guards-nft:test", "ipv6"],
        {"FAKE_IPAM": "172.18.0.0/16 172.18.0.1 2001:db8::/64 2001:db8::1"},
    )
    assert proc.returncode == 2
    assert "BLOCKED:" in proc.stderr and "ULA" in proc.stderr
    assert any(c[:2] == ["network", "rm"] for c in calls)
    assert not any(c[:2] == ["container", "create"] for c in calls)
    assert not any(c[:2] == ["container", "logs"] for c in calls)


def test_launcher_ipv6_rejects_public_peer_address_and_removes_resources(tmp_path: Path) -> None:
    proc, calls = _run_launcher(
        tmp_path,
        ["ownmesh-guards-nft:test", "ipv6"],
        {"FAKE_PEER_IPV6": "2001:db8::2"},
    )
    assert proc.returncode == 2
    assert "BLOCKED:" in proc.stderr and "peer IPv6" in proc.stderr
    assert any(c[:2] == ["container", "rm"] for c in calls)
    assert any(c[:2] == ["network", "rm"] for c in calls)
    assert not any(c[:2] == ["container", "logs"] for c in calls)


def test_launcher_early_exit_dumps_probe_logs_before_cleanup(tmp_path: Path) -> None:
    proc, calls = _run_launcher(
        tmp_path,
        ["ownmesh-guards-nft:test", "ipv6"],
        {"FAKE_EXEC_FAIL": "1"},
    )
    assert proc.returncode == 1
    assert "PROBE_DIAGNOSTIC" in proc.stdout
    log_calls = [index for index, call in enumerate(calls) if call[:2] == ["container", "logs"]]
    removals = [
        index
        for index, call in enumerate(calls)
        if call[:2] in (["container", "rm"], ["network", "rm"])
    ]
    assert len(log_calls) == 1
    assert removals and log_calls[0] < removals[0]
    assert any(call[:2] == ["network", "rm"] for call in calls)


def test_launcher_templates_safely_index_optional_gateway_and_publish_ports() -> None:
    script = SHELL_SCRIPT_PATH.read_text(encoding="utf-8")
    assert '{{with index . "Gateway"}}' in script
    assert '{{if index .HostConfig "PublishAllPorts"}}' in script
    assert ".Gateway" not in script
    assert ".HostConfig.PublishAllPorts" not in script


@pytest.mark.parametrize("args", [[], ["ownmesh-guards-nft:test", "ipv4"], ["ownmesh-guards-nft:test", "ipv6", "extra"]])
def test_launcher_rejects_unknown_mode_arguments(tmp_path: Path, args: list[str]) -> None:
    proc, calls = _run_launcher(tmp_path, args)
    assert proc.returncode == 2
    assert "BLOCKED:" in proc.stderr and "usage:" in proc.stderr
    assert calls == []
