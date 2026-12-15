from __future__ import annotations

import errno
import importlib.util
import socket
from pathlib import Path

import pytest

SCRIPT_PATH = Path(__file__).resolve().parents[1] / "scripts" / "nft_probe.py"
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
