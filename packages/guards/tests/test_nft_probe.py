from __future__ import annotations

import importlib.util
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


def test_exercise_keeps_held_tcp_and_udp_sockets_separate(monkeypatch) -> None:
    pings = []

    class FakeSocket:
        def __init__(self, key):
            self.key = key

    def fake_dial(host, port, proto):
        return FakeSocket((proto, port))

    monkeypatch.setattr(PROBE, "dial", fake_dial)
    monkeypatch.setattr(PROBE, "ping", lambda conn: pings.append(conn.key))
    held = {}
    assert PROBE.exercise("peer", "open", "tcp", 63333, held) == b"echo\n"
    assert PROBE.exercise("peer", "open", "udp", 63333, held) == b"echo\n"
    assert PROBE.exercise("peer", "held", "tcp", 63333, held) == b"echo\n"
    assert PROBE.exercise("peer", "held", "udp", 63333, held) == b"echo\n"
    assert pings == [("tcp", 63333), ("udp", 63333), ("tcp", 63333), ("udp", 63333)]
    assert set(held) == {("tcp", 63333), ("udp", 63333)}
