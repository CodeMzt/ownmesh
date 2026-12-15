# SPDX-License-Identifier: GPL-3.0-or-later
"""Private Docker fixture for verify_nft_namespace.sh. Never invoke nft on the launcher."""

from __future__ import annotations

import errno
import ipaddress
import json
import os
import re
import secrets
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import ExitStack
from datetime import UTC, datetime, timedelta
from pathlib import Path

GUARDED, SECOND, OTHER = 21001, 21002, 21003
RESCUE, DIRECT, INBOUND, CALLBACK = 63333, 63334, 63335, 63336
CONTROL = "/tmp/ownmesh-probe.sock"
GUARD = "ownmesh_guard"
SENTINEL = "ownmesh_test_sentinel"
RECOVERY_APPLY_DELAY_S = 1.5
EXPIRY_PROBE_DELAY_S = 0.25
MAX_POST_EXPIRY_PROBE_S = 0.75
_MSG_PEEK = getattr(socket, "MSG_PEEK", 0x2)
_MSG_DONTWAIT = getattr(socket, "MSG_DONTWAIT", 0x40)
_FD_CLOSED_ERRNOS = frozenset({
    errno.ECONNRESET,
    errno.ECONNABORTED,
    errno.EPIPE,
    errno.ENOTCONN,
    errno.ESHUTDOWN,
})
_FD_OPEN_ERRNOS = frozenset({errno.EAGAIN, errno.EWOULDBLOCK, errno.EINTR})


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def check_isolation(host, name, *, net, hostname, status, interfaces, routes, pid, uid, docker):
    require(docker and pid == 1 and uid == 0, "must be the dedicated Docker probe")
    require(re.fullmatch(r"om-nft-[0-9a-f-]{36}", name) and hostname == name, "unexpected probe hostname")
    require(re.fullmatch(r"net:\[\d+\]", host) and re.fullmatch(r"net:\[\d+\]", net) and host != net,
            "host or unknown network namespace")
    require(all(key in status for key in ("NoNewPrivs", "CapEff", "CapPrm", "CapBnd")),
            "incomplete isolation status")
    require(status["NoNewPrivs"] == "1", "no-new-privileges missing")
    try:
        capabilities = {key: int(status[key], 16) for key in ("CapEff", "CapPrm", "CapBnd")}
    except (TypeError, ValueError) as exc:
        raise RuntimeError("invalid capability status") from exc
    require(all(mask == 1 << 12 for mask in capabilities.values()), "probe must have NET_ADMIN only")
    require(len(interfaces) == 2 and "lo" in interfaces, "unexpected interfaces")
    require(routes and all(dst != "00000000" for dst in routes), "unexpected default route")
    return next(iface for iface in interfaces if iface != "lo")


def check_ipv6_routes(lines):
    routes = [fields for line in lines if (fields := line.split())]
    require(routes, "unexpected IPv6 routes")
    for fields in routes:
        require(
            len(fields) == 10
            and re.fullmatch(r"[0-9a-fA-F]{32}", fields[0])
            and re.fullmatch(r"[0-9a-fA-F]{2}", fields[1])
            and re.fullmatch(r"[0-9a-fA-F]{32}", fields[2])
            and re.fullmatch(r"[0-9a-fA-F]{2}", fields[3])
            and re.fullmatch(r"[0-9a-fA-F]{32}", fields[4])
            and all(re.fullmatch(r"[0-9a-fA-F]{8}", field) for field in fields[5:9])
            and fields[9],
            "invalid IPv6 route row",
        )
        if fields[0].lower() == "0" * 32 and fields[1].lower() == "00":
            require(
                fields[2].lower() == "0" * 32
                and fields[3].lower() == "00"
                and fields[4].lower() == "0" * 32
                and fields[8].lower() == "00200200"
                and fields[9] == "lo",
                "unexpected IPv6 default route",
            )


def isolated_interface(host, name, *, ipv6=False):
    status = dict(line.split(":", 1) for line in Path("/proc/self/status").read_text().splitlines() if ":" in line)
    iface = check_isolation(
        host, name, net=os.readlink("/proc/self/ns/net"), hostname=socket.gethostname(),
        status={key: value.strip() for key, value in status.items()},
        interfaces=[iface for _, iface in socket.if_nameindex()],
        routes=[line.split()[1] for line in Path("/proc/net/route").read_text().splitlines()[1:]],
        pid=os.getpid(), uid=os.geteuid(), docker=Path("/.dockerenv").is_file(),
    )
    if ipv6:
        check_ipv6_routes(Path("/proc/net/ipv6_route").read_text().splitlines())
    return iface


def private_address(raw):
    if ":" in raw:
        require("%" not in raw, "IPv6 address must not use a zone identifier")
        try:
            address = ipaddress.IPv6Address(raw)
        except ValueError as exc:
            raise RuntimeError("invalid IPv6 address") from exc
        require(
            address in ipaddress.IPv6Network("fc00::/7")
            and not (address.is_loopback or address.is_link_local or address.is_multicast or address.is_unspecified),
            "requires an isolated private ULA IPv6 address",
        )
        return str(address)
    address = ipaddress.IPv4Address(raw)
    require(any(address in ipaddress.IPv4Network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")),
            "requires an isolated RFC1918 Docker bridge")
    return str(address)


def address_family(host):
    try:
        parsed = ipaddress.ip_address(host)
    except ValueError as exc:
        raise RuntimeError("invalid IP address") from exc
    return socket.AF_INET6 if parsed.version == 6 else socket.AF_INET


def peer_family(mode):
    require(mode in ("ipv4", "ipv6"), "unknown fixture mode")
    return socket.AF_INET6 if mode == "ipv6" else socket.AF_INET


def dial(host, port, proto):
    conn = socket.socket(address_family(host), socket.SOCK_STREAM if proto == "tcp" else socket.SOCK_DGRAM)
    conn.settimeout(0.7)
    try:
        conn.connect((host, port))
        return conn
    except Exception:
        conn.close()
        raise


def ping(conn):
    payload = secrets.token_bytes(16)
    conn.sendall(payload)
    require(conn.recv(16, socket.MSG_WAITALL) == payload, "invalid echo")


def _errno_name(code):
    return errno.errorcode.get(code, str(code))


def _fd_error(where, code):
    return f"error:{where}:{_errno_name(code)}\n".encode()


def _fd_closed_or_error(where, code):
    if code in _FD_CLOSED_ERRNOS:
        return f"closed:{where}:{_errno_name(code)}\n".encode()
    return _fd_error(where, code)


def _fd_state_nowait(conn):
    try:
        error = conn.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
    except TimeoutError:
        return b"error:so_error_timeout\n"
    except OSError as exc:
        return _fd_closed_or_error("so_error", exc.errno)
    if error:
        return _fd_closed_or_error("so_error", error)
    try:
        conn.getpeername()
    except TimeoutError:
        return b"error:peer_timeout\n"
    except OSError as exc:
        return _fd_closed_or_error("peer", exc.errno)
    try:
        data = conn.recv(1, _MSG_PEEK | _MSG_DONTWAIT)
    except (BlockingIOError, InterruptedError):
        return b"open\n"
    except TimeoutError:
        return b"error:recv_timeout\n"
    except OSError as exc:
        if exc.errno in _FD_OPEN_ERRNOS:
            return b"open\n"
        return _fd_closed_or_error("recv", exc.errno)
    if data == b"":
        return b"closed:eof\n"
    return b"open\n"


def fd_state(conn):
    """Classify a held fd without waiting, sending data, or closing it.

    A positive socket timeout makes CPython's wrapper select before issuing recv
    even with MSG_DONTWAIT, so run the inspection with a temporary zero timeout
    and always restore the caller's timeout.
    """

    try:
        original_timeout = conn.gettimeout()
    except (OSError, ValueError) as exc:
        return _fd_error("timeout_get", getattr(exc, "errno", None))
    result = b"error:fd_state_incomplete\n"
    try:
        conn.settimeout(0.0)
        result = _fd_state_nowait(conn)
    except (OSError, ValueError) as exc:
        result = _fd_error("timeout_set", getattr(exc, "errno", None))
    finally:
        try:
            conn.settimeout(original_timeout)
        except (OSError, ValueError) as exc:
            result = _fd_error("timeout_restore", getattr(exc, "errno", None))
    return result


def control_request(op, proto, port, handle="default"):
    suffix = "" if handle == "default" else f" {handle}"
    return f"{op} {proto} {port}{suffix}\n".encode()


def parse_control_request(line):
    parts = line.decode().split()
    require(len(parts) in (3, 4), "invalid control request")
    op, proto, port, *rest = parts
    require(proto in ("tcp", "udp") and port.isdigit(), "invalid control request")
    return op, proto, int(port), rest[0] if rest else "default"


def echo_tcp(conn, remote, callback):
    with conn:
        conn.settimeout(60)
        try:
            while data := conn.recv(64):
                if callback:
                    with dial(private_address(remote), INBOUND, "tcp") as inbound:
                        ping(inbound)
                conn.sendall(data)
        except (ConnectionError, TimeoutError):
            return


def listen(port, proto, family=socket.AF_INET):
    sock = socket.socket(family, socket.SOCK_STREAM if proto == "tcp" else socket.SOCK_DGRAM)
    if family == socket.AF_INET6:
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        sock.bind(("::", port))
    else:
        sock.bind(("0.0.0.0", port))
    if proto == "tcp":
        sock.listen()

    def serve():
        with sock:
            while True:
                if proto == "udp":
                    data, addr = sock.recvfrom(64)
                    sock.sendto(data, addr)
                else:
                    conn, addr = sock.accept()
                    threading.Thread(target=echo_tcp, args=(conn, addr[0], port == CALLBACK), daemon=True).start()

    threading.Thread(target=serve, daemon=True).start()


def exercise(peer, op, proto, port, held, handle="default"):
    key = (proto, port, handle)
    if op == "state":
        require(key in held, f"missing held socket {key!r}")
        return fd_state(held[key])
    try:
        if op == "held":
            ping(held[key])
        elif op in ("open", "open-loop"):
            host = "127.0.0.1" if op == "open-loop" else peer
            held[key] = dial(host, port, proto)
            ping(held[key])
        else:
            with dial("127.0.0.1" if op == "loop" else peer, port, proto) as conn:
                ping(conn)
    except TimeoutError:
        return b"drop\n"
    except OSError as exc:
        if exc.errno in (errno.EPERM, errno.EACCES):
            return b"drop\n"
        raise
    return b"echo\n"


class DelayedInstallRunner:
    """Wrap a real CommandRunner and delay only the first recovery ``nft -f -`` apply."""

    def __init__(self, real_runner, *, delay=RECOVERY_APPLY_DELAY_S, sleep=time.sleep, clock=time.monotonic):
        self.real_runner = real_runner
        self.delay = delay
        self.sleep = sleep
        self.clock = clock
        self.delayed = 0
        self.delay_elapsed = 0.0

    def __call__(self, argv, *, input_text=None, timeout=15.0):
        command = list(argv)
        if (
            self.delayed == 0
            and len(command) >= 3
            and os.path.basename(command[0]) == "nft"
            and command[1:3] == ["-f", "-"]
        ):
            started = self.clock()
            self.sleep(self.delay)
            self.delay_elapsed = self.clock() - started
            self.delayed += 1
        return self.real_runner(command, input_text=input_text, timeout=timeout)


def client(peer):
    require(os.geteuid() in (GUARDED, SECOND, OTHER), "unexpected UID")
    status = Path("/proc/self/status").read_text()
    require(re.search(r"^CapEff:\s*0+$", status, re.MULTILINE), "client must have no effective capabilities")
    if os.geteuid() == GUARDED:
        listen(INBOUND, "tcp")
        # Loopback fixtures remain IPv4; IPv6 mode adds a v6 listener only for
        # the peer callback path.
        if address_family(peer) == socket.AF_INET6:
            listen(INBOUND, "tcp", socket.AF_INET6)
    held = {}
    with socket.socket(socket.AF_UNIX) as control:
        control.settimeout(80)
        for _ in range(200):
            try:
                control.connect(CONTROL)
                break
            except (FileNotFoundError, ConnectionRefusedError):
                time.sleep(0.05)
        with control.makefile("rwb", buffering=0) as channel:
            while line := channel.readline(64):
                op, proto, port, handle = parse_control_request(line)
                channel.write(exercise(peer, op, proto, port, held, handle))


def channels(stack):
    server = stack.enter_context(socket.socket(socket.AF_UNIX))
    server.settimeout(15)
    server.bind(CONTROL)
    os.chmod(CONTROL, 0o666)
    server.listen()
    actors = {}
    for _ in range(3):
        conn = stack.enter_context(server.accept()[0])
        conn.settimeout(4)
        _, uid, _ = struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        require(uid in (GUARDED, SECOND, OTHER) and uid not in actors, "unexpected client credentials")
        actors[uid] = stack.enter_context(conn.makefile("rwb", buffering=0))

    def expect(uid, port, allowed, proto="tcp", op="new", handle="default"):
        actors[uid].write(control_request(op, proto, port, handle))
        result = actors[uid].readline(64)
        require(result == (b"echo\n" if allowed else b"drop\n"),
                f"unexpected result uid={uid} {op} {proto}/{port} handle={handle} "
                f"expected={'echo' if allowed else 'drop'}")

    def expect_state(uid, port, expected, proto="tcp", handle="default"):
        actors[uid].write(control_request("state", proto, port, handle))
        result = actors[uid].readline(64)
        if expected == "open":
            ok = result == b"open\n"
        elif expected == "closed":
            ok = result.startswith(b"closed:")
        else:
            raise RuntimeError(f"invalid expected fd state {expected!r}")
        require(ok, f"unexpected fd state uid={uid} {proto}/{port} handle={handle} "
                    f"expected={expected} got={result!r}")

    expect.state = expect_state
    return expect


def fixture(policy_key, peer, interfaces):
    from ownmesh_guards.config import validate_policy_dict
    return validate_policy_dict({
        "version": 1, "device": "guard-fixture", "platform": "linux",
        "subjects": [GUARDED, SECOND], "allow_loopback": True, "interfaces": interfaces,
        "rescue": {"subject": GUARDED, "ip": peer, "port": RESCUE},
        "recovery_key": policy_key, "mode": "block-except-allowed",
    })


def test_grant(policy, key, ttl):
    from ownmesh_guards.grants import sign_grant_payload
    from ownmesh_guards.timeutil import format_utc
    now = datetime.now(UTC).replace(microsecond=0)
    body = {
        "version": 1, "platform": "linux", "device": policy.device, "policy_sha256": policy.fingerprint,
        "subject": GUARDED, "ip": policy.rescue.ip, "port": RESCUE, "nonce": secrets.token_hex(16),
        "issued_at": format_utc(now), "expires_at": format_utc(now + timedelta(seconds=ttl)),
    }
    return {**body, "signature": sign_grant_payload(key, body)}


def same_address(left, right):
    try:
        return ipaddress.ip_address(left) == ipaddress.ip_address(right)
    except ValueError:
        return False


def nft(*args, batch=None, rollback=False):
    command = ["nft", *args] if batch is None else ["nft", "-f", "-"]
    proc = subprocess.run(command, text=True, input=batch, capture_output=True, timeout=5, check=False)
    if rollback:
        require(proc.returncode != 0 and "File exists" in proc.stderr, "expected transaction conflict")
    else:
        require(proc.returncode == 0, "nft failed: " + proc.stderr[-400:])
    return proc.stdout


def objects(table):
    return json.loads(nft("-j", "list", "table", "inet", table))["nftables"]


def handles(table):
    return [o[k]["handle"] for o in objects(table) for k in ("table", "chain", "rule") if k in o]


def drops():
    return sum(expr["counter"]["packets"] for o in objects(GUARD)
               if o.get("rule", {}).get("comment") == "ownmesh-guard-default-drop"
               for expr in o["rule"]["expr"] if "counter" in expr)


def baseline_checks(policy, allowed, expect):
    from ownmesh_guards.nftables import apply_ruleset_atomic, render_baseline_ruleset
    apply_ruleset_atomic(render_baseline_ruleset(allowed))
    expect(GUARDED, DIRECT, True, op="open")
    expect(GUARDED, DIRECT, True, proto="udp")
    expect(GUARDED, RESCUE, False)
    expect(OTHER, RESCUE, True)
    print("PASS configured interface and rescue priority")

    apply_ruleset_atomic(render_baseline_ruleset(policy))
    start = drops()
    expect(GUARDED, DIRECT, False, op="held")
    expect(GUARDED, DIRECT, False)
    expect(SECOND, DIRECT, False, proto="udp")
    require(drops() > start, "guard counter did not increase")
    expect(GUARDED, INBOUND, True, op="loop")
    expect(OTHER, DIRECT, True)
    expect(OTHER, DIRECT, True, proto="udp")
    expect(OTHER, CALLBACK, True)
    print("PASS TCP/UDP block, established outbound blocked, loopback, UID isolation, inbound TCP reply")

    previous = handles(GUARD)
    require(len(previous) >= 4, "missing baseline handles")
    # Exclusive creation of an existing sentinel table must fail the same
    # transaction which requested deletion of the guard table.
    nft(batch=f"delete table inet {GUARD}\ncreate table inet {SENTINEL}\n", rollback=True)
    require(handles(GUARD) == previous, "failed transaction changed baseline handles")
    expect(GUARDED, DIRECT, False)
    expect(OTHER, DIRECT, True)
    print("PASS rejected transaction preserved baseline and rule handles")


def recovery_checks(policy, key, expect):
    from ownmesh_guards.errors import NONCE_REPLAYED, GuardError
    from ownmesh_guards.nftables import list_marked_connections, subprocess_runner
    from ownmesh_guards.nonce_store import RecoveryStateStore
    from ownmesh_guards.recovery import prepare_recovery_apply

    for proto in ("tcp", "udp"):
        expect(GUARDED, RESCUE, False, proto)
        expect(OTHER, RESCUE, True, proto)
    expect.state(GUARDED, RESCUE, "open", handle="pre")
    with tempfile.TemporaryDirectory(dir="/tmp") as scratch:
        store = RecoveryStateStore(Path(scratch) / "state.json")
        grant = test_grant(policy, key, 8)
        runner = DelayedInstallRunner(subprocess_runner)
        session = prepare_recovery_apply(grant, policy, store=store, runner=runner)
        require(runner.delayed == 1, "first recovery nft -f apply was not delayed")
        require(
            runner.delay_elapsed >= RECOVERY_APPLY_DELAY_S - 0.1,
            f"recovery nft -f delay was only {runner.delay_elapsed:.2f}s",
        )
        print(f"PASS first recovery nft -f delayed by {runner.delay_elapsed:.2f}s via real subprocess_runner")
        try:
            prepare_recovery_apply(grant, policy, store=store)
        except GuardError as exc:
            require(exc.code == NONCE_REPLAYED, "wrong grant rejection")
        else:
            raise RuntimeError("grant replay accepted")
        require(datetime.now(UTC) < session.window.expires_at, "grant expired before window probes")
        expect(GUARDED, RESCUE, True, op="open")
        expect(GUARDED, RESCUE, True, proto="udp", op="open")
        expect(GUARDED, INBOUND, True, op="open-loop", handle="loop")
        expect(OTHER, RESCUE, True, op="open")
        expect(GUARDED, RESCUE, True, op="held")
        expect(GUARDED, RESCUE, True, proto="udp", op="held")
        expect(GUARDED, INBOUND, True, op="held", handle="loop")
        expect(OTHER, RESCUE, True, op="held")
        expect(GUARDED, RESCUE, True)
        expect(GUARDED, RESCUE, True, proto="udp")
        expect(SECOND, RESCUE, False)
        expect(GUARDED, DIRECT, False)
        status = session.supervisor.tick(datetime.now(UTC))
        require(status["event"] == "poll", "grant expired before probes")
        flows = session.supervisor.tracked_connections
        require({f["proto"] for f in flows if f["mark"] == session.window.mark and
                 same_address(f["dst"], policy.rescue.ip) and f["dport"] == RESCUE} == {"tcp", "udp"},
                "missing marked rescue flows")
        print("PASS signed recovery, replay rejection, subject/endpoint scope and marked TCP/UDP")

        # Do not tick the supervisor until the kernel alone has closed the
        # permission. The flow must stop carrying data even on supervisor delay,
        # and the check must stay inside the tight post-expiry observation window.
        delay = (session.window.expires_at - datetime.now(UTC)).total_seconds()
        require(0 < delay < 9, "invalid expiry interval")
        time.sleep(delay + EXPIRY_PROBE_DELAY_S)
        post_expiry = (datetime.now(UTC) - session.window.expires_at).total_seconds()
        require(
            0 < post_expiry <= MAX_POST_EXPIRY_PROBE_S,
            f"expiry probe missed bounded observation window (+{post_expiry:.2f}s)",
        )
        print(f"PASS expiry probe at +{post_expiry:.2f}s with recovery set still installed")
        expect(GUARDED, RESCUE, False, op="held")
        expect(GUARDED, RESCUE, False, proto="udp", op="held")
        expect(GUARDED, INBOUND, True, op="held", handle="loop")
        expect(OTHER, RESCUE, True, op="held")
        expect.state(GUARDED, RESCUE, "open", handle="pre")
        expect(GUARDED, RESCUE, False)
        expect(GUARDED, RESCUE, False, proto="udp")
        expect(SECOND, RESCUE, False)
        expect(OTHER, RESCUE, True)
        require(any("set" in obj for obj in objects(GUARD)), "supervisor ran before timeout check")
        print("PASS kernel-only timeout blocks held TCP/UDP and new TCP/UDP")
        expect.state(GUARDED, RESCUE, "open")
        summary = session.supervisor.tick(datetime.now(UTC))
        require(summary["ok"] and summary["reason"] == "expired", "recovery supervisor teardown failed")
        expect.state(GUARDED, RESCUE, "closed")
        print("PASS supervisor closed held TCP client fd")
        # Blocked attempts and TCP retransmissions can leave unmarked conntrack
        # rows; only the recovery window mark proves supervisor cleanup.
        require(not list_marked_connections(session.window.mark, family=session.window.family, runner=runner),
                "marked conntrack entries remain")
        require(not any("set" in o for o in objects(GUARD)), "baseline missing after expiry")
        expect.state(GUARDED, RESCUE, "open", handle="pre")
        expect.state(GUARDED, INBOUND, "open", handle="loop")
        expect(GUARDED, INBOUND, True, op="held", handle="loop")
        expect.state(OTHER, RESCUE, "open")
        expect(OTHER, RESCUE, True, op="held")
        expect(GUARDED, RESCUE, False)
        expect(GUARDED, RESCUE, False, proto="udp")
        expect(OTHER, RESCUE, True)
        expect(OTHER, RESCUE, True, proto="udp")
        elapsed = (datetime.now(UTC) - session.window.expires_at).total_seconds()
        print(f"PASS supervisor restored baseline, preserved unrelated/pre-existing TCP, "
              f"zero marked entries at +{elapsed:.2f}s")


def run(peer, iface, expect):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from ownmesh_guards.grants import public_key_hex
    from ownmesh_guards.nftables import apply_ruleset_atomic, render_cleanup_ruleset

    version = nft("--version").strip()
    print(f"Linux {os.uname().release} / {version}")
    expect(OTHER, DIRECT, True)
    existing = nft("list", "tables")
    require(all(f"table inet {t}" not in existing for t in (SENTINEL, GUARD)), "fixture table already exists")
    # Establish a pre-window GUARDED -> rescue TCP while no guard table exists.
    # The supervisor must not mistake it for a recovery-window connection.
    expect(GUARDED, RESCUE, True, op="open", handle="pre")
    nft(batch=f"create table inet {SENTINEL}\n")
    sentinel = handles(SENTINEL)
    require(len(sentinel) == 1, "sentinel table was not created")
    # A disposable test signing key exists only in memory in this isolated probe.
    key = Ed25519PrivateKey.generate()
    public = public_key_hex(key)
    policy = fixture(public, peer, [])
    baseline_checks(policy, fixture(public, peer, [iface]), expect)
    recovery_checks(policy, key, expect)
    apply_ruleset_atomic(render_cleanup_ruleset())
    require(f"table inet {GUARD}" not in nft("list", "tables"), "guard table remains")
    require(handles(SENTINEL) == sentinel, "unrelated sentinel table changed")
    expect(GUARDED, DIRECT, True)
    print("PASS cleanup preserved unrelated table and restored direct access")


def main():
    role, *args = sys.argv[1:]
    require(sys.platform == "linux" and Path("/.dockerenv").is_file(), "Docker fixture only")
    signal.alarm(90)
    if role == "peer":
        require(os.geteuid() == OTHER, "peer must be unprivileged")
        require(len(args) <= 1, "invalid peer arguments")
        family = peer_family(args[0] if args else "ipv4")
        for port in (RESCUE, DIRECT):
            for proto in ("tcp", "udp"):
                listen(port, proto, family)
        listen(CALLBACK, "tcp", family)
        signal.pause()
    elif role == "client":
        client(private_address(*args))
    elif role == "probe":
        host, name, peer = args
        peer = private_address(peer)
        iface = isolated_interface(host, name, ipv6=address_family(peer) == socket.AF_INET6)
        with ExitStack() as stack:
            expect = channels(stack)
            # Do not import the privileged package or invoke command runners
            # until all namespace checks and peer credential checks succeeded.
            try:
                run(peer, iface, expect)
            except Exception as exc:
                if hasattr(exc, "details"):
                    print("guard diagnostic:", str(exc.details.get("stderr", ""))[-400:])
                raise
    else:
        raise RuntimeError("unknown role")


if __name__ == "__main__":
    main()
