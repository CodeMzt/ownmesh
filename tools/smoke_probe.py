"""In-container probes for tools/smoke_compose.py. Only on disposable, internal networks."""

import base64
import errno
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import secrets
import socket
import socketserver
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time

import httpx
from cryptography import x509
from cryptography.hazmat.primitives import serialization

# The production deny lists include all TEST-NET prefixes. The test attaches a
# synthetic /32 to a second container on an internal bridge with no default route.
SINK = "192.31.196.23"
ADMIN_ORIGIN = "https://admin.example.test"
PORT = 18331
UPLOAD = bytes(range(256)) * 256
DOWNLOAD = bytes(range(255, -1, -1)) * 1024
DATAGRAM = b"mesh" * 128


def ip(*args):
    return subprocess.check_output(["ip", *args], text=True)


def isolated():
    if ip("route", "show", "default").strip() or ip("-6", "route", "show", "default").strip():
        raise RuntimeError("smoke requires an internal bridge without any default route")


def setup(sink):
    isolated()
    if not ipaddress.IPv4Address(sink).is_private:
        raise RuntimeError("fixture must have a private bridge address")
    ip("route", "add", SINK + "/32", "via", sink)
    route = json.loads(ip("-json", "route", "get", SINK))[0]
    assert route["gateway"] == sink and route["dev"] == "eth0"


def receive(sock, n):
    value = bytearray()
    while len(value) < n:
        chunk = sock.recv(n - len(value))
        if not chunk:
            raise EOFError("unexpected EOF")
        value.extend(chunk)
    return bytes(value)


class TCP(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(6)
        if receive(self.request, len(UPLOAD)) == UPLOAD:
            self.request.sendall(DOWNLOAD)


class UDP(socketserver.BaseRequestHandler):
    def handle(self):
        payload, sock = self.request
        if payload == DATAGRAM:
            sock.sendto(payload[::-1], self.client_address)


def verifier():
    """Simulate socket activation in the service netns without systemd or host privileges."""
    isolated()
    path = "/run/ownmesh/firewall/check.sock"
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
        server.bind(path)
        os.chmod(path, 0o660)
        server.listen(8)
        print("ready", flush=True)
        while True:
            with server.accept()[0] as connection:
                # No user-controlled arguments or credentials cross the socket.
                subprocess.run(
                    ["/usr/local/bin/egress-ctl", "--config", "/etc/ownmesh/egress/egress-ctl.toml",
                     "--attest-firewall", "/etc/ownmesh/egress/egress-proxy.toml"],
                    stdin=subprocess.DEVNULL, stdout=connection, timeout=3, check=False,
                )


def fixture():
    isolated()
    # The synthetic address is added inside this namespace by a separate
    # NET_ADMIN helper. The fixture itself runs with no capabilities.
    # Binding UDP to a wildcard would reply from the bridge address and
    # change the authenticated relay's peer. Wait for the fixture /32.
    deadline = time.monotonic() + 20
    while True:
        try:
            udp = socketserver.UDPServer((SINK, PORT), UDP)
            break
        except OSError as exc:
            if exc.errno != errno.EADDRNOTAVAIL or time.monotonic() >= deadline:
                raise
            time.sleep(0.1)
    with udp, socketserver.ThreadingTCPServer(("", PORT), TCP) as tcp:
        threading.Thread(target=udp.serve_forever, daemon=True).start()
        print("ready", flush=True)
        tcp.serve_forever()


def check_denies(private):
    isolated()
    if os.getuid() == 10003:
        for target in (SINK, private):
            try:
                with socket.create_connection((target, PORT), timeout=1):
                    raise AssertionError("controller connected outside its allowlist")
            except TimeoutError:
                pass
        print("PASS UID 10003 blocked fixture and private targets")
        return
    assert os.getuid() == 10002
    assert "via " + private + " " in ip("route", "get", SINK)
    with socket.create_connection((SINK, PORT), timeout=4) as client:
        client.sendall(UPLOAD)
        assert receive(client, len(DOWNLOAD)) == DOWNLOAD
    # Same listening fixture, addressed by its RFC1918 underlay instead.
    try:
        with socket.create_connection((private, PORT), timeout=1):
            raise AssertionError("egress UID reached a private address")
    except TimeoutError:
        pass
    print("PASS UID 10002 permitted fixture route and blocked private destination")


def negotiate(sock, creds, *, reject=False):
    sock.sendall(b"\x05\x01" + (b"\x02" if creds else b"\x00"))
    if creds:
        assert receive(sock, 2) == b"\x05\x02", "authenticated SOCKS5 method required"
        user, password = (part.encode("ascii") for part in creds)
        sock.sendall(b"\x01" + bytes([len(user)]) + user + bytes([len(password)]) + password)
        reply = receive(sock, 2)
        if reject:
            assert reply[0] == 1 and reply[1] != 0, "invalid credential accepted"
            return
        assert reply == b"\x01\x00", "SOCKS5 authentication failed"
    else:
        assert receive(sock, 2) == b"\x05\x00"


def addr(host, port):
    return b"\x01" + socket.inet_aton(host) + struct.pack("!H", port)


def reply_address(sock):
    version, code, reserved, kind = receive(sock, 4)
    assert (version, code, reserved) == (5, 0, 0), f"SOCKS5 rejected request ({code})"
    if kind == 4:
        host = socket.inet_ntop(socket.AF_INET6, receive(sock, 16))
    else:
        assert kind == 1
        host = socket.inet_ntoa(receive(sock, 4))
    return host, struct.unpack("!H", receive(sock, 2))[0]


def transfer(proxy, creds):
    with socket.create_connection(proxy, timeout=5) as sock:
        negotiate(sock, creds)
        sock.sendall(b"\x05\x01\x00" + addr(SINK, PORT))
        reply_address(sock)
        sock.sendall(UPLOAD)
        assert receive(sock, len(DOWNLOAD)) == DOWNLOAD


def relay(proxy, creds):
    with socket.create_connection(proxy, timeout=5) as sock, socket.socket(type=socket.SOCK_DGRAM) as udp:
        negotiate(sock, creds)
        sock.sendall(b"\x05\x03\x00" + addr("0.0.0.0", 0))
        host, port = reply_address(sock)
        assert host == proxy[0] and 21100 <= port <= 21199
        udp.settimeout(3)
        udp.connect((host, port))
        header = b"\0\0\0" + addr(SINK, PORT)
        for _ in range(24):
            udp.send(header + DATAGRAM)
            response = udp.recv(2048)
            assert response[:10] == header, "relay changed the UDP origin"
            assert response[10:] == DATAGRAM[::-1], "relay corrupted a datagram"


def start_hy2(directory, cfg, creds, diagnostics):
    leaf = x509.load_pem_x509_certificate(cfg["certificate"].encode())
    key = leaf.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    assert base64.urlsafe_b64encode(hashlib.sha256(key).digest()).decode().rstrip("=") == cfg["pin"]
    sans = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    names = sans.get_values_for_type(x509.DNSName) or sans.get_values_for_type(x509.IPAddress)
    assert names, "missing server identity"
    cert = directory / "hy2.pem"
    cert.write_text(cfg["certificate"])
    config = directory / "hy2.json"
    config.write_text(json.dumps({
        "server": cfg["underlay"] + ":443", "auth": ":".join(creds),
        "tls": {"ca": str(cert), "sni": str(names[0])},
        "socks5": {"listen": "127.0.0.1:10880"},
    }))
    return subprocess.Popen(
        ["/usr/local/bin/hysteria", "client", "-c", str(config)],
        env={"HYSTERIA_DISABLE_UPDATE_CHECK": "true", "HYSTERIA_LOG_LEVEL": "warn"},
        stdout=subprocess.DEVNULL, stderr=diagnostics,
    )


def wait_for_sample(client, *, after=None):
    with client.stream("GET", "/api/v1/traffic/stream", headers={"Last-Event-ID": str(after)} if after else {}) as r:
        assert r.status_code == 200, f"stream failed ({r.status_code})"
        assert r.headers["content-type"].startswith("text/event-stream")
        event_id = None
        for line in r.iter_lines():
            if line.startswith("id: "):
                event_id = int(line[4:])
            if line.startswith("data: ") and event_id is not None:
                data = json.loads(line[6:])
                if data.get("range") == "live" and not data["stale"] and (not after or event_id > after):
                    return event_id
    raise AssertionError("missing live event")


def totals(client, did, source):
    response = client.get("/api/v1/traffic", params={"range": "5m", "device": did, "source": source})
    assert response.status_code == 200
    assert response.headers.get("etag")
    data = response.json()
    assert data["device"] == did and not data["stale"]
    return tuple(data["total"][key] for key in ("upload_bytes", "download_bytes"))


def short_soak(client, cfg, guest, hy, creds):
    """Measure actual uninterrupted live delivery while moving test payloads."""
    if cfg["soak"] == 0:
        return
    start = time.monotonic()
    last = None
    samples = transfers = max_gap = 0
    durations = {"hy2": [], "socks": [], "udp": []}
    next_transfer = start
    next_log = start + 60
    with client.stream("GET", "/api/v1/traffic/stream") as r:
        assert r.status_code == 200, "soak stream unavailable"
        epoch = None
        for line in r.iter_lines():
            if line.startswith("id: "):
                epoch = int(line[4:])
            if line.startswith("event: "):
                assert line[7:] not in ("error", "reset")
            if not line.startswith("data: ") or epoch is None:
                continue
            data = json.loads(line[6:])
            if data.get("range") != "live":
                continue
            assert not data["stale"]
            if last is not None:
                delta = epoch - last
                assert 0 < delta <= 6, f"SSE epoch gap {delta}"
                max_gap = max(max_gap, delta)
            last, epoch = epoch, None
            samples += 1
            now = time.monotonic()
            if now >= next_transfer:
                for name, fn, args in (
                    ("hy2", transfer, (hy, None)), ("socks", transfer, (guest, creds)),
                    ("udp", relay, (guest, creds)),
                ):
                    t0 = time.monotonic()
                    fn(*args)
                    durations[name].append((time.monotonic() - t0) * 1000)
                transfers += 1
                next_transfer = now + 10
            if now >= next_log:
                print("Soak elapsed, samples, rounds, max gap", int(now - start), samples, transfers, max_gap, flush=True)
                next_log = now + 60
            if now - start >= cfg["soak"]:
                for name, series in durations.items():
                    series.sort()
                    values = [round(series[(len(series) * pct - 1) // 100], 2) for pct in (50, 95, 100)]
                    print("Soak transaction ms", name, "p50, p95, max", values, flush=True)
                print("PASS short soak seconds, samples, rounds, max gap", int(now - start), samples,
                      transfers, max_gap, flush=True)
                return
    raise AssertionError("short soak ended early")


def exercise(client, cfg, process):
    guest = (cfg["overlay"], 21080)
    hy = ("127.0.0.1", 10880)
    creds = cfg["device"], cfg["credential"]
    deadline = time.monotonic() + 14
    while True:
        if process.poll() is not None:
            raise RuntimeError("HY2 client failed before authentication or proxy readiness")
        try:
            with socket.create_connection(guest, timeout=2) as sock:
                negotiate(sock, (creds[0], "x" * 43), reject=True)
            print("PASS GOST rejected incorrect credentials on overlay", flush=True)
            break
        except ConnectionRefusedError:
            if time.monotonic() > deadline:
                raise
            time.sleep(0.25)
    transfer(guest, creds)
    print("PASS GOST accepted enrolled client and transferred TCP payload", flush=True)
    while True:
        if process.poll() is not None:
            raise RuntimeError("HY2 client exited before listener startup")
        try:
            transfer(hy, None)
            break
        except ConnectionRefusedError:
            if time.monotonic() > deadline:
                raise
            time.sleep(0.25)
    print("PASS HY2 accepted enrolled client and transferred TCP payload", flush=True)
    # A live TCP server exists on the bridge IP. A protocol rejection
    # proves the destination never reached it through the QUIC proxy.
    with socket.create_connection(hy, timeout=5) as sock:
        negotiate(sock, None)
        sock.sendall(b"\x05\x01\x00" + addr(cfg["private"], PORT))
        version, code, reserved, _ = receive(sock, 4)
        assert version == 5 and code != 0 and reserved == 0
    print("PASS HY2 rejected private fixture address", flush=True)
    first = wait_for_sample(client)
    second = wait_for_sample(client, after=first)
    assert second > first
    print("PASS Caddy admin SSE and Last-Event-ID on overlay", flush=True)
    # The first counter for a newly observed identity is a baseline. A
    # missing sample is not a zero and cannot be used to calculate deltas.
    for _ in range(24):
        before = {name: totals(client, creds[0], name) for name in ("hy2", "socks")}
        if all(None not in pair for pair in before.values()):
            break
        time.sleep(0.5)
    else:
        raise AssertionError(f"no per-device baseline after two sampling intervals {before}")
    print("PASS both sources have an attributed baseline", before, flush=True)
    for _ in range(3):
        transfer(hy, None)
        transfer(guest, creds)
    print("PASS HY2 and GOST TCP payload integrity", flush=True)
    for _ in range(24):
        time.sleep(0.5)
        sizes = {name: totals(client, creds[0], name) for name in before}
        diffs = {name: (up - before[name][0], down - before[name][1]) for name, (up, down) in sizes.items()}
        if all(up >= 3 * len(UPLOAD) and down >= 3 * len(DOWNLOAD) and down > 3 * up
               for up, down in diffs.values()):
            break
    else:
        raise AssertionError(f"traffic device attribution or direction failed, observed deltas {diffs}")
    print("PASS observed TCP bytes (upload, download)", diffs, flush=True)
    relay(guest, creds)
    for _ in range(24):
        time.sleep(0.5)
        up, down = totals(client, creds[0], "socks")
        delta = up - sizes["socks"][0], down - sizes["socks"][1]
        if min(delta) >= 24 * len(DATAGRAM):
            break
    else:
        raise AssertionError(f"UDP counter attribution failed {delta}")
    print("PASS overlay SOCKS5 UDP relay range, payload and attribution", delta, flush=True)
    assert client.get("/api/v1/overview").json()["traffic"]["available"]
    short_soak(client, cfg, guest, hy, creds)


def device_writes(client, csrf):
    """Exercise device write idempotency over the real Caddy/overlay session.

    Response bodies, headers and generated names stay in memory; only fixed
    PASS lines are printed.
    """
    suffix = secrets.token_hex(6)
    name = "smoke-io-" + suffix
    altered = "smoke-ix-" + suffix
    create_key = secrets.token_hex(16)
    enroll_key = secrets.token_hex(16)
    delete_key = secrets.token_hex(16)

    def headers(key):
        return {"Origin": ADMIN_ORIGIN, "X-CSRF-Token": csrf, "Idempotency-Key": key}

    def identities():
        response = client.get("/api/v1/devices")
        assert response.status_code == 200
        return {
            row["id"]: (row["name"], row["status"], row["kind"])
            for row in response.json()["devices"]
        }

    before = identities()
    assert len(before) >= 2

    created = client.post(
        "/api/v1/devices",
        json={"name": name, "kind": "client", "platform": "linux"},
        headers=headers(create_key),
    )
    assert created.status_code == 201
    assert "idempotent-replayed" not in created.headers
    assert created.headers.get("content-type", "").startswith("application/json")
    assert created.headers.get("cache-control") == "private, no-cache"
    location = created.headers.get("location")
    etag = created.headers.get("etag")
    assert location and etag
    created_body = created.json()
    created_id = created_body["id"]
    assert created_body["name"] == name and created_body["kind"] == "client"
    assert created_body["status"] == "pending"
    assert location == "/api/v1/devices/" + created_id

    replayed = client.post(
        "/api/v1/devices",
        json={"kind": "client", "platform": "linux", "name": name},
        headers=headers(create_key),
    )
    assert replayed.status_code == 201
    assert replayed.headers.get("idempotent-replayed") == "true"
    assert replayed.headers.get("content-type", "").startswith("application/json")
    assert replayed.headers.get("cache-control") == "private, no-cache"
    assert replayed.headers.get("location") == location
    assert replayed.headers.get("etag") == etag
    assert replayed.content == created.content
    assert replayed.json()["id"] == created_id

    after_create = identities()
    assert after_create == {**before, created_id: (name, "pending", "client")}

    conflict = client.post(
        "/api/v1/devices",
        json={"name": altered, "kind": "client", "platform": "linux"},
        headers=headers(create_key),
    )
    assert conflict.status_code == 409
    assert "idempotent-replayed" not in conflict.headers
    assert conflict.headers.get("cache-control") == "no-store"
    assert conflict.headers.get("content-type", "").split(";")[0].strip() == "application/problem+json"
    conflict_body = conflict.json()
    assert conflict_body["code"] == "idempotency_conflict"
    assert conflict_body["status"] == 409
    assert conflict_body["retryable"] is False
    assert identities() == after_create
    print("PASS temporary device create replay and altered-request conflict headers", flush=True)

    action_url = "/api/v1/devices/" + created_id + "/actions"
    enrolled = client.post(action_url, json={"action": "enroll"}, headers=headers(enroll_key))
    assert enrolled.status_code == 200
    assert "idempotent-replayed" not in enrolled.headers
    assert enrolled.headers.get("content-type", "").startswith("application/json")
    assert enrolled.headers.get("cache-control") == "no-store"
    enrolled_body = enrolled.json()
    assert enrolled_body["ok"] is True
    assert "replay_secret_omitted" not in enrolled_body
    assert enrolled_body["device"]["id"] == created_id
    assert enrolled_body["device"]["status"] == "pending"
    bundle = enrolled_body["bundle"]
    locator = enrolled_body["locator"]
    assert isinstance(bundle, dict) and isinstance(locator, str)
    assert locator.startswith("ownmesh://join/v1?")
    assert bundle["purpose"] == "enroll" and bundle["device"]["id"] == created_id
    membership = bundle.get("membership_key")
    token = bundle.get("token")
    subscription = bundle.get("subscription_url")
    bootstrap_id = enrolled_body.get("bootstrap_id")
    assert isinstance(membership, str) and membership
    assert isinstance(token, str) and token
    assert isinstance(subscription, str) and subscription
    assert isinstance(bootstrap_id, str) and bootstrap_id
    assert identities() == after_create

    enrolled_replay = client.post(action_url, json={"action": "enroll"}, headers=headers(enroll_key))
    assert enrolled_replay.status_code == 200
    assert enrolled_replay.headers.get("idempotent-replayed") == "true"
    assert enrolled_replay.headers.get("content-type", "").startswith("application/json")
    assert enrolled_replay.headers.get("cache-control") == "no-store"
    receipt = enrolled_replay.json()
    assert receipt == {
        "ok": True,
        "device": enrolled_body["device"],
        "replay_secret_omitted": True,
    }
    assert set(receipt) == {"ok", "device", "replay_secret_omitted"}

    forbidden = {
        "bundle", "locator", "bootstrap_id", "token", "membership_key",
        "subscription_url", "csrf", "csrf_token", "cookie", "set-cookie",
        "authorization", "password", "secret", "private_key", "auth_key",
    }

    def keys(value):
        if isinstance(value, dict):
            for key, item in value.items():
                yield str(key).lower()
                yield from keys(item)
        elif isinstance(value, list):
            for item in value:
                yield from keys(item)

    assert forbidden.isdisjoint(keys(receipt))
    secret_values = [locator, membership, token, subscription, bootstrap_id]
    if isinstance(bundle.get("bootstrap_id"), str):
        secret_values.append(bundle["bootstrap_id"])
    assert all(value and value.encode() not in enrolled_replay.content for value in secret_values)
    current = client.get("/api/v1/devices/" + created_id)
    assert current.status_code == 200
    assert current.json()["id"] == created_id and current.json()["status"] == "pending"
    assert identities() == after_create
    print("PASS temporary device enroll once and replay receipt omitted secrets", flush=True)

    removed = client.delete("/api/v1/devices/" + created_id, headers=headers(delete_key))
    assert removed.status_code == 202
    assert "idempotent-replayed" not in removed.headers
    assert removed.headers.get("content-type", "").startswith("application/json")
    assert removed.headers.get("cache-control") == "no-store"
    removed_body = removed.json()
    assert removed_body["id"] == created_id and removed_body["status"] == "revoked"
    assert removed_body["cleanup_pending"] is True

    removed_replay = client.delete("/api/v1/devices/" + created_id, headers=headers(delete_key))
    assert removed_replay.status_code == 202
    assert removed_replay.headers.get("idempotent-replayed") == "true"
    assert removed_replay.headers.get("content-type", "").startswith("application/json")
    assert removed_replay.headers.get("cache-control") == "no-store"
    assert removed_replay.content == removed.content
    revoked = client.get("/api/v1/devices/" + created_id)
    assert revoked.status_code == 200
    assert revoked.json()["id"] == created_id and revoked.json()["status"] == "revoked"
    assert identities() == before
    print("PASS temporary device DELETE replay and cleanup state", flush=True)


def probe():
    isolated()
    os.umask(0o077)
    cfg = json.load(sys.stdin)
    ctx = ssl.create_default_context(cafile="/ca.crt")
    with httpx.Client(base_url=ADMIN_ORIGIN, verify=ctx, timeout=8, trust_env=False) as client:
        session = client.post("/api/v1/session", json={"password": cfg["admin"]})
        assert session.status_code == 200, f"admin login failed ({session.status_code})"
        assert session.json()["device"]["id"] == cfg["device"]
        csrf = session.json().get("csrf")
        assert isinstance(csrf, str) and csrf
        device_writes(client, csrf)
        with tempfile.TemporaryDirectory() as directory, tempfile.TemporaryFile() as diagnostics:
            creds = cfg["device"], cfg["credential"]
            process = start_hy2(Path(directory), cfg, creds, diagnostics)
            try:
                exercise(client, cfg, process)
            finally:
                process.terminate()
                process.wait(timeout=5)
                if sys.exc_info()[0]:
                    # Never print untrusted log context, addresses or credentials.
                    diagnostics.seek(0)
                    errors = diagnostics.read(16_384).lower()
                    categories = ("authentication", "timeout", "deadline exceeded", "certificate", "handshake",
                                  "refused", "denied", "rejected", "unreachable", "no route", "network is down",
                                  "not allowed", "acl", "eof", "connection reset", "invalid address", "resolve",
                                  "missing", "invalid config", "buffer size", "tcp error", "protocol error")
                    print("HY2 error categories:", [s for s in categories if s.encode() in errors], flush=True)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("verification needs assertions enabled")
    {"fixture": fixture, "verifier": verifier, "setup": setup, "deny": check_denies, "probe": probe}[sys.argv[1]](*sys.argv[2:])
