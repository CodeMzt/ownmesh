#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""HarmonyOS 6.1.1 (API 24) emulator acceptance for the 8.5b RFB first frame.

Builds the fixture-tagged native libraries and disposable fixture HAP, starts
the host rfbfixture, connects the emulator through `hdc rport tcp:5901
tcp:5901`, checks the device-displayed constant/CRC line, samples the
XComponent screenshot (center and corners), verifies the host-recorded wire
trace against the shared vectors, and stores raw logs, screenshots and traces
with SHA256SUMS under $OWNMESH_EVIDENCE_BASE (default:
$OWNMESH_CACHE_DIR/mobile-evidence/harmony).

Environment:
  DEVECO_STUDIO_HOME       DevEco Studio installation directory (required)
  OWNMESH_HARMONY_TOOLS    directory containing ohos-go and ndk (required)
  OWNMESH_OHOS_GO          pinned ohos-go checkout (default: $OWNMESH_HARMONY_TOOLS/ohos-go)
  OWNMESH_GO               Go 1.24.5 executable (default: `go` on PATH)
  OWNMESH_CACHE_DIR        cache root (default: $HOME/.cache/ownmesh)
  OM_SCRATCH               build scratch cache (default: $OWNMESH_CACHE_DIR/mobile-design-scratch)
  OWNMESH_EVIDENCE_BASE    evidence root (default: $OWNMESH_CACHE_DIR/mobile-evidence/harmony)
"""

import argparse
import datetime
import hashlib
import json
import os
import re
import select
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
import zlib
from pathlib import Path

APP = Path(__file__).resolve().parents[1]
REPO = APP.parents[1]
VECTORS = REPO / "packages/remote-go/internal/rfb/testdata/vectors"


def _env_path(name):
    value = os.environ.get(name, "").strip()
    return Path(value) if value else None


STUDIO = _env_path("DEVECO_STUDIO_HOME")
TOOLS = _env_path("OWNMESH_HARMONY_TOOLS")
OHOS_GO = _env_path("OWNMESH_OHOS_GO")
if OHOS_GO is None and TOOLS is not None:
    OHOS_GO = TOOLS / "ohos-go"
GO124 = _env_path("OWNMESH_GO")
CACHE = _env_path("OWNMESH_CACHE_DIR")
if CACHE is None:
    CACHE = Path.home() / ".cache" / "ownmesh"
SCRATCH = _env_path("OM_SCRATCH") or (CACHE / "mobile-design-scratch")
EVIDENCE_BASE = _env_path("OWNMESH_EVIDENCE_BASE") or (CACHE / "mobile-evidence/harmony")
HDC = STUDIO / "sdk/default/openharmony/toolchains/hdc.exe" if STUDIO is not None else None
MARKER = b"ownmesh-rfbfixture-transport-tcp-v1"
ABI = "x86_64"


def sha256_file(path):
    drive = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            drive.update(chunk)
    return drive.hexdigest()


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def validate_configuration():
    global GO124
    require(STUDIO is not None and STUDIO.is_dir(),
            "Set DEVECO_STUDIO_HOME to the DevEco Studio installation directory")
    require(TOOLS is not None and TOOLS.is_dir(),
            "Set OWNMESH_HARMONY_TOOLS to the directory containing ohos-go and ndk")
    require(OHOS_GO is not None and OHOS_GO.is_dir(),
            "Set OWNMESH_OHOS_GO or OWNMESH_HARMONY_TOOLS with an ohos-go checkout")
    if GO124 is None:
        located = shutil.which("go")
        require(located is not None,
                "Set OWNMESH_GO to Go 1.24.5 or put Go 1.24.5 on PATH")
        GO124 = Path(located)
    require(GO124.is_file(), f"Go executable not found: {GO124}")
    version = subprocess.run([str(GO124), "version"], stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, text=True, timeout=30).stdout
    require("go1.24.5" in version, f"Go 1.24.5 required, got: {version.strip()}")
    require(HDC is not None and HDC.is_file(), "hdc not found under DEVECO_STUDIO_HOME")


def child_env():
    env = dict(os.environ)
    home = CACHE / "home"
    tmp = CACHE / "tmp"
    for folder in (
        home, tmp, CACHE / "harmony/hvigor", CACHE / "harmony/ohpm",
        SCRATCH / "gocache", SCRATCH / "gomod", SCRATCH / "gopath",
        SCRATCH / "gotmp", SCRATCH / "harmony",
    ):
        folder.mkdir(parents=True, exist_ok=True)
    env["DEVECO_STUDIO_HOME"] = str(STUDIO)
    env["DEVECO_SDK_HOME"] = str(STUDIO / "sdk")
    env["JAVA_HOME"] = str(STUDIO / "jbr")
    env["HVIGOR_USER_HOME"] = str(CACHE / "harmony/hvigor")
    env["OHPM_HOME"] = str(CACHE / "harmony/ohpm")
    env["HOME"] = str(home)
    env["USERPROFILE"] = str(home)
    env["TEMP"] = str(tmp)
    env["TMP"] = str(tmp)
    env["JAVA_TOOL_OPTIONS"] = f"-Duser.home={home.as_posix()} -Djava.io.tmpdir={tmp.as_posix()}"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["OM_SCRATCH"] = str(SCRATCH)
    env["OWNMESH_CACHE_DIR"] = str(CACHE)
    env["OWNMESH_HARMONY_TOOLS"] = str(TOOLS)
    env["OWNMESH_OHOS_GO"] = str(OHOS_GO)
    env["OWNMESH_GO"] = str(GO124)
    env["OWNMESH_EVIDENCE_BASE"] = str(EVIDENCE_BASE)
    env["GOROOT"] = str(GO124.parent.parent)
    env["GOCACHE"] = str(SCRATCH / "gocache")
    env["GOMODCACHE"] = str(SCRATCH / "gomod")
    env["GOPATH"] = str(SCRATCH / "gopath")
    env["GOTMPDIR"] = str(SCRATCH / "gotmp")
    env["GOTOOLCHAIN"] = "local"
    env["GOENV"] = "off"
    env["GOTELEMETRY"] = "off"
    env["PATH"] = os.pathsep.join([
        str(STUDIO / "tools/node"), str(STUDIO / "tools/ohpm/bin"),
        str(STUDIO / "tools/hvigor/bin"), str(STUDIO / "sdk/default/openharmony/toolchains"),
        str(GO124.parent), env.get("PATH", ""),
    ])
    return env


class Log:
    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def __call__(self, message):
        line = f"[{datetime.datetime.now(datetime.timezone.utc).strftime('%H:%M:%S')}] {message}"
        print(line, flush=True)
        with self.path.open("a", encoding="utf-8") as stream:
            stream.write(line + "\n")


def run_capture(command, env, log_path, cwd=None, timeout=600):
    log_path = Path(log_path)
    with log_path.open("wb") as out:
        result = subprocess.run(
            [str(part) for part in command],
            cwd=str(cwd) if cwd else None,
            env=env,
            stdout=out,
            stderr=subprocess.STDOUT,
            timeout=timeout,
        )
    return result.returncode


class Hdc:
    def __init__(self, target, env):
        self.target = target
        self.env = env

    def run(self, *args, cwd=None, timeout=60):
        command = [str(HDC)]
        if self.target:
            command += ["-t", self.target]
        command += [str(arg) for arg in args]
        return subprocess.run(
            command,
            cwd=str(cwd) if cwd else None,
            env=self.env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=timeout,
        )

    def text(self, *args, cwd=None, timeout=60):
        return self.run(*args, cwd=cwd, timeout=timeout).stdout.decode("utf-8", errors="replace")

    def shell(self, *args, timeout=60):
        return self.text("shell", *args, timeout=timeout)


def pick_target(env, requested):
    result = subprocess.run(
        [str(HDC), "list", "targets"], env=env, stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT, timeout=30,
    )
    text = result.stdout.decode("utf-8", errors="replace")
    targets = [line.strip() for line in text.splitlines() if line.strip() and not line.startswith("[")]
    if requested:
        require(requested in targets, f"Requested target {requested} is not connected: {targets}")
        return requested, text
    for preferred in ("127.0.0.1:15490",):
        if preferred in targets:
            return preferred, text
    local = [item for item in targets if item.startswith("127.0.0.1:")]
    require(bool(local), f"No local HarmonyOS emulator target connected: {targets}")
    return local[0], text


def walk_layout(node, texts, ids):
    if isinstance(node, list):
        for item in node:
            walk_layout(item, texts, ids)
        return
    if not isinstance(node, dict):
        return
    attrs = node.get("attributes", {})
    text = str(attrs.get("text", "")).strip()
    if text:
        texts.append(text)
    ident = str(attrs.get("id", "")).strip()
    if ident:
        ids.setdefault(ident, []).append(str(attrs.get("bounds", "")))
    for child in node.get("children", []):
        walk_layout(child, texts, ids)


def parse_layout(raw):
    start = raw.find("{")
    end = raw.rfind("}")
    require(start >= 0 and end > start, "layout JSON missing")
    data = json.loads(raw[start:end + 1])
    texts = []
    ids = {}
    walk_layout(data, texts, ids)
    return texts, ids


def find_text_bounds(raw, label):
    start = raw.find("{")
    end = raw.rfind("}")
    require(start >= 0 and end > start, "layout JSON missing")
    data = json.loads(raw[start:end + 1])
    found = []

    def walk(node):
        if isinstance(node, list):
            for item in node:
                walk(item)
            return
        if not isinstance(node, dict):
            return
        attrs = node.get("attributes", {})
        if str(attrs.get("text", "")).strip() == label and str(attrs.get("visible", "")).lower() != "false":
            bounds = [int(value) for value in re.findall(r"-?\d+", str(attrs.get("bounds", "")))]
            if len(bounds) == 4 and bounds[2] > bounds[0] and bounds[3] > bounds[1]:
                found.append(((bounds[0] + bounds[2]) // 2, (bounds[1] + bounds[3]) // 2))
        for child in node.get("children", []):
            walk(child)

    walk(data)
    return found


def dump_layout_raw(hdc, bundle, remote_layout):
    hdc.shell("uitest", "dumpLayout", "-b", bundle, "-p", remote_layout, timeout=30)
    return hdc.shell("cat", remote_layout, timeout=30)


def click_layout_text(hdc, bundle, remote_layout, label):
    raw = dump_layout_raw(hdc, bundle, remote_layout)
    points = find_text_bounds(raw, label)
    require(bool(points), f"UI control {label} not found")
    x, y = points[0]
    result = hdc.shell("uitest", "uiInput", "click", str(x), str(y))
    require("No Error" in result or "success" in result.lower(),
            f"click {label} failed: {result}")


class MultiFixture:
    """Host fixture that accepts sequential connections, one backend per connection."""

    def __init__(self, fixture_exe, ev, log, env, encoding="raw"):
        self.fixture_exe = fixture_exe
        self.ev = ev
        self.log = log
        self.env = env
        self.encoding = encoding
        self.listener = None
        self.accept_thread = None
        self.stop_event = threading.Event()
        self.lock = threading.Lock()
        self.threads = []
        self.results = []
        self.counter = 0

    def start(self):
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(("127.0.0.1", 5901))
        self.listener.listen(8)
        self.accept_thread = threading.Thread(target=self._accept_loop, daemon=True)
        self.accept_thread.start()

    def _accept_loop(self):
        while not self.stop_event.is_set():
            try:
                readable, _, _ = select.select([self.listener], [], [], 0.2)
            except OSError:
                break
            if not readable:
                continue
            try:
                client, _addr = self.listener.accept()
            except OSError:
                break
            with self.lock:
                self.counter += 1
                index = self.counter
            thread = threading.Thread(target=self._handle, args=(client, index), daemon=True)
            self.threads.append(thread)
            thread.start()

    def _handle(self, client, index):
        trace = self.ev / f"wire-trace-lifecycle-{index}.json"
        log_path = self.ev / f"fixture-lifecycle-{index}.log"
        process = None
        ok = False
        detail = ""
        try:
            process = subprocess.Popen(
                [str(self.fixture_exe), "--listen", "127.0.0.1:0", "--size", "64x48",
                 "--encoding", self.encoding, "--trace", str(trace), "--verify"],
                env=self.env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
            )
            first = process.stdout.readline()
            match = re.search(r"listening on 127\.0\.0\.1:(\d+)", first)
            require(match is not None, f"fixture backend did not report port: {first!r}")
            backend = socket.create_connection(("127.0.0.1", int(match.group(1))), timeout=5)
            client.setblocking(False)
            backend.setblocking(False)
            peers = {client: backend, backend: client}
            active = {client, backend}
            while active:
                readable, _, _ = select.select(list(active), [], [], 0.5)
                if not readable:
                    if process.poll() is not None and all(sock in (client, backend) for sock in active):
                        # Backend exited after its client side closed.
                        for sock in list(active):
                            try:
                                probe = sock.recv(1)
                                if probe == b"":
                                    active.discard(sock)
                            except (BlockingIOError, InterruptedError):
                                pass
                            except OSError:
                                active.discard(sock)
                    continue
                for sock in readable:
                    if sock not in active:
                        continue
                    try:
                        data = sock.recv(65536)
                    except (BlockingIOError, InterruptedError):
                        continue
                    except OSError:
                        data = b""
                    if not data:
                        active.discard(sock)
                        other = peers[sock]
                        try:
                            other.shutdown(socket.SHUT_WR)
                        except OSError:
                            pass
                        if other in active and sock is backend:
                            active.discard(other)
                        continue
                    other = peers[sock]
                    if other not in active:
                        active.discard(sock)
                        continue
                    try:
                        other.sendall(data)
                    except OSError:
                        active.discard(other)
                        active.discard(sock)
            try:
                client.close()
            except OSError:
                pass
            try:
                backend.close()
            except OSError:
                pass
            try:
                rc = process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                rc = process.wait(timeout=5)
            rest = process.stdout.read()
            text = first + rest
            log_path.write_text(text, encoding="utf-8")
            ok = rc == 0 and "rfbfixture verify OK" in text and trace.exists()
            detail = f"rc={rc} verify_ok={'rfbfixture verify OK' in text}"
        except Exception as error:
            detail = f"exception {error}"
            try:
                client.close()
            except OSError:
                pass
            if process is not None and process.poll() is None:
                process.kill()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    pass
        with self.lock:
            self.results.append({
                "index": index,
                "trace": trace.name,
                "log": log_path.name,
                "ok": ok,
                "detail": detail,
            })

    def stop(self):
        self.stop_event.set()
        if self.listener is not None:
            try:
                self.listener.close()
            except OSError:
                pass
        if self.accept_thread is not None:
            self.accept_thread.join(timeout=5)
        for thread in list(self.threads):
            thread.join(timeout=15)
        with self.lock:
            return list(self.results)


def parse_bounds(text):
    values = [int(value) for value in re.findall(r"-?\d+", text)]
    require(len(values) == 4, f"invalid bounds {text}")
    return values[0], values[1], values[2], values[3]


def read_png(path):
    data = Path(path).read_bytes()
    require(data[:8] == b"\x89PNG\r\n\x1a\n", "screenshot is not PNG")
    pos = 8
    idat = bytearray()
    width = height = depth = ctype = interlace = 0
    while pos < len(data):
        length = struct.unpack(">I", data[pos:pos + 4])[0]
        kind = data[pos + 4:pos + 8]
        body = data[pos + 8:pos + 8 + length]
        pos += 12 + length
        if kind == b"IHDR":
            width, height, depth, ctype, _comp, _filt, interlace = struct.unpack(">IIBBBBB", body)
        elif kind == b"IDAT":
            idat += body
        elif kind == b"IEND":
            break
    require(depth == 8 and interlace == 0 and ctype in (2, 6),
            f"unsupported PNG layout depth={depth} ctype={ctype} interlace={interlace}")
    bpp = 3 if ctype == 2 else 4
    raw = zlib.decompress(bytes(idat))
    stride = width * bpp
    require(len(raw) == height * (stride + 1), "PNG payload size mismatch")
    out = bytearray(height * stride)
    prev = bytearray(stride)
    offset = 0
    for y in range(height):
        filt = raw[offset]
        offset += 1
        row = bytearray(raw[offset:offset + stride])
        offset += stride
        if filt == 1:
            for i in range(bpp, stride):
                row[i] = (row[i] + row[i - bpp]) & 255
        elif filt == 2:
            for i in range(stride):
                row[i] = (row[i] + prev[i]) & 255
        elif filt == 3:
            for i in range(stride):
                left = row[i - bpp] if i >= bpp else 0
                row[i] = (row[i] + ((left + prev[i]) >> 1)) & 255
        elif filt == 4:
            for i in range(stride):
                left = row[i - bpp] if i >= bpp else 0
                up = prev[i]
                upper_left = prev[i - bpp] if i >= bpp else 0
                pa = abs(up - upper_left)
                pb = abs(left - upper_left)
                pc = abs(left + up - 2 * upper_left)
                pred = left if (pa <= pb and pa <= pc) else (up if pb <= pc else upper_left)
                row[i] = (row[i] + pred) & 255
        elif filt != 0:
            raise RuntimeError(f"unsupported PNG filter {filt}")
        out[y * stride:(y + 1) * stride] = row
        prev = row
    return width, height, bpp, out


def png_pixel(image, x, y):
    width, height, bpp, data = image
    require(0 <= x < width and 0 <= y < height, f"pixel out of bounds ({x},{y})")
    offset = (y * width + x) * bpp
    return data[offset], data[offset + 1], data[offset + 2]


def pattern_rgb(x, y, width=64, height=48):
    if x == 0 and y == 0:
        return (255, 0, 0)
    if x == width - 1 and y == 0:
        return (0, 255, 128)
    if x == 0 and y == height - 1:
        return (64, 128, 255)
    if x == width - 1 and y == height - 1:
        return (200, 100, 50)
    if y == 1:
        return ((x * 4) & 255, (x * 2) & 255, (255 - x * 3) & 255)
    if x == 1:
        return ((y * 5) & 255, (y * 3) & 255, (255 - y * 5) & 255)
    return (16, 32, 48)


def check_trace(trace_path, vectors, log_path):
    trace = json.loads(Path(trace_path).read_text(encoding="utf-8"))
    pf_vector = (vectors / "set_pixel_format.hex").read_text(encoding="utf-8").strip().lower()
    enc_vector = (vectors / "set_encodings.hex").read_text(encoding="utf-8").strip().lower()
    expected = json.loads((vectors / "expected.json").read_text(encoding="utf-8"))
    problems = []
    pfs = trace.get("set_pixel_format_hex", [])
    encs = trace.get("set_encodings_hex", [])
    if not pfs or any(item.lower() != pf_vector for item in pfs):
        problems.append(f"set_pixel_format_hex mismatch: {pfs}")
    if not encs or any(item.lower() != enc_vector for item in encs):
        problems.append(f"set_encodings_hex mismatch: {encs}")
    clip = trace.get("clipboard_message_type_counts", {})
    cont = trace.get("continuous_updates_message_type_counts", {})
    if clip.get("6") != 0:
        problems.append(f"type 6 count not zero: {clip}")
    if cont.get("150") != 0:
        problems.append(f"type 150 count not zero: {cont}")
    fbur = trace.get("fbur_ms", [])
    if not fbur:
        problems.append("fbur_ms is empty")
    else:
        if any(value <= 0 for value in fbur):
            problems.append(f"fbur_ms has non-positive entry: {fbur}")
        if any(fbur[i] < fbur[i - 1] for i in range(1, len(fbur))):
            problems.append(f"fbur_ms is not non-decreasing: {fbur}")
    for message_type in expected["forbidden_messages"]:
        if message_type == 6 and clip.get("6") != 0:
            problems.append("forbidden message 6 present")
        if message_type == 150 and cont.get("150") != 0:
            problems.append("forbidden message 150 present")
    Path(log_path).write_text(
        "TRACE_CHECK_OK\n" if not problems else "TRACE_CHECK_FAILED\n" + "\n".join(problems) + "\n",
        encoding="utf-8",
    )
    if problems:
        raise RuntimeError("wire trace check failed: " + "; ".join(problems))
    return trace, pf_vector, enc_vector


def ensure_rport(hdc, log):
    listing = hdc.text("fport", "ls")
    if "tcp:5901 tcp:5901" in listing and "[Reverse]" in listing:
        log("reusing existing hdc rport tcp:5901 tcp:5901 reverse rule")
        return listing
    result = hdc.text("rport", "tcp:5901", "tcp:5901")
    listing = hdc.text("fport", "ls")
    require("tcp:5901 tcp:5901" in listing and "[Reverse]" in listing,
            f"hdc rport unavailable: {result.strip()} / {listing.strip()}")
    log("installed hdc rport tcp:5901 tcp:5901")
    return listing


def wait_fixture_ready(process, log_path, log, timeout=6.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        text = Path(log_path).read_text(encoding="utf-8", errors="replace") if Path(log_path).exists() else ""
        if "listening on" in text:
            return
        if process.poll() is not None:
            raise RuntimeError(f"fixture exited before listening: rc={process.returncode} {text}")
        time.sleep(0.1)
    raise RuntimeError("fixture did not start listening")


def run_encoding(ev, env, hdc, log, hap, encoding, expected, vectors):
    fixture_exe = SCRATCH / "harmony/rfbfixture.exe"
    require(fixture_exe.is_file(), "rfbfixture.exe not built")
    ensure_rport(hdc, log)
    trace = ev / f"wire-trace-{encoding}.json"
    fixture_log = ev / f"fixture-{encoding}.log"
    process = None
    try:
        with fixture_log.open("wb") as out:
            process = subprocess.Popen(
                [str(fixture_exe), "--listen", "127.0.0.1:5901", "--size", "64x48",
                 "--encoding", encoding, "--trace", str(trace), "--verify"],
                env=env, stdout=out, stderr=subprocess.STDOUT,
            )
        wait_fixture_ready(process, fixture_log, log)
        log(f"fixture started for {encoding} pid={process.pid}")
        hdc.shell("aa", "force-stop", "test.ownmesh.app")
        time.sleep(0.4)
        deadline = time.monotonic() + 30
        start_text = ""
        while time.monotonic() < deadline:
            start_text = hdc.text("shell", "aa", "start", "-a", "EntryAbility", "-b", "test.ownmesh.app")
            if "success" in start_text:
                break
            if "10106102" not in start_text:
                break
            time.sleep(3)
        require("success" in start_text, f"EntryAbility launch failed: {start_text}")
        (ev / f"launch-{encoding}.log").write_text(start_text, encoding="utf-8")
        log(f"launched test.ownmesh.app for {encoding}")
        remote_layout = f"/data/local/tmp/rfb-layout-{encoding}.json"
        result_line = ""
        status_line = ""
        layout_raw = ""
        deadline = time.monotonic() + 40
        while time.monotonic() < deadline:
            dump = hdc.shell("uitest", "dumpLayout", "-b", "test.ownmesh.app", "-p", remote_layout, timeout=30)
            layout_raw = hdc.shell("cat", remote_layout, timeout=30)
            if not layout_raw.strip():
                time.sleep(0.4)
                continue
            try:
                texts, ids = parse_layout(layout_raw)
            except Exception:
                time.sleep(0.4)
                continue
            for text in texts:
                if text.startswith("frame OK "):
                    result_line = text
                if text.startswith("status: "):
                    status_line = text
            if result_line:
                break
            if any(marker in text for text in (status_line, result_line) for marker in (
                "open_failed", "assert_failed", "bridge_not_linked", "invalid_open_payload",
                "missing_protocol_hex", "exception ", "engine_error", "protocol_hex_error",
            )):
                break
            time.sleep(0.5)
        require(bool(result_line), f"fixture page did not report frame OK ({encoding}); last={status_line}")
        (ev / f"device-result-{encoding}.log").write_text(
            result_line + "\n" + status_line + "\n", encoding="utf-8"
        )
        layout_file = ev / f"layout-{encoding}.json"
        recv = hdc.run("file", "recv", remote_layout, layout_file.name, cwd=ev)
        if not layout_file.exists():
            layout_file.write_text(layout_raw, encoding="utf-8")
        match = re.match(
            r"^frame OK seq=(\d+) size=(\d+)x(\d+) crc=([0-9a-f]{8}) offer=\[([^\]]+)\] pf=([0-9a-f]{40})$",
            result_line,
        )
        require(match is not None, f"unexpected device result line: {result_line}")
        seq, width, height, crc, offer_text, pf_hex = match.groups()
        offer = [int(item) for item in offer_text.split(",")]
        pf_vector = (vectors / "set_pixel_format.hex").read_text(encoding="utf-8").strip().lower()
        enc_vector = (vectors / "set_encodings.hex").read_text(encoding="utf-8").strip().lower()
        require(int(width) == expected["width"] and int(height) == expected["height"],
                f"size mismatch: {width}x{height}")
        require(crc == expected["frame_crc32"], f"crc mismatch: {crc} != {expected['frame_crc32']}")
        require(offer == expected["encodings"], f"offer mismatch: {offer}")
        require(pf_hex == pf_vector, f"pf hex mismatch: {pf_hex} != {pf_vector}")
        require(int(seq) > 0, "sequence must be positive")
        log(f"{encoding} device display line (locally asserted offer/pf constants + presenter CRC): {result_line}")

        remote_png = f"/data/local/tmp/rfb-{encoding}.png"
        shot_frame = ev / f"screenshot-{encoding}.png"
        shot_log = hdc.text("shell", "snapshot_display", "-t", "png", "-f", remote_png, timeout=60)
        (ev / f"screenshot-{encoding}.log").write_text(shot_log, encoding="utf-8")
        require("success: snapshot" in shot_log, f"snapshot_display failed: {shot_log}")
        hdc.run("file", "recv", remote_png, shot_frame.name, cwd=ev)
        require(shot_frame.exists() and shot_frame.stat().st_size > 0, "screenshot transfer failed")
        texts, ids = parse_layout(layout_file.read_text(encoding="utf-8", errors="replace"))
        require("rfbSurfaceBox" in ids, f"XComponent bounds id missing; ids={sorted(ids)}")
        left, top, right, bottom = parse_bounds(ids["rfbSurfaceBox"][0])
        require(right > left and bottom > top, "invalid XComponent bounds")
        image = read_png(shot_frame)
        samples = [
            ("center", 32, 24, 0),
            ("top_left", 0, 0, 0),
            ("top_right", 63, 0, 0),
            ("bottom_left", 0, 47, 0),
            ("bottom_right", 63, 47, 0),
            ("gradient_row", 20, 1, 2),
            ("gradient_col", 1, 20, 2),
        ]
        records = []
        for name, fx, fy, tolerance in samples:
            sx = int(left + (fx + 0.5) / expected["width"] * (right - left))
            sy = int(top + (fy + 0.5) / expected["height"] * (bottom - top))
            got = png_pixel(image, sx, sy)
            want = pattern_rgb(fx, fy, expected["width"], expected["height"])
            ok = all(abs(got[i] - want[i]) <= tolerance for i in range(3))
            records.append({
                "name": name, "frame_x": fx, "frame_y": fy, "screen_x": sx, "screen_y": sy,
                "got": list(got), "expected": list(want), "tolerance": tolerance, "ok": ok,
            })
            require(ok, f"screenshot pixel mismatch at {name}: got={got} want={want} tolerance={tolerance}")
        report = {
            "encoding": encoding,
            "screenshot": shot_frame.name,
            "screenshot_sha256": sha256_file(shot_frame),
            "image": {"width": image[0], "height": image[1], "bpp": image[2]},
            "xcomponent_bounds": [left, top, right, bottom],
            "expected_frame": {"width": expected["width"], "height": expected["height"],
                               "crc32": expected["frame_crc32"], "rgb": expected["rgb"]},
            "samples": records,
        }
        (ev / f"screenshot-samples-{encoding}.json").write_text(
            json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        log(f"{encoding} screenshot sampled at XComponent {left},{top}-{right},{bottom} center/corners exact")

        hdc.shell("aa", "force-stop", "test.ownmesh.app")
        try:
            fixture_rc = process.wait(timeout=12)
        except subprocess.TimeoutExpired:
            process.kill()
            fixture_rc = process.wait(timeout=5)
            raise RuntimeError(f"fixture did not exit after client close ({encoding})")
        require(fixture_rc == 0, f"fixture exited {fixture_rc} ({encoding})")
        fixture_text = fixture_log.read_text(encoding="utf-8", errors="replace")
        require("rfbfixture verify OK" in fixture_text, f"fixture verify failed: {fixture_text}")
        require(trace.exists(), "wire trace missing")
        check_trace(trace, vectors, ev / f"trace-check-{encoding}.log")
        log(f"{encoding} wire trace verified against shared vectors (host trace is the authoritative wire-byte assertion)")
        log(f"PASS HarmonyOS API 24 RFB {encoding.capitalize()} / XComponent first frame #102030")
        return f"PASS HarmonyOS API 24 RFB {encoding.capitalize()} / XComponent first frame #102030"
    finally:
        if process is not None and process.poll() is None:
            process.kill()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                pass
        hdc.shell("aa", "force-stop", "test.ownmesh.app")


def run_lifecycle(ev, env, hdc, log, expected, vectors):
    fixture_exe = SCRATCH / "harmony/rfbfixture.exe"
    require(fixture_exe.is_file(), "rfbfixture.exe not built")
    ensure_rport(hdc, log)
    server = MultiFixture(fixture_exe, ev, log, env, "raw")
    remote_layout = "/data/local/tmp/rfb-lifecycle-layout.json"
    lines = []
    stopped = False
    try:
        server.start()
        log("lifecycle multi-connection host fixture listening on 127.0.0.1:5901")
        hdc.shell("aa", "force-stop", "test.ownmesh.app")
        time.sleep(0.4)
        deadline = time.monotonic() + 30
        start_text = ""
        while time.monotonic() < deadline:
            start_text = hdc.text("shell", "aa", "start", "-a", "EntryAbility", "-b", "test.ownmesh.app")
            if "success" in start_text:
                break
            if "10106102" not in start_text:
                break
            time.sleep(3)
        require("success" in start_text, f"EntryAbility launch failed (lifecycle): {start_text}")
        (ev / "launch-lifecycle.log").write_text(start_text, encoding="utf-8")
        deadline = time.monotonic() + 40
        ready = False
        while time.monotonic() < deadline:
            raw = dump_layout_raw(hdc, "test.ownmesh.app", remote_layout)
            try:
                texts, _ids = parse_layout(raw)
            except Exception:
                texts = []
            if any(text.startswith("frame OK ") for text in texts):
                ready = True
                break
            time.sleep(0.4)
        require(ready, "lifecycle page did not reach first frame")
        for cycle in range(1, 5):
            click_layout_text(hdc, "test.ownmesh.app", remote_layout, "CloseReopen")
            deadline = time.monotonic() + 25
            line = ""
            while time.monotonic() < deadline:
                raw = dump_layout_raw(hdc, "test.ownmesh.app", remote_layout)
                try:
                    texts, _ids = parse_layout(raw)
                except Exception:
                    texts = []
                for text in texts:
                    if text.startswith("close reopen OK ") or text.startswith("close reopen FAILED"):
                        line = text
                if line:
                    break
                time.sleep(0.3)
            require(line.startswith("close reopen OK "),
                    f"close/reopen cycle {cycle} failed: {line or 'timeout'}")
            match = re.match(
                r"^close reopen OK seq=(\d+) size=(\d+)x(\d+) crc=([0-9a-f]{8}) center=([0-9a-f]{8})$",
                line,
            )
            require(match is not None, f"unexpected close/reopen line: {line}")
            seq, width, height, crc, center = match.groups()
            require(int(width) == expected["width"] and int(height) == expected["height"],
                    f"close/reopen size mismatch: {line}")
            require(int(seq) > 0 and crc == expected["frame_crc32"] and center == "102030ff",
                    f"close/reopen frame mismatch: {line}")
            lines.append(f"cycle={cycle} {line}")
            log(f"lifecycle close/reopen cycle {cycle}: {line}")
        click_layout_text(hdc, "test.ownmesh.app", remote_layout, "RebuildSurface")
        deadline = time.monotonic() + 25
        rebuild_line = ""
        while time.monotonic() < deadline:
            raw = dump_layout_raw(hdc, "test.ownmesh.app", remote_layout)
            try:
                texts, _ids = parse_layout(raw)
            except Exception:
                texts = []
            for text in texts:
                if text.startswith("surface rebuild OK ") or text.startswith("surface rebuild FAILED"):
                    rebuild_line = text
            if rebuild_line:
                break
            time.sleep(0.3)
        require(rebuild_line.startswith("surface rebuild OK "),
                f"XComponent rebuild failed: {rebuild_line or 'timeout'}")
        match = re.match(
            r"^surface rebuild OK seq=(\d+) size=(\d+)x(\d+) crc=([0-9a-f]{8}) center=([0-9a-f]{8})$",
            rebuild_line,
        )
        require(match is not None, f"unexpected rebuild line: {rebuild_line}")
        seq, width, height, crc, center = match.groups()
        require(int(width) == expected["width"] and int(height) == expected["height"],
                f"rebuild size mismatch: {rebuild_line}")
        require(int(seq) > 0 and crc == expected["frame_crc32"] and center == "102030ff",
                f"rebuild frame mismatch: {rebuild_line}")
        lines.append(f"rebuild {rebuild_line}")
        log(f"XComponent destroy/rebuild: {rebuild_line}")
        time.sleep(0.4)
        layout_file = ev / "layout-lifecycle-rebuild.json"
        hdc.run("file", "recv", remote_layout, layout_file.name, cwd=ev)
        raw = layout_file.read_text(encoding="utf-8", errors="replace") if layout_file.exists() else \
            dump_layout_raw(hdc, "test.ownmesh.app", remote_layout)
        if not layout_file.exists():
            layout_file.write_text(raw, encoding="utf-8")
        _texts, ids = parse_layout(raw)
        require("rfbSurfaceBox" in ids, "lifecycle XComponent bounds missing")
        left, top, right, bottom = parse_bounds(ids["rfbSurfaceBox"][0])
        remote_png = "/data/local/tmp/rfb-lifecycle.png"
        shot_frame = ev / "screenshot-lifecycle-rebuild.png"
        shot_log = hdc.text("shell", "snapshot_display", "-t", "png", "-f", remote_png, timeout=60)
        (ev / "screenshot-lifecycle-rebuild.log").write_text(shot_log, encoding="utf-8")
        require("success: snapshot" in shot_log, f"lifecycle snapshot failed: {shot_log}")
        hdc.run("file", "recv", remote_png, shot_frame.name, cwd=ev)
        require(shot_frame.exists() and shot_frame.stat().st_size > 0, "lifecycle screenshot missing")
        image = read_png(shot_frame)
        samples = []
        for name, fx, fy in (("center", 32, 24), ("top_left", 0, 0), ("top_right", 63, 0),
                             ("bottom_left", 0, 47), ("bottom_right", 63, 47)):
            sx = int(left + (fx + 0.5) / expected["width"] * (right - left))
            sy = int(top + (fy + 0.5) / expected["height"] * (bottom - top))
            got = png_pixel(image, sx, sy)
            want = pattern_rgb(fx, fy, expected["width"], expected["height"])
            ok = got == want
            samples.append({"name": name, "screen_x": sx, "screen_y": sy,
                            "got": list(got), "expected": list(want), "ok": ok})
            require(ok, f"lifecycle screenshot mismatch at {name}: got={got} want={want}")
        (ev / "screenshot-samples-lifecycle-rebuild.json").write_text(
            json.dumps({
                "screenshot": shot_frame.name,
                "screenshot_sha256": sha256_file(shot_frame),
                "xcomponent_bounds": [left, top, right, bottom],
                "samples": samples,
            }, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        hdc.shell("aa", "force-stop", "test.ownmesh.app")
        time.sleep(0.6)
        results = server.stop()
        stopped = True
        require(len(results) == 5, f"expected 5 lifecycle fixture connections, got {len(results)}")
        for item in sorted(results, key=lambda row: row["index"]):
            require(item["ok"], f"lifecycle fixture backend failed: {item}")
            check_trace(ev / item["trace"], vectors,
                        ev / f"trace-check-lifecycle-{item['index']}.log")
        (ev / "lifecycle-result.log").write_text("\n".join(lines) + "\n", encoding="utf-8")
        (ev / "lifecycle-backends.log").write_text(
            "\n".join(f"backend {item['index']} ok={item['ok']} {item['detail']} trace={item['trace']}"
                      for item in sorted(results, key=lambda row: row["index"])) + "\n",
            encoding="utf-8",
        )
        log("lifecycle close/reopen x4 and XComponent destroy/rebuild evidence recorded")
        return "PASS HarmonyOS API 24 RFB lifecycle close/reopen x4 + XComponent rebuild"
    finally:
        hdc.shell("aa", "force-stop", "test.ownmesh.app")
        if not stopped:
            server.stop()


def build_artifacts(ev, env, log, hap_out):
    libs_prod = SCRATCH / "harmony/libs"
    libs_fixture = SCRATCH / "harmony/libs-fixture"
    native_script = APP / "tools/build-native.ps1"
    rc = run_capture(
        ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", native_script,
         "-Abi", "x86_64", "-Out", libs_prod],
        env, ev / "native-build-prod.log", cwd=REPO, timeout=600,
    )
    require(rc == 0, "production native build failed")
    rc = run_capture(
        ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", native_script,
         "-Abi", "x86_64", "-Tags", "rfbfixture", "-Out", libs_fixture],
        env, ev / "native-build-fixture.log", cwd=REPO, timeout=600,
    )
    require(rc == 0, "fixture native build failed")
    marker_lines = []
    prod_clean = True
    for library in sorted((libs_prod / ABI).glob("*.so")):
        data = library.read_bytes()
        tags = data.count(b"rfbfixture")
        markers = data.count(MARKER)
        marker_lines.append(f"prod {library.name} rfbfixture={tags} marker={markers}")
        if tags != 0 or markers != 0:
            prod_clean = False
    fixture_core = (libs_fixture / ABI / "libmeshremote.so").read_bytes()
    marker_lines.append(
        f"fixture libmeshremote.so rfbfixture={fixture_core.count(b'rfbfixture')} "
        f"marker={fixture_core.count(MARKER)}"
    )
    (ev / "prod-marker-check.log").write_text("\n".join(marker_lines) + "\n", encoding="utf-8")
    require(prod_clean, "fixture marker leaked into production libraries")
    require(MARKER in fixture_core and b"rfbfixture" in fixture_core,
            "fixture marker missing from fixture library")
    lib_hashes = []
    for folder in (libs_prod, libs_fixture):
        for library in sorted((folder / ABI).glob("*.so")):
            lib_hashes.append(f"{sha256_file(library)}  {folder.name}/{ABI}/{library.name}")
    (ev / "libs.sha256").write_text("\n".join(lib_hashes) + "\n", encoding="utf-8")
    log("production libmeshremote/libownmeshremote scan shows no fixture marker")

    rc = run_capture(
        [GO124, "build", "-tags", "rfbfixture", "-o", SCRATCH / "harmony/rfbfixture.exe", "./cmd/rfbfixture"],
        env, ev / "fixture-build.log", cwd=REPO / "packages/remote-go", timeout=300,
    )
    require(rc == 0, "host rfbfixture build failed")
    rc = run_capture(
        [sys.executable, "-B", APP / "tools/build-rfb-fixture-hap.py",
         "--ohos-go", OHOS_GO, "--libs", libs_fixture, "--out", hap_out],
        env, ev / "hap-build.log", cwd=APP, timeout=900,
    )
    require(rc == 0 and Path(hap_out).is_file(), "fixture HAP build failed")
    (ev / "hap.sha256").write_text(f"{sha256_file(hap_out)}  {Path(hap_out).name}\n", encoding="utf-8")
    log(f"fixture HAP built: {Path(hap_out).name} sha256={sha256_file(hap_out)}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", default="", help="HDC target, default auto-detect 127.0.0.1:15490")
    parser.add_argument("--encoding", choices=("raw", "tight", "both"), default="both")
    parser.add_argument("--evidence-dir", type=Path, default=None)
    parser.add_argument("--hap", type=Path, default=None, help="Reuse an already built fixture HAP")
    parser.add_argument("--skip-build", action="store_true", help="Reuse --hap and cached host rfbfixture")
    args = parser.parse_args()
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    ev = (args.evidence_dir or (EVIDENCE_BASE / stamp)).resolve()
    ev.mkdir(parents=True, exist_ok=True)
    log = Log(ev / "driver.log")
    env = None
    hdc = None
    failure = None
    pass_lines = []
    lifecycle_lines = []
    installed = False
    hap_path = None
    try:
        validate_configuration()
        env = child_env()
        version_text = subprocess.run([str(HDC), "version"], env=env, stdout=subprocess.PIPE,
                                      stderr=subprocess.STDOUT, timeout=30).stdout.decode("utf-8", errors="replace")
        (ev / "hdc-version.log").write_text(version_text, encoding="utf-8")
        target, targets_text = pick_target(env, args.target)
        (ev / "targets.log").write_text(targets_text, encoding="utf-8")
        hdc = Hdc(target, env)
        model = hdc.shell("param", "get", "const.product.model").strip()
        api = hdc.shell("param", "get", "const.ohos.apiversion").strip()
        boot = hdc.shell("param", "get", "bootevent.boot.completed").strip()
        fullname = hdc.shell("param", "get", "const.ohos.fullname").strip()
        props = f"target={target}\nmodel={model}\napi={api}\nboot={boot}\nfullname={fullname}\n"
        (ev / "device-props.log").write_text(props, encoding="utf-8")
        require(model == "emulator", f"expected local emulator, got model={model}")
        require(api == "24", f"expected HarmonyOS 6.1.1 API 24 image, got API {api}")
        require(boot in ("true", "1"), f"emulator not fully booted: {boot}")
        log(f"guest verified target={target} model={model} api={api} image={fullname} boot={boot}")
        emulator_dir = TOOLS / "Emulator/OwnMeshTablet"
        if emulator_dir.is_dir():
            details = []
            for name in ("config.ini", "hardware-qemu.ini"):
                path = emulator_dir / name
                if path.is_file():
                    details.append(f"--- {name} ---\n" + path.read_text(encoding="utf-8", errors="replace"))
            (ev / "emulator-config.log").write_text("\n".join(details), encoding="utf-8")
        git_head = subprocess.run(["git", "-C", str(REPO), "rev-parse", "HEAD"], stdout=subprocess.PIPE,
                                  text=True, timeout=30).stdout.strip()
        env_text = (
            f"stamp_utc={stamp}\nrepo={REPO}\ngit_head={git_head}\ntarget={target}\n"
            f"python={sys.version.splitlines()[0]}\nhdc={version_text.strip()}\n"
            f"scratch={SCRATCH}\nevidence={ev}\n"
        )
        (ev / "env.log").write_text(env_text, encoding="utf-8")
        expected = json.loads((VECTORS / "expected.json").read_text(encoding="utf-8"))
        if args.skip_build:
            require(args.hap is not None and args.hap.is_file(), "--skip-build requires --hap")
            hap_path = args.hap.resolve()
            (ev / "hap.sha256").write_text(f"{sha256_file(hap_path)}  {hap_path.name}\n", encoding="utf-8")
        else:
            hap_path = ev / "OwnMesh-rfb-fixture-unsigned.hap"
            build_artifacts(ev, env, log, hap_path)
        require(hap_path.is_file(), "fixture HAP missing")
        # Install with a relative filename from the HAP directory (hdc mangles drive-colon paths).
        install_log = ev / "install.log"
        install_result = hdc.run("install", "-r", hap_path.name, cwd=hap_path.parent)
        install_log.write_bytes(install_result.stdout)
        require(b"success" in install_result.stdout.lower(), f"HAP install failed: {install_result.stdout!r}")
        installed = True
        log(f"installed {hap_path.name} on {target}")
        encodings = ["raw", "tight"] if args.encoding == "both" else [args.encoding]
        for encoding in encodings:
            pass_line = run_encoding(ev, env, hdc, log, hap_path, encoding, expected, VECTORS)
            pass_lines.append(pass_line)
        lifecycle_lines.append(run_lifecycle(ev, env, hdc, log, expected, VECTORS))
    except Exception as error:
        failure = str(error)
        log(f"FAILED: {failure}")
    finally:
        cleanup_lines = []
        if hdc is not None:
            try:
                stop = hdc.shell("aa", "force-stop", "test.ownmesh.app")
                cleanup_lines.append("force-stop: " + stop.strip())
            except Exception as error:
                cleanup_lines.append(f"force-stop failed: {error}")
            if installed:
                try:
                    uninstall = hdc.text("uninstall", "test.ownmesh.app")
                    cleanup_lines.append("uninstall: " + uninstall.strip())
                    (ev / "uninstall.log").write_text(uninstall, encoding="utf-8")
                    if "success" not in uninstall.lower():
                        cleanup_lines.append("uninstall did not report success")
                except Exception as error:
                    cleanup_lines.append(f"uninstall failed: {error}")
            try:
                for name in ("rfb-layout.json", "rfb-layout-raw.json", "rfb-layout-tight.json",
                             "rfb-raw.png", "rfb-tight.png"):
                    hdc.shell("rm", "-f", f"/data/local/tmp/{name}")
            except Exception:
                pass
        (ev / "cleanup.log").write_text("\n".join(cleanup_lines) + "\n", encoding="utf-8")
        files = sorted(path for path in ev.iterdir() if path.is_file() and path.name != "SHA256SUMS")
        sums = "".join(f"{sha256_file(path)}  {path.name}\n" for path in files)
        (ev / "SHA256SUMS").write_text(sums, encoding="utf-8")
        sums_hash = sha256_file(ev / "SHA256SUMS")
    if failure is not None:
        print(f"EVIDENCE_DIR={ev}")
        print(f"SHA256SUMS_SHA256={sums_hash}")
        print(f"FAIL HarmonyOS RFB emulator acceptance: {failure}", file=sys.stderr)
        return 1
    print(f"EVIDENCE_DIR={ev}")
    print(f"SHA256SUMS_SHA256={sums_hash}")
    for line in lifecycle_lines:
        print(line, flush=True)
    for line in pass_lines:
        print(line, flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
