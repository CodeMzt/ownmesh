#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""HarmonyOS 6.1.1 (API 24) emulator acceptance for the 8.5b RFB first frame.

Builds the fixture-tagged native libraries and disposable fixture HAP, starts
the host rfbfixture, connects the emulator through `hdc rport tcp:5901
tcp:5901`, asserts the device-reported SetPixelFormat/SetEncodings/CRC line
against the shared vectors, samples the XComponent screenshot (center and
corners), verifies the host wire trace, and stores all raw logs, screenshots
and traces with SHA256SUMS under D:/Project/.cache/mobile-evidence/harmony/.
"""

import argparse
import datetime
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import time
import zlib
from pathlib import Path

APP = Path(__file__).resolve().parents[1]
REPO = APP.parents[1]
VECTORS = REPO / "packages/remote-go/internal/rfb/testdata/vectors"
STUDIO = Path("D:/Program Files/Huawei/DevEco Studio")
HDC = STUDIO / "sdk/default/openharmony/toolchains/hdc.exe"
TOOLS = Path("D:/MeshTools/harmony")
OHOS_GO = TOOLS / "ohos-go"
GO124 = Path("D:/MeshTools/go-1.24.5/bin/go.exe")
CACHE = Path("D:/Project/.cache")
SCRATCH = Path(os.environ.get("OM_SCRATCH", str(CACHE / "mobile-design-scratch")))
EVIDENCE_BASE = CACHE / "mobile-evidence/harmony"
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
        log(f"{encoding} device result: {result_line}")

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
        log(f"{encoding} wire trace verified against shared vectors")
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
    env = child_env()
    hdc = None
    failure = None
    pass_lines = []
    installed = False
    hap_path = None
    try:
        version_text = subprocess.run([str(HDC), "version"], env=env, stdout=subprocess.PIPE,
                                      stderr=subprocess.STDOUT, timeout=30).stdout.decode("utf-8", errors="replace")
        (ev / "hdc-version.log").write_text(version_text, encoding="utf-8")
        target, targets_text = pick_target(env, args.target)
        (ev / "targets.log").write_text(targets_text, encoding="utf-8")
        hdc = Hdc(target, env)
        require(HDC.is_file(), f"hdc not found at {HDC}")
        require(STUDIO.is_dir(), "DevEco Studio not found")
        require(GO124.is_file(), "Go 1.24.5 not found")
        require(OHOS_GO.is_dir(), "Pinned OpenHarmony Go checkout not found")
        require(HDC.is_file(), "hdc missing")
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
    for line in pass_lines:
        print(line, flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
