#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Build the JNI engine, or inspect native libraries inside an APK or AAR."""

import argparse
import hashlib
import json
import os
import platform
import struct
import subprocess
import tempfile
import zipfile
from pathlib import Path, PurePosixPath

ANDROID = Path(__file__).resolve().parents[1]
REMOTE = ANDROID.parents[1] / "packages/remote-go"
OUT = ANDROID / "build/native"
FIXTURE_OUT = ANDROID / "build/native-fixture"
LOCK_PATH = Path(__file__).with_name("native.lock.json")
LOCK = json.loads(LOCK_PATH.read_text("utf-8"))
ABIS = {"arm64-v8a": ("arm64", "aarch64", 183), "x86_64": ("amd64", "x86_64", 62)}
JNI = ("nativeVerifyEd25519", "nativeVersion", "nativeOpen", "nativeCall", "nativeCallPfd",
       "nativeSetCallback", "nativeClose", "nativePollFrame", "nativeCopyFrame")
PAGE = 16384
FIXTURE_MARKERS = (b"rfbfixture", b"ownmesh-rfbfixture-transport-tcp-v1")
# The loopback fixture is the only Android build without the Keystore SSH binding.
SSH_BINDING = "Java_dev_ownmesh_remote_NativeEngine_nativeBindSshKey"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def ndk_tools():
    root = Path(os.environ["ANDROID_NDK_HOME"])
    props = dict(line.split("=", 1) for line in (root / "source.properties").read_text().splitlines() if "=" in line)
    version = next((v.strip() for k, v in props.items() if k.strip() == "Pkg.Revision"), "")
    require(version == LOCK["ndk"], "Unexpected NDK version")
    host = platform.system().lower() + "-x86_64"
    return root / "toolchains/llvm/prebuilt" / host / "bin"


def verify_elf(data, abi):
    require(data[:6] == b"\x7fELF\x02\x01", "Expected a little-endian ELF64 library")
    require(struct.unpack_from("<HH", data, 16) == (3, ABIS[abi][2]), "Wrong shared object or ABI")
    offset = struct.unpack_from("<Q", data, 32)[0]
    size, count = struct.unpack_from("<HH", data, 54)
    require(size == 56 and offset + count * size <= len(data), "Malformed ELF program headers")
    loads = 0
    for i in range(count):
        kind, _, off, va, _, _, _, align = struct.unpack_from("<II6Q", data, offset + i * size)
        if kind == 1:
            loads += 1
            require(align >= PAGE and align & (align - 1) == 0 and (off - va) % PAGE == 0,
                    f"Unaligned ELF PT_LOAD in {abi}")
    require(loads, "No ELF PT_LOAD segments")


def manifest(*args):
    if len(args) == 2:
        out, name, files, tags = OUT, args[0], args[1], ""
    else:
        out, name, files, tags = args
    record = {"schema": 1, "lock_sha256": sha(LOCK_PATH.read_bytes()), "sha256": files, "tags": tags}
    if name == "remote":
        record["ssh"] = not tags
    (out / f"{name}.json").write_text(json.dumps(record, sort_keys=True, indent=2) + "\n", "utf-8")
    print(json.dumps(record, sort_keys=True))


def build_remote():
    tags = os.environ.get("OWNMESH_REMOTE_TAGS", "").strip()
    require(tags in ("", "rfbfixture"), "Invalid OWNMESH_REMOTE_TAGS value")
    out = FIXTURE_OUT if tags else OUT
    env = dict(os.environ, CGO_ENABLED="1", GOOS="android", GOTOOLCHAIN="local", GOWORK="off", GOFLAGS="-p=1")
    # The cgo cache does not track includes outside the package directory.
    inputs = (REMOTE / "jni/ownmesh_jni.c").read_bytes() + (REMOTE / "include/ownmesh.h").read_bytes()
    env["CGO_CPPFLAGS"] = "-DOWNMESH_JNI_REV=rev_" + sha(inputs)
    require(subprocess.check_output(["go", "env", "GOVERSION"], env=env, text=True).strip() == LOCK["remote_go"],
            "Wrong Go toolchain for remote-go")
    tools = ndk_tools()
    suffix = ".exe" if os.name == "nt" else ""
    clang = tools / ("clang" + suffix)
    nm = tools / ("llvm-nm" + suffix)
    out.mkdir(parents=True, exist_ok=True)
    (out / "remote.json").unlink(missing_ok=True)
    records = {}
    for abi, (arch, target, _) in ABIS.items():
        env.update(GOARCH=arch, CC=f'"{clang.as_posix()}" --target={target}-linux-android{LOCK["api"]}')
        dest = out / "jniLibs" / abi / "libmeshremote.so"
        dest.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=out) as tmp:
            lib = Path(tmp) / dest.name
            build = ["go", "build", "-buildmode=c-shared", "-mod=readonly", "-trimpath", "-buildvcs=false"]
            build += ["-gcflags=all=-l"]
            if tags:
                build += ["-tags", "rfbfixture,ownmesh_no_ssh"]
            build += ["-ldflags", "-s -w -buildid= -extldflags=-Wl,-z,max-page-size=16384",
                      "-o", lib, "./cabi"]
            subprocess.run(build, cwd=REMOTE, env=env, check=True)
            data = lib.read_bytes()
            verify_elf(data, abi)
            found = [marker.decode("ascii") for marker in FIXTURE_MARKERS if marker in data]
            if tags:
                require(b"ownmesh-rfbfixture-transport-tcp-v1" in data, "Fixture build is missing its build marker")
            else:
                require(not found, "Fixture/tcp code leaked into production libmeshremote.so: " + ",".join(found))
            symbols = subprocess.check_output([nm, "-D", "--defined-only", lib], text=True).split()
            required = {"JNI_OnLoad", "JNI_OnUnload", "mesh_open", "mesh_call", "mesh_close"}
            required.update("Java_dev_ownmesh_remote_NativeEngine_" + method for method in JNI)
            require(required.issubset(symbols), "Missing JNI or C ABI exports")
            require((SSH_BINDING in symbols) == (not tags), "Unexpected Android SSH capability")
            records[dest.relative_to(out).as_posix()] = sha(data)
            lib.replace(dest)
    manifest(out, "remote", records, tags)


def verify_installer_extraction(path):
    # Check the packaged binary manifest, not a possibly stale Gradle intermediate.
    sdk = os.environ.get("ANDROID_HOME") or os.environ.get("ANDROID_SDK_ROOT")
    require(sdk, "Set ANDROID_HOME to inspect the APK manifest")
    aapt = Path(sdk) / "build-tools/36.0.0" / ("aapt.exe" if os.name == "nt" else "aapt")
    require(aapt.is_file(), "Android Build Tools 36.0.0 required for APK verification")
    manifest = subprocess.check_output([aapt, "dump", "xmltree", path, "AndroidManifest.xml"])
    flags = [line.strip() for line in manifest.splitlines() if b"android:extractNativeLibs(" in line]
    require(len(flags) == 1 and flags[0].endswith(b"=(type 0x12)0xffffffff"),
            "Compressed native libraries require android:extractNativeLibs=true")


def inspect(path, release=False, full=False):
    aar = path.suffix == ".aar"
    if full and release:
        require(path.suffix == ".apk", "Release size check requires an APK")
        size = path.stat().st_size
        print(f"Release APK {size} bytes, target 50 MiB, limit 65 MiB")
        require(size <= 65 * 1024 * 1024, "Release APK exceeds 65 MiB")
    if full and not aar:
        verify_installer_extraction(path)
    expected = {"arm64-v8a"} if release else set(ABIS)
    required = {"libbox.so"} if aar else {"libmeshremote.so"}
    if full:
        required.add("libbox.so")
    found = set()
    with zipfile.ZipFile(path) as zf, path.open("rb") as raw:
        for entry in zf.infolist():
            require(entry.filename not in {"assets/mobile.json", "assets/bootstrap.json"},
                    "Instrumentation fixture leaked into application artifact")
            if not entry.filename.endswith(".so"):
                continue
            folder, abi, lib = PurePosixPath(entry.filename).parts
            require(folder == ("jni" if aar else "lib") and abi in expected, "Unexpected native ABI or path")
            require((abi, lib) not in found, "Duplicate native library")
            found.add((abi, lib))
            data = zf.read(entry)
            verify_elf(data, abi)
            if lib == "libmeshremote.so":
                fixture = b"ownmesh-rfbfixture-transport-tcp-v1" in data
                if release:
                    require(not any(marker in data for marker in FIXTURE_MARKERS),
                            "Fixture/tcp code found in release libmeshremote.so")
                require((SSH_BINDING.encode("ascii") in data) == (not fixture),
                        "Missing SSH binding or mixed fixture and SSH transports")
            if full and not aar:
                # The installer extracts these entries. PT_LOAD alignment above
                # is still mandatory on every decompressed library.
                require(entry.compress_type == zipfile.ZIP_DEFLATED,
                        f"Full APK library must use DEFLATE: {entry.filename}")
            elif not aar:
                raw.seek(entry.header_offset + 26)
                name_len, extra_len = struct.unpack("<HH", raw.read(4))
                offset = entry.header_offset + 30 + name_len + extra_len
                require(entry.compress_type == zipfile.ZIP_STORED and offset % PAGE == 0,
                        f"APK library compressed or ZIP-unaligned: {entry.filename}")
            packed = f" ({entry.compress_size} packed)" if full and not aar else ""
            print(f"{entry.filename} {len(data)} bytes{packed} {sha(data)}")
    require(all((abi, lib) in found for abi in expected for lib in required), "Missing required native artifacts")


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    sub = cli.add_subparsers(dest="action", required=True)
    sub.add_parser("remote")
    check = sub.add_parser("check")
    check.add_argument("path", type=Path)
    check.add_argument("--release", action="store_true")
    check.add_argument("--full", action="store_true")
    args = cli.parse_args()
    if args.action == "remote":
        build_remote()
    else:
        inspect(args.path, args.release, args.full)
