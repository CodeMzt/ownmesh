# SPDX-License-Identifier: GPL-3.0-or-later
"""Build a config-only libbox diagnostic. Never opens a listener or starts a VPN."""

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from ohos_build import (
    APP,
    LOCK,
    environment,
    inspect_arm_tls,
    inspect_elf,
    require,
    sha,
    verify_source,
)

ROOT = APP.parents[1]
BUILD = APP / "build"
OUTPUT = BUILD / "openharmony-kernel"
SOURCES = APP / "tools/kernel-check"
PIN = LOCK["libbox"]
TARGETS = {
    "host": ("windows", "amd64", ""),
    "arm64-v8a": ("openharmony", "arm64", "aarch64-linux-ohos"),
    "x86_64": ("openharmony", "amd64", "x86_64-linux-ohos"),
}


def stage(checkout, dst):
    graph = LOCK["harmony_graph"]
    verify_source(checkout, graph)
    contract = json.loads((ROOT / "contracts/version.json").read_text(encoding="utf-8"))
    require(
        contract["upstream"]["singbox_harmony"]["base_tag"] == PIN["tag"],
        "contract tag drift",
    )
    for name, digest in graph["blobs"].items():
        data = subprocess.check_output(
            [
                "git",
                "--no-optional-locks",
                "-C",
                checkout,
                "show",
                graph["commit"] + ":core/" + name,
            ]
        )
        require(hashlib.sha256(data).hexdigest() == digest, "module graph drift")
        if name == "go.mod":
            data = data.replace(
                b"module singbox-harmony/core\n", b"module ownmesh/harmony-check\n", 1
            )
        (dst / name).write_bytes(data)
    for name in ("check.go", "host.go", "native.go"):
        shutil.copyfile(SOURCES / name, dst / name)
    (dst / "exports.map").write_text(
        "{ global: ownmesh_check_config; local: *; };\n", encoding="ascii"
    )


def inspect(elf, binary, arch):
    machine = "AArch64" if arch == "arm64" else "Advanced Micro Devices X86-64"
    listing = inspect_elf(elf, binary, machine, {"libc.so"})
    exports = re.findall(
        r"\bFUNC\s+GLOBAL\s+DEFAULT\s+\d+\s+(\w+)\s*$", listing, re.MULTILINE
    )
    require(exports == ["ownmesh_check_config"], "unexpected exports")
    if arch == "arm64":
        inspect_arm_tls(elf, binary)


def compile_bridge(ndk, triple, binary, arch):
    llvm = ndk / "llvm/bin"
    shim = binary.with_name("libownmeshcheck_napi.so")
    subprocess.run(
        [
            llvm / "clang++.exe",
            f"--target={triple}",
            f"--sysroot={ndk / 'sysroot'}",
            "-std=c++17",
            "-fPIC",
            "-shared",
            "-fvisibility=hidden",
            "-fno-exceptions",
            "-fno-rtti",
            "-nostdlib++",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-I",
            binary.parent,
            SOURCES / "napi.cpp",
            binary,
            "-lace_napi.z",
            "-Wl,--no-undefined",
            "-Wl,-z,relro,-z,now,-z,noexecstack",
            "-Wl,-z,max-page-size=16384",
            f"-Wl,-soname,{shim.name}",
            "-o",
            shim,
        ],
        check=True,
    )
    info = inspect_elf(
        llvm / "llvm-readelf.exe",
        shim,
        "AArch64" if arch == "arm64" else "Advanced Micro Devices X86-64",
        {binary.name, "libace_napi.z.so", "libc.so"},
    )
    imports = set(re.findall(r"\bUND\s+(\w+)\s*$", info, re.MULTILINE))
    expected = {
        "napi_module_register",
        "napi_define_properties",
        "napi_get_boolean",
        "napi_get_cb_info",
        "napi_get_value_string_utf8",
        "ownmesh_check_config",
    }
    require(
        {sym for sym in imports if sym.startswith(("napi_", "ownmesh_"))} == expected,
        "unexpected NAPI surface",
    )
    require("(INIT_ARRAY)" in info, "missing NAPI registration")
    return shim


def compile_target(go, ndk, work, common, target, *, replay=None):
    system, arch, triple = TARGETS[target]
    env = dict(
        common,
        GOOS=system,
        GOARCH=arch,
        CGO_ENABLED="0" if target == "host" else "1",
        GOMEMLIMIT="1024MiB",
        CGO_CPPFLAGS="",
        CGO_CFLAGS="",
        CGO_CXXFLAGS="",
        CGO_LDFLAGS="",
    )
    dest = OUTPUT / target
    dest.mkdir(parents=True, exist_ok=True)
    binary = work / ("check-config.exe" if target == "host" else "libownmeshcheck.so")
    version = PIN["tag"].removeprefix("v")
    link = f"-s -w -buildid= -checklinkname=0 -X {PIN['module']}/constant.Version={version}"
    args = [
        go,
        "build",
        "-p=1" if replay else "-p=2",
        "-mod=vendor" if replay else "-mod=readonly",
        "-buildvcs=false",
        "-trimpath",
        "-tags",
        ",".join(PIN["tags"]),
    ]
    if triple:
        args.append("-buildmode=c-shared")
        root = f'"--sysroot={(ndk / "sysroot").as_posix()}"'
        flags = root + " -O2 -ftls-model=global-dynamic -D__MUSL__"
        env.update(
            CC=f"clang.exe --target={triple}",
            CXX=f"clang++.exe --target={triple}",
            CGO_CFLAGS=flags,
            CGO_CXXFLAGS=flags,
            CGO_LDFLAGS=root,
        )
        symbols = (work / "exports.map").as_posix()
        link += (
            f' -linkmode=external -extldflags \'"-Wl,--version-script={symbols}" -Wl,--no-undefined '
            "-Wl,-z,relro,-z,now,-z,noexecstack -Wl,-z,max-page-size=16384 -Wl,-soname,libownmeshcheck.so'"
        )
    subprocess.run(
        [*args, "-ldflags", link, "-o", binary, "."], check=True, cwd=work, env=env
    )
    metadata = subprocess.check_output(
        [go, "version", "-m", binary], cwd=work, env=env, text=True
    )
    require(
        "GOOS=" + system in metadata and "GOARCH=" + arch in metadata,
        "wrong target metadata",
    )
    modules = [
        line.split()[1:]
        for line in metadata.splitlines()
        if line.strip().startswith("dep\t")
    ]
    # The isolated source archive includes only the files needed for these
    # targets. Go omits module sums in vendor mode. Never invent missing sums
    # or allow this path to produce a normal HAP's build report.
    if replay:
        require(
            sorted(modules) == sorted(row[:2] for row in replay),
            "vendored module set changed",
        )
    else:
        require(
            [PIN["module"], PIN["tag"], PIN["sum"]] in modules, "sing-box pin mismatch"
        )
        require(
            all(len(row) == 3 and row[2].startswith("h1:") for row in modules),
            "missing dependency sum",
        )
    require(
        sha(work / "go.sum") == LOCK["harmony_graph"]["blobs"]["go.sum"],
        "dependency lock drift",
    )
    sums = set((work / "go.sum").read_text(encoding="utf-8").splitlines())
    require(
        all(" ".join(row) in sums for row in (replay or modules)), "unlocked dependency"
    )
    if triple:
        inspect(ndk / "llvm/bin/llvm-readelf.exe", binary, arch)
        shim = compile_bridge(ndk, triple, binary, arch)
    else:
        run_profiles(binary)
    manifest = {
        "target": target,
        "sha256": sha(binary),
        "toolchain": LOCK["ohos_go"],
        "go_sha256": sha(go),
        "sdk": LOCK["windows_amd64_ndk"] if triple else None,
        "graph": LOCK["harmony_graph"],
        "libbox": PIN,
        "dependencies": sorted(modules),
        "inputs": {
            path.name: sha(path)
            for path in sorted(work.iterdir())
            if path.suffix in {".go", ".map", ".mod", ".sum"}
        },
    }
    if triple:
        manifest["inputs"]["napi.cpp"] = sha(SOURCES / "napi.cpp")
        manifest["napi_sha256"] = sha(shim)
        shutil.copyfile(shim, dest / shim.name)
    shutil.copyfile(binary, dest / binary.name)
    if replay:
        return
    (dest / "sources.json").write_text(
        json.dumps(manifest, indent=2) + "\n", encoding="utf-8"
    )
    print(
        f"{target} {binary.name} {binary.stat().st_size} bytes sha256={manifest['sha256']}"
    )


def run_profiles(binary):
    # Both subprocesses receive only disposable fixtures. Never print child errors
    # or parsed content. Only statuses and the final test count leave this process.
    fixture = subprocess.run(
        [sys.executable, ROOT / "tools/mobile_profile_fixture.py"],
        check=False,
        capture_output=True,
        timeout=90,
    )
    require(fixture.returncode == 0, "profile generation")
    checked = subprocess.run(
        [
            "node",
            "--import",
            "./tests/register.mjs",
            "./tests/profile-compat.mjs",
            "--check-kernel",
            binary,
        ],
        check=False,
        cwd=APP,
        input=fixture.stdout,
        timeout=90,
    )
    require(checked.returncode == 0, "raw libbox.CheckConfig validation")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ohos-go", type=Path, required=True)
    parser.add_argument(
        "--reference", type=Path, required=True, help="Pinned singbox_harmony checkout"
    )
    parser.add_argument("--target", choices=["all", *TARGETS], default="all")
    home = Path(os.environ.get("DEVECO_STUDIO_HOME", ".")) / "sdk"
    parser.add_argument(
        "--sdk", type=Path, default=Path(os.environ.get("DEVECO_SDK_HOME") or home)
    )
    args = parser.parse_args()
    ndk = args.sdk.resolve() / "default/openharmony/native"
    go, env = environment(args.ohos_go, ndk, BUILD / "ohos-work")
    with tempfile.TemporaryDirectory(dir=BUILD, prefix="kernel-") as tmp:
        work = Path(tmp)
        stage(args.reference, work)
        for target in TARGETS if args.target == "all" else [args.target]:
            compile_target(go, ndk, work, env, target)
    print("Config-only diagnostic. No TUN, native runtime test, or VPN permission.")


if __name__ == "__main__":
    main()
