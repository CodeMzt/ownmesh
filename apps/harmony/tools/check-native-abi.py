# SPDX-License-Identifier: GPL-3.0-or-later
"""Build and audit the separate HarmonyOS C ABI / NAPI smoke modules.

With --ohos-go build native OpenHarmony libraries. Otherwise perform only the
legacy Linux/SDK link probe. Neither mode invokes the target loader or NAPI.
"""

import argparse
import hashlib
import json
import os
import re
import subprocess
from pathlib import Path

from ohos_build import environment, inspect_arm_tls, inspect_elf, require

APP = Path(__file__).resolve().parents[1]
REMOTE = APP.parents[1] / "packages" / "remote-go"
OUTPUT = APP / "build" / "ohos-abi-smoke"
NATIVE = APP / "build" / "openharmony-verifier"
PROBE = APP / "tools" / "native-smoke" / "version.cpp"
LINK_FLAGS = (
    "-Wl,--no-undefined",
    "-Wl,-z,relro,-z,now,-z,noexecstack",
    "-Wl,-z,max-page-size=16384",
)
ARCHS = (
    ("arm64-v8a", "arm64", "aarch64-linux-ohos", "AArch64"),
    ("x86_64", "amd64", "x86_64-linux-ohos", "Advanced Micro Devices X86-64"),
)
SYMBOLS = {
    "mesh_version",
    "mesh_verify_bundle",
    "mesh_free",
    "mesh_open",
    "mesh_call",
    "mesh_close",
    "mesh_engine_destroy",
    "mesh_set_callback",
    "mesh_copy_frame",
    "mesh_poll_frame",
}


def run(*args, env=None):
    return subprocess.run(
        args,
        env=env,
        cwd=REMOTE,
        check=True,
        stdout=subprocess.PIPE,
        text=True,
    ).stdout


def inspect(elf, binary, machine, dependencies, *, napi):
    info = inspect_elf(elf, binary, machine, dependencies)
    imports = set(re.findall(r"\bUND\s+(\w+)\s*$", info, re.MULTILINE))
    if napi:
        require(
            {
                "mesh_version",
                "mesh_verify_bundle",
                "mesh_free",
                "napi_module_register",
                "napi_define_properties",
            }
            <= imports,
            "missing NAPI/Go linkage",
        )
        require("(INIT_ARRAY)" in info, "missing constructor")
    else:
        exports = set(
            re.findall(
                r"\bFUNC\s+GLOBAL\s+DEFAULT\s+\d+\s+(mesh_\w+)\s*$", info, re.MULTILINE
            )
        )
        require(SYMBOLS <= exports, "missing C ABI functions")
    print(
        f"{binary.parent.name} {binary.name} {binary.stat().st_size} bytes "
        f"sha256={hashlib.sha256(binary.read_bytes()).hexdigest()}"
    )


def main(*, replay=False):
    parser = argparse.ArgumentParser(description=__doc__)
    home = Path(os.environ.get("DEVECO_STUDIO_HOME", ".")) / "sdk"
    parser.add_argument(
        "--sdk", type=Path, default=Path(os.environ.get("DEVECO_SDK_HOME") or home)
    )
    parser.add_argument("--go", default="go")
    parser.add_argument(
        "--ohos-go", type=Path, help="Pinned, built OpenHarmony Go source checkout"
    )
    args = parser.parse_args()
    ndk = args.sdk.resolve() / "default" / "openharmony" / "native"
    suffix = ".exe" if os.name == "nt" else ""
    llvm = ndk / "llvm" / "bin"
    clang = llvm / ("clang" + suffix)
    cxx = llvm / ("clang++" + suffix)
    elf = llvm / ("llvm-readelf" + suffix)
    sysroot = ndk / "sysroot"
    for required in [clang, cxx, elf, sysroot / "usr/include/napi/native_api.h"]:
        require(
            required.is_file(), f"missing SDK component {required.name} (set --sdk)"
        )
    if args.ohos_go:
        go, env = environment(args.ohos_go, ndk, APP / "build" / "ohos-work")
    else:
        go = args.go
        env = dict(
            os.environ, GOTOOLCHAIN="local", GOWORK="off", GOFLAGS="", CGO_ENABLED="1"
        )
        env["PATH"] = str(llvm) + os.pathsep + env["PATH"]
    print(run(go, "version", env=env).strip())
    print(run(clang, "--version").splitlines()[0])
    for abi, arch, triple, machine in ARCHS:
        out = (NATIVE if args.ohos_go else OUTPUT) / abi
        out.mkdir(parents=True, exist_ok=True)
        core = out / "libmeshremote.so"
        shim = out / "libownmeshremote.so"
        target = f"--target={triple}"
        root = f"--sysroot={sysroot.as_posix()}"
        env.update(
            GOOS="openharmony" if args.ohos_go else "linux",
            GOARCH=arch,
            CC=f"{clang.name} {target}",
            CGO_CFLAGS=f'"{root}" -O2 -ftls-model=global-dynamic -D__MUSL__'
            if args.ohos_go
            else f'"{root}"',
            CGO_CPPFLAGS="",
            CGO_CXXFLAGS=f'"{root}"',
            CGO_LDFLAGS=f'"{root}" '
            + " ".join((*LINK_FLAGS, f"-Wl,-soname,{core.name}")),
        )
        run(
            go,
            "build",
            "-mod=vendor" if replay else "-mod=readonly",
            *(["-p=1"] if replay else []),
            "-buildvcs=false",
            "-trimpath",
            "-buildmode=c-shared",
            "-ldflags",
            "-s -w -buildid= -linkmode=external" if args.ohos_go else "-s -w",
            "-o",
            core,
            "./cabi",
            env=env,
        )
        run(
            cxx,
            target,
            root,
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
            REMOTE / "include",
            PROBE,
            core,
            "-lace_napi.z",
            *LINK_FLAGS,
            f"-Wl,-soname,{shim.name}",
            "-o",
            shim,
        )
        inspect(elf, core, machine, {"libc.so"}, napi=False)
        if args.ohos_go:
            metadata = run(go, "version", "-m", core, env=env)
            require(
                "GOOS=openharmony" in metadata and "GOARCH=" + arch in metadata,
                "Go target metadata",
            )
            if arch == "arm64":
                inspect_arm_tls(elf, core)
        inspect(
            elf,
            shim,
            machine,
            {"libace_napi.z.so", "libmeshremote.so", "libc.so"},
            napi=True,
        )
        if args.ohos_go and not replay:
            from native_closure import linked, selected, verifier_receipt

            deps = linked(go, core, env, arch, "verifier")
            rows = selected(go, env, REMOTE, "verifier", arch, deps)
            receipt = verifier_receipt(go, core, shim, REMOTE, rows)
            (out / "sources.json").write_text(
                json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8"
            )
    print("Target:", env["GOOS"])
    print("ELF checks passed. No NAPI invocation, HAP packaging or device test.")


if __name__ == "__main__":
    main()
