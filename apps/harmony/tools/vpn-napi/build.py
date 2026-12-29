# SPDX-License-Identifier: GPL-3.0-or-later
"""Standalone builder for libownmeshvpn_napi.so bound to libownmeshvpn.so."""

import argparse
import os
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from ohos_build import inspect_elf, require

ARCHS = (
    ("arm64-v8a", "aarch64-linux-ohos", "AArch64"),
    ("x86_64", "x86_64-linux-ohos", "Advanced Micro Devices X86-64"),
)
LINK_FLAGS = (
    "-Wl,--no-undefined",
    "-Wl,-z,relro,-z,now,-z,noexecstack",
    "-Wl,-z,max-page-size=16384",
)


def build_vpn_napi(sdk: Path, vpn_lib_dir: Path, out_dir: Path, abis: tuple[str, ...] | None = None) -> list[Path]:
    ndk = sdk.resolve() / "default" / "openharmony" / "native"
    suffix = ".exe" if os.name == "nt" else ""
    llvm = ndk / "llvm" / "bin"
    cxx = llvm / ("clang++" + suffix)
    elf = llvm / ("llvm-readelf" + suffix)
    sysroot = ndk / "sysroot"
    require(cxx.is_file() and elf.is_file() and (sysroot / "usr/include/napi/native_api.h").is_file(), "missing SDK native tools")
    selected = [entry for entry in ARCHS if abis is None or entry[0] in abis]
    require(bool(selected), f"unsupported abi selection: {abis}")
    built: list[Path] = []
    for abi, triple, machine in selected:
        core = vpn_lib_dir / abi / "libownmeshvpn.so"
        require(core.is_file(), f"missing {core}")
        dest = out_dir / abi
        dest.mkdir(parents=True, exist_ok=True)
        shim = dest / "libownmeshvpn_napi.so"
        subprocess.run(
            [
                str(cxx),
                f"--target={triple}",
                f"--sysroot={sysroot.as_posix()}",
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
                str(HERE),
                str(HERE / "napi.cpp"),
                str(core),
                "-lace_napi.z",
                *LINK_FLAGS,
                f"-Wl,-soname,{shim.name}",
                "-o",
                str(shim),
            ],
            check=True,
        )
        info = inspect_elf(elf, shim, machine, {"libace_napi.z.so", "libownmeshvpn.so", "libc.so"})
        imports = set(re.findall(r"\bUND\s+(\w+)\s*$", info, re.MULTILINE))
        require(
            {"ownmesh_vpn_start", "ownmesh_vpn_ready", "ownmesh_vpn_stop", "napi_module_register", "napi_create_async_work"} <= imports,
            f"missing expected imports in {shim}",
        )
        require("(INIT_ARRAY)" in info, f"missing module constructor in {shim}")
        built.append(shim)
    return built


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sdk", type=Path, required=True)
    parser.add_argument("--vpn-lib-dir", type=Path, required=True, help="Directory holding <abi>/libownmeshvpn.so")
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--abi", choices=("all", "arm64-v8a", "x86_64"), default="all")
    args = parser.parse_args()
    abis = None if args.abi == "all" else (args.abi,)
    for path in build_vpn_napi(args.sdk, args.vpn_lib_dir, args.out, abis=abis):
        print(f"built {path}")


if __name__ == "__main__":
    main()
