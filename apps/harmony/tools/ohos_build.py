# SPDX-License-Identifier: GPL-3.0-or-later
"""Pin the OpenHarmony toolchain and keep build caches outside the source trees."""

import hashlib
import json
import os
import re
import subprocess
from pathlib import Path

APP = Path(__file__).resolve().parents[1]
LOCK = json.loads((APP / "tools/native-lock.json").read_text(encoding="utf-8"))


# ABI -> Go architecture, Clang target and LLVM machine name.
VPN_TARGETS = {
    "arm64-v8a": ("arm64", "aarch64-linux-ohos", "AArch64"),
    "x86_64": ("amd64", "x86_64-linux-ohos", "Advanced Micro Devices X86-64"),
}


def sha(path):
    with path.open("rb") as src:
        return hashlib.file_digest(src, "sha256").hexdigest()


def require(ok, reason):
    if not ok:
        raise SystemExit("OpenHarmony build refused: " + reason)


def verify_source(root, pin):
    def git(*args):
        return subprocess.check_output(
            ["git", "--no-optional-locks", "-C", root, *args],
            text=True,
        ).strip()

    require(git("rev-parse", "HEAD") == pin["commit"], "unexpected source revision")
    require(git("rev-parse", "HEAD^{tree}") == pin["tree"], "unexpected source tree")
    require(not git("status", "--porcelain"), "source checkout is dirty")


def environment(home, ndk, work):
    require(os.name == "nt", "the native SDK lock targets Windows x64")
    sdk = LOCK["windows_amd64_ndk"]
    info = json.loads((ndk / "oh-uni-package.json").read_text(encoding="utf-8"))
    require(info["version"] == sdk["version"], "wrong native SDK version")
    llvm = ndk / "llvm/bin"
    for tool, digest in sdk["sha256"].items():
        require(sha(llvm / tool) == digest, "wrong SDK tool " + tool)

    home = home.resolve()
    pin = LOCK["ohos_go"]
    verify_source(home, pin)
    require(
        (home / "VERSION").read_text().splitlines()[0] == pin["version"],
        "wrong fork version",
    )
    go = home / "bin/go.exe"
    work.mkdir(parents=True, exist_ok=True)
    tmp = work / "tmp"
    tmp.mkdir(exist_ok=True)
    env = dict(
        os.environ,
        GOTOOLCHAIN="local",
        GOENV="off",
        GOEXPERIMENT="",
        GOFLAGS="",
        GOWORK="off",
        GOTELEMETRY="off",
        GOROOT=str(home),
        GOOS="openharmony",
        CGO_ENABLED="1",
        GOPATH=str(work / "gopath"),
        GOMODCACHE=str(work / "mod"),
        GOCACHE=str(work / "go"),
        GOTMPDIR=str(tmp),
        TEMP=str(tmp),
        TMP=str(tmp),
        GOMAXPROCS="2",
        PATH=str(llvm) + os.pathsep + os.environ["PATH"],
    )

    def query(*args):
        return subprocess.check_output(
            [go, *args], cwd=work, env=env, text=True
        ).strip()

    version = query("version")
    require(
        version == f"go version {pin['version']} windows/amd64",
        "wrong Go executable version",
    )
    targets = query("tool", "dist", "list").splitlines()
    require(
        {"openharmony/arm64", "openharmony/amd64"} <= set(targets), "missing Go targets"
    )
    print(
        f"OpenHarmony Go {pin['commit']} go.exe sha256={sha(go)} SDK {sdk['version']}"
    )
    return go, env


def inspect_elf(elf, binary, machine, dependencies):
    info = subprocess.check_output(
        [elf, "-W", "-d", "-l", "-h", "--dyn-syms", binary], text=True
    )
    require(re.search(r"Class:\s+ELF64\b", info), "word size")
    require(re.search(r"Type:\s+DYN\b", info), "not a shared object")
    require(
        re.search(r"Machine:\s+" + re.escape(machine) + r"\s*$", info, re.MULTILINE),
        "wrong target",
    )
    require(
        re.search(r"\(SONAME\).*\[" + re.escape(binary.name) + r"\]", info), "SONAME"
    )
    needed = set(re.findall(r"\(NEEDED\).*\[([^\]]+)\]", info))
    require(needed == dependencies, f"unexpected dependencies: {sorted(needed)}")
    require(
        not re.search(r"\((RUNPATH|RPATH|TEXTREL)\)", info),
        "embedded path or text relocation",
    )
    require("GNU_RELRO" in info and "BIND_NOW" in info, "incomplete RELRO")
    require(re.search(r"GNU_STACK\s+.*\sRW\s+0x", info), "missing non-executable stack")
    loads = re.findall(r"^\s*LOAD\s+(.*)$", info, re.MULTILINE)
    require(
        loads and all("RWX" not in row and "RWE" not in row for row in loads),
        "writable executable mapping",
    )
    for segment in loads:
        offset, virtual, *_, alignment = segment.split()
        require(int(alignment, 16) >= 16384, "LOAD alignment below 16 KiB")
        require((int(virtual, 16) - int(offset, 16)) % 16384 == 0, "LOAD offset")
    return info


def inspect_arm_tls(elf, binary):
    relocs = subprocess.check_output([elf, "-W", "-r", binary], text=True)
    require(
        "R_AARCH64_TLSDESC" in relocs and "R_AARCH64_TLS_TPREL" not in relocs,
        "ARM64 dynamic TLS",
    )


def inspect_vpn_tls(elf, binary, abi):
    if abi == "arm64-v8a":
        return inspect_arm_tls(elf, binary)
    require(abi == "x86_64", "unsupported VPN ABI")
    relocs = subprocess.check_output([elf, "-W", "-r", binary], text=True)
    require(
        "R_X86_64_TLSDESC" in relocs and "R_X86_64_TPOFF" not in relocs,
        "x86_64 dynamic TLS",
    )
