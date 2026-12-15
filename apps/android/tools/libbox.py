#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Build the unmodified pinned libbox AAR on a Linux or Windows amd64 builder."""

import json
import os
import platform
import shutil
import stat
import subprocess
import tempfile
from pathlib import Path

from native import ANDROID, LOCK, OUT, inspect, manifest, ndk_tools, require, sha


def copy_source(source, tree):
    shutil.copytree(source, tree)
    tree.chmod(stat.S_IMODE(tree.stat().st_mode) | stat.S_IWUSR)
    for path in tree.rglob("*"):
        if path.is_dir():
            path.chmod(stat.S_IMODE(path.stat().st_mode) | stat.S_IWUSR)
    for name in ("go.mod", "go.sum"):
        path = tree / name
        path.chmod(stat.S_IMODE(path.stat().st_mode) | stat.S_IWUSR)


def build():
    require(platform.system() in ("Linux", "Windows") and platform.machine().lower() in ("x86_64", "amd64"),
            "Use a Linux or Windows amd64 builder")
    exe = ".exe" if os.name == "nt" else ""
    pin = LOCK["libbox"]
    contract = json.loads((ANDROID.parents[1] / "contracts/version.json").read_text("utf-8"))
    require(contract["upstream"]["sing_box_android"]["source_tag"] == pin["tag"], "sing-box contract drift")
    ndk_tools()
    java = Path(os.environ["JAVA_HOME"]) / "bin" / ("java" + exe)
    version = subprocess.check_output([java, "--version"], text=True)
    require(version.startswith("openjdk 17."), "Use OpenJDK 17 for gomobile")
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "libbox.json").unlink(missing_ok=True)
    with tempfile.TemporaryDirectory(prefix="libbox-", dir=OUT) as tmp:
        root = Path(tmp)
        tools = root / "bin"
        tools.mkdir()
        env = dict(os.environ, GOTOOLCHAIN="local", GOWORK="off", GOFLAGS="", GOBIN=str(tools),
                   PATH=os.pathsep.join((str(tools), str(java.parent), os.environ["PATH"])))
        require(subprocess.check_output(["go", "env", "GOVERSION"], env=env, text=True).strip() == LOCK["libbox_go"],
                "Wrong Go toolchain for libbox")

        def module(name, tag, digest):
            data = subprocess.check_output(["go", "mod", "download", "-json", f"{name}@{tag}"], cwd=root, env=env)
            mod = json.loads(data)
            require(mod["Sum"] == digest and mod["Version"] == tag, "Source checksum or version mismatch")
            return mod

        source = module(pin["module"], pin["tag"], pin["sum"])
        if "Origin" in source:
            require(source["Origin"]["Hash"] == pin["commit"], "Unexpected sing-box commit")
        module(pin["gomobile"], pin["tool_tag"], pin["tool_sum"])
        for cmd in ("gomobile", "gobind"):
            subprocess.run(["go", "install", f"{pin['gomobile']}/cmd/{cmd}@{pin['tool_tag']}"],
                           cwd=root, env=env, check=True)
        tree = root / "src"
        copy_source(source["Dir"], tree)
        aar = root / "libbox.aar"
        # No legacy SHA-1 TLS fallback, clash control API, runtime plugins or debugging tags.
        ldflags = ("-s -w -buildid= -checklinkname=0 -extldflags=-Wl,-z,max-page-size=16384 "
                   "-X github.com/sagernet/sing-box/constant.Version=" + pin["tag"].removeprefix("v"))
        subprocess.run([tools / ("gomobile" + exe), "bind", "-o", aar, "-target", "android/arm64,android/amd64",
                        "-androidapi", str(LOCK["api"]), "-javapkg=io.nekohasekai", "-libname=box",
                        "-trimpath", "-buildvcs=false", "-ldflags", ldflags, "-tags", ",".join(pin["tags"]),
                        "./experimental/libbox"], cwd=tree, env=env, check=True)
        inspect(aar)
        digest = sha(aar.read_bytes())
        aar.replace(OUT / aar.name)
        manifest("libbox", {aar.name: digest})


if __name__ == "__main__":
    build()
