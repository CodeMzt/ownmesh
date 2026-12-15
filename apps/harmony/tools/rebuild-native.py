# SPDX-License-Identifier: GPL-3.0-or-later
"""Run only from a verified extracted diagnostic native source ZIP."""

import argparse
import json
import os
import runpy
from pathlib import Path

from native_closure import TARGETS, linked
from ohos_build import APP, environment, require, sha
from source_archive import INDEX, name_check

ROOT = APP.parents[1]


def check_inputs(home):
    manifest = ROOT / INDEX
    require(
        manifest.is_file() and (ROOT / "SOURCE.json").is_file(),
        "extract the source ZIP first",
    )
    for row in manifest.read_text(encoding="ascii").splitlines():
        value, name = row.split("  ", 1)
        name_check(name)
        path = ROOT / name
        require(path.resolve() == path and sha(path) == value, "replay input changed")
        if name.startswith("runtime/"):
            require(
                sha(home / name.removeprefix("runtime/")) == value,
                "installed runtime differs from archived sources",
            )
    return json.loads((ROOT / "SOURCE.json").read_bytes())


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--ohos-go", type=Path, required=True)
    cli.add_argument("--sdk", type=Path, required=True)
    args = cli.parse_args()
    inputs = check_inputs(args.ohos_go)
    ndk = args.sdk.resolve() / "default/openharmony/native"
    os.environ.update(
        GOPROXY="off",
        GOSUMDB="off",
        GONOPROXY="none",
        GOVCS="*:off",
        GIT_NO_LAZY_FETCH="1",
    )
    go, env = environment(args.ohos_go, ndk, APP / "build/ohos-work")
    require(sha(go) == inputs["go_sha256"], "different compiler build")
    runpy.run_path(str(APP / "tools/check-native-abi.py"))["main"](replay=True)
    kernel = runpy.run_path(str(APP / "tools/check-kernel.py"))
    for abi, arch in TARGETS.items():
        deps = inputs["verifier"]["targets"][abi]["dependencies"]
        verifier = APP / "build/openharmony-verifier" / abi / "libmeshremote.so"
        actual = linked(go, verifier, env, arch, "verifier", vendor=True)
        require(
            actual == sorted(tuple(row[:2]) for row in deps),
            "verifier dependency drift",
        )
        expected = inputs["kernel-check"]["targets"][abi]["dependencies"]
        kernel["compile_target"](go, ndk, ROOT / "kernel", env, abi, replay=expected)
    matched = 0
    for role, dest in (
        ("kernel-check", "openharmony-kernel"),
        ("verifier", "openharmony-verifier"),
    ):
        for abi, item in inputs[role]["targets"].items():
            for name, value in item["elf"].items():
                path = APP / "build" / dest / abi / name
                matched += sha(path) == value
    print(
        f"Offline source rebuild: 8 ELF checks passed, {matched}/8 identical to HAP libraries."
    )
    print("Vendor-mode Go build metadata omits sums. No HAP, signing or runtime test.")


if __name__ == "__main__":
    main()
