# SPDX-License-Identifier: GPL-3.0-or-later
"""Build one isolated unsigned HAP, either a locator verifier or a kernel checker.

The normal source tree never receives libraries or a replacement provider.
The generated HAP must not be signed or distributed as a production client.
"""

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

from kernel_case import (
    disable_bootstrap_verifier,
    notices,
    prepare,
    stage_project,
    verify_packages,
)
from ohos_build import sha

APP = Path(__file__).resolve().parents[1]
BUILD = APP / "build"
ABIS = ("arm64-v8a", "x86_64")


def stage(project, directory, go_home, kernel):
    entry = stage_project(project)
    options = entry / "build-profile.json5"
    settings = json.loads(options.read_text(encoding="utf8"))
    # Keep the audited input files byte-identical when packaging prebuilt .so files.
    settings["buildOption"]["nativeLib"] = {"debugSymbol": {"strip": False}}
    options.write_text(json.dumps(settings), encoding="utf8")
    if kernel:
        probe = APP / "tools/kernel-check"
        core, bridge = "libownmeshcheck.so", "libownmeshcheck_napi"
        prepare(entry)
        disable_bootstrap_verifier(entry)
    else:
        probe = APP / "tools/native-smoke"
        core, bridge = "libmeshremote.so", "libownmeshremote"
        shutil.copyfile(
            probe / "BootstrapVerifier.ets",
            entry / "src/main/ets/services/BootstrapVerifier.ets",
        )
    types = entry / "src/main/cpp/types" / bridge
    types.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(probe / "Index.d.ts", types / "Index.d.ts")
    info = {"name": bridge + ".so", "version": "1.0.0", "types": "./Index.d.ts"}
    (types / "oh-package.json5").write_text(json.dumps(info), encoding="utf8")
    manifest = entry / "oh-package.json5"
    package = json.loads(manifest.read_text(encoding="utf8"))
    package["dependencies"] = {bridge + ".so": "file:./src/main/cpp/types/" + bridge}
    manifest.write_text(json.dumps(package), encoding="utf8")
    expected = {}
    for arch in ABIS:
        dest = entry / "libs" / arch
        dest.mkdir(parents=True)
        for name in (core, bridge + ".so"):
            shutil.copyfile(directory / arch / name, dest / name)
            expected[f"libs/{arch}/{name}"] = sha(dest / name)
    return expected, notices(entry, go_home, directory, ABIS)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--ohos-go", type=Path, required=True, help="Pinned OpenHarmony Go checkout"
    )
    parser.add_argument(
        "--mode", choices=("verifier", "kernel-check"), default="verifier"
    )
    parser.add_argument(
        "--reference",
        type=Path,
        help="Pinned singbox_harmony checkout for kernel-check",
    )
    args = parser.parse_args()
    if not os.environ.get("DEVECO_STUDIO_HOME"):
        raise SystemExit("Set DEVECO_STUDIO_HOME to the DevEco Studio installation.")
    powershell = shutil.which("pwsh") or shutil.which("powershell")
    if not powershell:
        raise SystemExit("PowerShell is required to run the project's HAP builder.")
    kernel = args.mode == "kernel-check"
    directory = BUILD / ("openharmony-kernel" if kernel else "openharmony-verifier")
    checker = APP / "tools" / ("check-kernel.py" if kernel else "check-native-abi.py")
    command = [sys.executable, checker, "--ohos-go", args.ohos_go]
    if kernel:
        if not args.reference:
            parser.error("--reference is required for kernel-check")
        command.extend(["--reference", args.reference])
    subprocess.run(command, check=True)
    output = directory / ("ownmesh-" + args.mode + "-unsigned.hap")
    with tempfile.TemporaryDirectory(prefix=args.mode + "-", dir=BUILD) as tmp:
        project = Path(tmp)
        if project.resolve().parent != BUILD.resolve():
            raise SystemExit("Invalid staging directory")
        expected, licenses = stage(project, directory, args.ohos_go, kernel)
        subprocess.run(
            [powershell, "-NoProfile", "-File", project / "tools/build-hap.ps1", "-Staged"],
            cwd=project,
            env=dict(os.environ, OWNMESH_HAP_OUT=""),
            check=True,
        )
        built = (
            project / "entry/build/default/outputs/default/entry-default-unsigned.hap"
        )
        with zipfile.ZipFile(built) as hap:
            verify_packages(hap, expected, licenses)
            if kernel:
                module = json.loads(hap.read("module.json"))["module"]
                if module.get("requestPermissions") or not any(
                    e["type"] == "vpn" and e.get("exported") is False
                    for e in module.get("extensionAbilities", [])
                ):
                    raise SystemExit(
                        "Diagnostic must be offline with a non-exported extension"
                    )
        shutil.copyfile(built, output)
    print(
        f"Verified {output.name}, {output.stat().st_size} bytes, sha256={sha(output)}, {len(licenses)} license files"
    )
    print(
        "Unsigned, uninstalled. Verification only. VPN, signing, remote desktop and files remain disabled."
    )


if __name__ == "__main__":
    main()
