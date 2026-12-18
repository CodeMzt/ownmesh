# SPDX-License-Identifier: GPL-3.0-or-later
"""Build the disposable RFB fixture HAP in an isolated project copy.

The staged copy alone receives the fixture native libraries, the NAPI type
dependency and the RFB fixture test page. The repository default HAP stays
native-free and unchanged. Reuses the pinned toolchain/notices helpers from
ohos_build.py and kernel_case.py; never signs or distributes the artifact.
"""

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

from kernel_case import notices
from ohos_build import sha

APP = Path(__file__).resolve().parents[1]
BUILD = APP / "build"
MARKER = b"ownmesh-rfbfixture-transport-tcp-v1"
ABI = "x86_64"


def stage(project, libs, go_home, page):
    for folder in ("AppScope", "entry/src", "hvigor"):
        shutil.copytree(APP / folder, project / folder)
    for name in ("build-profile.json5", "hvigorfile.ts", "oh-package.json5"):
        for folder in (Path(), Path("entry")):
            shutil.copyfile(APP / folder / name, project / folder / name)
    (project / "tools").mkdir()
    shutil.copyfile(APP / "tools/build-hap.ps1", project / "tools/build-hap.ps1")
    build = json.loads((project / "build-profile.json5").read_text(encoding="utf8"))
    if build["app"]["signingConfigs"] or any("signingConfig" in p for p in build["app"]["products"]):
        raise SystemExit("Fixture HAP must stay unsigned")
    entry = project / "entry"
    options = entry / "build-profile.json5"
    settings = json.loads(options.read_text(encoding="utf8"))
    settings["buildOption"]["nativeLib"] = {"debugSymbol": {"strip": False}}
    options.write_text(json.dumps(settings), encoding="utf8")
    package_path = entry / "oh-package.json5"
    package = json.loads(package_path.read_text(encoding="utf8"))
    package["dependencies"] = {"libownmeshremote.so": "file:./src/main/cpp/types/libownmeshremote"}
    package_path.write_text(json.dumps(package), encoding="utf8")
    shutil.copyfile(page, entry / "src/main/ets/pages/Index.ets")
    dest = entry / "libs" / ABI
    dest.mkdir(parents=True)
    expected = {}
    for name in ("libmeshremote.so", "libownmeshremote.so", "libc++_shared.so"):
        source = libs / ABI / name
        if not source.is_file():
            raise SystemExit(f"Missing built library {source}")
        shutil.copyfile(source, dest / name)
        expected[f"libs/{ABI}/{name}"] = sha(dest / name)
    core = (dest / "libmeshremote.so").read_bytes()
    if MARKER not in core or b"rfbfixture" not in core:
        raise SystemExit("Fixture marker missing from staged libmeshremote.so")
    licenses = notices(entry, go_home, libs, (ABI,))
    return expected, licenses


def zip_hash(archive, name):
    with archive.open(name) as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ohos-go", type=Path, required=True, help="Pinned OpenHarmony Go checkout")
    parser.add_argument("--libs", type=Path, required=True, help="build-native.ps1 output directory")
    parser.add_argument("--out", type=Path, required=True, help="Output fixture HAP path")
    parser.add_argument("--page", type=Path, default=APP / "tools/rfb-fixture-page.ets")
    args = parser.parse_args()
    if not os.environ.get("DEVECO_STUDIO_HOME"):
        raise SystemExit("Set DEVECO_STUDIO_HOME to the DevEco Studio installation.")
    powershell = shutil.which("pwsh") or shutil.which("powershell")
    if not powershell:
        raise SystemExit("PowerShell is required to run the project's HAP builder.")
    libs = args.libs.resolve()
    page = args.page.resolve()
    if not page.is_file() or not (libs / ABI / "libmeshremote.so").is_file():
        raise SystemExit("Missing page template or fixture libraries")
    BUILD.mkdir(parents=True, exist_ok=True)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="rfb-fixture-", dir=BUILD) as tmp:
        project = Path(tmp)
        if project.resolve().parent != BUILD.resolve():
            raise SystemExit("Invalid staging directory")
        expected, licenses = stage(project, libs, args.ohos_go, page)
        env = dict(os.environ, OWNMESH_HAP_OUT="")
        subprocess.run(
            [powershell, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", project / "tools/build-hap.ps1"],
            cwd=project,
            env=env,
            check=True,
        )
        built = project / "entry/build/default/outputs/default/entry-default-unsigned.hap"
        with zipfile.ZipFile(built) as hap:
            manifest = json.loads(hap.read("module.json"))
            if manifest["app"]["bundleName"] != "test.ownmesh.app":
                raise SystemExit("Wrong bundle in fixture HAP")
            native = sorted(name for name in hap.namelist() if name.endswith(".so"))
            if set(native) != set(expected):
                raise SystemExit(f"Unexpected native contents: {native}")
            for name, digest in expected.items():
                if zip_hash(hap, name) != digest:
                    raise SystemExit(f"Packaged {name} differs from the audited build")
            for name, digest in licenses.items():
                if zip_hash(hap, "resources/rawfile/licenses/" + name) != digest:
                    raise SystemExit(f"Packaged license {name} differs")
            if b"frame OK seq=" not in hap.read("ets/modules.abc"):
                raise SystemExit("Fixture test page missing from HAP")
        shutil.copyfile(built, args.out)
    print(f"Built fixture HAP {args.out} bytes={args.out.stat().st_size} sha256={sha(args.out)}")
    print("Unsigned, test-only. Default HAP remains native-free.")


if __name__ == "__main__":
    main()
