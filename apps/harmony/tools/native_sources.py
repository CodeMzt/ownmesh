# SPDX-License-Identifier: GPL-3.0-or-later
"""Build or independently verify the native-only diagnostic source ZIP, without network access."""

import argparse
import json
import os
import runpy
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

from native_closure import (
    TARGETS,
    collect,
    linked,
    runtime,
    selected,
    verifier_receipt,
)
from ohos_build import APP, LOCK, environment, require, sha
from source_archive import Sources, canonical, digest, read_file
from source_embeds import collect_embeds
from source_sbom import sbom

ROOT = APP.parents[1]
BUILD = APP / "build"
OUT = BUILD / "openharmony-sources"
FILENAME = "ownmesh-harmony-native-sources.zip"
TOOLS = (
    "native-lock.json",
    "embedded-lock.json",
    "source_embeds.py",
    "check-kernel.py",
    "check-native-abi.py",
    "ohos_build.py",
    "kernel-check/napi.cpp",
    "kernel-check/Index.d.ts",
    "native-smoke/version.cpp",
    "native-smoke/Index.d.ts",
    "native_closure.py",
    "rebuild-native.py",
    "source_archive.py",
    "source_sbom.py",
    "native_sources.py",
    "native-source.md",
)


def upstream(bundle, reference):
    pin = LOCK["harmony_graph"]
    for name in (
        "core/go.mod",
        "core/go.sum",
        "LICENSE",
        "THIRD_PARTY_NOTICES.md",
        "licenses/go.LICENSE",
        "licenses/sing-box.LICENSE",
    ):
        data = subprocess.check_output(
            [
                "git",
                "--no-optional-locks",
                "-C",
                reference,
                "show",
                pin["commit"] + ":" + name,
            ]
        )
        if name.startswith("core/"):
            require(digest(data) == pin["blobs"][Path(name).name], "graph drift")
        bundle.add("reference/" + name, data)


def notices(bundle, hap, role, modules):
    # Recover only validated notice texts. Do not copy arbitrary HAP resources,
    # app data, the APK/HAP itself, or binaries into the archive.
    base = "resources/rawfile/licenses/"
    files = {
        "LICENSE": bundle.files["LICENSE"],
        "Go-LICENSE.txt": bundle.files["runtime/LICENSE"],
    }
    labels = []
    for i, (row, texts) in enumerate(sorted(modules.items())):
        names = []
        for j, (name, data) in enumerate(
            sorted(texts.items(), key=lambda item: item[0].lower())
        ):
            file = f"dependency-{i}-{j}.txt"
            files[file] = data
            names.append(f"{file} ({name})")
        labels.append(" ".join(row) + ": " + ", ".join(names))
    manifest = hap.read(base + "Dependencies.txt")
    intro = [
        "OwnMesh local diagnostic. No distribution or signing artifacts.",
        "See apps/harmony/entry/src/main/cpp/README.md for sources and version pins.",
        "Go runtime from "
        + LOCK["ohos_go"]["repository"]
        + " "
        + LOCK["ohos_go"]["commit"],
    ]
    require(
        manifest.decode().splitlines() == intro + labels,
        "packaged notice mapping differs",
    )
    files["Dependencies.txt"] = ("\n".join(intro + labels) + "\n").encode()
    require(
        sorted(
            p[len(base) :]
            for p in hap.namelist()
            if p.startswith(base) and not p.endswith("/")
        )
        == sorted(files),
        "packaged notices differ",
    )
    for file, data in files.items():
        if file != "Dependencies.txt":
            require(hap.read(base + file) == data, "packaged license drift")
        bundle.add(f"notices/{role}/{file}", data)


def snapshot(go, env, role, cwd, bundle, std):
    kernel = role == "kernel-check"
    directory = BUILD / ("openharmony-kernel" if kernel else "openharmony-verifier")
    hap = directory / f"ownmesh-{role}-unsigned.hap"
    libs = (
        ("libownmeshcheck.so", "libownmeshcheck_napi.so")
        if kernel
        else ("libmeshremote.so", "libownmeshremote.so")
    )
    result = {"hap_sha256": sha(hap), "targets": {}}
    rows = []
    with zipfile.ZipFile(hap) as package:
        require(
            sorted(n for n in package.namelist() if n.endswith(".so"))
            == sorted(f"libs/{target}/{name}" for target in TARGETS for name in libs),
            "unexpected packaged ELF inventory",
        )
        for target, arch in TARGETS.items():
            base = directory / target
            core, shim = (base / name for name in libs)
            deps = linked(go, core, env, arch, role)
            packages = selected(go, env, cwd, role, arch, deps)
            rows.extend(packages)
            if kernel:
                report = {
                    "target": target,
                    "sha256": sha(core),
                    "napi_sha256": sha(shim),
                    "go_sha256": sha(go),
                    "toolchain": LOCK["ohos_go"],
                    "sdk": LOCK["windows_amd64_ndk"],
                    "graph": LOCK["harmony_graph"],
                    "libbox": LOCK["libbox"],
                    "dependencies": [list(row) for row in deps],
                    "inputs": {
                        p.name: sha(p)
                        for p in [*cwd.iterdir(), APP / "tools/kernel-check/napi.cpp"]
                    },
                }
            else:
                report = verifier_receipt(go, core, shim, cwd, packages)
            require(
                report == json.loads(read_file(base / "sources.json", base)),
                "build inputs changed, rebuild both diagnostics",
            )
            hashes = {name: sha(base / name) for name in libs}
            for name in libs:
                require(
                    digest(package.read(f"libs/{target}/{name}")) == hashes[name],
                    "packaged ELF mismatch",
                )
            result["targets"][target] = {
                "elf": hashes,
                "core": libs[0],
                "dependencies": deps,
            }
        modules = collect(bundle, go, env, cwd, role, rows, std)
        notices(bundle, package, role, modules)
    return result


def assemble(args, work):
    ndk = args.sdk / "default/openharmony/native"
    go, env = environment(args.ohos_go, ndk, BUILD / "ohos-work")
    kernel = work / "staged"
    kernel.mkdir()
    runpy.run_path(str(APP / "tools/check-kernel.py"))["stage"](args.reference, kernel)
    bundle = Sources([Path.home(), ROOT, args.reference, args.ohos_go, args.sdk])
    for name in ("LICENSE", "packages/remote-go/include/ownmesh.h"):
        bundle.add(name, read_file(ROOT / name, ROOT))
    for name in TOOLS:
        bundle.add("apps/harmony/tools/" + name, read_file(APP / "tools" / name, APP))
    bundle.add("README.md", bundle.files["apps/harmony/tools/native-source.md"])
    for name in ("exports.map", "host.go"):
        bundle.add("kernel/" + name, read_file(kernel / name, kernel))
    upstream(bundle, args.reference)
    bundle.add("runtime/LICENSE", read_file(args.ohos_go / "LICENSE", args.ohos_go))
    std = {}
    inputs = {"go_sha256": sha(go)}
    for role, cwd in (
        ("verifier", ROOT / "packages/remote-go"),
        ("kernel-check", kernel),
    ):
        inputs[role] = snapshot(go, env, role, cwd, bundle, std)
    runtime(bundle, args.ohos_go, std)
    inputs["embedded"] = collect_embeds(
        bundle, OUT / "inputs", inputs["kernel-check"]["targets"]
    )
    bundle.add("SOURCE.json", canonical(inputs))
    bundle.add("SBOM.cdx.json", canonical(sbom(inputs)))
    return bundle


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--ohos-go", required=True, type=Path)
    cli.add_argument("--reference", required=True, type=Path)
    cli.add_argument("--sdk", required=True, type=Path)
    cli.add_argument(
        "--verify", metavar="SHA256", help="independent trusted digest of existing ZIP"
    )
    cli.add_argument(
        "--rebuild",
        action="store_true",
        help="rebuild the ELF files in a temporary tree",
    )
    args = cli.parse_args()
    os.environ.update(
        GOPROXY="off",
        GOSUMDB="off",
        GONOPROXY="none",
        GOVCS="*:off",
        GIT_NO_LAZY_FETCH="1",
    )
    require(
        BUILD.resolve() == BUILD and OUT.resolve() == OUT, "redirected build output"
    )
    OUT.mkdir(exist_ok=True)
    path = OUT / FILENAME
    with tempfile.TemporaryDirectory(dir=BUILD, prefix="src-") as temporary:
        work = Path(temporary)
        bundle = assemble(args, work)
        source = path if args.verify else work / FILENAME
        if args.verify:
            value = args.verify
        else:
            bundle.write(source)
            value = sha(source)
        bundle.verify(source, value)
        if args.rebuild:
            root = work / "replay"
            root.mkdir()
            with zipfile.ZipFile(source) as archive:
                for name, data in {
                    **bundle.files,
                    "SHA256SUMS": bundle.index(),
                }.items():
                    require(archive.read(name) == data, "replay input changed")
                    dest = root / name
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    dest.write_bytes(data)
            subprocess.run(
                [
                    sys.executable,
                    "-B",
                    root / "apps/harmony/tools/rebuild-native.py",
                    "--ohos-go",
                    args.ohos_go.resolve(),
                    "--sdk",
                    args.sdk.resolve(),
                ],
                check=True,
                cwd=root,
                timeout=1800,
            )
        if not args.verify:
            source.replace(path)
            for name, data in (
                ("SBOM.cdx.json", bundle.files["SBOM.cdx.json"]),
                ("SHA256SUMS", f"{value}  {FILENAME}\n".encode()),
            ):
                tmp = work / name
                tmp.write_bytes(data)
                tmp.replace(OUT / name)
        print(
            f"{FILENAME} {len(bundle.files) + 1} files {path.stat().st_size} bytes sha256={value}"
        )


if __name__ == "__main__":
    main()
