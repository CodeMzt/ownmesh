# SPDX-License-Identifier: GPL-3.0-or-later
"""Stage and audit an unsigned arm64-v8a HarmonyOS tablet VPN trial HAP project."""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from kernel_case import zip_hash  # noqa: E402
from ohos_build import APP, LOCK, inspect_arm_tls, inspect_elf, require, sha  # noqa: E402

REPO = APP.parents[1]
SIGN_EXT = (".sign", ".sf", ".rsa", ".dsa", ".ec", ".p7b", ".cer", ".p12", ".jks", ".csr")
ABI = "arm64-v8a"
VERIFIER_LIBS = ("libmeshremote.so", "libownmeshremote.so")
VPN_LIBS = ("libownmeshvpn.so", "libownmeshvpn_napi.so")
ALL_LIBS = VERIFIER_LIBS + VPN_LIBS
EXPECTED_NATIVE = {f"libs/{ABI}/{name}" for name in ALL_LIBS}
VPN_NAPI_SRC = APP / "tools/vpn-napi"
VPN_DEP = "libownmeshvpn_napi.so"
VPN_TYPES_REL = Path("src/main/cpp/types/libownmeshvpn_napi")
FLAG_OLD = "export const VPN_RUNTIME_LINKED: boolean = false;"
FLAG_NEW = "export const VPN_RUNTIME_LINKED: boolean = true;"


def _assert_unsigned_project(root: Path) -> None:
    _assert_unsigned_tree(root)
    bp_path = root / "build-profile.json5"
    if bp_path.is_file():
        bp = json.loads(bp_path.read_text(encoding="utf-8"))
        require(not bp.get("app", {}).get("signingConfigs"), "project has signingConfigs")
        require(not any("signingConfig" in p for p in bp.get("app", {}).get("products", [])), "product signed")


def _assert_unsigned_tree(root: Path) -> None:
    for entry in root.rglob("*"):
        low = entry.name.lower()
        require(not low.endswith(SIGN_EXT), f"forbidden signing/key file: {entry.name}")


def _audit_vpn_elf(readelf: Path, data: bytes, name: str, tmp: Path) -> None:
    path = tmp / name
    path.write_bytes(data)
    if name == "libownmeshvpn.so":
        info = inspect_elf(readelf, path, "AArch64", {"libc.so", "libnet_connection.so"})
        exports = sorted(re.findall(r"\bFUNC\s+GLOBAL\s+DEFAULT\s+\d+\s+(\w+)\s*$", info, re.M))
        require(exports == ["ownmesh_vpn_start", "ownmesh_vpn_stop"], f"bad vpn exports: {exports}")
        inspect_arm_tls(readelf, path)
    elif name == "libownmeshvpn_napi.so":
        info = inspect_elf(readelf, path, "AArch64", {"libace_napi.z.so", "libownmeshvpn.so", "libc.so"})
        imps = set(re.findall(r"\bUND\s+(\w+)\s*$", info, re.M))
        needed = {"ownmesh_vpn_start", "ownmesh_vpn_stop", "napi_module_register", "napi_create_async_work"}
        require(needed <= imps and "(INIT_ARRAY)" in info, f"bad vpn napi imports: {sorted(imps)}")


def _write_vpn_notices(lic_dir: Path, vpn_report: dict) -> dict[str, str]:
    require((REPO / "LICENSE").is_file(), "missing repo LICENSE")
    shutil.copyfile(REPO / "LICENSE", lic_dir / "VPN-LICENSE")
    (lic_dir / "VPN-SOURCES.json").write_text(json.dumps(vpn_report, indent=2) + "\n", encoding="utf-8")
    lines = [
        "OwnMesh HarmonyOS tablet VPN trial runtime (unsigned, arm64-v8a only).",
        f"License: GPL-3.0-or-later (see VPN-LICENSE and upstream notices).",
        f"sing-box {LOCK['libbox']['module']} {LOCK['libbox']['tag']} ({LOCK['libbox']['sum']})",
        f"Harmony platform graph: {LOCK['harmony_graph']['repository']} {LOCK['harmony_graph']['commit']}",
        f"OpenHarmony Go toolchain: {LOCK['ohos_go']['repository']} {LOCK['ohos_go']['commit']}",
        "Patched isolated modules: sing-box, gvisor, sing-tun (see VPN-SOURCES.json).",
    ]
    (lic_dir / "VPN-Dependencies.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return {p.name: sha(p) for p in sorted(lic_dir.iterdir()) if p.is_file()}


def stage(project: Path, out_dir: Path, vpn_lib_dir: Path, vpn_napi_dir: Path, readelf: Path | None) -> Path:
    src = project.resolve()
    dst = out_dir.resolve()
    repo_root = REPO.resolve()
    require(src.is_dir(), f"missing project dir: {src}")
    require(dst != repo_root and not dst.is_relative_to(repo_root), "--out-dir must be outside repository")
    require(not dst.exists(), f"--out-dir already exists: {dst}")
    _assert_unsigned_project(src)

    core_so = vpn_lib_dir / ABI / "libownmeshvpn.so"
    napi_so = vpn_napi_dir / ABI / "libownmeshvpn_napi.so"
    report_path = vpn_lib_dir / ABI / "sources.json"
    require(core_so.is_file() and report_path.is_file(), f"missing {core_so} or sources.json")
    require(napi_so.is_file(), f"missing {napi_so}")
    vpn_report = json.loads(report_path.read_text(encoding="utf-8"))
    require(sha(core_so) == vpn_report.get("sha256"), "libownmeshvpn.so digest drift")
    sources = APP / "tools/vpn-runtime"
    inputs = {name: sha(sources / name) for name in ("native.go", "network_ohos.go", "runtime.go")}
    require(vpn_report.get("inputs") == inputs, "VPN runtime sources changed, rebuild before staging")
    for name in ("Index.d.ts", "VpnPlatform.ets", "OwnMeshVpnAbility.ets"):
        require((VPN_NAPI_SRC / name).is_file(), f"missing {VPN_NAPI_SRC / name}")

    if readelf is not None:
        with tempfile.TemporaryDirectory(prefix="vpn-elf-") as tmp:
            _audit_vpn_elf(readelf, core_so.read_bytes(), "libownmeshvpn.so", Path(tmp))
            _audit_vpn_elf(readelf, napi_so.read_bytes(), "libownmeshvpn_napi.so", Path(tmp))

    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(src, dst)
    try:
        root_bp = json.loads((dst / "build-profile.json5").read_text(encoding="utf-8"))
        require(not root_bp.get("app", {}).get("signingConfigs"), "project has signingConfigs")
        require(not any("signingConfig" in p for p in root_bp.get("app", {}).get("products", [])), "product signed")

        entry = dst / "entry"
        entry_bp_path = entry / "build-profile.json5"
        entry_bp = json.loads(entry_bp_path.read_text(encoding="utf-8"))
        build_opt = entry_bp.setdefault("buildOption", {})
        native_lib = build_opt.setdefault("nativeLib", {})
        native_lib["filter"] = {"excludes": ["**/x86_64/**"]}
        entry_bp_path.write_text(json.dumps(entry_bp, indent=2) + "\n", encoding="utf-8")

        x86_dir = entry / "libs/x86_64"
        if x86_dir.exists():
            shutil.rmtree(x86_dir)
        arm_dir = entry / "libs" / ABI
        require(all((arm_dir / lib).is_file() for lib in VERIFIER_LIBS), "missing standard verifier libs")
        shutil.copyfile(core_so, arm_dir / "libownmeshvpn.so")
        shutil.copyfile(napi_so, arm_dir / "libownmeshvpn_napi.so")

        types_dir = entry / VPN_TYPES_REL
        types_dir.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(VPN_NAPI_SRC / "Index.d.ts", types_dir / "Index.d.ts")
        (types_dir / "oh-package.json5").write_text(
            json.dumps(
                {"name": VPN_DEP, "types": "./Index.d.ts", "version": "1.0.0", "description": "OwnMesh VPN NAPI bridge"},
                indent=2,
            ) + "\n",
            encoding="utf-8",
        )
        pkg_path = entry / "oh-package.json5"
        pkg = json.loads(pkg_path.read_text(encoding="utf-8"))
        deps = pkg.setdefault("dependencies", {})
        require("libownmeshremote.so" in deps, "missing standard bootstrap verifier dependency")
        deps[VPN_DEP] = f"file:./{VPN_TYPES_REL.as_posix()}"
        pkg_path.write_text(json.dumps(pkg, indent=2) + "\n", encoding="utf-8")

        vpn_dir = entry / "src/main/ets/vpn"
        vpn_dir.mkdir(parents=True, exist_ok=True)
        for name in ("VpnPlatform.ets", "OwnMeshVpnAbility.ets"):
            shutil.copyfile(VPN_NAPI_SRC / name, vpn_dir / name)

        build_info_path = entry / "src/main/ets/services/BuildInfo.ets"
        info_text = build_info_path.read_text(encoding="utf-8")
        require(info_text.count(FLAG_OLD) == 1, "BuildInfo.ets missing unique VPN_RUNTIME_LINKED = false")
        build_info_path.write_text(info_text.replace(FLAG_OLD, FLAG_NEW, 1), encoding="utf-8")

        lic_dir = entry / "src/main/resources/rawfile/licenses"
        require((lic_dir / "LICENSE").is_file(), "missing base LICENSE in project")
        licenses = _write_vpn_notices(lic_dir, vpn_report)
        manifest = {
            "abi": ABI,
            "native": {f"libs/{ABI}/{n}": sha(arm_dir / n) for n in ALL_LIBS},
            "licenses": licenses,
            "files": {
                "Index.d.ts": sha(types_dir / "Index.d.ts"),
                "oh-package.json5": sha(pkg_path),
                "BuildInfo.ets": sha(build_info_path),
                "VpnPlatform.ets": sha(vpn_dir / "VpnPlatform.ets"),
                "OwnMeshVpnAbility.ets": sha(vpn_dir / "OwnMeshVpnAbility.ets"),
            },
        }
        (dst / "stage-manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        _assert_unsigned_tree(dst)
        return dst
    except BaseException:
        shutil.rmtree(dst, ignore_errors=True)
        raise


def verify_hap(hap_path: Path, manifest_path: Path | None, readelf: Path | None) -> None:
    hap_path = hap_path.resolve()
    require(hap_path.is_file(), f"missing HAP: {hap_path}")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8")) if manifest_path else None
    with zipfile.ZipFile(hap_path) as hap:
        names = hap.namelist()
        require(len(names) == len(set(names)), "duplicate ZIP entries")
        name_set = set(names)
        for name in names:
            low = name.lower()
            require(not low.endswith(SIGN_EXT), f"signing entry: {name}")
        require({"module.json", "resources.index", "ets/modules.abc"} <= name_set, "missing core HAP entries")
        native = {n for n in names if n.endswith(".so")}
        require(native == EXPECTED_NATIVE, f"unexpected .so set: {sorted(native)}")
        if manifest is not None:
            for rel, expected_sha in manifest["native"].items():
                require(zip_hash(hap, rel) == expected_sha, f"native hash mismatch: {rel}")
            actual_lic = {
                n.removeprefix("resources/rawfile/licenses/")
                for n in names
                if n.startswith("resources/rawfile/licenses/") and not n.endswith("/")
            }
            require(actual_lic == set(manifest["licenses"]), "license set mismatch")
            for name, expected_sha in manifest["licenses"].items():
                require(zip_hash(hap, "resources/rawfile/licenses/" + name) == expected_sha, f"license hash mismatch: {name}")
        else:
            for item in ("LICENSE", "Go-LICENSE.txt", "Dependencies.txt", "VPN-LICENSE", "VPN-SOURCES.json", "VPN-Dependencies.txt"):
                require(f"resources/rawfile/licenses/{item}" in name_set, f"missing license {item}")
        mod = json.loads(hap.read("module.json"))
        require(mod.get("app", {}).get("bundleName") == "test.ownmesh.app", "bundleName")
        vpn = next((e for e in mod.get("module", {}).get("extensionAbilities", []) if e.get("name") == "OwnMeshVpnAbility"), None)
        require(vpn is not None and vpn.get("type") == "vpn" and vpn.get("exported") is False, "VPN extension")
        abc = hap.read("ets/modules.abc")
        for token in (b"libownmeshremote.so", b"trustVerifyBundle", b"engineVersion", b"libownmeshvpn_napi.so"):
            require(token in abc, f"missing {token.decode()} in ets/modules.abc")
        if readelf is not None:
            with tempfile.TemporaryDirectory(prefix="hap-vpn-elf-") as tmp:
                for lib in VPN_LIBS:
                    _audit_vpn_elf(readelf, hap.read(f"libs/{ABI}/{lib}"), lib, Path(tmp))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project", type=Path, help="Unsigned standard DevEco project exported by build-standard-hap.py")
    parser.add_argument("--out-dir", type=Path, help="Fresh output directory outside the repository")
    parser.add_argument("--vpn-lib-dir", type=Path, default=APP / "build/vpn-runtime")
    parser.add_argument("--vpn-napi-dir", type=Path, default=APP / "build/vpn-runtime")
    studio = os.environ.get("DEVECO_STUDIO_HOME", "").strip()
    default_sdk = Path(os.environ["DEVECO_SDK_HOME"]) if os.environ.get("DEVECO_SDK_HOME", "").strip() else (Path(studio) / "sdk" if studio else None)
    parser.add_argument("--sdk", type=Path, default=default_sdk)
    parser.add_argument("--verify", type=Path, help="Verify unsigned hvigor HAP output")
    parser.add_argument("--manifest", type=Path, help="stage-manifest.json produced during staging")
    args = parser.parse_args()

    elf_name = "llvm-readelf.exe" if os.name == "nt" else "llvm-readelf"
    readelf = args.sdk.resolve() / "default/openharmony/native/llvm/bin" / elf_name if args.sdk else None
    readelf = readelf if readelf and readelf.is_file() else None

    if args.verify is not None:
        verify_hap(args.verify, args.manifest, readelf)
        print(f"Verified arm64-v8a VPN trial HAP: {args.verify} (sha256={sha(args.verify)})")
        return

    if args.project is None or args.out_dir is None:
        parser.error("--project and --out-dir are required for staging")
    dest = stage(args.project, args.out_dir, args.vpn_lib_dir.resolve(), args.vpn_napi_dir.resolve(), readelf)
    print(f"Staged unsigned arm64-v8a VPN project: {dest} (manifest={dest / 'stage-manifest.json'})")


if __name__ == "__main__":
    main()
