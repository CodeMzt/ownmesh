# SPDX-License-Identifier: GPL-3.0-or-later
"""Stage, build, and audit the standard unsigned HAP with the narrow verifier."""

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
from kernel_case import notices, stage_project, verify_packages, zip_hash  # noqa: E402
from ohos_build import inspect_elf, require, sha  # noqa: E402

APP = Path(__file__).resolve().parents[1]
REPO = APP.parents[1]
BUILD = APP / "build"
VERIFIER_DIR = BUILD / "openharmony-verifier"
ABIS = {"arm64-v8a": "AArch64", "x86_64": "Advanced Micro Devices X86-64"}
LIBS = ("libmeshremote.so", "libownmeshremote.so")
EXPECTED_NATIVE = {f"libs/{abi}/{name}" for abi in ABIS for name in LIBS}
PERMISSIONS = {
    "ohos.permission.CAMERA",
    "ohos.permission.GET_NETWORK_INFO",
    "ohos.permission.INTERNET",
}
SIGN_EXT = (".sf", ".rsa", ".dsa", ".ec", ".p7b", ".cer", ".p12", ".jks", ".csr")
HEADER = "OwnMesh standard unsigned HAP (offline bootstrap verifier)."
DEP = {"libownmeshremote.so": "file:./src/main/cpp/types/libownmeshremote-verifier"}
TYPES = APP / "entry/src/main/cpp/types/libownmeshremote-verifier/Index.d.ts"


def _audit_elf(readelf, data, abi, name, tmp):
    path = tmp / abi / name
    path.parent.mkdir(exist_ok=True)
    path.write_bytes(data)
    deps = {"libc.so"} if name == LIBS[0] else {"libace_napi.z.so", LIBS[0], "libc.so"}
    info = inspect_elf(readelf, path, ABIS[abi], deps)
    if name == LIBS[0]:
        syms = set(re.findall(r"\bFUNC\s+GLOBAL\s+DEFAULT\s+\d+\s+(mesh_\w+)\s*$", info, re.M))
        require({"mesh_version", "mesh_verify_bundle", "mesh_free"} <= syms, f"exports {abi}")
    else:
        imps = set(re.findall(r"\bUND\s+(\w+)\s*$", info, re.M))
        needed = {"mesh_version", "mesh_verify_bundle", "mesh_free", "napi_module_register", "napi_define_properties"}
        require(needed <= imps and "(INIT_ARRAY)" in info, f"imports {abi}")


def verify_standard_hap(hap_path, *, verifier_dir=None, expected_licenses=None, repo_license=None, readelf=None):
    """Fail closed unless hap_path is a valid unsigned standard HAP with verifier."""
    hap_path = Path(hap_path)
    require(hap_path.is_file(), f"missing HAP: {hap_path}")
    with zipfile.ZipFile(hap_path) as hap:
        names = hap.namelist()
        require(len(names) == len(set(names)), "duplicate ZIP entries")
        name_set = set(names)
        for name in names:
            low = name.lower()
            require(not (low.startswith("meta-inf/") and low.endswith(SIGN_EXT)), f"signing entry {name}")
            require(not low.endswith((".p12", ".jks", ".csr", ".p7b", ".cer")), f"signing file {name}")
        require({"module.json", "resources.index", "ets/modules.abc"} <= name_set, "missing core HAP entries")

        manifest = json.loads(hap.read("module.json"))
        mod = manifest.get("module", {})
        require(manifest.get("app", {}).get("bundleName") == "test.ownmesh.app", "bundleName")
        require(mod.get("name") == "entry" and mod.get("type") == "entry", "module identity")
        entry = next((a for a in mod.get("abilities", []) if a.get("name") == "EntryAbility"), None)
        require(entry is not None, "EntryAbility missing")
        uris = [u for s in entry.get("skills", []) for u in s.get("uris", [])]
        require(any(u.get("scheme") == "ownmesh" and u.get("host") == "join" and u.get("path") == "v1" for u in uris), "deep link")
        vpn = next((e for e in mod.get("extensionAbilities", []) if e.get("name") == "OwnMeshVpnAbility"), None)
        require(vpn is not None and vpn.get("type") == "vpn" and vpn.get("exported") is False, "VPN extension")
        require({p.get("name") for p in mod.get("requestPermissions", [])} == PERMISSIONS, "permissions")

        if verifier_dir is not None:
            expected = {n: sha(Path(verifier_dir) / Path(n).relative_to("libs")) for n in EXPECTED_NATIVE}
            verify_packages(hap, expected, expected_licenses)
        else:
            native = [n for n in names if n.endswith(".so")]
            require(set(native) == EXPECTED_NATIVE and len(native) == len(EXPECTED_NATIVE), "unexpected .so set")
            verify_packages(hap, {n: zip_hash(hap, n) for n in native}, expected_licenses)

        with tempfile.TemporaryDirectory(prefix="hap-elf-") as tmp:
            for name in sorted(EXPECTED_NATIVE):
                data = hap.read(name)
                require(b"ownmesh-rfbfixture-transport-tcp-v1" not in data and b"rfbfixture" not in data, f"fixture in {name}")
                if readelf is not None:
                    _, abi, lib = Path(name).parts
                    _audit_elf(readelf, data, abi, lib, Path(tmp))

        abc = hap.read("ets/modules.abc")
        for token in (b"libownmeshremote.so", b"trustVerifyBundle", b"engineVersion"):
            require(token in abc, f"missing {token.decode()} in ets/modules.abc")
        require(b"frame OK seq=" not in abc, "fixture page leaked")
        lic = "resources/rawfile/licenses/LICENSE"
        require(lic in name_set, "LICENSE missing")
        if repo_license is not None:
            require(zip_hash(hap, lic) == sha(Path(repo_license)), "LICENSE mismatch")
        if expected_licenses is None:
            for item in ("Go-LICENSE.txt", "Dependencies.txt"):
                require(f"resources/rawfile/licenses/{item}" in name_set, f"{item} missing")


def stage_standard(project, verifier_dir, go_home):
    entry = stage_project(project)
    cfg = json.loads((entry / "build-profile.json5").read_text(encoding="utf8"))
    require(cfg.get("buildOption", {}).get("externalNativeOptions") is None, "externalNativeOptions")
    require(cfg.get("buildOption", {}).get("nativeLib", {}).get("debugSymbol", {}).get("strip") is False, "strip enabled")
    pkg = json.loads((entry / "oh-package.json5").read_text(encoding="utf8"))
    require(pkg.get("dependencies") == DEP, "unexpected entry dependencies")
    require(TYPES.read_bytes() == (APP / "tools/native-smoke/Index.d.ts").read_bytes(), "verifier type drift")
    for abi in ABIS:
        dest = entry / "libs" / abi
        dest.mkdir(parents=True)
        for name in LIBS:
            shutil.copyfile(verifier_dir / abi / name, dest / name)
    return notices(entry, go_home, verifier_dir, tuple(ABIS), header=HEADER)


def _audit_prebuilt(verifier_dir, readelf):
    with tempfile.TemporaryDirectory(prefix="prebuilt-elf-") as tmp:
        for abi in ABIS:
            report_path = Path(verifier_dir) / abi / "sources.json"
            require(report_path.is_file(), f"missing sources.json for {abi}")
            report = json.loads(report_path.read_text(encoding="utf8"))
            for name, key in ((LIBS[0], "sha256"), (LIBS[1], "napi_sha256")):
                src = Path(verifier_dir) / abi / name
                require(src.is_file(), f"missing prebuilt {abi}/{name}")
                require(sha(src) == report.get(key), f"prebuilt digest drift {abi}/{name}")
                data = src.read_bytes()
                require(b"ownmesh-rfbfixture-transport-tcp-v1" not in data and b"rfbfixture" not in data, f"fixture in {abi}/{name}")
                if readelf is not None:
                    _audit_elf(readelf, data, abi, name, Path(tmp))


def export_project(export_dir, verifier_dir, go_home, readelf):
    dest = Path(export_dir).resolve()
    repo_root = REPO.resolve()
    require(dest != repo_root and not dest.is_relative_to(repo_root), "export dir must be outside repository")
    require(not dest.exists(), f"export dir already exists: {dest}")
    _audit_prebuilt(verifier_dir, readelf)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.mkdir(exist_ok=False)
    try:
        licenses = stage_standard(dest, Path(verifier_dir), Path(go_home).resolve())
    except BaseException:
        shutil.rmtree(dest, ignore_errors=True)
        raise
    return dest, licenses


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ohos-go", type=Path)
    parser.add_argument("--sdk", type=Path)
    parser.add_argument("--out", type=Path, default=APP / "entry/build/default/outputs/default/entry-default-unsigned.hap")
    parser.add_argument("--verify", type=Path)
    parser.add_argument("--export-dir", type=Path, help="Export a fresh DevEco project outside the repository for local auto-signing")
    parser.add_argument("--verifier-dir", type=Path, default=VERIFIER_DIR)
    args = parser.parse_args()

    studio = os.environ.get("DEVECO_STUDIO_HOME", "").strip()
    sdk = args.sdk or (Path(os.environ["DEVECO_SDK_HOME"]) if os.environ.get("DEVECO_SDK_HOME", "").strip() else (Path(studio) / "sdk" if studio else None))
    elf_name = "llvm-readelf.exe" if os.name == "nt" else "llvm-readelf"
    readelf = sdk / "default/openharmony/native/llvm/bin" / elf_name if sdk else None
    readelf = readelf if readelf and readelf.is_file() else None

    if args.verify is not None:
        vdir = args.verifier_dir if args.verifier_dir.is_dir() else None
        verify_standard_hap(args.verify, verifier_dir=vdir, repo_license=REPO / "LICENSE", readelf=readelf)
        print(f"Verified standard unsigned HAP: {args.verify} ({args.verify.stat().st_size} bytes, sha256={sha(args.verify)})")
        return

    if args.ohos_go is None:
        parser.error("--ohos-go is required")
    if args.export_dir is not None:
        dest, licenses = export_project(args.export_dir, args.verifier_dir, args.ohos_go, readelf)
        print(f"Exported DevEco project: {dest} (abis={','.join(ABIS)}, licenses={len(licenses)}, signingConfigs=[])")
        return
    require(sdk is not None and (sdk / "default").is_dir(), "pass --sdk or set DEVECO_STUDIO_HOME / DEVECO_SDK_HOME")
    studio = studio or str(sdk.resolve().parent)
    require((Path(studio) / "jbr").is_dir(), "set DEVECO_STUDIO_HOME to DevEco Studio")
    ps = shutil.which("pwsh") or shutil.which("powershell")
    require(bool(ps), "PowerShell required")

    subprocess.run([sys.executable, "-B", str(APP / "tools/check-native-abi.py"), "--sdk", str(sdk.resolve()), "--ohos-go", str(args.ohos_go.resolve())], check=True)
    BUILD.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="standard-hap-", dir=BUILD) as tmp:
        project = Path(tmp)
        require(project.resolve().parent == BUILD.resolve(), "invalid staging dir")
        licenses = stage_standard(project, VERIFIER_DIR, args.ohos_go.resolve())
        env = dict(os.environ, DEVECO_STUDIO_HOME=studio, DEVECO_SDK_HOME=str(sdk.resolve()), OWNMESH_HAP_OUT="")
        subprocess.run([ps, "-NoProfile", "-File", str(project / "tools/build-hap.ps1"), "-Staged", "-StudioHome", studio, "-SdkHome", str(sdk.resolve())], cwd=project, env=env, check=True)
        built = project / "entry/build/default/outputs/default/entry-default-unsigned.hap"
        verify_standard_hap(built, verifier_dir=VERIFIER_DIR, expected_licenses=licenses, repo_license=REPO / "LICENSE", readelf=readelf)
        args.out.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(built, args.out)
        require(sha(args.out) == sha(built), "copied HAP mismatch")
    print(f"Built & verified standard unsigned HAP: {args.out} ({args.out.stat().st_size} bytes, sha256={sha(args.out)}, abis={','.join(ABIS)}, licenses={len(licenses)})")


if __name__ == "__main__":
    main()
