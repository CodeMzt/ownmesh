# SPDX-License-Identifier: GPL-3.0-or-later
"""Stage and audit an unsigned single-ABI HarmonyOS VPN trial HAP project."""

import argparse
import json
import os
import re
import shutil
import sys
import tempfile
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from kernel_case import zip_hash
from ohos_build import APP, LOCK, VPN_TARGETS, inspect_vpn_tls, inspect_elf, require, sha

REPO = APP.parents[1]
SIGN_EXT = (".sign", ".sf", ".rsa", ".dsa", ".ec", ".p7b", ".cer", ".p12", ".jks", ".csr")
DEFAULT_ABI = "arm64-v8a"
VERIFIER_LIBS = ("libmeshremote.so", "libownmeshremote.so")
REMOTE_LIBS = ("libmeshremote.so", "libownmeshremote.so", "libc++_shared.so")
VPN_LIBS = ("libownmeshvpn.so", "libownmeshvpn_napi.so")
ALL_LIBS = VERIFIER_LIBS + VPN_LIBS
VPN_NAPI_SRC = APP / "tools/vpn-napi"
REMOTE_TYPES_SRC = APP / "entry/src/main/cpp/types/libownmeshremote"
REMOTE_TYPES_REL = Path("src/main/cpp/types/libownmeshremote")
REMOTE_VERIFIER_DEP = "file:./src/main/cpp/types/libownmeshremote-verifier"
REMOTE_DEP_VAL = f"file:./{REMOTE_TYPES_REL.as_posix()}"
VPN_DEP = "libownmeshvpn_napi.so"
VPN_TYPES_REL = Path("src/main/cpp/types/libownmeshvpn_napi")
FLAG_OLD = "export const VPN_RUNTIME_LINKED: boolean = false;"
FLAG_NEW = "export const VPN_RUNTIME_LINKED: boolean = true;"
FIXTURE_MARKER = b"ownmesh-rfbfixture-transport-tcp-v1"
BOOTSTRAP_IMPORT_ANCHOR = "import { BootstrapVerifier } from '../core/locatorTrust';"
BOOTSTRAP_VER_OLD = "return native.engineVersion();"
BOOTSTRAP_VER_NEW = "return native.engineVersion !== undefined ? native.engineVersion() : null;"
BOOTSTRAP_SYNC_OLD = "return native.trustVerifyBundle(raw, locatorFingerprint, nowMs);"
BOOTSTRAP_SYNC_NEW = "return native.trustVerifyBundleSync !== undefined ? native.trustVerifyBundleSync(raw, locatorFingerprint, nowMs) : null;"
BOOTSTRAP_EXPORT_ANCHOR = "export function getBootstrapVerifier(): BootstrapVerifier | null {"
REMOTE_CORE_EXPORTS = {
    "mesh_version", "mesh_free", "mesh_open", "mesh_call", "mesh_set_callback",
    "mesh_poll_frame", "mesh_copy_frame", "mesh_close", "mesh_engine_destroy",
    "mesh_verify_bundle", "mesh_verify_inventory", "mesh_transfer_file",
}
REMOTE_ADAPTER_SNIPPET = """import { NapiNativeBridge, OwnMeshNativeModule, setNativeBridge } from './NativeBridge';

class NativeModuleAdapter implements OwnMeshNativeModule {
  engineInfo(): string { return native.engineInfo(); }
  trustVerifyBundle(rawJson: string, expectedFingerprintHex: string, nowMs: number): Promise<string> {
    return native.trustVerifyBundle(rawJson, expectedFingerprintHex, nowMs);
  }
  trustVerifyInventory(rawJson: string, trustStateJson: string, nowMs: number): Promise<string> {
    return native.trustVerifyInventory(rawJson, trustStateJson, nowMs);
  }
  trustSignPairingChallenge(message: string): Promise<string> {
    return native.trustSignPairingChallenge(message);
  }
  remoteOpen(requestJson: string): Promise<string> { return native.remoteOpen(requestJson); }
  remoteClose(sessionId: string): Promise<string> { return native.remoteClose(sessionId); }
  remoteSetPixelFormatCanonical(sessionId: string): Promise<string> {
    return native.remoteSetPixelFormatCanonical(sessionId);
  }
  remoteOfferEncodings(sessionId: string, encodings: number[]): Promise<string> {
    return native.remoteOfferEncodings(sessionId, encodings);
  }
  remoteSetRequestedCadence(sessionId: string, updatesPerSecond: number): Promise<string> {
    return native.remoteSetRequestedCadence(sessionId, updatesPerSecond);
  }
  remotePointer(sessionId: string, buttons: number, x: number, y: number): Promise<string> {
    return native.remotePointer(sessionId, buttons, x, y);
  }
  remoteKey(sessionId: string, keysym: number, down: boolean): Promise<string> {
    return native.remoteKey(sessionId, keysym, down);
  }
  remoteClipboardSend(sessionId: string, text: string): Promise<string> {
    return native.remoteClipboardSend(sessionId, text);
  }
  remoteClipboardReceive(sessionId: string): Promise<string> {
    return native.remoteClipboardReceive(sessionId);
  }
  remoteSelectDisplay(sessionId: string, displayIndex: number): Promise<string> {
    return native.remoteSelectDisplay(sessionId, displayIndex);
  }
  remotePreparePassword(sessionId: string): Promise<string> { return native.remotePreparePassword(sessionId); }
  remoteSubmitPassword(sessionId: string, password: string, remember: boolean): Promise<string> {
    return native.remoteSubmitPassword(sessionId, password, remember);
  }
  registerCallbacks(onState: (sessionId: string, state: string, detailJson: string) => void,
    onClipboard: (sessionId: string, text: string) => void): void {
    native.registerCallbacks(onState, onClipboard);
  }
  attachSurface(sessionId: string, surfaceId: string, width: number, height: number): number {
    return native.attachSurface(sessionId, surfaceId, width, height);
  }
  surfaceStatus(handle: number): number { return native.surfaceStatus(handle); }
  detachSurface(handle: number): number { return native.detachSurface(handle); }
  remoteFrameStats(sessionId: string): string { return native.remoteFrameStats(sessionId); }
  filesBeginUpload(requestJson: string): Promise<string> { return native.filesBeginUpload(requestJson); }
  filesResumeUpload(requestJson: string): Promise<string> { return native.filesResumeUpload(requestJson); }
  filesCommitUpload(transferId: string): Promise<string> { return native.filesCommitUpload(transferId); }
  filesAbortUpload(transferId: string): Promise<string> { return native.filesAbortUpload(transferId); }
  filesTransferStatus(transferId: string): Promise<string> { return native.filesTransferStatus(transferId); }
  filesOpenDirectory(): Promise<string> { return native.filesOpenDirectory(); }
  filesListRemote(sessionId: string, requestJson: string): Promise<string> {
    return native.filesListRemote(sessionId, requestJson);
  }
  filesDownload(request: string, fd: number): Promise<string> { return native.filesDownload(request, fd); }
  filesUpload(request: string, fd: number): Promise<string> { return native.filesUpload(request, fd); }
  filesCancelTransfer(fd: number): boolean { return native.filesCancelTransfer(fd); }
}

setNativeBridge(new NapiNativeBridge(new NativeModuleAdapter()));"""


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


def _audit_vpn_elf(readelf: Path, data: bytes, name: str, tmp: Path, abi: str) -> None:
    path = tmp / name
    path.write_bytes(data)
    if name == "libownmeshvpn.so":
        info = inspect_elf(readelf, path, VPN_TARGETS[abi][2], {"libc.so", "libnet_connection.so"})
        exports = sorted(re.findall(r"\bFUNC\s+GLOBAL\s+DEFAULT\s+\d+\s+(\w+)\s*$", info, re.MULTILINE))
        require(exports == ["ownmesh_vpn_ready", "ownmesh_vpn_start", "ownmesh_vpn_stop"], f"bad vpn exports: {exports}")
        inspect_vpn_tls(readelf, path, abi)
    elif name == "libownmeshvpn_napi.so":
        info = inspect_elf(readelf, path, VPN_TARGETS[abi][2], {"libace_napi.z.so", "libownmeshvpn.so", "libc.so"})
        imps = set(re.findall(r"\bUND\s+(\w+)\s*$", info, re.MULTILINE))
        needed = {"ownmesh_vpn_ready", "ownmesh_vpn_start", "ownmesh_vpn_stop", "napi_module_register", "napi_create_async_work"}
        require(needed <= imps and "(INIT_ARRAY)" in info, f"bad vpn napi imports: {sorted(imps)}")


def _audit_remote_elf(readelf: Path, data: bytes, name: str, tmp: Path, abi: str) -> None:
    require(FIXTURE_MARKER not in data and b"rfbfixture" not in data, f"fixture marker forbidden in {name}")
    path = tmp / name
    path.write_bytes(data)
    if name == "libmeshremote.so":
        info = inspect_elf(readelf, path, VPN_TARGETS[abi][2], {"libhuks_ndk.z.so", "libc.so"})
        exports = set(re.findall(r"\bFUNC\s+GLOBAL\s+DEFAULT\s+\d+\s+(mesh_\w+)\s*$", info, re.MULTILINE))
        require(REMOTE_CORE_EXPORTS <= exports, f"missing remote core exports: {sorted(REMOTE_CORE_EXPORTS - exports)}")
        inspect_vpn_tls(readelf, path, abi)
    elif name == "libownmeshremote.so":
        needed = {
            "libmeshremote.so", "libace_napi.z.so", "libnative_window.so",
            "libnative_buffer.so", "libc++_shared.so", "libc.so",
        }
        info = inspect_elf(readelf, path, VPN_TARGETS[abi][2], needed)
        require("(INIT_ARRAY)" in info, "missing INIT_ARRAY in libownmeshremote.so")


def _rewrite_bootstrap_verifier(text: str) -> str:
    require(text.count(BOOTSTRAP_IMPORT_ANCHOR) == 1, "BootstrapVerifier.ets missing unique locatorTrust import")
    require(text.count(BOOTSTRAP_VER_OLD) == 1, "BootstrapVerifier.ets missing unique engineVersion call")
    require(text.count(BOOTSTRAP_SYNC_OLD) == 1, "BootstrapVerifier.ets missing unique sync trustVerifyBundle call")
    require(text.count(BOOTSTRAP_EXPORT_ANCHOR) == 1, "BootstrapVerifier.ets missing unique getBootstrapVerifier export")
    updated = text.replace(BOOTSTRAP_VER_OLD, BOOTSTRAP_VER_NEW, 1)
    updated = updated.replace(BOOTSTRAP_SYNC_OLD, BOOTSTRAP_SYNC_NEW, 1)
    updated = updated.replace(
        BOOTSTRAP_IMPORT_ANCHOR,
        BOOTSTRAP_IMPORT_ANCHOR + "\n" + REMOTE_ADAPTER_SNIPPET,
        1,
    )
    return updated


def _write_vpn_notices(lic_dir: Path, vpn_report: dict) -> dict[str, str]:
    require((REPO / "LICENSE").is_file(), "missing repo LICENSE")
    shutil.copyfile(REPO / "LICENSE", lic_dir / "VPN-LICENSE")
    (lic_dir / "VPN-SOURCES.json").write_text(json.dumps(vpn_report, indent=2) + "\n", encoding="utf-8")
    lines = [
        f"OwnMesh HarmonyOS tablet VPN trial runtime (unsigned, {vpn_report['target']} only).",
        "License: GPL-3.0-or-later (see VPN-LICENSE and upstream notices).",
        f"sing-box {LOCK['libbox']['module']} {LOCK['libbox']['tag']} ({LOCK['libbox']['sum']})",
        f"Harmony platform graph: {LOCK['harmony_graph']['repository']} {LOCK['harmony_graph']['commit']}",
        f"OpenHarmony Go toolchain: {LOCK['ohos_go']['repository']} {LOCK['ohos_go']['commit']}",
        "Patched isolated modules: sing-box, gvisor, sing-tun (see VPN-SOURCES.json).",
    ]
    (lic_dir / "VPN-Dependencies.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return {p.name: sha(p) for p in sorted(lic_dir.iterdir()) if p.is_file()}


def stage(
    project: Path,
    out_dir: Path,
    vpn_lib_dir: Path,
    vpn_napi_dir: Path,
    readelf: Path | None,
    remote_lib_dir: Path | None = None,
    abi: str = DEFAULT_ABI,
) -> Path:
    require(abi in VPN_TARGETS, "unsupported VPN ABI")
    src = project.resolve()
    dst = out_dir.resolve()
    repo_root = REPO.resolve()
    require(src.is_dir(), f"missing project dir: {src}")
    require(dst != repo_root and not dst.is_relative_to(repo_root), "--out-dir must be outside repository")
    require(not dst.exists(), f"--out-dir already exists: {dst}")
    _assert_unsigned_project(src)

    core_so = vpn_lib_dir / abi / "libownmeshvpn.so"
    napi_so = vpn_napi_dir / abi / "libownmeshvpn_napi.so"
    report_path = vpn_lib_dir / abi / "sources.json"
    require(core_so.is_file() and report_path.is_file(), f"missing {core_so} or sources.json")
    require(napi_so.is_file(), f"missing {napi_so}")
    vpn_report = json.loads(report_path.read_text(encoding="utf-8"))
    require(vpn_report.get("target") == abi, "VPN runtime ABI mismatch")
    require(sha(core_so) == vpn_report.get("sha256"), "libownmeshvpn.so digest drift")
    # The core contains build-time changes beyond the three local Go inputs.
    endpoint = vpn_report.get("patched_files", {}).get("sing-box/protocol/tailscale/endpoint.go")
    require(endpoint == LOCK["patched_endpoint_sha256"], "stale mesh transport, rebuild VPN runtime")
    sources = APP / "tools/vpn-runtime"
    inputs = {name: sha(sources / name) for name in ("native.go", "network_ohos.go", "runtime.go")}
    require(vpn_report.get("inputs") == inputs, "VPN runtime sources changed, rebuild before staging")
    for name in ("Index.d.ts", "VpnPlatform.ets", "OwnMeshVpnAbility.ets"):
        require((VPN_NAPI_SRC / name).is_file(), f"missing {VPN_NAPI_SRC / name}")

    remote_src: Path | None = None
    if remote_lib_dir is not None:
        resolved = remote_lib_dir.resolve()
        remote_src = resolved / abi if (resolved / abi).is_dir() else resolved
        require(all((remote_src / lib).is_file() for lib in REMOTE_LIBS), f"missing remote runtime libs in {remote_src}")
        for name in ("Index.d.ts", "oh-package.json5"):
            require((REMOTE_TYPES_SRC / name).is_file(), f"missing {REMOTE_TYPES_SRC / name}")
        for lib in REMOTE_LIBS:
            data = (remote_src / lib).read_bytes()
            require(FIXTURE_MARKER not in data and b"rfbfixture" not in data, f"fixture marker forbidden in {lib}")

    if readelf is not None:
        with tempfile.TemporaryDirectory(prefix="vpn-elf-") as tmp:
            _audit_vpn_elf(readelf, core_so.read_bytes(), "libownmeshvpn.so", Path(tmp), abi)
            _audit_vpn_elf(readelf, napi_so.read_bytes(), "libownmeshvpn_napi.so", Path(tmp), abi)
            if remote_src is not None:
                for lib in VERIFIER_LIBS:
                    _audit_remote_elf(readelf, (remote_src / lib).read_bytes(), lib, Path(tmp), abi)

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
        excluded = "arm64-v8a" if abi == "x86_64" else "x86_64"
        native_lib["filter"] = {"excludes": [f"**/{excluded}/**"]}
        entry_bp_path.write_text(json.dumps(entry_bp, indent=2) + "\n", encoding="utf-8")

        other_dir = entry / "libs" / excluded
        if other_dir.exists():
            shutil.rmtree(other_dir)
        lib_dir = entry / "libs" / abi
        require(all((lib_dir / lib).is_file() for lib in VERIFIER_LIBS), "missing standard verifier libs")
        staged_libs = ALL_LIBS
        if remote_src is not None:
            for lib in REMOTE_LIBS:
                shutil.copyfile(remote_src / lib, lib_dir / lib)
            staged_libs = REMOTE_LIBS + VPN_LIBS
        shutil.copyfile(core_so, lib_dir / "libownmeshvpn.so")
        shutil.copyfile(napi_so, lib_dir / "libownmeshvpn_napi.so")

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
        extra_files: dict[str, str] = {}
        if remote_src is not None:
            require(
                deps["libownmeshremote.so"] in (REMOTE_VERIFIER_DEP, REMOTE_DEP_VAL),
                f"unexpected libownmeshremote.so dependency: {deps['libownmeshremote.so']}",
            )
            remote_types_dir = entry / REMOTE_TYPES_REL
            remote_types_dir.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(REMOTE_TYPES_SRC / "Index.d.ts", remote_types_dir / "Index.d.ts")
            shutil.copyfile(REMOTE_TYPES_SRC / "oh-package.json5", remote_types_dir / "oh-package.json5")
            deps["libownmeshremote.so"] = REMOTE_DEP_VAL
            bootstrap_path = entry / "src/main/ets/services/BootstrapVerifier.ets"
            bootstrap_path.write_text(
                _rewrite_bootstrap_verifier(bootstrap_path.read_text(encoding="utf-8")),
                encoding="utf-8",
            )
            extra_files["BootstrapVerifier.ets"] = sha(bootstrap_path)
            extra_files["libownmeshremote/Index.d.ts"] = sha(remote_types_dir / "Index.d.ts")
            extra_files["libownmeshremote/oh-package.json5"] = sha(remote_types_dir / "oh-package.json5")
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
        files = {
            "Index.d.ts": sha(types_dir / "Index.d.ts"),
            "oh-package.json5": sha(pkg_path),
            "BuildInfo.ets": sha(build_info_path),
            "VpnPlatform.ets": sha(vpn_dir / "VpnPlatform.ets"),
            "OwnMeshVpnAbility.ets": sha(vpn_dir / "OwnMeshVpnAbility.ets"),
        }
        files.update(extra_files)
        manifest = {
            "abi": abi,
            "native": {f"libs/{abi}/{n}": sha(lib_dir / n) for n in staged_libs},
            "licenses": licenses,
            "files": files,
        }
        if remote_src is not None:
            manifest["remote_runtime"] = True
        (dst / "stage-manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        _assert_unsigned_tree(dst)
        return dst
    except BaseException:
        shutil.rmtree(dst, ignore_errors=True)
        raise


def verify_hap(hap_path: Path, manifest_path: Path | None, readelf: Path | None, abi: str = DEFAULT_ABI) -> None:
    hap_path = hap_path.resolve()
    require(hap_path.is_file(), f"missing HAP: {hap_path}")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8")) if manifest_path else None
    is_remote = bool(manifest and manifest.get("remote_runtime"))
    require(abi in VPN_TARGETS, "unsupported VPN ABI")
    libs = REMOTE_LIBS + VPN_LIBS if is_remote else ALL_LIBS
    expected_native = {f"libs/{abi}/{name}" for name in libs}
    if manifest is not None:
        require(manifest.get("abi") == abi and set(manifest["native"]) == expected_native, "manifest ABI mismatch")
    with zipfile.ZipFile(hap_path) as hap:
        names = hap.namelist()
        require(len(names) == len(set(names)), "duplicate ZIP entries")
        name_set = set(names)
        for name in names:
            low = name.lower()
            require(not low.endswith(SIGN_EXT), f"signing entry: {name}")
        require({"module.json", "resources.index", "ets/modules.abc"} <= name_set, "missing core HAP entries")
        native = {n for n in names if n.endswith(".so")}
        require(native == expected_native, f"unexpected .so set: {sorted(native)}")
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
        tokens = [b"libownmeshremote.so", b"trustVerifyBundle", b"engineVersion", b"libownmeshvpn_napi.so"]
        if is_remote:
            tokens.append(b"trustVerifyBundleSync")
        for token in tokens:
            require(token in abc, f"missing {token.decode()} in ets/modules.abc")
        if is_remote:
            for lib in REMOTE_LIBS:
                data = hap.read(f"libs/{abi}/{lib}")
                require(FIXTURE_MARKER not in data and b"rfbfixture" not in data, f"fixture marker forbidden in {lib}")
        if readelf is not None:
            with tempfile.TemporaryDirectory(prefix="hap-vpn-elf-") as tmp:
                for lib in VPN_LIBS:
                    _audit_vpn_elf(readelf, hap.read(f"libs/{abi}/{lib}"), lib, Path(tmp), abi)
                if is_remote:
                    for lib in VERIFIER_LIBS:
                        _audit_remote_elf(readelf, hap.read(f"libs/{abi}/{lib}"), lib, Path(tmp), abi)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project", type=Path, help="Unsigned standard DevEco project exported by build-standard-hap.py")
    parser.add_argument("--out-dir", type=Path, help="Fresh output directory outside the repository")
    parser.add_argument("--vpn-lib-dir", type=Path, default=APP / "build/vpn-runtime")
    parser.add_argument("--vpn-napi-dir", type=Path, default=APP / "build/vpn-runtime")
    parser.add_argument("--remote-lib-dir", type=Path, default=None, help="Optional HUKS remote runtime dir (replaces verifier libs)")
    studio = os.environ.get("DEVECO_STUDIO_HOME", "").strip()
    default_sdk = Path(os.environ["DEVECO_SDK_HOME"]) if os.environ.get("DEVECO_SDK_HOME", "").strip() else (Path(studio) / "sdk" if studio else None)
    parser.add_argument("--sdk", type=Path, default=default_sdk)
    parser.add_argument("--verify", type=Path, help="Verify unsigned hvigor HAP output")
    parser.add_argument("--manifest", type=Path, help="stage-manifest.json produced during staging")
    parser.add_argument("--abi", choices=VPN_TARGETS, default=DEFAULT_ABI)
    args = parser.parse_args()

    elf_name = "llvm-readelf.exe" if os.name == "nt" else "llvm-readelf"
    readelf = args.sdk.resolve() / "default/openharmony/native/llvm/bin" / elf_name if args.sdk else None
    readelf = readelf if readelf and readelf.is_file() else None

    if args.verify is not None:
        verify_hap(args.verify, args.manifest, readelf, args.abi)
        print(f"Verified {args.abi} VPN trial HAP: {args.verify} (sha256={sha(args.verify)})")
        return

    if args.project is None or args.out_dir is None:
        parser.error("--project and --out-dir are required for staging")
    dest = stage(
        args.project,
        args.out_dir,
        args.vpn_lib_dir.resolve(),
        args.vpn_napi_dir.resolve(),
        readelf,
        args.remote_lib_dir,
        args.abi,
    )
    print(f"Staged unsigned {args.abi} VPN project: {dest} (manifest={dest / 'stage-manifest.json'})")


if __name__ == "__main__":
    main()
