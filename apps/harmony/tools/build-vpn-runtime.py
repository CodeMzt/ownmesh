# SPDX-License-Identifier: GPL-3.0-or-later
"""Build the standalone libownmeshvpn.so runtime without modifying the default HAP."""

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

from ohos_build import (
    APP,
    LOCK,
    VPN_TARGETS,
    environment,
    inspect_vpn_tls,
    inspect_elf,
    require,
    sha,
    verify_source,
)

BUILD = APP / "build"
SOURCES = APP / "tools/vpn-runtime"
PIN = LOCK["libbox"]
SONAME = "libownmeshvpn.so"
EXPORTS = ["ownmesh_vpn_ready", "ownmesh_vpn_start", "ownmesh_vpn_stop"]


def make_writable(root: Path) -> None:
    root.chmod(0o755)
    for entry in root.rglob("*"):
        if entry.is_dir():
            entry.chmod(0o755)
        else:
            entry.chmod(0o644)


def patch_file(path: Path, old: str, new: str, count: int = 1) -> None:
    text = path.read_text(encoding="utf-8")
    require(text.count(old) == count, f"patch anchor changed in {path.name}")
    path.chmod(0o644)
    path.write_text(text.replace(old, new), encoding="utf-8")


def copy_and_replace(go: Path, work: Path, env: dict, module: str, short: str) -> Path:
    src = Path(
        subprocess.check_output(
            [go, "list", "-mod=readonly", "-m", "-f", "{{.Dir}}", module],
            cwd=work,
            env=env,
            text=True,
        ).strip()
    )
    # go list may return an empty Dir for an uncached module. Path("") is the working directory.
    require(src.is_absolute() and (src / "go.mod").is_file(), f"missing module directory for {module}")
    dst = work / "deps" / short
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(src, dst)
    make_writable(dst)
    subprocess.run(
        [go, "mod", "edit", "-replace", f"{module}=./deps/{short}"],
        cwd=work,
        env=env,
        check=True,
    )
    return dst


def stage(checkout: Path, go: Path, env: dict, work: Path) -> dict:
    graph = LOCK["harmony_graph"]
    verify_source(checkout, graph)
    for name, digest in graph["blobs"].items():
        data = subprocess.check_output(
            ["git", "--no-optional-locks", "-C", checkout, "show", graph["commit"] + ":core/" + name]
        )
        require(hashlib.sha256(data).hexdigest() == digest, "module graph drift")
        if name == "go.mod":
            data = data.replace(
                b"module singbox-harmony/core\n", b"module ownmesh/harmony-vpn-runtime\n", 1
            )
        (work / name).write_bytes(data)

    # Apply the narrow HarmonyOS platform patches from singbox_harmony in isolated copies.
    sb = copy_and_replace(go, work, env, "github.com/sagernet/sing-box", "sing-box")
    # libbox normally persists the entire JSON for crash reports. Mobile
    # configurations contain one-time membership keys and egress passwords.
    patch_file(
        sb / "experimental/libbox/command_server.go",
        "\tsaveConfigSnapshot(configContent)\n",
        "",
    )
    patch_file(
        sb / "experimental/libbox/service.go",
        "\toptions.Name, err = getTunnelName(tunFd)\n",
        "\t// HarmonyOS: use the caller-verified TUN interface name.\n"
        "\tif named, ok := w.iif.(interface{ TunName() string }); ok && named.TunName() != \"\" {\n"
        "\t\toptions.Name = named.TunName()\n"
        "\t} else {\n"
        "\t\toptions.Name, err = getTunnelName(tunFd)\n"
        "\t}\n",
    )
    patch_file(
        sb / "common/dialer/default.go",
        "\treturn &DefaultDialer{\n",
        "\t// HarmonyOS: Control callback binds each socket to the physical NetConn ID.\n"
        "\tnetworkStrategy = nil\n"
        "\tdefaultNetworkStrategy = false\n"
        "\treturn &DefaultDialer{\n",
    )
    # HarmonyOS TUN packet forwarding stalled TCP on a relayed mesh path
    # after the node acquired its IP. Use the endpoint's stream dialer for
    # TCP, retaining packet forwarding for UDP and ICMP.
    port = sb / "protocol/tailscale/port.go"
    patch_file(
        port,
        "\treturn adapter.PreMatchFlow\n",
        "\tif network == N.NetworkTCP {\n"
        "\t\treturn adapter.PreMatchContinue\n"
        "\t}\n"
        "\treturn adapter.PreMatchFlow\n",
    )
    # Bound the initial control key fetch so the existing login loop can
    # recover from a silent peer. Noise sessions use a separate client.
    mesh = sb / "protocol/tailscale/endpoint.go"
    patch = APP.parents[1] / "third_party/patches/sing-box/control-http.patch"
    # Resolve paths relative to the temporary module even inside a checkout.
    subprocess.run(
        ["git", "-c", "core.autocrlf=false", "apply", "--no-index", "--include=protocol/tailscale/endpoint.go", patch],
        cwd=sb, env=dict(os.environ, GIT_CEILING_DIRECTORIES=str(sb.resolve().parent)), check=True,
    )
    # The TUN owns a separate TCP dial. A cancelled local socket does not
    # cancel that dial while the virtual stack is still waiting for a SYN-ACK.
    # Stop stale mesh attempts within the client setup window. No deadline
    # is applied to the stream after connect, including long file transfers.
    patch_file(
        mesh,
        "\t\ttcpConn, err := gonet.DialTCPWithBind(ctx, t.stack, localAddr, remoteAddr, networkProtocol)\n",
        "\t\tdialCtx, cancel := context.WithTimeout(ctx, 8*time.Second)\n"
        "\t\tdefer cancel()\n"
        "\t\ttcpConn, err := gonet.DialTCPWithBind(dialCtx, t.stack, localAddr, remoteAddr, networkProtocol)\n",
    )
    require(sha(mesh) == LOCK["patched_endpoint_sha256"], "unexpected patched mesh transport")
    gvisor = copy_and_replace(go, work, env, "github.com/sagernet/gvisor", "gvisor")
    endpoint = gvisor / "pkg/tcpip/link/fdbased/endpoint.go"
    patch_file(
        endpoint,
        "\tPreConfigured bool\n",
        "\tPreConfigured bool\n"
        "\t// ForceNonSocket is set only for the OS-authorized HarmonyOS virtual NIC fd.\n"
        "\tForceNonSocket bool\n",
    )
    patch_file(
        endpoint,
        "\t\tisSocket, err := IsSocketFD(fd)\n",
        "\t\tvar isSocket bool\n\t\tvar err error\n"
        "\t\tif !opts.ForceNonSocket {\n\t\t\tisSocket, err = IsSocketFD(fd)\n\t\t}\n",
    )
    sing_tun = copy_and_replace(go, work, env, "github.com/sagernet/sing-tun", "sing-tun")
    patch_file(
        sing_tun / "tun_linux_gvisor.go",
        "\t\t\tFDs:                  []int{t.tunFd},\n",
        "\t\t\tFDs:                  []int{t.tunFd},\n"
        "\t\t\tForceNonSocket:       true, // HarmonyOS VpnExtension virtual NIC only.\n",
        count=2,
    )

    for name in ("native.go", "network_ohos.go", "runtime.go"):
        shutil.copyfile(SOURCES / name, work / name)
    (work / "exports.map").write_text(
        "{ global: ownmesh_vpn_ready; ownmesh_vpn_start; ownmesh_vpn_stop; local: *; };\n", encoding="ascii"
    )
    return {
        "patched_files": {
            "sing-box/protocol/tailscale/port.go": sha(port),
            "sing-box/protocol/tailscale/endpoint.go": sha(mesh),
            "sing-box/experimental/libbox/command_server.go": sha(sb / "experimental/libbox/command_server.go"),
            "sing-box/experimental/libbox/service.go": sha(sb / "experimental/libbox/service.go"),
            "sing-box/common/dialer/default.go": sha(sb / "common/dialer/default.go"),
            "gvisor/pkg/tcpip/link/fdbased/endpoint.go": sha(endpoint),
            "sing-tun/tun_linux_gvisor.go": sha(sing_tun / "tun_linux_gvisor.go"),
        }
    }


def build(go: Path, ndk: Path, work: Path, common: dict, patch_info: dict, abi: str) -> None:
    arch, triple, machine = VPN_TARGETS[abi]
    output = BUILD / "vpn-runtime" / abi
    output.mkdir(parents=True, exist_ok=True)
    binary = work / SONAME
    root = f'"--sysroot={(ndk / "sysroot").as_posix()}"'
    flags = root + " -O2 -ftls-model=global-dynamic -D__MUSL__"
    symbols = (work / "exports.map").as_posix()
    version = PIN["tag"].removeprefix("v")
    link = (
        f"-s -w -buildid= -checklinkname=0 -X {PIN['module']}/constant.Version={version}"
        f' -linkmode=external -extldflags \'"-Wl,--version-script={symbols}" -Wl,--no-undefined '
        f"-Wl,-z,relro,-z,now,-z,noexecstack -Wl,-z,max-page-size=16384 -Wl,-soname,{SONAME}'"
    )
    env = dict(
        common,
        GOOS="openharmony",
        GOARCH=arch,
        CGO_ENABLED="1",
        GOMEMLIMIT="1024MiB",
        CC=f"clang.exe --target={triple}",
        CXX=f"clang++.exe --target={triple}",
        CGO_CPPFLAGS="",
        CGO_CFLAGS=flags,
        CGO_CXXFLAGS=flags,
        CGO_LDFLAGS=root,
    )
    subprocess.run(
        [
            go,
            "build",
            "-p=1",
            "-mod=readonly",
            "-modfile=go.mod",
            "-buildvcs=false",
            "-trimpath",
            "-buildmode=c-shared",
            "-tags",
            ",".join(PIN["tags"]),
            "-ldflags",
            link,
            "-o",
            binary,
            ".",
        ],
        cwd=work,
        env=env,
        check=True,
    )
    elf = ndk / "llvm/bin/llvm-readelf.exe"
    listing = inspect_elf(elf, binary, machine, {"libc.so", "libnet_connection.so"})
    exports = sorted(re.findall(r"\bFUNC\s+GLOBAL\s+DEFAULT\s+\d+\s+(\w+)\s*$", listing, re.MULTILINE))
    require(exports == sorted(EXPORTS), f"unexpected exports: {exports}")
    inspect_vpn_tls(elf, binary, abi)

    metadata = subprocess.check_output([go, "version", "-m", binary], cwd=work, env=env, text=True)
    require("GOOS=openharmony" in metadata and f"GOARCH={arch}" in metadata, "wrong target metadata")
    require(sha(work / "go.sum") == LOCK["harmony_graph"]["blobs"]["go.sum"], "go.sum drift")
    sums = set((work / "go.sum").read_text(encoding="utf-8").splitlines())
    replaced = {"github.com/sagernet/sing-box", "github.com/sagernet/gvisor", "github.com/sagernet/sing-tun"}
    for line in metadata.splitlines():
        parts = line.strip().split()
        if not parts or parts[0] != "dep":
            continue
        if parts[1] in replaced:
            continue
        require(len(parts) >= 4 and parts[3].startswith("h1:") and " ".join(parts[1:4]) in sums, f"unlocked dep: {parts}")

    shutil.copyfile(binary, output / SONAME)
    header = binary.with_suffix(".h")
    if header.is_file():
        shutil.copyfile(header, output / header.name)
    manifest = {
        "target": abi,
        "soname": SONAME,
        "sha256": sha(binary),
        "bytes": binary.stat().st_size,
        "exports": exports,
        "toolchain": LOCK["ohos_go"],
        "sdk": LOCK["windows_amd64_ndk"],
        "graph": LOCK["harmony_graph"],
        "libbox": PIN,
        **patch_info,
        "inputs": {n: sha(SOURCES / n) for n in ("native.go", "network_ohos.go", "runtime.go")},
    }
    (output / "sources.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(f"{abi} {SONAME} {manifest['bytes']} bytes sha256={manifest['sha256']} exports={exports}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ohos-go", type=Path, required=True)
    parser.add_argument("--reference", type=Path, required=True)
    parser.add_argument("--sdk", type=Path, required=True)
    parser.add_argument("--gopath", type=Path, required=True)
    parser.add_argument("--abi", choices=VPN_TARGETS, default="arm64-v8a")
    args = parser.parse_args()
    ndk = args.sdk.resolve() / "default/openharmony/native"
    go, env = environment(args.ohos_go, ndk, BUILD / "ohos-work")
    mod_cache = args.gopath.resolve() / "pkg/mod"
    if mod_cache.is_dir():
        env["GOPATH"] = str(args.gopath.resolve())
        env["GOMODCACHE"] = str(mod_cache)
    with tempfile.TemporaryDirectory(dir=BUILD, prefix="vpnrt-") as tmp:
        work = Path(tmp)
        patch_info = stage(args.reference.resolve(), go, env, work)
        build(go, ndk, work, env, patch_info, args.abi)


if __name__ == "__main__":
    main()
