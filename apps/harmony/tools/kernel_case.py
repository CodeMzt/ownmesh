# SPDX-License-Identifier: GPL-3.0-or-later
"""Generate the isolated HAP's public, credential-free, offline diagnostic."""

import json
import os
import re
import shutil
import subprocess
import sys
from types import SimpleNamespace

from ohos_build import APP, LOCK, require, sha

ROOT = APP.parents[1]
PROBE = APP / "tools/kernel-check"
OUTPUT = APP / "build/openharmony-kernel"
MODCACHE = APP / "build/ohos-work/mod"


def sample():
    # The production renderer uses explicit documentation domains. No deployment
    # files, signed bundles, enrollment keys or egress credentials are loaded.
    sys.path.insert(0, str(ROOT / "services/control-plane"))
    from app.services.mobile_profile import render

    server = SimpleNamespace(
        public_origin="https://admin.example.test",
        internal_origin="https://internal.example.test",
        headscale_url="https://hs.example.test",
    )
    settings = SimpleNamespace(
        server=server,
        mesh=SimpleNamespace(cidrs=["100.64.0.0/16"]),
        subscription=SimpleNamespace(resolver_ip="9.9.9.9", refresh_interval_s=3600),
        egress=SimpleNamespace(enabled=False),
    )
    rules = [
        {"name": name + ".example.test", "address": "100.64.0.2"}
        for name in ("admin", "internal")
    ]
    device = {"id": "test-check", "kind": "client"}
    adopted = "100.64.0.11"
    binding = {
        "instance_id": "test-only",
        "device": device,
        "origin": server.public_origin,
        "internal_origin": server.internal_origin,
        "headscale_url": server.headscale_url,
        "dns_rules": rules,
    }
    profile = render(
        settings,
        dict(
            device,
            status="active",
            ipv4=adopted,
            headscale_node_id="11",
            platform="harmonyos",
        ),
        link="169.254.1.1",
        rules=rules,
        egress={"phase": "pending", "pin_set": []},
    )
    raw = json.dumps(profile, separators=(",", ":"), sort_keys=True)
    require(
        not re.search(r'"(?:auth_key|password|token|membership_key|credential)"', raw),
        "unexpected profile fields",
    )
    require(
        profile["outbounds"] == [{"type": "direct", "tag": "direct"}],
        "diagnostic egress",
    )
    require(profile["inbounds"][0]["stack"] == "gvisor", "diagnostic stack")
    return {
        "PUBLIC_PROFILE": raw,
        "PUBLIC_BINDING": json.dumps(binding, separators=(",", ":")),
        "ADOPTED": adopted,
    }


def prepare(entry):
    manifest = entry / "src/main/module.json5"
    data = json.loads(manifest.read_text(encoding="utf-8"))
    module = data["module"]
    # The diagnostic cannot request network or camera permissions, accept deep
    # links, consume a subscription or create a VPN connection.
    module.pop("requestPermissions", None)
    for ability in module["abilities"]:
        ability["skills"] = [
            skill for skill in ability["skills"] if not skill.get("uris")
        ]
    require(
        all(ext["exported"] is False for ext in module["extensionAbilities"]),
        "exported extension",
    )
    manifest.write_text(json.dumps(data), encoding="utf-8")
    case = sample()
    subprocess.run(
        [
            "node",
            "--import",
            "./tests/register.mjs",
            "./tools/kernel-check/verify-binding.mjs",
            OUTPUT / "host/check-config.exe",
        ],
        cwd=APP,
        input=json.dumps(case).encode(),
        timeout=30,
        check=True,
    )
    dest = entry / "src/main/ets/vpn"
    for name in ("OwnMeshVpnAbility.ets", "kernelCheck.ts"):
        shutil.copyfile(PROBE / name, dest / name)
    (dest / "publicCase.ets").write_text(
        "".join(
            f"export const {key}: string = {json.dumps(value)};\n"
            for key, value in case.items()
        ),
        encoding="utf-8",
    )


def notices(entry, go_home, directory, abis):
    dest = entry / "src/main/resources/rawfile/licenses"
    shutil.copyfile(go_home / "LICENSE", dest / "Go-LICENSE.txt")
    deps = set()
    for abi in abis:
        manifest = directory / abi / "sources.json"
        if directory == OUTPUT:
            report = json.loads(manifest.read_text(encoding="utf-8"))
            require(
                sha(directory / abi / "libownmeshcheck.so") == report["sha256"],
                "kernel changed",
            )
            require(
                sha(directory / abi / "libownmeshcheck_napi.so")
                == report["napi_sha256"],
                "NAPI changed",
            )
            deps.update(tuple(row) for row in report["dependencies"])
        else:
            metadata = subprocess.check_output(
                [
                    go_home / "bin/go.exe",
                    "version",
                    "-m",
                    directory / abi / "libmeshremote.so",
                ],
                env=dict(
                    os.environ, GOTOOLCHAIN="local", GOTELEMETRY="off", GOENV="off"
                ),
                text=True,
            )
            sums = set(
                (ROOT / "packages/remote-go/go.sum")
                .read_text(encoding="utf-8")
                .splitlines()
            )
            for line in metadata.splitlines():
                if line.strip().startswith("dep\t"):
                    row = tuple(line.split()[1:])
                    require(
                        len(row) == 3 and " ".join(row) in sums,
                        "unknown verifier module",
                    )
                    deps.add(row)
    lines = [
        "OwnMesh local diagnostic. No distribution or signing artifacts.",
        "See apps/harmony/entry/src/main/cpp/README.md for sources and version pins.",
        "Go runtime from "
        + LOCK["ohos_go"]["repository"]
        + " "
        + LOCK["ohos_go"]["commit"],
    ]
    require(bool(deps), "missing linked modules")
    for number, (name, version, checksum) in enumerate(sorted(deps)):
        escaped = re.sub("[A-Z]", lambda m: "!" + m.group().lower(), name)
        folder = MODCACHE / (escaped + "@" + version)
        require(folder.resolve().is_relative_to(MODCACHE.resolve()), "module path")
        files = []
        if folder.is_dir():
            for path in sorted(folder.iterdir()):
                if path.is_file() and re.match(
                    r"^(LICENSE|NOTICE|COPYING|PATENTS)([.-].+)?$",
                    path.name,
                    re.IGNORECASE,
                ):
                    filename = f"dependency-{number}-{len(files)}.txt"
                    shutil.copyfile(path, dest / filename)
                    files.append(filename + " (" + path.name + ")")
        lines.append(
            f"{name} {version} {checksum}: "
            + (", ".join(files) or "review upstream notices before distribution")
        )
    (dest / "Dependencies.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return {path.name: sha(path) for path in dest.iterdir() if path.is_file()}
