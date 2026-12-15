# SPDX-License-Identifier: GPL-3.0-or-later
"""CycloneDX 1.5 inventory of the native inputs, SDK identification and packaged ELF hashes."""

from native_closure import PREFIX
from ohos_build import LOCK
from source_embeds import MODULE


def sbom(inputs):
    components = {}
    edges = {}

    def add(ref, kind, name, deps=(), **extra):
        components[ref] = {"type": kind, "bom-ref": ref, "name": name, **extra}
        edges[ref] = sorted(set(deps))

    root = "ownmesh-harmony-native-diagnostics"
    add(
        "go-runtime",
        "library",
        "star4277/ohos-go runtime",
        version=LOCK["ohos_go"]["version"],
        properties=[
            {"name": "ownmesh:source-tree", "value": LOCK["ohos_go"]["tree"]},
            {"name": "ownmesh:license-path", "value": "runtime/LICENSE"},
        ],
    )
    add(
        "ohos-sdk",
        "platform",
        "OpenHarmony native SDK",
        version=LOCK["windows_amd64_ndk"]["version"],
        scope="excluded",
    )
    binaries = []
    embedded = []
    for name, record in sorted(inputs["embedded"].items()):
        ref = f"pkg:npm/{name}@" + record["version"]
        add(
            ref,
            "library",
            name,
            version=record["version"],
            purl=ref,
            licenses=[{"license": {"id": "0BSD"}}],
            properties=[
                {"name": "ownmesh:source-path", "value": "embedded/" + name},
                {
                    "name": "ownmesh:payload-sha384-base64",
                    "value": record["payload_sha384"],
                },
                {"name": "ownmesh:embed-sha256", "value": record["asset_sha256"]},
            ],
        )
        embedded.append(ref)
    for role, folder in PREFIX.items():
        for abi, info in sorted(inputs[role]["targets"].items()):
            linked = ["go-runtime", "ohos-sdk"]
            for name, version, checksum in info["dependencies"]:
                ref = f"{role}:{name}@{version}"
                add(
                    ref,
                    "library",
                    name,
                    embedded if name == MODULE else (),
                    version=version,
                    properties=[
                        {"name": "ownmesh:go:h1", "value": checksum},
                        {
                            "name": "ownmesh:license-index",
                            "value": f"notices/{role}/Dependencies.txt",
                        },
                        {
                            "name": "ownmesh:source-path",
                            "value": f"{folder}/vendor/{name}",
                        },
                    ],
                )
                linked.append(ref)
            for filename, value in sorted(info["elf"].items()):
                ref = f"{role}:{abi}:{filename}"
                core = info["core"]
                add(
                    ref,
                    "file",
                    filename,
                    linked
                    if filename == core
                    else [f"{role}:{abi}:{core}", "ohos-sdk"],
                    hashes=[{"alg": "SHA-256", "content": value}],
                )
                binaries.append(ref)
    add(
        root,
        "application",
        "OwnMesh HarmonyOS native diagnostics",
        binaries,
        licenses=[{"license": {"id": "GPL-3.0-or-later"}}],
    )
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {"component": components.pop(root)},
        "components": [components[key] for key in sorted(components)],
        "dependencies": [
            {"ref": key, "dependsOn": edges[key]} for key in sorted(edges)
        ],
    }
