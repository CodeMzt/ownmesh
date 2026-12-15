# SPDX-License-Identifier: GPL-3.0-or-later
"""Select the two OpenHarmony package closures and verify against upstream inputs."""

import hashlib
import json
import re
import subprocess
import zipfile
from collections import defaultdict
from pathlib import Path

from ohos_build import APP, LOCK, require, sha
from source_archive import MAX_FILE, MIB, digest, go_sum, read_file
from source_embeds import GENERATOR, MODULE

CACHE = APP / "build/ohos-work/mod"
TARGETS = {"arm64-v8a": "arm64", "x86_64": "amd64"}
PREFIX = {"kernel-check": "kernel", "verifier": "packages/remote-go"}
NOTICE = re.compile(r"^(LICENSE|NOTICE|COPYING|PATENTS)([.-].+)?$", re.IGNORECASE)
FIELDS = (
    "GoFiles,CgoFiles,CFiles,CXXFiles,MFiles,HFiles,FFiles,SFiles,SwigFiles,"
    "SwigCXXFiles,SysoFiles,EmbedFiles"
)


def checked(cmd, cwd, env):
    proc = subprocess.run(
        cmd, cwd=cwd, env=env, capture_output=True, timeout=120, check=False
    )
    require(proc.returncode == 0, "offline dependency inspection failed")
    return proc.stdout.decode("utf-8")


def linked(go, binary, env, arch, mode, *, vendor=False):
    text = checked([go, "version", "-m", binary], binary.parent, env)
    rows = [line.split() for line in text.splitlines()[1:] if line.strip()]
    module = "ownmesh/harmony-check" if mode == "kernel-check" else "ownmesh/remote-go"
    deps = sorted(tuple(row[1:]) for row in rows if row[0] == "dep")
    require(
        text.splitlines()[0].endswith(LOCK["ohos_go"]["version"])
        and ["mod", module, "(devel)"] in rows
        and not any(row[0] == "=>" for row in rows)
        and ["build", "GOOS=openharmony"] in rows
        and ["build", f"GOARCH={arch}"] in rows
        and ["build", "CGO_ENABLED=1"] in rows
        and deps
        and all(len(row) == (2 if vendor else 3) for row in deps),
        "unexpected native Go module metadata",
    )
    return deps


def selected(go, env, cwd, mode, arch, expected):
    args = (
        ["-tags", ",".join(LOCK["libbox"]["tags"]), "."]
        if mode == "kernel-check"
        else ["./cabi"]
    )
    target = "aarch64" if arch == "arm64" else "x86_64"
    query = [
        go,
        "list",
        "-deps",
        "-mod=readonly",
        "-buildvcs=false",
        "-buildmode=c-shared",
        "-json=Dir,ImportPath,Module,Goroot," + FIELDS,
        *args,
    ]
    data = checked(
        query, cwd, dict(env, GOARCH=arch, CC=f"clang.exe --target={target}-linux-ohos")
    )
    rows = json.loads("[" + data.replace("}\n{\n", "},\n{\n") + "]")
    actual = {
        dependency(row["Module"])
        for row in rows
        if row.get("Module") and not row["Module"].get("Main")
    }
    require(sorted(actual) == expected, "source and linked dependencies differ")
    return rows


def dependency(module):
    return module["Path"], module["Version"], module["Sum"]


def verifier_receipt(go, core, shim, remote, rows):
    sources = {
        (Path(row["Dir"]) / f).relative_to(remote).as_posix()
        for row in rows
        if row.get("Module", {}).get("Main")
        for field in FIELDS.split(",")
        for f in row.get(field, [])
    }
    inputs = {
        p: sha(remote / p) for p in sources | {"include/ownmesh.h", "go.mod", "go.sum"}
    }
    inputs["version.cpp"] = sha(APP / "tools/native-smoke/version.cpp")
    return {
        "inputs": inputs,
        "go_sha256": sha(go),
        "sha256": sha(core),
        "napi_sha256": sha(shim),
    }


def vendor_index(go, env, cwd, packages):
    # 'go mod vendor' also traverses tests, unused tags and unrelated host
    # platforms. Describe only packages from the two verified target builds.
    graph = json.loads(checked([go, "mod", "edit", "-json"], cwd, env))
    require(
        not graph.get("Replace") and not graph.get("Exclude"),
        "unexpected graph override",
    )
    entries = {row["Path"]: row["Version"] for row in graph["Require"]}
    require(packages.keys() <= entries.keys(), "missing module requirement")
    lines = []
    for path, version in sorted(entries.items()):
        lines.append(f"# {path} {version}")
        if path in packages:
            p = packages[path]
            require(p["module"]["Version"] == version, "vendored dependency mismatch")
            lang = p["module"].get("GoVersion")
            lines.append("## explicit" + (f"; go {lang}" if lang else ""))
            lines.extend(sorted(p["imports"]))
        else:
            lines.append("## explicit")
    return ("\n".join(lines) + "\n").encode()


def module_files(bundle, folder, module, wanted, sums):
    name, version, checksum = dependency(module)
    escaped = re.sub("[A-Z]", lambda m: "!" + m[0].lower(), name)
    require(
        " ".join(dependency(module)) in sums
        and f"{name} {version}/go.mod {module['GoModSum']}" in sums,
        "module not pinned by go.sum",
    )
    cache = CACHE / "cache/download" / escaped / "@v"
    mod = read_file(cache / (version + ".mod"), CACHE)
    require(go_sum({"go.mod": digest(mod)}) == module["GoModSum"], "go.mod mismatch")
    bundle.add(f"module-graphs/{folder}/{name}/go.mod", mod)
    source = cache / (version + ".zip")
    require(
        source.resolve() == source and source.stat().st_size <= 128 * MIB,
        "module archive location or size",
    )
    base = f"{name}@{version}/"
    hashes, found, notices = {}, set(), {}
    dirs = {p.as_posix() for relative in wanted for p in Path(relative).parents}
    with zipfile.ZipFile(source) as archive:
        members = archive.infolist()
        require(
            len(members) <= 60000 and sum(m.file_size for m in members) <= 256 * MIB,
            "oversized upstream module",
        )
        for entry in members:
            full = entry.orig_filename
            require(
                full.startswith(base)
                and full not in hashes
                and full == entry.filename
                and not re.search(r"[\r\n\\]", full),
                "invalid upstream member",
            )
            with archive.open(entry) as stream:
                hashes[full] = hashlib.file_digest(stream, "sha256").hexdigest()
            relative = full[len(base) :]
            filename = relative.rsplit("/", 1)[-1]
            notice = (NOTICE.fullmatch(filename) or filename == "COPYRIGHT") and Path(
                relative
            ).parent.as_posix() in dirs
            if (
                relative not in wanted
                and not notice
                and (name, relative) != (MODULE, GENERATOR)
            ):
                continue
            require(entry.file_size <= MAX_FILE, "large module file")
            data = archive.read(entry)
            if relative in wanted:
                require(
                    data == read_file(wanted[relative], CACHE),
                    "unpacked source changed",
                )
                found.add(relative)
            if NOTICE.fullmatch(relative):
                notices[relative] = data
            bundle.add(f"{folder}/vendor/{name}/{relative}", data)
    require(go_sum(hashes) == checksum, "upstream module h1 mismatch")
    require(found == set(wanted) and notices, "missing upstream files or license")
    return notices


def collect(bundle, go, env, cwd, mode, rows, standard):
    folder = PREFIX[mode]
    packages = defaultdict(lambda: {"imports": set(), "files": {}})
    own = {}
    for row in rows:
        root = Path(row["Dir"])
        require(not row.get("SysoFiles"), "opaque object dependency")
        if row.get("Goroot"):
            group, base = standard, Path(env["GOROOT"])
        elif row["Module"].get("Main"):
            group, base = own, cwd
        else:
            module = row["Module"]
            package = packages[module["Path"]]
            package["module"] = module
            package["imports"].add(row["ImportPath"])
            group, base = package["files"], Path(module["Dir"])
        for key in FIELDS.split(","):
            for name in row.get(key, []):
                source = root / name
                relative = source.relative_to(base).as_posix()
                group[relative] = source

    for relative, source in own.items():
        bundle.add(f"{folder}/{relative}", read_file(source, cwd))
    for name in ("go.mod", "go.sum"):
        bundle.add(f"{folder}/{name}", read_file(cwd / name, cwd))
    bundle.add(f"{folder}/vendor/modules.txt", vendor_index(go, env, cwd, packages))
    sums = set(bundle.files[folder + "/go.sum"].decode().splitlines())
    return {
        dependency(p["module"]): module_files(
            bundle, folder, p["module"], p["files"], sums
        )
        for p in packages.values()
    }


def runtime(bundle, home, selected_files):
    """Verify the actual standard library inputs against the pinned Git tree."""
    listing = subprocess.check_output(
        ["git", "--no-optional-locks", "-C", home, "ls-tree", "-r", "HEAD"],
        text=True,
        encoding="utf-8",
    )
    blobs = {}
    for line in listing.splitlines():
        info, path = line.split("\t", 1)
        blobs[path] = info.split()[2]
        if path.startswith("src/vendor/") and NOTICE.fullmatch(path.rsplit("/", 1)[-1]):
            selected_files[path] = home / path
    for path in ("LICENSE", "PATENTS", "VERSION", "src/crypto/internal/boring/LICENSE"):
        selected_files[path] = home / path
    for relative, path in selected_files.items():
        data = read_file(path, home)
        if relative == "src/internal/runtime/sys/zversion.go":
            require(
                data.replace(b"\r\n", b"\n")
                == b"// Code generated by go tool dist; DO NOT EDIT.\n\npackage sys\n",
                "unexpected generated runtime input",
            )
        else:
            # SHA-1 here is solely Git's object identifier for this pinned tree.
            git_id = hashlib.sha1(
                b"blob %d\0" % len(data) + data, usedforsecurity=False
            )
            require(
                git_id.hexdigest() == blobs.get(relative), "runtime source mismatch"
            )
        if relative == "LICENSE":
            require(data == bundle.files["runtime/LICENSE"], "runtime license changed")
        else:
            bundle.add("runtime/" + relative, data)
