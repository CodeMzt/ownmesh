# SPDX-License-Identifier: GPL-3.0-or-later
"""Build unsigned amd64 host packages without device configuration or state."""

import argparse
import hashlib
import os
import subprocess
import tarfile
import tempfile
import zipfile
from pathlib import Path

HOST = Path(__file__).resolve().parents[1]
REPO = HOST.parents[1]


def build(platform: str, stage: Path) -> Path:
    env = dict(os.environ, GOOS=platform, GOARCH="amd64", CGO_ENABLED="0", GOWORK="off")

    def go(*args: str) -> str:
        return subprocess.check_output(["go", *args], cwd=HOST, env=env, encoding="utf-8").strip()

    windows = platform == "windows"
    agent = stage / ("host-agent.exe" if windows else "ownmesh-host-agent")
    helper = stage / ("ownmesh-clipboard.exe" if windows else "ownmesh-clipboard-linux")
    flags = ("build", "-mod=readonly", "-trimpath", "-buildvcs=false")
    go(*flags, "-o", str(agent), "./cmd/host-agent")
    commands = ["./cmd/host-agent"]
    if windows:
        go(*flags, "-ldflags=-H=windowsgui", "-o", str(helper), "./cmd/ownmesh-clipboard")
        commands.append("./cmd/ownmesh-clipboard")
    else:
        helper.write_bytes((HOST / "tools" / helper.name).read_bytes().replace(b"\r\n", b"\n"))

    # Include only linked modules, without test dependencies or local build paths.
    template = "{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}}\t{{.Dir}}{{end}}{{end}}"
    modules = go("list", "-mod=readonly", "-deps", "-f", template, *commands)
    licenses = [("Go", Path(go("env", "GOROOT")))]
    for entry in sorted(set(modules.splitlines()) - {""}):
        name, directory = entry.split("\t", 1)
        licenses.append((name, Path(directory)))
    notices = stage / "NOTICES.txt"
    notices.write_text("\n".join(f"----- {name} -----\n{(path / 'LICENSE').read_text(encoding='utf-8')}"
                                 for name, path in licenses), encoding="utf-8")

    guide = stage / "README.md"
    guide.write_bytes((HOST / "INSTALL.md").read_bytes().replace(b"\r\n", b"\n"))
    launcher = stage / ("Start-OwnMesh.cmd" if windows else "start-ownmesh")
    script = (HOST / "tools" / launcher.name).read_bytes().replace(b"\r\n", b"\n")
    launcher.write_bytes(script.replace(b"\n", b"\r\n") if windows else script)
    files = [agent, helper, launcher, guide, REPO / "LICENSE", notices]
    version = (REPO / "VERSION").read_text(encoding="utf-8").strip()
    stem = f"OwnMesh-host_{version}_{platform}_amd64"
    if windows:
        archive = stage / (stem + ".zip")
        with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as bundle:
            for path in files:
                bundle.write(path, path.name)
    else:
        archive = stage / (stem + ".tar.gz")
        with tarfile.open(archive, "w:gz") as bundle:
            for path in files:
                info = tarfile.TarInfo(path.name)
                info.size = path.stat().st_size
                info.mode = 0o755 if path in (agent, helper, launcher) else 0o644
                with path.open("rb") as stream:
                    bundle.addfile(info, stream)
    return archive


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True, help="dedicated output directory")
    parser.add_argument("--platform", choices=("windows", "linux"))
    args = parser.parse_args()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=out) as tmp:
        platforms = [args.platform] if args.platform else ["windows", "linux"]
        archives = [build(platform, Path(tmp)) for platform in platforms]
        sums = []
        for archive in archives:
            sums.append(f"{hashlib.sha256(archive.read_bytes()).hexdigest()}  {archive.name}\n")
            print(archive.replace(out / archive.name))
        (out / "SHA256SUMS").write_bytes("".join(sums).encode("ascii"))


if __name__ == "__main__":
    main()
