#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Informational comparison of GHCR image file hashes against an R9 OCI tar."""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

KINDS = {
    "control-plane": [
        ("file", "/usr/local/bin/ownmesh-control-plane"),
        ("file", "/usr/local/bin/ownmesh-migrate"),
        ("tree", "/usr/local/lib/python3.12/site-packages"),
    ],
    "caddy": [("file", "/usr/bin/caddy")],
    "egress": [
        ("file", "/usr/local/libexec/ownmesh/egress-ctl"),
        ("file", "/usr/local/libexec/ownmesh/egress-proxy"),
        ("file", "/usr/local/libexec/ownmesh/hysteria"),
        ("file", "/usr/local/libexec/ownmesh/gost"),
    ],
    "overlay": [
        ("file", "/usr/local/bin/ownmesh-overlay-launcher"),
        ("file", "/usr/local/bin/ownmesh-overlay-health"),
        ("file", "/usr/local/bin/containerboot"),
    ],
}


def _run(args: list[str], *, check: bool = True) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        args,
        capture_output=True,
        text=True,
        check=False,
    )
    if check and proc.returncode != 0:
        raise RuntimeError(f"command failed: {' '.join(args)}\n{proc.stderr.strip()}")
    return proc


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _tree_manifest(root: Path) -> tuple[str, int]:
    lines: list[str] = []
    count = 0
    for path in sorted(root.rglob("*")):
        if path.is_symlink():
            lines.append(f"L {path.relative_to(root).as_posix()} -> {os.readlink(path)}")
            count += 1
        elif path.is_file():
            lines.append(f"F {path.relative_to(root).as_posix()} {_sha256_file(path)}")
            count += 1
        elif path.is_dir():
            lines.append(f"D {path.relative_to(root).as_posix()}")
    return hashlib.sha256("\n".join(lines).encode("utf-8")).hexdigest(), count


def _fingerprint(container: str, kind: str, path: str) -> str:
    tmp = Path(tempfile.mkdtemp(prefix="ownmesh-r9-compare-"))
    try:
        proc = _run(["docker", "cp", f"{container}:{path}", str(tmp)])
        if proc.returncode != 0:
            raise RuntimeError(proc.stderr.strip())
        copied = tmp / Path(path).name
        if kind == "file":
            return "sha256:" + _sha256_file(copied)
        digest, count = _tree_manifest(copied)
        return f"tree-sha256:{digest} files={count}"
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _create(image: str) -> str:
    proc = _run(["docker", "create", image])
    return proc.stdout.strip()


def _load_r9_tar(path: Path) -> str:
    proc = _run(["docker", "load", "-i", str(path)])
    loaded = re.findall(r"^Loaded image(?: ID)?:\s*(\S+)", proc.stdout, flags=re.MULTILINE)
    if not loaded:
        raise RuntimeError(f"docker load did not report a loaded image:\n{proc.stdout}\n{proc.stderr}")
    return loaded[-1]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", required=True, help="GHCR image reference (ref@digest)")
    parser.add_argument("--kind", required=True, choices=sorted(KINDS))
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--r9-tar", type=Path, help="R9 saved OCI tar to docker load")
    group.add_argument("--r9-image", help="already-loaded R9 image reference or ID")
    args = parser.parse_args(argv)
    containers: list[str] = []
    try:
        _run(["docker", "version"])
        ghcr_id = _create(args.image)
        containers.append(ghcr_id)
        r9_ref = _load_r9_tar(args.r9_tar) if args.r9_tar else args.r9_image
        r9_id = _create(r9_ref)
        containers.append(r9_id)
        diffs = 0
        print(f"informational only: {args.image} vs R9 {r9_ref} ({args.kind})")
        for kind, path in KINDS[args.kind]:
            left = _fingerprint(ghcr_id, kind, path)
            right = _fingerprint(r9_id, kind, path)
            matched = left == right
            diffs += 0 if matched else 1
            print(f"{path}: {'MATCH' if matched else 'DIFFERENT'}")
            print(f"  ghcr={left}")
            print(f"  r9  ={right}")
        return 0 if diffs == 0 else 1
    except RuntimeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    finally:
        for cid in containers:
            subprocess.run(
                ["docker", "rm", "-f", cid],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )


if __name__ == "__main__":
    sys.exit(main())
