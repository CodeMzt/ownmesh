#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Build a deterministic GPL/MPL corresponding-source bundle from git archive.

Produces ``ownmesh-<version>-source.tar.gz`` and its ``.sha256`` sidecar from
a Git commit (default ``HEAD``), verifies inclusion of required license, notice,
noVNC MPL-2.0 source/patch/build files, and egress patch/license files, and
embeds ``SOURCE_BUNDLE_MANIFEST.json`` inside the archive root directory.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tarfile
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
VERSION_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.-]+)?$")
COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")

REQUIRED_EXACT = (
    "LICENSE",
    "THIRD_PARTY_NOTICES.md",
    "apps/desktop/third_party/novnc/build.mjs",
    "apps/desktop/third_party/novnc/LICENSE.txt",
    "apps/desktop/third_party/novnc/README.md",
    "deploy/images/egress/LICENSE.hysteria",
)
OPTIONAL_TRACKED_NOTICES = (
    "services/egress-agent/patches/LICENSE.go-gost-x",
)
NOVNC_NOTICE_CANDIDATES = (
    "apps/desktop/third_party/novnc/dist/novnc/OWNMESH_NOTICE.txt",
    "apps/desktop/third_party/novnc/OWNMESH_NOTICE.txt",
)


def _git_bytes(repo: Path, args: list[str]) -> bytes:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if proc.returncode != 0:
        detail = proc.stderr.decode("utf-8", errors="replace").strip()
        raise ValueError(f"git {' '.join(args)} failed ({proc.returncode}): {detail}")
    return proc.stdout


def _read_default_version(repo: Path) -> str:
    version_file = repo / "VERSION"
    if not version_file.is_file():
        raise ValueError(f"VERSION file not found: {version_file}")
    version = version_file.read_text(encoding="utf-8").strip()
    if not VERSION_RE.fullmatch(version):
        raise ValueError(f"invalid version in VERSION: {version!r}")
    return version


def _verify_and_index_entries(files: dict[str, bytes]) -> list[dict[str, Any]]:
    def require_non_empty(path: str) -> None:
        data = files.get(path)
        if data is None:
            raise ValueError(f"source bundle missing required file: {path}")
        if not data:
            raise ValueError(f"source bundle required file is empty: {path}")

    tracked: set[str] = set()
    for path in REQUIRED_EXACT:
        require_non_empty(path)
        tracked.add(path)

    novnc_notices = [p for p in NOVNC_NOTICE_CANDIDATES if p in files and files[p]]
    if not novnc_notices:
        raise ValueError(
            "source bundle missing non-empty noVNC OWNMESH_NOTICE.txt "
            f"(checked {list(NOVNC_NOTICE_CANDIDATES)})"
        )
    tracked.update(novnc_notices)

    novnc_archives = sorted(
        p
        for p in files
        if p.startswith("apps/desktop/third_party/novnc/upstream/")
        and p.endswith(".tar.gz")
        and files[p]
    )
    if not novnc_archives:
        raise ValueError("source bundle missing non-empty noVNC upstream .tar.gz archive")
    tracked.update(novnc_archives)

    novnc_patches = sorted(
        p
        for p in files
        if p.startswith("apps/desktop/third_party/novnc/patches/")
        and p.endswith(".patch")
        and files[p]
    )
    if not novnc_patches:
        raise ValueError("source bundle missing non-empty noVNC .patch file")
    tracked.update(novnc_patches)

    egress_patches = sorted(
        p
        for p in files
        if (
            p.startswith("deploy/images/egress/patches/")
            or p.startswith("services/egress-agent/patches/")
        )
        and p.endswith(".patch")
        and files[p]
    )
    if not egress_patches:
        raise ValueError(
            "source bundle missing egress .patch file under "
            "deploy/images/egress/patches/ or services/egress-agent/patches/"
        )
    tracked.update(egress_patches)

    for path in OPTIONAL_TRACKED_NOTICES:
        if path in files and files[path]:
            tracked.add(path)

    indexed: list[dict[str, Any]] = []
    for path in sorted(tracked):
        data = files[path]
        indexed.append(
            {
                "name": path,
                "sha256": hashlib.sha256(data).hexdigest(),
                "size": len(data),
            }
        )
    return indexed


def build_source_bundle(
    *,
    repo: Path = REPO_ROOT,
    ref: str = "HEAD",
    version: str | None = None,
    out_dir: Path | None = None,
    epoch: int | None = None,
) -> tuple[Path, Path, str, dict[str, Any]]:
    """Create ownmesh-<version>-source.tar.gz + .sha256 from git archive."""
    resolved_version = version if version is not None else _read_default_version(repo)
    if not VERSION_RE.fullmatch(resolved_version):
        raise ValueError(f"invalid version {resolved_version!r}")
    commit = _git_bytes(repo, ["rev-parse", "--verify", f"{ref}^{{commit}}"]).decode("ascii").strip()
    if not COMMIT_RE.fullmatch(commit):
        raise ValueError(f"unexpected commit SHA: {commit!r}")
    if epoch is None:
        commit_epoch = int(
            _git_bytes(repo, ["log", "-1", "--format=%ct", commit]).decode("ascii").strip(),
            10,
        )
    else:
        if isinstance(epoch, bool) or not isinstance(epoch, int) or epoch < 0:
            raise ValueError("epoch must be a non-negative integer")
        commit_epoch = epoch

    archive_bytes = _git_bytes(repo, ["archive", "--format=tar", commit])
    entries: list[tuple[str, tarfile.TarInfo, bytes | None]] = []
    regular_files: dict[str, bytes] = {}
    with tarfile.open(fileobj=io.BytesIO(archive_bytes), mode="r:") as tf:
        for member in tf.getmembers():
            if member.type == tarfile.XGLTYPE or member.name == "pax_global_header":
                continue
            rel = member.name
            while rel.startswith("./"):
                rel = rel[2:]
            rel = rel.rstrip("/")
            if not rel:
                continue
            data: bytes | None = None
            if member.isfile():
                extracted = tf.extractfile(member)
                data = extracted.read() if extracted is not None else b""
                regular_files[rel] = data
            entries.append((rel, member, data))

    included = _verify_and_index_entries(regular_files)
    manifest: dict[str, Any] = {
        "commit": commit,
        "commit_epoch": commit_epoch,
        "included_notices_and_patches": included,
        "schema": 1,
        "type": "ownmesh.source-bundle-manifest",
        "version": resolved_version,
    }
    manifest_bytes = json.dumps(
        manifest,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8") + b"\n"

    prefix = f"ownmesh-{resolved_version}"
    target_dir = out_dir if out_dir is not None else repo / "dist" / "release"
    target_dir.mkdir(parents=True, exist_ok=True)
    bundle_name = f"{prefix}-source.tar.gz"
    bundle_path = target_dir / bundle_name
    tmp_path = target_dir / f".{bundle_name}.tmp-{os.getpid()}"

    entries.sort(key=lambda item: item[0])
    try:
        with tmp_path.open("wb") as raw_out:
            with gzip.GzipFile(
                filename="",
                mode="wb",
                fileobj=raw_out,
                mtime=0,
                compresslevel=9,
            ) as gz_out:
                with tarfile.open(fileobj=gz_out, mode="w", format=tarfile.USTAR_FORMAT) as out_tar:
                    for rel, src_info, data in entries:
                        info = tarfile.TarInfo(name=f"{prefix}/{rel}")
                        info.mtime = commit_epoch
                        info.uid = 0
                        info.gid = 0
                        info.uname = ""
                        info.gname = ""
                        if src_info.isdir():
                            info.type = tarfile.DIRTYPE
                            info.mode = 0o755
                            out_tar.addfile(info)
                        elif src_info.issym():
                            info.type = tarfile.SYMTYPE
                            info.mode = 0o777
                            info.linkname = src_info.linkname
                            out_tar.addfile(info)
                        elif src_info.isfile():
                            payload = data if data is not None else b""
                            info.type = tarfile.REGTYPE
                            info.mode = 0o755 if (src_info.mode & 0o111) else 0o644
                            info.size = len(payload)
                            out_tar.addfile(info, io.BytesIO(payload))
                    m_info = tarfile.TarInfo(name=f"{prefix}/SOURCE_BUNDLE_MANIFEST.json")
                    m_info.type = tarfile.REGTYPE
                    m_info.mode = 0o644
                    m_info.uid = 0
                    m_info.gid = 0
                    m_info.uname = ""
                    m_info.gname = ""
                    m_info.mtime = commit_epoch
                    m_info.size = len(manifest_bytes)
                    out_tar.addfile(m_info, io.BytesIO(manifest_bytes))
        os.replace(tmp_path, bundle_path)
    except BaseException:
        if tmp_path.exists():
            tmp_path.unlink()
        raise

    digest = hashlib.sha256(bundle_path.read_bytes()).hexdigest()
    sha_path = target_dir / f"{bundle_name}.sha256"
    sha_path.write_text(f"{digest}  {bundle_name}\n", encoding="utf-8", newline="\n")
    return bundle_path, sha_path, digest, manifest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=REPO_ROOT, help="Git repository path")
    parser.add_argument("--ref", default="HEAD", help="Git ref/commit/tag to archive")
    parser.add_argument("--version", help="release version (defaults to VERSION file)")
    parser.add_argument("--out-dir", type=Path, help="output directory (defaults to <repo>/dist/release)")
    parser.add_argument("--epoch", type=int, help="override commit epoch in manifest and tar headers")
    args = parser.parse_args(argv)
    try:
        bundle_path, sha_path, digest, manifest = build_source_bundle(
            repo=args.repo,
            ref=args.ref,
            version=args.version,
            out_dir=args.out_dir,
            epoch=args.epoch,
        )
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(
        f"ok: built {bundle_path} (version={manifest['version']}, "
        f"commit={manifest['commit'][:12]}, notices_and_patches={len(manifest['included_notices_and_patches'])}, "
        f"sha256={digest})"
    )
    print(f"ok: wrote {sha_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
