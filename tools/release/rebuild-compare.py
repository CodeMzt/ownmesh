#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Rebuild a released commit independently and compare image digests to a manifest."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
from release_manifest import MAIN_IMAGES, RELEASE_REFS
from release_utils import normalize_metadata, oci_layout_digests, validate_digest


def _run(args: list[str], *, cwd: Path | None = None, env: dict[str, str] | None = None) -> str:
    proc = subprocess.run(
        args,
        cwd=str(cwd) if cwd else None,
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"command failed ({proc.returncode}): {' '.join(args)}\n{proc.stdout}")
    return proc.stdout


def _common_args(commit: str, epoch: int) -> list[str]:
    return [
        "--platform",
        "linux/amd64",
        "--provenance=false",
        "--sbom=false",
        "--build-arg",
        f"SOURCE_DATE_EPOCH={epoch}",
        "--label",
        f"org.opencontainers.image.revision={commit}",
        "--label",
        "org.opencontainers.image.source=https://github.com/codemzt/ownmesh",
    ]


def _extract_oci(tar_path: Path, dest: Path) -> None:
    dest.mkdir(parents=True, exist_ok=True)
    try:
        with tarfile.open(tar_path, "r:*") as tf:
            if sys.version_info >= (3, 12):
                tf.extractall(dest, filter="data")
            else:
                tf.extractall(dest)
    except (OSError, tarfile.TarError) as exc:
        raise RuntimeError(f"cannot extract OCI layout {tar_path}: {exc}") from exc


def _build_image(
    builder: str,
    source: Path,
    image: str,
    commit: str,
    epoch: int,
    work: Path,
    *,
    core_layout: Path | None = None,
) -> tuple[dict[str, str], Path | None]:
    base = [
        "docker",
        "buildx",
        "build",
        "--builder",
        builder,
        "--no-cache",
        *_common_args(commit, epoch),
    ]
    meta = work / "meta" / f"{image}.json"
    meta.parent.mkdir(parents=True, exist_ok=True)
    env = {**os.environ, "SOURCE_DATE_EPOCH": str(epoch)}
    if image == "egress-core":
        oci_tar = work / "oci" / "egress-core.tar"
        layout = work / "oci" / "egress-core"
        oci_tar.parent.mkdir(parents=True, exist_ok=True)
        cmd = [
            *base,
            "--file",
            "deploy/images/egress/Dockerfile",
            "--output",
            f"type=oci,dest={oci_tar},rewrite-timestamp=true,oci-mediatypes=true",
            ".",
        ]
        _run(cmd, cwd=source, env=env)
        _extract_oci(oci_tar, layout)
        digests = oci_layout_digests(layout)
        meta.write_text(json.dumps(digests, sort_keys=True) + "\n", encoding="utf-8")
        return digests, layout
    files = {
        "control": "deploy/images/control-plane/Dockerfile",
        "caddy": "deploy/images/caddy/Dockerfile",
        "overlay": "deploy/images/overlay-client/Dockerfile",
        "egress": "deploy/images/egress/Dockerfile.dataplane",
    }
    cmd = [*base, "--file", files[image]]
    if image == "egress":
        if core_layout is None:
            raise RuntimeError("egress build requires an egress-core OCI layout")
        cmd += [
            "--build-context",
            f"core=oci-layout://{core_layout.resolve()}",
            "--build-arg",
            "EGRESS_CORE_IMAGE=core",
        ]
    cmd += [
        "--output",
        f"type=image,name={RELEASE_REFS[image]},push=false,rewrite-timestamp=true,oci-mediatypes=true",
        "--metadata-file",
        str(meta),
        ".",
    ]
    _run(cmd, cwd=source, env=env)
    digests = normalize_metadata(meta)
    meta.write_text(json.dumps(digests, sort_keys=True) + "\n", encoding="utf-8")
    return digests, None


def _check_lock(path: Path, manifest: dict[str, Any]) -> None:
    try:
        import tomllib
    except ModuleNotFoundError as exc:  # pragma: no cover - Python 3.11+
        raise RuntimeError("rebuild-compare requires Python 3.11+ for lock verification") from exc
    try:
        lock = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise RuntimeError(f"cannot read lock {path}: {exc}") from exc
    if lock.get("schema") != 1 or lock.get("status") != "release-unsigned" or lock.get("resolved") is not True:
        raise RuntimeError("lock must have schema=1, status=release-unsigned, resolved=true")
    images = lock.get("images")
    if not isinstance(images, dict):
        raise TypeError("lock [images] table is not an object")
    for name in MAIN_IMAGES:
        entry = images.get(name)
        if not isinstance(entry, dict):
            raise TypeError(f"lock images.{name} is not an object")
        expected = manifest["images"][name]
        if entry.get("ref") != expected["ref"] or entry.get("digest") != expected["manifest_digest"]:
            raise RuntimeError(f"lock images.{name} does not match the release manifest")
    headscale = images.get("headscale")
    if not isinstance(headscale, dict) or headscale.get("ref") != manifest["upstream"]["headscale"]["ref"]:
        raise RuntimeError("lock images.headscale ref does not match the release manifest")
    if headscale.get("digest") != manifest["upstream"]["headscale"]["digest"]:
        raise RuntimeError("lock images.headscale digest does not match the release manifest")
    print(f"lock: {path} matches release manifest")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True, help="release-manifest.json to compare against")
    parser.add_argument("--repo", type=Path, default=Path("."), help="Git repository containing the released commit")
    parser.add_argument("--lock", type=Path, help="optional images.lock.toml to check against the manifest")
    args = parser.parse_args(argv)
    try:
        manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"error: cannot read manifest: {exc}", file=sys.stderr)
        return 2
    if not isinstance(manifest, dict) or manifest.get("status") != "unsigned-m0.5":
        print("error: manifest status must be unsigned-m0.5", file=sys.stderr)
        return 2
    try:
        commit = manifest["commit"]
        if not isinstance(commit, str):
            raise TypeError("manifest commit is not a string")
        if len(commit) != 40:
            raise ValueError("manifest commit is malformed")
        epoch = manifest["source_date_epoch"]
        if not isinstance(epoch, int) or isinstance(epoch, bool):
            raise TypeError("manifest source_date_epoch is not an integer")
        if epoch < 0:
            raise ValueError("manifest source_date_epoch is malformed")
        buildkit_image = manifest["buildkit"]["image"]
        if not isinstance(buildkit_image, str):
            raise TypeError("manifest buildkit image is not a string")
        if "@sha256:" not in buildkit_image:
            raise ValueError("manifest buildkit image is not digest-pinned")
        expected_images = manifest["images"]
        for name in MAIN_IMAGES:
            entry = expected_images[name]
            if entry["ref"] != RELEASE_REFS[name]:
                raise ValueError(f"manifest images.{name}.ref is unexpected")
            validate_digest(entry["manifest_digest"], f"images.{name}.manifest_digest")
            validate_digest(entry["config_digest"], f"images.{name}.config_digest")
    except (KeyError, TypeError, ValueError) as exc:
        print(f"error: malformed manifest: {exc}", file=sys.stderr)
        return 2
    if args.lock:
        try:
            _check_lock(args.lock, manifest)
        except (KeyError, TypeError, ValueError, RuntimeError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
    repo = args.repo.resolve()
    builder = f"ownmesh-rebuild-{os.getpid()}"
    worktree_dir = Path(tempfile.mkdtemp(prefix="ownmesh-rebuild-src-"))
    worktree = worktree_dir / "src"
    work = Path(tempfile.mkdtemp(prefix="ownmesh-rebuild-out-"))
    created_worktree = False
    created_builder = False
    try:
        buildx_lines = _run(["docker", "buildx", "version"]).splitlines()
        local_buildx = buildx_lines[0].strip() if buildx_lines else ""
        expected_buildx = manifest.get("buildx_version")
        if (
            isinstance(expected_buildx, str)
            and expected_buildx.strip()
            and local_buildx != expected_buildx.strip()
        ):
            print(
                f"warning: local buildx version ({local_buildx!r}) differs from "
                f"manifest buildx_version ({expected_buildx.strip()!r})",
                file=sys.stderr,
            )
        _run(["git", "-C", str(repo), "rev-parse", "--verify", f"{commit}^{{commit}}"])
        _run(["git", "-C", str(repo), "worktree", "add", "--detach", str(worktree), commit])
        created_worktree = True
        _run(
            [
                "docker",
                "buildx",
                "create",
                "--name",
                builder,
                "--driver",
                "docker-container",
                "--driver-opt",
                f"image={buildkit_image}",
            ]
        )
        created_builder = True
        _run(["docker", "buildx", "inspect", "--bootstrap", builder])
        core_expected = manifest.get("internal_images", {}).get("egress-core")
        core_actual, core_layout = _build_image(builder, worktree, "egress-core", commit, epoch, work)
        rows: list[tuple[str, bool, str, str]] = []
        if isinstance(core_expected, dict):
            ok = (
                core_actual["manifest_digest"] == core_expected.get("manifest_digest")
                and core_actual["config_digest"] == core_expected.get("config_digest")
            )
            rows.append(
                (
                    "egress-core",
                    ok,
                    core_actual["manifest_digest"],
                    str(core_expected.get("manifest_digest")),
                )
            )
            print(
                f"egress-core: {'MATCH' if ok else 'MISMATCH'}\n"
                f"  manifest actual={core_actual['manifest_digest']} expected={core_expected.get('manifest_digest')}\n"
                f"  config   actual={core_actual['config_digest']} expected={core_expected.get('config_digest')}"
            )
        for name in MAIN_IMAGES:
            actual, _layout = _build_image(
                builder,
                worktree,
                name,
                commit,
                epoch,
                work,
                core_layout=core_layout if name == "egress" else None,
            )
            expected = expected_images[name]
            ok = (
                actual["manifest_digest"] == expected["manifest_digest"]
                and actual["config_digest"] == expected["config_digest"]
            )
            rows.append((name, ok, actual["manifest_digest"], expected["manifest_digest"]))
            print(
                f"{name}: {'MATCH' if ok else 'MISMATCH'}\n"
                f"  manifest actual={actual['manifest_digest']} expected={expected['manifest_digest']}\n"
                f"  config   actual={actual['config_digest']} expected={expected['config_digest']}"
            )
        if not all(row[1] for row in rows):
            print("FAIL: rebuilt digests differ from the release manifest", file=sys.stderr)
            return 1
        print("PASS: all rebuilt image digests match the release manifest")
        return 0
    except (OSError, RuntimeError, TypeError, ValueError, KeyError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    finally:
        if created_builder:
            subprocess.run(
                ["docker", "buildx", "rm", builder],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )
        if created_worktree:
            subprocess.run(
                ["git", "-C", str(repo), "worktree", "remove", "--force", str(worktree)],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )
        shutil.rmtree(worktree_dir, ignore_errors=True)
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
