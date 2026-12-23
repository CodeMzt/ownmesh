#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Helpers for reproducible unsigned image release metadata and OCI layouts."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import tarfile
from pathlib import Path
from typing import Any

DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
INDEX_MEDIA_TYPES = {
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
}


def validate_digest(value: Any, label: str) -> str:
    if not isinstance(value, str) or not DIGEST_RE.fullmatch(value):
        raise ValueError(f"{label} must be sha256:<64 lowercase hex>")
    return value


def normalize_metadata(path: Path) -> dict[str, str]:
    try:
        obj = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"cannot read build metadata {path}: {exc}") from exc
    if not isinstance(obj, dict):
        raise TypeError(f"build metadata {path} is not an object")
    manifest = validate_digest(obj.get("containerimage.digest"), "containerimage.digest")
    config = validate_digest(obj.get("containerimage.config.digest"), "containerimage.config.digest")
    return {"manifest_digest": manifest, "config_digest": config}


def _read_oci_files(path: Path) -> dict[str, bytes]:
    if path.is_file():
        files: dict[str, bytes] = {}
        try:
            with tarfile.open(path, "r:*") as tf:
                for member in tf.getmembers():
                    if member.issym() or member.islnk() or member.isdev():
                        raise ValueError(f"unsafe OCI tar entry {member.name!r}")
                    if not member.isfile():
                        continue
                    name = member.name
                    while name.startswith("./"):
                        name = name[2:]
                    if ".." in Path(name).parts or name.startswith("/"):
                        raise ValueError(f"unsafe OCI tar entry {member.name!r}")
                    if name in {"index.json", "oci-layout"} or name.startswith("blobs/"):
                        extracted = tf.extractfile(member)
                        if extracted is not None:
                            files[name] = extracted.read()
        except (OSError, tarfile.TarError) as exc:
            raise ValueError(f"cannot read OCI tar {path}: {exc}") from exc
        return files
    files = {}
    try:
        index_raw = (path / "index.json").read_bytes()
    except OSError as exc:
        raise ValueError(f"cannot read OCI layout {path}: {exc}") from exc
    files["index.json"] = index_raw
    for blob in sorted((path / "blobs").rglob("*")):
        if blob.is_file():
            rel = blob.relative_to(path).as_posix()
            files[rel] = blob.read_bytes()
    return files


def _pick_manifest(manifests: Any) -> dict[str, Any]:
    if not isinstance(manifests, list) or not manifests:
        raise ValueError("OCI index has no manifests")
    if len(manifests) == 1:
        entry = manifests[0]
        if not isinstance(entry, dict):
            raise TypeError("OCI manifest entry is not an object")
        platform = entry.get("platform")
        if platform is not None:
            if not isinstance(platform, dict):
                raise ValueError("OCI manifest entry platform is malformed")
            os_name = platform.get("os")
            arch = platform.get("architecture")
            if (os_name is not None and os_name != "linux") or (
                arch is not None and arch != "amd64"
            ):
                raise ValueError(
                    f"OCI manifest platform mismatch: got {os_name!r}/{arch!r}, expected linux/amd64"
                )
    else:
        entry = next(
            (
                item
                for item in manifests
                if isinstance(item, dict)
                and isinstance(item.get("platform"), dict)
                and item["platform"].get("os") == "linux"
                and item["platform"].get("architecture") == "amd64"
            ),
            None,
        )
        if entry is None:
            raise ValueError("OCI index has no linux/amd64 manifest")
    if not isinstance(entry, dict):
        raise TypeError("OCI manifest entry is not an object")
    if not isinstance(entry.get("digest"), str):
        raise TypeError("OCI manifest entry digest is not a string")
    return entry


def _blob(files: dict[str, bytes], digest: Any, label: str) -> bytes:
    digest = validate_digest(digest, label)
    blob = files.get("blobs/sha256/" + digest.split(":", 1)[1])
    if blob is None:
        raise ValueError(f"missing OCI blob {digest} for {label}")
    if "sha256:" + hashlib.sha256(blob).hexdigest() != digest:
        raise ValueError(f"OCI blob hash mismatch for {label}")
    return blob


def oci_layout_digests(path: Path) -> dict[str, str]:
    files = _read_oci_files(Path(path))
    try:
        index = json.loads(files["index.json"].decode("utf-8"))
    except (KeyError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"invalid OCI index.json: {exc}") from exc
    if not isinstance(index, dict):
        raise TypeError("OCI index.json is not an object")
    entry = _pick_manifest(index.get("manifests"))
    if entry.get("mediaType") in INDEX_MEDIA_TYPES:
        nested_raw = _blob(files, entry.get("digest"), "OCI index")
        try:
            nested = json.loads(nested_raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError(f"invalid nested OCI index: {exc}") from exc
        if not isinstance(nested, dict):
            raise TypeError("nested OCI index is not an object")
        entry = _pick_manifest(nested.get("manifests"))
    manifest_digest = validate_digest(entry.get("digest"), "OCI image manifest digest")
    manifest_raw = _blob(files, manifest_digest, "OCI image manifest")
    try:
        manifest = json.loads(manifest_raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"invalid OCI image manifest: {exc}") from exc
    if not isinstance(manifest, dict) or not isinstance(manifest.get("config"), dict):
        raise TypeError("OCI image manifest has no config object")
    config_digest = validate_digest(manifest["config"].get("digest"), "OCI config digest")
    _blob(files, config_digest, "OCI config")
    return {"manifest_digest": manifest_digest, "config_digest": config_digest}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    meta = sub.add_parser("metadata-digest", help="normalize buildx metadata JSON")
    meta.add_argument("metadata", type=Path)
    oci = sub.add_parser("oci-digest", help="read manifest/config digests from an OCI layout")
    oci.add_argument("layout", type=Path)
    args = parser.parse_args(argv)
    try:
        result = (
            normalize_metadata(args.metadata)
            if args.command == "metadata-digest"
            else oci_layout_digests(args.layout)
        )
    except (TypeError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
