#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Fail-closed verifier for signed OwnMesh release-manifest.v1 bundles.

Checks public key fingerprint (when supplied), detached Ed25519 signature over
``b"OwnMesh release-manifest v1\\n"`` plus exact canonical JSON bytes, manifest
schema/field strictness, SHA256SUMS consistency, on-disk artifact size and
SHA-256, and absence of unexpected extra files or symlinks.
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature

sys.path.insert(0, str(Path(__file__).resolve().parent))
from sign_manifest import (  # noqa: E402
    COMMIT_RE,
    DOMAIN_NAME,
    DOMAIN_PREFIX,
    HEX64_RE,
    KID_RE,
    MANIFEST_FILENAME,
    MANIFEST_TYPE,
    SHA256SUMS_FILENAME,
    SIGNATURE_FILENAME,
    TIMESTAMP_RE,
    VALID_CLASSIFICATIONS,
    VERSION_RE,
    canonical_json_bytes,
    load_json_strict,
    load_public_key,
    normalize_fingerprint,
    pubkey_fingerprint_sha256,
    sha256_file,
    validate_artifact_name,
)

EXPECTED_MANIFEST_KEYS = frozenset(
    {
        "artifacts",
        "commit",
        "created_at",
        "domain",
        "schema",
        "signer_fingerprint_sha256",
        "signer_kid",
        "status",
        "type",
        "version",
    }
)
EXPECTED_ARTIFACT_KEYS = frozenset({"classification", "name", "sha256", "size"})


def _read_regular_file(path: Path, label: str) -> bytes:
    if path.is_symlink():
        raise ValueError(f"refusing symlink {label}: {path}")
    if not path.is_file():
        raise ValueError(f"missing {label}: {path}")
    return path.read_bytes()


def _parse_sha256sums(raw: bytes) -> dict[str, str]:
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise ValueError(f"SHA256SUMS is not valid UTF-8: {exc}") from exc
    if "\r" in text:
        raise ValueError("SHA256SUMS must use LF line endings")
    if not text or not text.endswith("\n"):
        raise ValueError("SHA256SUMS must be non-empty and end with LF")
    entries: dict[str, str] = {}
    names: list[str] = []
    for line_no, line in enumerate(text.splitlines(), start=1):
        parts = line.split("  ", 1)
        if len(parts) != 2:
            raise ValueError(f"SHA256SUMS line {line_no} is malformed")
        digest, raw_name = parts
        if not HEX64_RE.fullmatch(digest):
            raise ValueError(f"SHA256SUMS line {line_no} has invalid sha256")
        name = validate_artifact_name(raw_name)
        if name in entries:
            raise ValueError(f"SHA256SUMS contains duplicate entry {name!r}")
        entries[name] = digest
        names.append(name)
    if names != sorted(names):
        raise ValueError("SHA256SUMS entries are not canonically sorted")
    return entries


def _validate_manifest_schema(manifest: Any) -> dict[str, Any]:
    if not isinstance(manifest, dict):
        raise ValueError("manifest must be a JSON object")
    keys = set(manifest.keys())
    if keys != EXPECTED_MANIFEST_KEYS:
        missing = sorted(EXPECTED_MANIFEST_KEYS - keys)
        extra = sorted(keys - EXPECTED_MANIFEST_KEYS)
        raise ValueError(f"manifest keys invalid (missing={missing}, extra={extra})")
    if type(manifest["schema"]) is not int or manifest["schema"] != 1:
        raise ValueError("manifest schema must be integer 1")
    if manifest["type"] != MANIFEST_TYPE:
        raise ValueError(f"manifest type must be {MANIFEST_TYPE!r}")
    if manifest["domain"] != DOMAIN_NAME:
        raise ValueError(f"manifest domain must be {DOMAIN_NAME!r}")
    if manifest["status"] != "signed":
        raise ValueError(f"manifest status must be 'signed', got {manifest['status']!r}")
    if not isinstance(manifest["version"], str) or not VERSION_RE.fullmatch(manifest["version"]):
        raise ValueError("manifest version is invalid")
    if not isinstance(manifest["commit"], str) or not COMMIT_RE.fullmatch(manifest["commit"]):
        raise ValueError("manifest commit must be a full 40-char lowercase Git SHA")
    if not isinstance(manifest["created_at"], str) or not TIMESTAMP_RE.fullmatch(manifest["created_at"]):
        raise ValueError("manifest created_at is invalid")
    if not isinstance(manifest["signer_kid"], str) or not KID_RE.fullmatch(manifest["signer_kid"]):
        raise ValueError("manifest signer_kid is invalid")
    if not isinstance(manifest["signer_fingerprint_sha256"], str) or not HEX64_RE.fullmatch(
        manifest["signer_fingerprint_sha256"]
    ):
        raise ValueError("manifest signer_fingerprint_sha256 is invalid")
    artifacts = manifest["artifacts"]
    if not isinstance(artifacts, list) or not artifacts:
        raise ValueError("manifest artifacts must be a non-empty list")
    names: list[str] = []
    for item in artifacts:
        if not isinstance(item, dict) or set(item.keys()) != EXPECTED_ARTIFACT_KEYS:
            raise ValueError("manifest artifact entry has invalid keys")
        name = item["name"]
        if not isinstance(name, str):
            raise ValueError("manifest artifact name must be a string")
        validate_artifact_name(name)
        if type(item["size"]) is not int or item["size"] < 0:
            raise ValueError(f"manifest artifact size invalid for {name!r}")
        if not isinstance(item["sha256"], str) or not HEX64_RE.fullmatch(item["sha256"]):
            raise ValueError(f"manifest artifact sha256 invalid for {name!r}")
        if item["classification"] not in VALID_CLASSIFICATIONS:
            raise ValueError(f"manifest artifact classification invalid for {name!r}")
        if name in names:
            raise ValueError(f"manifest contains duplicate artifact {name!r}")
        names.append(name)
    if names != sorted(names):
        raise ValueError("manifest artifacts are not canonically sorted")
    return manifest


def verify_release(
    *,
    artifacts_dir: Path,
    pub_path: Path,
    manifest_path: Path | None = None,
    sig_path: Path | None = None,
    sums_path: Path | None = None,
    expected_fingerprint: str | None = None,
) -> dict[str, Any]:
    """Verify a signed release directory; raise ValueError on any inconsistency."""
    if not artifacts_dir.is_dir():
        raise ValueError(f"artifacts directory not found: {artifacts_dir}")
    root = artifacts_dir.resolve()
    m_path = manifest_path if manifest_path is not None else artifacts_dir / MANIFEST_FILENAME
    s_path = sig_path if sig_path is not None else artifacts_dir / SIGNATURE_FILENAME
    c_path = sums_path if sums_path is not None else artifacts_dir / SHA256SUMS_FILENAME

    pub_key = load_public_key(pub_path)
    actual_fp = pubkey_fingerprint_sha256(pub_key)
    if expected_fingerprint is not None:
        want_fp = normalize_fingerprint(expected_fingerprint)
        if actual_fp != want_fp:
            raise ValueError(
                f"public key fingerprint mismatch: got {actual_fp}, expected {want_fp}"
            )

    manifest_raw = _read_regular_file(m_path, "manifest")
    sig_raw = _read_regular_file(s_path, "signature")
    sums_raw = _read_regular_file(c_path, "SHA256SUMS")

    manifest = _validate_manifest_schema(load_json_strict(manifest_raw, "manifest"))
    canonical = canonical_json_bytes(manifest)
    if manifest_raw != canonical:
        raise ValueError("manifest bytes are not canonical JSON")

    if manifest["signer_fingerprint_sha256"] != actual_fp:
        raise ValueError(
            f"manifest signer fingerprint {manifest['signer_fingerprint_sha256']} "
            f"does not match public key {actual_fp}"
        )

    if len(sig_raw) != 64:
        raise ValueError(f"detached Ed25519 signature must be 64 bytes, got {len(sig_raw)}")
    try:
        pub_key.verify(sig_raw, DOMAIN_PREFIX + manifest_raw)
    except InvalidSignature as exc:
        raise ValueError("Ed25519 signature verification failed") from exc

    sums = _parse_sha256sums(sums_raw)
    expected_by_name = {item["name"]: item for item in manifest["artifacts"]}
    manifest_hashes = {name: item["sha256"] for name, item in expected_by_name.items()}
    if sums != manifest_hashes:
        missing = sorted(set(manifest_hashes) - set(sums))
        extra = sorted(set(sums) - set(manifest_hashes))
        mismatched = sorted(
            name
            for name in set(manifest_hashes) & set(sums)
            if manifest_hashes[name] != sums[name]
        )
        raise ValueError(
            f"SHA256SUMS mismatch (missing={missing}, extra={extra}, mismatched={mismatched})"
        )

    for name, item in expected_by_name.items():
        candidate = root / Path(*name.split("/"))
        resolved = candidate.resolve()
        try:
            resolved.relative_to(root)
        except ValueError as exc:
            raise ValueError(f"artifact path escapes directory: {name!r}") from exc
        if candidate.is_symlink():
            raise ValueError(f"refusing symlink artifact: {name!r}")
        if not candidate.is_file():
            raise ValueError(f"missing artifact on disk: {name!r}")
        actual_sha, actual_size = sha256_file(candidate)
        if actual_size != item["size"]:
            raise ValueError(
                f"artifact size mismatch for {name!r}: got {actual_size}, expected {item['size']}"
            )
        if actual_sha != item["sha256"]:
            raise ValueError(
                f"artifact sha256 mismatch for {name!r}: got {actual_sha}, expected {item['sha256']}"
            )

    allowed_metadata_paths = {m_path.resolve(), s_path.resolve(), c_path.resolve(), pub_path.resolve()}
    extra_files: list[str] = []
    for current, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames.sort()
        filenames.sort()
        current_path = Path(current)
        for dirname in dirnames:
            dpath = current_path / dirname
            if dpath.is_symlink():
                raise ValueError(
                    f"unexpected symlink directory in artifacts dir: {dpath.relative_to(root).as_posix()}"
                )
        for filename in filenames:
            fpath = current_path / filename
            rel = fpath.relative_to(root).as_posix()
            if fpath.is_symlink():
                raise ValueError(f"unexpected symlink in artifacts dir: {rel}")
            if rel in expected_by_name:
                continue
            if fpath.resolve() in allowed_metadata_paths:
                continue
            extra_files.append(rel)
    if extra_files:
        raise ValueError(f"unexpected extra file(s) in artifacts dir: {extra_files}")

    return manifest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifacts-dir", type=Path, required=True)
    parser.add_argument("--pub", type=Path, required=True, help="Ed25519 public key PEM")
    parser.add_argument("--manifest", type=Path, help="defaults to <artifacts-dir>/release-manifest.v1.json")
    parser.add_argument("--sig", type=Path, help="defaults to <artifacts-dir>/release-manifest.v1.json.sig")
    parser.add_argument("--sums", type=Path, help="defaults to <artifacts-dir>/SHA256SUMS")
    parser.add_argument("--expected-fingerprint", help="expected SHA-256 SPKI fingerprint")
    args = parser.parse_args(argv)
    try:
        manifest = verify_release(
            artifacts_dir=args.artifacts_dir,
            pub_path=args.pub,
            manifest_path=args.manifest,
            sig_path=args.sig,
            sums_path=args.sums,
            expected_fingerprint=args.expected_fingerprint,
        )
    except (OSError, ValueError, TypeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    unsigned_count = sum(
        1 for item in manifest["artifacts"] if item["classification"] == "unsigned"
    )
    print(
        f"ok: verified OwnMesh {manifest['version']} ({manifest['commit'][:12]}), "
        f"kid={manifest['signer_kid']}, fingerprint={manifest['signer_fingerprint_sha256']}, "
        f"artifacts={len(manifest['artifacts'])} ({unsigned_count} labeled unsigned)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
