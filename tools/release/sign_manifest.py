#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline Ed25519 key generation and release-manifest v1 signing helper.

Generates an offline Ed25519 signing key outside the repository tree, builds
canonical sorted SHA256SUMS and release-manifest.v1.json, and writes a detached
raw 64-byte Ed25519 signature over ``b"OwnMesh release-manifest v1\\n"`` plus the
exact canonical JSON bytes of the manifest.

No private key is ever embedded, logged, or permitted inside the repository.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
DOMAIN_NAME = "OwnMesh release-manifest v1"
DOMAIN_PREFIX = b"OwnMesh release-manifest v1\n"
MANIFEST_TYPE = "ownmesh.release-manifest"
MANIFEST_FILENAME = "release-manifest.v1.json"
SIGNATURE_FILENAME = "release-manifest.v1.json.sig"
SHA256SUMS_FILENAME = "SHA256SUMS"
VALID_CLASSIFICATIONS = frozenset({"unsigned", "signed", "source", "metadata"})
VALID_STATUSES = frozenset({"unsigned", "signed"})

VERSION_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.-]+)?$")
COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
TIMESTAMP_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")
KID_RE = re.compile(r"^release-[a-z0-9_-]{1,32}$")
DRIVE_RE = re.compile(r"^[A-Za-z]:")


def canonical_json_bytes(obj: Any) -> bytes:
    """Serialize obj as deterministic compact UTF-8 JSON with no trailing newline."""
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON object key {key!r}")
        obj[key] = value
    return obj


def _reject_constant(token: str) -> Any:
    raise ValueError(f"non-standard JSON constant {token!r} is forbidden")


def load_json_strict(raw: bytes, label: str) -> Any:
    """Decode UTF-8 JSON while rejecting duplicate keys and NaN/Infinity."""
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise ValueError(f"{label} is not valid UTF-8: {exc}") from exc
    try:
        return json.loads(
            text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_constant,
        )
    except json.JSONDecodeError as exc:
        raise ValueError(f"{label} is not valid JSON: {exc}") from exc


def pubkey_fingerprint_sha256(public_key: Ed25519PublicKey) -> str:
    """SHA-256 lowercase hex of the DER-encoded SubjectPublicKeyInfo."""
    der = public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return hashlib.sha256(der).hexdigest()


def format_fingerprint_colons(fp_hex: str) -> str:
    """Render a 64-hex fingerprint as colon-separated uppercase byte pairs."""
    normalized = normalize_fingerprint(fp_hex)
    return ":".join(normalized[i : i + 2].upper() for i in range(0, 64, 2))


def normalize_fingerprint(value: str) -> str:
    """Accept 64-char hex or colon-separated pairs; return lowercase 64-char hex."""
    cleaned = value.strip().replace(":", "").lower()
    if not HEX64_RE.fullmatch(cleaned):
        raise ValueError("fingerprint must be 64 hex characters (optional colon separators)")
    return cleaned


def public_key_pem(public_key: Ed25519PublicKey) -> bytes:
    """Serialize an Ed25519 public key as PEM SubjectPublicKeyInfo."""
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def sha256_file(path: Path) -> tuple[str, int]:
    """Stream-hash a regular file and return (lowercase_sha256, byte_size)."""
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
            size += len(chunk)
    return digest.hexdigest(), size


def validate_artifact_name(name: str) -> str:
    """Validate a relative POSIX artifact path suitable for manifests and SHA256SUMS."""
    if not name:
        raise ValueError("artifact name must not be empty")
    if "\\" in name or "\n" in name or "\r" in name or "\x00" in name:
        raise ValueError(f"artifact name contains forbidden characters: {name!r}")
    if name.startswith("/") or name.endswith("/") or DRIVE_RE.match(name):
        raise ValueError(f"artifact name must be a relative POSIX path: {name!r}")
    parts = name.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise ValueError(f"artifact name contains unsafe path segment: {name!r}")
    return name


def _ensure_outside_repo(path: Path, repo_root: Path) -> None:
    resolved_path = path.resolve()
    resolved_repo = repo_root.resolve()
    try:
        resolved_path.relative_to(resolved_repo)
    except ValueError:
        return
    raise ValueError("refusing to write private key inside the repository tree")


def write_private_key_pem(
    path: Path,
    private_key: Ed25519PrivateKey,
    *,
    repo_root: Path = REPO_ROOT,
) -> None:
    """Write an Ed25519 PKCS#8 PEM private key with mode 0400 outside repo_root."""
    _ensure_outside_repo(path, repo_root)
    if path.exists() or path.is_symlink():
        raise ValueError(f"refusing to overwrite existing path: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        try:
            os.chmod(path.parent, 0o700)
        except OSError:
            pass
    pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY
    fd = os.open(str(path), flags, 0o400)
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o400)
        with os.fdopen(fd, "wb") as handle:
            handle.write(pem)
            handle.flush()
            os.fsync(handle.fileno())
    except BaseException:
        try:
            path.unlink()
        except OSError:
            pass
        raise
    if os.name == "nt":
        os.chmod(path, stat.S_IREAD)
    else:
        os.chmod(path, 0o400)


def write_public_key_pem(path: Path, public_key: Ed25519PublicKey) -> None:
    """Write an Ed25519 public key PEM without overwriting an existing path."""
    if path.exists() or path.is_symlink():
        raise ValueError(f"refusing to overwrite existing path: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY
    fd = os.open(str(path), flags, 0o644)
    with os.fdopen(fd, "wb") as handle:
        handle.write(public_key_pem(public_key))
        handle.flush()
        os.fsync(handle.fileno())


def load_private_key(path: Path) -> Ed25519PrivateKey:
    """Load an Ed25519 private key from PEM; reject symlinks and loose POSIX modes."""
    if path.is_symlink():
        raise ValueError(f"refusing symlink private key: {path}")
    if not path.is_file():
        raise ValueError(f"private key file not found: {path}")
    if os.name != "nt":
        mode = stat.S_IMODE(path.stat().st_mode)
        if mode & 0o077:
            raise ValueError(
                f"private key {path} has unsafe permissions {mode:04o}; expected 0400"
            )
    try:
        key = serialization.load_pem_private_key(path.read_bytes(), password=None)
    except Exception as exc:
        raise ValueError(f"cannot load private key {path}: {exc}") from exc
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("private key must be an Ed25519 key")
    return key


def load_public_key(path: Path) -> Ed25519PublicKey:
    """Load an Ed25519 public key from PEM; reject symlinks and non-Ed25519 keys."""
    if path.is_symlink():
        raise ValueError(f"refusing symlink public key: {path}")
    if not path.is_file():
        raise ValueError(f"public key file not found: {path}")
    try:
        key = serialization.load_pem_public_key(path.read_bytes())
    except Exception as exc:
        raise ValueError(f"cannot load public key {path}: {exc}") from exc
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("public key must be an Ed25519 key")
    return key


def classify_artifact(
    name: str,
    overrides: dict[str, str],
    default_classification: str,
) -> str:
    """Determine honest per-artifact classification (never infers 'signed')."""
    if name in overrides:
        value = overrides[name]
        if value not in VALID_CLASSIFICATIONS:
            raise ValueError(f"invalid classification {value!r} for {name!r}")
        return value
    if name.endswith("-source.tar.gz"):
        return "source"
    if (
        name == SHA256SUMS_FILENAME
        or name.endswith((".json", ".toml", ".sha256", ".txt", ".md"))
    ):
        return "metadata"
    if default_classification not in VALID_CLASSIFICATIONS:
        raise ValueError(f"invalid default classification {default_classification!r}")
    return default_classification


def collect_artifacts(
    artifacts_dir: Path,
    *,
    exclude_names: set[str] | None = None,
    overrides: dict[str, str] | None = None,
    default_classification: str = "unsigned",
) -> list[dict[str, Any]]:
    """Hash all regular files under artifacts_dir in canonical sorted order."""
    if not artifacts_dir.is_dir():
        raise ValueError(f"artifacts directory not found: {artifacts_dir}")
    excluded = set(exclude_names or ())
    override_map = dict(overrides or {})
    if default_classification not in VALID_CLASSIFICATIONS:
        raise ValueError(f"invalid default classification {default_classification!r}")
    entries: list[dict[str, Any]] = []
    root = artifacts_dir.resolve()
    for current, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames.sort()
        filenames.sort()
        current_path = Path(current)
        for dirname in dirnames:
            dpath = current_path / dirname
            if dpath.is_symlink():
                rel = dpath.relative_to(root).as_posix()
                raise ValueError(f"refusing symlink directory inside artifacts dir: {rel}")
        for filename in filenames:
            fpath = current_path / filename
            rel = fpath.relative_to(root).as_posix()
            if fpath.is_symlink():
                raise ValueError(f"refusing symlink file inside artifacts dir: {rel}")
            if rel in excluded:
                continue
            name = validate_artifact_name(rel)
            sha256_hex, size = sha256_file(fpath)
            entries.append(
                {
                    "classification": classify_artifact(name, override_map, default_classification),
                    "name": name,
                    "sha256": sha256_hex,
                    "size": size,
                }
            )
    entries.sort(key=lambda item: item["name"])
    if not entries:
        raise ValueError(f"no release artifacts found in {artifacts_dir}")
    unknown_overrides = sorted(set(override_map) - {item["name"] for item in entries})
    if unknown_overrides:
        raise ValueError(f"classification override targets missing artifact(s): {unknown_overrides}")
    return entries


def build_sha256sums(artifacts: list[dict[str, Any]]) -> str:
    """Render canonical sorted SHA256SUMS (LF line endings)."""
    ordered = sorted(artifacts, key=lambda item: item["name"])
    return "".join(f"{item['sha256']}  {item['name']}\n" for item in ordered)


def default_created_at() -> str:
    """Return UTC timestamp from SOURCE_DATE_EPOCH if set, otherwise current UTC."""
    raw_epoch = os.environ.get("SOURCE_DATE_EPOCH", "").strip()
    if raw_epoch:
        if not re.fullmatch(r"[0-9]+", raw_epoch):
            raise ValueError("SOURCE_DATE_EPOCH must be a non-negative integer")
        dt = datetime.fromtimestamp(int(raw_epoch, 10), tz=timezone.utc)
    else:
        dt = datetime.now(timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def build_manifest_object(
    *,
    version: str,
    commit: str,
    created_at: str,
    artifacts: list[dict[str, Any]],
    status: str,
    signer_kid: str | None = None,
    signer_fingerprint_sha256: str | None = None,
) -> dict[str, Any]:
    """Build a validated release-manifest.v1 dict."""
    if not VERSION_RE.fullmatch(version):
        raise ValueError(f"invalid version {version!r}; expected SemVer like 1.0.0")
    if not COMMIT_RE.fullmatch(commit):
        raise ValueError("commit must be a full 40-char lowercase Git SHA")
    if not TIMESTAMP_RE.fullmatch(created_at):
        raise ValueError("created_at must be UTC ISO-8601 YYYY-MM-DDTHH:MM:SSZ")
    if status not in VALID_STATUSES:
        raise ValueError(f"status must be one of {sorted(VALID_STATUSES)}")
    if not artifacts:
        raise ValueError("manifest must contain at least one artifact")
    ordered = sorted(artifacts, key=lambda item: item["name"])
    seen: set[str] = set()
    for item in ordered:
        name = validate_artifact_name(item["name"])
        if name in seen:
            raise ValueError(f"duplicate artifact name {name!r}")
        seen.add(name)
        if not HEX64_RE.fullmatch(item["sha256"]):
            raise ValueError(f"invalid sha256 for {name!r}")
        if type(item["size"]) is not int or item["size"] < 0:
            raise ValueError(f"invalid size for {name!r}")
        if item["classification"] not in VALID_CLASSIFICATIONS:
            raise ValueError(f"invalid classification for {name!r}")
    manifest: dict[str, Any] = {
        "artifacts": ordered,
        "commit": commit,
        "created_at": created_at,
        "domain": DOMAIN_NAME,
        "schema": 1,
        "status": status,
        "type": MANIFEST_TYPE,
        "version": version,
    }
    if status == "signed":
        if not signer_kid or not KID_RE.fullmatch(signer_kid):
            raise ValueError("signer_kid must match ^release-[a-z0-9_-]{1,32}$")
        if not signer_fingerprint_sha256:
            raise ValueError("signer_fingerprint_sha256 is required when status is signed")
        manifest["signer_fingerprint_sha256"] = normalize_fingerprint(signer_fingerprint_sha256)
        manifest["signer_kid"] = signer_kid
    else:
        if signer_kid is not None or signer_fingerprint_sha256 is not None:
            raise ValueError("unsigned manifests must not include signer fields")
    return manifest


def sign_canonical_bytes(private_key: Ed25519PrivateKey, canonical_bytes: bytes) -> bytes:
    """Sign DOMAIN_PREFIX + canonical_bytes with Ed25519."""
    return private_key.sign(DOMAIN_PREFIX + canonical_bytes)


def parse_classification_args(
    items: list[str] | None,
    map_path: Path | None,
) -> dict[str, str]:
    """Parse --classification NAME=CLASS flags and optional JSON map."""
    overrides: dict[str, str] = {}
    if map_path is not None:
        raw = load_json_strict(map_path.read_bytes(), str(map_path))
        if not isinstance(raw, dict):
            raise ValueError("classification map must be a JSON object")
        for key, value in raw.items():
            if not isinstance(key, str) or not isinstance(value, str):
                raise ValueError("classification map keys and values must be strings")
            name = validate_artifact_name(key)
            if value not in VALID_CLASSIFICATIONS:
                raise ValueError(f"invalid classification {value!r} for {name!r}")
            overrides[name] = value
    for item in items or []:
        if "=" not in item:
            raise ValueError(f"--classification must be NAME=CLASS, got {item!r}")
        raw_name, raw_class = item.split("=", 1)
        name = validate_artifact_name(raw_name.strip())
        classification = raw_class.strip()
        if classification not in VALID_CLASSIFICATIONS:
            raise ValueError(f"invalid classification {classification!r} for {name!r}")
        overrides[name] = classification
    return overrides


def _write_bytes_atomic(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp-{os.getpid()}")
    tmp.write_bytes(data)
    os.replace(tmp, path)


def _cmd_keygen(args: argparse.Namespace) -> int:
    key = Ed25519PrivateKey.generate()
    pub = key.public_key()
    fp_hex = pubkey_fingerprint_sha256(pub)
    write_private_key_pem(args.out_key, key)
    if args.out_pub is not None:
        write_public_key_pem(args.out_pub, pub)
    print(f"wrote private key (offline, restricted mode): {args.out_key}")
    if args.out_pub is not None:
        print(f"wrote public key: {args.out_pub}")
    if args.kid:
        if not KID_RE.fullmatch(args.kid):
            raise ValueError("kid must match ^release-[a-z0-9_-]{1,32}$")
        print(f"kid: {args.kid}")
    print(f"fingerprint_sha256: {fp_hex}")
    print(f"fingerprint_display: {format_fingerprint_colons(fp_hex)}")
    print("public_key_pem:")
    sys.stdout.write(public_key_pem(pub).decode("ascii"))
    if os.name == "nt":
        print(
            "note: store the private key on encrypted offline media / HSM and restrict "
            "OS ACLs; never copy it into the repository or CI secrets.",
            file=sys.stderr,
        )
    return 0


def _write_manifest_outputs(
    *,
    artifacts_dir: Path,
    out_dir: Path,
    version: str,
    commit: str,
    created_at: str,
    manifest_name: str,
    sig_name: str,
    sums_name: str,
    overrides: dict[str, str],
    default_classification: str,
    extra_excludes: set[str],
    private_key: Ed25519PrivateKey | None,
    signer_kid: str | None,
) -> dict[str, Any]:
    excluded = {manifest_name, sig_name, sums_name} | extra_excludes
    artifacts = collect_artifacts(
        artifacts_dir,
        exclude_names=excluded,
        overrides=overrides,
        default_classification=default_classification,
    )
    sums_text = build_sha256sums(artifacts)
    if private_key is not None:
        fp_hex = pubkey_fingerprint_sha256(private_key.public_key())
        manifest = build_manifest_object(
            version=version,
            commit=commit,
            created_at=created_at,
            artifacts=artifacts,
            status="signed",
            signer_kid=signer_kid,
            signer_fingerprint_sha256=fp_hex,
        )
    else:
        manifest = build_manifest_object(
            version=version,
            commit=commit,
            created_at=created_at,
            artifacts=artifacts,
            status="unsigned",
        )
    canonical = canonical_json_bytes(manifest)
    _write_bytes_atomic(out_dir / sums_name, sums_text.encode("utf-8"))
    _write_bytes_atomic(out_dir / manifest_name, canonical)
    if private_key is not None:
        sig = sign_canonical_bytes(private_key, canonical)
        _write_bytes_atomic(out_dir / sig_name, sig)
    return manifest


def _add_manifest_common_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--artifacts-dir", type=Path, required=True)
    parser.add_argument("--out-dir", type=Path, help="defaults to --artifacts-dir")
    parser.add_argument("--version", required=True, help="release SemVer (e.g. 1.0.0)")
    parser.add_argument("--commit", required=True, help="full 40-char lowercase Git SHA")
    parser.add_argument("--created-at", help="UTC ISO-8601 YYYY-MM-DDTHH:MM:SSZ")
    parser.add_argument("--manifest-name", default=MANIFEST_FILENAME)
    parser.add_argument("--sig-name", default=SIGNATURE_FILENAME)
    parser.add_argument("--sums-name", default=SHA256SUMS_FILENAME)
    parser.add_argument(
        "--default-classification",
        choices=sorted(VALID_CLASSIFICATIONS),
        default="unsigned",
    )
    parser.add_argument(
        "--classification",
        action="append",
        help="per-artifact override NAME=CLASS (repeatable)",
    )
    parser.add_argument("--classification-map", type=Path, help="JSON map {name: class}")
    parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        help="relative filename inside artifacts-dir to exclude (repeatable)",
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    kg = sub.add_parser("keygen", help="generate an offline Ed25519 release signing key")
    kg.add_argument("--out-key", type=Path, required=True, help="private key path outside repo")
    kg.add_argument("--out-pub", type=Path, help="optional public key PEM output path")
    kg.add_argument("--kid", help="optional key id (release-...)")

    mf = sub.add_parser("manifest", help="write unsigned release-manifest.v1.json and SHA256SUMS")
    _add_manifest_common_args(mf)

    sg = sub.add_parser("sign", help="write and Ed25519-sign release-manifest.v1.json and SHA256SUMS")
    _add_manifest_common_args(sg)
    sg.add_argument("--key", type=Path, required=True, help="offline Ed25519 private key PEM")
    sg.add_argument("--kid", required=True, help="key id matching ^release-[a-z0-9_-]{1,32}$")

    args = parser.parse_args(argv)
    try:
        if args.command == "keygen":
            return _cmd_keygen(args)
        out_dir = args.out_dir if args.out_dir is not None else args.artifacts_dir
        created_at = args.created_at if args.created_at else default_created_at()
        overrides = parse_classification_args(args.classification, args.classification_map)
        extra_excludes = {validate_artifact_name(x) for x in args.exclude}
        manifest_name = validate_artifact_name(args.manifest_name)
        sig_name = validate_artifact_name(args.sig_name)
        sums_name = validate_artifact_name(args.sums_name)
        if args.command == "manifest":
            manifest = _write_manifest_outputs(
                artifacts_dir=args.artifacts_dir,
                out_dir=out_dir,
                version=args.version,
                commit=args.commit,
                created_at=created_at,
                manifest_name=manifest_name,
                sig_name=sig_name,
                sums_name=sums_name,
                overrides=overrides,
                default_classification=args.default_classification,
                extra_excludes=extra_excludes,
                private_key=None,
                signer_kid=None,
            )
            print(
                f"ok: wrote unsigned {out_dir / manifest_name} and {out_dir / sums_name} "
                f"({len(manifest['artifacts'])} artifacts)"
            )
            return 0
        private_key = load_private_key(args.key)
        manifest = _write_manifest_outputs(
            artifacts_dir=args.artifacts_dir,
            out_dir=out_dir,
            version=args.version,
            commit=args.commit,
            created_at=created_at,
            manifest_name=manifest_name,
            sig_name=sig_name,
            sums_name=sums_name,
            overrides=overrides,
            default_classification=args.default_classification,
            extra_excludes=extra_excludes,
            private_key=private_key,
            signer_kid=args.kid,
        )
        unsigned_count = sum(
            1 for item in manifest["artifacts"] if item["classification"] == "unsigned"
        )
        print(
            f"ok: signed {out_dir / manifest_name} ({len(manifest['artifacts'])} artifacts, "
            f"{unsigned_count} labeled unsigned), kid={manifest['signer_kid']}, "
            f"fingerprint={manifest['signer_fingerprint_sha256']}"
        )
        return 0
    except (OSError, ValueError, TypeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
