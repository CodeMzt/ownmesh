# SPDX-License-Identifier: GPL-3.0-or-later
"""Unit tests for release-keys.json pre-release, launch, and rotation validation."""

from __future__ import annotations

import copy
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import check_contracts

ROOT = Path(__file__).resolve().parents[2]
SCHEMA = json.loads((ROOT / "security" / "release-keys.schema.json").read_text(encoding="utf-8"))
LIVE_REGISTRY = json.loads((ROOT / "security" / "release-keys.json").read_text(encoding="utf-8"))


def _generate_keypair() -> tuple[str, str, str]:
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()
    pub_pem = pub.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")
    priv_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")
    spki_der = pub.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return pub_pem, hashlib.sha256(spki_der).hexdigest(), priv_pem


def _key_entry(
    kid: str,
    pub_pem: str,
    fp_hex: str,
    *,
    status: str = "active",
    not_before: str = "2026-01-01T00:00:00Z",
    not_after: str = "2028-01-01T00:00:00Z",
    purpose: list[str] | None = None,
    rotation_statement: str | None = None,
) -> dict:
    entry: dict = {
        "kid": kid,
        "algorithm": "Ed25519",
        "purpose": purpose if purpose is not None else ["release-manifest"],
        "public_key": pub_pem,
        "fingerprint_sha256": fp_hex,
        "status": status,
        "not_before": not_before,
        "not_after": not_after,
        "custody": "Single maintainer offline hardware token (ADR-0012).",
    }
    if rotation_statement is not None:
        entry["rotation_statement"] = rotation_statement
    return entry


def _write_anchor(tmp_path: Path, pub_pem: str) -> None:
    sec = tmp_path / "security"
    sec.mkdir(parents=True, exist_ok=True)
    (sec / "release-key.pub").write_text(pub_pem, encoding="utf-8")


def _launch_registry(entry: dict) -> dict:
    data = copy.deepcopy(LIVE_REGISTRY)
    data["status"] = "launch"
    data["published_anchors"]["release_key_pub"] = True
    data["keys"] = [entry]
    return data


def test_live_pre_release_registry_passes_and_rejects_premature_entries(tmp_path: Path) -> None:
    assert check_contracts.release_keys_registry_errors(LIVE_REGISTRY, SCHEMA, ROOT) == []

    pub_pem, fp, _ = _generate_keypair()
    with_key = copy.deepcopy(LIVE_REGISTRY)
    with_key["keys"] = [_key_entry("release-2026-01", pub_pem, fp)]
    errs = check_contracts.release_keys_registry_errors(with_key, SCHEMA, tmp_path)
    assert any("empty at M0" in e for e in errs)

    published = copy.deepcopy(LIVE_REGISTRY)
    published["published_anchors"]["release_key_pub"] = True
    errs = check_contracts.release_keys_registry_errors(published, SCHEMA, tmp_path)
    assert any("unpublished at M0" in e for e in errs)


def test_launch_state_passes_without_rotation_statement(tmp_path: Path) -> None:
    pub_pem, fp, _ = _generate_keypair()
    _write_anchor(tmp_path, pub_pem)
    data = _launch_registry(_key_entry("release-2026-01", pub_pem, fp))

    assert check_contracts.release_keys_registry_errors(data, SCHEMA, tmp_path) == []
    now = datetime(2026, 6, 15, 0, 0, 0, tzinfo=timezone.utc)
    assert check_contracts.release_keys_registry_errors(data, SCHEMA, tmp_path, now=now) == []


def test_rejects_mismatched_fingerprint(tmp_path: Path) -> None:
    pub_pem, fp, _ = _generate_keypair()
    _write_anchor(tmp_path, pub_pem)
    bad_fp = ("0" if fp[0] != "0" else "1") + fp[1:]
    data = _launch_registry(_key_entry("release-2026-01", pub_pem, bad_fp))

    errs = check_contracts.release_keys_registry_errors(data, SCHEMA, tmp_path)
    assert any("fingerprint_sha256 mismatch" in e for e in errs)


def test_rejects_anchor_pubkey_mismatch(tmp_path: Path) -> None:
    pub_a, fp_a, _ = _generate_keypair()
    pub_b, _, _ = _generate_keypair()
    _write_anchor(tmp_path, pub_b)
    data = _launch_registry(_key_entry("release-2026-01", pub_a, fp_a))

    errs = check_contracts.release_keys_registry_errors(data, SCHEMA, tmp_path)
    assert any("does not match any active entry" in e for e in errs)


def test_rejects_missing_anchor_file(tmp_path: Path) -> None:
    pub_pem, fp, _ = _generate_keypair()
    data = _launch_registry(_key_entry("release-2026-01", pub_pem, fp))

    errs = check_contracts.release_keys_registry_errors(data, SCHEMA, tmp_path)
    assert any("release-key.pub is missing" in e for e in errs)


def test_rejects_private_key_and_malformed_pem(tmp_path: Path) -> None:
    pub_pem, fp, priv_pem = _generate_keypair()
    _write_anchor(tmp_path, priv_pem)
    data = _launch_registry(_key_entry("release-2026-01", pub_pem, fp))
    errs = check_contracts.release_keys_registry_errors(data, SCHEMA, tmp_path)
    assert any("private key material" in e for e in errs)

    _write_anchor(tmp_path, pub_pem)
    data_bad_entry = _launch_registry(_key_entry("release-2026-01", "not a pem", fp))
    errs = check_contracts.release_keys_registry_errors(data_bad_entry, SCHEMA, tmp_path)
    assert any("invalid public key PEM" in e for e in errs)

    data_priv_entry = _launch_registry(_key_entry("release-2026-01", priv_pem, fp))
    errs = check_contracts.release_keys_registry_errors(data_priv_entry, SCHEMA, tmp_path)
    assert any("private key material" in e for e in errs)


def test_rejects_invalid_and_expired_validity_windows(tmp_path: Path) -> None:
    pub_pem, fp, _ = _generate_keypair()
    _write_anchor(tmp_path, pub_pem)

    inverted = _launch_registry(
        _key_entry(
            "release-2026-01",
            pub_pem,
            fp,
            not_before="2027-01-01T00:00:00Z",
            not_after="2027-01-01T00:00:00Z",
        )
    )
    errs = check_contracts.release_keys_registry_errors(inverted, SCHEMA, tmp_path)
    assert any("strictly before not_after" in e for e in errs)

    valid = _launch_registry(_key_entry("release-2026-01", pub_pem, fp))
    after_expiry = datetime(2028, 1, 1, 0, 0, 0, tzinfo=timezone.utc)
    errs = check_contracts.release_keys_registry_errors(valid, SCHEMA, tmp_path, now=after_expiry)
    assert any("outside validity window" in e for e in errs)


def test_rejects_invalid_and_duplicate_kid(tmp_path: Path) -> None:
    pub_a, fp_a, _ = _generate_keypair()
    pub_b, fp_b, _ = _generate_keypair()
    _write_anchor(tmp_path, pub_a)

    bad_kid = _launch_registry(_key_entry("bad-kid-1", pub_a, fp_a))
    errs = check_contracts.release_keys_registry_errors(bad_kid, SCHEMA, tmp_path)
    assert any("invalid kid" in e for e in errs)

    dup = copy.deepcopy(LIVE_REGISTRY)
    dup["status"] = "launch"
    dup["published_anchors"]["release_key_pub"] = True
    dup["keys"] = [
        _key_entry("release-2026-01", pub_a, fp_a),
        _key_entry("release-2026-01", pub_b, fp_b),
    ]
    errs = check_contracts.release_keys_registry_errors(dup, SCHEMA, tmp_path)
    assert any("duplicate kid" in e for e in errs)


def test_rejects_launch_state_without_active_key(tmp_path: Path) -> None:
    pub_pem, fp, _ = _generate_keypair()
    _write_anchor(tmp_path, pub_pem)

    announced_only = _launch_registry(_key_entry("release-2026-01", pub_pem, fp, status="announced"))
    errs = check_contracts.release_keys_registry_errors(announced_only, SCHEMA, tmp_path)
    assert any("at least one active key" in e for e in errs)

    retired_only = _launch_registry(_key_entry("release-2026-01", pub_pem, fp, status="retired"))
    errs = check_contracts.release_keys_registry_errors(retired_only, SCHEMA, tmp_path)
    assert any("at least one active key" in e for e in errs)


def test_active_rotation_requires_valid_rotation_statement(tmp_path: Path) -> None:
    pub_old, fp_old, _ = _generate_keypair()
    pub_new, fp_new, _ = _generate_keypair()
    _write_anchor(tmp_path, pub_new)

    ceremony = tmp_path / "security" / "ceremonies" / "rotate-2027.md"
    ceremony.parent.mkdir(parents=True, exist_ok=True)
    ceremony.write_text("# Rotation ceremony placeholder\n", encoding="utf-8")

    valid_rotation = copy.deepcopy(LIVE_REGISTRY)
    valid_rotation["status"] = "active"
    valid_rotation["published_anchors"]["release_key_pub"] = True
    valid_rotation["keys"] = [
        _key_entry(
            "release-2026-01",
            pub_old,
            fp_old,
            status="active",
            not_before="2026-01-01T00:00:00Z",
            not_after="2027-06-01T00:00:00Z",
        ),
        _key_entry(
            "release-2027-01",
            pub_new,
            fp_new,
            status="active",
            not_before="2027-01-01T00:00:00Z",
            not_after="2029-01-01T00:00:00Z",
            rotation_statement="security/ceremonies/rotate-2027.md",
        ),
    ]
    assert check_contracts.release_keys_registry_errors(valid_rotation, SCHEMA, tmp_path) == []

    missing_stmt = copy.deepcopy(valid_rotation)
    del missing_stmt["keys"][1]["rotation_statement"]
    errs = check_contracts.release_keys_registry_errors(missing_stmt, SCHEMA, tmp_path)
    assert any("requires rotation_statement" in e for e in errs)

    missing_stmt_announced = copy.deepcopy(valid_rotation)
    missing_stmt_announced["keys"][1]["status"] = "announced"
    del missing_stmt_announced["keys"][1]["rotation_statement"]
    _write_anchor(tmp_path, pub_old)
    errs = check_contracts.release_keys_registry_errors(missing_stmt_announced, SCHEMA, tmp_path)
    assert any("requires rotation_statement" in e for e in errs)

    _write_anchor(tmp_path, pub_new)
    traversal = copy.deepcopy(valid_rotation)
    traversal["keys"][1]["rotation_statement"] = "../outside.md"
    errs = check_contracts.release_keys_registry_errors(traversal, SCHEMA, tmp_path)
    assert any("must not traverse parents" in e for e in errs)

    missing_file = copy.deepcopy(valid_rotation)
    missing_file["keys"][1]["rotation_statement"] = "security/ceremonies/missing.md"
    errs = check_contracts.release_keys_registry_errors(missing_file, SCHEMA, tmp_path)
    assert any("file not found" in e for e in errs)
