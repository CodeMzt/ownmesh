"""Tests for offline Ed25519 release manifest signing and fail-closed verification."""

from __future__ import annotations

import hashlib
import json
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[2]
TOOLS = ROOT / "tools" / "release"
sys.path.insert(0, str(TOOLS))

import sign_manifest  # noqa: E402
import verify_release  # noqa: E402

COMMIT = "1" * 40
CREATED_AT = "2026-12-23T12:00:00Z"
KID = "release-2026-test"


def _make_keypair(tmp_path: Path, name: str = "rel") -> tuple[Path, Path, str]:
    priv = tmp_path / f"{name}.key"
    pub = tmp_path / f"{name}.pub"
    rc = sign_manifest.main(
        ["keygen", "--out-key", str(priv), "--out-pub", str(pub), "--kid", KID]
    )
    assert rc == 0
    pub_key = sign_manifest.load_public_key(pub)
    return priv, pub, sign_manifest.pubkey_fingerprint_sha256(pub_key)


def _unlock_for_cleanup(path: Path) -> None:
    if path.exists():
        try:
            os.chmod(path, stat.S_IWRITE | stat.S_IREAD)
        except OSError:
            pass


def _populate_artifacts(artifacts_dir: Path) -> None:
    artifacts_dir.mkdir(parents=True, exist_ok=True)
    (artifacts_dir / "meshctl.pyz").write_bytes(b"#!/usr/bin/env python3\nPK-dummy-pyz")
    (artifacts_dir / "OwnMesh-1.0.0-unsigned.hap").write_bytes(b"hap-bytes-012345")
    (artifacts_dir / "OwnMesh-1.0.0-unsigned.apk").write_bytes(b"apk-bytes-abcdef")
    (artifacts_dir / "ownmesh-1.0.0-source.tar.gz").write_bytes(b"source-tar-gz-bytes")
    (artifacts_dir / "images.lock.toml").write_text('schema = 1\nstatus = "release-unsigned"\n', encoding="utf-8")
    nested = artifacts_dir / "desktop"
    nested.mkdir()
    (nested / "OwnMesh-Setup-unsigned.exe").write_bytes(b"win-exe-placeholder")


def test_keygen_refuses_path_inside_repo():
    inside = ROOT / "tools" / "release" / "should-never-exist.key"
    with pytest.raises(ValueError, match="inside the repository"):
        sign_manifest.write_private_key_pem(inside, Ed25519PrivateKey.generate())
    assert not inside.exists()


def test_keygen_writes_restricted_key_and_prints_fingerprint(tmp_path, capsys):
    priv = tmp_path / "offline.key"
    pub = tmp_path / "offline.pub"
    try:
        rc = sign_manifest.main(
            ["keygen", "--out-key", str(priv), "--out-pub", str(pub), "--kid", KID]
        )
        assert rc == 0
        out = capsys.readouterr().out
        assert "PRIVATE KEY" not in out
        assert "BEGIN PUBLIC KEY" in out
        pub_key = sign_manifest.load_public_key(pub)
        fp = sign_manifest.pubkey_fingerprint_sha256(pub_key)
        assert f"fingerprint_sha256: {fp}" in out
        assert f"fingerprint_display: {sign_manifest.format_fingerprint_colons(fp)}" in out
        if os.name != "nt":
            assert stat.S_IMODE(priv.stat().st_mode) == 0o400
        # Refuses overwrite
        assert sign_manifest.main(["keygen", "--out-key", str(priv)]) == 2
    finally:
        _unlock_for_cleanup(priv)


def test_sign_and_verify_round_trip_and_determinism(tmp_path):
    key_dir = tmp_path / "keys"
    priv, pub, fp = _make_keypair(key_dir)
    art_a = tmp_path / "art-a"
    art_b = tmp_path / "art-b"
    _populate_artifacts(art_a)
    _populate_artifacts(art_b)
    try:
        for d in (art_a, art_b):
            rc = sign_manifest.main(
                [
                    "sign",
                    "--artifacts-dir",
                    str(d),
                    "--key",
                    str(priv),
                    "--version",
                    "1.0.0",
                    "--commit",
                    COMMIT,
                    "--kid",
                    KID,
                    "--created-at",
                    CREATED_AT,
                    "--classification",
                    "OwnMesh-1.0.0-unsigned.apk=signed",
                ]
            )
            assert rc == 0

        for name in ("release-manifest.v1.json", "release-manifest.v1.json.sig", "SHA256SUMS"):
            assert (art_a / name).read_bytes() == (art_b / name).read_bytes()

        manifest = verify_release.verify_release(
            artifacts_dir=art_a,
            pub_path=pub,
            expected_fingerprint=sign_manifest.format_fingerprint_colons(fp),
        )
        assert manifest["status"] == "signed"
        assert manifest["signer_kid"] == KID
        assert manifest["signer_fingerprint_sha256"] == fp
        by_name = {item["name"]: item for item in manifest["artifacts"]}
        assert by_name["meshctl.pyz"]["classification"] == "unsigned"
        assert by_name["OwnMesh-1.0.0-unsigned.hap"]["classification"] == "unsigned"
        assert by_name["OwnMesh-1.0.0-unsigned.apk"]["classification"] == "signed"
        assert by_name["ownmesh-1.0.0-source.tar.gz"]["classification"] == "source"
        assert by_name["images.lock.toml"]["classification"] == "metadata"
        assert by_name["desktop/OwnMesh-Setup-unsigned.exe"]["classification"] == "unsigned"
        assert [item["name"] for item in manifest["artifacts"]] == sorted(by_name)

        # CLI verify accepts raw hex fingerprint too.
        proc = subprocess.run(
            [
                sys.executable,
                str(TOOLS / "verify_release.py"),
                "--artifacts-dir",
                str(art_a),
                "--pub",
                str(pub),
                "--expected-fingerprint",
                fp,
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr
        assert "ok: verified OwnMesh 1.0.0" in proc.stdout
    finally:
        _unlock_for_cleanup(priv)


def test_unsigned_manifest_is_rejected_by_verifier(tmp_path):
    priv, pub, _fp = _make_keypair(tmp_path / "keys")
    art = tmp_path / "art"
    _populate_artifacts(art)
    try:
        rc = sign_manifest.main(
            [
                "manifest",
                "--artifacts-dir",
                str(art),
                "--version",
                "1.0.0",
                "--commit",
                COMMIT,
                "--created-at",
                CREATED_AT,
            ]
        )
        assert rc == 0
        raw = (art / "release-manifest.v1.json").read_bytes()
        data = json.loads(raw)
        assert data["status"] == "unsigned"
        assert "signer_kid" not in data
        assert not (art / "release-manifest.v1.json.sig").exists()

        # Even if a dummy .sig is dropped next to it, verify_release must fail closed.
        (art / "release-manifest.v1.json.sig").write_bytes(b"\x00" * 64)
        with pytest.raises(ValueError, match="manifest keys invalid|status"):
            verify_release.verify_release(artifacts_dir=art, pub_path=pub)
    finally:
        _unlock_for_cleanup(priv)


def test_pub_inside_artifacts_dir_is_allowed_when_explicitly_passed(tmp_path):
    priv, pub, fp = _make_keypair(tmp_path / "keys")
    art = tmp_path / "art"
    _populate_artifacts(art)
    local_pub = art / "release-key.pub"
    local_pub.write_bytes(pub.read_bytes())
    try:
        assert (
            sign_manifest.main(
                [
                    "sign",
                    "--artifacts-dir",
                    str(art),
                    "--key",
                    str(priv),
                    "--version",
                    "1.0.0",
                    "--commit",
                    COMMIT,
                    "--kid",
                    KID,
                    "--created-at",
                    CREATED_AT,
                    "--exclude",
                    "release-key.pub",
                ]
            )
            == 0
        )
        manifest = verify_release.verify_release(
            artifacts_dir=art,
            pub_path=local_pub,
            expected_fingerprint=fp,
        )
        assert manifest["version"] == "1.0.0"
    finally:
        _unlock_for_cleanup(priv)


def _signed_fixture(tmp_path: Path) -> tuple[Path, Path, Path, str]:
    priv, pub, fp = _make_keypair(tmp_path / "keys")
    art = tmp_path / "art"
    _populate_artifacts(art)
    rc = sign_manifest.main(
        [
            "sign",
            "--artifacts-dir",
            str(art),
            "--key",
            str(priv),
            "--version",
            "1.0.0",
            "--commit",
            COMMIT,
            "--kid",
            KID,
            "--created-at",
            CREATED_AT,
        ]
    )
    assert rc == 0
    return art, priv, pub, fp


def test_tamper_artifact_bytes_fails(tmp_path):
    art, priv, pub, fp = _signed_fixture(tmp_path)
    try:
        target = art / "meshctl.pyz"
        data = bytearray(target.read_bytes())
        data[-1] ^= 0xFF
        target.write_bytes(bytes(data))
        with pytest.raises(ValueError, match="sha256 mismatch"):
            verify_release.verify_release(artifacts_dir=art, pub_path=pub, expected_fingerprint=fp)
    finally:
        _unlock_for_cleanup(priv)


def test_tamper_artifact_size_fails(tmp_path):
    art, priv, pub, fp = _signed_fixture(tmp_path)
    try:
        target = art / "meshctl.pyz"
        target.write_bytes(target.read_bytes() + b"X")
        with pytest.raises(ValueError, match="size mismatch"):
            verify_release.verify_release(artifacts_dir=art, pub_path=pub, expected_fingerprint=fp)
    finally:
        _unlock_for_cleanup(priv)


def test_missing_artifact_fails(tmp_path):
    art, priv, pub, fp = _signed_fixture(tmp_path)
    try:
        (art / "OwnMesh-1.0.0-unsigned.apk").unlink()
        with pytest.raises(ValueError, match="missing artifact"):
            verify_release.verify_release(artifacts_dir=art, pub_path=pub, expected_fingerprint=fp)
    finally:
        _unlock_for_cleanup(priv)


def test_extra_unexpected_file_fails(tmp_path):
    art, priv, pub, fp = _signed_fixture(tmp_path)
    try:
        (art / "sneaky.bin").write_bytes(b"evil")
        with pytest.raises(ValueError, match="unexpected extra file"):
            verify_release.verify_release(artifacts_dir=art, pub_path=pub, expected_fingerprint=fp)
    finally:
        _unlock_for_cleanup(priv)


def test_bad_signature_and_truncated_signature_fail(tmp_path):
    art, priv, pub, fp = _signed_fixture(tmp_path)
    try:
        sig_path = art / "release-manifest.v1.json.sig"
        orig = bytearray(sig_path.read_bytes())
        orig[0] ^= 0x01
        sig_path.write_bytes(bytes(orig))
        with pytest.raises(ValueError, match="signature verification failed"):
            verify_release.verify_release(artifacts_dir=art, pub_path=pub, expected_fingerprint=fp)

        sig_path.write_bytes(b"short")
        with pytest.raises(ValueError, match="must be 64 bytes"):
            verify_release.verify_release(artifacts_dir=art, pub_path=pub, expected_fingerprint=fp)
    finally:
        _unlock_for_cleanup(priv)


def test_wrong_domain_prefix_and_wrong_key_fail(tmp_path):
    art, priv, pub, fp = _signed_fixture(tmp_path)
    other_priv, other_pub, _other_fp = _make_keypair(tmp_path / "other", name="other")
    try:
        manifest_raw = (art / "release-manifest.v1.json").read_bytes()
        key = sign_manifest.load_private_key(priv)
        wrong_domain_sig = key.sign(b"OwnMesh wrong-domain v1\n" + manifest_raw)
        (art / "release-manifest.v1.json.sig").write_bytes(wrong_domain_sig)
        with pytest.raises(ValueError, match="signature verification failed"):
            verify_release.verify_release(artifacts_dir=art, pub_path=pub, expected_fingerprint=fp)

        # Signature with wrong key (and matching pub fails manifest fingerprint check)
        (art / "release-manifest.v1.json.sig").write_bytes(
            sign_manifest.sign_canonical_bytes(sign_manifest.load_private_key(other_priv), manifest_raw)
        )
        with pytest.raises(ValueError, match="signature verification failed"):
            verify_release.verify_release(artifacts_dir=art, pub_path=pub, expected_fingerprint=fp)
        with pytest.raises(ValueError, match="does not match public key"):
            verify_release.verify_release(artifacts_dir=art, pub_path=other_pub)
    finally:
        _unlock_for_cleanup(priv)
        _unlock_for_cleanup(other_priv)


def test_mismatched_expected_fingerprint_fails(tmp_path):
    art, priv, pub, _fp = _signed_fixture(tmp_path)
    try:
        wrong_fp = "0" * 64
        with pytest.raises(ValueError, match="fingerprint mismatch"):
            verify_release.verify_release(
                artifacts_dir=art, pub_path=pub, expected_fingerprint=wrong_fp
            )
    finally:
        _unlock_for_cleanup(priv)


def test_non_canonical_json_and_duplicate_keys_fail(tmp_path):
    art, priv, pub, fp = _signed_fixture(tmp_path)
    try:
        m_path = art / "release-manifest.v1.json"
        raw = m_path.read_bytes()
        m_path.write_bytes(raw + b"\n")
        with pytest.raises(ValueError, match="not canonical JSON"):
            verify_release.verify_release(artifacts_dir=art, pub_path=pub, expected_fingerprint=fp)

        dup = raw.decode("utf-8").replace('"schema":1,', '"schema":1,"schema":1,', 1)
        m_path.write_text(dup, encoding="utf-8")
        with pytest.raises(ValueError, match="duplicate JSON object key"):
            verify_release.verify_release(artifacts_dir=art, pub_path=pub, expected_fingerprint=fp)
    finally:
        _unlock_for_cleanup(priv)


def test_sha256sums_tamper_cases_fail(tmp_path):
    art, priv, pub, fp = _signed_fixture(tmp_path)
    try:
        sums_path = art / "SHA256SUMS"
        original = sums_path.read_text(encoding="utf-8")

        # Hash mismatch
        bad_hash = hashlib.sha256(b"wrong").hexdigest()
        first_line = original.splitlines()[0]
        rest = "\n".join(original.splitlines()[1:])
        name = first_line.split("  ", 1)[1]
        sums_path.write_text(f"{bad_hash}  {name}\n{rest}\n", encoding="utf-8", newline="\n")
        with pytest.raises(ValueError, match="SHA256SUMS mismatch"):
            verify_release.verify_release(artifacts_dir=art, pub_path=pub, expected_fingerprint=fp)

        # Unsorted
        lines = original.splitlines()
        sums_path.write_text("\n".join(reversed(lines)) + "\n", encoding="utf-8", newline="\n")
        with pytest.raises(ValueError, match="not canonically sorted"):
            verify_release.verify_release(artifacts_dir=art, pub_path=pub, expected_fingerprint=fp)

        # CRLF
        sums_path.write_bytes(original.replace("\n", "\r\n").encode("utf-8"))
        with pytest.raises(ValueError, match="LF line endings"):
            verify_release.verify_release(artifacts_dir=art, pub_path=pub, expected_fingerprint=fp)
    finally:
        _unlock_for_cleanup(priv)


def test_unknown_field_in_signed_manifest_fails_schema(tmp_path):
    art, priv, pub, fp = _signed_fixture(tmp_path)
    try:
        m_path = art / "release-manifest.v1.json"
        obj = json.loads(m_path.read_bytes())
        obj["extra_field"] = "unexpected"
        canonical = sign_manifest.canonical_json_bytes(obj)
        m_path.write_bytes(canonical)
        sig = sign_manifest.sign_canonical_bytes(sign_manifest.load_private_key(priv), canonical)
        (art / "release-manifest.v1.json.sig").write_bytes(sig)
        with pytest.raises(ValueError, match="manifest keys invalid"):
            verify_release.verify_release(artifacts_dir=art, pub_path=pub, expected_fingerprint=fp)
    finally:
        _unlock_for_cleanup(priv)


@pytest.mark.parametrize("bad_name", ["../escape", "/abs/path", "a\\b", "a//b", "a\nb", "C:/x"])
def test_validate_artifact_name_rejects_unsafe_paths(bad_name):
    with pytest.raises(ValueError):
        sign_manifest.validate_artifact_name(bad_name)
