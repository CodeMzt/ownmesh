"""Backup helper tests: freeze/thaw client, encryption, manifests, verify, restore, composite, CLI."""

from __future__ import annotations

import copy
import io
import os
import json
import sqlite3
import sys
import tarfile
from pathlib import Path

import httpx
import pytest
from typer.testing import CliRunner

from conftest import FakeOpsServer, make_control_db, make_headscale_db, seed_old_signing_rows
from meshctl.backup import (
    ARCHIVE_MAGIC,
    MaintenanceClient,
    OpsError,
    _safe_extract_tar,
    backup_combine,
    backup_create,
    backup_restore,
    decrypt_blob,
    encrypt_blob,
    encryption_key_path,
    sign_manifest,
    verify_manifest_file,
)
from meshctl.cli import app
from meshctl.keys import ed25519_sign_b64u, load_ed25519_private, public_from_seed, read_ed25519_seed
from meshctl.util import MeshctlError, b64u_encode, canonical_bytes, json_dumps_pretty

runner = CliRunner()


def prepare_single_host(state_env, *, inventory_rev=7, master_epoch=1):
    info = make_control_db(state_env.control_db, inventory_rev=inventory_rev, master_epoch=master_epoch)
    old_kids = seed_old_signing_rows(state_env.control_db, state_env.secrets)
    make_headscale_db(state_env.headscale_db_dir / "state.sqlite")
    return info, old_kids


def pub_file(state_env) -> Path:
    return next(state_env.backup_key_dir.glob("backup-signing-*.pub.json"))


def signing_key(state_env) -> Path:
    return next(state_env.backup_key_dir.glob("backup-signing-*.key"))


def enc_key(state_env) -> Path:
    return state_env.backup_key_dir / "backup-encryption.key"


def quick_backup(state_env, tmp_path=None, *, with_db=False, server: FakeOpsServer | None = None, **overrides):
    tmp_path = tmp_path or state_env.tmp
    if with_db:
        prepare_single_host(state_env)
    opts = dict(
        backup_dir=tmp_path / "backups",
        backup_key_dir=state_env.backup_key_dir,
        state_root=state_env.state,
        signing_key=None,
        encryption_key=None,
    )
    if server is not None:
        opts.update(ops_url=server.url, ops_token=server.expected_token, skip_freeze=False)
    else:
        opts.update(skip_freeze=True, backup_id="a" * 32)
    opts.update(overrides)
    return backup_create(**opts)


# ---------------------------------------------------------------------------
# MaintenanceClient
# ---------------------------------------------------------------------------

def test_maintenance_client_request_contract_with_mock_transport(tmp_path):
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append({"method": request.method, "path": request.url.path, "auth": request.headers.get("Authorization"), "body": json.loads(request.content or b"{}")})
        if request.url.path.endswith("/freeze"):
            return httpx.Response(200, json={"freeze_id": "f" * 32, "expires_at": "2026-12-31T00:10:00Z", "inventory_rev": 12, "high_water": {"subjects": {"d": 3}, "targets": {}}, "schema_version": 1})
        if request.url.path.endswith("/thaw"):
            return httpx.Response(200, json={"thawed": True})
        if request.url.path.endswith("/join-tokens"):
            return httpx.Response(200, json={"token": "t" * 43, "expires_at": "2026-12-31T00:15:00Z"})
        return httpx.Response(404, json={"code": "not_found"})

    client = MaintenanceClient(base_url="http://127.0.0.1:8003", token="secret-token", transport=httpx.MockTransport(handler))
    resp = client.freeze("f" * 32, 300)
    assert resp["inventory_rev"] == 12 and resp["high_water"]["subjects"] == {"d": 3}
    assert client.thaw("f" * 32)["thawed"] is True
    jt = client.join_token()
    assert jt["token"] == "t" * 43
    assert seen[0]["method"] == "POST" and seen[0]["path"] == "/ops/v1/maintenance/freeze"
    assert seen[0]["auth"] == "Bearer secret-token"
    assert seen[0]["body"] == {"freeze_id": "f" * 32, "ttl_s": 300}
    assert seen[1]["path"] == "/ops/v1/maintenance/thaw" and seen[1]["body"] == {"freeze_id": "f" * 32}
    assert seen[2]["path"] == "/ops/v1/egress/join-tokens"

    # token file: first non-empty line is the current token (later lines are overlap tokens)
    tf = tmp_path / "ops.token"
    tf.write_text("first-token\nsecond-token\n", encoding="utf-8")
    c2 = MaintenanceClient(token_file=tf, transport=httpx.MockTransport(handler))
    c2.thaw("f" * 32)
    assert seen[-1]["auth"] == "Bearer first-token"


def test_maintenance_client_error_mapping(tmp_path):
    def make(status, body, headers=None):
        def handler(request):
            return httpx.Response(status, json=body, headers=headers or {})
        return httpx.MockTransport(handler)

    c = MaintenanceClient(token="t", transport=make(401, {"code": "service_auth_failed"}))
    with pytest.raises(OpsError) as e:
        c.freeze("a" * 32)
    assert e.value.code == "OPS401" and e.value.status == 401 and "service_auth_failed" in e.value.message

    c = MaintenanceClient(token="t", transport=make(409, {"code": "conflict"}))
    with pytest.raises(OpsError) as e:
        c.freeze("a" * 32)
    assert e.value.code == "OPS409" and e.value.status == 409

    c = MaintenanceClient(token="t", transport=make(503, {"code": "maintenance_in_progress"}, {"Retry-After": "5"}))
    with pytest.raises(OpsError) as e:
        c.freeze("a" * 32)
    assert e.value.code == "OPS503" and e.value.status == 503
    assert e.value.error_code == "maintenance_in_progress" and e.value.retry_after == "5"
    assert "maintenance_in_progress" in e.value.message and "maintenance_freeze" not in e.value.message

    c = MaintenanceClient(token="t", transport=make(200, {"freeze_id": "a" * 32}))
    with pytest.raises(OpsError) as e:
        c.freeze("a" * 32)
    assert e.value.code == "OPS500" and "missing fields" in e.value.message

    def raise_handler(request):
        raise httpx.ConnectError("refused", request=request)

    c = MaintenanceClient(token="t", transport=httpx.MockTransport(raise_handler))
    with pytest.raises(OpsError) as e:
        c.freeze("a" * 32)
    assert e.value.code == "OPS503"

    # invalid freeze id / ttl are rejected locally before any request
    c = MaintenanceClient(token="t", transport=make(200, {}))
    with pytest.raises(OpsError):
        c.freeze("not-hex")
    with pytest.raises(OpsError):
        c.freeze("a" * 32, ttl_s=10)
    tf = tmp_path / "empty.token"
    tf.write_text("", encoding="utf-8")
    with pytest.raises(OpsError):
        MaintenanceClient(token_file=tf)


# ---------------------------------------------------------------------------
# crypto primitives
# ---------------------------------------------------------------------------

def test_encrypt_decrypt_roundtrip_and_aad_binding():
    key = bytes(range(32))
    plaintext = b"hello ownmesh backup" * 100
    blob = encrypt_blob(key, plaintext, backup_id="a" * 32, node="single-host")
    assert blob.startswith(ARCHIVE_MAGIC)
    assert plaintext not in blob
    assert decrypt_blob(key, blob, backup_id="a" * 32, node="single-host") == plaintext
    # random nonce: same input twice -> different ciphertext
    blob2 = encrypt_blob(key, plaintext, backup_id="a" * 32, node="single-host")
    assert blob != blob2
    # AAD binds backup_id and node
    for bid, node in (("b" * 32, "single-host"), ("a" * 32, "control")):
        with pytest.raises(Exception):
            decrypt_blob(key, blob, backup_id=bid, node=node)
    with pytest.raises(Exception):
        decrypt_blob(bytes([key[0] ^ 1]) + key[1:], blob, backup_id="a" * 32, node="single-host")
    with pytest.raises(Exception):
        decrypt_blob(key, blob[:-1] + bytes([blob[-1] ^ 1]), backup_id="a" * 32, node="single-host")
    with pytest.raises(Exception):
        decrypt_blob(key, b"BADMAG" + blob[6:], backup_id="a" * 32, node="single-host")
    with pytest.raises(Exception):
        decrypt_blob(key, blob[:10], backup_id="a" * 32, node="single-host")


# ---------------------------------------------------------------------------
# backup create via real local HTTP server + hooks
# ---------------------------------------------------------------------------

def test_backup_create_full_flow_with_freeze_hooks_and_manifest(state_env, tmp_path):
    info, _ = prepare_single_host(state_env)
    hook_log = tmp_path / "hooks.log"
    hook = tmp_path / "hook.py"
    hook.write_text("import sys\nfrom pathlib import Path\nPath(sys.argv[1]).open('a', encoding='utf-8').write(sys.argv[2] + '\\n')\n", encoding="utf-8")
    secret_canary = (state_env.secrets / "master.key").read_text().strip()
    verifier_canary = (state_env.auth / "admin.verifier").read_text().strip()
    with FakeOpsServer() as server:
        report = quick_backup(
            state_env,
            tmp_path,
            with_db=True,
            server=server,
            headscale_quiesce_cmd=f'"{sys.executable}" "{hook}" "{hook_log}" quiesce',
            headscale_start_cmd=f'"{sys.executable}" "{hook}" "{hook_log}" start',
        )
        assert server.paths() == ["/ops/v1/maintenance/freeze", "/ops/v1/maintenance/thaw"]
        freeze_call, thaw_call = server.calls
        assert freeze_call["auth"] == f"Bearer {server.expected_token}"
        assert len(freeze_call["body"]["freeze_id"]) == 32
        assert freeze_call["body"]["ttl_s"] == 600
        assert thaw_call["body"]["freeze_id"] == freeze_call["body"]["freeze_id"]
    assert hook_log.read_text(encoding="utf-8").splitlines() == ["quiesce", "start"]
    assert report["steps"]["freeze"] == "ok" and report["steps"]["thaw"] == "ok"
    assert report["freeze"]["inventory_rev"] == 7
    assert report["freeze"]["high_water"]["subjects"] == {"dev-active": 9}
    assert report["encryption_key_created"] is True
    assert enc_key(state_env).is_file()
    # files
    artifact = Path(report["artifact"])
    manifest_path = Path(report["manifest"])
    sig_path = Path(report["signature"])
    assert artifact.is_file() and manifest_path.is_file() and sig_path.is_file()
    assert artifact.name == f"backup-{report['backup_id']}-single-host.tar.gz.enc"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["backup_id"] == report["backup_id"] and len(manifest["backup_id"]) == 32
    assert manifest["node"] == "single-host" and manifest["format_version"] == 1
    # the freeze response schema_version (1) is authoritative when present
    assert manifest["schema_version"] == 1 == report["manifest_doc"]["schema_version"]
    manifest = report["manifest_doc"]
    assert manifest["inventory_rev"] == 7
    assert manifest["high_water"] == {"subjects": {"dev-active": 9}, "targets": {"dev-active": 4}}
    assert manifest["headscale_snapshot"]["quiesced"] is True and manifest["headscale_snapshot"]["quiesce_hooks_used"] is True
    assert manifest["headscale_snapshot"]["node_count"] == 2
    assert manifest["crypto"] == "aes-256-gcm-v1"
    assert manifest["signing"]["kid"] == signing_key(state_env).stem
    art = manifest["artifacts"][0]
    import hashlib

    blob = artifact.read_bytes()
    assert art["name"] == artifact.name and art["size"] == len(blob) and art["sha256"] == hashlib.sha256(blob).hexdigest()
    # logical inputs: SQLite files hashed, secrets listed by name+size only (no hashes)
    logical = manifest["logical_inputs"]
    secret_inputs = [x for x in logical if x["name"].startswith(("secrets/", "auth-secrets/"))]
    assert secret_inputs and all(not x.get("hashed", True) and "sha256" not in x for x in secret_inputs)
    db_inputs = [x for x in logical if x["name"].endswith((".db", ".sqlite"))]
    assert all("sha256" in x for x in db_inputs)
    # no secret material in manifest/ciphertext/metadata aside from encrypted content
    manifest_text = manifest_path.read_text(encoding="utf-8")
    for canary in (secret_canary, verifier_canary):
        assert canary not in manifest_text
        assert canary.encode() not in blob
    # backup signing/encryption key material is not inside the manifest or archive (only the key file name is metadata)
    assert enc_key(state_env).read_text().strip() not in manifest_text
    assert str(state_env.backup_key_dir.as_posix()) not in manifest_text
    assert str(state_env.backup_key_dir.as_posix()) not in str(report["manifest_doc"])
    # lock released, staging cleaned
    assert not (tmp_path / "backups" / ".backup.lock").exists()
    assert not list((tmp_path / "backups").glob(".staging-*"))
    # verify without decryption works from public key file, signing key, and backup key dir
    res = verify_manifest_file(manifest_path, public_key_file=pub_file(state_env))
    assert res["ok"] is True and res["artifacts"][0]["ok"] is True
    assert verify_manifest_file(manifest_path, signing_key_file=signing_key(state_env))["ok"] is True
    assert verify_manifest_file(manifest_path, backup_key_dir=state_env.backup_key_dir)["ok"] is True


def test_backup_archive_contains_expected_trees_and_metadata(state_env, tmp_path):
    prepare_single_host(state_env)
    with FakeOpsServer() as server:
        report = quick_backup(state_env, tmp_path, with_db=True, server=server)
    from meshctl.backup import read_encryption_key

    key = read_encryption_key(enc_key(state_env))
    plaintext = decrypt_blob(key, Path(report["artifact"]).read_bytes(), backup_id=report["backup_id"], node="single-host")
    with tarfile.open(fileobj=io.BytesIO(plaintext), mode="r:gz") as tar:
        names = set(tar.getnames())
        assert "metadata.json" in names and "control-data/control.db" in names
        assert "headscale/state.sqlite" in names
        assert "secrets/master.key" in names and "secrets/ops.token" in names and "secrets/signing" in " ".join(names)
        assert "auth-secrets/admin.verifier" in names
        assert "config/control.toml" in names and "config/deployment.toml" in names
        assert "egress-tls/hy2/key.pem" in names and "egress-tls/metrics/key.pem" in names
        assert not any("backup-encryption.key" in n or "backup-signing-" in n for n in names)
        meta = json.loads(tar.extractfile("metadata.json").read().decode("utf-8"))
        assert meta["backup_id"] == report["backup_id"] and meta["node"] == "single-host"
        assert meta["freeze"]["freeze_id"] == report["freeze"]["freeze_id"]
        # modes preserved in tar member info
        info = tar.getmember("secrets/master.key")
        if os.name != "nt":
            assert info.mode & 0o777 == 0o400


def test_backup_create_thaws_when_later_step_fails(state_env, tmp_path):
    prepare_single_host(state_env)
    with FakeOpsServer() as server:
        with pytest.raises(Exception) as exc:
            quick_backup(
                state_env,
                tmp_path,
                with_db=True,
                server=server,
                headscale_quiesce_cmd=f'"{sys.executable}" -c "import sys; sys.exit(3)"',
            )
        assert getattr(exc.value, "code", "") == "BAK010"
        assert server.paths() == ["/ops/v1/maintenance/freeze", "/ops/v1/maintenance/thaw"], "thaw must run in finally"
    backups = tmp_path / "backups"
    assert not list(backups.glob("backup-*"))
    assert not (backups / ".backup.lock").exists()
    assert not list(backups.glob(".staging-*"))


def test_backup_create_failure_modes_503_409_401_and_lock(state_env, tmp_path):
    prepare_single_host(state_env)
    # 503 maintenance_in_progress
    with FakeOpsServer() as server:
        server.freeze_status = 503
        server.freeze_error = {"code": "maintenance_in_progress"}
        with pytest.raises(OpsError) as exc:
            quick_backup(state_env, tmp_path, with_db=True, server=server)
        assert exc.value.code == "OPS503" and exc.value.error_code == "maintenance_in_progress" and exc.value.retry_after == "5"
        assert server.paths() == ["/ops/v1/maintenance/freeze"]
    assert not (tmp_path / "backups" / ".backup.lock").exists()
    # 409 conflict
    with FakeOpsServer() as server:
        server.freeze_status = 409
        server.freeze_error = {"code": "conflict"}
        with pytest.raises(OpsError) as exc:
            quick_backup(state_env, tmp_path, server=server)
        assert exc.value.code == "OPS409"
    # 401 wrong token
    with FakeOpsServer() as server:
        with pytest.raises(OpsError) as exc:
            quick_backup(state_env, tmp_path, server=server, ops_token="wrong-token")
        assert exc.value.code == "OPS401"
    # concurrent lock
    backups = tmp_path / "backups"
    backups.mkdir(exist_ok=True)
    (backups / ".backup.lock").write_text("pid=1 started_at=2026-01-01T00:00:00Z\n", encoding="utf-8")
    with FakeOpsServer() as server:
        with pytest.raises(Exception) as exc:
            quick_backup(state_env, tmp_path, with_db=True, server=server)
        assert getattr(exc.value, "code", "") == "BAK050"
        assert server.paths() == [], "no ops call while lock is held"
    assert (backups / ".backup.lock").exists(), "stale lock is left for the operator to inspect"


def test_backup_skip_freeze_requires_backup_id_and_egress_defaults(state_env, tmp_path):
    with pytest.raises(Exception) as exc:
        backup_create(backup_dir=tmp_path / "b1", backup_key_dir=state_env.backup_key_dir, state_root=state_env.state, skip_freeze=True)
    assert getattr(exc.value, "code", "") == "BAK001"
    # egress node without token skips freeze automatically but still needs the shared backup_id
    with pytest.raises(Exception) as exc:
        backup_create(backup_dir=tmp_path / "b1", backup_key_dir=state_env.backup_key_dir, state_root=state_env.state, node="egress")
    assert getattr(exc.value, "code", "") == "BAK001"
    with pytest.raises(Exception) as exc:
        backup_create(backup_dir=tmp_path / "b1", backup_key_dir=state_env.backup_key_dir, state_root=state_env.state, node="bogus", skip_freeze=True, backup_id="a" * 32)
    assert getattr(exc.value, "code", "") == "BAK001"
    # explicit missing token file for freeze fails before collecting
    with pytest.raises(Exception) as exc:
        backup_create(backup_dir=tmp_path / "b1", backup_key_dir=state_env.backup_key_dir, state_root=state_env.state, ops_token_file=tmp_path / "nope.token", ops_url="http://127.0.0.1:1")
    assert getattr(exc.value, "code", "") in ("E404", "OPS001", "KEY006")
    assert not (tmp_path / "b1").exists() or not (tmp_path / "b1" / ".backup.lock").exists()


# ---------------------------------------------------------------------------
# verify + tamper
# ---------------------------------------------------------------------------

def test_verify_detects_every_tamper_class(state_env, tmp_path):
    report = quick_backup(state_env, tmp_path, with_db=True, skip_headscale=True)
    manifest_path = Path(report["manifest"])
    artifact = Path(report["artifact"])
    pub = pub_file(state_env)
    assert verify_manifest_file(manifest_path, public_key_file=pub)["ok"] is True
    assert verify_manifest_file(manifest_path, public_key_b64u=json.loads(pub.read_text())["public_key"])["ok"] is True
    # wrong pinned public key
    other = state_env.tmp / "other.pub.json"
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization

    other_pub = Ed25519PrivateKey.generate().public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    other.write_text(json.dumps({"kid": signing_key(state_env).stem, "public_key": b64u_encode(other_pub)}), encoding="utf-8")
    res = verify_manifest_file(manifest_path, public_key_file=other)
    assert res["ok"] is False and "signature verification failed" in " ".join(res["errors"])
    # no public key at all
    res = verify_manifest_file(manifest_path)
    assert res["ok"] is False and any("public key" in e for e in res["errors"])
    # ciphertext bit flip
    original = artifact.read_bytes()
    artifact.write_bytes(original[:-5] + bytes([original[-5] ^ 0x01]) + original[-4:])
    res = verify_manifest_file(manifest_path, public_key_file=pub)
    assert res["ok"] is False and any("sha256 mismatch" in e for e in res["errors"])
    # append byte -> size mismatch
    artifact.write_bytes(original + b"\x00")
    res = verify_manifest_file(manifest_path, public_key_file=pub)
    assert res["ok"] is False and any("size mismatch" in e for e in res["errors"])
    # missing artifact
    artifact.unlink()
    res = verify_manifest_file(manifest_path, public_key_file=pub)
    assert res["ok"] is False and any("missing" in e for e in res["errors"])
    artifact.write_bytes(original)
    # manifest field tamper (inventory_rev) without re-signing
    manifest_original = manifest_path.read_text(encoding="utf-8")
    tampered = json.loads(manifest_original)
    tampered["inventory_rev"] = 999
    manifest_path.write_text(json_dumps_pretty(tampered), encoding="utf-8")
    res = verify_manifest_file(manifest_path, public_key_file=pub)
    assert res["ok"] is False and any("signature verification failed" in e for e in res["errors"])
    manifest_path.write_text(manifest_original, encoding="utf-8")
    # signature file tamper
    sig_path = manifest_path.with_name(manifest_path.name + ".sig")
    sig_original = sig_path.read_text(encoding="utf-8")
    sig_doc = json.loads(sig_original)
    sig_doc["signature"] = b64u_encode(b"\x00" * 64)
    sig_path.write_text(json_dumps_pretty(sig_doc), encoding="utf-8")
    assert verify_manifest_file(manifest_path, public_key_file=pub)["ok"] is False
    sig_path.unlink()
    res = verify_manifest_file(manifest_path, public_key_file=pub)
    assert res["ok"] is False and any("signature not found" in e for e in res["errors"])
    sig_path.write_text(sig_original, encoding="utf-8")
    assert verify_manifest_file(manifest_path, public_key_file=pub)["ok"] is True
    # verify needs no decryption key
    assert not enc_key(state_env).exists() or enc_key(state_env).is_file()
    assert verify_manifest_file(manifest_path, public_key_file=pub)["ok"] is True


# ---------------------------------------------------------------------------
# restore
# ---------------------------------------------------------------------------

def test_restore_roundtrip_writes_quarantine_markers_and_db_row(state_env, tmp_path):
    info, _ = prepare_single_host(state_env)
    old_kids = seed_old_signing_rows(state_env.control_db, state_env.secrets)
    report = quick_backup(state_env, tmp_path, with_db=True, skip_headscale=True)
    target = tmp_path / "restore-target"
    res = backup_restore(manifest_path=Path(report["manifest"]), key_file=enc_key(state_env), target_dir=target, public_key_file=pub_file(state_env))
    assert res["ok"] is True and res["quarantined"] is True
    assert res["backup_id"] == report["backup_id"] and len(res["restore_id"]) == 32
    # restored files are byte-identical for key material
    for rel, src in (
        ("secrets/master.key", state_env.secrets / "master.key"),
        ("secrets/ops.token", state_env.secrets / "ops.token"),
        ("auth-secrets/admin.verifier", state_env.auth / "admin.verifier"),
        ("config/control.toml", state_env.state / "config" / "control.toml"),
    ):
        assert (target / rel).read_bytes() == src.read_bytes(), rel
    for f in (state_env.secrets / "signing").glob("*.key"):
        assert (target / "secrets" / "signing" / f.name).read_bytes() == f.read_bytes()
    # SQLite restored and integrity-checked
    conn = sqlite3.connect(str(target / "control-data" / "control.db"))
    try:
        assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        row = conn.execute("SELECT restore_id, backup_id, quarantined, schema_version, inventory_rev, restored_at, reconciled_at FROM restore_state WHERE id=1").fetchone()
        assert row is not None
        assert row[0] == res["restore_id"] and row[1] == report["backup_id"] and row[2] == 1
        assert row[3] == 1 and row[4] == 7 and row[5] and row[6] is None
        # data itself restored intact
        assert conn.execute("SELECT COUNT(*) FROM bootstrap_bundles WHERE bundle_ciphertext IS NOT NULL").fetchone()[0] == 2
        assert conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0] == 4
    finally:
        conn.close()
    assert res["db_restore_state_set"] is True
    marker = json.loads((target / ".ownmesh-restore.json").read_text(encoding="utf-8"))
    assert marker["quarantined"] is True and marker["backup_id"] == report["backup_id"]
    assert marker["restore_id"] == res["restore_id"] and marker["reconciled_at"] is None
    assert marker["steps"] == {"keys_rotated": False, "db_reconciled": False, "headscale_reconciled": False}
    assert marker["integrity"]["control-data/control.db"] == "ok"
    assert "restore --quarantine" in marker["note"]
    # refuses non-empty target without allow_existing
    with pytest.raises(Exception) as exc:
        backup_restore(manifest_path=Path(report["manifest"]), key_file=enc_key(state_env), target_dir=target, public_key_file=pub_file(state_env))
    assert getattr(exc.value, "code", "") == "BAK076"
    # restoring into a directory without restore_state table marks db_restore_state_set false
    target2 = tmp_path / "restore-nodb-table"
    # make a backup without control.db -> marker still written, db row not set
    state_env.control_db.unlink()
    report2 = quick_backup(state_env, tmp_path / "nodb", with_db=False, skip_headscale=True)
    res2 = backup_restore(manifest_path=Path(report2["manifest"]), key_file=enc_key(state_env), target_dir=target2, public_key_file=pub_file(state_env))
    assert res2["db_restore_state_set"] is False and res2["quarantined"] is True


def test_restore_rejects_wrong_key_bad_signature_newer_schema_and_high_water_rollback(state_env, tmp_path):
    prepare_single_host(state_env)
    report = quick_backup(state_env, tmp_path, with_db=True, skip_headscale=True)
    manifest_path = Path(report["manifest"])
    # wrong encryption key -> AEAD failure, nothing restored
    wrong_key = tmp_path / "wrong.key"
    wrong_key.write_text(b64u_encode(bytes(range(32))) + "\n", encoding="utf-8")
    t1 = tmp_path / "t1"
    with pytest.raises(Exception) as exc:
        backup_restore(manifest_path=manifest_path, key_file=wrong_key, target_dir=t1, public_key_file=pub_file(state_env))
    assert getattr(exc.value, "code", "") == "BAK022"
    assert not (t1 / "secrets").exists()
    # signature failure happens before decrypting (use unreadable/garbage key file to prove ordering)
    garbage_key = tmp_path / "garbage.key"
    garbage_key.write_text("not-a-key", encoding="utf-8")
    manifest_orig = manifest_path.read_text(encoding="utf-8")
    sig_path = manifest_path.with_name(manifest_path.name + ".sig")
    sig_orig = sig_path.read_text(encoding="utf-8")
    bad = json.loads(manifest_orig)
    bad["node"] = "control"
    manifest_path.write_text(json_dumps_pretty(bad), encoding="utf-8")
    with pytest.raises(Exception) as exc:
        backup_restore(manifest_path=manifest_path, key_file=garbage_key, target_dir=tmp_path / "t2", public_key_file=pub_file(state_env))
    assert getattr(exc.value, "code", "") == "BAK072"
    manifest_path.write_text(manifest_orig, encoding="utf-8")
    # re-signed manifest with newer schema_version is refused
    newer = json.loads(manifest_orig)
    newer["schema_version"] = 99
    manifest_path.write_text(json_dumps_pretty(newer), encoding="utf-8")
    sig_path.write_text(json_dumps_pretty(sign_manifest(newer, signing_key(state_env))), encoding="utf-8")
    assert verify_manifest_file(manifest_path, public_key_file=pub_file(state_env))["ok"] is True
    with pytest.raises(Exception) as exc:
        backup_restore(manifest_path=manifest_path, key_file=enc_key(state_env), target_dir=tmp_path / "t3", public_key_file=pub_file(state_env))
    assert getattr(exc.value, "code", "") == "BAK074"
    # re-signed manifest claiming a higher inventory_rev than the restored DB rejects rollback
    rollback = json.loads(manifest_orig)
    rollback["inventory_rev"] = 999
    rollback["high_water"]["subjects"]["dev-active"] = 500
    manifest_path.write_text(json_dumps_pretty(rollback), encoding="utf-8")
    sig_path.write_text(json_dumps_pretty(sign_manifest(rollback, signing_key(state_env))), encoding="utf-8")
    assert verify_manifest_file(manifest_path, public_key_file=pub_file(state_env))["ok"] is True
    with pytest.raises(Exception) as exc:
        backup_restore(manifest_path=manifest_path, key_file=enc_key(state_env), target_dir=tmp_path / "t4", public_key_file=pub_file(state_env))
    assert getattr(exc.value, "code", "") == "BAK080"
    assert "below manifest" in exc.value.message
    manifest_path.write_text(manifest_orig, encoding="utf-8")
    sig_path.write_text(sig_orig, encoding="utf-8")


@pytest.mark.parametrize("revision", ["0002_wrong", "0003_newer", 2, -1, False, None])
def test_restore_rejects_unknown_or_mismatched_schema_before_publishing(state_env, tmp_path, revision):
    report = quick_backup(state_env, tmp_path, with_db=True, skip_headscale=True)
    document = report["manifest_doc"]
    document["schema_version"] = revision
    path = Path(report["manifest"])
    path.write_text(json_dumps_pretty(document), encoding="utf8")
    Path(report["signature"]).write_text(json_dumps_pretty(sign_manifest(document, signing_key(state_env))), encoding="utf8")
    destination = tmp_path / "rejected"
    with pytest.raises(MeshctlError) as exc:
        backup_restore(manifest_path=path, key_file=enc_key(state_env), target_dir=destination, public_key_file=pub_file(state_env))
    assert exc.value.code == "BAK074"
    assert not destination.exists() or not list(destination.iterdir())


def test_existing_drill_rejects_sqlite_sidecars_before_publishing(state_env, tmp_path):
    report = quick_backup(state_env, tmp_path, with_db=True, skip_headscale=True)
    target = tmp_path / "drill"
    existing = target / "control-data/control.db-wal"
    existing.parent.mkdir(parents=True)
    existing.write_bytes(b"previous drill")
    with pytest.raises(MeshctlError) as exc:
        backup_restore(manifest_path=Path(report["manifest"]), key_file=enc_key(state_env), target_dir=target,
                       public_key_file=pub_file(state_env), allow_existing=True)
    assert exc.value.code == "BAK076"
    assert existing.read_bytes() == b"previous drill"
    assert not (target / "secrets").exists() and not existing.with_suffix(".db").exists()


def test_missing_target_is_not_a_valid_high_water_mark(state_env, tmp_path):
    report = quick_backup(state_env, tmp_path, with_db=True, skip_headscale=True)
    document = report["manifest_doc"]
    document["high_water"]["targets"]["absent-target"] = 1
    path = Path(report["manifest"])
    path.write_text(json_dumps_pretty(document), encoding="utf8")
    Path(report["signature"]).write_text(json_dumps_pretty(sign_manifest(document, signing_key(state_env))), encoding="utf8")
    with pytest.raises(MeshctlError) as exc:
        backup_restore(manifest_path=path, key_file=enc_key(state_env), target_dir=tmp_path / "rejected",
                       public_key_file=pub_file(state_env))
    assert exc.value.code == "BAK080"


def test_safe_extract_rejects_traversal_links_and_devices(tmp_path):
    def make_tar(members):
        path = tmp_path / "evil.tar.gz"
        with tarfile.open(path, "w:gz") as tar:
            for name, kind in members:
                info = tarfile.TarInfo(name)
                if kind == "file":
                    data = b"x"
                    info.size = len(data)
                    tar.addfile(info, io.BytesIO(data))
                elif kind == "sym":
                    info.type = tarfile.SYMTYPE
                    info.linkname = "/etc/passwd"
                    tar.addfile(info)
                elif kind == "dir":
                    info.type = tarfile.DIRTYPE
                    tar.addfile(info)
        return path

    for bad_name in ("../evil", "/abs/evil", "a/../../evil", "C:/windows/evil", ""):
        with pytest.raises(Exception) as exc:
            _safe_extract_tar(make_tar([(bad_name, "file")]), tmp_path / "out")
        assert getattr(exc.value, "code", "") == "BAK071"
    with pytest.raises(Exception) as exc:
        _safe_extract_tar(make_tar([("ok/link", "sym")]), tmp_path / "out")
    assert getattr(exc.value, "code", "") == "BAK071"
    safe = _safe_extract_tar(make_tar([("secrets/master.key", "file"), ("secrets", "dir")]), tmp_path / "out2")
    assert "secrets/master.key" in safe


# ---------------------------------------------------------------------------
# split composite backups
# ---------------------------------------------------------------------------

def test_split_control_egress_composite_verify_restore(state_env, tmp_path):
    prepare_single_host(state_env)
    shared_id = "d" * 32
    backups = tmp_path / "backups"
    control_report = backup_create(backup_dir=backups, backup_key_dir=state_env.backup_key_dir, state_root=state_env.state, node="control", skip_freeze=True, backup_id=shared_id, skip_headscale=True)
    # egress node state root
    egress_root = tmp_path / "egress-state-root"
    (egress_root / "egress-tls" / "hy2").mkdir(parents=True)
    (egress_root / "egress-tls" / "metrics").mkdir(parents=True)
    (egress_root / "egress-tls" / "hy2" / "egress-tls.key").write_text("HY2 KEY MATERIAL")
    (egress_root / "egress-tls" / "hy2" / "egress-tls.crt").write_text("HY2 CERT")
    (egress_root / "egress-tls" / "metrics" / "egress-tls.key").write_text("METRICS KEY")
    (egress_root / "egress-tls" / "metrics" / "egress-tls.crt").write_text("METRICS CERT")
    (egress_root / "volumes" / "egress-state").mkdir(parents=True)
    (egress_root / "volumes" / "egress-state" / "state.json").write_text('{"phase":"active"}')
    (egress_root / "secrets" / "egress").mkdir(parents=True)
    (egress_root / "secrets" / "egress" / "egress.service_token").write_text("egress-token-value\n")
    (egress_root / "config" / "egress").mkdir(parents=True)
    (egress_root / "config" / "egress" / "egress-ctl.toml").write_text("[service]\n")
    # egress node without token skips freeze automatically (backup_id supplied)
    egress_report = backup_create(backup_dir=backups, backup_key_dir=state_env.backup_key_dir, state_root=egress_root, node="egress", backup_id=shared_id)
    assert egress_report["steps"]["freeze"] == "skipped"
    ctrl_manifest = json.loads(Path(control_report["manifest"]).read_text(encoding="utf-8"))
    egress_manifest = json.loads(Path(egress_report["manifest"]).read_text(encoding="utf-8"))
    assert ctrl_manifest["node"] == "control" and egress_manifest["node"] == "egress"
    assert ctrl_manifest["backup_id"] == egress_manifest["backup_id"] == shared_id
    assert not any("egress-tls" in x["name"] for x in ctrl_manifest["logical_inputs"]), "control-node archive must not include egress TLS"
    assert any("egress-tls/hy2/egress-tls.key" == x["name"] for x in egress_manifest["logical_inputs"])
    # combine requires both nodes with matching backup_id
    combined = backup_combine(manifests=[Path(control_report["manifest"]), Path(egress_report["manifest"])], out_dir=backups, backup_key_dir=state_env.backup_key_dir, public_key_file=pub_file(state_env))
    assert combined["backup_id"] == shared_id and set(combined["nodes"]) == {"control", "egress"}
    comp_manifest = Path(combined["manifest"])
    comp_res = verify_manifest_file(comp_manifest, public_key_file=pub_file(state_env))
    assert comp_res["ok"] is True and set(comp_res["nodes"]) == {"control", "egress"}
    assert comp_res["nodes"]["egress"]["artifacts"][0]["ok"] is True
    # mismatched backup_id refused
    other = backup_create(backup_dir=tmp_path / "other", backup_key_dir=state_env.backup_key_dir, state_root=egress_root, node="egress", backup_id="e" * 32)
    with pytest.raises(Exception) as exc:
        backup_combine(manifests=[Path(control_report["manifest"]), Path(other["manifest"])], out_dir=backups, backup_key_dir=state_env.backup_key_dir)
    assert getattr(exc.value, "code", "") == "BAK061"
    # missing egress artifact refused
    with pytest.raises(Exception) as exc:
        backup_combine(manifests=[Path(control_report["manifest"])], out_dir=backups, backup_key_dir=state_env.backup_key_dir)
    assert getattr(exc.value, "code", "") in ("BAK064", "BAK062")
    # tampered egress manifest breaks composite verification
    egress_manifest_path = Path(egress_report["manifest"])
    egress_manifest_orig = egress_manifest_path.read_text(encoding="utf-8")
    tampered = json.loads(egress_manifest_orig)
    tampered["inventory_rev"] = 42
    egress_manifest_path.write_text(json_dumps_pretty(tampered), encoding="utf-8")
    assert verify_manifest_file(comp_manifest, public_key_file=pub_file(state_env))["ok"] is False
    egress_manifest_path.write_bytes(egress_manifest_orig.encode("utf-8"))
    assert verify_manifest_file(comp_manifest, public_key_file=pub_file(state_env))["ok"] is True
    # composite restore extracts both nodes and marks both + composite root quarantined
    target = tmp_path / "composite-restore"
    res = backup_restore(manifest_path=comp_manifest, key_file=enc_key(state_env), target_dir=target, public_key_file=pub_file(state_env))
    assert res["ok"] is True and res["composite"] is True and res["quarantined"] is True
    assert (target / "nodes" / "control" / "control-data" / "control.db").is_file()
    assert (target / "nodes" / "control" / ".ownmesh-restore.json").is_file()
    assert (target / "nodes" / "egress" / "egress-tls" / "hy2" / "egress-tls.key").read_text() == "HY2 KEY MATERIAL"
    assert (target / "nodes" / "egress" / ".ownmesh-restore.json").is_file()
    cm = json.loads((target / ".ownmesh-restore.json").read_text(encoding="utf-8"))
    assert cm["kind"] == "restore-quarantine-composite" and cm["quarantined"] is True and set(cm["nodes"]) == {"control", "egress"}
    # missing control artifact composite (egress only) cannot be built via combine
    with pytest.raises(Exception):
        backup_combine(manifests=[Path(egress_report["manifest"]), Path(egress_report["manifest"])], out_dir=backups, backup_key_dir=state_env.backup_key_dir)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def test_cli_backup_create_verify_restore_alias_and_egress_join_token(state_env, tmp_path):
    prepare_single_host(state_env)
    backups = tmp_path / "cli-backups"
    base = ["--backup-dir", str(backups), "--backup-key-dir", str(state_env.backup_key_dir), "--state-root", str(state_env.state), "--skip-headscale", "--json"]
    # init key is optional (create auto-creates); exercise init-key idempotence
    res = runner.invoke(app, ["backup", "init-key", "--backup-key-dir", str(state_env.backup_key_dir), "--json"])
    assert res.exit_code == 0, res.output
    assert json.loads(res.stdout)["created"] is True
    res = runner.invoke(app, ["backup", "init-key", "--backup-key-dir", str(state_env.backup_key_dir), "--json"])
    assert res.exit_code == 0, res.output
    assert json.loads(res.stdout)["created"] is False
    # create via CLI with skip-freeze
    res = runner.invoke(app, ["backup", "create", *base, "--skip-freeze", "--backup-id", "c" * 32])
    assert res.exit_code == 0, res.output
    report = json.loads(res.stdout)
    assert report["node"] == "single-host" and Path(report["artifact"]).exists()
    # verify CLI ok
    res = runner.invoke(app, ["backup", "verify", "--manifest", report["manifest"], "--public-key-file", str(pub_file(state_env)), "--json"])
    assert res.exit_code == 0, res.output
    assert json.loads(res.stdout)["ok"] is True
    # verify CLI fails with exit 3 after tamper
    art = Path(report["artifact"])
    orig = art.read_bytes()
    art.write_bytes(orig[:-1] + bytes([orig[-1] ^ 1]))
    res = runner.invoke(app, ["backup", "verify", "--manifest", report["manifest"], "--public-key-file", str(pub_file(state_env))])
    assert res.exit_code == 3
    art.write_bytes(orig)
    # restore via CLI alias `restore --file`
    target = tmp_path / "cli-restore"
    res = runner.invoke(app, ["restore", "--file", report["artifact"], "--key-file", str(enc_key(state_env)), "--target-dir", str(target), "--public-key-file", str(pub_file(state_env)), "--json"])
    assert res.exit_code == 0, res.output
    payload = json.loads(res.stdout)
    assert payload["quarantined"] is True
    assert (target / "control-data" / "control.db").is_file()
    # backup restore --file resolves sibling manifest too
    target2 = tmp_path / "cli-restore2"
    res = runner.invoke(app, ["backup", "restore", "--file", report["artifact"], "--key-file", str(enc_key(state_env)), "--target-dir", str(target2), "--public-key-file", str(pub_file(state_env)), "--json"])
    assert res.exit_code == 0, res.output
    assert json.loads(res.stdout)["quarantined"] is True
    # egress join-token via real local fake ops server
    with FakeOpsServer(expected_token=(state_env.secrets / "ops.token").read_text().strip()) as server:
        res = runner.invoke(app, ["egress", "join-token", "--ops-url", server.url, "--token-file", str(state_env.secrets / "ops.token"), "--json"])
        assert res.exit_code == 0, res.output
        assert json.loads(res.stdout)["token"] == "j" * 43
        assert server.paths() == ["/ops/v1/egress/join-tokens"]
        # backup thaw CLI
        res = runner.invoke(app, ["backup", "thaw", "--freeze-id", "f" * 32, "--ops-url", server.url, "--token-file", str(state_env.secrets / "ops.token"), "--json"])
        assert res.exit_code == 0, res.output
        assert server.paths()[-1] == "/ops/v1/maintenance/thaw"


def test_cli_backup_create_with_fake_ops_server(state_env, tmp_path):
    prepare_single_host(state_env)
    ops_token = "cli-ops-token-value"
    token_file = tmp_path / "ops.token"
    token_file.write_text(ops_token + "\n", encoding="utf-8")
    with FakeOpsServer(expected_token=ops_token) as server:
        res = runner.invoke(
            app,
            [
                "backup", "create",
                "--backup-dir", str(tmp_path / "b"),
                "--backup-key-dir", str(state_env.backup_key_dir),
                "--state-root", str(state_env.state),
                "--ops-url", server.url,
                "--ops-token-file", str(token_file),
                "--skip-headscale",
                "--json",
            ],
        )
        assert res.exit_code == 0, res.output
        report = json.loads(res.stdout)
        assert report["steps"]["freeze"] == "ok" and report["steps"]["thaw"] == "ok"
        assert server.paths() == ["/ops/v1/maintenance/freeze", "/ops/v1/maintenance/thaw"]
    # 503 path surfaces as non-zero exit with maintenance_in_progress
    with FakeOpsServer(expected_token=ops_token) as server:
        server.freeze_status = 503
        server.freeze_error = {"code": "maintenance_in_progress"}
        res = runner.invoke(app, ["backup", "create", "--backup-dir", str(tmp_path / "b2"), "--backup-key-dir", str(state_env.backup_key_dir), "--state-root", str(state_env.state), "--ops-url", server.url, "--ops-token-file", str(token_file), "--skip-headscale"])
        assert res.exit_code == 1
        assert "OPS503" in res.output and "maintenance_in_progress" in res.output


def test_cli_combine_verify_archive_and_restore_composite(state_env, tmp_path):
    prepare_single_host(state_env)
    backups = tmp_path / "cli-comp"
    shared = "f" * 32
    creport = backup_create(backup_dir=backups, backup_key_dir=state_env.backup_key_dir, state_root=state_env.state, node="control", skip_freeze=True, backup_id=shared, skip_headscale=True)
    egress_root = tmp_path / "egress-root-cli"
    (egress_root / "egress-tls" / "hy2").mkdir(parents=True)
    (egress_root / "egress-tls" / "hy2" / "egress-tls.key").write_text("K")
    (egress_root / "volumes" / "egress-state").mkdir(parents=True)
    (egress_root / "secrets" / "egress").mkdir(parents=True)
    ereport = backup_create(backup_dir=backups, backup_key_dir=state_env.backup_key_dir, state_root=egress_root, node="egress", backup_id=shared)
    pub = pub_file(state_env)
    # backup verify --archive resolves the sibling manifest for a node artifact
    res = runner.invoke(app, ["backup", "verify", "--archive", creport["artifact"], "--public-key-file", str(pub), "--json"])
    assert res.exit_code == 0, res.output
    assert json.loads(res.stdout)["ok"] is True
    # combine via CLI
    res = runner.invoke(app, ["backup", "combine", "--manifest", creport["manifest"], "--manifest", ereport["manifest"], "--out-dir", str(backups), "--backup-key-dir", str(state_env.backup_key_dir), "--public-key-file", str(pub), "--json"])
    assert res.exit_code == 0, res.output
    combined = json.loads(res.stdout)
    assert combined["backup_id"] == shared and sorted(combined["nodes"]) == ["control", "egress"]
    res = runner.invoke(app, ["backup", "verify", "--manifest", combined["manifest"], "--public-key-file", str(pub), "--json"])
    assert res.exit_code == 0, res.output
    payload = json.loads(res.stdout)
    assert payload["ok"] is True and set(payload["results"][0]["nodes"]) == {"control", "egress"}
    # restore composite through the `restore --file` alias
    target = tmp_path / "cli-comp-restore"
    res = runner.invoke(app, ["restore", "--file", combined["manifest"], "--key-file", str(enc_key(state_env)), "--target-dir", str(target), "--public-key-file", str(pub), "--json"])
    assert res.exit_code == 0, res.output
    restored = json.loads(res.stdout)
    assert restored["composite"] is True and restored["quarantined"] is True
    assert (target / "nodes" / "control" / ".ownmesh-restore.json").is_file()
    assert (target / "nodes" / "egress" / ".ownmesh-restore.json").is_file()
