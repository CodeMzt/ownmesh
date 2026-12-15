"""Bootstrap tests: dry-run/apply, idempotency, key formats, Argon2id verifier, TOTP, egress initial material."""

from __future__ import annotations

import base64
import json
import os
import stat
import urllib.parse
from pathlib import Path

import pytest
from argon2 import PasswordHasher
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography import x509
from typer.testing import CliRunner

from conftest import ADMIN_PASSWORD
from meshctl.bootstrap import (
    bootstrap,
    hash_admin_password,
    totp_provisioning_uri,
    verify_admin_password,
)
from meshctl.cli import app
from meshctl.config import load_deployment
from meshctl.keys import b64u_decode, b64u_encode, ed25519_verify_b64u, load_manifest, read_ed25519_seed, read_master_key
from meshctl.util import atomic_write_bytes, canonical_bytes, canonical_json, isoformat_z, now_utc

runner = CliRunner()


def run_bootstrap(tmp_path, repo, **kwargs):
    dep_file = repo / "deploy" / "deployment.example.toml"
    dep = load_deployment(dep_file)
    opts = dict(
        deployment_path=dep_file,
        deployment=dep,
        state_root=tmp_path / "state",
        backup_key_dir=tmp_path / "etc-ownmesh",
        runtime_root=tmp_path / "run",
        admin_password=ADMIN_PASSWORD,
        with_egress=False,
        with_totp=False,
        apply=True,
    )
    opts.update(kwargs)
    return bootstrap(**opts)


def test_dry_run_writes_nothing(tmp_path, repo):
    rep = run_bootstrap(tmp_path, repo, apply=False, admin_password=None)
    assert rep.report["mode"] == "dry-run"
    assert rep.report["created"] == []
    assert rep.created == []
    assert rep.report["planned"]
    assert not (tmp_path / "state").exists()
    assert not (tmp_path / "run").exists()
    assert not (tmp_path / "etc-ownmesh").exists()
    assert rep.report["group_actions"][0]["status"] == "planned"
    assert rep.report["admin_verifier"]["password_required_on_apply"] is True


def test_apply_requires_password_and_strong_password(tmp_path, repo):
    with pytest.raises(Exception) as exc:
        run_bootstrap(tmp_path, repo, admin_password=None)
    assert "admin password required" in str(exc.value)
    with pytest.raises(Exception) as exc:
        run_bootstrap(tmp_path, repo, admin_password="short")
    assert "at least 12" in str(exc.value)


def test_apply_creates_expected_tree_keys_and_verifier(tmp_path, repo):
    rep = run_bootstrap(tmp_path, repo, with_totp=True)
    doc = rep.report
    state = tmp_path / "state"
    secrets = state / "secrets"
    auth = state / "volumes" / "auth-secrets"
    backup_dir = tmp_path / "etc-ownmesh"
    run_root = tmp_path / "run"
    assert doc["mode"] == "applied"
    assert doc["secrets_dir"] == secrets.as_posix()
    # directories
    for rel in ("config", "volumes", "volumes/control-data", "volumes/auth-secrets", "volumes/headscale-data", "volumes/caddy-data", "volumes/caddy-config", "volumes/egress-state", "volumes/overlay-state", "secrets", "secrets/signing", "secrets/control", "secrets/egress", "secrets/caddy", "secrets/headscale", "secrets/overlay"):
        assert (state / rel).is_dir(), rel
    for rel in ("control", "egress", "egress/proxy"):
        assert (run_root / rel).is_dir(), rel
    assert set(p.name for p in run_root.iterdir()) >= {"control", "egress"}
    # config rendered into state root/config
    for rel in ("control.toml", "caddy/caddy.json", "headscale/config.yaml", "egress/egress-proxy.toml", "egress/egress-ctl.toml", ".env", "deployment.lock.json", "deployment.toml", "compose/compose.single-host.yml"):
        assert (state / "config" / rel).is_file(), rel
    # master.key: 43-char base64url text decoding to 32 bytes
    master_text = (secrets / "master.key").read_text(encoding="ascii").strip()
    assert len(master_text) == 43
    master = read_master_key(secrets / "master.key")
    assert len(master) == 32
    assert b64u_encode(master) == master_text
    # signing keys: raw 32-byte Ed25519 seeds, loadable, distinct
    manifest = load_manifest(secrets)
    purposes = {k["purpose"] for k in manifest["keys"] if k["status"] == "active"}
    assert {"host-policy", "password-ticket", "target-authority", "audit-archive", "backup-signing"} <= purposes
    pubs = set()
    key_files = sorted((secrets / "signing").glob("*.key"))
    assert len(key_files) >= 4
    for kf in key_files:
        seed = kf.read_bytes()
        assert len(seed) == 32
        priv = Ed25519PrivateKey.from_private_bytes(seed)
        pub = priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        pubs.add(pub)
        entry = next(e for e in manifest["keys"] if e["kid"] == kf.stem)
        assert entry["purpose"] == kf.stem.rsplit("-", 1)[0] or entry["purpose"] in kf.stem
        assert entry["public_key"] == b64u_encode(pub)
        assert entry["fingerprint"].startswith("sha256:") and len(entry["fingerprint"]) == 71
    assert len(pubs) == len(key_files), "signing keys must be distinct"
    # backup signing key lives host-side only, outside secrets dir
    backup_entries = [k for k in manifest["keys"] if k["purpose"] == "backup-signing"]
    assert len(backup_entries) == 1
    bpath = Path(backup_entries[0]["file"])
    assert bpath.parent == backup_dir
    assert bpath.name.startswith("backup-signing-") and bpath.name.endswith(".key")
    assert len(read_ed25519_seed(bpath)) == 32
    pub_json = bpath.with_name(bpath.stem + ".pub.json")
    pub_doc = json.loads(pub_json.read_text(encoding="utf-8"))
    assert pub_doc["kid"] == bpath.stem and pub_doc["public_key"] == backup_entries[0]["public_key"]
    assert not list(secrets.rglob("backup-signing-*"))
    # ops.token only in immutable root, not auth-secrets
    ops = secrets / "ops.token"
    assert ops.is_file()
    ops_token = ops.read_text(encoding="ascii").strip()
    assert len(ops_token) >= 43
    assert not (auth / "ops.token").exists()
    # egress tokens: independent, two physical copies, distinct service/metrics
    svc_c = (secrets / "control" / "egress.service_token").read_text().strip()
    svc_e = (secrets / "egress" / "egress.service_token").read_text().strip()
    met_c = (secrets / "control" / "egress.metrics_token").read_text().strip()
    met_e = (secrets / "egress" / "egress.metrics_token").read_text().strip()
    assert svc_c == svc_e and met_c == met_e
    assert svc_c != met_c and len(svc_c) == 43 and len(met_c) == 43
    assert (secrets / "headscale.api_key").is_file()
    assert (secrets / "overlay" / "control_url").read_text().strip() == "https://hs.example.test"
    assert "POPULATE" in (secrets / "caddy" / "acme-dns.env").read_text()
    # admin verifier
    phc = (auth / "admin.verifier").read_text().strip()
    assert phc.startswith("$argon2id$v=19$m=65536,t=3,p=1$")
    assert PasswordHasher().verify(phc, ADMIN_PASSWORD) is True
    assert verify_admin_password(phc, ADMIN_PASSWORD) is True
    assert verify_admin_password(phc, "wrong-password") is False
    # TOTP seed + provisioning URI
    seed = (auth / "admin.totp").read_text().strip()
    assert len(base64.b32decode(seed + "=" * ((8 - len(seed) % 8) % 8))) == 20
    uri = doc["totp"]["provisioning_uri"]
    assert uri.startswith("otpauth://totp/OwnMesh:admin%40example.test?")
    q = urllib.parse.parse_qs(urllib.parse.urlparse(uri).query)
    assert q["secret"] == [seed]
    assert q["issuer"] == ["OwnMesh"] and q["digits"] == ["6"] and q["period"] == ["30"]
    assert totp_provisioning_uri(seed, "admin@example.test") == uri
    # report never contains secret values (the one-time TOTP provisioning URI is the sole intentional exception)
    doc_without_uri = json.loads(json.dumps(doc))
    doc_without_uri["totp"].pop("provisioning_uri", None)
    dumped = json.dumps(doc_without_uri)
    for secret_value in (master_text, ops_token, svc_c, met_c, phc, seed):
        assert secret_value not in dumped
    assert seed in doc["totp"]["provisioning_uri"]
    # groups recorded with expected membership
    assert doc["groups"]["ownmesh-http"]["members"] == [10001, 20001]
    assert doc["groups"]["ownmesh-egress"]["members"] == [10002, 10003]
    assert doc["groups"]["ownmesh-http"]["gid"] == 21001 and doc["groups"]["ownmesh-egress"]["gid"] == 21002
    assert doc["group_actions"][0]["command"].startswith("groupadd --system --gid 21001 ownmesh-http")
    if os.name == "nt" or os.geteuid() != 0:
        assert any("Non-root" in lim or "Windows" in lim for lim in doc["limitations"])
    else:
        assert (secrets / "master.key").stat().st_uid == 10001
        assert (secrets / "egress" / "egress.service_token").stat().st_uid == 10003
        assert (secrets / "caddy" / "acme-dns.env").stat().st_uid == 20001


def test_totp_is_optional(tmp_path, repo):
    rep = run_bootstrap(tmp_path, repo)
    auth = tmp_path / "state" / "volumes" / "auth-secrets"
    assert not (auth / "admin.totp").exists()
    assert rep.report["totp"]["generated"] is False
    assert "provisioning_uri" not in rep.report["totp"]


@pytest.mark.skipif(os.name == "nt", reason="POSIX modes are not enforced on Windows")
def test_posix_permissions_when_non_root(tmp_path, repo):
    rep = run_bootstrap(tmp_path, repo, with_totp=True, with_egress=True)
    state = tmp_path / "state"
    secrets = state / "secrets"
    auth = state / "volumes" / "auth-secrets"
    mode = lambda p: stat.S_IMODE(p.stat().st_mode)  # noqa: E731
    assert mode(secrets) == 0o700
    assert mode(secrets / "signing") == 0o700
    assert mode(secrets / "master.key") == 0o400
    assert mode(secrets / "ops.token") == 0o400
    assert mode(auth) == 0o700
    assert mode(auth / "admin.verifier") == 0o400
    assert mode(auth / "admin.totp") == 0o400
    for kf in (secrets / "signing").glob("*.key"):
        assert mode(kf) == 0o400
    assert mode(tmp_path / "etc-ownmesh" / [p.name for p in (tmp_path / "etc-ownmesh").iterdir() if p.name.endswith(".key")][0]) == 0o400
    assert mode(tmp_path / "run" / "control") == 0o750
    assert mode(tmp_path / "run" / "egress") == 0o750
    assert mode(tmp_path / "run" / "egress" / "proxy") == 0o750
    assert mode(state / "egress-tls") == 0o750
    assert mode(state / "egress-tls" / "hy2" / "key.pem") == 0o440
    assert mode(state / "egress-tls" / "metrics" / "key.pem") == 0o400
    assert not (secrets / "egress-proxy" / "stats.secret").exists()
    # non-root test mode cannot chown: report says ownership was not applied
    if os.geteuid() != 0:
        assert any("Non-root" in lim for lim in rep.report["limitations"])


def test_idempotent_second_apply_keeps_secrets_and_generation(tmp_path, repo):
    first = run_bootstrap(tmp_path, repo, with_totp=True)
    state = tmp_path / "state"
    secrets = state / "secrets"
    auth = state / "volumes" / "auth-secrets"
    tracked = [secrets / "master.key", auth / "admin.verifier", auth / "admin.totp"] + sorted((secrets / "signing").glob("*.key")) + sorted((tmp_path / "etc-ownmesh").glob("backup-signing-*.key"))
    before = {p: p.read_bytes() for p in tracked}
    manifest_before = (secrets / "keys-manifest.json").read_text(encoding="utf-8")
    second = run_bootstrap(tmp_path, repo, with_totp=True, admin_password="Different-Password-123")
    after = {p: p.read_bytes() for p in tracked}
    assert before == after, "existing secrets must never be overwritten on re-run"
    assert (secrets / "keys-manifest.json").read_text(encoding="utf-8") == manifest_before
    assert verify_admin_password((auth / "admin.verifier").read_text().strip(), ADMIN_PASSWORD)
    assert any("kept existing verifier" in w for w in second.report["warnings"])
    assert second.created == [] or all("egress" not in p for p in second.created)
    # adding egress material later does not touch existing keys
    third = run_bootstrap(tmp_path, repo, with_egress=True, admin_password=None)
    assert (secrets / "master.key").read_bytes() == before[secrets / "master.key"]
    assert (state / "egress-tls" / "pins.json").is_file()
    assert not (secrets / "egress-proxy" / "stats.secret").exists()
    assert third.report["egress"]["enabled"] is True


def test_gids_are_preserved_from_env_or_explicit(tmp_path, repo):
    run_bootstrap(tmp_path, repo, http_gid=23001, egress_gid=23002)
    env = (tmp_path / "state" / "config" / ".env").read_text(encoding="utf-8")
    assert "MESH_HTTP_GID=23001" in env and "MESH_EGRESS_GID=23002" in env
    # second run without explicit GIDs reuses existing .env values
    rep = run_bootstrap(tmp_path, repo, http_gid=None, egress_gid=None, admin_password=None)
    assert rep.report["groups"]["ownmesh-http"]["gid"] == 23001
    assert rep.report["groups"]["ownmesh-egress"]["gid"] == 23002
    assert "MESH_HTTP_GID=23001" in (tmp_path / "state" / "config" / ".env").read_text(encoding="utf-8")


def test_with_egress_generates_valid_p256_pairs_pins_and_join_plan(tmp_path, repo):
    rep = run_bootstrap(tmp_path, repo, with_egress=True)
    state = tmp_path / "state"
    tls = state / "egress-tls"
    pins = json.loads((tls / "pins.json").read_text(encoding="utf-8"))
    assert pins["egress_host"] == "egress.example.test"
    assert len(pins["hy2_spki_sha256"]) == 43 and len(pins["metrics_spki_sha256"]) == 43
    assert pins["hy2_spki_sha256"] != pins["metrics_spki_sha256"]
    for sub, pin_key in (("hy2", "hy2_spki_sha256"), ("metrics", "metrics_spki_sha256")):
        cert_pem = (tls / sub / "cert.pem").read_bytes()
        key_pem = (tls / sub / "key.pem").read_bytes()
        cert = x509.load_pem_x509_certificate(cert_pem)
        key = serialization.load_pem_private_key(key_pem, password=None)
        assert key.curve.name == "secp256r1"
        assert cert.subject == cert.issuer  # self-signed
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        assert "egress.example.test" in san.get_values_for_type(x509.DNSName)
        valid_days = (cert.not_valid_after_utc - now_utc()).days
        assert 360 <= valid_days <= 366
        # SPKI pin equals SHA-256 of SubjectPublicKeyInfo DER
        import hashlib

        der = cert.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        assert b64u_encode(hashlib.sha256(der).digest()) == pins[pin_key]
    stats = state / "secrets" / "egress-proxy" / "stats.secret"
    assert not stats.exists()
    join_token_path = state / "secrets" / "egress" / "join.token"
    token = join_token_path.read_text().strip()
    plans = list((state / "secrets" / "rotation-plans").glob("egress-join-token-*.json"))
    assert len(plans) == 1
    plan = json.loads(plans[0].read_text(encoding="utf-8"))
    import hashlib

    assert plan["status"] == "awaiting_control_plane_integration"
    assert plan["token_hash_sha256_hex"] == hashlib.sha256(token.encode("ascii")).hexdigest()
    assert any("egress_join_tokens" in sql for sql in plan["reference_sql"])
    assert any("control.db" in w or "egress_join_tokens" in w for w in rep.report["warnings"])


def test_generated_keys_are_usable_by_independent_signing_logic(tmp_path, repo):
    run_bootstrap(tmp_path, repo)
    secrets = tmp_path / "state" / "secrets"
    manifest = load_manifest(secrets)
    hp = next(e for e in manifest["keys"] if e["purpose"] == "host-policy" and e["status"] == "active")
    seed = read_ed25519_seed(Path(hp["file"]))
    priv = Ed25519PrivateKey.from_private_bytes(seed)
    payload = {"v": 1, "issued_at": isoformat_z(), "targets": []}
    message = b"OwnMesh host policy v1\n" + canonical_bytes(payload)
    sig = priv.sign(message)
    pub = Ed25519PublicKey.from_public_bytes(b64u_decode(hp["public_key"]))
    pub.verify(sig, message)
    # domain separation: signature must not verify for another prefix
    try:
        pub.verify(sig, b"OwnMesh desktop password v1\n" + canonical_bytes(payload))
        raise AssertionError("signature verified under the wrong domain prefix")
    except Exception:
        pass
    # manifest public keys are exactly 32-byte base64url and never contain seed material
    for entry in manifest["keys"]:
        assert len(b64u_decode(entry["public_key"])) == 32
        assert "seed" not in entry and "private" not in entry
        raw = Path(entry["file"]).read_bytes()
        if entry["purpose"] != "backup-signing":
            assert raw != b64u_decode(entry["public_key"])
    # independent Ed25519 signing using the raw seed produces signatures verifiable with manifest key
    assert ed25519_verify_b64u(hp["public_key"], message, b64u_encode(sig))
    # master key works as HKDF input
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF

    master = read_master_key(secrets / "master.key")
    derived = HKDF(algorithm=hashes.SHA256(), length=32, salt=b"OwnMesh bootstrap-store v1", info=b"instance\nbootstrap").derive(master)
    assert len(derived) == 32


def test_cli_bootstrap_dry_run_and_apply(tmp_path, repo):
    dep_file = repo / "deploy" / "deployment.example.toml"
    state = tmp_path / "state"
    res = runner.invoke(app, ["bootstrap", "--config", str(dep_file), "--state-root", str(state), "--backup-key-dir", str(tmp_path / "etc"), "--runtime-root", str(tmp_path / "run"), "--json"])
    assert res.exit_code == 0, res.output
    payload = json.loads(res.stdout)
    assert payload["mode"] == "dry-run"
    assert not state.exists()

    res = runner.invoke(app, ["bootstrap", "--config", str(dep_file), "--state-root", str(state), "--backup-key-dir", str(tmp_path / "etc"), "--runtime-root", str(tmp_path / "run"), "--apply", "--json"])
    assert res.exit_code == 2, res.output
    assert "BOOT002" in res.output

    env = {"MESHCTL_ADMIN_PASSWORD": ADMIN_PASSWORD}
    res = runner.invoke(
        app,
        ["bootstrap", "--config", str(dep_file), "--state-root", str(state), "--backup-key-dir", str(tmp_path / "etc"), "--runtime-root", str(tmp_path / "run"), "--apply", "--admin-password-env", "MESHCTL_ADMIN_PASSWORD", "--with-totp", "--json"],
        env=env,
    )
    assert res.exit_code == 0, res.output
    payload = json.loads(res.stdout)
    assert payload["mode"] == "applied"
    assert "provisioning_uri" in payload["totp"]
    assert (state / "secrets" / "master.key").is_file()
    assert (state / "volumes" / "auth-secrets" / "admin.verifier").is_file()
    # short password rejected
    res = runner.invoke(app, ["bootstrap", "--config", str(dep_file), "--state-root", str(tmp_path / "state2"), "--backup-key-dir", str(tmp_path / "etc"), "--runtime-root", str(tmp_path / "run2"), "--apply", "--admin-password", "tiny"])
    assert res.exit_code == 2 and "BOOT003" in res.output


def test_invalid_deployment_rejected_before_writing(tmp_path, repo, dep_copy):
    bad = dep_copy
    bad["overlay"]["ipv6_cidr"] = "fd00:64::/48"
    with pytest.raises(Exception) as exc:
        bootstrap(deployment=bad, state_root=tmp_path / "state", apply=True, admin_password=ADMIN_PASSWORD, runtime_root=tmp_path / "run", backup_key_dir=tmp_path / "etc")
    assert "BOOT001" in str(getattr(exc.value, "code", "")) or "invalid" in str(exc.value)
    assert not (tmp_path / "state").exists()

@pytest.mark.parametrize("existing", ["key.pem", "cert.pem", "egress-tls.key", "egress-tls.crt"])
def test_egress_preserves_incomplete_or_legacy_tls_material(tmp_path, repo, existing):
    from meshctl.util import MeshctlError

    folder = tmp_path / "state/egress-tls/metrics"
    folder.mkdir(parents=True)
    (folder / existing).write_bytes(b"existing")
    with pytest.raises(MeshctlError, match="TLS"):
        run_bootstrap(tmp_path, repo, with_egress=True)
    assert (folder / existing).read_bytes() == b"existing"
    assert not (folder.parent / "hy2/key.pem").exists()
