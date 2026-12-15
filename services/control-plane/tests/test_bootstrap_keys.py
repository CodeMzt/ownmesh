"""Verify the file format shared by meshctl bootstrap and the migration job."""

import json
from types import SimpleNamespace

import pytest
from sqlalchemy import select

from app.db import migrate, schema
from app.db.database import Database
from app.domain.crypto import b64url_encode, generate_ed25519_keypair, iso_utc
from app.services.bootstrap_keys import import_bootstrap_keys
from app.services.keys import KeyService
from app.services.secrets import SecretStore, SecretsError
from app.services.store import now_s


@pytest.fixture
def install(tmp_path):
    store = SecretStore(SimpleNamespace(secrets=SimpleNamespace(dir=tmp_path, state_dir=tmp_path / "state")))
    store.ensure_dirs()
    ts = now_s()
    records = []
    for label in ("host-policy", "password-ticket", "target-authority", "audit-archive"):
        seed, public = generate_ed25519_keypair()
        kid = f"{label}-0123456789ab"
        (store.signing_dir / f"{kid}.key").write_bytes(seed)
        records.append(dict(kid=kid, purpose=label, public_key=b64url_encode(public),
                            not_before=iso_utc(ts - 10), not_after=iso_utc(ts + 3600), status="active"))
    manifest = tmp_path / "keys-manifest.json"
    manifest.write_text(json.dumps({"version": 1, "keys": records}))
    path = str(tmp_path / "control.db")
    migrate.upgrade(path, "head")
    db = Database(path)
    try:
        yield db, store, manifest
    finally:
        db.dispose()


def test_first_install_seeds_existing_keys_only_once(install):
    db, store, manifest = install
    import_bootstrap_keys(db, store)
    manifest.unlink()
    import_bootstrap_keys(db, store)
    with db.read() as conn:
        assert len(conn.execute(select(schema.signing_keys)).all()) == 4
        assert KeyService(store).sign_inventory(conn, {"test": True})[0]["kid"] == "target-authority-0123456789ab"


@pytest.mark.parametrize("issue", ["wrong_public", "ambiguous", "expired", "path", "short_seed"])
def test_invalid_manifest_does_not_partially_install(install, issue):
    db, store, manifest = install
    doc = json.loads(manifest.read_bytes())
    last = doc["keys"][-1]
    if issue == "wrong_public":
        last["public_key"] = doc["keys"][0]["public_key"]
    elif issue == "ambiguous":
        doc["keys"].append(last)
    elif issue == "expired":
        last["not_after"] = iso_utc(now_s() - 1)
    elif issue == "path":
        last["kid"] = "../untrusted"
    else:
        (store.signing_dir / (last["kid"] + ".key")).write_bytes(b"invalid")
    manifest.write_text(json.dumps(doc))
    with pytest.raises(SecretsError):
        import_bootstrap_keys(db, store)
    with db.read() as conn:
        assert not conn.execute(select(schema.signing_keys)).all()
