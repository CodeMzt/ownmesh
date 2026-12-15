"""Import meshctl public identities on first installation, never rotate on restart."""

import json
import re

from sqlalchemy import select

from app.db import schema
from app.db.database import Database
from app.domain.crypto import b64url_encode, ed25519_public_raw, parse_iso_utc
from app.services.keys import KeyService, LABEL_PURPOSE
from app.services.secrets import SecretsError, SecretStore
from app.services.store import now_s


def import_bootstrap_keys(db: Database, store: SecretStore) -> None:
    """Check every seed before publishing any keys. Ignore host-only backup keys."""
    with db.write() as conn:
        table = schema.signing_keys
        existing = conn.execute(select(table.c.kid).limit(1)).first()
        if existing:
            return
        try:
            doc = json.loads((store.dir / "keys-manifest.json").read_bytes())
            if doc["version"] != 1 or not isinstance(doc["keys"], list):
                raise SecretsError("invalid meshctl key manifest")
            keys = KeyService(store)
            now = now_s()
            rows = []
            for purpose, label in LABEL_PURPOSE.items():
                if purpose == "backup":
                    continue
                records = [r for r in doc["keys"] if r["purpose"] == label]
                if len(records) != 1 or records[0]["status"] != "active":
                    raise SecretsError(f"expected one initial active {label} key")
                entry = records[0]
                kid = entry["kid"]
                if not re.fullmatch(re.escape(label) + r"-[a-f0-9]{12}", kid):
                    raise SecretsError(f"invalid initial {label} key id")
                # Never follow the host path from the manifest.
                public = ed25519_public_raw(keys.private_key(purpose, kid))
                if b64url_encode(public) != entry["public_key"]:
                    raise SecretsError(f"{label} public key mismatch")
                start = int(parse_iso_utc(entry["not_before"]).timestamp())
                end = int(parse_iso_utc(entry["not_after"]).timestamp())
                if not start <= now < end:
                    raise SecretsError(f"{label} key outside validity period")
                rows.append(dict(kid=kid, purpose=purpose, public_key=public, status="active",
                                 not_before=start, not_after=end, created_at=now))
        except (OSError, ValueError, KeyError, TypeError, OverflowError, AttributeError) as exc:
            raise SecretsError("cannot read initial meshctl keys") from exc
        conn.execute(table.insert(), rows)
