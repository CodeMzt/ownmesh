"""Backup/restore contract tests against the control plane's actual Alembic schema."""

from __future__ import annotations

from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
import subprocess

import httpx
import pytest

from conftest import FakeHeadscaleServer, NEW_PASSWORD
from meshctl.backup import backup_create, backup_restore
from meshctl.quarantine import quarantine_reconcile

CONTROL = Path(__file__).resolve().parents[3] / "services/control-plane"


def control_python(code, db, *args):
    interpreter = os.getenv("OWNMESH_CONTROL_PYTHON")
    if not interpreter:
        local = CONTROL / ".venv" / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
        if not local.is_file():
            pytest.skip("set OWNMESH_CONTROL_PYTHON to the control-plane interpreter")
        interpreter = str(local)
    return subprocess.run(
        [interpreter, "-s", "-c", code, str(db), *args],
        cwd=CONTROL, check=True, stdout=subprocess.PIPE, text=True, timeout=35,
    ).stdout


CREATE = """
import json,sys
from app.db.migrate import upgrade
from app.db.database import Database
from app.services.ops import high_water
upgrade(sys.argv[1])
db = Database(sys.argv[1])
with db.write() as c:
    c.exec_driver_sql("INSERT INTO devices(id,name,kind,status,created_at,updated_at) VALUES('dev_0123456789ab','fixture','client','active',1,1)")
    c.exec_driver_sql('''INSERT INTO bootstrap_bundles(
        bootstrap_id,device_id,purpose,status,issued_at,expires_at,payload_hash,membership_key_enc,
        bundle_ciphertext,bundle_nonce,bundle_key_epoch,bundle_sha256,bundle_bytes)
        VALUES(?, 'dev_0123456789ab','enroll','issued',1,900,zeroblob(32),zeroblob(8),
        zeroblob(36),zeroblob(12),1,zeroblob(32),20)''',('a'*32,))
    c.exec_driver_sql("INSERT INTO outbox_jobs(id,kind,device_id,payload_json,state,created_at,updated_at) VALUES('old','headscale_delete_node','dev_0123456789ab','{}','pending',1,1)")
    c.exec_driver_sql("INSERT INTO signing_keys(kid,purpose,public_key,status,not_before,not_after,created_at) VALUES('earlier','host_policy',zeroblob(32),'retiring',1,900,1)")
    c.exec_driver_sql("UPDATE maintenance SET freeze_id='old',created_at=1,expires_at=11")
    c.exec_driver_sql("UPDATE egress_registration SET phase='active',node_id='1',metrics_url='https://100.64.0.2:9100/traffic',metrics_spki_sha256='old',spki_sha256='stale',pin_set_json='[1]'")
    c.exec_driver_sql("INSERT INTO egress_tls_pins(spki_sha256,status,staged_at,updated_at) VALUES('fixture','active',1,1)")
    print(json.dumps(high_water(c)))
db.dispose()
"""

READ = """
import sys
from app.db.database import Database
from app.services.ops import restore_status
from app.db.migrate import head_revision
db = Database(sys.argv[1])
s = restore_status(db)
assert s["schema_version"] == head_revision()
assert s["quarantined"] == (sys.argv[2] == "blocked")
assert s["restored_at"] and bool(s["reconciled_at"]) == (sys.argv[2] == "ready")
db.dispose()
"""


def test_live_schema_enters_quarantine_and_rotates_before_reopening(state_env, tmp_path):
    meta = json.loads(control_python(CREATE, state_env.control_db))
    seen = []

    def ops(request):
        action = request.url.path.split("/")[-1]
        seen.append(action)
        response = {"freeze_id": json.loads(request.content)["freeze_id"]}
        if action == "freeze":
            response.update(schema_version=meta["schema_version"], inventory_rev=meta["inventory_rev"],
                            high_water={key: meta[key] for key in ("subjects", "targets")},
                            expires_at="2099-01-01T00:00:00Z")
        else:
            response.update(thawed=True, was_frozen=True)
        return httpx.Response(200, json=response)

    keys = state_env.backup_key_dir
    report = backup_create(backup_dir=tmp_path / "snapshots", backup_key_dir=keys,
                           state_root=state_env.state, transports=httpx.MockTransport(ops), skip_headscale=True)
    assert seen == ["freeze", "thaw"]
    assert report["manifest_doc"]["schema_version"] == meta["schema_version"]
    restored = tmp_path / "restored"
    result = backup_restore(manifest_path=Path(report["manifest"]), key_file=keys / "backup-encryption.key",
                            public_key_file=next(keys.glob("backup-signing-*.pub.json")), target_dir=restored)
    assert result["db_restore_state_set"]
    db = restored / "control-data/control.db"
    control_python(READ, db, "blocked")
    key = (restored / "secrets/headscale.api_key").read_text(encoding="ascii").strip()
    with FakeHeadscaleServer(expected_key=key) as hs:
        response = quarantine_reconcile(target_dir=restored, admin_password=NEW_PASSWORD, headscale_url=hs.url)
        assert response["status"] == "reconciled"
    control_python(READ, db, "ready")
    with closing(sqlite3.connect(db)) as c:
        assert c.execute("PRAGMA integrity_check").fetchone() == ("ok",)
        assert not c.execute("PRAGMA foreign_key_check").fetchall()
        assert c.execute("SELECT phase,metrics_spki_sha256,spki_sha256,pin_set_json,addresses_json FROM egress_registration").fetchone() == (
            "pending", None, None, "[]", "[]",
        )
        assert not c.execute("SELECT 1 FROM egress_tls_pins").fetchall()
        assert c.execute("SELECT state FROM outbox_jobs").fetchone() == ("cancelled",)
        assert c.execute("SELECT freeze_id,expires_at FROM maintenance").fetchone() == (None, None)
        assert c.execute("SELECT status,typeof(updated_at) FROM devices").fetchone() == ("pending", "integer")
        assert c.execute("SELECT status,bundle_ciphertext,bundle_nonce,membership_key_enc FROM bootstrap_bundles").fetchone() == (
            "superseded", None, None, None,
        )
        assert c.execute("SELECT status FROM signing_keys WHERE kid='earlier'").fetchone() == ("retired",)
        assert c.execute("SELECT COUNT(*) FROM signing_keys WHERE status='active' AND typeof(not_before)='integer' AND typeof(not_after)='integer'").fetchone() == (4,)
    with closing(sqlite3.connect(state_env.control_db)) as c:
        assert c.execute("SELECT status FROM devices").fetchone() == ("active",)
        assert not c.execute("SELECT 1 FROM restore_state").fetchall()
