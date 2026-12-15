"""Restore an encrypted snapshot into a second, disconnected Compose project.

Only smoke_compose.py uses this module. It creates its own synthetic instances.
The snapshot helper has no Docker socket. Only the copy receives reconciliation.
"""

from __future__ import annotations

from copy import deepcopy
import os
from pathlib import Path
import secrets
import subprocess
import sys


WORK = Path("/work")
RESTORED = WORK / "restored"


def _permissions() -> None:
    """Apply the service UID matrix only inside this disposable restore tree."""
    for name, uid in (("control-data", 10001), ("auth-secrets", 10001),
                      ("secrets/signing", 10001), ("headscale", 20002)):
        path = RESTORED / name
        path.mkdir(exist_ok=True)
        os.chown(path, uid, uid)
        path.chmod(0o700)
        for member in path.iterdir():
            assert member.is_file() and not member.is_symlink()
            os.chown(member, uid, uid)
            member.chmod(0o600 if name in ("control-data", "headscale") else 0o400)
    for name in ("master.key", "headscale.api_key", "ops.token", "control/egress.metrics_token",
                 "control/egress.service_token"):
        path = RESTORED / "secrets" / name
        os.chown(path, 10001, 10001)
        path.chmod(0o400)
    socket_dir = WORK / "restore-run" / "control"
    socket_dir.mkdir(parents=True, exist_ok=True)
    os.chown(socket_dir, 10001, 21001)
    socket_dir.chmod(0o750)


def _snapshot() -> None:
    from meshctl.backup import backup_create, backup_restore, verify_manifest_file

    keys = WORK / "backup"
    report = backup_create(
        state_root=WORK / "state", backup_dir=WORK / "snapshots", backup_key_dir=keys,
        freeze_ttl_s=120,
    )
    assert report["steps"]["freeze"] == report["steps"]["thaw"] == "ok"
    assert report["thaw"]["was_frozen"] and report["freeze"]["freeze_id"] == report["thaw"]["freeze_id"]
    assert report["steps"]["headscale_db"]["integrity"] == report["steps"]["control_db"]["integrity"] == "ok"
    assert report["manifest_doc"]["schema_version"] == report["freeze"]["schema_version"] == "0002_traffic"
    assert report["manifest_doc"]["high_water"] == report["freeze"]["high_water"]
    assert report["manifest_doc"]["inventory_rev"] == report["freeze"]["inventory_rev"]
    manifest = Path(report["manifest"])
    public = next(keys.glob("backup-signing-*.pub.json"))
    assert verify_manifest_file(manifest, public_key_file=public)["ok"]
    restored = backup_restore(
        manifest_path=manifest, key_file=keys / "backup-encryption.key",
        public_key_file=public, target_dir=RESTORED,
    )
    assert restored["ok"] and restored["db_restore_state_set"] and restored["quarantined"]
    assert restored["integrity"] == {"control-data/control.db": "ok", "headscale/state.sqlite": "ok"}
    _permissions()
    print("PASS live freeze, SQLite snapshots, thaw, detached signature and encrypted restore")


def _reconcile() -> None:
    from contextlib import closing
    import sqlite3

    from meshctl.quarantine import quarantine_reconcile

    if {p.name for p in Path("/sys/class/net").iterdir()} != {"lo"}:
        raise RuntimeError("reconciliation needs a dedicated, loopback-only namespace")

    def state():
        with closing(sqlite3.connect(RESTORED / "control-data/control.db")) as db:
            status = db.execute("SELECT quarantined FROM restore_state WHERE id=1").fetchone()[0]
            epoch = int(db.execute("SELECT value FROM settings WHERE key='master_key_epoch'").fetchone()[0])
            assert db.execute("PRAGMA integrity_check").fetchone() == ("ok",)
            assert not db.execute("PRAGMA foreign_key_check").fetchall()
            return status, epoch

    old = state()
    assert old[0] == 1
    # Exercise the interrupted path first. No request can reach the source namespace.
    blocked = quarantine_reconcile(target_dir=RESTORED, admin_password=secrets.token_urlsafe(32),
                                   headscale_url="http://127.0.0.1:1")
    if blocked["status"] != "incomplete" or state() != (1, old[1] + 1):
        print("Restore sequence", [(s["name"], s["status"]) for s in blocked.get("plan_doc", {}).get("steps", [])])
        raise RuntimeError("restore did not remain quarantined after the offline API check")
    print("PASS unavailable Headscale leaves restored data quarantined after key rotation")
    completed = quarantine_reconcile(target_dir=RESTORED)
    if completed["status"] != "reconciled":
        raise RuntimeError("reconciliation did not finish on the restored Headscale copy")
    assert len(completed["headscale"]["deleted"]) == 2
    assert state() == (0, old[1] + 1)
    assert quarantine_reconcile(target_dir=RESTORED)["status"] == "already_reconciled"
    assert state() == (0, old[1] + 1)
    print("PASS resumed recovery removed both copied nodes and advanced the key epoch exactly once")


STATUS = """
import httpx
from pathlib import Path
from app.config import load_config
from app.db.database import Database
from app.services.ops import restore_status
from app.services.keys import KeyService
from app.services.secrets import SecretStore
cfg = load_config('/etc/ownmesh/control.toml')
db = Database(cfg.db.path)
state = restore_status(db)
assert state['schema_version'] == '0002_traffic' and state['restored_at']
assert state['quarantined'] is blocked
with db.read() as conn:
    assert KeyService(SecretStore(cfg)).sign_inventory(conn, {'smoke': True})
    if not blocked:
        assert state['reconciled_at']
        for table in ('sessions', 'device_keys', 'subscription_tokens', 'egress_credentials',
                      'egress_join_tokens', 'egress_tls_pins', 'targets', 'traffic_latest'):
            assert not conn.exec_driver_sql('SELECT 1 FROM ' + table + ' LIMIT 1').first()
        assert not conn.exec_driver_sql("SELECT 1 FROM devices WHERE status='active'").first()
        assert not conn.exec_driver_sql("SELECT 1 FROM bootstrap_bundles WHERE bundle_ciphertext IS NOT NULL OR membership_key_enc IS NOT NULL").first()
        assert conn.exec_driver_sql("SELECT phase,metrics_spki_sha256,pin_set_json FROM egress_registration WHERE id=1").first() == ('pending',None,'[]')
db.dispose()
with httpx.Client(base_url='http://127.0.0.1:8003', trust_env=False, timeout=4) as client:
    assert client.get('/readyz').status_code == (503 if blocked else 200)
    response = client.post('/ops/v1/egress/join-tokens', json={},
        headers={'Authorization':'Bearer '+Path('/run/secrets/ops.token').read_text().strip()})
    if blocked:
        assert response.status_code == 503 and 'restore_quarantined' in response.text
    else:
        assert response.is_success
"""


def drill(dc, run, compose, env, doc, helper, python, work, project):
    """Operate only on the current smoke project and normally isolated copy."""
    import yaml

    repo = Path(__file__).resolve().parents[1]
    restored = work / "restored"
    assert project.startswith("om-smoke-") and not restored.exists()
    name = project + "-restore"
    file = work / "restore.yml"
    restore_env = dict(env, MESH_STATE_ROOT=str(restored))

    def copy_dc(*args, **kwargs):
        return run(*compose, "-p", name, "-f", str(file), *args, env=restore_env, **kwargs)

    def command(instance, task):
        cid = instance("ps", "-q", "headscale", stdout=subprocess.PIPE).stdout.decode().strip()
        assert len(cid) == 64 and all(c in "0123456789abcdef" for c in cid)
        options = list(helper)
        options[options.index("--network=none")] = "--network=container:" + cid
        run(*options, "-v", f"{repo}:/repo:ro", "-e", "PYTHONPATH=/repo/tools/meshctl",
            "-e", "PYTHONDONTWRITEBYTECODE=1", python, "/repo/tools/smoke_restore.py", task)

    command(dc, "snapshot")
    copy = deepcopy(doc)
    copy.pop("networks", None)
    copy["name"] = name
    copy["services"] = {k: copy["services"][k] for k in ("headscale", "control-plane")}
    copy["services"]["headscale"]["network_mode"] = "none"
    cp = copy["services"]["control-plane"]
    cp.pop("depends_on", None)
    assert "OWNMESH_RESTORE_QUARANTINE" not in cp.get("environment", {})
    cp["volumes"] = [s.replace(str(work / "run/control"), str(work / "restore-run/control")) for s in cp["volumes"]]
    volume_map = {"headscale-data": "headscale", "control-data": "control-data", "auth-secrets": "auth-secrets"}
    copy["volumes"] = {k: copy["volumes"][k] for k in volume_map}
    for vol, path in volume_map.items():
        copy["volumes"][vol]["driver_opts"]["device"] = str(restored / path)
    file.write_text(yaml.safe_dump(copy))
    try:
        copy_dc("up", "-d", "--pull", "never", "--wait", "--wait-timeout", "45", "headscale", "control-plane")
        copy_dc("exec", "-T", "control-plane", "python", "-c", "blocked=True\n" + STATUS)
        print("PASS restored database independently enforces quarantine on restart")
        copy_dc("stop", "control-plane")
        command(copy_dc, "reconcile")
        # Re-create immutable file bind mounts after rotation by atomic rename.
        copy_dc("up", "--force-recreate", "--no-deps", "-d", "--pull", "never", "--wait",
                "--wait-timeout", "40", "control-plane")
        copy_dc("exec", "-T", "control-plane", "python", "-c", "blocked=False\n" + STATUS)
        print("PASS restored control ready, current signer and ops token usable after reconciliation")
    finally:
        copy_dc("down", "-v", "--timeout", "4")


if __name__ == "__main__":
    if not __debug__ or not Path("/.dockerenv").exists() or not WORK.is_mount():
        raise RuntimeError("run only as a disposable helper from smoke_compose.py")
    {"snapshot": _snapshot, "reconcile": _reconcile}[sys.argv[1]]()
