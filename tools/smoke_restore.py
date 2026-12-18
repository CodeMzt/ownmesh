"""Restore an encrypted snapshot into a second, disconnected Compose project.

Only smoke_compose.py uses this module. It creates its own synthetic instances.
The snapshot helper has no Docker socket. Only the copy receives reconciliation.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import sqlite3
import stat
import subprocess
import sys
import time
from copy import deepcopy
from pathlib import Path

WORK = Path("/work")
RESTORED = WORK / "restored"

QUIESCE_DIR_ENV = "OWNMESH_SMOKE_QUIESCE_DIR"
QUIESCE_NONCE_FILE = "handshake.nonce"
QUIESCE_DIR_PREFIX = ".quiesce-hooks-"
QUIESCE_NONCE_RE = re.compile(r"^[0-9a-f]{32}$")
QUIESCE_ACTION_FILES = {
    "stop": ("stop.request", "stop.ack"),
    "start": ("start.request", "start.ack"),
}
QUIESCE_MAX_BYTES = 512
QUIESCE_HOOK_TIMEOUT_S = 45.0
QUIESCE_REQUEST_TIMEOUT_S = 45.0
QUIESCE_STOP_TIMEOUT_S = 10
QUIESCE_START_TIMEOUT_S = 35
QUIESCE_POLL_S = 0.05
SPLIT_FREEZE_TTL_S = 180
SPLIT_QUIESCE_CMD = "python /repo/tools/smoke_restore.py hook-stop"
SPLIT_START_CMD = "python /repo/tools/smoke_restore.py hook-start"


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
    assert report["manifest_doc"]["schema_version"] == report["freeze"]["schema_version"] == "0004_authority_overlap"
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
    import sqlite3
    from contextlib import closing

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
assert state['schema_version'] == '0004_authority_overlap' and state['restored_at']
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


def _is_link(path: Path) -> bool:
    try:
        if path.is_symlink():
            return True
        is_junction = getattr(path, "is_junction", None)
        return bool(is_junction and is_junction())
    except OSError:
        return False


def _decode_stdout(result) -> str:
    data = getattr(result, "stdout", b"") or b""
    if isinstance(data, str):
        return data.strip()
    return data.decode("utf-8", "replace").strip()


def _read_bounded_json(path: Path):
    path = Path(path)
    if _is_link(path):
        raise RuntimeError("quiesce message must not be a link")
    try:
        info = path.lstat()
    except OSError as exc:
        raise RuntimeError("quiesce message is missing") from exc
    if not stat.S_ISREG(info.st_mode) or info.st_size > QUIESCE_MAX_BYTES:
        raise RuntimeError("quiesce message is not a bounded regular file")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        raise RuntimeError("quiesce message cannot be opened safely") from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > QUIESCE_MAX_BYTES:
            raise RuntimeError("quiesce message is not a bounded regular file")
        raw = os.read(fd, QUIESCE_MAX_BYTES + 1)
    finally:
        os.close(fd)
    if len(raw) > QUIESCE_MAX_BYTES:
        raise RuntimeError("quiesce message is too large")
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise RuntimeError("quiesce message is malformed") from exc


def _write_exclusive_json(path: Path, payload):
    path = Path(path)
    data = (json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
    if len(data) > QUIESCE_MAX_BYTES:
        raise RuntimeError("quiesce message is too large")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(path), flags, 0o644)
    except OSError as exc:
        raise RuntimeError("cannot create quiesce message") from exc
    try:
        if hasattr(os, "fchmod"):
            try:
                os.fchmod(fd, 0o644)
            except OSError:
                pass
        handle = os.fdopen(fd, "wb")
        fd = None
        with handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
    except Exception:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            path.unlink()
        except OSError:
            pass
        raise
    try:
        os.chmod(path, 0o644)
    except OSError:
        pass


def _handshake_dir_from_env(work: Path) -> Path:
    raw = os.environ.get(QUIESCE_DIR_ENV)
    if not raw:
        raise RuntimeError("quiesce handshake directory is not configured")
    path = Path(raw)
    if not path.is_absolute() or path.parent != Path(work) or not path.name.startswith(QUIESCE_DIR_PREFIX):
        raise RuntimeError("quiesce handshake directory is not isolated under work")
    if not os.path.lexists(path) or _is_link(path) or not path.is_dir():
        raise RuntimeError("quiesce handshake directory is missing or unsafe")
    return path


def _hook_request(action: str, *, timeout: float = QUIESCE_HOOK_TIMEOUT_S,
                  work: Path | None = None) -> None:
    if action not in QUIESCE_ACTION_FILES:
        raise ValueError("unsupported quiesce action")
    work = WORK if work is None else Path(work)
    directory = _handshake_dir_from_env(work)
    nonce_doc = _read_bounded_json(directory / QUIESCE_NONCE_FILE)
    if not isinstance(nonce_doc, dict) or set(nonce_doc) != {"nonce"}:
        raise RuntimeError("quiesce handshake nonce file is malformed")
    nonce = nonce_doc.get("nonce")
    if not isinstance(nonce, str) or not QUIESCE_NONCE_RE.fullmatch(nonce):
        raise RuntimeError("quiesce handshake nonce is invalid")
    request_name, ack_name = QUIESCE_ACTION_FILES[action]
    request_path = directory / request_name
    ack_path = directory / ack_name
    # The controller treats existence as readiness. Publish the synced file in
    # one step without replacing an outstanding request (unlike os.replace).
    staged = directory / f".{request_name}.tmp-{secrets.token_hex(6)}"
    _write_exclusive_json(staged, {"action": action, "nonce": nonce})
    try:
        os.link(staged, request_path)
    except OSError as exc:
        raise RuntimeError("cannot create quiesce message") from exc
    finally:
        staged.unlink(missing_ok=True)
    deadline = time.monotonic() + float(timeout)
    while True:
        if os.path.lexists(ack_path):
            doc = _read_bounded_json(ack_path)
            if not isinstance(doc, dict) or set(doc) != {"action", "nonce", "status"}:
                raise RuntimeError("quiesce acknowledgement is malformed")
            if doc.get("action") != action or doc.get("nonce") != nonce:
                raise RuntimeError("quiesce acknowledgement identity mismatch")
            status = doc.get("status")
            if status not in ("ok", "error"):
                raise RuntimeError("quiesce acknowledgement status is invalid")
            for path in (request_path, ack_path):
                try:
                    path.unlink()
                except OSError:
                    pass
            if status == "ok":
                return
            raise RuntimeError(f"quiesce {action} rejected")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError(f"quiesce {action} handshake timed out")
        time.sleep(min(QUIESCE_POLL_S, remaining))


def _validate_split_control(report: dict, *, expected_backup_id: str) -> None:
    if not isinstance(report, dict):
        raise TypeError("control backup report is malformed")
    manifest = report.get("manifest_doc")
    if not isinstance(manifest, dict):
        raise TypeError("control backup manifest is missing")
    if report.get("backup_id") != expected_backup_id or manifest.get("backup_id") != expected_backup_id:
        raise RuntimeError("control backup_id mismatch")
    if report.get("node") != "control" or manifest.get("node") != "control" or manifest.get("kind") != "node":
        raise RuntimeError("control backup node mismatch")
    warnings = report.get("warnings") or []
    if not isinstance(warnings, list) or any("DEVELOPMENT ONLY" in str(item) for item in warnings):
        raise RuntimeError("unquiesced development backup is not accepted")
    steps = report.get("steps") or {}
    if not isinstance(steps, dict) or steps.get("freeze") != "ok" or steps.get("thaw") != "ok":
        raise RuntimeError("real maintenance freeze/thaw did not complete")
    freeze = report.get("freeze")
    thaw = report.get("thaw")
    if not isinstance(freeze, dict) or not isinstance(thaw, dict):
        raise TypeError("freeze/thaw evidence is missing")
    if thaw.get("was_frozen") is not True or freeze.get("freeze_id") != thaw.get("freeze_id"):
        raise RuntimeError("freeze/thaw identity mismatch")
    for step_name in ("control_db", "headscale_db"):
        step = steps.get(step_name)
        if not isinstance(step, dict) or step.get("integrity") != "ok":
            raise RuntimeError(f"{step_name} integrity was not confirmed")
    headscale_step = steps["headscale_db"]
    if headscale_step.get("quiesced") is not True or headscale_step.get("development_only_unquiesced") is not False:
        raise RuntimeError("Headscale was not quiesced for the control snapshot")
    snapshot = manifest.get("headscale_snapshot")
    if not isinstance(snapshot, dict):
        raise TypeError("control manifest lacks Headscale snapshot metadata")
    for key in ("quiesced", "quiesce_hooks_used", "start_hook_ran"):
        if snapshot.get(key) is not True:
            raise RuntimeError(f"control manifest {key} is not true")
    if snapshot.get("development_only_unquiesced") is not False:
        raise RuntimeError("control manifest marks an unquiesced backup")
    if manifest.get("schema_version") != freeze.get("schema_version"):
        raise RuntimeError("control manifest schema_version does not match freeze")
    if manifest.get("high_water") != freeze.get("high_water"):
        raise RuntimeError("control manifest high_water does not match freeze")
    if manifest.get("inventory_rev") != freeze.get("inventory_rev"):
        raise RuntimeError("control manifest inventory_rev does not match freeze")


def _validate_split_egress(report: dict, *, expected_backup_id: str) -> None:
    if not isinstance(report, dict):
        raise TypeError("egress backup report is malformed")
    manifest = report.get("manifest_doc")
    if not isinstance(manifest, dict):
        raise TypeError("egress backup manifest is missing")
    if report.get("backup_id") != expected_backup_id or manifest.get("backup_id") != expected_backup_id:
        raise RuntimeError("egress backup_id mismatch")
    if report.get("node") != "egress" or manifest.get("node") != "egress" or manifest.get("kind") != "node":
        raise RuntimeError("egress backup node mismatch")
    steps = report.get("steps") or {}
    if not isinstance(steps, dict) or steps.get("freeze") != "skipped" or report.get("freeze") is not None:
        raise RuntimeError("egress backup must not claim a maintenance freeze")
    snapshot = manifest.get("headscale_snapshot") or {}
    if not isinstance(snapshot, dict) or snapshot.get("format") != "none" or snapshot.get("quiesced") is True:
        raise RuntimeError("egress manifest must not claim a Headscale snapshot")
    logical = manifest.get("logical_inputs")
    if not isinstance(logical, list) or not logical:
        raise RuntimeError("egress manifest lacks logical inputs")
    names = [str(item.get("name", "")) for item in logical if isinstance(item, dict)]
    if any(name.startswith("control-data/") or name == "headscale/state.sqlite" for name in names):
        raise RuntimeError("egress manifest contains control/Headscale artifacts")
    if not any(name.startswith(("egress-tls/", "egress-state/", "secrets/egress/", "config/")) for name in names):
        raise RuntimeError("egress manifest lacks egress node data")
    warnings = report.get("warnings") or []
    if not isinstance(warnings, list) or any("DEVELOPMENT ONLY" in str(item) for item in warnings):
        raise RuntimeError("egress backup report contains a development-only warning")


def _read_restore_marker(path: Path) -> dict:
    path = Path(path)
    if _is_link(path) or not path.is_file():
        raise RuntimeError(f"restore marker is missing or unsafe: {path.name}")
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise RuntimeError(f"restore marker is malformed: {path.name}") from exc
    if not isinstance(doc, dict):
        raise TypeError(f"restore marker is not an object: {path.name}")
    return doc


def _validate_composite_restore(restored: dict, *, restored_root: Path, expected_backup_id: str) -> dict:
    restored_root = Path(restored_root)
    if not isinstance(restored, dict) or restored.get("ok") is not True or restored.get("composite") is not True:
        raise RuntimeError("composite restore did not report success")
    if restored.get("quarantined") is not True:
        raise RuntimeError("composite restore did not remain quarantined")
    if str(restored.get("target_dir")) != restored_root.as_posix():
        raise RuntimeError("composite restore target path mismatch")
    node_results = restored.get("nodes")
    if not isinstance(node_results, dict):
        raise TypeError("composite restore node results are missing")
    if set(node_results) != {"control", "egress"}:
        raise RuntimeError("composite restore must contain control and egress nodes")
    state = inspect_split_restore(restored_root)
    if state["quarantined"] != 1 or state["backup_id"] != expected_backup_id:
        raise RuntimeError("composite restore state is not quarantined with the expected backup")
    if state["root"].get("quarantined") is not True:
        raise RuntimeError("composite root marker is not quarantined")
    markers = state["markers"]
    for node in ("control", "egress"):
        node_root = restored_root / "nodes" / node
        marker_path = node_root / ".ownmesh-restore.json"
        result = node_results.get(node)
        if not isinstance(result, dict):
            raise TypeError(f"composite node {node} result is malformed")
        if str(result.get("target_dir")) != node_root.as_posix():
            raise RuntimeError(f"composite node {node} target path mismatch")
        if str(result.get("marker")) != marker_path.as_posix():
            raise RuntimeError(f"composite node {node} marker path mismatch")
        marker = state["markers"][node]
        if marker.get("quarantined") is not True:
            raise RuntimeError(f"composite node {node} marker is not quarantined")
        restore_id = result.get("restore_id")
        if marker.get("restore_id") != restore_id or not isinstance(restore_id, str) or not re.fullmatch(r"[0-9a-f]{32}", restore_id):
            raise RuntimeError(f"composite node {node} restore_id mismatch")
        markers[node] = marker
    if state["restore_id"] != markers["control"].get("restore_id"):
        raise RuntimeError("restored database restore_id does not match control marker")
    return {"markers": markers}


def run_split_snapshot(*, work: Path, restored: Path, backup_create_fn, backup_combine_fn,
                       backup_restore_fn, verify_manifest_fn, shared_id: str | None = None) -> dict:
    work = Path(work)
    restored = Path(restored)
    if not work.is_dir() or _is_link(work):
        raise RuntimeError("smoke work directory is missing or unsafe")
    if os.path.lexists(restored):
        raise RuntimeError("split restore target already exists")
    keys = work / "backup"
    snapshots = work / "snapshots"
    state = work / "state"
    shared_id = secrets.token_hex(16) if shared_id is None else shared_id
    if not QUIESCE_NONCE_RE.fullmatch(shared_id):
        raise ValueError("shared backup_id must be 32 lowercase hex")
    control = backup_create_fn(
        state_root=state,
        backup_dir=snapshots,
        backup_key_dir=keys,
        node="control",
        backup_id=shared_id,
        freeze_ttl_s=SPLIT_FREEZE_TTL_S,
        headscale_quiesce_cmd=SPLIT_QUIESCE_CMD,
        headscale_start_cmd=SPLIT_START_CMD,
    )
    _validate_split_control(control, expected_backup_id=shared_id)
    egress = backup_create_fn(
        state_root=state,
        backup_dir=snapshots,
        backup_key_dir=keys,
        node="egress",
        backup_id=shared_id,
    )
    _validate_split_egress(egress, expected_backup_id=shared_id)
    public = next(keys.glob("backup-signing-*.pub.json"), None)
    if public is None or _is_link(public) or not public.is_file():
        raise RuntimeError("backup signing public key is missing")
    control_manifest = Path(control["manifest"])
    egress_manifest = Path(egress["manifest"])
    for manifest_path in (control_manifest, egress_manifest):
        result = verify_manifest_fn(manifest_path, public_key_file=public)
        if not isinstance(result, dict) or result.get("ok") is not True:
            raise RuntimeError(f"manifest verification failed: {manifest_path.name}")
    combined = backup_combine_fn(
        manifests=[control_manifest, egress_manifest],
        out_dir=snapshots,
        backup_key_dir=keys,
        public_key_file=public,
    )
    if not isinstance(combined, dict) or combined.get("backup_id") != shared_id:
        raise RuntimeError("composite manifest backup_id mismatch")
    if set(combined.get("nodes") or {}) != {"control", "egress"}:
        raise RuntimeError("composite manifest nodes mismatch")
    composite_manifest = Path(combined["manifest"])
    result = verify_manifest_fn(composite_manifest, public_key_file=public)
    if not isinstance(result, dict) or result.get("ok") is not True:
        raise RuntimeError("composite manifest verification failed")
    restored_result = backup_restore_fn(
        manifest_path=composite_manifest,
        key_file=keys / "backup-encryption.key",
        public_key_file=public,
        target_dir=restored,
    )
    validation = _validate_composite_restore(
        restored_result,
        restored_root=restored,
        expected_backup_id=shared_id,
    )
    _split_permission_plan(restored)
    return {
        "shared_id": shared_id,
        "control": control,
        "egress": egress,
        "combined": combined,
        "restored": restored_result,
        "validation": validation,
    }


def _split_permission_plan(restored_root: Path) -> list[tuple[Path, int, int, int]]:
    control = Path(restored_root) / "nodes" / "control"
    plan: list[tuple[Path, int, int, int]] = []
    for name, uid, file_mode in (
        ("control-data", 10001, 0o600),
        ("auth-secrets", 10001, 0o400),
        ("secrets/signing", 10001, 0o400),
        ("headscale", 20002, 0o600),
    ):
        path = control / name
        if _is_link(path) or not path.is_dir():
            raise RuntimeError(f"restored control tree is missing {name}")
        plan.append((path, uid, uid, 0o700))
        for member in sorted(path.iterdir()):
            if _is_link(member) or not member.is_file():
                raise RuntimeError("restored control tree contains an unsafe member")
            plan.append((member, uid, uid, file_mode))
    for name in ("master.key", "headscale.api_key", "ops.token", "control/egress.metrics_token",
                 "control/egress.service_token"):
        path = control / "secrets" / name
        if _is_link(path) or not path.is_file():
            raise RuntimeError(f"restored control secret is missing: {name}")
        plan.append((path, 10001, 10001, 0o400))
    return plan


def _permissions_split(restored_root: Path) -> None:
    """Apply the service UID matrix only inside nodes/control of a disposable restore tree."""
    root = Path(restored_root)
    for path, uid, gid, mode in _split_permission_plan(root):
        os.chown(path, uid, gid)
        os.chmod(path, mode)
    socket_dir = WORK / "restore-run" / "control"
    socket_dir.mkdir(parents=True, exist_ok=True)
    os.chown(socket_dir, 10001, 21001)
    socket_dir.chmod(0o750)


def _snapshot_split() -> None:
    from meshctl.backup import (
        backup_combine,
        backup_create,
        backup_restore,
        verify_manifest_file,
    )

    run_split_snapshot(
        work=WORK,
        restored=RESTORED,
        backup_create_fn=backup_create,
        backup_combine_fn=backup_combine,
        backup_restore_fn=backup_restore,
        verify_manifest_fn=verify_manifest_file,
    )
    _permissions_split(RESTORED)
    print("PASS real freeze/quiesce control+egress split snapshot, composite verify and quarantined restore")


def _egress_has_payload(egress_root: Path) -> bool:
    marker = Path(egress_root) / ".ownmesh-restore.json"
    for current, dirs, files in os.walk(egress_root, followlinks=False):
        for name in dirs:
            if _is_link(Path(current) / name):
                raise RuntimeError("restored egress tree contains a link")
        for name in files:
            member = Path(current) / name
            if _is_link(member):
                raise RuntimeError("restored egress tree contains a link")
            if member != marker and member.is_file():
                return True
    return False


def inspect_split_restore(restored_root: Path | None = None) -> dict:
    root = RESTORED if restored_root is None else Path(restored_root)
    root_marker_path = root / ".ownmesh-restore.json"
    root_marker = _read_restore_marker(root_marker_path)
    if root_marker.get("kind") != "restore-quarantine-composite":
        raise RuntimeError("restored root marker is not a composite marker")
    if not isinstance(root_marker.get("backup_id"), str) or not QUIESCE_NONCE_RE.fullmatch(root_marker["backup_id"]):
        raise RuntimeError("restored root backup_id is invalid")
    root_restore_id = root_marker.get("restore_id")
    if not isinstance(root_restore_id, str) or not re.fullmatch(r"[0-9a-f]{32}", root_restore_id):
        raise RuntimeError("restored root restore_id is invalid")
    if not isinstance(root_marker.get("quarantined"), bool):
        raise TypeError("restored root marker lacks quarantine state")
    root_nodes = root_marker.get("nodes")
    if not isinstance(root_nodes, dict) or set(root_nodes) != {"control", "egress"}:
        raise RuntimeError("restored root marker lacks node bindings")
    markers = {}
    for node in ("control", "egress"):
        node_root = root / "nodes" / node
        marker_path = node_root / ".ownmesh-restore.json"
        marker = _read_restore_marker(marker_path)
        binding = root_nodes.get(node)
        if not isinstance(binding, dict):
            raise TypeError(f"restored root marker {node} binding is malformed")
        if marker.get("kind") != "restore-quarantine" or marker.get("node") != node:
            raise RuntimeError(f"restored {node} marker identity mismatch")
        if marker.get("backup_id") != root_marker["backup_id"] or not isinstance(marker.get("restore_id"), str):
            raise RuntimeError(f"restored {node} marker binding mismatch")
        if binding.get("target") != node_root.as_posix() or binding.get("restore_id") != marker["restore_id"]:
            raise RuntimeError(f"restored root binding for {node} mismatch")
        if not isinstance(marker.get("quarantined"), bool):
            raise TypeError(f"restored {node} marker lacks quarantine state")
        markers[node] = marker
    if not _egress_has_payload(root / "nodes" / "egress"):
        raise RuntimeError("restored egress node has no payload")
    db_path = root / "nodes" / "control" / "control-data" / "control.db"
    if _is_link(db_path) or not db_path.is_file():
        raise RuntimeError("restored control database is missing")
    conn = sqlite3.connect(db_path.as_uri() + "?mode=ro", uri=True)
    try:
        if conn.execute("PRAGMA integrity_check").fetchone() != ("ok",):
            raise RuntimeError("restored control database failed integrity_check")
        if conn.execute("PRAGMA foreign_key_check").fetchall():
            raise RuntimeError("restored control database failed foreign_key_check")
        row = conn.execute(
            "SELECT restore_id,backup_id,quarantined,schema_version,inventory_rev,restored_at,reconciled_at "
            "FROM restore_state WHERE id=1"
        ).fetchone()
        epoch_row = conn.execute("SELECT value FROM settings WHERE key='master_key_epoch'").fetchone()
    finally:
        conn.close()
    if row is None:
        raise RuntimeError("restored control database lacks restore_state")
    restore_id, backup_id, quarantined, schema_version, inventory_rev, restored_at, reconciled_at = row
    if quarantined not in (0, 1):
        raise RuntimeError("restored database quarantine flag is invalid")
    if backup_id != root_marker["backup_id"] or restore_id != markers["control"].get("restore_id"):
        raise RuntimeError("restored database identity mismatch")
    if schema_version in (None, "") or inventory_rev is None or not restored_at:
        raise RuntimeError("restored database state row is incomplete")
    if quarantined == 1 and reconciled_at is not None:
        raise RuntimeError("quarantined database already has reconciled_at")
    if epoch_row is None:
        raise RuntimeError("restored database lacks master_key_epoch")
    try:
        epoch = int(epoch_row[0])
    except (TypeError, ValueError) as exc:
        raise RuntimeError("restored database master_key_epoch is invalid") from exc
    return {
        "root": root_marker,
        "markers": markers,
        "db": {
            "restore_id": restore_id,
            "backup_id": backup_id,
            "quarantined": quarantined,
            "schema_version": schema_version,
            "inventory_rev": inventory_rev,
            "restored_at": restored_at,
            "reconciled_at": reconciled_at,
        },
        "epoch": epoch,
        "quarantined": quarantined,
        "restore_id": restore_id,
        "backup_id": backup_id,
    }


def run_split_reconcile(restored_root: Path, *, reconcile, check_namespace=None) -> dict:
    root = Path(restored_root)
    if check_namespace is not None:
        check_namespace()
    before = inspect_split_restore(root)
    if before["quarantined"] != 1:
        raise RuntimeError("restored database is not quarantined before split reconciliation")
    if before["root"].get("quarantined") is not True or any(
        before["markers"][node].get("quarantined") is not True for node in ("control", "egress")
    ):
        raise RuntimeError("both node markers and root marker must be quarantined before reconciliation")
    old_epoch = before["epoch"]
    old_restore_id = before["restore_id"]
    blocked = reconcile(
        target_dir=root,
        admin_password=secrets.token_urlsafe(32),
        headscale_url="http://127.0.0.1:1",
    )
    if not isinstance(blocked, dict) or blocked.get("status") != "incomplete":
        raise RuntimeError("fault injection did not leave reconciliation incomplete")
    if blocked.get("quarantined") is not True:
        raise RuntimeError("incomplete reconciliation did not report quarantine")
    after_fault = inspect_split_restore(root)
    if after_fault["quarantined"] != 1:
        raise RuntimeError("restored database was released after fault injection")
    if after_fault["epoch"] != old_epoch + 1:
        raise RuntimeError("fault re-entry did not advance key epoch exactly once")
    if after_fault["root"].get("quarantined") is not True or any(
        after_fault["markers"][node].get("quarantined") is not True for node in ("control", "egress")
    ):
        raise RuntimeError("fault re-entry left a marker released")
    if after_fault["restore_id"] != old_restore_id or after_fault["backup_id"] != before["backup_id"]:
        raise RuntimeError("fault re-entry changed restore identity")
    completed = reconcile(target_dir=root)
    if not isinstance(completed, dict) or completed.get("status") != "reconciled":
        raise RuntimeError("split reconciliation did not finish")
    deleted = ((completed.get("headscale") or {}).get("deleted") or [])
    if len(deleted) != 2:
        raise RuntimeError("split reconciliation did not remove both copied Headscale nodes")
    after_release = inspect_split_restore(root)
    if after_release["quarantined"] != 0:
        raise RuntimeError("restored database remained quarantined after reconciliation")
    if after_release["epoch"] != old_epoch + 1:
        raise RuntimeError("reconciliation advanced key epoch more than once")
    if after_release["root"].get("quarantined") is not False or any(
        after_release["markers"][node].get("quarantined") is not False for node in ("control", "egress")
    ):
        raise RuntimeError("reconciliation did not release root and both node markers")
    if not after_release["root"].get("reconciled_at") or any(
        not after_release["markers"][node].get("reconciled_at") for node in ("control", "egress")
    ):
        raise RuntimeError("released markers lack reconciled_at")
    again = reconcile(target_dir=root)
    if not isinstance(again, dict) or again.get("status") != "already_reconciled":
        raise RuntimeError("second reconciliation was not idempotent")
    after_again = inspect_split_restore(root)
    if after_again["epoch"] != old_epoch + 1 or after_again["quarantined"] != 0:
        raise RuntimeError("idempotent reconciliation changed restored state")
    if after_again["root"].get("quarantined") is not False or any(
        after_again["markers"][node].get("quarantined") is not False for node in ("control", "egress")
    ):
        raise RuntimeError("idempotent reconciliation changed release markers")
    return {
        "before": before,
        "blocked": blocked,
        "after_fault": after_fault,
        "completed": completed,
        "after_release": after_release,
        "after_again": after_again,
    }


def _reconcile_split() -> None:
    from meshctl.quarantine import quarantine_reconcile

    def check_namespace() -> None:
        if {p.name for p in Path("/sys/class/net").iterdir()} != {"lo"}:
            raise RuntimeError("split reconciliation needs a dedicated, loopback-only namespace")

    run_split_reconcile(RESTORED, reconcile=quarantine_reconcile, check_namespace=check_namespace)
    print("PASS split restore kept database and both node markers quarantined on fault re-entry, then released both once")


def _validate_quiesce_request(path: Path, *, action: str, nonce: str) -> None:
    doc = _read_bounded_json(path)
    if not isinstance(doc, dict) or set(doc) != {"action", "nonce"}:
        raise RuntimeError("quiesce request is malformed")
    if doc.get("action") != action or doc.get("nonce") != nonce:
        raise RuntimeError("quiesce request identity mismatch")


def _write_host_ack(directory: Path, *, action: str, nonce: str, status: str) -> None:
    if action not in QUIESCE_ACTION_FILES or status not in ("ok", "error"):
        raise RuntimeError("invalid quiesce acknowledgement")
    if _is_link(directory) or not directory.is_dir():
        raise RuntimeError("quiesce handshake directory is unsafe")
    ack_name = QUIESCE_ACTION_FILES[action][1]
    target = directory / ack_name
    temp = directory / f".{ack_name}.tmp-{secrets.token_hex(6)}"
    payload = {"action": action, "nonce": nonce, "status": status}
    _write_exclusive_json(temp, payload)
    os.replace(temp, target)


def _validate_stopped_state(state: dict) -> None:
    if not isinstance(state, dict):
        raise TypeError("Headscale state is malformed")
    if state.get("Running") is not False or state.get("Status") != "exited":
        raise RuntimeError("Headscale did not stop cleanly")
    if state.get("OOMKilled") is True or state.get("Restarting") is True or state.get("Paused") is True:
        raise RuntimeError("Headscale stopped in an unsafe state")
    code = state.get("ExitCode", 0)
    if not isinstance(code, int) or isinstance(code, bool) or code == 137:
        raise RuntimeError("Headscale was killed instead of stopping cleanly")
    if state.get("Error") not in (None, ""):
        raise RuntimeError("Headscale stop recorded an error")


def _validate_running_state(state: dict) -> None:
    if not isinstance(state, dict):
        raise TypeError("Headscale state is malformed")
    if state.get("Running") is not True or state.get("Status") not in (None, "running"):
        raise RuntimeError("Headscale did not restart")
    if state.get("Restarting") is True or state.get("Paused") is True:
        raise RuntimeError("Headscale restart state is unsafe")
    health = state.get("Health")
    if health is not None and (not isinstance(health, dict) or health.get("Status") != "healthy"):
        raise RuntimeError("Headscale did not become healthy")


class QuiesceError(RuntimeError):
    pass


class QuiesceController:
    """Fixed host state machine for one disposable Compose project's Headscale service."""

    def __init__(self, dc, *, work: Path, inspect_state, nonce: str | None = None, on_frozen=None,
                 on_resumed=None, clock=time.monotonic, sleep=time.sleep, poll_interval=QUIESCE_POLL_S,
                 request_timeout=QUIESCE_REQUEST_TIMEOUT_S, stop_timeout=QUIESCE_STOP_TIMEOUT_S,
                 start_timeout=QUIESCE_START_TIMEOUT_S):
        self.dc = dc
        self.work = Path(work)
        self.nonce = secrets.token_hex(16) if nonce is None else nonce
        if not QUIESCE_NONCE_RE.fullmatch(self.nonce):
            raise ValueError("quiesce nonce must be 32 lowercase hex")
        self.inspect_state = inspect_state
        self.on_frozen = on_frozen
        self.on_resumed = on_resumed
        self.clock = clock
        self.sleep = sleep
        self.poll_interval = max(0.001, float(poll_interval))
        self.request_timeout = float(request_timeout)
        self.stop_timeout = int(stop_timeout)
        self.start_timeout = int(start_timeout)
        self.handshake_dir = None
        self.container_id = None
        self.state = "idle"
        self._restart_needed = False
        self.stop_verified = False
        self.started_verified = False
        self.cleanup_done = False
        self.failure = None
        self.recovery_error = None

    def _query_cid(self) -> str:
        result = self.dc("ps", "-q", "headscale", stdout=subprocess.PIPE)
        text = _decode_stdout(result)
        if not re.fullmatch(r"[0-9a-f]{64}", text):
            raise QuiesceError("Headscale container id is unavailable")
        return text

    def prepare(self) -> Path:
        if not self.work.is_dir() or _is_link(self.work):
            raise QuiesceError("smoke work directory is missing or unsafe")
        directory = self.work / f"{QUIESCE_DIR_PREFIX}{secrets.token_hex(8)}"
        self.handshake_dir = directory
        try:
            os.mkdir(directory, 0o700)
            try:
                os.chmod(directory, 0o700)
            except OSError:
                pass
            _write_exclusive_json(directory / QUIESCE_NONCE_FILE, {"nonce": self.nonce})
            self.container_id = self._query_cid()
        except BaseException:
            self.cleanup_handshake()
            raise
        return directory

    def _request_path(self, action: str) -> Path:
        if self.handshake_dir is None:
            raise QuiesceError("quiesce handshake directory is not prepared")
        return self.handshake_dir / QUIESCE_ACTION_FILES[action][0]

    def _request_exists(self, action: str) -> bool:
        return os.path.lexists(self._request_path(action))

    def _validate_request(self, action: str) -> None:
        try:
            _validate_quiesce_request(self._request_path(action), action=action, nonce=self.nonce)
        except Exception as exc:
            self.state = "failed"
            self.failure = QuiesceError("quiesce request validation failed")
            raise self.failure from exc

    def _ack(self, action: str, status: str) -> None:
        if self.handshake_dir is None:
            raise QuiesceError("quiesce handshake directory is missing")
        try:
            _write_host_ack(self.handshake_dir, action=action, nonce=self.nonce, status=status)
        except Exception as exc:
            self.failure = QuiesceError("cannot write quiesce acknowledgement")
            raise self.failure from exc

    def _safe_ack(self, action: str, status: str) -> bool:
        try:
            self._ack(action, status)
            return True
        except (OSError, RuntimeError):
            return False

    def _start_and_verify(self) -> None:
        self.dc("up", "-d", "--no-deps", "--pull", "never", "--wait", "--wait-timeout",
                str(self.start_timeout), "headscale")
        cid = self._query_cid()
        state = self.inspect_state(cid)
        _validate_running_state(state)
        if self.on_resumed is not None:
            self.on_resumed()
        self.container_id = cid
        self.started_verified = True

    def _do_stop(self) -> None:
        self._validate_request("stop")
        self.state = "stopping"
        self._restart_needed = True
        try:
            self.dc("stop", "--timeout", str(self.stop_timeout), "headscale")
            state = self.inspect_state(self.container_id)
            _validate_stopped_state(state)
            self.stop_verified = True
        except Exception as exc:
            self.state = "failed"
            self.failure = QuiesceError("Headscale stop or state verification failed")
            self._safe_ack("stop", "error")
            raise self.failure from exc
        self.state = "stopped"
        if self.on_frozen is not None:
            try:
                self.on_frozen()
            except Exception as exc:
                self.state = "failed"
                self.failure = QuiesceError("frozen-window verification failed")
                self._safe_ack("stop", "error")
                raise self.failure from exc
        if not self._safe_ack("stop", "ok"):
            self.state = "failed"
            raise self.failure or QuiesceError("cannot acknowledge quiesce stop")

    def _do_start(self) -> None:
        self._validate_request("start")
        self.state = "starting"
        try:
            self._start_and_verify()
        except Exception as exc:
            self.state = "failed"
            self.failure = QuiesceError("Headscale restart or verification failed")
            self._safe_ack("start", "error")
            raise self.failure from exc
        if not self._safe_ack("start", "ok"):
            self.state = "failed"
            raise self.failure or QuiesceError("cannot acknowledge quiesce start")
        self.state = "started"
        self._restart_needed = False

    def recover(self) -> None:
        """Idempotently restart and verify Headscale after a stop or interruption."""
        if not self._restart_needed:
            return
        if self.started_verified:
            self._restart_needed = False
            return
        try:
            self._start_and_verify()
        except Exception as exc:
            self.state = "failed"
            failure = QuiesceError("Headscale recovery restart failed")
            self.recovery_error = failure
            self.failure = failure
            raise failure from exc
        self.state = "started"
        self._restart_needed = False

    def cleanup_handshake(self) -> None:
        if self.cleanup_done:
            return
        directory = self.handshake_dir
        try:
            if directory is None or not os.path.lexists(directory):
                return
            if _is_link(directory):
                directory.unlink()
                return
            if not directory.is_dir():
                raise QuiesceError("quiesce handshake directory became unsafe")
            with os.scandir(directory) as entries:
                for entry in entries:
                    entry_path = Path(entry.path)
                    try:
                        info = entry.stat(follow_symlinks=False)
                    except FileNotFoundError:
                        # The hook client may consume its request/ack while the
                        # controller is cleaning up the handshake directory.
                        continue
                    if stat.S_ISDIR(info.st_mode):
                        raise QuiesceError("unexpected directory in quiesce handshake directory")
                    try:
                        os.unlink(entry_path)
                    except FileNotFoundError:
                        continue
            try:
                os.rmdir(directory)
            except FileNotFoundError:
                pass
        finally:
            self.cleanup_done = True

    def serve(self, process, *, request_timeout: float | None = None) -> None:
        if self.handshake_dir is None:
            raise QuiesceError("quiesce controller is not prepared")
        timeout = self.request_timeout if request_timeout is None else float(request_timeout)
        raised = None
        try:
            deadline = self.clock() + timeout
            while True:
                if self.state == "idle":
                    if self._request_exists("stop"):
                        self._do_stop()
                        deadline = self.clock() + timeout
                        continue
                elif self.state == "stopped":
                    if self._request_exists("start"):
                        self._do_start()
                        self._wait_request_consumed("start", timeout=2.0)
                        return
                elif self.state == "started":
                    self._wait_request_consumed("start", timeout=2.0)
                    return
                else:
                    raise self.failure or QuiesceError("quiesce controller failed")
                if process is not None and process.poll() is not None:
                    raise QuiesceError("helper exited before quiesce handshake completed")
                now = self.clock()
                if now >= deadline:
                    expected = "stop" if self.state == "idle" else "start"
                    raise QuiesceError(f"quiesce handshake timed out waiting for {expected}")
                self.sleep(min(self.poll_interval, max(0.0, deadline - now)))
        except BaseException as exc:
            raised = exc
            raise
        finally:
            recovery_error = None
            if self._restart_needed and not self.started_verified:
                try:
                    self.recover()
                except (OSError, RuntimeError) as exc:
                    recovery_error = exc
                    self.recovery_error = exc
            cleanup_error = None
            try:
                self.cleanup_handshake()
            except (OSError, RuntimeError) as exc:
                cleanup_error = exc
            if raised is not None:
                if recovery_error is not None and hasattr(raised, "__dict__"):
                    raised.recovery_error = recovery_error
                if cleanup_error is not None and hasattr(raised, "__dict__"):
                    raised.cleanup_error = cleanup_error
            elif recovery_error is not None:
                raise recovery_error
            elif cleanup_error is not None:
                raise cleanup_error

    def _wait_request_consumed(self, action: str, *, timeout: float = 2.0) -> bool:
        deadline = self.clock() + timeout
        while self._request_exists(action):
            if self.clock() >= deadline:
                return False
            self.sleep(min(self.poll_interval, 0.05))
        return True


PROBE_PREPARE_SCRIPT = """
import json
import secrets
import sqlite3
import sys

import httpx

payload = json.load(sys.stdin)
password = payload.get('password')
assert isinstance(password, str) and password
db = sqlite3.connect('file:/var/lib/ownmesh/control.db?mode=ro', uri=True)
row = db.execute(
    \"SELECT ipv4 FROM devices WHERE status='active' AND ipv4 IS NOT NULL ORDER BY id LIMIT 1\"
).fetchone()
db.close()
assert row is not None and isinstance(row[0], str) and row[0]
source_ip = row[0]
transport = httpx.HTTPTransport(uds='/run/ownmesh/control/app.sock')
with httpx.Client(transport=transport, base_url='http://admin.example.test',
                  trust_env=False, timeout=5) as client:
    common = {'Origin': 'https://admin.example.test', 'X-Forwarded-For': source_ip}
    response = client.post('/api/v1/session', json={'password': password}, headers=common)
    assert response.status_code == 200, response.status_code
    csrf = response.json().get('csrf')
    cookie = (response.headers.get('set-cookie') or '').split(';', 1)[0]
    assert isinstance(csrf, str) and csrf and cookie
    headers = dict(common, **{
        'X-CSRF-Token': csrf,
        'Cookie': cookie,
        'Idempotency-Key': secrets.token_hex(16),
        'Content-Type': 'application/json',
    })
    response = client.post('/api/v1/devices',
        json={'name': 'freeze-issue-probe', 'kind': 'proxy_only', 'platform': 'linux'},
        headers=headers)
    assert response.status_code == 201, response.status_code
    device_id = response.json().get('id')
    assert isinstance(device_id, str) and device_id
    print(json.dumps({'cookie': cookie, 'csrf': csrf, 'source_ip': source_ip,
                      'device_id': device_id}, separators=(',', ':')))
"""

PROBE_FROZEN_SCRIPT = """
import json
import sqlite3
import sys
from pathlib import Path

import httpx

payload = json.load(sys.stdin)
transport = httpx.HTTPTransport(uds='/run/ownmesh/control/app.sock')
with httpx.Client(transport=transport, base_url='http://admin.example.test',
                  trust_env=False, timeout=5) as client:
    headers = {
        'Origin': 'https://admin.example.test',
        'X-Forwarded-For': payload['source_ip'],
        'X-CSRF-Token': payload['csrf'],
        'Cookie': payload['cookie'],
        'Idempotency-Key': payload['idempotency_key'],
        'Content-Type': 'application/json',
    }
    response = client.post('/api/v1/devices/' + payload['device_id'] + '/actions',
                           json={'action': 'enroll'}, headers=headers)
    assert response.status_code == 503, response.status_code
    assert response.json().get('code') == 'maintenance_in_progress'
    assert response.headers.get('retry-after') == '5'
db = sqlite3.connect('file:/var/lib/ownmesh/control.db?mode=ro', uri=True)
row = db.execute('SELECT status FROM devices WHERE id=?', (payload['device_id'],)).fetchone()
assert row is not None and row[0] == 'pending'
count = db.execute('SELECT COUNT(*) FROM bootstrap_bundles WHERE device_id=?',
                   (payload['device_id'],)).fetchone()[0]
db.close()
assert count == 0
token = Path('/run/secrets/egress.service_token').read_text().strip()
response = httpx.post('http://127.0.0.1:8002/internal/v1/egress/register', json={},
    headers={'Authorization': 'Bearer ' + token}, trust_env=False, timeout=5)
assert response.status_code == 503, response.status_code
assert response.json().get('code') == 'maintenance_in_progress'
assert response.headers.get('retry-after') == '5'
for path in ('/healthz', '/readyz'):
    response = httpx.get('http://127.0.0.1:8003' + path, trust_env=False, timeout=5)
    assert response.status_code == 200, path
print('PASS freeze rejects issuance and join while reads stay available')
"""

PROBE_THAWED_SCRIPT = """
import json
import sys

import httpx

payload = json.load(sys.stdin)
transport = httpx.HTTPTransport(uds='/run/ownmesh/control/app.sock')
with httpx.Client(transport=transport, base_url='http://admin.example.test',
                  trust_env=False, timeout=5) as client:
    headers = {
        'Origin': 'https://admin.example.test',
        'X-Forwarded-For': payload['source_ip'],
        'X-CSRF-Token': payload['csrf'],
        'Cookie': payload['cookie'],
        'Idempotency-Key': payload['idempotency_key'],
        'Content-Type': 'application/json',
    }
    response = client.post('/api/v1/devices/' + payload['device_id'] + '/actions',
                           json={'action': 'enroll'}, headers=headers)
    assert response.is_success, response.status_code
    assert isinstance(response.json().get('bundle'), dict)
print('PASS thaw released device issuance')
"""


def _probe_input(payload: dict) -> bytes:
    return (json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")


def _run_control_plane_probe(dc, script: str, payload: dict) -> str:
    result = dc(
        "exec", "-T", "control-plane", "python", "-c", script,
        input=_probe_input(payload),
        stdout=subprocess.PIPE,
    )
    if getattr(result, "returncode", 0) not in (0, None):
        raise RuntimeError("control-plane freeze probe failed")
    return _decode_stdout(result)


def prepare_freeze_probe(dc, admin_password: str) -> dict:
    if not isinstance(admin_password, str) or not admin_password:
        raise RuntimeError("freeze probe requires a synthetic admin password")
    output = _run_control_plane_probe(dc, PROBE_PREPARE_SCRIPT, {"password": admin_password})
    try:
        context = json.loads(output)
    except ValueError as exc:
        raise RuntimeError("freeze probe preparation returned malformed data") from exc
    if not isinstance(context, dict) or set(context) != {"cookie", "csrf", "source_ip", "device_id"}:
        raise RuntimeError("freeze probe preparation returned malformed data")
    if not all(isinstance(context[key], str) and 0 < len(context[key]) <= 512 for key in context):
        raise RuntimeError("freeze probe preparation returned malformed data")
    return context


def _caddy_hs_join_status(dc) -> str:
    result = dc(
        "exec", "-T", "caddy", "curl", "-sS", "--max-time", "4",
        "-o", "/dev/null", "-w", "%{http_code}",
        "--cacert", "/data/caddy/pki/authorities/local/root.crt",
        "--resolve", "hs.example.test:443:127.0.0.1",
        "https://hs.example.test/key?v=100",
        stdout=subprocess.PIPE,
    )
    status = _decode_stdout(result)
    if not re.fullmatch(r"[0-9]{3}", status):
        raise RuntimeError("Headscale join probe returned an invalid status")
    return status


def probe_frozen(dc, context: dict) -> None:
    payload = dict(context, idempotency_key=secrets.token_hex(16))
    output = _run_control_plane_probe(dc, PROBE_FROZEN_SCRIPT, payload)
    if "PASS freeze rejects issuance and join while reads stay available" not in output:
        raise RuntimeError("frozen-window probe did not confirm rejection")
    if _caddy_hs_join_status(dc) == "200":
        raise RuntimeError("Headscale join endpoint remained available during quiesce")


def probe_thawed(dc, context: dict) -> None:
    payload = dict(context, idempotency_key=secrets.token_hex(16))
    output = _run_control_plane_probe(dc, PROBE_THAWED_SCRIPT, payload)
    if "PASS thaw released device issuance" not in output:
        raise RuntimeError("post-thaw probe did not confirm issuance resumed")
    if _caddy_hs_join_status(dc) != "200":
        raise RuntimeError("Headscale join endpoint did not recover after restart")


def _inspect_container_state(run, cid: str) -> dict:
    if not re.fullmatch(r"[0-9a-f]{64}", cid):
        raise RuntimeError("container id is invalid")
    result = run("docker", "inspect", "--format", "{{json .State}}", cid, stdout=subprocess.PIPE)
    text = _decode_stdout(result)
    try:
        state = json.loads(text)
    except ValueError as exc:
        raise RuntimeError("container state is malformed") from exc
    if not isinstance(state, dict):
        raise TypeError("container state is malformed")
    return state


def _service_cid(instance, service: str) -> str:
    if service not in ("net-anchor", "headscale"):
        raise ValueError("unsupported fixed smoke service")
    result = instance("ps", "-q", service, stdout=subprocess.PIPE)
    cid = _decode_stdout(result)
    if not re.fullmatch(r"[0-9a-f]{64}", cid):
        raise RuntimeError(f"{service} container id is unavailable")
    return cid


def build_split_helper_command(helper, *, python: str, repo: Path, handshake_dir: Path,
                               anchor_cid: str) -> list[str]:
    if not re.fullmatch(r"[0-9a-f]{64}", anchor_cid):
        raise ValueError("anchor container id is invalid")
    directory = Path(handshake_dir)
    if not directory.name.startswith(QUIESCE_DIR_PREFIX) or "/" in directory.name or "\\" in directory.name:
        raise ValueError("quiesce handshake directory is invalid")
    options = list(helper)
    if "--network=none" not in options:
        raise ValueError("helper command lacks expected isolated network default")
    if any(str(option).startswith("--privileged") or "docker.sock" in str(option) for option in options):
        raise ValueError("helper command must not be privileged or mount Docker")
    options[options.index("--network=none")] = "--network=container:" + anchor_cid
    command = [
        *options,
        "-v", f"{repo}:/repo:ro",
        "-e", "PYTHONPATH=/repo/tools/meshctl",
        "-e", "PYTHONDONTWRITEBYTECODE=1",
        "-e", f"{QUIESCE_DIR_ENV}=/work/{directory.name}",
        python,
        "/repo/tools/smoke_restore.py",
        "snapshot-split",
    ]
    if any("docker.sock" in str(part) or str(part).startswith("--privileged") for part in command):
        raise ValueError("helper command must not be privileged or mount Docker")
    return command


def _terminate_process(process) -> None:
    if process is None or process.poll() is not None:
        return
    try:
        process.terminate()
        process.wait(timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        try:
            process.kill()
            process.wait(timeout=5)
        except (OSError, subprocess.TimeoutExpired):
            pass


def _wait_process(process, *, timeout: float = 300.0) -> int:
    try:
        return process.wait(timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        _terminate_process(process)
        raise RuntimeError("split snapshot helper timed out") from exc


def build_split_restore_compose(doc: dict, *, name: str, work: Path, restored: Path) -> dict:
    work = Path(work)
    restored = Path(restored)
    copy = deepcopy(doc)
    copy.pop("networks", None)
    copy["name"] = name
    original_services = copy.get("services") or {}
    if "headscale" not in original_services or "control-plane" not in original_services:
        raise RuntimeError("split restore Compose source lacks required services")
    copy["services"] = {key: original_services[key] for key in ("headscale", "control-plane")}
    headscale = copy["services"]["headscale"]
    headscale["network_mode"] = "none"
    headscale.pop("networks", None)
    headscale.pop("depends_on", None)
    cp = copy["services"]["control-plane"]
    cp.pop("depends_on", None)
    cp["network_mode"] = "service:headscale"
    if "OWNMESH_RESTORE_QUARANTINE" in cp.get("environment", {}):
        raise RuntimeError("restored clone must start without environment quarantine override")
    cp["volumes"] = [
        str(volume).replace(str(work / "run/control"), str(work / "restore-run/control"))
        for volume in cp.get("volumes", [])
    ]
    volume_map = {"headscale-data": "headscale", "control-data": "control-data", "auth-secrets": "auth-secrets"}
    original_volumes = copy.get("volumes") or {}
    copy["volumes"] = {}
    for volume_name, node_dir in volume_map.items():
        if volume_name not in original_volumes:
            raise RuntimeError("split restore Compose source lacks a restored volume")
        volume = deepcopy(original_volumes[volume_name])
        volume.setdefault("driver_opts", {})["device"] = str(restored / "nodes" / "control" / node_dir)
        copy["volumes"][volume_name] = volume
    for service in copy["services"].values():
        if service.get("privileged"):
            raise RuntimeError("restored clone must not be privileged")
        if any("docker.sock" in str(volume) for volume in service.get("volumes", [])):
            raise RuntimeError("restored clone must not mount a Docker socket")
        if service.get("network_mode") == "host":
            raise RuntimeError("restored clone must not use host networking")
    return copy


def run_split_clone(copy_dc, command) -> None:
    copy_dc("up", "-d", "--pull", "never", "--wait", "--wait-timeout", "45", "headscale", "control-plane")
    copy_dc("exec", "-T", "control-plane", "python", "-c", "blocked=True\n" + STATUS)
    copy_dc("stop", "control-plane")
    command(copy_dc, "reconcile-split")
    copy_dc("up", "--force-recreate", "--no-deps", "-d", "--pull", "never", "--wait",
            "--wait-timeout", "40", "control-plane")
    copy_dc("exec", "-T", "control-plane", "python", "-c", "blocked=False\n" + STATUS)


def split_drill(dc, run, compose, env, doc, helper, python, work, project, admin):
    """Real Headscale quiesce, split snapshot, and clone restore drill for one smoke project."""
    import yaml

    repo = Path(__file__).resolve().parents[1]
    work = Path(work)
    restored = work / "restored"
    assert project.startswith("om-smoke-") and not restored.exists()
    probe_context = prepare_freeze_probe(dc, admin)
    controller = QuiesceController(
        dc,
        work=work,
        inspect_state=lambda cid: _inspect_container_state(run, cid),
        on_frozen=lambda: probe_frozen(dc, probe_context),
        on_resumed=lambda: _require_join_available(dc),
    )
    process = None
    try:
        controller.prepare()
        anchor_cid = _service_cid(dc, "net-anchor")
        command = build_split_helper_command(
            helper,
            python=python,
            repo=repo,
            handshake_dir=controller.handshake_dir,
            anchor_cid=anchor_cid,
        )
        process = subprocess.Popen(command)
        controller.serve(process)
        if _wait_process(process) != 0:
            raise RuntimeError("split snapshot helper failed")
    finally:
        if process is not None and process.poll() is None:
            _terminate_process(process)
        try:
            controller.recover()
        finally:
            controller.cleanup_handshake()
    probe_thawed(dc, probe_context)
    name = project + "-restore"
    file = work / "restore.yml"
    copy = build_split_restore_compose(doc, name=name, work=work, restored=restored)
    file.write_text(yaml.safe_dump(copy))
    restore_env = dict(env, MESH_STATE_ROOT=str(restored / "nodes" / "control"))

    def copy_dc(*args, **kwargs):
        return run(*compose, "-p", name, "-f", str(file), *args, env=restore_env, **kwargs)

    def command(instance, task):
        cid = _service_cid(instance, "headscale")
        options = list(helper)
        options[options.index("--network=none")] = "--network=container:" + cid
        run(*options, "-v", f"{repo}:/repo:ro", "-e", "PYTHONPATH=/repo/tools/meshctl",
            "-e", "PYTHONDONTWRITEBYTECODE=1", python, "/repo/tools/smoke_restore.py", task)

    try:
        run_split_clone(copy_dc, command)
    finally:
        copy_dc("down", "-v", "--timeout", "4")
    print("PASS split clone quarantined database and both node markers, fault re-entry stayed locked, release cleared both")


def _require_join_available(dc) -> None:
    if _caddy_hs_join_status(dc) != "200":
        raise RuntimeError("Headscale join endpoint did not recover after restart")


if __name__ == "__main__":
    if not __debug__ or not Path("/.dockerenv").exists() or not WORK.is_mount():
        raise RuntimeError("run only as a disposable helper from smoke_compose.py")
    tasks = {
        "snapshot": _snapshot,
        "reconcile": _reconcile,
        "snapshot-split": _snapshot_split,
        "reconcile-split": _reconcile_split,
        "hook-stop": lambda: _hook_request("stop"),
        "hook-start": lambda: _hook_request("start"),
    }
    if len(sys.argv) != 2 or sys.argv[1] not in tasks:
        raise RuntimeError("unsupported smoke_restore task")
    tasks[sys.argv[1]]()
