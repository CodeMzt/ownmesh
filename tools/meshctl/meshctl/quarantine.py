"""`meshctl restore --quarantine`: offline restore reconciliation (docs/design/02 §5.5, 10 §5.2).

Runs offline against a restored root (control node root or composite `nodes/control`). Rotates
compromised/restored keys, erases restored issued bundle blobs, revokes sessions/targets/tokens,
resets non-revoked devices to pending, reconciles Headscale nodes through its loopback HTTP API,
and only then lifts quarantine. Steps that need services this helper cannot reach leave the
restore quarantined and exit 4 with an explicit plan; it never reports partial work as complete.
"""

from __future__ import annotations

import json
import re
import os
import secrets as pysecrets
import sqlite3
from contextlib import closing
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import httpx

from .bootstrap import (
    generate_totp_seed,
    hash_admin_password,
    totp_provisioning_uri,
)
from .keys import (
    CONTROL_GID,
    CONTROL_UID,
    SIGNING_PURPOSES,
    generate_ed25519_key_file,
    key_fingerprint,
    load_manifest,
    new_kid,
    public_from_seed,
    upsert_manifest,
)
from .util import (
    MeshctlError,
    atomic_write_text,
    b64u_encode,
    ensure_dir,
    isoformat_z,
    json_dumps_pretty,
    now_utc,
    parse_iso8601,
    random_hex,
    random_token,
    read_json,
    sha256_hex,
    try_chmod,
)

DB_PURPOSE_MAP = {
    "host-policy": "host_policy",
    "password-ticket": "password_ticket",
    "target-authority": "target_certificate",
    "audit-archive": "audit_archive",
}
KEY_VALIDITY_DAYS = {
    "host-policy": 365,
    "password-ticket": 365,
    "target-authority": 730,
    "audit-archive": 365,
}


def _tables(conn: sqlite3.Connection) -> set[str]:
    return {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}


def _columns(conn: sqlite3.Connection, table: str) -> set[str]:
    return {r[1] for r in conn.execute(f"PRAGMA table_info({table})")}


def _db_time(conn: sqlite3.Connection, table: str, column: str, value: datetime) -> int | str:
    """The application uses epoch seconds except for ISO text fields such as erased_at."""
    kind = next((r[2].upper() for r in conn.execute(f"PRAGMA table_info({table})") if r[1] == column), "")
    return int(value.timestamp()) if kind == "INTEGER" else isoformat_z(value)


def _marker_path(target_dir: Path) -> Path:
    return Path(target_dir) / ".ownmesh-restore.json"


def control_root_of(target_dir: Path) -> tuple[Path, bool]:
    """Returns (control_node_root, is_composite)."""
    target_dir = Path(target_dir)
    marker_path = _marker_path(target_dir)
    marker = read_json(marker_path) if marker_path.exists() else {}
    if marker.get("kind") in ("restore-quarantine-composite",) or (target_dir / "nodes" / "control").is_dir():
        return target_dir / "nodes" / "control", True
    return target_dir, False


def _plan_path(target_dir: Path) -> Path:
    return Path(target_dir) / "restore-plan.json"


def _write_plan(target_dir: Path, plan: dict[str, Any]) -> Path:
    path = _plan_path(target_dir)
    atomic_write_text(path, json_dumps_pretty(plan), mode=0o600)
    return path


def _rotate_offline_keys(root: Path, *, now: datetime, admin_password: str, rotate_admin: bool, with_totp: bool) -> dict[str, Any]:
    """Rotate signing keys, egress tokens, master key and (optionally) admin verifier in a restored root."""
    secrets_dir = root / "secrets"
    auth_dir = root / "auth-secrets"
    signing_dir = secrets_dir / "signing"
    retired_dir = root / "quarantine" / "retired-secrets"
    root_priv = _is_root()
    ctl_uid = CONTROL_UID if root_priv else None
    ctl_gid = CONTROL_GID if root_priv else None
    ensure_dir(signing_dir, mode=0o700, uid=ctl_uid, gid=ctl_gid)
    ensure_dir(retired_dir, mode=0o700)
    manifest = load_manifest(secrets_dir) if (secrets_dir / "keys-manifest.json").exists() else {"version": 1, "keys": []}
    entries = list(manifest.get("keys", []))
    now_s = isoformat_z(now)
    new_entries: list[dict[str, Any]] = []
    old_by_purpose: dict[str, dict[str, Any] | None] = {}
    new_keys: dict[str, dict[str, Any]] = {}
    rotated_old_files: list[str] = []
    for purpose in SIGNING_PURPOSES:
        active = [e for e in entries if isinstance(e, dict) and e.get("purpose") == purpose and e.get("status") in ("active", "untracked")]
        old = active[0] if active else None
        old_by_purpose[purpose] = old
        # move existing active key files to the quarantine archive (not deleted silently)
        candidates: list[Path] = []
        if old and old.get("file"):
            p = Path(old["file"])
            if not p.is_absolute():
                p = secrets_dir / p
            if p.exists():
                candidates.append(p)
        candidates.extend(sorted(signing_dir.glob(f"{purpose}-*.key")))
        seen: set[Path] = set()
        for cand in candidates:
            if cand in seen or not cand.exists():
                continue
            seen.add(cand)
            target = retired_dir / cand.name
            if target.exists():
                target = retired_dir / f"{cand.name}.{now.strftime('%Y%m%dT%H%M%SZ')}"
            os.replace(cand, target)
            try_chmod(target, 0o400)
            rotated_old_files.append(target.as_posix())
        kid = new_kid(purpose)
        new_path = signing_dir / f"{kid}.key"
        seed = generate_ed25519_key_file(new_path, mode=0o400, uid=ctl_uid, gid=ctl_gid)
        pub = public_from_seed(seed)
        entry = {
            "kid": kid,
            "purpose": purpose,
            "public_key": b64u_encode(pub),
            "fingerprint": key_fingerprint(pub),
            "file": new_path.as_posix(),
            "status": "active",
            "not_before": now_s,
            "not_after": isoformat_z(now + timedelta(days=KEY_VALIDITY_DAYS[purpose])),
            "created_at": now_s,
        }
        new_entries.append(entry)
        new_keys[purpose] = {"kid": kid, "public_key": entry["public_key"], "fingerprint": entry["fingerprint"], "file": new_path.as_posix()}
        if old:
            old_entry = {k: v for k, v in old.items() if k != "meta"}
            old_entry["status"] = "retired"
            old_entry["retired_at"] = now_s
            old_entry["overlap_until"] = None
            old_entry["note"] = "retired by restore quarantine reconciliation; no overlap (all clients/hosts must re-enroll)"
            new_entries.append(old_entry)
    # mark any other previously-active entries of these purposes retired too
    for entry in entries:
        if isinstance(entry, dict) and entry.get("purpose") in SIGNING_PURPOSES and entry.get("status") in ("active", "untracked", "next"):
            if not any(ne.get("kid") == entry.get("kid") for ne in new_entries):
                e = {k: v for k, v in entry.items() if k != "meta"}
                e["status"] = "retired"
                e["retired_at"] = now_s
                new_entries.append(e)
    upsert_manifest(secrets_dir, new_entries, uid=ctl_uid, gid=ctl_gid)

    # egress service/metrics tokens: new independent values for both copies
    egress_tokens: dict[str, str] = {}
    for name in ("egress.service_token", "egress.metrics_token"):
        value = random_token()
        egress_tokens[name] = value
        for sub in ("control", "egress"):
            path = secrets_dir / sub / name
            ensure_dir(path.parent, mode=0o700, uid=ctl_uid if sub == "control" else (10003 if root_priv else None), gid=ctl_gid if sub == "control" else (10003 if root_priv else None))
            atomic_write_text(
                path,
                value + "\n",
                mode=0o400,
                uid=ctl_uid if sub == "control" else (10003 if root_priv else None),
                gid=ctl_gid if sub == "control" else (10003 if root_priv else None),
            )
    # Only older archives contain a persistent stats token. New deployments
    # regenerate both provider credentials in the shared runtime directory.
    stats_path = secrets_dir / "egress-proxy" / "stats.secret"
    legacy_stats = stats_path.exists()
    if legacy_stats:
        st = stats_path.stat()
        atomic_write_text(
            stats_path, random_token() + "\n", mode=0o440,
            uid=st.st_uid if root_priv else None, gid=st.st_gid if root_priv else None,
        )
    # ops.token rotates with the restore (helper copy / host helpers read it from the immutable root)
    ops_token = random_token()
    atomic_write_text(secrets_dir / "ops.token", ops_token + "\n", mode=0o400, uid=ctl_uid, gid=ctl_gid)

    # instance master key (new epoch): archive old, write new 32-byte base64url
    master_path = secrets_dir / "master.key"
    old_master_fp = None
    if master_path.exists():
        old_master_fp = "sha256:" + sha256_hex(master_path.read_bytes())
        archived = retired_dir / f"master.key.retired-{now.strftime('%Y%m%dT%H%M%SZ')}"
        os.replace(master_path, archived)
        try_chmod(archived, 0o400)
    new_master = pysecrets.token_bytes(32)
    atomic_write_text(master_path, b64u_encode(new_master) + "\n", mode=0o400, uid=ctl_uid, gid=ctl_gid)

    # admin verifier (required) and TOTP re-enrollment (when configured)
    ensure_dir(auth_dir, mode=0o700, uid=ctl_uid, gid=ctl_gid)
    verifier_path = auth_dir / "admin.verifier"
    admin_rotated = False
    if rotate_admin:
        phc = hash_admin_password(admin_password)
        if verifier_path.exists():
            os.replace(verifier_path, retired_dir / f"admin.verifier.retired-{now.strftime('%Y%m%dT%H%M%SZ')}")
        atomic_write_text(verifier_path, phc + "\n", mode=0o400, uid=ctl_uid, gid=ctl_gid)
        admin_rotated = True
    totp_path = auth_dir / "admin.totp"
    totp_uri = None
    totp_rotated = False
    if totp_path.exists() or with_totp:
        if totp_path.exists():
            os.replace(totp_path, retired_dir / f"admin.totp.retired-{now.strftime('%Y%m%dT%H%M%SZ')}")
        seed_b32 = generate_totp_seed()
        atomic_write_text(totp_path, seed_b32 + "\n", mode=0o400, uid=ctl_uid, gid=ctl_gid)
        totp_uri = totp_provisioning_uri(seed_b32, label=f"admin@{root.name}")
        totp_rotated = True
    return {
        "new_keys": new_keys,
        "old_kids": {p: (old.get("kid") if old else None) for p, old in old_by_purpose.items()},
        "retired_key_files": rotated_old_files,
        "new_master_fingerprint": "sha256:" + sha256_hex(new_master),
        "old_master_fingerprint": old_master_fp,
        "admin_verifier_rotated": admin_rotated,
        "totp_rotated": totp_rotated,
        "totp_provisioning_uri": totp_uri,
        "egress_tokens_rotated": True,
        "ops_token_rotated": True,
        "stats_secret_rotated": legacy_stats,
    }


def _is_root() -> bool:
    return os.name != "nt" and hasattr(os, "geteuid") and os.geteuid() == 0


def _db_reconcile(db_path: Path, *, new_keys: dict[str, dict[str, Any]], now: datetime) -> dict[str, Any]:
    """One transaction: bump master epoch, erase bundle blobs, revoke sessions/targets/tokens, reset devices."""
    report: dict[str, Any] = {"ok": False, "actions": {}, "problems": [], "warnings": []}
    conn = sqlite3.connect(str(db_path), timeout=15, isolation_level=None)
    conn.execute("PRAGMA foreign_keys=ON")
    try:
        tables = _tables(conn)
        conn.execute("BEGIN IMMEDIATE")
        try:
            now_s = _db_time(conn, "settings", "updated_at", now)
            # 1. master key epoch
            epoch_old = None
            epoch_new = None
            if "settings" in tables:
                cols = _columns(conn, "settings")
                if {"key", "value"} <= cols:
                    row = conn.execute("SELECT value FROM settings WHERE key='master_key_epoch'").fetchone()
                    if row is None:
                        epoch_old = 0
                        epoch_new = 1
                        vals = ["master_key_epoch", str(epoch_new)]
                        fields = ["key", "value"]
                        if "updated_at" in cols:
                            fields.append("updated_at")
                            vals.append(now_s)
                        conn.execute(f"INSERT INTO settings ({', '.join(fields)}) VALUES ({', '.join('?' for _ in fields)})", vals)
                    else:
                        raw = row[0]
                        try:
                            parsed = json.loads(raw) if isinstance(raw, str) else raw
                        except (json.JSONDecodeError, TypeError):
                            parsed = raw
                        try:
                            epoch_old = int(parsed)
                        except (TypeError, ValueError):
                            report["problems"].append(f"settings.master_key_epoch is not an integer: {raw!r}")
                            epoch_old = None
                        if epoch_old is not None:
                            epoch_new = epoch_old + 1
                            new_value = str(epoch_new)
                            sets = ["value=?"]
                            vals2: list[Any] = [new_value]
                            if "updated_at" in cols:
                                sets.append("updated_at=?")
                                vals2.append(now_s)
                            conn.execute(f"UPDATE settings SET {', '.join(sets)} WHERE key='master_key_epoch'", vals2)
                    report["actions"]["master_key_epoch"] = {"old": epoch_old, "new": epoch_new}
                else:
                    report["problems"].append("settings table lacks key/value columns")
            else:
                report["warnings"].append("settings table absent; master_key_epoch not incremented (synthetic/partial database)")
                report["actions"]["master_key_epoch"] = "skipped_no_settings_table"

            # 2. restore_state must remain quarantined during reconciliation
            if "restore_state" in tables:
                rcols = _columns(conn, "restore_state")
                if "quarantined" in rcols:
                    conn.execute("UPDATE restore_state SET quarantined=1 WHERE id=1")

            # 3. signing_keys rows
            if "signing_keys" in tables:
                scols = _columns(conn, "signing_keys")
                if {"kid", "purpose", "public_key", "status"} <= scols:
                    try:
                        conn.execute("SAVEPOINT signing_keys_update")
                        if set(new_keys) != set(SIGNING_PURPOSES):
                            raise sqlite3.IntegrityError("rotated signing manifest is incomplete")
                        for purpose, new in new_keys.items():
                            db_purpose = DB_PURPOSE_MAP[purpose]
                            # No overlap during disaster recovery. Include staged
                            # keys that did not reach the active slot in the backup.
                            conn.execute(
                                "UPDATE signing_keys SET status='retired', retired_at=? "
                                "WHERE kid<>? AND purpose=? AND status IN ('pending','next','active','retiring')",
                                (_db_time(conn, "signing_keys", "retired_at", now), new["kid"], db_purpose),
                            )
                            exists = conn.execute("SELECT 1 FROM signing_keys WHERE kid=?", (new["kid"],)).fetchone()
                            if not exists:
                                fields = ["kid", "purpose", "public_key", "status", "created_at"]
                                vals: list[Any] = [new["kid"], db_purpose, _pub_raw(new["public_key"]), "active",
                                                   _db_time(conn, "signing_keys", "created_at", now)]
                                for field in ("not_before", "not_after"):
                                    if field in scols:
                                        fields.append(field)
                                        vals.append(_db_time(conn, "signing_keys", field, parse_iso8601(new[field])))
                                conn.execute(f"INSERT INTO signing_keys ({', '.join(fields)}) VALUES ({', '.join('?' for _ in fields)})", vals)
                            elif not conn.execute(
                                "SELECT 1 FROM signing_keys WHERE kid=? AND purpose=? AND public_key=? AND status='active'",
                                (new["kid"], db_purpose, _pub_raw(new["public_key"])),
                            ).fetchone():
                                raise sqlite3.IntegrityError("rotated key conflicts with restored signing metadata")
                        conn.execute("RELEASE SAVEPOINT signing_keys_update")
                        report["actions"]["signing_keys"] = "rotated"
                    except (sqlite3.Error, TypeError, ValueError, KeyError, AttributeError) as exc:
                        conn.execute("ROLLBACK TO SAVEPOINT signing_keys_update")
                        conn.execute("RELEASE SAVEPOINT signing_keys_update")
                        report["problems"].append(f"signing key reconciliation failed ({type(exc).__name__})")
                else:
                    report["problems"].append("signing_keys table has unexpected columns")
            else:
                report["problems"].append("signing_keys table absent")

            # 4. erase restored issued bundle blobs (required table when present)
            if "bootstrap_bundles" in tables:
                bcols = _columns(conn, "bootstrap_bundles")
                if "erased_at" not in bcols:
                    report["problems"].append("bootstrap_bundles table lacks erased_at column; cannot prove bundle erasure")
                else:
                    sets = ["erased_at = COALESCE(erased_at, ?)"]
                    if "bundle_ciphertext" in bcols:
                        sets.append("bundle_ciphertext = NULL")
                    if "bundle_nonce" in bcols:
                        sets.append("bundle_nonce = NULL")
                    if "membership_key_enc" in bcols:
                        sets.append("membership_key_enc = NULL")
                    if "status" in bcols:
                        sets.append("status = CASE WHEN status='issued' THEN 'superseded' ELSE status END")
                    fields = ("bundle_ciphertext", "bundle_nonce", "membership_key_enc")
                    predicate = " OR ".join(["erased_at IS NULL"] + [f"{col} IS NOT NULL" for col in fields if col in bcols])
                    before = conn.execute(f"SELECT COUNT(*) FROM bootstrap_bundles WHERE {predicate}").fetchone()[0]
                    conn.execute(f"UPDATE bootstrap_bundles SET {', '.join(sets)} WHERE {predicate}",
                                 [_db_time(conn, "bootstrap_bundles", "erased_at", now)])
                    remaining = conn.execute(f"SELECT COUNT(*) FROM bootstrap_bundles WHERE {predicate}").fetchone()[0]
                    if remaining != 0:
                        report["problems"].append(f"bootstrap_bundles still has {remaining} unerased rows after reconciliation update")
                    report["actions"]["bootstrap_bundles"] = {"erased_rows": before, "remaining_unerased": remaining}
            else:
                report["warnings"].append("bootstrap_bundles table absent; no sealed blobs to erase in this database")

            # 5. revoke sessions/challenges/tickets/tokens/credentials/keys/inventory documents
            delete_tables = [
                "sessions",
                "pairing_challenges",
                "password_tickets",
                "idempotency_keys",
                "device_keys",
                "subscription_tokens",
                "egress_credentials",
                "egress_join_tokens",
                "egress_tls_pins",
                "traffic_latest",
                "traffic_collector_state",
                "host_policies",
                "target_certificates",
                "inventory_documents",
            ]
            counts = {}
            for table in delete_tables:
                if table in tables:
                    try:
                        cur = conn.execute(f"DELETE FROM {table}")
                        counts[table] = cur.rowcount
                    except sqlite3.Error as exc:
                        report["problems"].append(f"failed to clear {table}: {exc}")
            report["actions"]["cleared_tables"] = counts

            # 6. delete targets rows
            if "targets" in tables:
                try:
                    conn.execute("DELETE FROM targets")
                    report["actions"]["targets_deleted"] = True
                except sqlite3.Error as exc:
                    report["problems"].append(f"failed to delete targets: {exc}")

            # 7. reset non-revoked devices to pending, clear adopted addresses/preauth metadata
            if "devices" in tables:
                dcols = _columns(conn, "devices")
                if "status" in dcols:
                    sets = ["status='pending'"]
                    for col in ("ipv4", "ipv6", "headscale_node_id", "headscale_preauth_id", "preauth_expires_at", "address_conflict"):
                        if col in dcols:
                            sets.append(f"{col}=NULL")
                    if "updated_at" in dcols:
                        sets.append("updated_at=?")
                    params: list[Any] = [_db_time(conn, "devices", "updated_at", now)] if "updated_at" in dcols else []
                    cur = conn.execute(f"UPDATE devices SET {', '.join(sets)} WHERE status IN ('pending','active','disabled')", params)
                    report["actions"]["devices_reset_to_pending"] = cur.rowcount
                else:
                    report["problems"].append("devices table lacks status column")

            # 8. egress registration back to pending (re-registration required)
            if "egress_registration" in tables:
                ecols = _columns(conn, "egress_registration")
                if "phase" in ecols:
                    sets = ["phase='pending'"]
                    for col in ("node_id", "metrics_url", "spki_sha256", "metrics_spki_sha256", "last_error",
                                "certificate_not_after", "transport", "registered_at", "last_health_at"):
                        if col in ecols:
                            sets.append(f"{col}=NULL")
                    for col, required in ((r[1], r[3]) for r in conn.execute("PRAGMA table_info(egress_registration)")):
                        if col in ("addresses_json", "pin_set_json"):
                            sets.append(f"{col}='[]'" if required else f"{col}=NULL")
                    if "metrics_port" in ecols:
                        sets.append("metrics_port=NULL")
                    if "updated_at" in ecols:
                        sets.append("updated_at=?")
                    params2: list[Any] = [_db_time(conn, "egress_registration", "updated_at", now)] if "updated_at" in ecols else []
                    cur = conn.execute(f"UPDATE egress_registration SET {', '.join(sets)} WHERE id=1", params2)
                    report["actions"]["egress_registration"] = "pending" if cur.rowcount else "no_row"

            # Keep history, but never replay a pre-restore mutation against a
            # newly adopted device after the operator has reconciled Headscale.
            if "outbox_jobs" in tables:
                cur = conn.execute(
                    "UPDATE outbox_jobs SET state='cancelled', next_attempt_at=NULL, "
                    "last_error='restore_quarantine', updated_at=? WHERE state='pending'",
                    (int(now.timestamp()),),
                )
                report["actions"]["cancelled_outbox_jobs"] = cur.rowcount
            if "maintenance" in tables:
                conn.execute("UPDATE maintenance SET freeze_id=NULL, expires_at=NULL, created_at=NULL, updated_at=? WHERE id=1",
                             (int(now.timestamp()),))
            # 9. clear maintenance freeze setting if present
            if "settings" in tables:
                try:
                    conn.execute("DELETE FROM settings WHERE key='maintenance_freeze'")
                except sqlite3.Error:
                    pass

            if report["problems"]:
                conn.execute("ROLLBACK")
                report["actions"] = {}
                return report
            conn.execute("COMMIT")
            report["ok"] = True
            return report
        except Exception:
            conn.execute("ROLLBACK")
            raise
    except sqlite3.Error as exc:
        report["problems"].append(f"sqlite error: {exc}")
        return report
    finally:
        conn.close()


def _pub_raw(public_key_b64u: str) -> bytes:
    from .util import b64u_decode

    return b64u_decode(public_key_b64u)


def _headscale_reconcile(
    *,
    base_url: str,
    api_key: str,
    confirm_nodes: list[str],
    transport: httpx.BaseTransport | None = None,
) -> dict[str, Any]:
    """List Headscale nodes via loopback HTTP API and delete all not explicitly confirmed."""
    report: dict[str, Any] = {"ok": False, "confirmed": [], "deleted": [], "kept_unconfirmed_error": [], "error": None}
    headers = {"Authorization": f"Bearer {api_key}", "Accept": "application/json"}
    try:
        origin = httpx.URL(base_url)
        if (origin.scheme not in ("http", "https") or origin.host not in ("127.0.0.1", "::1")
                or origin.userinfo or origin.query or origin.fragment or origin.path != "/"):
            raise ValueError
    except (ValueError, httpx.InvalidURL):
        report["error"] = "Headscale recovery requires a literal loopback management origin"
        return report
    kwargs: dict[str, Any] = {"base_url": base_url.rstrip("/"), "timeout": 10.0, "headers": headers, "trust_env": False}
    if transport is not None:
        kwargs["transport"] = transport
    try:
        with httpx.Client(**kwargs) as client:
            def snapshot() -> dict[str, dict[str, Any]]:
                resp = client.get("/api/v1/node")
                if resp.status_code != 200:
                    raise ValueError
                body = resp.json()
                if not isinstance(body, dict) or not isinstance(body.get("nodes"), list):
                    raise ValueError
                result: dict[str, dict[str, Any]] = {}
                for data in body["nodes"]:
                    if not isinstance(data, dict):
                        raise ValueError
                    ident = str(data.get("id"))
                    if not re.fullmatch(r"[1-9][0-9]{0,19}", ident) or ident in result:
                        raise ValueError
                    result[ident] = data
                return result

            # Validate the entire inventory and operator's keep list before
            # deleting anything. A malformed response cannot authorize a wipe.
            nodes = snapshot()
            confirm = {str(c) for c in confirm_nodes}
            if confirm - nodes.keys():
                report["error"] = "confirmed node missing from Headscale"
                return report
            for nid, node in nodes.items():
                if nid in confirm:
                    report["confirmed"].append({"id": nid, "name": node.get("givenName") or node.get("given_name") or node.get("name")})
                    continue
                response = client.delete(f"/api/v1/node/{nid}")
                if response.status_code not in (200, 204):
                    report["kept_unconfirmed_error"].append({"id": nid, "status": response.status_code})
                else:
                    report["deleted"].append(nid)
            if not report["kept_unconfirmed_error"]:
                if set(snapshot()) != confirm:
                    report["error"] = "Headscale inventory changed or a removed node is still present"
                else:
                    report["ok"] = True
            return report
    except (httpx.HTTPError, ValueError, KeyError):
        report["error"] = "Headscale API unreachable or malformed"
        return report


def quarantine_reconcile(
    *,
    target_dir: Path,
    admin_password: str | None = None,
    control_db: Path | None = None,
    headscale_url: str = "http://127.0.0.1:8080",
    headscale_api_key: str | None = None,
    headscale_api_key_file: Path | None = None,
    confirm_nodes: list[str] | None = None,
    with_totp: bool = False,
    transports: httpx.BaseTransport | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    target_dir = Path(target_dir)
    now = now or now_utc()
    marker_path = _marker_path(target_dir)
    if not marker_path.exists():
        raise MeshctlError(f"no restore marker at {marker_path}; run `meshctl backup restore` first", code="RES001", exit_code=2)
    marker = json.loads(marker_path.read_text(encoding="utf-8"))
    if marker.get("quarantined") is False:
        return {"status": "already_reconciled", "reconciled_at": marker.get("reconciled_at"), "target_dir": target_dir.as_posix()}
    control_root, is_composite = control_root_of(target_dir)
    if is_composite and not _marker_path(control_root).exists():
        raise MeshctlError(f"composite restore is missing control node marker at {control_root}", code="RES002")
    if is_composite:
        marker = json.loads(_marker_path(control_root).read_text(encoding="utf-8"))
    marker.setdefault("steps", {"keys_rotated": False, "db_reconciled": False, "headscale_reconciled": False})
    steps = marker["steps"]
    plan: dict[str, Any] = {
        "schema": 1,
        "backup_id": marker.get("backup_id"),
        "restore_id": marker.get("restore_id"),
        "started_at": isoformat_z(now),
        "target_dir": target_dir.as_posix(),
        "control_root": control_root.as_posix(),
        "composite": is_composite,
        "status": "in_progress",
        "steps": [],
        "manual_followups": [
            "All devices/hosts must re-enroll with fresh bundles; old target certificates and grants were revoked",
            "Egress must be re-registered (phase reset to pending) with a fresh one-time join token and service tokens",
            "Re-run meshctl doctor --security and verify bootstrap lookups return uniform 404",
            "Review outbox_jobs and audit log after control-plane restart; restore reconciliation itself is recorded in restore-plan.json and restore_state.reconciliation_json",
        ],
        "references": ["docs/design/02 §5.5", "docs/design/10 §5.2"],
    }

    def finish_incomplete(reason: str, *, exit_code: int = 4) -> dict[str, Any]:
        plan["status"] = "incomplete"
        plan["blocked_reason"] = reason
        plan_path = _write_plan(target_dir, plan)
        marker["quarantine_status"] = "incomplete"
        marker["last_plan"] = plan_path.as_posix()
        atomic_write_text(marker_path if not is_composite else _marker_path(control_root), json_dumps_pretty(marker), mode=0o600)
        return {"status": "incomplete", "reason": reason, "exit_code": exit_code, "plan": plan_path.as_posix(), "plan_doc": plan, "quarantined": True}

    # ---- locate control DB -------------------------------------------------
    db_path = Path(control_db) if control_db else control_root / "control-data" / "control.db"
    if not db_path.exists():
        plan["steps"].append({"name": "locate_control_db", "status": "blocked", "detail": f"control database not found at {db_path}"})
        return finish_incomplete(f"control database not found at {db_path}; control DB reconciliation is required before quarantine can be lifted", exit_code=4)

    # A marker file alone cannot authorize changes to an arbitrary database.
    try:
        with closing(sqlite3.connect(db_path.resolve().as_uri() + "?mode=ro", uri=True)) as verify_db:
            row = verify_db.execute(
                "SELECT restore_id,backup_id,quarantined FROM restore_state WHERE id=1"
            ).fetchone()
    except sqlite3.Error:
        row = None
    if row != (marker.get("restore_id"), marker.get("backup_id"), 1):
        return finish_incomplete("control database does not match the active restore quarantine")

    # ---- admin password ----------------------------------------------------
    if not steps.get("keys_rotated") and (not admin_password or len(admin_password) < 12):
        plan["steps"].append({"name": "admin_credential", "status": "blocked", "detail": "a new admin password (>=12 chars) is required"})
        return finish_incomplete("new admin password required (--admin-password-env VAR, --admin-password-stdin or --admin-password)", exit_code=2)

    # ---- step 1: rotate keys + admin verifier ------------------------------
    key_report: dict[str, Any] = {}
    if not steps.get("keys_rotated"):
        try:
            key_report = _rotate_offline_keys(control_root, now=now, admin_password=admin_password or "", rotate_admin=True, with_totp=with_totp)
        except MeshctlError as exc:
            plan["steps"].append({"name": "rotate_keys", "status": "failed", "detail": exc.message})
            return finish_incomplete(f"key rotation failed: {exc.message}", exit_code=4)
        steps["keys_rotated"] = True
        marker["steps"] = steps
        marker["rotated_keys"] = {p: {"kid": v["kid"], "fingerprint": v["fingerprint"]} for p, v in key_report["new_keys"].items()}
        # persist resume marker before touching the DB
        atomic_write_text(_marker_path(control_root), json_dumps_pretty(marker), mode=0o600)
        plan["steps"].append({
            "name": "rotate_keys",
            "status": "done",
            "detail": "new target-authority, host-policy, password-ticket, audit-archive keys and instance master key; old private keys moved to quarantine/retired-secrets; admin verifier replaced; egress tokens/ops token rotated",
            "new_keys": marker["rotated_keys"],
            "admin_verifier_rotated": key_report["admin_verifier_rotated"],
            "totp_rotated": key_report["totp_rotated"],
        })
    else:
        plan["steps"].append({"name": "rotate_keys", "status": "already_done_from_resume_marker"})

    # ---- step 2: database reconciliation -----------------------------------
    if not steps.get("db_reconciled"):
        new_keys_for_db: dict[str, dict[str, Any]] = {}
        for purpose in SIGNING_PURPOSES:
            entry = _active_signing_entry(control_root, purpose)
            if entry:
                new_keys_for_db[purpose] = {
                    "kid": entry["kid"],
                    "public_key": entry["public_key"],
                    "fingerprint": entry.get("fingerprint", ""),
                    "not_before": entry.get("not_before"),
                    "not_after": entry.get("not_after"),
                }
        if set(new_keys_for_db) != set(SIGNING_PURPOSES):
            plan["steps"].append({"name": "db_reconcile", "status": "failed", "detail": "no active signing keys found after rotation"})
            return finish_incomplete("new signing keys not found in manifest after rotation", exit_code=4)
        db_report = _db_reconcile(db_path, new_keys=new_keys_for_db, now=now)
        plan["steps"].append({
            "name": "db_reconcile",
            "status": "done" if db_report["ok"] else "failed",
            "actions": db_report.get("actions", {}),
            "warnings": db_report.get("warnings", []),
            "problems": db_report.get("problems", []),
        })
        if not db_report["ok"]:
            return finish_incomplete("database reconciliation failed: " + "; ".join(db_report.get("problems", []) or ["unknown sqlite failure"]), exit_code=4)
        steps["db_reconciled"] = True
        marker["steps"] = steps
        marker["db_actions"] = db_report.get("actions", {})
        atomic_write_text(_marker_path(control_root), json_dumps_pretty(marker), mode=0o600)
    else:
        plan["steps"].append({"name": "db_reconcile", "status": "already_done_from_resume_marker"})

    # ---- step 3: Headscale node reconciliation -----------------------------
    if not steps.get("headscale_reconciled"):
        api_key = headscale_api_key
        key_file = Path(headscale_api_key_file) if headscale_api_key_file else control_root / "secrets" / "headscale.api_key"
        if api_key is None and key_file.exists():
            lines = [ln.strip() for ln in key_file.read_text(encoding="ascii").splitlines() if ln.strip()]
            api_key = lines[0] if lines else None
        if not api_key:
            plan["steps"].append({"name": "headscale_reconcile", "status": "blocked", "detail": f"Headscale API key not available at {key_file}"})
            return finish_incomplete("Headscale node reconciliation requires the Headscale loopback API and API key; quarantine stays active", exit_code=4)
        hs_report = _headscale_reconcile(base_url=headscale_url, api_key=api_key, confirm_nodes=list(confirm_nodes or []), transport=transports)
        plan["steps"].append({"name": "headscale_reconcile", "status": "done" if hs_report["ok"] else "failed", "detail": hs_report})
        if not hs_report["ok"]:
            return finish_incomplete("Headscale node reconciliation failed: " + str(hs_report.get("error") or hs_report.get("kept_unconfirmed_error")), exit_code=4)
        steps["headscale_reconciled"] = True
        marker["steps"] = steps
        marker["headscale"] = {"confirmed": hs_report.get("confirmed", []), "deleted": hs_report.get("deleted", [])}
        atomic_write_text(_marker_path(control_root), json_dumps_pretty(marker), mode=0o600)
    else:
        plan["steps"].append({"name": "headscale_reconcile", "status": "already_done_from_resume_marker"})

    # ---- step 4: lift quarantine (only after all steps committed) ----------
    reconciliation = {
        "restore_id": marker.get("restore_id"),
        "backup_id": marker.get("backup_id"),
        "reconciled_at": isoformat_z(now),
        "keys_rotated": True,
        "db_actions": marker.get("db_actions", {}),
        "headscale": marker.get("headscale", {}),
        "steps": steps,
    }
    lifted_db = False
    conn = sqlite3.connect(str(db_path), timeout=15)
    try:
        tables = _tables(conn)
        if "restore_state" in tables:
            cols = _columns(conn, "restore_state")
            sets = ["quarantined=0"]
            vals: list[Any] = []
            if "reconciled_at" in cols:
                sets.append("reconciled_at=?")
                vals.append(_db_time(conn, "restore_state", "reconciled_at", now))
            if "reconciliation_json" in cols:
                sets.append("reconciliation_json=?")
                vals.append(json.dumps(reconciliation, sort_keys=True))
            if "manifest_json" in cols:
                pass
            with conn:
                cur = conn.execute(
                    f"UPDATE restore_state SET {', '.join(sets)} WHERE id=1 AND quarantined=1 AND restore_id=? AND backup_id=?",
                    [*vals, marker["restore_id"], marker["backup_id"]],
                )
                lifted_db = cur.rowcount > 0
            if not lifted_db:
                plan["steps"].append({"name": "lift_quarantine", "status": "blocked", "detail": "restore_state row id=1 missing; cannot lift quarantine in database"})
                return finish_incomplete("restore_state row is missing; cannot lift quarantine", exit_code=4)
            plan["steps"].append({"name": "lift_quarantine", "status": "done", "detail": "restore_state.quarantined=0"})
        else:
            return finish_incomplete("restore_state missing. Quarantine remains in effect")
    finally:
        conn.close()

    marker["quarantined"] = False
    marker["reconciled_at"] = isoformat_z(now)
    marker["steps"] = steps
    marker["reconciliation"] = reconciliation
    plan["status"] = "reconciled"
    plan["completed_at"] = isoformat_z(now)
    plan["new_keys"] = marker.get("rotated_keys", {})
    plan["db_actions"] = marker.get("db_actions", {})
    plan_path = _write_plan(target_dir, plan)
    marker["plan"] = plan_path.as_posix()
    atomic_write_text(_marker_path(control_root), json_dumps_pretty(marker), mode=0o600)

    # ---- composite: reconcile egress node marker and propagate tokens ------
    if is_composite:
        egress_root = target_dir / "nodes" / "egress"
        egress_marker_path = _marker_path(egress_root)
        if egress_marker_path.exists():
            em = json.loads(egress_marker_path.read_text(encoding="utf-8"))
            # propagate rotated tokens/secret to the egress node root so it can re-register
            for name in ("egress.service_token", "egress.metrics_token"):
                src = control_root / "secrets" / "egress" / name
                dst = egress_root / "secrets" / "egress" / name
                if src.exists():
                    ensure_dir(dst.parent, mode=0o700)
                    atomic_write_text(dst, src.read_text(encoding="ascii"), mode=0o400)
            src_stats = control_root / "secrets" / "egress-proxy" / "stats.secret"
            dst_stats = egress_root / "secrets" / "egress-proxy" / "stats.secret"
            if src_stats.exists():
                ensure_dir(dst_stats.parent, mode=0o750)
                atomic_write_text(dst_stats, src_stats.read_text(encoding="ascii"), mode=0o440)
            em["quarantined"] = False
            em["reconciled_at"] = isoformat_z(now)
            em["note"] = "egress node marker reconciled with control node; rotate egress TLS pairs via egress-ctl staged-pin flow and re-register with a fresh join token before serving"
            em["steps"] = {"egress_tls_renewal_pending": True}
            atomic_write_text(egress_marker_path, json_dumps_pretty(em), mode=0o600)
            plan["egress_node"] = {"marker": egress_marker_path.as_posix(), "quarantined": False, "egress_tls_renewal_pending": True}
            _write_plan(target_dir, plan)
        # update the composite root marker too, so operators see the whole restore as reconciled
        root_marker_path = _marker_path(target_dir)
        if root_marker_path.exists():
            rm = json.loads(root_marker_path.read_text(encoding="utf-8"))
            rm["quarantined"] = False
            rm["reconciled_at"] = isoformat_z(now)
            rm["plan"] = plan_path.as_posix()
            rm["note"] = "composite restore reconciled by meshctl restore --quarantine; egress TLS renewal and re-registration remain manual follow-ups"
            atomic_write_text(root_marker_path, json_dumps_pretty(rm), mode=0o600)

    result = {
        "status": "reconciled",
        "quarantined": False,
        "target_dir": target_dir.as_posix(),
        "plan": plan_path.as_posix(),
        "plan_doc": plan,
        "restore_id": marker.get("restore_id"),
        "backup_id": marker.get("backup_id"),
        "new_keys": marker.get("rotated_keys", {}),
        "db_actions": marker.get("db_actions", {}),
        "headscale": marker.get("headscale", {}),
        "db_quarantine_lifted": lifted_db,
    }
    if key_report.get("totp_provisioning_uri"):
        result["totp_provisioning_uri"] = key_report["totp_provisioning_uri"]
    return result


def _active_signing_entry(control_root: Path, purpose: str) -> dict[str, Any] | None:
    manifest = load_manifest(control_root / "secrets")
    for entry in manifest.get("keys", []):
        if isinstance(entry, dict) and entry.get("purpose") == purpose and entry.get("status") == "active":
            return entry
    return None
