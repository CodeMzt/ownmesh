"""Host-side backup helper: ops freeze client, encrypted archives, signed manifests, restore.

Archive format v1 (explicit, documented):
  ciphertext file = b"OMBK1\\0" || nonce(12) || AES-256-GCM(key, plaintext=tar.gz, aad)
  aad = UTF8("OwnMesh backup v1\\n" + backup_id + "\\n" + node)
  plaintext = gzip-compressed tar of {metadata.json, control-data/..., secrets/..., ...}
  key = 32 bytes from host backup-encryption.key (43-char base64url text, 0400)
  manifest = canonical JSON metadata with artifacts[] holding ciphertext name/size/SHA-256
  signature = detached JSON {kid, algorithm:"ed25519", signature:b64u} over canonical_json(manifest)

The helper never decrypts during `verify`, never puts secrets into logs, and never ships the
backup signing key or encryption key inside archives. Unlike the design's age recipient flow,
this M0.5 helper uses a symmetric key file that must be copied offline; the manifest records
crypto="aes-256-gcm-v1" explicitly so formats are not confused.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import shlex
import shutil
import sqlite3
import subprocess
import tarfile
import tempfile
import time
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import quote

import httpx
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import __version__
from . import backup_session as _session
from .keys import (
    KeyRecord,
    b64u_decode,
    ed25519_sign_b64u,
    ed25519_verify_b64u,
    load_ed25519_private,
    public_from_seed,
    read_ed25519_seed,
    read_token_lines,
    key_fingerprint,
)
from .util import (
    MeshctlError,
    atomic_write_bytes,
    atomic_write_text,
    b64u_encode,
    canonical_bytes,
    canonical_json,
    ensure_dir,
    isoformat_z,
    json_dumps_pretty,
    now_utc,
    parse_iso8601,
    random_hex,
    read_json,
    sha256_bytes,
    sha256_hex,
    try_chmod,
)

ARCHIVE_MAGIC = b"OMBK1\0"
BACKUP_FORMAT_VERSION = 1
# Alembic revisions are opaque identifiers. Only map revisions actually
# shipped by the control plane. Legacy numeric v1 manifests remain readable.
# Keep in sync with the shipped control-plane Alembic heads so backup/restore
# schema-version checks can validate the current database revision.
CONTROL_REVISIONS = {
    1: "0001_initial",
    2: "0002_traffic",
    3: "0003_host_key_overlap",
    4: "0004_authority_overlap",
}
CURRENT_SCHEMA_VERSION = max(CONTROL_REVISIONS)
DEFAULT_OPS_URL = "http://127.0.0.1:8003"
BACKUP_LOCK_NAME = ".backup.lock"
ENCRYPTION_KEY_NAME = "backup-encryption.key"
BACKUP_KEY_PREFIX = "backup-signing-"
SENSITIVE_TREE_NAMES = {"backup-encryption.key"}


# ---------------------------------------------------------------------------
# ops client (freeze/thaw/join-token)
# ---------------------------------------------------------------------------

class OpsError(MeshctlError):
    def __init__(self, message: str, *, code: str = "OPS000", hint: str = "", exit_code: int = 1, status: int | None = None, error_code: str | None = None, retry_after: str | None = None):
        super().__init__(message, code=code, hint=hint, exit_code=exit_code)
        self.status = status
        self.error_code = error_code
        self.retry_after = retry_after


class MaintenanceClient:
    """Loopback ops client: POST /ops/v1/maintenance/freeze|thaw + egress join-tokens."""

    def __init__(
        self,
        *,
        base_url: str = DEFAULT_OPS_URL,
        token: str | None = None,
        token_file: Path | None = None,
        timeout: float = 15.0,
        transport: httpx.BaseTransport | None = None,
    ):
        if token is None:
            if token_file is None:
                raise OpsError("ops bearer token or token file is required", code="OPS001", exit_code=2)
            lines = read_token_lines(Path(token_file))
            if not lines:
                raise OpsError(f"ops token file {token_file} is empty", code="OPS001")
            token = lines[0]
        self.base_url = base_url.rstrip("/")
        self._token = token
        self.timeout = timeout
        self._transport = transport

    def _client(self) -> httpx.Client:
        kwargs: dict[str, Any] = {"base_url": self.base_url, "timeout": self.timeout, "trust_env": False}
        if self._transport is not None:
            kwargs["transport"] = self._transport
        return httpx.Client(**kwargs)

    def _request(self, method: str, path: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        headers = {"Authorization": f"Bearer {self._token}", "Accept": "application/json"}
        if payload is not None:
            headers["Content-Type"] = "application/json"
        try:
            with self._client() as client:
                resp = client.request(method, path, json=payload, headers=headers)
        except httpx.HTTPError as exc:
            raise OpsError(f"control ops endpoint unreachable at {self.base_url}{path}: {exc}", code="OPS503", hint="ensure control-plane is running and ops_bind listens on loopback 127.0.0.1:8003") from exc
        if resp.status_code == 401:
            raise OpsError("ops bearer token rejected (401 service_auth_failed)", code="OPS401", status=401, error_code="service_auth_failed")
        try:
            body = resp.json() if resp.content else {}
        except ValueError:
            body = {}
        if resp.status_code == 409:
            err = body.get("code") if isinstance(body, dict) else None
            raise OpsError(f"ops conflict (409 {err or 'conflict'}): {body}", code="OPS409", status=409, error_code=err)
        if resp.status_code == 503:
            err = body.get("code") if isinstance(body, dict) else None
            ra = resp.headers.get("Retry-After")
            raise OpsError(f"ops unavailable or maintenance in progress (503 {err or 'maintenance_in_progress'}): {body}", code="OPS503", status=503, error_code=err or "maintenance_in_progress", retry_after=ra, hint="mutations return 503 maintenance_in_progress while another freeze is active; retry after Retry-After or abort the other helper")
        if resp.status_code >= 400:
            err = body.get("code") if isinstance(body, dict) else None
            raise OpsError(f"ops request failed ({resp.status_code} {err or ''}): {body}", code="OPS400", status=resp.status_code, error_code=err)
        if not isinstance(body, dict):
            raise OpsError("ops endpoint returned a non-object JSON body", code="OPS500")
        return body

    def freeze(self, freeze_id: str, ttl_s: int | None = None) -> dict[str, Any]:
        if not _is_hex32(freeze_id):
            raise OpsError("freeze_id must be 32 lowercase hex characters", code="OPS001", exit_code=2)
        payload: dict[str, Any] = {"freeze_id": freeze_id}
        if ttl_s is not None:
            if not (60 <= int(ttl_s) <= 600):
                raise OpsError("ttl_s must be 60-600", code="OPS001", exit_code=2)
            payload["ttl_s"] = int(ttl_s)
        body = self._request("POST", "/ops/v1/maintenance/freeze", payload)
        missing = [k for k in ("freeze_id", "expires_at", "inventory_rev", "high_water") if k not in body]
        if missing:
            raise OpsError(f"freeze response missing fields {missing}", code="OPS500")
        if body.get("freeze_id") != freeze_id:
            raise OpsError("freeze response freeze_id mismatch", code="OPS500")
        return body

    def thaw(self, freeze_id: str) -> dict[str, Any]:
        return self._request("POST", "/ops/v1/maintenance/thaw", {"freeze_id": freeze_id})

    def join_token(self, ttl_s: int | None = None) -> dict[str, Any]:
        payload: dict[str, Any] = {}
        if ttl_s is not None:
            payload["ttl_s"] = int(ttl_s)
        body = self._request("POST", "/ops/v1/egress/join-tokens", payload)
        if "token" not in body:
            raise OpsError("join-token response missing token", code="OPS500")
        return body


def _is_hex32(text: str) -> bool:
    return isinstance(text, str) and len(text) == 32 and all(c in "0123456789abcdef" for c in text)


def _is_hex64(text: str) -> bool:
    return isinstance(text, str) and len(text) == 64 and all(c in "0123456789abcdef" for c in text)


# ---------------------------------------------------------------------------
# small helpers
# ---------------------------------------------------------------------------

def _split_cmd(cmd: str) -> list[str]:
    return shlex.split(cmd, posix=(os.name != "nt"))


def _run_hook(cmd: str, *, timeout: float = 60.0) -> None:
    try:
        argv = [part.strip('"') if os.name == "nt" else part for part in _split_cmd(cmd)]
    except Exception:  # noqa: BLE001
        argv = None
    if argv is None:
        raise MeshctlError("hook command is invalid", code="BAK010", exit_code=2)
    if not argv:
        raise MeshctlError("empty hook command", code="BAK010", exit_code=2)
    timed_out = False
    failed_to_start = False
    proc: subprocess.CompletedProcess[Any] | None = None
    try:
        proc = subprocess.run(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired:
        timed_out = True
    except Exception:  # noqa: BLE001
        failed_to_start = True
    if timed_out:
        raise MeshctlError("hook command timed out", code="BAK010", exit_code=1)
    if failed_to_start or proc is None:
        raise MeshctlError("hook command failed to start", code="BAK010", exit_code=1)
    if proc.returncode != 0:
        raise MeshctlError("hook command failed", code="BAK010", exit_code=1)


def _sqlite_uri(path: Path, mode: str = "ro") -> str:
    return Path(path).resolve().as_uri() + f"?mode={mode}"


def sqlite_integrity(db_path: Path) -> str:
    conn = sqlite3.connect(_sqlite_uri(db_path), uri=True, timeout=10)
    try:
        row = conn.execute("PRAGMA integrity_check").fetchone()
        return str(row[0]) if row else "unknown"
    finally:
        conn.close()


def sqlite_snapshot(src: Path, dst: Path) -> dict[str, Any]:
    """Consistent SQLite online backup API snapshot into dst; verifies integrity."""
    src = Path(src)
    dst = Path(dst)
    if not src.exists():
        raise MeshctlError(f"sqlite database not found: {src}", code="BAK011")
    dst.parent.mkdir(parents=True, exist_ok=True)
    if dst.exists():
        dst.unlink()
    src_conn = sqlite3.connect(_sqlite_uri(src, "ro"), uri=True, timeout=15)
    dst_conn = sqlite3.connect(str(dst))
    try:
        src_conn.backup(dst_conn)
        dst_conn.commit()
        integrity = str(dst_conn.execute("PRAGMA integrity_check").fetchone()[0])
    finally:
        dst_conn.close()
        src_conn.close()
    if integrity != "ok":
        raise MeshctlError(f"restored snapshot failed PRAGMA integrity_check: {integrity}", code="BAK012")
    return {"integrity": integrity, "size": dst.stat().st_size, "sha256": sha256_hex(dst.read_bytes())}


def _schema_number(version: Any) -> int:
    """Accept only exact shipped revision IDs and legacy integer manifests."""
    if type(version) is int and (version == 0 or version in CONTROL_REVISIONS):
        return version
    for number, revision in CONTROL_REVISIONS.items():
        if version == revision:
            return number
    raise MeshctlError("unsupported or newer control schema_version", code="BAK074")


def _check_revision(version: Any, meta: dict[str, Any]) -> None:
    actual = meta.get("alembic_version")
    if actual is None or _schema_number(version) != _schema_number(actual):
        raise MeshctlError("control database revision differs from the backup schema_version", code="BAK074")


def db_metadata(db_path: Path) -> dict[str, Any]:
    """Best-effort metadata from a control database (tolerates absent/partial schemas)."""
    meta: dict[str, Any] = {"settings": {}, "schema_version": None, "high_water": {"subjects": {}, "targets": {}}}
    try:
        conn = sqlite3.connect(_sqlite_uri(db_path), uri=True, timeout=10)
    except sqlite3.Error:
        return meta
    try:
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "alembic_version" in tables:
            try:
                rows = conn.execute("SELECT version_num FROM alembic_version LIMIT 2").fetchall()
                if len(rows) != 1:
                    raise MeshctlError("expected one control database revision", code="BAK074")
                meta["alembic_version"] = str(rows[0][0])
                meta["schema_version"] = _schema_number(meta["alembic_version"])
            except sqlite3.Error:
                pass
        if "settings" in tables:
            try:
                for key, value in conn.execute("SELECT key, value FROM settings"):
                    try:
                        parsed = json.loads(value) if isinstance(value, (str, bytes)) else value
                    except (json.JSONDecodeError, TypeError):
                        parsed = value
                    meta["settings"][str(key)] = parsed
            except sqlite3.Error:
                pass
        if "subject_inventory_state" in tables:
            try:
                for subject, seq in conn.execute("SELECT subject_device_id, last_sequence FROM subject_inventory_state"):
                    meta["high_water"]["subjects"][str(subject)] = int(seq)
            except sqlite3.Error:
                pass
        if "targets" in tables:
            try:
                for target_id, rev in conn.execute("SELECT device_id, certificate_revision FROM targets"):
                    meta["high_water"]["targets"][str(target_id)] = int(rev)
            except sqlite3.Error:
                pass
    finally:
        conn.close()
    return meta


def encryption_key_path(backup_key_dir: Path) -> Path:
    return Path(backup_key_dir) / ENCRYPTION_KEY_NAME


def read_encryption_key(path: Path) -> bytes:
    data = Path(path).read_bytes()
    if len(data) == 32:
        return data
    try:
        key = b64u_decode(data.decode("ascii").strip())
    except (ValueError, UnicodeDecodeError) as exc:
        raise MeshctlError(f"backup encryption key {path} is not 32 raw bytes or 43-char base64url", code="BAK020") from exc
    if len(key) != 32:
        raise MeshctlError(f"backup encryption key {path} must be 32 bytes, got {len(key)}", code="BAK020")
    return key


def ensure_encryption_key(backup_key_dir: Path, explicit: Path | None, *, apply: bool) -> tuple[Path, bool]:
    path = Path(explicit) if explicit else encryption_key_path(backup_key_dir)
    if path.exists():
        read_encryption_key(path)
        return path, False
    if explicit is not None or not apply:
        raise MeshctlError(f"backup encryption key not found: {path}", code="BAK020", hint="run `meshctl backup init-key --backup-key-dir <dir>` or pass --encryption-key")
    ensure_dir(path.parent, mode=0o700, uid=0 if os.name != "nt" and os.geteuid() == 0 else None, gid=0 if os.name != "nt" and os.geteuid() == 0 else None)
    atomic_write_text(path, b64u_encode(os.urandom(32)) + "\n", mode=0o400, uid=0 if os.name != "nt" and os.geteuid() == 0 else None, gid=0 if os.name != "nt" and os.geteuid() == 0 else None)
    return path, True


def _aad(backup_id: str, node: str) -> bytes:
    return f"OwnMesh backup v1\n{backup_id}\n{node}".encode("utf-8")


def encrypt_blob(key: bytes, plaintext: bytes, *, backup_id: str, node: str) -> bytes:
    nonce = os.urandom(12)
    ct = AESGCM(key).encrypt(nonce, plaintext, _aad(backup_id, node))
    return ARCHIVE_MAGIC + nonce + ct


def decrypt_blob(key: bytes, blob: bytes, *, backup_id: str, node: str) -> bytes:
    if not blob.startswith(ARCHIVE_MAGIC) or len(blob) < len(ARCHIVE_MAGIC) + 12 + 16:
        raise MeshctlError("backup artifact has an invalid header or is truncated", code="BAK021")
    nonce = blob[len(ARCHIVE_MAGIC): len(ARCHIVE_MAGIC) + 12]
    ct = blob[len(ARCHIVE_MAGIC) + 12:]
    try:
        return AESGCM(key).decrypt(nonce, ct, _aad(backup_id, node))
    except InvalidTag as exc:
        raise MeshctlError("backup artifact failed AEAD authentication (wrong key, wrong backup_id/node, or tampering)", code="BAK022") from exc


# ---------------------------------------------------------------------------
# signing keys and manifest signature
# ---------------------------------------------------------------------------

def _backup_signing_public_key(backup_key_dir: Path, kid: str | None = None) -> tuple[str, str] | None:
    """Resolve (kid, public_key b64u) from host-side .pub.json files or .key files."""
    d = Path(backup_key_dir)
    if not d.is_dir():
        return None
    pubs: list[tuple[str, str]] = []
    for pub_file in sorted(d.glob(f"{BACKUP_KEY_PREFIX}*.pub.json")):
        try:
            doc = json.loads(pub_file.read_text(encoding="utf-8"))
            if isinstance(doc, dict) and doc.get("kid") and doc.get("public_key"):
                pubs.append((str(doc["kid"]), str(doc["public_key"])))
        except (OSError, json.JSONDecodeError):
            continue
    if kid:
        for k, p in pubs:
            if k == kid:
                return k, p
    for key_file in sorted(d.glob(f"{BACKUP_KEY_PREFIX}*.key")):
        try:
            pub = b64u_encode(public_from_seed(read_ed25519_seed(key_file)))
        except (OSError, ValueError, MeshctlError):
            continue
        if kid is None or key_file.stem == kid:
            return key_file.stem, pub
    if not kid and len(pubs) == 1:
        return pubs[0]
    return None


def _find_backup_signing_key(backup_key_dir: Path, explicit: Path | None = None) -> Path:
    if explicit is not None:
        if not Path(explicit).exists():
            raise MeshctlError(f"backup signing key not found: {explicit}", code="BAK030")
        return Path(explicit)
    d = Path(backup_key_dir)
    candidates = sorted(d.glob(f"{BACKUP_KEY_PREFIX}*.key"), key=lambda p: p.stat().st_mtime, reverse=True) if d.is_dir() else []
    if not candidates:
        raise MeshctlError(f"no {BACKUP_KEY_PREFIX}<kid>.key found in {d}", code="BAK030", hint="run meshctl bootstrap --apply or pass --signing-key")
    if len(candidates) > 1:
        # prefer newest; operators keep old public keys offline for verification, private keys can be archived
        pass
    return candidates[0]


def sign_manifest(manifest: dict[str, Any], signing_key_path: Path) -> dict[str, Any]:
    seed = read_ed25519_seed(signing_key_path)
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    priv = Ed25519PrivateKey.from_private_bytes(seed)
    kid = signing_key_path.name[: -len(".key")] if signing_key_path.name.endswith(".key") else signing_key_path.stem
    sig = ed25519_sign_b64u(priv, canonical_bytes(manifest))
    return {"kid": kid, "algorithm": "ed25519", "canonical_json": "rfc8785-style-v1", "signature": sig}


def _load_public_key_b64u(path: Path) -> str:
    raw = Path(path).read_bytes()
    try:
        doc = json.loads(raw.decode("utf-8"))
        if isinstance(doc, dict) and doc.get("public_key"):
            return str(doc["public_key"])
    except (UnicodeDecodeError, json.JSONDecodeError):
        pass
    text = raw.decode("ascii", errors="ignore").strip()
    if len(text) == 43:
        b64u_decode(text)
        return text
    if len(raw) == 32:
        return b64u_encode(raw)
    raise MeshctlError(f"cannot read backup public key from {path}", code="BAK031")


def verify_manifest_signature(
    manifest: dict[str, Any],
    signature_doc: dict[str, Any],
    *,
    public_key_b64u: str | None = None,
    public_key_file: Path | None = None,
    signing_key_file: Path | None = None,
    backup_key_dir: Path | None = None,
) -> tuple[bool, str, str]:
    """Returns (ok, message, kid). Verifies Ed25519 over canonical_json(manifest) only."""
    if not isinstance(signature_doc, dict) or signature_doc.get("algorithm") != "ed25519" or not signature_doc.get("signature") or not signature_doc.get("kid"):
        return False, "malformed signature document", ""
    kid = str(signature_doc["kid"])
    sig = str(signature_doc["signature"])
    candidates: list[tuple[str, str]] = []
    if public_key_b64u:
        candidates.append((kid, public_key_b64u))
    if public_key_file:
        candidates.append((kid, _load_public_key_b64u(public_key_file)))
    if signing_key_file:
        pub = b64u_encode(public_from_seed(read_ed25519_seed(signing_key_file)))
        candidates.append((kid, pub))
    if backup_key_dir:
        resolved = _backup_signing_public_key(Path(backup_key_dir), kid)
        if resolved:
            candidates.append(resolved)
        elif not candidates:
            # If none of the pinned keys matches this kid, fail with a clear message.
            return False, f"no pinned backup signing public key for kid {kid} in {backup_key_dir}", kid
    if not candidates:
        # try alongside the manifest's backup key dir? handled by caller; default host dir
        resolved = _backup_signing_public_key(Path("/etc/ownmesh"), kid)
        if resolved:
            candidates.append(resolved)
    if not candidates:
        return False, "no backup signing public key supplied (use --public-key-file, --public-key or --backup-key-dir)", kid
    for cand_kid, pub in candidates:
        if cand_kid != kid:
            continue
        if ed25519_verify_b64u(pub, canonical_bytes(manifest), sig):
            return True, "signature verified", kid
    return False, f"signature verification failed for kid {kid}", kid


def _sibling_name(value: Any) -> bool:
    return (isinstance(value, str) and value not in ("", ".", "..")
            and not any(ch in value for ch in ("/", "\\", ":", "\0"))
            and ".." not in value)


def _required_manifest_fields(manifest: Any) -> list[str]:
    problems: list[str] = []
    if not isinstance(manifest, dict):
        return ["manifest is not a JSON object"]
    required = ["backup_id", "created_at", "format_version", "schema_version", "artifacts"]
    for key in required:
        if key not in manifest:
            problems.append(f"manifest missing required field {key}")
    if manifest.get("format_version") != BACKUP_FORMAT_VERSION:
        problems.append(f"unsupported manifest format_version {manifest.get('format_version')!r}")
    if not _is_hex32(str(manifest.get("backup_id", ""))):
        problems.append("backup_id is not 32 lowercase hex")
    artifacts = manifest.get("artifacts", [])
    if manifest.get("kind") != "node" or manifest.get("node") not in ("single-host", "control", "egress"):
        problems.append("invalid backup node")
    if not isinstance(artifacts, list) or len(artifacts) != 1:
        problems.append("a node manifest must contain exactly one archive")
    else:
        for i, art in enumerate(artifacts):
            if not isinstance(art, dict):
                problems.append(f"artifacts[{i}] is not an object")
                continue
            for key in ("name", "size", "sha256"):
                if key not in art:
                    problems.append(f"artifacts[{i}] missing {key}")
            if not isinstance(art.get("size"), int) or art.get("size", -1) < 0:
                problems.append(f"artifacts[{i}].size is not a non-negative integer")
            if not _is_hex64(str(art.get("sha256", ""))):
                problems.append(f"artifacts[{i}].sha256 is not 64 lowercase hex")
            if not _sibling_name(art.get("name")):
                problems.append(f"artifacts[{i}].name must be a plain file name")
    return problems


def verify_manifest_file(
    manifest_path: Path,
    *,
    public_key_b64u: str | None = None,
    public_key_file: Path | None = None,
    signing_key_file: Path | None = None,
    backup_key_dir: Path | None = None,
    artifact_dir: Path | None = None,
    _seen: set[str] | None = None,
) -> dict[str, Any]:
    """Verify manifest signature + ciphertext hash/size (no decryption). Supports composites."""
    manifest_path = Path(manifest_path)
    manifest_path = manifest_path.absolute()
    result: dict[str, Any] = {"ok": False, "manifest": manifest_path.as_posix(), "errors": [], "warnings": [], "artifacts": [], "nodes": {}}
    if not manifest_path.is_file() or manifest_path.is_symlink():
        result["errors"].append(f"manifest not found: {manifest_path}")
        return result
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        result["errors"].append(f"cannot parse manifest JSON: {exc}")
        return result
    sig_path = manifest_path.with_name(manifest_path.name + ".sig")
    if not sig_path.is_file() or sig_path.is_symlink():
        result["errors"].append(f"detached signature not found: {sig_path}")
        return result
    try:
        sig_doc = json.loads(sig_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        result["errors"].append(f"cannot parse signature: {exc}")
        return result
    if not isinstance(manifest, dict):
        result["errors"].append("manifest is not a JSON object")
        return result
    if manifest.get("kind") == "composite":
        ok, msg, kid = verify_manifest_signature(manifest, sig_doc, public_key_b64u=public_key_b64u, public_key_file=public_key_file, signing_key_file=signing_key_file, backup_key_dir=backup_key_dir)
        result["signature"] = {"ok": ok, "message": msg, "kid": kid}
        if not ok:
            result["errors"].append(msg)
            return result
        nodes = manifest.get("nodes")
        if (_seen or not isinstance(nodes, dict) or set(nodes) != {"control", "egress"}
                or manifest.get("format_version") != BACKUP_FORMAT_VERSION
                or not _is_hex32(manifest.get("backup_id"))):
            result["errors"].append("expected one control and one egress node in a single composite")
            return result
        seen = _seen or set()
        node_manifests: dict[str, Path] = {}
        for node, entry in nodes.items():
            if not isinstance(entry, dict) or not entry.get("manifest"):
                result["errors"].append(f"composite node {node} missing manifest reference")
                continue
            node_manifest_rel = str(entry["manifest"])
            if not _sibling_name(entry["manifest"]):
                result["errors"].append(f"composite node {node} manifest must be a sibling file")
                continue
            node_manifest = manifest_path.parent / node_manifest_rel
            node_manifests[node] = node_manifest
            if node_manifest.as_posix() in seen:
                result["errors"].append(f"composite recursion detected at {node_manifest}")
                continue
            sub = verify_manifest_file(node_manifest, public_key_b64u=public_key_b64u, public_key_file=public_key_file, signing_key_file=signing_key_file, backup_key_dir=backup_key_dir, artifact_dir=artifact_dir, _seen=seen | {manifest_path.as_posix()})
            result["nodes"][node] = sub
            if not sub["ok"]:
                result["errors"].append(f"node {node}: verification failed")
                continue
            elif sub.get("node") != node:
                result["errors"].append(f"node {node}: role mismatch")
            elif sub.get("backup_id") != manifest.get("backup_id"):
                result["errors"].append(f"node {node}: backup_id mismatch ({sub.get('backup_id')} != {manifest.get('backup_id')})")
            if sha256_hex(node_manifest.read_bytes()) != entry.get("manifest_sha256"):
                result["errors"].append(f"node {node}: manifest sha256 mismatch")
            artifact = sub["artifacts"][0]
            if (entry.get("artifact"), entry.get("artifact_size"), entry.get("artifact_sha256")) != (
                artifact["name"], artifact["size"], artifact["sha256"]
            ):
                result["errors"].append(f"node {node}: artifact metadata mismatch")
        result["ok"] = not result["errors"]
        result["backup_id"] = manifest.get("backup_id")
        return result

    problems = _required_manifest_fields(manifest)
    result["errors"].extend(problems)
    ok, msg, kid = verify_manifest_signature(manifest, sig_doc, public_key_b64u=public_key_b64u, public_key_file=public_key_file, signing_key_file=signing_key_file, backup_key_dir=backup_key_dir)
    result["signature"] = {"ok": ok, "message": msg, "kid": kid}
    if not ok:
        result["errors"].append(msg)
    if result["errors"]:
        return result
    result["backup_id"] = manifest.get("backup_id")
    result["node"] = manifest.get("node")
    a_dir = Path(artifact_dir) if artifact_dir else manifest_path.parent
    for art in manifest.get("artifacts", []) if isinstance(manifest.get("artifacts"), list) else []:
        if not isinstance(art, dict):
            continue
        name = str(art.get("name", ""))
        path = a_dir / name
        entry: dict[str, Any] = {"name": name, "expected_size": art.get("size"), "expected_sha256": art.get("sha256"), "path": path.as_posix()}
        if not path.is_file() or path.is_symlink():
            entry["ok"] = False
            entry["error"] = "artifact file missing"
            result["errors"].append(f"artifact missing: {path}")
        else:
            with path.open("rb") as blob:
                entry["size"] = os.fstat(blob.fileno()).st_size
                entry["sha256"] = hashlib.file_digest(blob, "sha256").hexdigest()
            if entry["size"] != art.get("size"):
                entry["ok"] = False
                entry["error"] = f"size mismatch ({entry['size']} != {art.get('size')})"
                result["errors"].append(f"artifact {name}: size mismatch")
            elif entry["sha256"] != art.get("sha256"):
                entry["ok"] = False
                entry["error"] = "sha256 mismatch"
                result["errors"].append(f"artifact {name}: sha256 mismatch")
            else:
                entry["ok"] = True
        result["artifacts"].append(entry)
    result["ok"] = not result["errors"]
    result["manifest_obj"] = manifest
    return result


# ---------------------------------------------------------------------------
# snapshot tree collection
# ---------------------------------------------------------------------------

def _copy_regular_tree(src: Path, dst: Path, *, exclude_names: set[str] | None = None, manifest_list: list[dict[str, Any]] | None = None, logical_list: list[dict[str, Any]] | None = None, prefix: str = "") -> None:
    src = Path(src)
    if not os.path.lexists(src):
        return

    def is_link_or_junction(path: Path) -> bool:
        try:
            if path.is_symlink():
                return True
            is_junction = getattr(path, "is_junction", None)
            return bool(is_junction and is_junction())
        except OSError:
            return True

    if is_link_or_junction(src):
        raise MeshctlError(f"refusing to back up symlink or junction inside state tree: {src}", code="BAK040", hint="paths must be local regular files (design: no symlinks)")
    if not src.is_dir():
        return
    exclude = exclude_names or set()
    files: list[Path] = []

    def walk(directory: Path) -> None:
        try:
            with os.scandir(directory) as it:
                entries = sorted(list(it), key=lambda item: item.name)
        except OSError as exc:
            raise MeshctlError(f"cannot inspect state tree directory {directory}: {exc}", code="BAK040") from exc
        for entry in entries:
            path = Path(entry.path)
            rel = path.relative_to(src)
            if any(part in exclude for part in rel.parts):
                continue
            if is_link_or_junction(path):
                raise MeshctlError(
                    f"refusing to back up symlink or junction inside state tree: {path}",
                    code="BAK040",
                    hint="paths must be local regular files (design: no symlinks)",
                )
            if entry.is_dir(follow_symlinks=False):
                walk(path)
            elif entry.is_file(follow_symlinks=False):
                files.append(path)
            else:
                raise MeshctlError(f"refusing to back up non-regular file: {path}", code="BAK040")

    walk(src)
    for path in sorted(files):
        rel = path.relative_to(src)
        target = Path(dst) / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        data = path.read_bytes()
        target.write_bytes(data)
        try_chmod(target, path.stat().st_mode & 0o777)
        if manifest_list is not None:
            manifest_list.append({"path": f"{prefix}/{rel.as_posix()}", "size": len(data), "sha256": sha256_hex(data)})
        if logical_list is not None:
            # secrets are listed by name+size only (no hashes of secret material in the manifest)
            logical_list.append({"name": f"{prefix}/{rel.as_posix()}", "size": len(data), "kind": "secret", "hashed": False})


def _write_metadata(staging: Path, metadata: dict[str, Any]) -> None:
    atomic_write_text(staging / "metadata.json", json_dumps_pretty(metadata), mode=0o600)


def pack_and_encrypt(staging: Path, out_path: Path, key: bytes, *, backup_id: str, node: str, uid: int | None = None, gid: int | None = None) -> dict[str, Any]:
    with io.BytesIO() as archive:
        with tarfile.open(fileobj=archive, mode="w:gz") as tar:
            for path in sorted(staging.rglob("*")):
                if path.is_file():
                    info = tar.gettarinfo(str(path), arcname=path.relative_to(staging).as_posix())
                    info.uid = 0
                    info.gid = 0
                    info.uname = ""
                    info.gname = ""
                    with open(path, "rb") as fh:
                        tar.addfile(info, fh)
        plaintext = archive.getvalue()
    blob = encrypt_blob(key, plaintext, backup_id=backup_id, node=node)
    atomic_write_bytes(out_path, blob, mode=0o600, uid=uid, gid=gid)
    return {"name": out_path.name, "size": len(blob), "sha256": sha256_hex(blob), "plaintext_size": len(plaintext)}


# ---------------------------------------------------------------------------
# backup create
# ---------------------------------------------------------------------------

def _lock_acquire(backup_dir: Path, *, backup_id: str, node: str) -> Path:
    return _session.acquire_lock(backup_dir, backup_id=backup_id, node=node)


def _lock_release(lock: Path | None) -> None:
    _session.release_lock_path(lock)


def _resolve_control_db(args: dict[str, Any], state_root: Path) -> Path | None:
    explicit = args.get("control_db")
    if explicit:
        return Path(explicit)
    candidate = state_root / "volumes" / "control-data" / "control.db"
    return candidate if candidate.exists() else None


def _resolve_headscale_db(args: dict[str, Any], state_root: Path) -> Path | None:
    explicit = args.get("headscale_db")
    if explicit:
        return Path(explicit) if Path(explicit).exists() else None
    for name in ("state.sqlite", "db.sqlite"):
        candidate = state_root / "volumes" / "headscale-data" / name
        if candidate.exists():
            return candidate
    return None


def backup_create(
    *,
    backup_dir: Path,
    backup_key_dir: Path,
    state_root: Path,
    node: str = "single-host",
    ops_url: str = DEFAULT_OPS_URL,
    ops_token_file: Path | None = None,
    ops_token: str | None = None,
    freeze_ttl_s: int = 600,
    skip_freeze: bool = False,
    backup_id: str | None = None,
    control_db: Path | None = None,
    headscale_db: Path | None = None,
    headscale_quiesce_cmd: str | None = None,
    headscale_start_cmd: str | None = None,
    skip_headscale: bool = False,
    config_dir: Path | None = None,
    auth_secrets_dir: Path | None = None,
    secrets_dir: Path | None = None,
    egress_tls_dir: Path | None = None,
    egress_state_dir: Path | None = None,
    signing_key: Path | None = None,
    encryption_key: Path | None = None,
    transports: httpx.BaseTransport | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Freeze -> quiesce -> snapshot -> thaw -> encrypt -> manifest+sign. Returns report dict."""
    if node not in ("single-host", "control", "egress"):
        raise MeshctlError("node must be single-host, control, or egress", code="BAK001", exit_code=2)
    now = now or now_utc()
    if not (60 <= int(freeze_ttl_s) <= 600):
        raise MeshctlError("freeze ttl must be 60-600 seconds", code="BAK001", exit_code=2)
    backup_dir = Path(backup_dir)
    state_root = Path(state_root)
    backup_key_dir = Path(backup_key_dir)
    if backup_id is not None and not _is_hex32(backup_id):
        raise MeshctlError("--backup-id must be 32 lowercase hex", code="BAK001", exit_code=2)
    if node == "egress" and not skip_freeze and ops_token is None and ops_token_file is None:
        skip_freeze = True
    if skip_freeze and backup_id is None:
        raise MeshctlError("--skip-freeze requires --backup-id (shared backup_id for split composite backups)", code="BAK001", exit_code=2)
    backup_id = backup_id or random_hex(16)
    freeze_id = random_hex(16)
    quiesce_cmd = _session.normalize_command(headscale_quiesce_cmd)
    start_cmd = _session.normalize_command(headscale_start_cmd)
    secrets_dir = Path(secrets_dir) if secrets_dir else state_root / "secrets"
    auth_dir = Path(auth_secrets_dir) if auth_secrets_dir else state_root / "volumes" / "auth-secrets"
    cfg_dir = Path(config_dir) if config_dir else state_root / "config"
    tls_dir = Path(egress_tls_dir) if egress_tls_dir else state_root / "egress-tls"
    egress_state = Path(egress_state_dir) if egress_state_dir else state_root / "volumes" / "egress-state"
    token_file = Path(ops_token_file) if ops_token_file else secrets_dir / "ops.token"
    uid = 0 if os.name != "nt" and os.geteuid() == 0 else None

    # Never overwrite existing signed outputs, and never run a new backup while
    # an unfinished session journal exists (use `meshctl backup abort` first).
    _session.assert_no_active_record(backup_dir)
    _session.preflight_new_outputs(backup_dir, backup_id, node)

    enc_path, enc_created = ensure_encryption_key(backup_key_dir, encryption_key, apply=True)
    enc_key = read_encryption_key(enc_path)
    signing_key_path = _find_backup_signing_key(backup_key_dir, signing_key)

    lock = _lock_acquire(backup_dir, backup_id=backup_id, node=node)
    staging = backup_dir / f".staging-{backup_id}-{os.getpid()}"
    artifact_name = f"backup-{backup_id}-{node}.tar.gz.enc"
    artifact_path = backup_dir / artifact_name
    manifest_path = backup_dir / f"backup-{backup_id}-{node}.manifest.json"
    sig_path = manifest_path.with_name(manifest_path.name + ".sig")
    report: dict[str, Any] = {
        "backup_id": backup_id,
        "node": node,
        "artifact": None,
        "manifest": None,
        "signature": None,
        "freeze": None,
        "thaw": None,
        "warnings": [],
        "encryption_key_created": enc_created,
        "encryption_key": enc_path.as_posix(),
        "signing_kid": signing_key_path.stem,
        "steps": {},
    }
    frozen = False
    client: MaintenanceClient | None = None
    quiesce_attempted = False
    headscale_started = False
    original_error: Exception | None = None
    cleanup_failed = False
    published = False
    created_artifact = False
    created_manifest = False
    created_sig = False
    session_written = False
    journal: dict[str, Any] = {}
    try:
        journal = _session.new_session(
            backup_id=backup_id,
            node=node,
            freeze_id=freeze_id,
            state_root=state_root,
            ops_url=ops_url,
            start_cmd=start_cmd,
            quiesce_required=bool(quiesce_cmd),
            freeze_attempted=False,
            phase="started",
            now=now,
        )
        _session.write_session(backup_dir, journal)
        session_written = True
    except Exception:
        _lock_release(lock)
        raise

    def _save_journal(**changes: Any) -> None:
        nonlocal journal
        journal = _session.update_session(backup_dir, journal, **changes)

    try:
        ensure_dir(staging, mode=0o700)
        # 1. freeze
        freeze_resp: dict[str, Any] | None = None
        if not skip_freeze:
            _save_journal(phase="freezing", freeze_attempted=True)
            client = MaintenanceClient(base_url=ops_url, token=ops_token, token_file=None if ops_token else token_file, transport=transports)
            freeze_resp = client.freeze(freeze_id, freeze_ttl_s)
            frozen = True
            _save_journal(phase="freeze_ok", freeze_attempted=True)
            report["freeze"] = freeze_resp
            report["steps"]["freeze"] = "ok"
        else:
            report["steps"]["freeze"] = "skipped"
            if ops_token or ops_token_file:
                # allow an explicit thaw only if we froze
                pass
        if bool(quiesce_cmd) != bool(start_cmd):
            raise MeshctlError(
                "--headscale-quiesce-cmd requires a matching --headscale-start-cmd",
                code="BAK010",
                exit_code=2,
            )

        # 2. collection
        metadata: dict[str, Any] = {
            "format_version": BACKUP_FORMAT_VERSION,
            "backup_id": backup_id,
            "node": node,
            "created_at": isoformat_z(now),
            "tool": f"meshctl {__version__}",
            "freeze": freeze_resp,
            "freeze_skipped": bool(skip_freeze),
            "files": [],
        }
        logical_inputs: list[dict[str, Any]] = []
        include_control = node in ("single-host", "control")
        include_egress = node in ("single-host", "egress")
        schema_version: Any = None
        inventory_rev: Any = None
        high_water: dict[str, Any] = {"subjects": {}, "targets": {}}
        instance_id: str | None = None
        headscale_meta: dict[str, Any] = {"format": "none", "schema_version": None, "node_count": None, "quiesced": False}

        if freeze_resp:
            schema_version = freeze_resp.get("schema_version")
            inventory_rev = freeze_resp.get("inventory_rev")
            hw = freeze_resp.get("high_water") or {}
            high_water = {"subjects": dict(hw.get("subjects") or {}), "targets": dict(hw.get("targets") or {})}

        if include_control:
            cdb = _resolve_control_db({"control_db": control_db}, state_root)
            if cdb and cdb.exists():
                dst = staging / "control-data" / "control.db"
                snap = sqlite_snapshot(cdb, dst)
                report["steps"]["control_db"] = {"path": cdb.as_posix(), "integrity": snap["integrity"], "size": snap["size"]}
                metadata["files"].append({"path": "control-data/control.db", "size": snap["size"], "sha256": snap["sha256"]})
                logical_inputs.append({"name": "control.db", "size": snap["size"], "sha256": snap["sha256"], "kind": "sqlite"})
                meta = db_metadata(dst)
                if schema_version is None:
                    schema_version = meta.get("alembic_version")
                _check_revision(schema_version, meta)
                if inventory_rev is None and "inventory_rev" in meta["settings"]:
                    inventory_rev = meta["settings"].get("inventory_rev")
                if not freeze_resp:
                    high_water = meta["high_water"]
                instance_id = str(meta["settings"].get("instance_id")) if meta["settings"].get("instance_id") is not None else None
                metadata["control_db"] = {"schema_version": schema_version, "inventory_rev": inventory_rev, "alembic_version": meta.get("alembic_version"), "high_water": high_water}
            else:
                report["warnings"].append("control.db not found; control-data omitted (expected on egress nodes; on control nodes check --control-db/--state-root)")
                report["steps"]["control_db"] = "absent"

            # Headscale DB with quiesce hooks
            if not skip_headscale:
                hdb = _resolve_headscale_db({"headscale_db": headscale_db}, state_root)
                if hdb and hdb.exists():
                    quiesce_done = False
                    if quiesce_cmd:
                        # Persist "quiesce attempted" BEFORE running the stop
                        # hook so a crash or failed stop is abortable.
                        _save_journal(phase="quiescing", quiesce_attempted=True)
                        quiesce_attempted = True
                        _run_hook(quiesce_cmd)
                        _save_journal(phase="quiesced")
                    else:
                        report["warnings"].append(
                            "DEVELOPMENT ONLY: Headscale snapshot taken without --headscale-quiesce-cmd; "
                            "this compatible live unquiesced SQLite backup is not for production backups"
                        )
                    dst = staging / "headscale" / "state.sqlite"
                    snap = sqlite_snapshot(hdb, dst)
                    if quiesce_attempted:
                        assert start_cmd is not None
                        _run_hook(start_cmd)
                        headscale_started = True
                        _save_journal(phase="snapshotting", headscale_started=True)
                        quiesce_done = True
                    metadata["files"].append({"path": "headscale/state.sqlite", "size": snap["size"], "sha256": snap["sha256"]})
                    logical_inputs.append({"name": "headscale/state.sqlite", "size": snap["size"], "sha256": snap["sha256"], "kind": "sqlite"})
                    development_only_unquiesced = not bool(quiesce_cmd)
                    headscale_meta = {
                        "format": "sqlite-backup-api",
                        "schema_version": None,
                        "node_count": _headscale_node_count(dst),
                        "quiesced": bool(quiesce_cmd),
                        "quiesce_hooks_used": bool(quiesce_cmd),
                        "start_hook_ran": quiesce_done,
                        "development_only_unquiesced": development_only_unquiesced,
                    }
                    report["steps"]["headscale_db"] = {
                        "path": hdb.as_posix(),
                        "integrity": snap["integrity"],
                        "size": snap["size"],
                        "quiesced": bool(quiesce_cmd),
                        "development_only_unquiesced": development_only_unquiesced,
                    }
                else:
                    report["warnings"].append("Headscale DB not found; headscale snapshot omitted")
                    report["steps"]["headscale_db"] = "absent"
            else:
                report["steps"]["headscale_db"] = "skipped"

            for name, src, prefix, logical in (
                ("secrets", secrets_dir, "secrets", False),
                ("auth-secrets", auth_dir, "auth-secrets", False),
                ("config", cfg_dir, "config", False),
            ):
                if src.exists():
                    _copy_regular_tree(src, staging / prefix, exclude_names=SENSITIVE_TREE_NAMES | {"backup-encryption.key", "ops.token.lock"}, manifest_list=metadata["files"], prefix=prefix)
                    report["steps"][name] = "included"
                else:
                    report["warnings"].append(f"{name} directory not found at {src}; omitted")
                    report["steps"][name] = "absent"
        if include_egress:
            if tls_dir.exists():
                _copy_regular_tree(tls_dir, staging / "egress-tls", manifest_list=metadata["files"], prefix="egress-tls")
                report["steps"]["egress_tls"] = "included"
            else:
                report["warnings"].append(f"egress-tls directory not found at {tls_dir}; omitted")
                report["steps"]["egress_tls"] = "absent"
            if egress_state.exists():
                _copy_regular_tree(egress_state, staging / "egress-state", manifest_list=metadata["files"], prefix="egress-state")
                report["steps"]["egress_state"] = "included"
            else:
                report["steps"]["egress_state"] = "absent"
            if node == "egress":
                # egress node holds only egress token copies under secrets/egress; secrets tree included above only for control nodes
                direct_egress_secrets = secrets_dir / "egress"
                if direct_egress_secrets.exists():
                    _copy_regular_tree(direct_egress_secrets, staging / "secrets" / "egress", manifest_list=metadata["files"], prefix="secrets/egress")
                    report["steps"]["egress_secrets"] = "included"
                if cfg_dir.exists():
                    _copy_regular_tree(cfg_dir, staging / "config", manifest_list=metadata["files"], prefix="config")
                    report["steps"]["config"] = "included"

        existing_logical = {x["name"] for x in logical_inputs}
        for entry in metadata["files"]:
            if entry["path"] in existing_logical:
                continue
            if entry["path"].startswith(("secrets/", "auth-secrets/")):
                # secrets are listed by name+size only (no hashes of secret material in the manifest)
                logical_inputs.append({"name": entry["path"], "size": entry["size"], "kind": "secret", "hashed": False})
            else:
                item: dict[str, Any] = {"name": entry["path"], "size": entry["size"], "kind": "file"}
                if entry.get("sha256"):
                    item["sha256"] = entry["sha256"]
                logical_inputs.append(item)
        metadata["logical_inputs"] = logical_inputs
        metadata["schema_version"] = schema_version
        metadata["inventory_rev"] = inventory_rev
        metadata["high_water"] = high_water
        metadata["headscale_snapshot"] = headscale_meta
        _write_metadata(staging, metadata)

        # 3. thaw before encryption? Keep freeze short: thaw right after snapshots.
        if frozen and client is not None:
            _save_journal(phase="thawing")
            try:
                thaw_resp = client.thaw(freeze_id)
                report["thaw"] = thaw_resp
                report["steps"]["thaw"] = "ok"
                frozen = False
                _save_journal(phase="thawed", freeze_thawed=True)
            except OpsError as exc:
                report["warnings"].append(f"thaw failed (freeze expires automatically at expires_at): {exc}")
                report["steps"]["thaw"] = f"failed: {exc.code}"

        # 4. pack + encrypt + write manifest
        _session.ensure_new_output(backup_dir, backup_id, node, "artifact")
        art = pack_and_encrypt(staging, artifact_path, enc_key, backup_id=backup_id, node=node, uid=uid, gid=uid)
        created_artifact = True
        _save_journal(phase="artifact_written")
        manifest: dict[str, Any] = {
            "format_version": BACKUP_FORMAT_VERSION,
            "backup_id": backup_id,
            "node": node,
            "kind": "node",
            "created_at": isoformat_z(now),
            "schema_version": schema_version if schema_version is not None else 0,
            "inventory_rev": inventory_rev if inventory_rev is not None else 0,
            "high_water": high_water,
            "headscale_snapshot": headscale_meta,
            "logical_inputs": logical_inputs,
            "artifacts": [{"name": artifact_name, "size": art["size"], "sha256": art["sha256"]}],
            "crypto": "aes-256-gcm-v1",
            "crypto_detail": {"aead": "AES-256-GCM", "nonce_bytes": 12, "header": "OMBK1\\0", "aad": "OwnMesh backup v1\\n<backup_id>\\n<node>", "key_file": ENCRYPTION_KEY_NAME},
            "tool": {"name": "meshctl", "version": __version__},
            "tool_version": __version__,
            "instance_id": instance_id,
            "signing": {"kid": signing_key_path.stem, "algorithm": "ed25519", "canonical_json": "rfc8785-style-v1"},
        }
        signature_doc = sign_manifest(manifest, signing_key_path)
        _session.ensure_new_output(backup_dir, backup_id, node, "manifest")
        atomic_write_text(manifest_path, json_dumps_pretty(manifest), mode=0o600, uid=uid, gid=uid)
        created_manifest = True
        _save_journal(phase="manifest_written")
        _session.ensure_new_output(backup_dir, backup_id, node, "signature")
        atomic_write_text(sig_path, json_dumps_pretty(signature_doc), mode=0o600, uid=uid, gid=uid)
        created_sig = True
        _save_journal(phase="published")
        published = True
        report["artifact"] = artifact_path.as_posix()
        report["manifest"] = manifest_path.as_posix()
        report["signature"] = sig_path.as_posix()
        report["artifacts"] = manifest["artifacts"]
        report["manifest_doc"] = manifest
        report["steps"]["encrypt"] = "ok"
        report["steps"]["sign"] = "ok"
        return report
    except Exception as exc:  # noqa: BLE001
        original_error = exc
        raise
    finally:
        if frozen and client is not None:
            try:
                report["thaw"] = client.thaw(freeze_id)
                report["steps"]["thaw"] = "ok"
                frozen = False
                if session_written:
                    try:
                        _save_journal(freeze_thawed=True, phase="thawed")
                    except Exception as journal_exc:  # noqa: BLE001
                        report["warnings"].append(f"backup session journal update failed: {journal_exc}")
                        if original_error is not None:
                            cleanup_failed = True
            except Exception as exc:  # noqa: BLE001
                report["steps"]["thaw"] = f"failed: {exc}"
                report["warnings"].append(f"thaw failed: {exc}")
                if original_error is not None:
                    cleanup_failed = True
        if quiesce_attempted and not headscale_started and start_cmd:
            try:
                _run_hook(start_cmd)
                headscale_started = True
                if session_written:
                    try:
                        _save_journal(headscale_started=True, phase="snapshotting")
                    except Exception as journal_exc:  # noqa: BLE001
                        report["warnings"].append(f"backup session journal update failed: {journal_exc}")
                        if original_error is not None:
                            cleanup_failed = True
            except Exception:  # noqa: BLE001
                report["warnings"].append("Headscale start hook failed")
                if original_error is not None:
                    cleanup_failed = True
        # Remove only partial outputs created by this session; never touch
        # existing signed backups or files that predate the session.
        if not published:
            for created, path, label in (
                (created_sig, sig_path, "signature"),
                (created_manifest, manifest_path, "manifest"),
                (created_artifact, artifact_path, "artifact"),
            ):
                if not created:
                    continue
                try:
                    if os.path.lexists(path):
                        if _session._is_link(path):
                            raise MeshctlError(f"backup {label} became a symlink; refusing cleanup", code="BAK083")
                        path.unlink()
                except Exception as exc:  # noqa: BLE001
                    cleanup_failed = True
                    report["warnings"].append(f"partial {label} cleanup failed: {exc}")
        try:
            if os.path.lexists(staging):
                _session._validate_removable(backup_dir, staging, label="backup staging", kind="directory")
                shutil.rmtree(staging)
        except Exception as exc:  # noqa: BLE001
            if original_error is not None:
                cleanup_failed = True
            report["warnings"].append(f"backup staging cleanup failed: {exc}")
        if session_written:
            clean_record = (not cleanup_failed) or published
            if clean_record:
                try:
                    if original_error is not None and not published:
                        _save_journal(phase="aborted")
                    expected_lock = {
                        "pid": journal.get("pid", os.getpid()),
                        "backup_id": backup_id,
                        "node": node,
                    }
                    _session.release_lock(backup_dir, expected=expected_lock)
                    _session.remove_session(backup_dir)
                except Exception as exc:  # noqa: BLE001
                    cleanup_failed = True
                    report["warnings"].append(f"backup session cleanup failed: {exc}")
                    try:
                        _save_journal(phase="needs_abort")
                    except MeshctlError as journal_exc:
                        report["warnings"].append(f"backup session journal update failed: {journal_exc}")
            else:
                try:
                    _save_journal(phase="needs_abort")
                except MeshctlError as journal_exc:
                    report["warnings"].append(f"backup session journal update failed: {journal_exc}")
        if original_error is not None:
            # surface collected warnings on the exception for diagnostics
            try:
                setattr(original_error, "backup_report", report)
            except Exception:  # noqa: BLE001
                pass


def backup_abort(
    *,
    backup_dir: Path,
    state_root: Path,
    backup_key_dir: Path | None = None,
    ops_url: str = DEFAULT_OPS_URL,
    ops_token: str | None = None,
    ops_token_file: Path | None = None,
    headscale_start_cmd: str | None = None,
    backup_id: str | None = None,
    transports: httpx.BaseTransport | None = None,
) -> dict[str, Any]:
    """Explicitly recover an unfinished backup session using trusted operator inputs."""

    del backup_key_dir  # accepted for symmetry with backup_create; never used from session data
    return _session.abort_backup_session(
        backup_dir=backup_dir,
        state_root=state_root,
        ops_url=ops_url,
        ops_token=ops_token,
        ops_token_file=ops_token_file,
        headscale_start_cmd=headscale_start_cmd,
        backup_id=backup_id,
        transports=transports,
    )


def _headscale_node_count(db_path: Path) -> int | None:
    try:
        conn = sqlite3.connect(_sqlite_uri(db_path), uri=True, timeout=5)
        try:
            tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if "nodes" in tables:
                return int(conn.execute("SELECT COUNT(*) FROM nodes").fetchone()[0])
        finally:
            conn.close()
    except sqlite3.Error:
        return None
    return None


# ---------------------------------------------------------------------------
# composite backup
# ---------------------------------------------------------------------------

def backup_combine(
    *,
    manifests: list[Path],
    out_dir: Path,
    backup_key_dir: Path,
    signing_key: Path | None = None,
    public_key_file: Path | None = None,
    signing_key_file: Path | None = None,
    artifact_dir: Path | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Verify node manifests and write a signed composite manifest over control+egress."""
    now = now or now_utc()
    out_dir = Path(out_dir)
    results = []
    for m in manifests:
        res = verify_manifest_file(m, backup_key_dir=backup_key_dir, public_key_file=public_key_file, signing_key_file=signing_key_file, artifact_dir=artifact_dir)
        if not res["ok"]:
            raise MeshctlError(f"cannot combine: manifest {m} failed verification: {res['errors']}", code="BAK060")
        results.append((Path(m).resolve(), res))
    ids = {res.get("backup_id") for _, res in results}
    if len(ids) != 1:
        raise MeshctlError(f"cannot combine: manifests have different backup_id values {sorted(str(i) for i in ids)}", code="BAK061")
    nodes: dict[str, Any] = {}
    for path, res in results:
        node = res.get("node")
        if node == "single-host" or node not in ("control", "egress"):
            raise MeshctlError(f"cannot combine: manifest {path.name} has node={node!r}; only control+egress composites are supported", code="BAK062")
        if node in nodes:
            raise MeshctlError(f"cannot combine: duplicate node {node}", code="BAK062")
        if path.parent != out_dir.resolve():
            raise MeshctlError("cannot combine: node manifests must live in the composite output directory (composite references sibling files)", code="BAK063")
        nodes[node] = {
            "manifest": path.name,
            "manifest_sha256": sha256_hex(path.read_bytes()),
            "artifact": res["artifacts"][0]["name"],
            "artifact_sha256": res["artifacts"][0]["sha256"],
            "artifact_size": res["artifacts"][0]["size"],
        }
    if set(nodes) != {"control", "egress"}:
        raise MeshctlError(f"cannot combine: split composite requires control and egress artifacts, got {sorted(nodes)}", code="BAK064")
    backup_id = next(iter(ids))
    composite = {
        "format_version": BACKUP_FORMAT_VERSION,
        "kind": "composite",
        "backup_id": backup_id,
        "created_at": isoformat_z(now),
        "nodes": nodes,
        "tool": {"name": "meshctl", "version": __version__},
        "tool_version": __version__,
        "crypto": "aes-256-gcm-v1",
    }
    key_path = _find_backup_signing_key(backup_key_dir, signing_key)
    sig_doc = sign_manifest(composite, key_path)
    manifest_path = out_dir / f"backup-{backup_id}.composite.manifest.json"
    sig_path = manifest_path.with_name(manifest_path.name + ".sig")
    atomic_write_text(manifest_path, json_dumps_pretty(composite), mode=0o600)
    atomic_write_text(sig_path, json_dumps_pretty(sig_doc), mode=0o600)
    return {"manifest": manifest_path.as_posix(), "signature": sig_path.as_posix(), "backup_id": backup_id, "nodes": nodes}


# ---------------------------------------------------------------------------
# restore
# ---------------------------------------------------------------------------

def _safe_extract_tar(tar_path: Path, dest: Path) -> list[str]:
    dest = Path(dest)
    extracted: list[str] = []
    seen: set[str] = set()
    with tarfile.open(tar_path, "r:gz") as tar:
        for member in tar.getmembers():
            name = member.name.replace("\\", "/")
            parts = Path(name).parts
            logical = os.path.normcase(os.path.normpath(name))
            if (not parts or name.startswith("/") or ".." in parts or ":" in name or "\\" in member.name
                    or logical in seen or any(part.endswith((" ", ".")) for part in parts)):
                raise MeshctlError(f"unsafe tar member path: {member.name!r}", code="BAK071")
            seen.add(logical)
            if not (member.isfile() or member.isdir()):
                raise MeshctlError(f"unsafe tar member type: {member.name!r}", code="BAK071")
            target = (dest / name).resolve()
            if dest.resolve() not in target.parents and target != dest.resolve():
                raise MeshctlError(f"tar member escapes destination: {member.name!r}", code="BAK071")
        tar.extractall(dest, filter="data")  # Python 3.12 safe extraction filter
        for member in tar.getmembers():
            if member.isfile():
                extracted.append(member.name)
    return extracted


def _read_manifest_for_restore(manifest_path: Path) -> tuple[dict[str, Any], dict[str, Any]]:
    try:
        manifest = json.loads(Path(manifest_path).read_text(encoding="utf-8"))
        sig = json.loads(Path(str(manifest_path) + ".sig").read_text(encoding="utf-8"))
    except (ValueError, OSError) as exc:
        raise MeshctlError("cannot read backup metadata", code="BAK073") from exc
    if not isinstance(manifest, dict) or not isinstance(sig, dict):
        raise MeshctlError("expected JSON objects for the manifest and signature", code="BAK073")
    return manifest, sig


def _check_destination(path: Path, root: Path) -> None:
    """A pre-existing drill directory cannot redirect a restored file."""
    current = path
    while True:
        if current.is_symlink() or current.is_junction():
            raise MeshctlError("restore destination contains a link or junction", code="BAK076")
        if current == root:
            return
        if current == current.parent:
            raise MeshctlError("restore destination escapes its root", code="BAK076")
        current = current.parent


def restore_high_water_check(restored_db: Path, manifest: dict[str, Any], *, node_label: str) -> dict[str, Any]:
    """Refuse rollback: restored inventory_rev / high-water must not be below the manifest."""
    meta = db_metadata(restored_db)
    problems: list[str] = []
    min_rev = manifest.get("inventory_rev") or 0
    db_rev = meta["settings"].get("inventory_rev")
    if (db_rev is None and min_rev) or (db_rev is not None and int(db_rev) < int(min_rev)):
        problems.append(f"settings.inventory_rev {db_rev} is below manifest inventory_rev {min_rev}")
    manifest_hw = manifest.get("high_water") or {}
    for subject, seq in (manifest_hw.get("subjects") or {}).items():
        actual = meta["high_water"]["subjects"].get(str(subject), 0)
        if int(actual) < int(seq):
            problems.append(f"subject_inventory_state[{subject}].last_sequence {actual} is below manifest high-water {seq}")
    for target_id, rev in (manifest_hw.get("targets") or {}).items():
        actual = meta["high_water"]["targets"].get(str(target_id))
        if actual is None or int(actual) < int(rev):
            problems.append(f"targets[{target_id}].certificate_revision {actual} is below manifest high-water {rev}")
    return {"ok": not problems, "problems": problems, "db": meta, "node": node_label}


def _restore_state_table_present(db_path: Path) -> bool:
    conn = sqlite3.connect(str(db_path))
    try:
        row = conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='restore_state'").fetchone()
        return row is not None
    finally:
        conn.close()


def write_db_quarantine(db_path: Path, *, backup_id: str, restore_id: str, manifest: dict[str, Any], inventory_rev: int, schema_version: int | str, now: datetime) -> bool:
    """Set restore_state.quarantined=1 when the restored DB has the contract table. Returns True if written."""
    if not _restore_state_table_present(db_path):
        return False
    conn = sqlite3.connect(str(db_path))
    try:
        with conn:
            cols = {r[1]: r[2].upper() for r in conn.execute("PRAGMA table_info(restore_state)")}
            number = _schema_number(schema_version)
            version = CONTROL_REVISIONS[number] if cols.get("schema_version") == "TEXT" else number
            restored_at = int(now.timestamp()) if cols.get("restored_at") == "INTEGER" else isoformat_z(now)
            row = conn.execute("SELECT COUNT(*) FROM restore_state WHERE id=1").fetchone()[0]
            manifest_json = canonical_json(manifest)
            if row:
                sets = ["backup_id=?", "manifest_json=?", "schema_version=?", "inventory_rev=?", "quarantined=1", "restored_at=?", "reconciled_at=NULL"]
                vals: list[Any] = [backup_id, manifest_json, version, inventory_rev, restored_at]
                if "reconciliation_json" in cols:
                    sets.append("reconciliation_json=NULL")
                if "restore_id" in cols:
                    sets.append("restore_id=?")
                    vals.append(restore_id)
                conn.execute(f"UPDATE restore_state SET {', '.join(sets)} WHERE id=1", vals)
            else:
                fields = ["id", "backup_id", "manifest_json", "schema_version", "inventory_rev", "quarantined", "restored_at"]
                vals = [1, backup_id, manifest_json, version, inventory_rev, 1, restored_at]
                if "restore_id" in cols:
                    fields.append("restore_id")
                    vals.append(restore_id)
                conn.execute(f"INSERT INTO restore_state ({', '.join(fields)}) VALUES ({', '.join('?' for _ in fields)})", vals)
        if conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()[0]:
            raise MeshctlError("could not checkpoint the quarantined database", code="BAK079")
        return True
    finally:
        conn.close()


def backup_restore(
    *,
    file: Path | None = None,
    manifest_path: Path | None = None,
    key_file: Path,
    target_dir: Path,
    public_key_b64u: str | None = None,
    public_key_file: Path | None = None,
    signing_key_file: Path | None = None,
    backup_key_dir: Path | None = None,
    node: str | None = None,
    allow_existing: bool = False,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Verify, decrypt, extract, integrity/high-water check, mark restored root quarantined."""
    now = now or now_utc()
    target_dir = Path(target_dir)
    _check_destination(target_dir, target_dir)
    if manifest_path is None:
        if file is None:
            raise MeshctlError("backup restore requires --file <archive> or --manifest <manifest>", code="BAK002", exit_code=2)
        file = Path(file)
        if file.name.endswith(".manifest.json"):
            manifest_path = file
        else:
            # backup-<id>-<node>.tar.gz.enc -> backup-<id>-<node>.manifest.json
            stem = file.name
            for suffix in (".tar.gz.enc", ".age", ".enc"):
                if stem.endswith(suffix):
                    stem = stem[: -len(suffix)]
                    break
            candidate = file.with_name(stem + ".manifest.json")
            manifest_path = candidate
    manifest_path = Path(manifest_path)
    sig_path = manifest_path.with_name(manifest_path.name + ".sig")
    if not manifest_path.is_file() or not sig_path.is_file() or manifest_path.is_symlink() or sig_path.is_symlink():
        raise MeshctlError(f"manifest/signature not found: {manifest_path}", code="BAK070")
    manifest, sig_doc = _read_manifest_for_restore(manifest_path)
    # Signature must verify BEFORE touching any key or ciphertext.
    if manifest.get("kind") == "composite":
        verified = verify_manifest_file(manifest_path, public_key_b64u=public_key_b64u, public_key_file=public_key_file, signing_key_file=signing_key_file, backup_key_dir=backup_key_dir)
        if not verified["ok"]:
            raise MeshctlError(f"refusing restore: composite verification failed: {verified['errors']}", code="BAK072")
        if node:
            raise MeshctlError("composite restore restores all nodes; do not pass --node", code="BAK002", exit_code=2)
        return _restore_composite(manifest_path, manifest, verified, key_file=key_file, target_dir=target_dir, allow_existing=allow_existing, now=now, public_key_b64u=public_key_b64u, public_key_file=public_key_file, signing_key_file=signing_key_file, backup_key_dir=backup_key_dir)
    ok, msg, kid = verify_manifest_signature(manifest, sig_doc, public_key_b64u=public_key_b64u, public_key_file=public_key_file, signing_key_file=signing_key_file, backup_key_dir=backup_key_dir)
    if not ok:
        raise MeshctlError(f"refusing restore: manifest signature invalid: {msg}", code="BAK072")
    problems = _required_manifest_fields(manifest)
    if problems:
        raise MeshctlError(f"refusing restore: invalid manifest: {problems}", code="BAK073")
    _schema_number(manifest["schema_version"])
    if node is not None and manifest.get("node") != node:
        raise MeshctlError("requested node differs from the signed manifest", code="BAK073")
    verified = verify_manifest_file(manifest_path, public_key_b64u=public_key_b64u, public_key_file=public_key_file, signing_key_file=signing_key_file, backup_key_dir=backup_key_dir)
    if not verified["ok"]:
        raise MeshctlError(f"refusing restore: artifact verification failed: {verified['errors']}", code="BAK075")
    key = read_encryption_key(Path(key_file))
    from .restore_publish import (
        RestoreStaging,
        apply_restore_permissions,
        publish_legacy_tree,
        restore_permission_environment,
        validate_restore_marker,
        validate_restore_target,
    )

    target_mode = validate_restore_target(target_dir, allow_existing=allow_existing)
    permission_env = restore_permission_environment()
    node_name = str(manifest.get("node", "single-host"))
    artifact_path = Path(verified["artifacts"][0]["path"])
    blob = artifact_path.read_bytes()
    if sha256_hex(blob) != manifest["artifacts"][0]["sha256"]:
        raise MeshctlError("archive changed after verification", code="BAK075")
    plaintext = decrypt_blob(key, blob, backup_id=str(manifest["backup_id"]), node=node_name)
    restore_id = random_hex(16)
    db_quarantined = False
    with RestoreStaging(target_dir) as staging:
        root = staging.tree
        assert staging.root is not None and root is not None
        tar_path = staging.root / "payload.tar.gz"
        tar_path.write_bytes(plaintext)
        _safe_extract_tar(tar_path, root)
        meta_path = root / "metadata.json"
        if not meta_path.exists():
            raise MeshctlError("archive metadata.json missing", code="BAK077")
        archive_meta = json.loads(meta_path.read_text(encoding="utf-8"))
        if archive_meta.get("backup_id") != manifest.get("backup_id") or archive_meta.get("node") != node_name:
            raise MeshctlError("archive metadata backup_id/node does not match the signed manifest", code="BAK078")
        integrity: dict[str, Any] = {}
        for rel in ("control-data/control.db", "headscale/state.sqlite"):
            dbp = root / rel
            if dbp.exists():
                result = sqlite_integrity(dbp)
                integrity[rel] = result
                if result != "ok":
                    raise MeshctlError(f"restored database {rel} failed integrity_check: {result}", code="BAK079")
        hw = restore_high_water_check(root / "control-data" / "control.db", manifest, node_label=node_name) if (root / "control-data" / "control.db").exists() else {"ok": True, "problems": [], "note": "no control db in archive"}
        if not hw["ok"]:
            raise MeshctlError(f"refusing restore: high-water rollback detected: {hw['problems']}", code="BAK080")
        # Assert the signed revision and enter quarantine inside private staging.
        # No copy of the restored database is exposed until both checks succeed.
        cdb = root / "control-data" / "control.db"
        if cdb.exists():
            _check_revision(manifest["schema_version"], hw["db"])
            db_quarantined = write_db_quarantine(
                cdb, backup_id=str(manifest["backup_id"]), restore_id=restore_id,
                manifest=manifest, inventory_rev=int(manifest.get("inventory_rev") or 0),
                schema_version=manifest["schema_version"], now=now,
            )
            if not db_quarantined:
                raise MeshctlError("restored control database lacks restore_state", code="BAK079")
        restored_files = sorted(p for p in root.rglob("*") if p.is_file())
        files = [p.relative_to(root).as_posix() for p in restored_files]
        marker = {
            "schema": 1,
            "kind": "restore-quarantine",
            "backup_id": manifest.get("backup_id"),
            "node": node_name,
            "restore_id": restore_id,
            "restored_at": isoformat_z(now),
            "quarantined": True,
            "reconciled_at": None,
            "manifest_schema_version": manifest.get("schema_version"),
            "inventory_rev": manifest.get("inventory_rev"),
            "db_restore_state_set": db_quarantined,
            "manifest": manifest_path.as_posix(),
            "integrity": integrity,
            "high_water_check": {"ok": hw["ok"], "problems": hw.get("problems", [])},
            "steps": {"keys_rotated": False, "db_reconciled": False, "headscale_reconciled": False},
            "permission_limitations": list(permission_env["limitations"]),
            "note": "Restored instance is in quarantine. Run `meshctl restore --quarantine --target-dir <dir> --admin-password-env VAR` to rotate keys, erase restored issued bundle blobs, revoke sessions/targets, reconcile Headscale nodes and lift quarantine.",
        }
        marker_path = root / ".ownmesh-restore.json"
        atomic_write_text(marker_path, json_dumps_pretty(marker), mode=0o600)
        permission_report = apply_restore_permissions(root)
        validate_restore_marker(
            marker_path,
            kind="restore-quarantine",
            backup_id=str(manifest.get("backup_id")),
            node=node_name,
            restore_id=restore_id,
        )
        if target_mode == "nonempty":
            publish_legacy_tree(root, target_dir)
        else:
            staging.publish_atomic()
    return {
        "ok": True,
        "quarantined": True,
        "restore_id": restore_id,
        "target_dir": target_dir.as_posix(),
        "backup_id": manifest.get("backup_id"),
        "node": node_name,
        "files": files,
        "integrity": integrity,
        "high_water_check": hw,
        "db_restore_state_set": db_quarantined,
        "permission_limitations": list(permission_report["limitations"]),
        "permission_matrix": {
            "modes_enforced": permission_report["modes_enforced"],
            "ownership_enforced": permission_report["ownership_enforced"],
        },
        "marker": (target_dir / ".ownmesh-restore.json").as_posix(),
    }


def _restore_composite(manifest_path: Path, manifest: dict[str, Any], verified: dict[str, Any], *, key_file: Path, target_dir: Path, allow_existing: bool, now: datetime, **verify_kwargs: Any) -> dict[str, Any]:
    from .restore_publish import (
        RestoreStaging,
        apply_restore_permissions,
        publish_legacy_tree,
        restore_permission_environment,
        validate_restore_marker,
        validate_restore_target,
    )

    target_dir = Path(target_dir)
    _check_destination(target_dir, target_dir)
    target_mode = validate_restore_target(target_dir, allow_existing=allow_existing)
    permission_env = restore_permission_environment()
    nodes_spec = manifest.get("nodes")
    if not isinstance(nodes_spec, dict) or set(nodes_spec) != {"control", "egress"}:
        raise MeshctlError("composite restore requires exactly control and egress nodes", code="BAK073")
    backup_id = str(manifest.get("backup_id"))
    final_nodes: dict[str, Any] = {}
    marker_nodes: dict[str, dict[str, Any]] = {}
    root_restore_id = random_hex(16)
    with RestoreStaging(target_dir) as staging:
        root = staging.tree
        assert root is not None
        for node in ("control", "egress"):
            entry = nodes_spec[node]
            if not isinstance(entry, dict) or not _sibling_name(entry.get("manifest")):
                raise MeshctlError(f"composite node {node} has an unsafe manifest reference", code="BAK073")
            node_manifest = manifest_path.parent / entry["manifest"]
            sub_target = root / "nodes" / node
            res = backup_restore(
                manifest_path=node_manifest,
                key_file=key_file,
                target_dir=sub_target,
                node=node,
                allow_existing=False,
                now=now,
                **verify_kwargs,
            )
            if res.get("backup_id") != backup_id or res.get("node") != node or res.get("composite"):
                raise MeshctlError(f"composite node {node} identity does not match signed manifest", code="BAK078")
            validate_restore_marker(
                sub_target / ".ownmesh-restore.json",
                kind="restore-quarantine",
                backup_id=backup_id,
                node=node,
                restore_id=str(res.get("restore_id")),
            )
            final_sub = target_dir / "nodes" / node
            final_res = dict(res)
            final_res["target_dir"] = final_sub.as_posix()
            final_res["marker"] = (final_sub / ".ownmesh-restore.json").as_posix()
            final_nodes[node] = final_res
            marker_nodes[node] = {"target": final_sub.as_posix(), "restore_id": str(res["restore_id"])}
        composite_marker = {
            "schema": 1,
            "kind": "restore-quarantine-composite",
            "backup_id": manifest.get("backup_id"),
            "restore_id": root_restore_id,
            "restored_at": isoformat_z(now),
            "quarantined": True,
            "nodes": marker_nodes,
            "permission_limitations": list(permission_env["limitations"]),
            "note": "Both nodes must be reconciled with `meshctl restore --quarantine --target-dir <dir>` (control node and egress node artifacts under nodes/<node>).",
        }
        root_marker_path = root / ".ownmesh-restore.json"
        atomic_write_text(root_marker_path, json_dumps_pretty(composite_marker), mode=0o600)
        permission_report = apply_restore_permissions(root)
        validate_restore_marker(
            root_marker_path,
            kind="restore-quarantine-composite",
            backup_id=backup_id,
            restore_id=root_restore_id,
            nodes=marker_nodes,
        )
        if target_mode == "nonempty":
            publish_legacy_tree(root, target_dir)
        else:
            staging.publish_atomic()
    return {
        "ok": True,
        "quarantined": True,
        "composite": True,
        "backup_id": manifest.get("backup_id"),
        "target_dir": target_dir.as_posix(),
        "nodes": final_nodes,
        "permission_limitations": list(permission_report["limitations"]),
        "permission_matrix": {
            "modes_enforced": permission_report["modes_enforced"],
            "ownership_enforced": permission_report["ownership_enforced"],
        },
        "marker": (target_dir / ".ownmesh-restore.json").as_posix(),
    }
