"""Crash-safe backup helper session journal, lock, and explicit abort helpers.

The on-disk session record contains only validated opaque identifiers, fixed
state-machine flags, and SHA-256 digests of trusted operator inputs. It never
stores or executes commands, paths, or URLs from disk. ``meshctl backup abort``
must receive the trusted start hook, ops URL, and state root from the current
operator, verifies their digests against the session, and derives every cleanup
path from validated identifiers inside the operator-supplied backup directory.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import shutil
import stat
from pathlib import Path
from typing import Any

from .util import (
    MeshctlError,
    atomic_write_text,
    canonical_json,
    isoformat_z,
    now_utc,
)

SESSION_NAME = ".backup-session.json"
LOCK_NAME = ".backup.lock"
SESSION_VERSION = 1
NODES = ("single-host", "control", "egress")
MAX_SESSION_BYTES = 16 * 1024
MAX_LOCK_BYTES = 1024

_HEX32_RE = re.compile(r"^[0-9a-f]{32}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_PID_RE = re.compile(r"^[1-9][0-9]{0,9}$")

_SESSION_KEYS = frozenset(
    {
        "version",
        "backup_id",
        "node",
        "pid",
        "started_at",
        "phase",
        "freeze_id",
        "freeze_attempted",
        "freeze_thawed",
        "quiesce_required",
        "quiesce_attempted",
        "headscale_started",
        "start_cmd_sha256",
        "state_root_sha256",
        "ops_url_sha256",
        "config_sha256",
    }
)
_MUTABLE_FIELDS = frozenset(
    {
        "phase",
        "freeze_attempted",
        "freeze_thawed",
        "quiesce_attempted",
        "headscale_started",
    }
)
ACTIVE_PHASES = frozenset(
    {
        "started",
        "freezing",
        "freeze_ok",
        "quiescing",
        "quiesced",
        "snapshotting",
        "thawing",
        "thawed",
        "publishing",
        "artifact_written",
        "manifest_written",
    }
)
ALLOWED_PHASES = ACTIVE_PHASES | frozenset({"published", "needs_abort", "aborting", "aborted"})


def _err(message: str, code: str, *, hint: str = "") -> MeshctlError:
    return MeshctlError(message, code=code, hint=hint)


def _is_link(path: Path) -> bool:
    try:
        if path.is_symlink():
            return True
        is_junction = getattr(path, "is_junction", None)
        if is_junction is not None and path.is_junction():
            return True
    except OSError:
        return True
    return False


def _lexists(path: Path) -> bool:
    return os.path.lexists(str(path))


def validate_backup_id(value: object) -> str:
    if not isinstance(value, str) or not _HEX32_RE.fullmatch(value):
        raise _err("backup_id must be 32 lowercase hex characters", "BAK081")
    return value


def validate_node(value: object) -> str:
    if not isinstance(value, str) or value not in NODES:
        raise _err("node must be single-host, control, or egress", "BAK081")
    return value


def validate_freeze_id(value: object) -> str:
    if not isinstance(value, str) or not _HEX32_RE.fullmatch(value):
        raise _err("session freeze_id is invalid", "BAK081")
    return value


def validate_pid(value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 2**31 - 1:
        raise _err("session process id is invalid", "BAK081")
    return value


def normalize_command(cmd: str | None) -> str | None:
    if cmd is None:
        return None
    if not isinstance(cmd, str):
        raise _err("hook command must be a string", "BAK010", hint="pass a trusted command string")
    stripped = cmd.strip()
    return stripped or None


def _digest_text(value: str | None) -> str | None:
    if value is None:
        return None
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _digest_path(path: Path) -> str:
    normalized = os.path.normcase(str(Path(path).resolve()))
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def _normalize_ops_url(ops_url: str) -> str:
    if not isinstance(ops_url, str) or not ops_url.strip():
        raise _err("ops URL must be a non-empty trusted string", "BAK010")
    return ops_url.rstrip("/")


def compute_config_sha256(
    *,
    backup_id: str,
    node: str,
    state_root: Path,
    ops_url: str,
    start_cmd: str | None,
) -> str:
    payload = {
        "version": SESSION_VERSION,
        "backup_id": validate_backup_id(backup_id),
        "node": validate_node(node),
        "state_root_sha256": _digest_path(state_root),
        "ops_url_sha256": _digest_text(_normalize_ops_url(ops_url)),
        "start_cmd_sha256": _digest_text(normalize_command(start_cmd)),
    }
    return hashlib.sha256(canonical_json(payload).encode("utf-8")).hexdigest()


def _prepare_backup_dir(backup_dir: Path, *, create: bool) -> Path:
    root = Path(backup_dir)
    if _lexists(root):
        if _is_link(root):
            raise _err("backup directory must not be a symlink or junction", "BAK083")
        if not root.is_dir():
            raise _err("backup path is not a directory", "BAK085")
    elif create:
        root.mkdir(parents=True, exist_ok=True, mode=0o700)
        if _is_link(root) or not root.is_dir():
            raise _err("backup directory is unsafe", "BAK083")
    return root


def _check_target(root: Path, target: Path, *, label: str) -> None:
    root_abs = Path(os.path.abspath(root))
    target_abs = Path(os.path.abspath(target))
    try:
        rel = target_abs.relative_to(root_abs)
    except ValueError as exc:
        raise _err(f"{label} path escapes backup directory", "BAK085") from exc
    if _is_link(root_abs):
        raise _err("backup directory must not be a symlink or junction", "BAK083")
    current = root_abs
    for part in rel.parts:
        current = current / part
        if _lexists(current) and _is_link(current):
            raise _err(f"{label} path contains a symlink or junction", "BAK083")
    try:
        resolved = target_abs.resolve(strict=False)
        resolved.relative_to(root_abs.resolve(strict=True))
    except (OSError, ValueError) as exc:
        raise _err(f"{label} path escapes backup directory", "BAK085") from exc


def session_path(backup_dir: Path) -> Path:
    return Path(backup_dir) / SESSION_NAME


def lock_path(backup_dir: Path) -> Path:
    return Path(backup_dir) / LOCK_NAME


def output_paths(backup_dir: Path, backup_id: str, node: str) -> dict[str, Path]:
    backup_id = validate_backup_id(backup_id)
    node = validate_node(node)
    root = Path(backup_dir)
    manifest = root / f"backup-{backup_id}-{node}.manifest.json"
    return {
        "artifact": root / f"backup-{backup_id}-{node}.tar.gz.enc",
        "manifest": manifest,
        "signature": manifest.with_name(manifest.name + ".sig"),
        "payload": root / f".payload-{backup_id}.tar.gz",
    }


def _validate_session_document(doc: object) -> dict[str, Any]:
    if not isinstance(doc, dict) or set(doc) != _SESSION_KEYS:
        raise _err("backup session journal has an invalid schema", "BAK081")
    if doc["version"] != SESSION_VERSION or isinstance(doc["version"], bool):
        raise _err("unsupported backup session journal version", "BAK081")
    validate_backup_id(doc["backup_id"])
    validate_node(doc["node"])
    validate_pid(doc["pid"])
    validate_freeze_id(doc["freeze_id"])
    if not isinstance(doc["started_at"], str) or not doc["started_at"] or len(doc["started_at"]) > 40:
        raise _err("backup session timestamp is invalid", "BAK081")
    if not isinstance(doc["phase"], str) or doc["phase"] not in ALLOWED_PHASES:
        raise _err("backup session phase is invalid", "BAK081")
    for key in ("freeze_attempted", "freeze_thawed", "quiesce_required", "quiesce_attempted", "headscale_started"):
        if not isinstance(doc[key], bool):
            raise _err("backup session flags are invalid", "BAK081")
    start_digest = doc["start_cmd_sha256"]
    if start_digest is not None and (not isinstance(start_digest, str) or not _HEX64_RE.fullmatch(start_digest)):
        raise _err("backup session start hook digest is invalid", "BAK081")
    if not doc["quiesce_required"] and start_digest is not None:
        raise _err("backup session start hook present without quiesce", "BAK081")
    if (doc["quiesce_attempted"] or doc["headscale_started"]) and start_digest is None:
        raise _err("backup session attempted quiesce without a paired start hook", "BAK081")
    if doc["headscale_started"] and not doc["quiesce_attempted"]:
        raise _err("backup session started Headscale before quiesce was attempted", "BAK081")
    for key in ("state_root_sha256", "ops_url_sha256", "config_sha256"):
        if not isinstance(doc[key], str) or not _HEX64_RE.fullmatch(doc[key]):
            raise _err("backup session digest metadata is invalid", "BAK081")
    config_payload = {
        "version": SESSION_VERSION,
        "backup_id": doc["backup_id"],
        "node": doc["node"],
        "state_root_sha256": doc["state_root_sha256"],
        "ops_url_sha256": doc["ops_url_sha256"],
        "start_cmd_sha256": start_digest,
    }
    expected_config = hashlib.sha256(canonical_json(config_payload).encode("utf-8")).hexdigest()
    if not hmac.compare_digest(doc["config_sha256"], expected_config):
        raise _err("backup session journal digest mismatch", "BAK081")
    return dict(doc)


def new_session(
    *,
    backup_id: str,
    node: str,
    freeze_id: str,
    state_root: Path,
    ops_url: str,
    start_cmd: str | None,
    quiesce_required: bool,
    freeze_attempted: bool = False,
    phase: str = "started",
    now: Any = None,
    pid: int | None = None,
) -> dict[str, Any]:
    backup_id = validate_backup_id(backup_id)
    node = validate_node(node)
    freeze_id = validate_freeze_id(freeze_id)
    normalized_start = normalize_command(start_cmd)
    if not quiesce_required and normalized_start is not None:
        raise _err("start hook requires a matching quiesce hook", "BAK010", hint="pass --headscale-quiesce-cmd with --headscale-start-cmd")
    if phase not in ALLOWED_PHASES:
        raise _err("invalid backup session phase", "BAK081")
    process_pid = os.getpid() if pid is None else validate_pid(pid)
    doc = {
        "version": SESSION_VERSION,
        "backup_id": backup_id,
        "node": node,
        "pid": process_pid,
        "started_at": isoformat_z(now or now_utc()),
        "phase": phase,
        "freeze_id": freeze_id,
        "freeze_attempted": bool(freeze_attempted),
        "freeze_thawed": False,
        "quiesce_required": bool(quiesce_required),
        "quiesce_attempted": False,
        "headscale_started": False,
        "start_cmd_sha256": _digest_text(normalized_start),
        "state_root_sha256": _digest_path(state_root),
        "ops_url_sha256": _digest_text(_normalize_ops_url(ops_url)),
        "config_sha256": compute_config_sha256(
            backup_id=backup_id,
            node=node,
            state_root=state_root,
            ops_url=ops_url,
            start_cmd=normalized_start,
        ),
    }
    return _validate_session_document(doc)


def _read_regular_text(path: Path, *, max_bytes: int, label: str) -> str:
    if _is_link(path):
        raise _err(f"{label} must not be a symlink or junction", "BAK083")
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise _err(f"{label} cannot be read", "BAK081") from exc
    if not stat.S_ISREG(st.st_mode):
        raise _err(f"{label} is not a regular file", "BAK081")
    if st.st_size > max_bytes:
        raise _err(f"{label} is too large", "BAK081")
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise _err(f"{label} cannot be decoded", "BAK081") from exc


def read_session(backup_dir: Path) -> dict[str, Any] | None:
    root = _prepare_backup_dir(backup_dir, create=False)
    if not _lexists(root):
        return None
    path = session_path(root)
    _check_target(root, path, label="backup session journal")
    if not _lexists(path):
        return None
    raw = _read_regular_text(path, max_bytes=MAX_SESSION_BYTES, label="backup session journal")
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise _err("backup session journal is not valid JSON", "BAK081") from exc
    return _validate_session_document(parsed)


def write_session(backup_dir: Path, doc: dict[str, Any]) -> None:
    validated = _validate_session_document(doc)
    root = _prepare_backup_dir(backup_dir, create=True)
    path = session_path(root)
    _check_target(root, path, label="backup session journal")
    atomic_write_text(path, json.dumps(validated, sort_keys=True, indent=2) + "\n", mode=0o600)


def update_session(backup_dir: Path, doc: dict[str, Any], **changes: Any) -> dict[str, Any]:
    if not set(changes).issubset(_MUTABLE_FIELDS):
        raise _err("attempted to mutate protected backup session fields", "BAK081")
    updated = _validate_session_document(dict(doc))
    updated.update(changes)
    updated = _validate_session_document(updated)
    write_session(backup_dir, updated)
    return updated


def remove_session(backup_dir: Path) -> bool:
    root = _prepare_backup_dir(backup_dir, create=False)
    if not _lexists(root):
        return False
    path = session_path(root)
    _check_target(root, path, label="backup session journal")
    if not _lexists(path):
        return False
    _read_regular_text(path, max_bytes=MAX_SESSION_BYTES, label="backup session journal")
    try:
        path.unlink()
    except OSError as exc:
        raise _err("cannot remove backup session journal", "BAK086") from exc
    return True


def assert_no_active_record(backup_dir: Path) -> None:
    root = _prepare_backup_dir(backup_dir, create=False)
    if not _lexists(root):
        return
    path = session_path(root)
    if _lexists(path):
        if _is_link(path):
            raise _err("backup session journal must not be a symlink or junction", "BAK083")
        raise _err(
            "an unfinished backup session record exists; run `meshctl backup abort` first",
            "BAK081",
            hint="do not delete the journal manually; pass the trusted state root, ops URL and start hook to backup abort",
        )


def preflight_new_outputs(backup_dir: Path, backup_id: str, node: str) -> None:
    for kind in ("artifact", "manifest", "signature"):
        ensure_new_output(backup_dir, backup_id, node, kind)


def ensure_new_output(backup_dir: Path, backup_id: str, node: str, kind: str) -> None:
    if kind not in ("artifact", "manifest", "signature"):
        raise _err("invalid backup output kind", "BAK081")
    root = _prepare_backup_dir(backup_dir, create=False)
    if not _lexists(root):
        return
    path = output_paths(root, backup_id, node)[kind]
    _check_target(root, path, label=f"backup {kind}")
    if _lexists(path):
        raise _err(
            f"refusing to overwrite existing backup {kind} output",
            "BAK086",
            hint="choose a new --backup-id; existing signed backup files are never overwritten",
        )


def _fsync_dir(path: Path) -> None:
    if os.name == "nt":
        return
    try:
        fd = os.open(str(path), os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError:
        pass


def acquire_lock(backup_dir: Path, *, backup_id: str, node: str, now: Any = None) -> Path:
    backup_id = validate_backup_id(backup_id)
    node = validate_node(node)
    root = _prepare_backup_dir(backup_dir, create=True)
    lock = lock_path(root)
    _check_target(root, lock, label="backup lock")
    if _lexists(lock):
        if _is_link(lock):
            raise _err("existing backup lock must not be a symlink or junction", "BAK083")
        detail = ""
        try:
            detail = _read_regular_text(lock, max_bytes=MAX_LOCK_BYTES, label="backup lock").strip()[:200]
        except MeshctlError:
            detail = "unreadable or invalid lock"
        raise _err(
            f"another backup appears to be running (lock {lock}: {detail})",
            "BAK050",
            hint="verify no helper is running, then use `meshctl backup abort` with the matching trusted arguments",
        )
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(str(lock), flags, 0o600)
    except FileExistsError as exc:
        raise _err(f"another backup appears to be running (lock {lock})", "BAK050") from exc
    except OSError as exc:
        raise _err(f"cannot create backup lock: {exc}", "BAK050") from exc
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(
                f"pid={os.getpid()} backup_id={backup_id} node={node} started_at={isoformat_z(now)}\n"
            )
            fh.flush()
            os.fsync(fh.fileno())
        _fsync_dir(root)
    except Exception as exc:
        try:
            lock.unlink()
        except OSError:
            pass
        raise _err(f"cannot write backup lock: {exc}", "BAK050") from exc
    return lock


def _parse_lock(text: str) -> dict[str, Any]:
    tokens = text.split()
    if len(tokens) != 4:
        raise _err("backup lock format is unknown", "BAK082")
    fields: dict[str, str] = {}
    for token in tokens:
        if "=" not in token:
            raise _err("backup lock format is unknown", "BAK082")
        key, value = token.split("=", 1)
        if key in fields or key not in ("pid", "backup_id", "node", "started_at") or not value:
            raise _err("backup lock format is unknown", "BAK082")
        fields[key] = value
    if set(fields) != {"pid", "backup_id", "node", "started_at"}:
        raise _err("backup lock format is unknown", "BAK082")
    if not _PID_RE.fullmatch(fields["pid"]):
        raise _err("backup lock pid is invalid", "BAK082")
    return {
        "pid": int(fields["pid"]),
        "backup_id": validate_backup_id(fields["backup_id"]),
        "node": validate_node(fields["node"]),
        "started_at": fields["started_at"],
    }


def read_lock(backup_dir: Path) -> dict[str, Any]:
    root = _prepare_backup_dir(backup_dir, create=False)
    lock = lock_path(root)
    if not _lexists(lock):
        raise _err("backup lock is missing or unknown", "BAK082")
    _check_target(root, lock, label="backup lock")
    text = _read_regular_text(lock, max_bytes=MAX_LOCK_BYTES, label="backup lock")
    return _parse_lock(text)


def release_lock(backup_dir: Path, *, expected: dict[str, Any] | None = None) -> bool:
    root = _prepare_backup_dir(backup_dir, create=False)
    if not _lexists(root):
        return False
    lock = lock_path(root)
    if not _lexists(lock):
        return False
    _check_target(root, lock, label="backup lock")
    if expected is not None:
        observed = _parse_lock(_read_regular_text(lock, max_bytes=MAX_LOCK_BYTES, label="backup lock"))
        for key in ("pid", "backup_id", "node"):
            if observed.get(key) != expected.get(key):
                raise _err("backup lock does not match the unfinished session", "BAK082")
    else:
        _read_regular_text(lock, max_bytes=MAX_LOCK_BYTES, label="backup lock")
    try:
        lock.unlink()
    except OSError as exc:
        raise _err("cannot remove backup lock", "BAK086") from exc
    _fsync_dir(root)
    return True


def release_lock_path(lock: Path | None) -> bool:
    if lock is None:
        return False
    path = Path(lock)
    if not _lexists(path):
        return False
    if _is_link(path):
        raise _err("backup lock must not be a symlink or junction", "BAK083")
    try:
        st = os.lstat(path)
        if not stat.S_ISREG(st.st_mode):
            raise _err("backup lock is not a regular file", "BAK082")
        path.unlink()
        return True
    except OSError as exc:
        raise _err("cannot remove backup lock", "BAK086") from exc


def pid_alive(pid: int) -> bool:
    pid = validate_pid(pid)
    if os.name == "nt":
        try:
            import ctypes

            kernel32 = ctypes.windll.kernel32
            handle = kernel32.OpenProcess(0x1000, False, pid)
            if handle:
                kernel32.CloseHandle(handle)
                return True
            return int(kernel32.GetLastError()) == 5
        except (AttributeError, OSError):
            return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    return True


def _matching_transient_paths(root: Path, backup_id: str, node: str, pid: int) -> list[Path]:
    backup_id = validate_backup_id(backup_id)
    node = validate_node(node)
    validate_pid(pid)
    paths = output_paths(root, backup_id, node)
    patterns = tuple(
        re.compile(rf"^\.{re.escape(paths[kind].name)}\.tmp-[0-9a-f]{{12}}$")
        for kind in ("artifact", "manifest", "signature")
    )
    names: list[Path] = []
    for entry in root.iterdir():
        if any(pattern.fullmatch(entry.name) for pattern in patterns):
            names.append(entry)
    return sorted(names)


def _validate_removable(root: Path, path: Path, *, label: str, kind: str) -> None:
    _check_target(root, path, label=label)
    if not _lexists(path):
        return
    if _is_link(path):
        raise _err(f"{label} must not be a symlink or junction", "BAK083")
    st = os.lstat(path)
    if kind == "directory":
        if not stat.S_ISDIR(st.st_mode):
            raise _err(f"{label} is not a directory", "BAK085")
        for current, dirs, files in os.walk(path, followlinks=False):
            for name in list(dirs) + list(files):
                child = Path(current) / name
                if _is_link(child):
                    raise _err(f"{label} contains a symlink or junction", "BAK083")
    elif kind == "file":
        if not stat.S_ISREG(st.st_mode):
            raise _err(f"{label} is not a regular file", "BAK085")
    else:
        raise _err(f"{label} has an invalid cleanup type", "BAK085")


def _cleanup_preflight(root: Path, doc: dict[str, Any]) -> list[tuple[Path, str, str]]:
    backup_id = doc["backup_id"]
    node = doc["node"]
    pid = validate_pid(doc["pid"])
    paths = output_paths(root, backup_id, node)
    manifest_path = paths["manifest"]
    signature_path = paths["signature"]
    artifact_path = paths["artifact"]
    payload_path = paths["payload"]
    for label, path in (("manifest", manifest_path), ("signature", signature_path)):
        _validate_removable(root, path, label=f"backup {label}", kind="file")
    manifest_exists = _lexists(manifest_path)
    signature_exists = _lexists(signature_path)
    if doc["phase"] == "published" or (manifest_exists and signature_exists) or (signature_exists and not manifest_exists):
        raise _err(
            "refusing to abort a published or signed backup output; inspect and archive it manually",
            "BAK086",
        )
    if manifest_exists and doc["phase"] not in ("publishing", "artifact_written", "manifest_written"):
        raise _err(
            "refusing to abort a signed manifest outside an interrupted publish phase",
            "BAK086",
        )
    candidates: list[tuple[Path, str, str]] = []
    if manifest_exists:
        candidates.append((manifest_path, "manifest", "file"))
    for label, path in (("artifact", artifact_path), ("payload", payload_path)):
        _validate_removable(root, path, label=f"backup {label}", kind="file")
        if _lexists(path):
            candidates.append((path, label, "file"))
    staging_path = root / f".staging-{backup_id}-{pid}"
    _validate_removable(root, staging_path, label="backup staging", kind="directory")
    if _lexists(staging_path):
        candidates.append((staging_path, "staging", "directory"))
    for path in _matching_transient_paths(root, backup_id, node, pid):
        _validate_removable(root, path, label="backup temporary output", kind="file")
        candidates.append((path, "transient", "file"))
    return candidates


def _remove_candidates(candidates: list[tuple[Path, str, str]]) -> list[str]:
    removed: list[str] = []
    for path, label, kind in candidates:
        if not _lexists(path):
            continue
        if _is_link(path):
            raise _err(f"backup {label} became a symlink; refusing cleanup", "BAK083")
        st = os.lstat(path)
        if kind == "directory":
            if not stat.S_ISDIR(st.st_mode):
                raise _err(f"backup {label} is not a directory; refusing cleanup", "BAK085")
        elif not stat.S_ISREG(st.st_mode):
            raise _err(f"backup {label} is not a regular file; refusing cleanup", "BAK085")
        try:
            if kind == "directory":
                shutil.rmtree(path)
            else:
                path.unlink()
        except OSError as exc:
            raise _err(f"cannot remove unfinished backup {label}: {exc}", "BAK086") from exc
        removed.append(path.name)
    return removed


def verify_session_config(
    doc: dict[str, Any],
    *,
    state_root: Path,
    ops_url: str,
    start_cmd: str | None,
) -> None:
    normalized_start = normalize_command(start_cmd)
    observed_start_digest = _digest_text(normalized_start)
    if not hmac.compare_digest(str(doc.get("start_cmd_sha256") or ""), str(observed_start_digest or "")):
        raise _err("trusted abort start hook does not match the unfinished session", "BAK087")
    expected_state_digest = _digest_path(state_root)
    expected_ops_digest = _digest_text(_normalize_ops_url(ops_url))
    if not hmac.compare_digest(doc["state_root_sha256"], expected_state_digest):
        raise _err("trusted abort state root does not match the unfinished session", "BAK087")
    if not hmac.compare_digest(doc["ops_url_sha256"], str(expected_ops_digest or "")):
        raise _err("trusted abort ops URL does not match the unfinished session", "BAK087")
    expected = compute_config_sha256(
        backup_id=doc["backup_id"],
        node=doc["node"],
        state_root=state_root,
        ops_url=ops_url,
        start_cmd=normalized_start,
    )
    if not hmac.compare_digest(doc["config_sha256"], expected):
        raise _err(
            "current abort parameters do not match the unfinished session configuration",
            "BAK087",
        )


def _best_effort_needs_abort(backup_dir: Path, doc: dict[str, Any]) -> None:
    try:
        update_session(backup_dir, doc, phase="needs_abort")
    except MeshctlError:
        return


def abort_backup_session(
    *,
    backup_dir: Path,
    state_root: Path,
    ops_url: str | None = None,
    ops_token: str | None = None,
    ops_token_file: Path | None = None,
    headscale_start_cmd: str | None = None,
    backup_id: str | None = None,
    transports: Any = None,
) -> dict[str, Any]:
    from .backup import DEFAULT_OPS_URL, MaintenanceClient, _run_hook

    root_path = Path(backup_dir)
    state_root = Path(state_root)
    trusted_ops_url = _normalize_ops_url(DEFAULT_OPS_URL if ops_url is None else ops_url)
    trusted_start = normalize_command(headscale_start_cmd)
    if backup_id is not None:
        backup_id = validate_backup_id(backup_id)
    if not _lexists(root_path):
        return {
            "ok": True,
            "aborted": False,
            "already_clean": True,
            "backup_id": backup_id,
            "actions": [],
        }
    root = _prepare_backup_dir(root_path, create=False)
    if not _lexists(root):
        return {
            "ok": True,
            "aborted": False,
            "already_clean": True,
            "backup_id": backup_id,
            "actions": [],
        }
    doc = read_session(root)
    if doc is None:
        if _lexists(lock_path(root)):
            if _is_link(lock_path(root)):
                raise _err("backup lock must not be a symlink or junction", "BAK083")
            raise _err(
                "unknown backup lock without a session journal; refusing to touch it",
                "BAK082",
            )
        return {
            "ok": True,
            "aborted": False,
            "already_clean": True,
            "backup_id": backup_id,
            "actions": [],
        }
    if backup_id is not None and backup_id != doc["backup_id"]:
        raise _err("requested backup_id does not match the unfinished session", "BAK087")
    verify_session_config(doc, state_root=state_root, ops_url=trusted_ops_url, start_cmd=trusted_start)

    lock = lock_path(root)
    if _lexists(lock):
        lock_info = read_lock(root)
        if (
            lock_info["backup_id"] != doc["backup_id"]
            or lock_info["node"] != doc["node"]
            or lock_info["pid"] != doc["pid"]
        ):
            raise _err("backup lock does not match the unfinished session", "BAK082")
    elif doc["phase"] != "aborted":
        raise _err("backup lock is missing for the unfinished session; refusing recovery", "BAK082")

    if doc["phase"] in ACTIVE_PHASES and pid_alive(doc["pid"]):
        raise _err(
            "backup session is still active; refusing to abort a running helper",
            "BAK084",
        )
    candidates = _cleanup_preflight(root, doc)
    if doc["phase"] == "aborted":
        _remove_candidates(candidates)
        if _lexists(lock):
            release_lock(root, expected={"pid": doc["pid"], "backup_id": doc["backup_id"], "node": doc["node"]})
        remove_session(root)
        return {
            "ok": True,
            "aborted": False,
            "already_clean": True,
            "backup_id": doc["backup_id"],
            "node": doc["node"],
            "actions": [],
        }

    doc = update_session(root, doc, phase="aborting")
    actions: list[str] = []
    if doc["freeze_attempted"] and not doc["freeze_thawed"]:
        token_file = Path(ops_token_file) if ops_token_file else state_root / "secrets" / "ops.token"
        try:
            client = MaintenanceClient(
                base_url=trusted_ops_url,
                token=ops_token,
                token_file=None if ops_token else token_file,
                transport=transports,
            )
            client.thaw(doc["freeze_id"])
        except Exception:
            _best_effort_needs_abort(root, doc)
            raise
        doc = update_session(root, doc, freeze_thawed=True)
        actions.append("thawed_freeze")
    if doc["quiesce_attempted"] and not doc["headscale_started"]:
        if trusted_start is None:
            _best_effort_needs_abort(root, doc)
            raise _err(
                "trusted --headscale-start-cmd is required to restart Headscale",
                "BAK087",
            )
        expected_digest = _digest_text(trusted_start)
        if not hmac.compare_digest(str(doc.get("start_cmd_sha256") or ""), str(expected_digest or "")):
            _best_effort_needs_abort(root, doc)
            raise _err("trusted abort start hook does not match the unfinished session", "BAK087")
        try:
            _run_hook(trusted_start)
        except Exception:
            _best_effort_needs_abort(root, doc)
            raise
        doc = update_session(root, doc, headscale_started=True)
        actions.append("restarted_headscale")
    removed = _remove_candidates(candidates)
    actions.extend(f"removed:{name}" for name in removed)
    doc = update_session(root, doc, phase="aborted")
    if _lexists(lock):
        try:
            release_lock(root, expected={"pid": doc["pid"], "backup_id": doc["backup_id"], "node": doc["node"]})
        except Exception:
            _best_effort_needs_abort(root, doc)
            raise
    try:
        remove_session(root)
    except Exception:
        _best_effort_needs_abort(root, doc)
        raise
    return {
        "ok": True,
        "aborted": True,
        "already_clean": False,
        "backup_id": doc["backup_id"],
        "node": doc["node"],
        "thawed": bool(doc["freeze_attempted"] and doc["freeze_thawed"]),
        "restarted_headscale": bool(doc["quiesce_attempted"] and doc["headscale_started"]),
        "actions": actions,
    }
