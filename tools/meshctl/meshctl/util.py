"""Shared helpers: paths, base64url, canonical JSON, atomic writes, permissions."""

from __future__ import annotations

import base64
import hashlib
import json
import math
import os
import re
import secrets
import stat
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

IS_WINDOWS = os.name == "nt"


class MeshctlError(Exception):
    """Error carrying a stable code, message, optional hint and exit code."""

    def __init__(self, message: str, *, code: str = "E000", hint: str = "", exit_code: int = 1):
        super().__init__(message)
        self.code = code
        self.message = message
        self.hint = hint
        self.exit_code = exit_code


def repo_root() -> Path:
    env = os.environ.get("OWNMESH_REPO_ROOT")
    if env:
        return Path(env).resolve()
    # tools/meshctl/meshctl/util.py -> repository root
    return Path(__file__).resolve().parents[3]


def now_utc() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def isoformat_z(dt: datetime | None = None) -> str:
    dt = dt or now_utc()
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso8601(text: str) -> datetime:
    text = text.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    dt = datetime.fromisoformat(text)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64u_decode(text: str) -> bytes:
    if not re.fullmatch(r"[A-Za-z0-9_-]*", text or ""):
        raise ValueError("not base64url")
    padded = text + "=" * ((4 - len(text) % 4) % 4)
    return base64.urlsafe_b64decode(padded.encode("ascii"))


def hex_encode(data: bytes) -> str:
    return data.hex()


def random_hex(nbytes: int = 16) -> str:
    return secrets.token_hex(nbytes)


def random_token(nbytes: int = 32) -> str:
    """43-character unpadded base64url token (256-bit)."""
    return b64u_encode(secrets.token_bytes(nbytes))


def sha256_bytes(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canon_validate(value: Any, path: str = "$") -> None:
    if value is None or isinstance(value, bool):
        return
    if isinstance(value, str):
        try:
            value.encode("utf-8")
        except UnicodeEncodeError as exc:  # lone surrogates
            raise ValueError(f"non-UTF-8 string at {path}") from exc
        return
    if isinstance(value, int):
        if abs(value) > (2**53 - 1):
            raise ValueError(f"integer outside +/- (2^53-1) at {path}")
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError(f"non-finite number at {path}")
        return
    if isinstance(value, list):
        for i, item in enumerate(value):
            _canon_validate(item, f"{path}[{i}]")
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise ValueError(f"non-string key at {path}")
            _canon_validate(item, f"{path}.{key}")
        return
    raise ValueError(f"unsupported canonical JSON value at {path}: {type(value).__name__}")


def canonical_json(value: Any) -> str:
    """rfc8785-style-v1 subset used across OwnMesh contracts (UTF-8, sorted keys, no whitespace)."""
    _canon_validate(value)
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def canonical_bytes(value: Any) -> bytes:
    return canonical_json(value).encode("utf-8")


def try_chmod(path: Path, mode: int) -> bool:
    """Best-effort POSIX mode. Returns True when applied, False on Windows/unsupported."""
    if IS_WINDOWS:
        return False
    try:
        os.chmod(path, mode)
        return True
    except OSError:
        return False


def try_chown(path: Path, uid: int | None, gid: int | None) -> bool:
    if IS_WINDOWS or (uid is None and gid is None):
        return False
    try:
        os.chown(path, -1 if uid is None else uid, -1 if gid is None else gid)
        return True
    except OSError:
        return False


def is_root() -> bool:
    if IS_WINDOWS:
        return False
    try:
        return os.geteuid() == 0
    except AttributeError:
        return False


def current_uid_gid() -> tuple[int, int] | None:
    if IS_WINDOWS:
        return None
    try:
        return os.getuid(), os.getgid()
    except AttributeError:
        return None


def _fsync_dir(path: Path) -> None:
    if IS_WINDOWS:
        return
    try:
        fd = os.open(str(path), os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError:
        pass


def atomic_write_bytes(
    path: Path,
    data: bytes,
    *,
    mode: int | None = None,
    uid: int | None = None,
    gid: int | None = None,
    create_parents: bool = True,
    parent_mode: int | None = None,
    strict_permissions: bool = False,
    exclusive: bool = False,
) -> None:
    """Publish a synced temporary file, optionally refusing any existing name."""
    path = Path(path)
    if create_parents:
        ensure_dir(path.parent, mode=parent_mode, strict_permissions=strict_permissions)
    tmp = path.with_name(f".{path.name}.tmp-{secrets.token_hex(6)}")
    fd: int | None = None
    try:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        flags |= getattr(os, "O_CLOEXEC", 0)
        flags |= getattr(os, "O_NOFOLLOW", 0)
        flags |= getattr(os, "O_BINARY", 0)
        create_mode = 0o666 if IS_WINDOWS or mode is None else mode
        fd = os.open(tmp, flags, create_mode)
        if not IS_WINDOWS:
            if mode is not None:
                if strict_permissions:
                    os.fchmod(fd, mode)
                else:
                    try:
                        os.fchmod(fd, mode)
                    except OSError:
                        pass
            if uid is not None or gid is not None:
                own_uid = -1 if uid is None else uid
                own_gid = -1 if gid is None else gid
                if strict_permissions:
                    os.fchown(fd, own_uid, own_gid)
                else:
                    try:
                        os.fchown(fd, own_uid, own_gid)
                    except OSError:
                        pass
        view = memoryview(data)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                raise OSError("short write while writing temporary file")
            view = view[written:]
        os.fsync(fd)
        os.close(fd)
        fd = None
        if mode is not None and IS_WINDOWS:
            try_chmod(tmp, mode)
        if strict_permissions and not IS_WINDOWS:
            _verify_mode_owner(tmp, mode=mode, uid=uid, gid=gid, regular=True)
        if exclusive:
            # Publish only a complete file. link() cannot replace an existing name.
            os.link(tmp, path)
            tmp.unlink()
            _fsync_dir(path.parent)
            return
        os.replace(tmp, path)
        if mode is not None:
            try_chmod(path, mode)
        if uid is not None or gid is not None:
            try_chown(path, uid, gid)
        if strict_permissions and not IS_WINDOWS:
            try:
                _verify_mode_owner(path, mode=mode, uid=uid, gid=gid, regular=True)
            except PermissionError:
                try:
                    path.unlink()
                except OSError:
                    pass
                raise
        _fsync_dir(path.parent)
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass


def _verify_mode_owner(
    path: Path,
    *,
    mode: int | None,
    uid: int | None,
    gid: int | None,
    regular: bool,
) -> None:
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode):
        raise PermissionError(f"refusing symlink at {path}")
    if regular and not stat.S_ISREG(st.st_mode):
        raise PermissionError(f"not a regular file: {path}")
    if mode is not None and (st.st_mode & 0o777) != mode:
        raise PermissionError(f"mode check failed for {path}: expected {mode:o}")
    if uid is not None and st.st_uid != uid:
        raise PermissionError(f"owner check failed for {path}: expected {uid}")
    if gid is not None and st.st_gid != gid:
        raise PermissionError(f"group check failed for {path}: expected {gid}")


def atomic_write_text(path: Path, text: str, **kwargs: Any) -> None:
    atomic_write_bytes(path, text.encode("utf-8"), **kwargs)


def ensure_dir(
    path: Path,
    *,
    mode: int | None = None,
    uid: int | None = None,
    gid: int | None = None,
    strict_permissions: bool = False,
) -> None:
    path = Path(path)
    existed = os.path.lexists(path)
    try:
        path.mkdir(parents=True, exist_ok=True)
        if mode is not None:
            if strict_permissions and not IS_WINDOWS:
                os.chmod(path, mode)
            else:
                try_chmod(path, mode)
        if uid is not None or gid is not None:
            if strict_permissions and not IS_WINDOWS:
                os.chown(path, -1 if uid is None else uid, -1 if gid is None else gid)
            else:
                try_chown(path, uid, gid)
        if strict_permissions and not IS_WINDOWS:
            st = os.lstat(path)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
                raise PermissionError(f"not a real directory: {path}")
            if mode is not None and (st.st_mode & 0o777) != mode:
                raise PermissionError(f"mode check failed for {path}: expected {mode:o}")
            if uid is not None and st.st_uid != uid:
                raise PermissionError(f"owner check failed for {path}: expected {uid}")
            if gid is not None and st.st_gid != gid:
                raise PermissionError(f"group check failed for {path}: expected {gid}")
    except OSError:
        if not existed:
            try:
                path.rmdir()
            except OSError:
                pass
        raise


def posix_mode(path: Path) -> int | None:
    if IS_WINDOWS:
        return None
    try:
        return path.stat().st_mode & 0o777
    except OSError:
        return None


def parse_duration(text: str) -> int:
    """Duration with s/m/h/d/w units -> seconds. Rejects zero, negatives and malformed text."""
    if not isinstance(text, str):
        raise ValueError("duration must be a string")
    m = re.fullmatch(r"([1-9][0-9]*)(s|m|h|d|w)", text)
    if not m:
        raise ValueError(f"bad duration {text!r}")
    unit = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}[m.group(2)]
    return int(m.group(1)) * unit


def format_duration(seconds: int) -> str:
    for unit, size in (("w", 604800), ("d", 86400), ("h", 3600), ("m", 60), ("s", 1)):
        if seconds % size == 0:
            return f"{seconds // size}{unit}"
    return f"{seconds}s"


def read_json(path: Path) -> Any:
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise MeshctlError(f"file not found: {path}", code="E404") from exc
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise MeshctlError(f"cannot read JSON {path}: {exc}", code="E400") from exc


def json_dumps_pretty(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, indent=2, sort_keys=False) + "\n"


def redact(text: str) -> str:
    """Redact obvious secret material from diagnostics."""
    text = re.sub(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", "[redacted-private-key]", text, flags=re.S)
    text = re.sub(r"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]{8,}", r"\1[redacted]", text)
    text = re.sub(r"(?i)((?:password|token|secret|key)\s*[=:]\s*)[^\s,;\"']+", r"\1[redacted]", text)
    return text


def print_err(message: str) -> None:
    print(message, file=sys.stderr)
