"""Operator secret file writers (ACME DNS environment)."""

from __future__ import annotations

import base64
import binascii
import hashlib
import ipaddress
import os
import re
import stat
from pathlib import Path
from typing import Any

from .util import IS_WINDOWS, MeshctlError, atomic_write_bytes, ensure_dir

ACME_DNS_KEYS = (
    "ACME_DNS_NAMESERVER",
    "ACME_DNS_TSIG_KEY_NAME",
    "ACME_DNS_TSIG_KEY",
    "ACME_DNS_TSIG_ALGORITHM",
)
_TSIG_ALGORITHMS = frozenset({"hmac-sha256", "hmac-sha384", "hmac-sha512"})
_MAX_STDIN_CHARS = 65536


def _invalid(message: str) -> MeshctlError:
    return MeshctlError(message, code="SEC001", exit_code=2)


def _path_error(message: str) -> MeshctlError:
    return MeshctlError(message, code="SEC002", exit_code=2)


def _valid_dns_hostname(host: str) -> bool:
    if not host or len(host) > 253:
        return False
    if host.endswith("."):
        host = host[:-1]
    labels = host.split(".")
    if not labels:
        return False
    for label in labels:
        if not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label):
            return False
    return True


def _valid_nameserver(value: str) -> bool:
    if not value or value != value.strip() or any(ord(ch) < 0x21 or ord(ch) == 0x7F for ch in value):
        return False
    if value.startswith("["):
        match = re.fullmatch(r"\[([0-9A-Fa-f:.]+)\]:([1-9][0-9]{0,4})", value)
        if not match:
            return False
        try:
            ipaddress.IPv6Address(match.group(1))
        except ValueError:
            return False
        return 1 <= int(match.group(2)) <= 65535
    if ":" not in value:
        return False
    host, _, port = value.rpartition(":")
    if not host or ":" in host or not re.fullmatch(r"[1-9][0-9]{0,4}", port):
        return False
    if not 1 <= int(port) <= 65535:
        return False
    try:
        ipaddress.IPv4Address(host)
        return True
    except ValueError:
        return _valid_dns_hostname(host)


def _valid_tsig_key_name(value: str) -> bool:
    if not value or value != value.strip() or len(value) > 253:
        return False
    name = value[:-1] if value.endswith(".") else value
    if not name:
        return False
    labels = name.split(".")
    for label in labels:
        if not re.fullmatch(r"[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?", label):
            return False
    return True


def _valid_tsig_key(value: str) -> bool:
    if not value or len(value) > 8192 or value != value.strip():
        return False
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        return False
    if not raw or len(raw) > 4096:
        return False
    return base64.b64encode(raw).decode("ascii") == value


def _check_acme_value(key: str, value: str, line_number: int) -> None:
    if key == "ACME_DNS_NAMESERVER":
        valid = _valid_nameserver(value)
    elif key == "ACME_DNS_TSIG_KEY_NAME":
        valid = _valid_tsig_key_name(value)
    elif key == "ACME_DNS_TSIG_KEY":
        valid = _valid_tsig_key(value)
    else:
        valid = value in _TSIG_ALGORITHMS
    if not valid:
        raise _invalid(f"line {line_number}: invalid value format for {key}")


def _enforce_permissions() -> bool:
    """POSIX secret files must be readable by Caddy UID/GID 20001; fail otherwise."""
    return not IS_WINDOWS


def parse_acme_dns_input(text: str) -> dict[str, str]:
    if not isinstance(text, str) or "\x00" in text or len(text) > _MAX_STDIN_CHARS:
        raise _invalid("stdin is invalid or too large")
    values: dict[str, str] = {}
    for line_number, raw in enumerate(text.splitlines(), 1):
        if raw == "":
            continue
        if "=" not in raw:
            raise _invalid(f"line {line_number}: expected NAME=VALUE")
        key, value = raw.split("=", 1)
        if not key or key != key.strip():
            raise _invalid(f"line {line_number}: malformed key")
        if key not in ACME_DNS_KEYS:
            raise _invalid(f"line {line_number}: unknown key")
        if key in values:
            raise _invalid(f"line {line_number}: duplicate key {key}")
        if not value or value != value.strip():
            raise _invalid(f"line {line_number}: invalid value format for {key}")
        _check_acme_value(key, value, line_number)
        values[key] = value
    missing = [key for key in ACME_DNS_KEYS if key not in values]
    if missing:
        raise _invalid("missing required key(s): " + ", ".join(missing))
    return values


def _is_within(path: Path, ancestor: Path) -> bool:
    path_key = os.path.normcase(os.path.abspath(path))
    ancestor_key = os.path.normcase(os.path.abspath(ancestor))
    try:
        return os.path.commonpath([path_key, ancestor_key]) == ancestor_key
    except ValueError:
        return False


def _reject_symlink_components(path: Path, label: str) -> None:
    current = Path(path.anchor)
    for part in path.parts[1:]:
        current = current / part
        try:
            st = os.lstat(current)
        except FileNotFoundError:
            return
        if stat.S_ISLNK(st.st_mode):
            raise _path_error(f"{label} must not contain a symlink: {current}")
        if not stat.S_ISDIR(st.st_mode):
            raise _path_error(f"{label} must be a directory: {current}")


def _prepare_caddy_dir(state_root: Path) -> Path:
    root = Path(os.path.abspath(state_root))
    if not root.is_absolute():
        raise _path_error("state root must be an absolute path")
    if not IS_WINDOWS and _is_within(root, Path("/etc/ownmesh")):
        raise _path_error("/etc/ownmesh is reserved for backup keys (BOOT013)")
    try:
        root_st = os.lstat(root)
    except FileNotFoundError as exc:
        raise _path_error("state root does not exist") from exc
    if stat.S_ISLNK(root_st.st_mode) or not stat.S_ISDIR(root_st.st_mode):
        raise _path_error("state root must be a real directory")
    _reject_symlink_components(root, "state root")
    secrets_dir = root / "secrets"
    caddy_dir = secrets_dir / "caddy"
    _reject_symlink_components(secrets_dir, "secrets directory")
    _reject_symlink_components(caddy_dir, "Caddy secrets directory")
    strict = _enforce_permissions()
    secrets_existed = os.path.lexists(secrets_dir)
    caddy_existed = os.path.lexists(caddy_dir)
    try:
        ensure_dir(secrets_dir, mode=0o700, strict_permissions=strict)
        ensure_dir(
            caddy_dir,
            mode=0o700,
            uid=20001,
            gid=20001,
            strict_permissions=strict,
        )
    except OSError as exc:
        if not caddy_existed:
            try:
                caddy_dir.rmdir()
            except OSError:
                pass
        if not secrets_existed:
            try:
                secrets_dir.rmdir()
            except OSError:
                pass
        raise _path_error(
            "unable to apply required Caddy secrets directory ownership/mode (20001:20001, 0700)"
        ) from exc
    if not caddy_dir.is_dir() or caddy_dir.is_symlink():
        raise _path_error("Caddy secrets directory is not a real directory")
    return caddy_dir


def set_acme_dns_env(state_root: Path, stdin_text: str) -> dict[str, Any]:
    values = parse_acme_dns_input(stdin_text)
    caddy_dir = _prepare_caddy_dir(Path(state_root))
    strict = _enforce_permissions()
    target = caddy_dir / "acme-dns.env"
    try:
        st = os.lstat(target)
    except FileNotFoundError:
        st = None
    if st is not None and (stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode)):
        raise _path_error("acme-dns.env must be a regular file, not a symlink")
    data = "".join(f"{key}={values[key]}\n" for key in ACME_DNS_KEYS).encode("ascii")
    try:
        atomic_write_bytes(
            target,
            data,
            mode=0o400,
            uid=20001,
            gid=20001,
            create_parents=False,
            strict_permissions=strict,
        )
    except OSError as exc:
        raise _path_error(
            "unable to apply required acme-dns.env ownership/mode (20001:20001, 0400)"
        ) from exc
    digest = hashlib.sha256(data).hexdigest()
    return {
        "path": target,
        "keys": list(ACME_DNS_KEYS),
        "sha256": digest,
    }
