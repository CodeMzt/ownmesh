"""First-install bootstrap: directories, groups, keys, tokens, Argon2id verifier, TOTP."""

from __future__ import annotations

import base64
import getpass
import ipaddress
import os
import platform
import secrets as pysecrets
import shutil
import stat
import subprocess
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from argon2 import PasswordHasher
from argon2.low_level import Type as Argon2Type
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from .config import validate_deployment_data
from .keys import (
    CONTROL_GID,
    CONTROL_UID,
    generate_ed25519_key_file,
    generate_ops_token_file,
    key_fingerprint,
    manifest_path,
    new_kid,
    public_from_seed,
    upsert_manifest,
)
from .render import (
    _is_managed_render_tree,
    _render_permission_specs,
    load_image_lock,
    render_all,
    repair_render_permissions,
    write_config_file,
    write_render,
)
from .util import (
    MeshctlError,
    IS_WINDOWS,
    atomic_write_bytes,
    atomic_write_text,
    b64u_encode,
    ensure_dir,
    format_duration,
    is_root,
    isoformat_z,
    json_dumps_pretty,
    now_utc,
    random_hex,
    random_token,
    sha256_hex,
    try_chmod,
    try_chown,
)

ARGON2_TIME = 3
ARGON2_MEMORY_KIB = 65536
ARGON2_PARALLELISM = 1
ARGON2_HASH_LEN = 32
ARGON2_SALT_LEN = 16
MIN_ADMIN_PASSWORD_LEN = 12

# host directories backing Compose named volumes (driver_opts bind -> deterministic helper paths)
VOLUME_DIRS = {
    "control-data": (0o700, CONTROL_UID, CONTROL_GID),
    "auth-secrets": (0o700, CONTROL_UID, CONTROL_GID),
    "headscale-data": (0o700, 20002, 20002),
    "caddy-data": (0o700, 20001, 20001),
    "caddy-config": (0o700, 20001, 20001),
    "egress-state": (0o700, 10003, 10003),
    "overlay-state": (0o700, 20003, 20003),
}

_BOOTSTRAP_PATH_UNSAFE = "BOOT013"
_STATE_ROOT_STANDARD = frozenset({"config", "secrets", "volumes", "egress-tls", "backups"})
_SECRET_TOP_DIRS = frozenset({
    "signing",
    "control",
    "egress",
    "caddy",
    "headscale",
    "overlay",
    "rotation-plans",
    "quarantine",
    "egress-proxy",
})
_SECRET_ROOT_FILES = frozenset({
    "master.key",
    "master.key.new",
    "ops.token",
    "ops.token.lock",
    "headscale.api_key",
    "keys-manifest.json",
    "egress.service_token",
    "egress.metrics_token",
})
_TLS_TOP_DIRS = frozenset({"hy2", "metrics"})
_TLS_TOP_FILES = frozenset({"pins.json", "egress-tls.key", "egress-tls.crt", "key.pem", "cert.pem"})
_TLS_LEAF_FILES = frozenset({"key.pem", "cert.pem", "egress-tls.key", "egress-tls.crt"})
_RUNTIME_TOP_DIRS = frozenset({"control", "egress", "firewall"})


def _unsafe_path_error(message: str) -> MeshctlError:
    return MeshctlError(message, code=_BOOTSTRAP_PATH_UNSAFE, exit_code=1)


def _lstat_optional(path: Path) -> os.stat_result | None:
    try:
        return path.lstat()
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise _unsafe_path_error(f"cannot inspect bootstrap path {path}: {exc}") from exc


def _is_link_path(path: Path) -> bool:
    try:
        if path.is_symlink():
            return True
        junction = getattr(path, "is_junction", None)
        return bool(junction()) if junction is not None else False
    except OSError:
        return True


def _absolute_lexical(path: Path) -> Path:
    return Path(os.path.abspath(os.fspath(path)))


def _path_key(path: Path) -> str:
    return os.path.normcase(os.fspath(_absolute_lexical(path)))


def _reserved_root_reason(
    path: Path,
    *,
    cwd: Path | None = None,
    home: Path | None = None,
) -> str | None:
    """Pure lexical rejection of filesystem root, cwd and the home directory.

    This helper intentionally performs no directory mutation or recursive filesystem
    operation so root-path rejection can be tested without touching host paths.
    """
    candidate = _absolute_lexical(path)
    if candidate == Path(candidate.anchor):
        return "filesystem root"
    cwd_path = _absolute_lexical(cwd if cwd is not None else Path.cwd())
    if _path_key(candidate) == _path_key(cwd_path):
        return "current working directory"
    if home is not None:
        home_path = _absolute_lexical(home)
    else:
        try:
            home_path = _absolute_lexical(Path.home())
        except (OSError, RuntimeError):
            home_path = None
    if home_path is not None and _path_key(candidate) == _path_key(home_path):
        return "user home directory"
    return None


def _assert_no_link_components(path: Path) -> None:
    absolute = _absolute_lexical(path)
    current = Path(absolute.anchor)
    for part in absolute.parts[1:]:
        current = current / part
        st = _lstat_optional(current)
        if st is None:
            break
        if _is_link_path(current):
            raise _unsafe_path_error(f"bootstrap path contains a symlink or junction: {current}")
        if not stat.S_ISDIR(st.st_mode):
            if current != absolute:
                raise _unsafe_path_error(f"bootstrap path component is not a directory: {current}")
            break


def _require_safe_dir(path: Path, label: str) -> None:
    reason = _reserved_root_reason(path)
    if reason:
        raise _unsafe_path_error(f"refusing to manage {label} at {reason}: {path}")
    _assert_no_link_components(path)
    st = _lstat_optional(path)
    if st is None:
        return
    if _is_link_path(path) or not stat.S_ISDIR(st.st_mode):
        raise _unsafe_path_error(f"{label} must be a real directory, not a link or file: {path}")
    try:
        resolved = path.resolve(strict=True)
    except OSError as exc:
        raise _unsafe_path_error(f"cannot resolve {label} {path}: {exc}") from exc
    if resolved == Path(resolved.anchor):
        raise _unsafe_path_error(f"refusing to manage {label} at the filesystem root: {path}")


def _dir_entries(path: Path) -> list[tuple[str, Path, os.stat_result]]:
    try:
        with os.scandir(path) as entries:
            names = sorted(entry.name for entry in entries)
    except OSError as exc:
        raise _unsafe_path_error(f"cannot list bootstrap path {path}: {exc}") from exc
    out: list[tuple[str, Path, os.stat_result]] = []
    for name in names:
        child = path / name
        st = _lstat_optional(child)
        if st is None:
            continue
        if _is_link_path(child):
            raise _unsafe_path_error(f"bootstrap path contains a symlink or junction: {child}")
        out.append((name, child, st))
    return out


def _reject_links_in_tree(root: Path) -> None:
    st = _lstat_optional(root)
    if st is None:
        return
    if _is_link_path(root):
        raise _unsafe_path_error(f"bootstrap path contains a symlink or junction: {root}")
    stack = [root]
    while stack:
        current = stack.pop()
        for _name, child, child_st in _dir_entries(current):
            if stat.S_ISDIR(child_st.st_mode):
                stack.append(child)


def _allowed_config_paths() -> tuple[set[str], set[str]]:
    specs = _render_permission_specs(1, 2)
    dirs = {rel for rel, (_mode, _gid, is_dir) in specs.items() if rel and is_dir}
    files = {rel for rel, (_mode, _gid, is_dir) in specs.items() if rel and not is_dir}
    return dirs, files


def _validate_config_tree(config_dir: Path) -> None:
    if _lstat_optional(config_dir) is None:
        return
    _reject_links_in_tree(config_dir)
    specs = _render_permission_specs(1, 2)
    for rel, (_mode, _gid, is_dir) in specs.items():
        if not rel:
            continue
        path = config_dir / rel
        st = _lstat_optional(path)
        if st is None:
            continue
        if _is_link_path(path) or (stat.S_ISDIR(st.st_mode) != is_dir):
            raise _unsafe_path_error(f"rendered config path namespace conflict: {path}")
        if not is_dir and st.st_nlink != 1:
            raise _unsafe_path_error(f"rendered config file must not be hardlinked: {path}")
    try:
        managed = _is_managed_render_tree(config_dir)
    except MeshctlError as exc:
        raise _unsafe_path_error(f"unsafe rendered config tree: {config_dir}") from exc
    if managed:
        return
    allowed_dirs, allowed_files = _allowed_config_paths()
    stack: list[tuple[Path, str]] = [(config_dir, "")]
    while stack:
        current, prefix = stack.pop()
        for name, child, st in _dir_entries(current):
            rel = f"{prefix}/{name}" if prefix else name
            if stat.S_ISDIR(st.st_mode):
                if rel not in allowed_dirs:
                    raise _unsafe_path_error(f"unexpected directory in config tree: {child}")
                stack.append((child, rel))
            elif stat.S_ISREG(st.st_mode):
                if rel not in allowed_files:
                    raise _unsafe_path_error(f"unexpected file in config tree: {child}")
                if st.st_nlink != 1:
                    raise _unsafe_path_error(f"rendered config file must not be hardlinked: {child}")
            else:
                raise _unsafe_path_error(f"unsafe entry in config tree: {child}")


def _validate_secrets_tree(secrets_dir: Path) -> None:
    if _lstat_optional(secrets_dir) is None:
        return
    _reject_links_in_tree(secrets_dir)
    for name, child, st in _dir_entries(secrets_dir):
        if stat.S_ISDIR(st.st_mode):
            if name not in _SECRET_TOP_DIRS:
                raise _unsafe_path_error(f"unexpected directory in secrets tree: {child}")
        elif stat.S_ISREG(st.st_mode):
            if name not in _SECRET_ROOT_FILES and not name.startswith("master.key.retired-"):
                raise _unsafe_path_error(f"unexpected file in secrets tree: {child}")
        else:
            raise _unsafe_path_error(f"unsafe entry in secrets tree: {child}")


def _validate_volumes_tree(volumes_dir: Path, allowed_top: set[str]) -> None:
    if _lstat_optional(volumes_dir) is None:
        return
    _reject_links_in_tree(volumes_dir)
    for name, child, st in _dir_entries(volumes_dir):
        if name not in allowed_top:
            raise _unsafe_path_error(f"unexpected entry in volumes tree: {child}")
        if not stat.S_ISDIR(st.st_mode):
            raise _unsafe_path_error(f"volume entry must be a real directory: {child}")


def _validate_tls_tree(tls_dir: Path) -> None:
    if _lstat_optional(tls_dir) is None:
        return
    _reject_links_in_tree(tls_dir)
    for name, child, st in _dir_entries(tls_dir):
        if stat.S_ISDIR(st.st_mode):
            if name not in _TLS_TOP_DIRS:
                raise _unsafe_path_error(f"unexpected directory in egress TLS tree: {child}")
            for sub_name, sub_child, sub_st in _dir_entries(child):
                if not stat.S_ISREG(sub_st.st_mode) or sub_name not in _TLS_LEAF_FILES:
                    raise _unsafe_path_error(f"unexpected TLS entry: {sub_child}")
        elif stat.S_ISREG(st.st_mode):
            if name not in _TLS_TOP_FILES:
                raise _unsafe_path_error(f"unexpected file in egress TLS tree: {child}")
        else:
            raise _unsafe_path_error(f"unsafe entry in egress TLS tree: {child}")


def _validate_runtime_tree(run_root: Path) -> None:
    if _lstat_optional(run_root) is None:
        return
    _reject_links_in_tree(run_root)
    for name, child, st in _dir_entries(run_root):
        if name not in _RUNTIME_TOP_DIRS or not stat.S_ISDIR(st.st_mode):
            raise _unsafe_path_error(f"unexpected runtime entry: {child}")


def _allowed_auth_name(name: str) -> bool:
    return (
        name == "admin.verifier"
        or name.startswith("admin.verifier.")
        or name == "admin.totp"
        or name.startswith("admin.totp.")
    )


def _validate_auth_tree(auth_dir: Path) -> None:
    if _lstat_optional(auth_dir) is None:
        return
    _reject_links_in_tree(auth_dir)
    for name, child, st in _dir_entries(auth_dir):
        if not stat.S_ISREG(st.st_mode) or not _allowed_auth_name(name):
            raise _unsafe_path_error(f"unexpected entry in auth-secrets tree: {child}")


def _allowed_backup_name(name: str) -> bool:
    if name == "backup-encryption.key" or name.startswith("backup-encryption.key."):
        return True
    return name.startswith("backup-signing-") and (name.endswith(".key") or name.endswith(".pub.json"))


def _validate_backup_tree(backup_dir: Path) -> None:
    if _lstat_optional(backup_dir) is None:
        return
    _reject_links_in_tree(backup_dir)
    for name, child, st in _dir_entries(backup_dir):
        if not stat.S_ISREG(st.st_mode) or not _allowed_backup_name(name):
            raise _unsafe_path_error(f"unexpected entry in backup-key tree: {child}")


def _validate_backups_tree(backups_dir: Path) -> None:
    if _lstat_optional(backups_dir) is None:
        return
    _reject_links_in_tree(backups_dir)


def _is_within(child: Path, parent: Path) -> bool:
    child_key = _path_key(child)
    parent_key = _path_key(parent)
    if child_key == parent_key:
        return True
    prefix = parent_key if parent_key.endswith(os.sep) else parent_key + os.sep
    return child_key.startswith(prefix)


def _preflight_bootstrap_paths(
    *,
    root: Path,
    config_dir: Path,
    secrets_dir: Path,
    volumes_dir: Path,
    auth_dir: Path,
    run_root: Path,
    tls_dir: Path,
    host_backup_dir: Path,
    explicit_auth_dir: Path | None,
    explicit_run_root: Path | None,
    explicit_tls_dir: Path | None,
    explicit_backup_dir: Path | None,
) -> None:
    """Validate all bootstrap-managed paths before any mkdir/chmod/chown/group/render."""
    _require_safe_dir(root, "state root")
    standard_volume_targets = [volumes_dir / name for name in VOLUME_DIRS if name != "auth-secrets"]
    standard_targets = [
        root,
        config_dir,
        volumes_dir,
        *standard_volume_targets,
        auth_dir,
        secrets_dir,
        secrets_dir / "signing",
        secrets_dir / "control",
        secrets_dir / "egress",
        secrets_dir / "caddy",
        secrets_dir / "headscale",
        secrets_dir / "overlay",
        secrets_dir / "rotation-plans",
        run_root,
        run_root / "control",
        run_root / "egress",
        run_root / "egress" / "proxy",
        tls_dir,
        tls_dir / "hy2",
        tls_dir / "metrics",
        host_backup_dir,
    ]
    for target in standard_targets:
        _require_safe_dir(target, "bootstrap directory")

    defaults = {
        "auth": root / "volumes" / "auth-secrets",
        "runtime": Path("/run/ownmesh"),
        "tls": root / "egress-tls",
        "backup": Path("/etc/ownmesh"),
    }
    custom_targets: list[tuple[str, Path]] = []
    for label, explicit, default in (
        ("auth-secrets", explicit_auth_dir, defaults["auth"]),
        ("runtime root", explicit_run_root, defaults["runtime"]),
        ("egress TLS", explicit_tls_dir, defaults["tls"]),
        ("backup key", explicit_backup_dir, defaults["backup"]),
    ):
        if explicit is None:
            continue
        path = Path(explicit)
        if _path_key(path) == _path_key(default):
            continue
        _require_safe_dir(path, f"custom {label} directory")
        if _is_within(root, path):
            raise _unsafe_path_error(f"custom {label} directory must not be an ancestor of state root: {path}")
        custom_targets.append((label, path))

    for index, (label, path) in enumerate(custom_targets):
        for other_label, other in custom_targets[index + 1 :]:
            if _is_within(path, other) or _is_within(other, path):
                raise _unsafe_path_error(
                    f"custom {label} directory overlaps custom {other_label} directory: {path} / {other}"
                )

    custom_top_names: set[str] = set()
    allowed_volume_top = set(VOLUME_DIRS)
    custom_ancestors: dict[Path, set[str]] = {}
    role_validators = {
        "auth-secrets": _validate_auth_tree,
        "runtime root": _validate_runtime_tree,
        "egress TLS": _validate_tls_tree,
        "backup key": _validate_backup_tree,
    }
    fixed_standard_paths = {
        _path_key(config_dir),
        _path_key(secrets_dir),
        _path_key(tls_dir if explicit_tls_dir is None else root / "egress-tls"),
        _path_key(root / "backups"),
    }
    for label, path in custom_targets:
        if _is_within(path, root):
            relative = _absolute_lexical(path).relative_to(_absolute_lexical(root))
            parts = relative.parts
            if not parts:
                raise _unsafe_path_error(f"custom {label} directory cannot be the state root: {path}")
            if parts[0] in {"config", "secrets", "egress-tls", "backups"}:
                raise _unsafe_path_error(
                    f"custom {label} directory conflicts with the managed state layout: {path}"
                )
            if parts[0] == "volumes":
                if len(parts) != 2 or parts[1] in VOLUME_DIRS:
                    raise _unsafe_path_error(
                        f"custom {label} directory conflicts with volume layout: {path}"
                    )
                allowed_volume_top.add(parts[1])
            else:
                custom_top_names.add(parts[0])
                cur = path
                while _path_key(cur.parent) != _path_key(root):
                    parent = cur.parent
                    if _path_key(parent) in fixed_standard_paths:
                        break
                    custom_ancestors.setdefault(parent, set()).add(cur.name)
                    cur = parent
        role_validators[label](path)

    if _lstat_optional(root) is not None:
        _reject_links_in_tree(root)
        top_entries = _dir_entries(root)
        top_names = {name for name, _child, _st in top_entries}
        allowed_top = set(_STATE_ROOT_STANDARD) | custom_top_names
        for name, child, st in top_entries:
            if name not in allowed_top:
                raise _unsafe_path_error(f"unrelated entry in non-empty state root: {child}")
            if not stat.S_ISDIR(st.st_mode):
                raise _unsafe_path_error(f"state-root entries must be real directories: {child}")
        if top_names == {"backups"}:
            raise _unsafe_path_error(f"state root is an unrelated backups directory: {root}")

    for ancestor, allowed_children in custom_ancestors.items():
        st = _lstat_optional(ancestor)
        if st is None:
            continue
        if not stat.S_ISDIR(st.st_mode) or _is_link_path(ancestor):
            raise _unsafe_path_error(f"custom subpath parent must be a real directory: {ancestor}")
        _reject_links_in_tree(ancestor)
        for name, child, _cst in _dir_entries(ancestor):
            if name not in allowed_children:
                raise _unsafe_path_error(f"unrelated entry in custom subpath parent: {child}")

    _validate_config_tree(config_dir)
    _validate_secrets_tree(secrets_dir)
    _validate_volumes_tree(volumes_dir, allowed_volume_top)
    _validate_tls_tree(tls_dir)
    _validate_runtime_tree(run_root)
    _validate_auth_tree(auth_dir)
    _validate_backup_tree(host_backup_dir)
    _validate_backups_tree(root / "backups")


def _resolve_admin_password(admin_password: str | None, env_var: str | None, stdin: bool, allow_missing: bool) -> str | None:
    if admin_password:
        return admin_password
    if env_var:
        value = os.environ.get(env_var)
        if value:
            return value
        raise MeshctlError(f"environment variable {env_var} is empty or unset", code="BOOT002", exit_code=2)
    if stdin:
        value = os.sys.stdin.readline().rstrip("\r\n")
        if not value:
            raise MeshctlError("no password on stdin", code="BOOT002", exit_code=2)
        return value
    if os.environ.get("MESHCTL_ADMIN_PASSWORD"):
        return os.environ["MESHCTL_ADMIN_PASSWORD"]
    if allow_missing:
        return None
    if os.sys.stdin.isatty():
        first = getpass.getpass("Admin password: ")
        second = getpass.getpass("Repeat admin password: ")
        if first != second:
            raise MeshctlError("passwords do not match", code="BOOT002", exit_code=2)
        return first
    raise MeshctlError(
        "admin password required",
        code="BOOT002",
        hint="pass --admin-password-env VAR, --admin-password-stdin, --admin-password (tests only), or run interactively",
        exit_code=2,
    )


def hash_admin_password(password: str) -> str:
    if len(password) < MIN_ADMIN_PASSWORD_LEN:
        raise MeshctlError(f"admin password must be at least {MIN_ADMIN_PASSWORD_LEN} characters", code="BOOT003", exit_code=2)
    hasher = PasswordHasher(
        time_cost=ARGON2_TIME,
        memory_cost=ARGON2_MEMORY_KIB,
        parallelism=ARGON2_PARALLELISM,
        hash_len=ARGON2_HASH_LEN,
        salt_len=ARGON2_SALT_LEN,
        type=Argon2Type.ID,
    )
    return hasher.hash(password)


def verify_admin_password(phc: str, password: str) -> bool:
    try:
        return PasswordHasher().verify(phc, password)
    except Exception:  # noqa: BLE001 - argon2 raises several exception types
        return False


def generate_totp_seed() -> str:
    return base64.b32encode(pysecrets.token_bytes(20)).decode("ascii").rstrip("=")


def totp_provisioning_uri(seed_b32: str, label: str = "admin", issuer: str = "OwnMesh") -> str:
    from urllib.parse import quote

    return f"otpauth://totp/{quote(issuer)}:{quote(label)}?secret={seed_b32}&issuer={quote(issuer)}&algorithm=SHA1&digits=6&period=30"


def _generate_p256_self_signed(common_name: str, dns_names: list[str], days: int = 365) -> tuple[bytes, bytes, str]:
    key = ec.generate_private_key(ec.SECP256R1())
    now = now_utc()
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    san: list[x509.GeneralName] = [x509.DNSName(n) for n in dict.fromkeys(dns_names)]
    try:
        ipaddress.ip_address(common_name)
        san.append(x509.IPAddress(ipaddress.ip_address(common_name)))
    except ValueError:
        pass
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=days))
        .add_extension(x509.SubjectAlternativeName(san), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    key_pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    spki_der = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    import hashlib

    pin = b64u_encode(hashlib.sha256(spki_der).digest())
    return key_pem, cert_pem, pin


def _spki_pin_from_cert(cert_pem: bytes) -> str:
    import hashlib

    cert = x509.load_pem_x509_certificate(cert_pem)
    der = cert.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return b64u_encode(hashlib.sha256(der).digest())


class BootstrapReport:
    def __init__(self, mode: str) -> None:
        self.mode = mode
        self.created: list[str] = []
        self.existing: list[str] = []
        self.planned: list[str] = []
        self.dirs: list[dict[str, Any]] = []
        self.actions: list[str] = []
        self.warnings: list[str] = []
        self.limitations: list[str] = []
        self.report: dict[str, Any] = {}

    def add_dir(self, path: Path, mode: int, owner: str, *, apply: bool, uid: int | None = None, gid: int | None = None) -> None:
        self.dirs.append({"path": path.as_posix(), "mode": f"{mode:04o}", "owner": owner})
        st = _lstat_optional(path)
        if st is not None and (_is_link_path(path) or not stat.S_ISDIR(st.st_mode)):
            raise _unsafe_path_error(f"bootstrap directory must be a real directory: {path}")
        if apply:
            before = st is not None
            ensure_dir(path, mode=mode, uid=uid, gid=gid)
            if not before:
                self.actions.append(f"mkdir {path} ({mode:04o} {owner})")

    def add_file(self, path: Path, description: str, *, apply: bool) -> bool:
        """Returns True when the file should be created (does not exist), False when kept."""
        st = _lstat_optional(path)
        if st is not None:
            if _is_link_path(path) or not stat.S_ISREG(st.st_mode):
                raise _unsafe_path_error(f"bootstrap file must be a regular non-link file: {path}")
            self.existing.append(path.as_posix())
            return False
        if apply:
            self.created.append(path.as_posix())
        else:
            self.planned.append(path.as_posix())
        return True


def bootstrap(
    *,
    deployment_path: Path | None = None,
    deployment: dict[str, Any] | None = None,
    state_root: Path,
    auth_secrets_dir: Path | None = None,
    backup_key_dir: Path | None = None,
    runtime_root: Path | None = None,
    egress_tls_dir: Path | None = None,
    apply: bool = False,
    admin_password: str | None = None,
    admin_password_env: str | None = None,
    admin_password_stdin: bool = False,
    profile: str = "single-host",
    with_egress: bool = False,
    with_totp: bool = False,
    http_gid: int | None = None,
    egress_gid: int | None = None,
    image_lock_path: Path | None = None,
    manage_groups: bool = True,
    now: datetime | None = None,
) -> BootstrapReport:
    if deployment is None and deployment_path is not None:
        from .config import load_deployment

        deployment = load_deployment(deployment_path)
    if deployment is not None:
        issues = validate_deployment_data(deployment, strict=True, profile=profile)
        if any(i.severity == "error" for i in issues):
            raise MeshctlError("deployment configuration is invalid: " + "; ".join(i.format_text() for i in issues), code="BOOT001", exit_code=2)
    now = now or now_utc()
    root = Path(state_root)
    auth_dir = Path(auth_secrets_dir) if auth_secrets_dir else root / "volumes" / "auth-secrets"
    host_backup_dir = Path(backup_key_dir) if backup_key_dir else Path("/etc/ownmesh")
    run_root = Path(runtime_root) if runtime_root else Path("/run/ownmesh")
    tls_dir = Path(egress_tls_dir) if egress_tls_dir else root / "egress-tls"
    secrets_dir = root / "secrets"
    config_dir = root / "config"
    volumes_dir = root / "volumes"
    _preflight_bootstrap_paths(
        root=root,
        config_dir=config_dir,
        secrets_dir=secrets_dir,
        volumes_dir=volumes_dir,
        auth_dir=auth_dir,
        run_root=run_root,
        tls_dir=tls_dir,
        host_backup_dir=host_backup_dir,
        explicit_auth_dir=Path(auth_secrets_dir) if auth_secrets_dir is not None else None,
        explicit_run_root=Path(runtime_root) if runtime_root is not None else None,
        explicit_tls_dir=Path(egress_tls_dir) if egress_tls_dir is not None else None,
        explicit_backup_dir=Path(backup_key_dir) if backup_key_dir is not None else None,
    )
    mode_label = "applied" if apply else "dry-run"
    rep = BootstrapReport(mode_label)
    rep.report["mode"] = mode_label
    rep.report["platform"] = {
        "system": platform.system(),
        "is_windows": IS_WINDOWS,
        "is_root": is_root(),
        "posix_modes_enforced": not IS_WINDOWS and (is_root() or True),
        "chown_enforced": (not IS_WINDOWS) and is_root(),
    }
    if IS_WINDOWS:
        rep.limitations.append("Windows host: POSIX modes/ownership are recorded in the plan only; run bootstrap --apply on the Linux control/egress host to enforce 0700/0400 and UID/GID ownership.")
    elif not is_root():
        rep.limitations.append("Non-root: directories/files are created with best-effort modes in this test mode; chown to service UIDs/GIDs and group creation are recorded as a root execution plan, not applied.")
    rep.limitations.append("Argon2id/TOTP files are written to the host auth-secrets volume directory; container start order, Headscale real-binary checks, and Docker Compose validation require a Linux host with Docker (not verified here).")

    root_uid = CONTROL_UID if apply and not IS_WINDOWS and is_root() else None
    root_gid = CONTROL_GID if apply and not IS_WINDOWS and is_root() else None

    # Resolve group GIDs (install-time allocation). Preserve explicit values, else existing .env, else defaults.
    http_gid = http_gid or _gid_from_env(config_dir / ".env", "MESH_HTTP_GID") or 21001
    egress_gid = egress_gid or _gid_from_env(config_dir / ".env", "MESH_EGRESS_GID") or 21002
    if http_gid == egress_gid:
        raise MeshctlError("ownmesh-http and ownmesh-egress GIDs must differ", code="BOOT004", exit_code=2)

    # ---- directory tree -----------------------------------------------------
    rep.add_dir(root, 0o700, "root:root", apply=apply, uid=0 if root_uid is not None else None, gid=0 if root_uid is not None else None)
    rep.add_dir(
        config_dir,
        0o750,
        f"root:{CONTROL_GID} (rendered tree)",
        apply=apply,
        uid=0 if root_uid is not None else None,
        gid=CONTROL_GID if root_uid is not None else None,
    )
    rep.add_dir(volumes_dir, 0o700, "root:root", apply=apply, uid=0 if root_uid is not None else None, gid=0 if root_uid is not None else None)
    for name, (dmode, duid, dgid) in VOLUME_DIRS.items():
        if name == "auth-secrets":
            continue  # handled via auth_dir below so tests can relocate it
        rep.add_dir(volumes_dir / name, dmode, f"{duid}:{dgid}", apply=apply, uid=duid if root_uid is not None else None, gid=dgid if root_uid is not None else None)
    rep.add_dir(auth_dir, 0o700, f"{CONTROL_UID}:{CONTROL_GID}", apply=apply, uid=root_uid, gid=root_gid)
    rep.add_dir(secrets_dir, 0o700, f"{CONTROL_UID}:{CONTROL_GID}", apply=apply, uid=root_uid, gid=root_gid)
    rep.add_dir(secrets_dir / "signing", 0o700, f"{CONTROL_UID}:{CONTROL_GID}", apply=apply, uid=root_uid, gid=root_gid)
    rep.add_dir(secrets_dir / "control", 0o700, f"{CONTROL_UID}:{CONTROL_GID}", apply=apply, uid=root_uid, gid=root_gid)
    rep.add_dir(secrets_dir / "egress", 0o700, "10003:10003", apply=apply, uid=10003 if root_uid is not None else None, gid=10003 if root_uid is not None else None)
    rep.add_dir(secrets_dir / "caddy", 0o700, "20001:20001", apply=apply, uid=20001 if root_uid is not None else None, gid=20001 if root_uid is not None else None)
    rep.add_dir(secrets_dir / "headscale", 0o700, "20002:20002", apply=apply, uid=20002 if root_uid is not None else None, gid=20002 if root_uid is not None else None)
    rep.add_dir(secrets_dir / "overlay", 0o700, "20003:20003", apply=apply, uid=20003 if root_uid is not None else None, gid=20003 if root_uid is not None else None)
    rep.add_dir(run_root, 0o755, "root:root", apply=apply)
    rep.add_dir(run_root / "control", 0o750, "10001:ownmesh-http", apply=apply, uid=root_uid, gid=http_gid if root_uid is not None else None)
    rep.add_dir(run_root / "egress", 0o750, "10003:ownmesh-egress", apply=apply, uid=10003 if root_uid is not None else None, gid=egress_gid if root_uid is not None else None)
    # G4-01: provider-owned writable subdirectory for egress-proxy control.sock
    rep.add_dir(run_root / "egress" / "proxy", 0o750, "10002:ownmesh-egress", apply=apply, uid=10002 if root_uid is not None else None, gid=egress_gid if root_uid is not None else None)
    rep.add_dir(tls_dir, 0o750, "10003:ownmesh-egress", apply=apply, uid=10003 if root_uid is not None else None, gid=egress_gid if root_uid is not None else None)

    # ---- groups plan / creation --------------------------------------------
    rep.report["groups"] = {
        "ownmesh-http": {"gid": http_gid, "members": [10001, 20001], "purpose": "control plane app.sock <-> Caddy Unix socket access (dir 0750 10001:ownmesh-http, socket 0660)"},
        "ownmesh-egress": {"gid": egress_gid, "members": [10002, 10003], "purpose": "egress runtime dir 0750 10003:ownmesh-egress, hy2 key 0440 group-readable by egress-proxy, proxy/control.sock dir 0750 10002:ownmesh-egress"},
    }
    group_actions: list[dict[str, Any]] = []
    for group_name, gid in (("ownmesh-http", http_gid), ("ownmesh-egress", egress_gid)):
        action = {"group": group_name, "gid": gid, "command": f"groupadd --system --gid {gid} {group_name}", "applied": False, "status": "planned"}
        if apply and manage_groups and not IS_WINDOWS and is_root():
            try:
                exists = subprocess.run(["getent", "group", group_name], capture_output=True, text=True)
            except OSError:
                exists = None
            if exists is not None and exists.returncode == 0:
                action["status"] = "exists"
            else:
                try:
                    proc = subprocess.run(["groupadd", "--system", "--gid", str(gid), group_name], capture_output=True, text=True)
                    action["status"] = "created" if proc.returncode == 0 else "failed"
                    action["applied"] = proc.returncode == 0
                    if proc.returncode != 0:
                        action["error"] = (proc.stderr or proc.stdout).strip()[:200]
                except OSError as exc:
                    action["status"] = "unavailable"
                    action["error"] = str(exc)
        group_actions.append(action)
    rep.report["group_actions"] = group_actions

    # ---- render non-secret configuration into <state_root>/config ----------
    render_report: dict[str, Any] = {"performed": False}
    if deployment is not None:
        lock = load_image_lock(image_lock_path)
        rendered = render_all(deployment, profile=profile, image_lock=lock, http_gid=http_gid, egress_gid=egress_gid, out_dir=config_dir)
        if any(i.severity == "error" for i in rendered.issues):
            raise MeshctlError("rendered configuration failed validation: " + "; ".join(i.format_text() for i in rendered.issues), code="BOOT005", exit_code=2)
        render_report["performed"] = True
        render_report["egress_firewall"] = rendered.firewall
        if rendered.firewall["plan"] == "blocked":
            rep.warnings.append("No usable firewall plan. Keep egress stopped until the generated policy is installed and verified.")
        render_report["warnings"] = [w.to_dict() for w in rendered.warnings]
        rep.warnings.extend(w.message for w in rendered.warnings if w.code == "NET005")
        render_report["files"] = sorted(rendered.files)
        if apply:
            # Preserve the operator input next to rendered config.
            dep_target = config_dir / "deployment.toml"
            if (
                deployment_path is not None
                and Path(deployment_path).resolve() != dep_target.resolve()
                and not dep_target.exists()
                and not dep_target.is_symlink()
            ):
                write_config_file(
                    config_dir,
                    "deployment.toml",
                    Path(deployment_path).read_bytes(),
                    http_gid=http_gid,
                    egress_gid=egress_gid,
                )
                rep.created.append(dep_target.as_posix())
            rendered_paths = [config_dir / name for name in sorted(rendered.files)] + [config_dir / "render-report.json"]
            existed_before = {p.as_posix() for p in rendered_paths if p.exists()}
            for path in write_render(rendered, config_dir):
                if path.as_posix() in existed_before:
                    if path.as_posix() not in rep.existing:
                        rep.existing.append(path.as_posix())
                else:
                    rep.created.append(path.as_posix())
            # Normalize any pre-existing tree from an older/umask-077 render attempt.
            repair_render_permissions(config_dir, state_root=root, http_gid=http_gid, egress_gid=egress_gid)
        else:
            rep.planned.extend((config_dir / name).as_posix() for name in sorted(rendered.files))
    rep.report["render"] = render_report

    # ---- admin verifier / TOTP ---------------------------------------------
    password = _resolve_admin_password(admin_password, admin_password_env, admin_password_stdin, allow_missing=True)
    verifier_path = auth_dir / "admin.verifier"
    totp_path = auth_dir / "admin.totp"
    totp_uri: str | None = None
    if apply and password is None and not verifier_path.exists():
        raise MeshctlError("admin password required to create admin.verifier", code="BOOT002", hint="pass --admin-password-env VAR, --admin-password-stdin or --admin-password", exit_code=2)
    if apply and password is not None and password.strip():
        if rep.add_file(verifier_path, "admin.verifier", apply=True):
            phc = hash_admin_password(password)
            atomic_write_text(verifier_path, phc + "\n", mode=0o400, uid=root_uid, gid=root_gid)
        else:
            rep.warnings.append(f"{verifier_path} already exists; kept existing verifier (no reset)")
    else:
        rep.planned.append(verifier_path.as_posix())
        rep.report["admin_verifier"] = {"path": verifier_path.as_posix(), "mode": "0400", "format": "argon2id PHC (m=65536 KiB, t=3, p=1)", "password_required_on_apply": True}
    if with_totp:
        if apply:
            if rep.add_file(totp_path, "admin.totp", apply=True):
                seed_b32 = generate_totp_seed()
                atomic_write_text(totp_path, seed_b32 + "\n", mode=0o400, uid=root_uid, gid=root_gid)
                totp_uri = totp_provisioning_uri(seed_b32, label=f"admin@{deployment.get('instance', {}).get('domain', 'ownmesh') if deployment else 'ownmesh'}")
        else:
            rep.planned.append(totp_path.as_posix())
    else:
        rep.report["totp"] = {"generated": False, "note": "no admin.totp created; TOTP is required by control-plane whenever admin.totp exists"}

    # ---- master key and signing keys ---------------------------------------
    def secret_file(path: Path, mode: int = 0o400, uid: int | None = root_uid, gid: int | None = root_gid) -> bool:
        return rep.add_file(path, path.name, apply=apply)

    manifest_entries: list[dict[str, Any]] = []
    master_path = secrets_dir / "master.key"
    if secret_file(master_path):
        if apply:
            raw = os.urandom(32)
            atomic_write_text(master_path, b64u_encode(raw) + "\n", mode=0o400, uid=root_uid, gid=root_gid)
    key_specs = [
        ("host-policy", 365),
        ("password-ticket", 365),
        ("target-authority", 730),
        ("audit-archive", 365),
    ]
    for purpose, days in key_specs:
        existing = _active_manifest_entry(secrets_dir, purpose)
        if existing:
            rep.existing.append(existing.get("file", f"signing/{purpose}"))
            continue
        # Adopt an existing single key file of this purpose instead of generating a second active key.
        existing_files = sorted((secrets_dir / "signing").glob(f"{purpose}-*.key")) if (secrets_dir / "signing").is_dir() else []
        if existing_files:
            seed = existing_files[0].read_bytes()
            pub = public_from_seed(seed)
            manifest_entries.append({
                "kid": existing_files[0].stem,
                "purpose": purpose,
                "public_key": b64u_encode(pub),
                "fingerprint": key_fingerprint(pub),
                "file": existing_files[0].as_posix(),
                "status": "active",
                "not_before": isoformat_z(now),
                "not_after": isoformat_z(now + timedelta(days=days)),
                "created_at": isoformat_z(now),
            })
            rep.existing.append(existing_files[0].as_posix())
            continue
        kid = new_kid(purpose)
        key_path = secrets_dir / "signing" / f"{kid}.key"
        if secret_file(key_path):
            if apply:
                seed = generate_ed25519_key_file(key_path, mode=0o400, uid=root_uid, gid=root_gid)
                pub = public_from_seed(seed)
                manifest_entries.append({
                    "kid": kid,
                    "purpose": purpose,
                    "public_key": b64u_encode(pub),
                    "fingerprint": key_fingerprint(pub),
                    "file": key_path.as_posix(),
                    "status": "active",
                    "not_before": isoformat_z(now),
                    "not_after": isoformat_z(now + timedelta(days=days)),
                    "created_at": isoformat_z(now),
                })

    # backup signing key: host-side only, never inside secrets_dir
    rep.add_dir(host_backup_dir, 0o700, "root:root (or backup UID)", apply=apply)
    existing_backup = _active_manifest_entry(secrets_dir, "backup-signing")
    if existing_backup and Path(existing_backup.get("file", "")).exists():
        rep.existing.append(existing_backup["file"])
    else:
        backup_kid = new_kid("backup-signing")
        backup_key_path = host_backup_dir / f"{backup_kid}.key"
        backup_pub_path = host_backup_dir / f"{backup_kid}.pub.json"
        if secret_file(backup_key_path, uid=None, gid=None):
            if apply:
                seed = generate_ed25519_key_file(backup_key_path, mode=0o400, uid=0 if root_uid is not None else None, gid=0 if root_gid is not None else None)
                pub = public_from_seed(seed)
                pub_doc = {"kid": backup_kid, "purpose": "backup-signing", "public_key": b64u_encode(pub), "fingerprint": key_fingerprint(pub), "created_at": isoformat_z(now)}
                atomic_write_text(backup_pub_path, json_dumps_pretty(pub_doc), mode=0o444, uid=0 if root_uid is not None else None, gid=0 if root_gid is not None else None)
                manifest_entries.append({
                    "kid": backup_kid,
                    "purpose": "backup-signing",
                    "public_key": b64u_encode(pub),
                    "fingerprint": key_fingerprint(pub),
                    "file": backup_key_path.as_posix(),
                    "status": "active",
                    "not_before": isoformat_z(now),
                    "not_after": isoformat_z(now + timedelta(days=365)),
                    "created_at": isoformat_z(now),
                    "host_side": True,
                })
        elif existing_backup:
            manifest_entries.append(existing_backup)

    # ops.token in the immutable root (G3-08); never in auth-secrets
    ops_token_path = secrets_dir / "ops.token"
    if secret_file(ops_token_path):
        if apply:
            generate_ops_token_file(ops_token_path, uid=root_uid, gid=root_gid)
    # headscale API bearer key placeholder (control-plane only)
    hs_key_path = secrets_dir / "headscale.api_key"
    if secret_file(hs_key_path):
        if apply:
            atomic_write_text(hs_key_path, random_token() + "\n", mode=0o400, uid=root_uid, gid=root_gid)

    # egress service + metrics tokens (independent; two physical copies)
    service_token = random_token()
    metrics_token = random_token()
    for name, value in (("egress.service_token", service_token), ("egress.metrics_token", metrics_token)):
        for sub, uid, gid in (("control", root_uid, root_gid), ("egress", 10003 if root_uid is not None else None, 10003 if root_uid is not None else None)):
            path = secrets_dir / sub / name
            if secret_file(path, uid=uid, gid=gid):
                if apply:
                    atomic_write_text(path, value + "\n", mode=0o400, uid=uid, gid=gid)

    # Caddy ACME DNS env placeholder (operator-populated secret; never generated with fake values)
    acme_env = secrets_dir / "caddy" / "acme-dns.env"
    if secret_file(acme_env, uid=20001 if root_uid is not None else None, gid=20001 if root_uid is not None else None):
        if apply:
            atomic_write_text(
                acme_env,
                "# POPULATE from the operator vault before first ACME issuance (never commit).\n"
                "# Example keys depend on the compiled DNS provider module; keep this file 0400 owned 20001:20001.\n",
                mode=0o400,
                uid=20001 if root_uid is not None else None,
                gid=20001 if root_uid is not None else None,
            )
        rep.warnings.append("secrets/caddy/acme-dns.env created as a comment-only placeholder; populate DNS provider credentials before ACME issuance")
    overlay_dir = secrets_dir / "overlay"
    control_url_path = overlay_dir / "control_url"
    if secret_file(control_url_path, uid=20003 if root_uid is not None else None, gid=20003 if root_uid is not None else None):
        if apply:
            domain = deployment.get("instance", {}).get("domain", "example.test") if deployment else "example.test"
            hs_host = deployment.get("instance", {}).get("headscale_host", f"hs.{domain}") if deployment else f"hs.{domain}"
            atomic_write_text(control_url_path, f"https://{hs_host}\n", mode=0o400, uid=20003 if root_uid is not None else None, gid=20003 if root_uid is not None else None)
    rep.report["overlay_join_config"] = {"path": (overlay_dir / "join.config.json").as_posix(), "control_url_file": control_url_path.as_posix(), "note": "one-time pre-auth key is injected at runtime into /run/secrets/overlay/auth_key by overlay/egress join; never rendered into non-secret config"}

    # ---- optional egress initial state -------------------------------------
    egress_info: dict[str, Any] = {"enabled": bool(with_egress)}
    if with_egress:
        # egress-ctl creates independent HY2 and GOST credentials under /run.
        # No persistent proxy token belongs in the bootstrap or backup tree.
        hy2_dir = tls_dir / "hy2"
        metrics_dir = tls_dir / "metrics"
        rep.add_dir(hy2_dir, 0o750, "10003:ownmesh-egress", apply=apply, uid=10003 if root_uid is not None else None, gid=egress_gid if root_uid is not None else None)
        rep.add_dir(metrics_dir, 0o700, "10003:10003", apply=apply, uid=10003 if root_uid is not None else None, gid=10003 if root_uid is not None else None)
        domain = deployment.get("instance", {}).get("domain", "example.test") if deployment else "example.test"
        egress_host = deployment.get("instance", {}).get("egress_host", f"egress.{domain}") if deployment else "egress.example.test"
        hy2_key = hy2_dir / "key.pem"
        hy2_crt = hy2_dir / "cert.pem"
        metrics_key = metrics_dir / "key.pem"
        metrics_crt = metrics_dir / "cert.pem"
        pins: dict[str, Any] = {}
        for key_path, cert_path in ((hy2_key, hy2_crt), (metrics_key, metrics_crt)):
            if key_path.exists() != cert_path.exists():
                raise MeshctlError(f"incomplete TLS pair under {key_path.parent}", code="BOOT012",
                                   hint="restore the matching certificate and key before retrying")
            if not key_path.exists() and any((key_path.parent / name).exists() for name in ("egress-tls.key", "egress-tls.crt")):
                raise MeshctlError(f"legacy TLS files under {key_path.parent}", code="BOOT012",
                                   hint="preserve the existing pin by moving egress-tls.key to key.pem and egress-tls.crt to cert.pem together")
        if apply:
            if not hy2_key.exists():
                key_pem, cert_pem, pin = _generate_p256_self_signed(egress_host, [egress_host], days=365)
                atomic_write_bytes(hy2_key, key_pem, mode=0o440, uid=10003 if root_uid is not None else None, gid=egress_gid if root_uid is not None else None)
                atomic_write_bytes(hy2_crt, cert_pem, mode=0o644, uid=10003 if root_uid is not None else None, gid=egress_gid if root_uid is not None else None)
                rep.created.extend([hy2_key.as_posix(), hy2_crt.as_posix()])
                pins["hy2_spki_sha256"] = pin
            else:
                pins["hy2_spki_sha256"] = _spki_pin_from_cert(hy2_crt.read_bytes())
                rep.existing.extend([hy2_key.as_posix(), hy2_crt.as_posix()])
            if not metrics_key.exists():
                key_pem, cert_pem, pin = _generate_p256_self_signed(egress_host, [egress_host], days=365)
                atomic_write_bytes(metrics_key, key_pem, mode=0o400, uid=10003 if root_uid is not None else None, gid=10003 if root_uid is not None else None)
                atomic_write_bytes(metrics_crt, cert_pem, mode=0o644, uid=10003 if root_uid is not None else None, gid=10003 if root_uid is not None else None)
                rep.created.extend([metrics_key.as_posix(), metrics_crt.as_posix()])
                pins["metrics_spki_sha256"] = pin
            else:
                pins["metrics_spki_sha256"] = _spki_pin_from_cert(metrics_crt.read_bytes())
                rep.existing.extend([metrics_key.as_posix(), metrics_crt.as_posix()])
            pins_doc = {
                "schema": 1,
                "generated_at": isoformat_z(now),
                "not_after": isoformat_z(now + timedelta(days=365)),
                "egress_host": egress_host,
                "hy2_spki_sha256": pins["hy2_spki_sha256"],
                "metrics_spki_sha256": pins["metrics_spki_sha256"],
                "note": "SPKI pins are staged with control by egress-ctl registration/TLS endpoint; bootstrap does not write egress_registration.",
            }
            atomic_write_text(tls_dir / "pins.json", json_dumps_pretty(pins_doc), mode=0o600, uid=10003 if root_uid is not None else None, gid=10003 if root_uid is not None else None)
            rep.created.append((tls_dir / "pins.json").as_posix())
            # local one-time join token material: control must still record its SHA-256 hash in egress_join_tokens
            join_token_path = secrets_dir / "egress" / "join.token"
            if not join_token_path.exists():
                join_token = random_token()
                atomic_write_text(join_token_path, join_token + "\n", mode=0o400, uid=10003 if root_uid is not None else None, gid=10003 if root_uid is not None else None)
                import hashlib

                token_hash_hex = hashlib.sha256(join_token.encode("ascii")).hexdigest()
                plan = {
                    "format_version": 1,
                    "purpose": "egress-join-token",
                    "created_at": isoformat_z(now),
                    "status": "awaiting_control_plane_integration",
                    "token_hash_sha256_hex": token_hash_hex,
                    "token_file": join_token_path.as_posix(),
                    "required_steps": [
                        "Prefer `meshctl egress join-token` against the running control plane (POST /ops/v1/egress/join-tokens with ops.token) so control stores the token hash and returns a fresh one-time token",
                        "This locally generated token is usable only after its SHA-256 hash is inserted into egress_join_tokens with a 15-minute expiry by the control plane; bootstrap does not modify control.db",
                    ],
                    "reference_sql": [
                        f"INSERT INTO egress_join_tokens(token_hash, created_at, expires_at) VALUES (X'{token_hash_hex}', strftime('%s','now'), strftime('%s','now') + 900);",
                    ],
                }
                plan_path = secrets_dir / "rotation-plans" / f"egress-join-token-{now.strftime('%Y%m%dT%H%M%SZ')}.json"
                ensure_dir(plan_path.parent, mode=0o700, uid=root_uid, gid=root_gid)
                atomic_write_text(plan_path, json_dumps_pretty(plan), mode=0o600, uid=root_uid, gid=root_gid)
                rep.created.append(plan_path.as_posix())
                egress_info["join_token_file"] = join_token_path.as_posix()
                egress_info["join_token_plan"] = plan_path.as_posix()
                rep.warnings.append("local egress join token generated; control-plane must record its hash in egress_join_tokens (or use `meshctl egress join-token`) before `egress join`")
        else:
            rep.planned.extend([hy2_key.as_posix(), hy2_crt.as_posix(), metrics_key.as_posix(), metrics_crt.as_posix(), (tls_dir / "pins.json").as_posix(), (secrets_dir / "egress" / "join.token").as_posix()])
    rep.report["egress"] = egress_info

    # ---- manifest ----------------------------------------------------------
    if manifest_entries and apply:
        upsert_manifest(secrets_dir, manifest_entries, uid=root_uid, gid=root_gid)
    elif manifest_entries:
        rep.planned.append(manifest_path(secrets_dir).as_posix())

    # ---- report ------------------------------------------------------------
    rep.report.update(
        {
            "state_root": root.as_posix(),
            "config_dir": config_dir.as_posix(),
            "secrets_dir": secrets_dir.as_posix(),
            "auth_secrets_dir": auth_dir.as_posix(),
            "backup_key_dir": host_backup_dir.as_posix(),
            "runtime_root": run_root.as_posix(),
            "egress_tls_dir": tls_dir.as_posix(),
            "created": sorted(set(rep.created)),
            "existing": sorted(set(rep.existing)),
            "planned": sorted(set(rep.planned)),
            "directories": rep.dirs,
            "actions": rep.actions,
            "warnings": rep.warnings,
            "limitations": rep.limitations,
            "next_steps": [
                "Review <state_root>/config/render-report.json and deployment.lock.json",
                "Populate secrets/caddy/acme-dns.env from the operator vault",
                "Run on a Linux host with Docker: `meshctl config validate --strict` then `docker compose --env-file .env -f compose/compose.single-host.yml config --quiet`",
                "Start the stack, verify /healthz and /readyz, then run `meshctl doctor --security`",
            ],
        }
    )
    if totp_uri:
        rep.report["totp"] = {"generated": True, "provisioning_uri": totp_uri, "file": totp_path.as_posix(), "note": "provisioning URI contains the one-time TOTP seed; it is printed once and never stored in rendered config"}
    rep.report["admin_verifier"] = rep.report.get("admin_verifier") or {"path": verifier_path.as_posix(), "mode": "0400", "format": "argon2id PHC"}
    rep.report["keys_manifest"] = manifest_path(secrets_dir).as_posix()
    return rep


def _gid_from_env(env_path: Path, key: str) -> int | None:
    if not env_path.exists():
        return None
    try:
        for line in env_path.read_text(encoding="utf-8").splitlines():
            if line.startswith(key + "="):
                return int(line.split("=", 1)[1].strip())
    except (OSError, ValueError):
        return None
    return None


def _active_manifest_entry(secrets_dir: Path, purpose: str) -> dict[str, Any] | None:
    path = manifest_path(secrets_dir)
    if not path.exists():
        return None
    import json

    try:
        manifest = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    for entry in manifest.get("keys", []):
        if isinstance(entry, dict) and entry.get("purpose") == purpose and entry.get("status") in ("active", "untracked"):
            return entry
    return None
