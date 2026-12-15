"""Atomic staged publication for quarantined restore targets (M0.5 #4)."""

from __future__ import annotations

import json
import os
import re
import shutil
import stat
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .config import DEFAULT_EGRESS_GID, DEFAULT_HTTP_GID
from .util import MeshctlError, _fsync_dir, atomic_write_text, try_chmod

STAGE_PREFIX = ".ownmesh-restore-stage-"
LEGACY_JOURNAL_NAME = ".ownmesh-restore.publishing.json"
LEGACY_ROLLBACK_PREFIX = ".ownmesh-restore-rollback-"
TARGET_ERROR = "BAK076"
MARKER_ERROR = "BAK078"
PERMISSION_ERROR = "BAK088"

# Restored tree contract (docs/design/10 §5.2, D-12, docs/self-hosting/configuration.md).
# Host-side restore artifacts and non-service config stay root-owned; service data and
# secrets are owned by the numeric UID/GID that mounts them.
HOST_UID = 0
HOST_GID = 0
CONTROL_UID = 10001
CONTROL_GID = 10001
EGRESS_PROXY_UID = 10002
EGRESS_PROXY_GID = 10002
EGRESS_CTL_UID = 10003
EGRESS_CTL_GID = 10003
CADDY_UID = 20001
CADDY_GID = 20001
HEADSCALE_UID = 20002
HEADSCALE_GID = 20002
OVERLAY_UID = 20003
OVERLAY_GID = 20003
METADATA_FILES = frozenset({".ownmesh-restore.json", "metadata.json", "restore-plan.json", LEGACY_JOURNAL_NAME})


@dataclass(frozen=True)
class RestorePolicy:
    mode: int
    uid: int
    gid: int
    apply_metadata: bool = True


def restore_permission_environment() -> dict[str, Any]:
    """Describe how strictly the restore permission matrix can be enforced here."""
    posix = os.name != "nt"
    root = False
    if posix:
        try:
            root = os.geteuid() == 0
        except AttributeError:
            root = False
    limitations: list[str] = []
    if not posix:
        limitations.append(
            "drill-only non-POSIX restore trial: POSIX modes and per-service UID/GID ownership are not "
            "enforced and chown is unavailable; run the restore as root on the Linux host before starting containers"
        )
    elif not root:
        limitations.append(
            "drill-only non-root POSIX restore: POSIX mode matrix is enforced but per-service UID/GID ownership "
            "was not applied (cannot chown without root); rerun as root on the Linux host before starting containers"
        )
    return {
        "posix": posix,
        "root": root,
        "modes_enforced": posix,
        "ownership_enforced": posix and root,
        "limitations": limitations,
    }


def _restore_env_gid(root: Path, key_name: str, default: int) -> int:
    env_path = Path(root) / "config" / ".env"
    try:
        info = env_path.lstat()
    except FileNotFoundError:
        return default
    except OSError:
        return default
    if _is_link(env_path):
        raise MeshctlError(f"restore config contains a link or junction: {env_path}", code=TARGET_ERROR)
    if not stat.S_ISREG(info.st_mode):
        return default
    try:
        raw = env_path.read_bytes()
    except OSError:
        return default
    if len(raw) > 1024 * 1024:
        return default
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return default
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("export "):
            line = line[7:].lstrip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        if key.strip() != key_name:
            continue
        value = value.strip().strip('"').strip("'")
        if re.fullmatch(r"[1-9][0-9]{0,9}", value):
            gid = int(value)
            if 0 < gid < 2**31:
                return gid
    return default


def restore_egress_gid(root: Path) -> int:
    """Resolve ownmesh-egress GID from restored config/.env (default 21002)."""
    return _restore_env_gid(root, "MESH_EGRESS_GID", DEFAULT_EGRESS_GID)


def restore_http_gid(root: Path) -> int:
    """Resolve ownmesh-http GID from restored config/.env (default 21001)."""
    return _restore_env_gid(root, "MESH_HTTP_GID", DEFAULT_HTTP_GID)


def _render_config_permission_specs(http_gid: int, egress_gid: int) -> dict[str, tuple[int, int, bool]]:
    """Reuse the production renderer's deterministic rendered-config contract."""
    from .render import _render_permission_specs

    try:
        return _render_permission_specs(http_gid, egress_gid)
    except MeshctlError as exc:
        raise MeshctlError(f"restore config permission contract is invalid: {exc}", code=PERMISSION_ERROR) from exc


def _is_link(path: Path) -> bool:
    try:
        if path.is_symlink():
            return True
        is_junction = getattr(path, "is_junction", None)
        return bool(is_junction and is_junction())
    except OSError:
        return False


def _lexists(path: Path) -> bool:
    return os.path.lexists(path)


def _check_ancestor_chain(path: Path) -> None:
    """Reject symlink/junction or non-directory components above path."""
    current = Path(path).parent
    while True:
        if _lexists(current):
            if _is_link(current):
                raise MeshctlError(f"restore path contains a link or junction: {current}", code=TARGET_ERROR)
            try:
                is_dir = current.is_dir()
            except OSError as exc:
                raise MeshctlError(f"cannot inspect restore path parent {current}: {exc}", code=TARGET_ERROR) from exc
            if not is_dir:
                raise MeshctlError(f"restore path parent is not a directory: {current}", code=TARGET_ERROR)
        parent = current.parent
        if parent == current:
            return
        current = parent


def _node_policy(
    parts: tuple[str, ...],
    is_dir: bool,
    egress_gid: int,
    *,
    http_gid: int = DEFAULT_HTTP_GID,
    config_specs: dict[str, tuple[int, int, bool]] | None = None,
) -> RestorePolicy:
    """Contract mode/owner for one path relative to a single restored node root."""
    if not parts:
        return RestorePolicy(0o700, HOST_UID, HOST_GID)
    top = parts[0]
    if len(parts) == 1 and top in METADATA_FILES:
        return RestorePolicy(0o600, HOST_UID, HOST_GID)
    if top == "quarantine":
        if is_dir:
            return RestorePolicy(0o700, HOST_UID, HOST_GID)
        # Archived retired secrets keep the mode/owner they had when moved out.
        return RestorePolicy(0, 0, 0, apply_metadata=False)
    if top == "control-data":
        return RestorePolicy(0o700 if is_dir else 0o600, CONTROL_UID, CONTROL_GID)
    if top == "headscale":
        return RestorePolicy(0o700 if is_dir else 0o600, HEADSCALE_UID, HEADSCALE_GID)
    if top == "auth-secrets":
        return RestorePolicy(0o700 if is_dir else 0o400, CONTROL_UID, CONTROL_GID)
    if top == "egress-state":
        return RestorePolicy(0o700 if is_dir else 0o600, EGRESS_CTL_UID, EGRESS_CTL_GID)
    if top in ("caddy-data", "caddy-config"):
        return RestorePolicy(0o700 if is_dir else 0o600, CADDY_UID, CADDY_GID)
    if top == "overlay-state":
        return RestorePolicy(0o700 if is_dir else 0o600, OVERLAY_UID, OVERLAY_GID)
    if top == "config":
        rel = "/".join(parts[1:])
        specs = config_specs if config_specs is not None else _render_config_permission_specs(http_gid, egress_gid)
        spec = specs.get(rel)
        if spec is not None and spec[2] == is_dir:
            mode, gid, _is_dir = spec
            return RestorePolicy(mode, HOST_UID, gid)
        # Fail closed for unknown or type-mismatched config entries.
        return RestorePolicy(0o750 if is_dir else 0o640, HOST_UID, HOST_GID)
    if top == "egress-tls":
        if len(parts) == 1:
            return RestorePolicy(0o750, EGRESS_CTL_UID, egress_gid)
        sub = parts[1]
        name = parts[-1]
        if sub == "hy2":
            if is_dir:
                return RestorePolicy(0o750, EGRESS_CTL_UID, egress_gid)
            if name in ("key.pem", "egress-tls.key"):
                return RestorePolicy(0o440, EGRESS_CTL_UID, egress_gid)
            if name in ("cert.pem", "egress-tls.crt"):
                return RestorePolicy(0o644, EGRESS_CTL_UID, egress_gid)
            return RestorePolicy(0o400, EGRESS_CTL_UID, egress_gid)
        if sub == "metrics":
            if is_dir:
                return RestorePolicy(0o700, EGRESS_CTL_UID, EGRESS_CTL_GID)
            if name in ("key.pem", "egress-tls.key"):
                return RestorePolicy(0o400, EGRESS_CTL_UID, EGRESS_CTL_GID)
            if name in ("cert.pem", "egress-tls.crt"):
                return RestorePolicy(0o644, EGRESS_CTL_UID, EGRESS_CTL_GID)
            return RestorePolicy(0o400, EGRESS_CTL_UID, EGRESS_CTL_GID)
        if len(parts) == 2 and sub == "pins.json" and not is_dir:
            return RestorePolicy(0o600, EGRESS_CTL_UID, EGRESS_CTL_GID)
        return RestorePolicy(0o700 if is_dir else 0o400, EGRESS_CTL_UID, EGRESS_CTL_GID)
    if top == "secrets":
        if len(parts) == 1:
            return RestorePolicy(0o700, CONTROL_UID, CONTROL_GID)
        branch = parts[1]
        if branch == "caddy":
            uid, gid, dir_mode, file_mode = CADDY_UID, CADDY_GID, 0o700, 0o400
        elif branch == "headscale":
            uid, gid, dir_mode, file_mode = HEADSCALE_UID, HEADSCALE_GID, 0o700, 0o400
        elif branch == "overlay":
            uid, gid, dir_mode, file_mode = OVERLAY_UID, OVERLAY_GID, 0o700, 0o400
        elif branch == "egress":
            uid, gid, dir_mode, file_mode = EGRESS_CTL_UID, EGRESS_CTL_GID, 0o700, 0o400
        elif branch == "egress-proxy":
            if is_dir:
                if len(parts) == 2:
                    return RestorePolicy(0o750, EGRESS_PROXY_UID, egress_gid)
                return RestorePolicy(0o700, EGRESS_PROXY_UID, EGRESS_PROXY_GID)
            if parts[-1] == "stats.secret":
                return RestorePolicy(0o440, EGRESS_PROXY_UID, egress_gid)
            return RestorePolicy(0o400, EGRESS_PROXY_UID, EGRESS_PROXY_GID)
        elif branch == "rotation-plans":
            uid, gid, dir_mode, file_mode = CONTROL_UID, CONTROL_GID, 0o700, 0o600
        else:
            uid, gid, dir_mode, file_mode = CONTROL_UID, CONTROL_GID, 0o700, 0o400
        if is_dir:
            return RestorePolicy(dir_mode, uid, gid)
        if len(parts) == 2 and parts[1] == "keys-manifest.json":
            return RestorePolicy(0o600, CONTROL_UID, CONTROL_GID)
        return RestorePolicy(file_mode, uid, gid)
    return RestorePolicy(0o700 if is_dir else 0o600, HOST_UID, HOST_GID)


def _outer_policy(parts: tuple[str, ...], is_dir: bool) -> RestorePolicy:
    """Contract policy for paths at the composite envelope level."""
    if not parts:
        return RestorePolicy(0o700, HOST_UID, HOST_GID)
    if parts == ("nodes",):
        return RestorePolicy(0o700, HOST_UID, HOST_GID)
    if len(parts) == 1 and parts[0] in METADATA_FILES:
        return RestorePolicy(0o600, HOST_UID, HOST_GID)
    if parts[0] == "quarantine":
        if is_dir:
            return RestorePolicy(0o700, HOST_UID, HOST_GID)
        return RestorePolicy(0, 0, 0, apply_metadata=False)
    return RestorePolicy(0o700 if is_dir else 0o600, HOST_UID, HOST_GID)


def _validated_tree_entries(root: Path) -> list[tuple[Path, bool]]:
    """Return (path, is_dir) for every tree entry; reject links, junctions and non-regular entries."""
    root = Path(root)
    if not _lexists(root):
        raise MeshctlError(f"restore tree is missing: {root}", code=TARGET_ERROR)
    if _is_link(root):
        raise MeshctlError(f"restore tree contains a link or junction: {root}", code=TARGET_ERROR)
    try:
        root_info = root.lstat()
    except OSError as exc:
        raise MeshctlError(f"cannot inspect restore tree {root}: {exc}", code=TARGET_ERROR) from exc
    if not stat.S_ISDIR(root_info.st_mode):
        raise MeshctlError(f"restore tree is not a directory: {root}", code=TARGET_ERROR)
    entries: list[tuple[Path, bool]] = [(root, True)]

    def walk(directory: Path) -> None:
        try:
            with os.scandir(directory) as it:
                items = sorted(it, key=lambda item: item.name)
        except OSError as exc:
            raise MeshctlError(f"cannot walk restore tree {directory}: {exc}", code=TARGET_ERROR) from exc
        for item in items:
            path = Path(item.path)
            if _is_link(path):
                raise MeshctlError(f"restore tree contains a link or junction: {path}", code=TARGET_ERROR)
            try:
                info = os.lstat(path)
            except OSError as exc:
                raise MeshctlError(f"cannot inspect restore tree entry {path}: {exc}", code=TARGET_ERROR) from exc
            if stat.S_ISDIR(info.st_mode):
                entries.append((path, True))
                walk(path)
            elif stat.S_ISREG(info.st_mode):
                entries.append((path, False))
            else:
                raise MeshctlError(f"restore tree contains a non-regular entry: {path}", code=TARGET_ERROR)

    walk(root)
    return entries


def validate_restore_tree_links(root: Path) -> None:
    """Reject links/junctions anywhere in a restored tree, including its ancestors."""
    root = Path(root)
    if not _lexists(root):
        return
    if _is_link(root):
        raise MeshctlError(f"restore tree contains a link or junction: {root}", code=TARGET_ERROR)
    _check_ancestor_chain(root)
    _validated_tree_entries(root)


def _apply_restore_policy(path: Path, is_dir: bool, policy: RestorePolicy, env: dict[str, Any]) -> None:
    if not policy.apply_metadata:
        return
    if env["ownership_enforced"]:
        try:
            os.chown(path, policy.uid, policy.gid, follow_symlinks=False)
        except (TypeError, NotImplementedError):
            try:
                os.chown(path, policy.uid, policy.gid)
            except OSError as exc:
                raise MeshctlError(
                    f"cannot apply restore ownership {policy.uid}:{policy.gid} to {path}: {exc}",
                    code=PERMISSION_ERROR,
                ) from exc
        except OSError as exc:
            raise MeshctlError(
                f"cannot apply restore ownership {policy.uid}:{policy.gid} to {path}: {exc}",
                code=PERMISSION_ERROR,
            ) from exc
    if env["modes_enforced"]:
        try:
            os.chmod(path, policy.mode, follow_symlinks=False)
        except (TypeError, NotImplementedError):
            try:
                os.chmod(path, policy.mode)
            except OSError as exc:
                raise MeshctlError(
                    f"cannot apply restore mode {policy.mode:04o} to {path}: {exc}",
                    code=PERMISSION_ERROR,
                ) from exc
        except OSError as exc:
            raise MeshctlError(
                f"cannot apply restore mode {policy.mode:04o} to {path}: {exc}",
                code=PERMISSION_ERROR,
            ) from exc
    try:
        info = os.lstat(path)
    except OSError as exc:
        raise MeshctlError(f"cannot verify restore permissions on {path}: {exc}", code=PERMISSION_ERROR) from exc
    if stat.S_ISDIR(info.st_mode) != is_dir:
        raise MeshctlError(f"restore tree entry type changed: {path}", code=TARGET_ERROR)
    if env["modes_enforced"] and stat.S_IMODE(info.st_mode) != policy.mode:
        raise MeshctlError(
            f"restore mode verification failed for {path}: got {stat.S_IMODE(info.st_mode):04o}, expected {policy.mode:04o}",
            code=PERMISSION_ERROR,
        )
    if env["ownership_enforced"] and (info.st_uid != policy.uid or info.st_gid != policy.gid):
        raise MeshctlError(
            f"restore ownership verification failed for {path}: got {info.st_uid}:{info.st_gid}, "
            f"expected {policy.uid}:{policy.gid}",
            code=PERMISSION_ERROR,
        )


def apply_restore_permissions(root: Path) -> dict[str, Any]:
    """Rebuild the documented mode/UID/GID matrix from the contract, ignoring archive metadata.

    POSIX root applies and verifies both modes and ownership (failing closed). Non-root POSIX
    enforces modes and records an explicit ownership limitation. Non-POSIX trials apply nothing
    and record an explicit limitation. Archived retired secrets under quarantine/ keep their
    original metadata.
    """
    root = Path(root)
    env = restore_permission_environment()
    entries = _validated_tree_entries(root)
    node_gids: dict[tuple[str, str], tuple[int, int, dict[str, tuple[int, int, bool]]]] = {}
    for node in ("control", "egress"):
        node_root = root / "nodes" / node
        if node_root.is_dir() and not _is_link(node_root):
            egress_gid = restore_egress_gid(node_root)
            http_gid = restore_http_gid(node_root)
            node_gids[("nodes", node)] = (
                http_gid,
                egress_gid,
                _render_config_permission_specs(http_gid, egress_gid),
            )
    root_egress_gid = restore_egress_gid(root)
    root_http_gid = restore_http_gid(root)
    root_config_specs = _render_config_permission_specs(root_http_gid, root_egress_gid)
    applied = 0
    preserved = 0
    for path, is_dir in entries:
        rel = path.relative_to(root)
        parts = rel.parts
        if node_gids and len(parts) >= 2 and parts[:2] in node_gids:
            inner = parts[2:]
            http_gid, egress_gid, config_specs = node_gids[(parts[0], parts[1])]
            policy = (
                _node_policy((), is_dir, egress_gid, http_gid=http_gid, config_specs=config_specs)
                if not inner
                else _node_policy(inner, is_dir, egress_gid, http_gid=http_gid, config_specs=config_specs)
            )
        elif node_gids:
            policy = _outer_policy(parts, is_dir)
        else:
            policy = _node_policy(
                parts,
                is_dir,
                root_egress_gid,
                http_gid=root_http_gid,
                config_specs=root_config_specs,
            )
        if not policy.apply_metadata:
            preserved += 1
            continue
        _apply_restore_policy(path, is_dir, policy, env)
        applied += 1
    return {
        **env,
        "entries": len(entries),
        "applied": applied,
        "preserved": preserved,
    }


def _check_existing_legacy_tree(target: Path) -> None:
    """Validate an --allow-existing drill directory before any write."""
    target = Path(target)
    _check_ancestor_chain(target)
    conflicts: list[str] = []

    def walk(directory: Path) -> None:
        try:
            with os.scandir(directory) as it:
                items = sorted(it, key=lambda item: item.name)
        except OSError as exc:
            raise MeshctlError(f"cannot inspect restore target {directory}: {exc}", code=TARGET_ERROR) from exc
        for item in items:
            path = Path(item.path)
            rel = path.relative_to(target).as_posix()
            if _is_link(path):
                raise MeshctlError(f"restore destination contains a link or junction: {path}", code=TARGET_ERROR)
            try:
                info = os.lstat(path)
            except OSError as exc:
                raise MeshctlError(f"cannot inspect restore destination {path}: {exc}", code=TARGET_ERROR) from exc
            if stat.S_ISDIR(info.st_mode):
                name = path.name
                if name in METADATA_FILES or name in ("control.db", "state.sqlite") or name.startswith(
                    ("control.db-", "state.sqlite-")
                ):
                    conflicts.append(rel)
                walk(path)
            elif stat.S_ISREG(info.st_mode):
                name = path.name
                if (
                    name in METADATA_FILES
                    or name in ("control.db", "state.sqlite")
                    or name.startswith(("control.db-", "state.sqlite-"))
                ):
                    conflicts.append(rel)
            else:
                raise MeshctlError(f"restore destination contains a non-regular entry: {path}", code=TARGET_ERROR)

    walk(target)
    if conflicts:
        sample = ", ".join(sorted(conflicts)[:5])
        raise MeshctlError(
            f"restore target appears to contain a previous restored state ({sample}); "
            "refusing --allow-existing drill merge over an existing restore marker, database or plan",
            code=TARGET_ERROR,
        )


def _check_no_links(path: Path, root: Path) -> None:
    current = path
    while True:
        if _is_link(current):
            raise MeshctlError("restore destination contains a link or junction", code=TARGET_ERROR)
        if current == root:
            return
        if current == current.parent:
            raise MeshctlError("restore destination escapes its root", code=TARGET_ERROR)
        current = current.parent


def _check_parent_chain(path: Path, root: Path) -> None:
    current = path
    while True:
        if _lexists(current):
            if _is_link(current) or not current.is_dir():
                raise MeshctlError(f"restore destination parent is not a directory: {current}", code=TARGET_ERROR)
        if current == root:
            return
        if current == current.parent:
            raise MeshctlError("restore destination escapes its root", code=TARGET_ERROR)
        current = current.parent


def validate_restore_target(target_dir: Path, *, allow_existing: bool = False) -> str:
    """Return missing/empty/nonempty; reject links, files and non-empty targets by default."""
    target = Path(target_dir)
    if _is_link(target):
        raise MeshctlError("restore target is a link or junction", code=TARGET_ERROR)
    _check_ancestor_chain(target)
    if not _lexists(target):
        return "missing"
    if not target.is_dir():
        raise MeshctlError(f"restore target {target} is not a directory", code=TARGET_ERROR)
    try:
        entries = list(target.iterdir())
    except OSError as exc:
        raise MeshctlError(f"cannot inspect restore target {target}: {exc}", code=TARGET_ERROR) from exc
    if entries:
        if not allow_existing:
            raise MeshctlError(
                f"restore target {target} is not empty; pass --allow-existing for a drill directory",
                code=TARGET_ERROR,
            )
        _check_existing_legacy_tree(target)
        return "nonempty"
    return "empty"


def _ensure_parent_dirs(parent: Path) -> list[Path]:
    _check_ancestor_chain(parent)
    missing: list[Path] = []
    current = parent
    while not _lexists(current):
        missing.append(current)
        if current == current.parent:
            break
        current = current.parent
    if _lexists(current) and (_is_link(current) or not current.is_dir()):
        raise MeshctlError(f"restore target parent is not a directory: {current}", code=TARGET_ERROR)
    created: list[Path] = []
    for directory in reversed(missing):
        try:
            os.mkdir(directory, 0o700)
        except FileExistsError:
            if _is_link(directory) or not directory.is_dir():
                raise MeshctlError(f"restore target parent is unsafe: {directory}", code=TARGET_ERROR)
            continue
        except OSError as exc:
            raise MeshctlError(f"cannot create restore target parent {directory}: {exc}", code=TARGET_ERROR) from exc
        created.append(directory)
    return created


class RestoreStaging:
    """Private sibling staging directory for one restore attempt.

    target_dir itself is never created or modified until publish_atomic().
    """

    def __init__(self, target_dir: Path):
        self.target = Path(target_dir)
        self.root: Path | None = None
        self.tree: Path | None = None
        self._identity: tuple[int, int] | None = None
        self._created_parents: list[Path] = []
        self._published = False

    def __enter__(self) -> "RestoreStaging":
        parent = self.target.parent if str(self.target.parent) else Path(".")
        self._created_parents = _ensure_parent_dirs(parent)
        try:
            self.root = Path(tempfile.mkdtemp(prefix=STAGE_PREFIX, dir=str(parent)))
            try_chmod(self.root, 0o700)
            info = self.root.lstat()
            self._identity = (info.st_dev, info.st_ino)
            self.tree = self.root / "tree"
            os.mkdir(self.tree, 0o700)
        except Exception:
            self._cleanup_root()
            self._remove_created_parents()
            raise
        return self

    def __exit__(self, exc_type, exc, tb) -> bool:
        self._cleanup_root()
        if not self._published:
            self._remove_created_parents()
        return False

    def _cleanup_root(self) -> None:
        root = self.root
        if root is None:
            return
        try:
            if _lexists(root):
                info = root.lstat()
                if (
                    not _is_link(root)
                    and stat.S_ISDIR(info.st_mode)
                    and self._identity == (info.st_dev, info.st_ino)
                ):
                    shutil.rmtree(root)
        except OSError:
            pass
        self.root = None
        self.tree = None

    def _remove_created_parents(self) -> None:
        for directory in reversed(self._created_parents):
            try:
                os.rmdir(directory)
            except OSError:
                break
        self._created_parents = []

    def publish_atomic(self, *, windows: bool | None = None) -> None:
        if self.tree is None:
            raise MeshctlError("restore staging is not initialized", code=TARGET_ERROR)
        publish_staged_tree(self.tree, self.target, windows=windows)
        self._published = True


def _publish_posix(tree: Path, target: Path) -> None:
    try:
        os.replace(tree, target)
    except OSError as exc:
        raise MeshctlError(f"cannot atomically publish restore target {target}: {exc}", code=TARGET_ERROR) from exc


def _publish_windows(tree: Path, target: Path) -> None:
    existed = _lexists(target)
    original_mode: int | None = None
    if existed:
        try:
            original_mode = stat.S_IMODE(target.lstat().st_mode)
            os.rmdir(target)
        except FileNotFoundError:
            existed = False
        except OSError as exc:
            if _lexists(target):
                raise MeshctlError(
                    f"cannot publish into existing restore target {target}: {exc}", code=TARGET_ERROR
                ) from exc
            existed = False
    try:
        os.rename(tree, target)
    except OSError as exc:
        if existed and not _lexists(target):
            try:
                os.mkdir(target, original_mode or 0o700)
            except OSError:
                pass
        raise MeshctlError(f"cannot atomically publish restore target {target}: {exc}", code=TARGET_ERROR) from exc


def publish_staged_tree(
    staging_tree: Path,
    target_dir: Path,
    *,
    windows: bool | None = None,
) -> None:
    """Atomically publish a completed tree into a missing or empty target."""
    tree = Path(staging_tree)
    target = Path(target_dir)
    if not tree.is_dir() or _is_link(tree):
        raise MeshctlError(f"restore staging tree is missing or unsafe: {tree}", code=TARGET_ERROR)
    apply_restore_permissions(tree)
    state = validate_restore_target(target, allow_existing=False)
    use_windows = os.name == "nt" if windows is None else windows
    if use_windows:
        _publish_windows(tree, target)
    else:
        _publish_posix(tree, target)
    _fsync_dir(target.parent)


def publish_legacy_tree(staging_tree: Path, target_dir: Path) -> list[str]:
    """Merge a staged tree into an existing non-empty drill directory (--allow-existing).

    Legacy scope: unrelated existing entries are preserved; only regular files at restored
    paths are overwritten. Existing restore markers, databases and plans are refused before
    any write. Links/junctions, directory/file collisions and SQLite sidecars fail closed.
    A publish journal and rollback copies protect pre-existing files on failure.
    """
    tree = Path(staging_tree)
    target = Path(target_dir)
    if not tree.is_dir() or _is_link(tree):
        raise MeshctlError(f"restore staging tree is missing or unsafe: {tree}", code=TARGET_ERROR)
    state = validate_restore_target(target, allow_existing=True)
    if state != "nonempty":
        raise MeshctlError("legacy restore publish requires an existing non-empty target", code=TARGET_ERROR)
    apply_restore_permissions(tree)
    env = restore_permission_environment()
    _check_no_links(target, target)
    _check_parent_chain(target, target)

    staged: list[tuple[Path, Path]] = []
    staged_dirs: list[tuple[Path, Path]] = []
    for path in sorted(tree.rglob("*")):
        if _is_link(path):
            raise MeshctlError("restored staging contains a link or junction", code=TARGET_ERROR)
        info = path.lstat()
        if not (stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode)):
            raise MeshctlError(f"restored staging contains a non-regular entry: {path}", code=TARGET_ERROR)
        rel = path.relative_to(tree)
        if stat.S_ISREG(info.st_mode):
            staged.append((rel, target / rel))
        else:
            staged_dirs.append((rel, target / rel))

    for rel, _ in staged:
        posix = rel.as_posix()
        if posix.endswith(("control-data/control.db", "headscale/state.sqlite")):
            for suffix in ("-wal", "-shm", "-journal"):
                if _lexists(target / (posix + suffix)):
                    raise MeshctlError("restore destination contains live or stale SQLite sidecars", code=TARGET_ERROR)

    for rel, dest in staged:
        _check_no_links(dest, target)
        _check_parent_chain(dest.parent, target)
        if _lexists(dest):
            info = dest.lstat()
            if _is_link(dest) or not stat.S_ISREG(info.st_mode):
                raise MeshctlError(f"restore target file exists: {dest}", code=TARGET_ERROR)
    for rel, dest in staged_dirs:
        _check_no_links(dest, target)
        _check_parent_chain(dest.parent, target)
        if _lexists(dest):
            info = dest.lstat()
            if _is_link(dest) or not stat.S_ISDIR(info.st_mode):
                raise MeshctlError(f"restore target directory collides with a file: {dest}", code=TARGET_ERROR)

    def order(item: tuple[Path, Path]) -> tuple[bool, bool, str]:
        rel = item[0]
        is_root_marker = rel == Path(".ownmesh-restore.json")
        is_marker = rel.name == ".ownmesh-restore.json"
        return (is_root_marker, is_marker, rel.as_posix())

    journal_path = target / LEGACY_JOURNAL_NAME
    if _lexists(journal_path):
        raise MeshctlError(f"restore destination contains an interrupted publish journal: {journal_path}", code=TARGET_ERROR)
    try:
        rollback_dir = Path(tempfile.mkdtemp(prefix=LEGACY_ROLLBACK_PREFIX, dir=str(tree.parent)))
    except OSError as exc:
        raise MeshctlError(f"cannot create restore rollback directory: {exc}", code=TARGET_ERROR) from exc
    try_chmod(rollback_dir, 0o700)
    backups: list[tuple[Path, Path]] = []
    created_files: list[Path] = []
    created_dirs: list[Path] = []
    dir_snapshots: list[tuple[Path, int, int, int]] = []

    def ensure_dest_parent(dest_parent: Path) -> None:
        missing: list[Path] = []
        current = dest_parent
        while not _lexists(current):
            missing.append(current)
            if current == target or current == current.parent:
                break
            current = current.parent
        _check_parent_chain(dest_parent, target)
        for directory in reversed(missing):
            if directory == target:
                continue
            try:
                os.mkdir(directory, 0o700)
            except FileExistsError:
                if _is_link(directory) or not directory.is_dir():
                    raise MeshctlError(f"restore target parent is unsafe: {directory}", code=TARGET_ERROR)
                continue
            except OSError as exc:
                raise MeshctlError(f"cannot create restore target directory {directory}: {exc}", code=TARGET_ERROR) from exc
            created_dirs.append(directory)
            _check_parent_chain(directory, target)

    def snapshot_dir(path: Path) -> None:
        try:
            info = path.lstat()
        except OSError:
            return
        dir_snapshots.append((path, stat.S_IMODE(info.st_mode), info.st_uid, info.st_gid))

    def restore_dir_snapshot(path: Path, mode: int, uid: int, gid: int) -> None:
        if env["ownership_enforced"]:
            try:
                os.chown(path, uid, gid, follow_symlinks=False)
            except (TypeError, NotImplementedError):
                os.chown(path, uid, gid)
        if env["modes_enforced"]:
            try:
                os.chmod(path, mode, follow_symlinks=False)
            except (TypeError, NotImplementedError):
                os.chmod(path, mode)

    published: list[str] = []
    try:
        try:
            atomic_write_text(
                journal_path,
                json.dumps(
                    {
                        "schema": 1,
                        "kind": "restore-publish-in-progress",
                        "files": [rel.as_posix() for rel, _ in sorted(staged, key=order)],
                    },
                    ensure_ascii=False,
                    indent=2,
                ) + "\n",
                mode=0o600,
                uid=HOST_UID if env["ownership_enforced"] else None,
                gid=HOST_GID if env["ownership_enforced"] else None,
            )
        except OSError as exc:
            raise MeshctlError(f"cannot write restore publish journal {journal_path}: {exc}", code=TARGET_ERROR) from exc
        for rel, dest in sorted(staged, key=order):
            src = tree / rel
            _check_no_links(dest, target)
            ensure_dest_parent(dest.parent)
            _check_no_links(dest, target)
            if _lexists(dest):
                info = dest.lstat()
                if _is_link(dest) or not stat.S_ISREG(info.st_mode):
                    raise MeshctlError(f"restore target file exists: {dest}", code=TARGET_ERROR)
                backup = rollback_dir / rel
                backup.parent.mkdir(parents=True, exist_ok=True)
                try:
                    os.link(dest, backup)
                except OSError:
                    shutil.copy2(dest, backup)
                    if env["ownership_enforced"]:
                        try:
                            os.chown(backup, info.st_uid, info.st_gid, follow_symlinks=False)
                        except OSError as exc:
                            raise MeshctlError(
                                f"cannot preserve restore rollback metadata for {dest}: {exc}",
                                code=PERMISSION_ERROR,
                            ) from exc
                backups.append((dest, backup))
            else:
                created_files.append(dest)
            try:
                os.replace(src, dest)
            except OSError as exc:
                raise MeshctlError(f"cannot publish restored file {dest}: {exc}", code=TARGET_ERROR) from exc
            published.append(rel.as_posix())

        all_dirs = sorted(staged_dirs, key=lambda item: item[0].as_posix())
        for rel, dest in all_dirs:
            src = tree / rel
            _check_no_links(dest, target)
            if not _lexists(dest):
                ensure_dest_parent(dest)
                try:
                    os.mkdir(dest, 0o700)
                except OSError as exc:
                    raise MeshctlError(f"cannot create restore target directory {dest}: {exc}", code=TARGET_ERROR) from exc
                created_dirs.append(dest)
            elif not dest.is_dir():
                raise MeshctlError(f"restore target directory is not a directory: {dest}", code=TARGET_ERROR)
            snapshot_dir(dest)
            src_info = src.lstat()
            policy = RestorePolicy(stat.S_IMODE(src_info.st_mode), src_info.st_uid, src_info.st_gid)
            _apply_restore_policy(dest, True, policy, env)
        if _lexists(journal_path):
            journal_path.unlink()
        _fsync_dir(target)
    except BaseException as exc:
        rollback_failures: list[str] = []
        for dest, backup in reversed(backups):
            try:
                if _lexists(backup):
                    os.replace(backup, dest)
            except OSError as rollback_exc:
                rollback_failures.append(f"restore {dest}: {rollback_exc}")
        for dest in reversed(created_files):
            try:
                if _lexists(dest):
                    dest.unlink()
            except OSError as rollback_exc:
                rollback_failures.append(f"remove {dest}: {rollback_exc}")
        for path, mode, uid, gid in reversed(dir_snapshots):
            try:
                if path.is_dir() and not _is_link(path):
                    restore_dir_snapshot(path, mode, uid, gid)
            except OSError as rollback_exc:
                rollback_failures.append(f"restore dir metadata {path}: {rollback_exc}")
        for directory in sorted(created_dirs, key=lambda p: len(p.parts), reverse=True):
            try:
                if _lexists(directory) and not _is_link(directory):
                    os.rmdir(directory)
            except OSError:
                pass
        try:
            if _lexists(journal_path):
                journal_path.unlink()
            _fsync_dir(target)
        except OSError as rollback_exc:
            rollback_failures.append(f"remove journal: {rollback_exc}")
        if rollback_failures:
            raise MeshctlError(
                "restore drill merge failed and rollback was incomplete: " + "; ".join(rollback_failures),
                code=PERMISSION_ERROR,
            ) from exc
        raise
    finally:
        shutil.rmtree(rollback_dir, ignore_errors=True)
    return published


def validate_restore_marker(
    marker_path: Path,
    *,
    kind: str,
    backup_id: str,
    node: str | None = None,
    restore_id: str | None = None,
    nodes: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Verify staged marker identity/content before publishing restored data."""
    path = Path(marker_path)
    if _is_link(path) or not path.is_file():
        raise MeshctlError(f"restored marker is missing or unsafe: {path}", code=MARKER_ERROR)
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise MeshctlError(f"cannot read restored marker {path}: {exc}", code=MARKER_ERROR) from exc
    if (
        not isinstance(doc, dict)
        or doc.get("kind") != kind
        or doc.get("quarantined") is not True
        or doc.get("backup_id") != backup_id
    ):
        raise MeshctlError("restored marker identity mismatch", code=MARKER_ERROR)
    if restore_id is not None and doc.get("restore_id") != restore_id:
        raise MeshctlError("restored marker restore_id mismatch", code=MARKER_ERROR)
    if node is not None and doc.get("node") != node:
        raise MeshctlError("restored marker node mismatch", code=MARKER_ERROR)
    if nodes is not None:
        actual = doc.get("nodes")
        if not isinstance(actual, dict) or set(actual) != set(nodes):
            raise MeshctlError("restored composite marker nodes mismatch", code=MARKER_ERROR)
        for name, expected in nodes.items():
            entry = actual.get(name)
            if (
                not isinstance(entry, dict)
                or entry.get("target") != expected.get("target")
                or entry.get("restore_id") != expected.get("restore_id")
            ):
                raise MeshctlError(f"restored composite marker node {name} mismatch", code=MARKER_ERROR)
    return doc
