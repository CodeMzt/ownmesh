"""Cross-platform advisory exclusive file lock used for nonce and audit state."""

from __future__ import annotations

import errno
import os
import stat
import sys
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from .errors import NONCE_LOCK_TIMEOUT, GuardError

if sys.platform == "win32":  # pragma: no cover - platform specific
    import msvcrt
else:  # pragma: no cover - platform specific
    import fcntl


LOCK_PATH_UNSAFE = "lock_path_unsafe"


def _ensure_parent_dirs(path: Path) -> None:
    """Create missing lock parents as 0700 without changing existing directories."""

    parent = path.parent
    if sys.platform == "win32":  # pragma: no cover - platform specific
        parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        return

    absolute = Path(os.path.abspath(parent))
    current = Path(absolute.anchor)
    for part in absolute.parts[1:]:
        current /= part
        try:
            info = os.lstat(current)
        except FileNotFoundError:
            try:
                os.mkdir(current, 0o700)
            except FileExistsError:
                pass
            try:
                info = os.lstat(current)
            except OSError as exc:
                raise GuardError(
                    LOCK_PATH_UNSAFE,
                    "lock directory could not be created safely",
                    details={"path": str(current)},
                ) from exc
        except OSError as exc:
            raise GuardError(
                LOCK_PATH_UNSAFE,
                "lock directory could not be inspected",
                details={"path": str(current)},
            ) from exc
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise GuardError(
                LOCK_PATH_UNSAFE,
                "lock path parent must be a real directory, not a symlink or file",
                details={"path": str(current)},
            )


def _open_safe_lock_file(path: Path) -> int:
    if sys.platform == "win32":  # pragma: no cover - platform specific
        try:
            fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
        except OSError as exc:
            raise GuardError(
                LOCK_PATH_UNSAFE,
                "cannot open lock file",
                details={"errno": exc.errno, "error": str(exc)},
            ) from exc
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise GuardError(
                    LOCK_PATH_UNSAFE,
                    "lock path is not a regular file",
                    details={"path": str(path)},
                )
        except BaseException:
            os.close(fd)
            raise
        return fd

    flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags, 0o600)
    except OSError as exc:
        raise GuardError(
            LOCK_PATH_UNSAFE,
            "cannot safely open lock file (symlinks and unsafe paths are refused)",
            details={"errno": exc.errno, "error": str(exc)},
        ) from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise GuardError(
                LOCK_PATH_UNSAFE,
                "lock path is not a regular file",
                details={"path": str(path)},
            )
        if info.st_nlink != 1:
            raise GuardError(
                LOCK_PATH_UNSAFE,
                "lock file must not be hard-linked",
                details={"links": info.st_nlink},
            )
        if hasattr(os, "geteuid") and info.st_uid != os.geteuid():
            raise GuardError(
                LOCK_PATH_UNSAFE,
                "lock file is not owned by the current user",
                details={"uid": info.st_uid, "expected_uid": os.geteuid()},
            )
        if stat.S_IMODE(info.st_mode) != 0o600:
            os.fchmod(fd, 0o600)
    except BaseException as exc:
        os.close(fd)
        if isinstance(exc, GuardError):
            raise
        if isinstance(exc, OSError):
            raise GuardError(
                LOCK_PATH_UNSAFE,
                "cannot secure lock file permissions",
                details={"errno": exc.errno, "error": str(exc)},
            ) from exc
        raise
    return fd


def _try_lock(fd: int) -> bool:
    try:
        if sys.platform == "win32":  # pragma: no cover - platform specific
            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            return True
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return True
    except OSError as exc:
        if sys.platform == "win32":  # pragma: no cover - platform specific
            if exc.errno in (errno.EACCES, errno.EDEADLK, errno.EAGAIN, errno.EWOULDBLOCK):
                return False
            raise
        if exc.errno in (errno.EACCES, errno.EAGAIN, errno.EWOULDBLOCK):
            return False
        raise


def _unlock(fd: int) -> None:
    try:
        if sys.platform == "win32":  # pragma: no cover - platform specific
            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
        else:
            fcntl.flock(fd, fcntl.LOCK_UN)
    except OSError:  # pragma: no cover - closing the fd releases the lock anyway
        pass


@contextmanager
def exclusive_file_lock(lock_path: str | os.PathLike[str], *, timeout: float = 5.0, poll: float = 0.01) -> Iterator[None]:
    """Hold an exclusive advisory lock on *lock_path* for the duration of the block.

    Raises ``GuardError(NONCE_LOCK_TIMEOUT)`` when the lock cannot be acquired in time.
    Missing parent directories are created as 0700; existing directories are never
    chmodded. On POSIX the lock file is opened without following symlinks and the
    opened descriptor must be a single-link regular file owned by the current user;
    permissions are managed with fd operations only.
    The lock is implemented with ``fcntl.flock`` on POSIX and ``msvcrt.locking`` on
    Windows and works across processes.
    """

    path = Path(lock_path)
    _ensure_parent_dirs(path)
    fd = _open_safe_lock_file(path)
    locked = False
    try:
        if sys.platform == "win32" and os.fstat(fd).st_size == 0:  # pragma: no cover - platform specific
            os.write(fd, b"\0")
            os.fsync(fd)
        deadline = time.monotonic() + timeout
        while True:
            if _try_lock(fd):
                locked = True
                break
            if time.monotonic() >= deadline:
                raise GuardError(
                    NONCE_LOCK_TIMEOUT,
                    f"timed out after {timeout:.1f}s waiting for state lock",
                    hint="another guard process may be running; retry after it exits",
                )
            time.sleep(poll)
        yield
    finally:
        if locked:
            _unlock(fd)
        os.close(fd)
