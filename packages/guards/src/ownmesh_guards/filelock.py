"""Cross-platform advisory exclusive file lock used for nonce and audit state."""

from __future__ import annotations

import errno
import os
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
    The lock is implemented with ``fcntl.flock`` on POSIX and ``msvcrt.locking`` on
    Windows and works across processes.
    """

    path = Path(lock_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
    locked = False
    try:
        try:
            os.chmod(path, 0o600)
        except OSError:  # pragma: no cover - best effort on platforms without POSIX modes
            pass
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
