"""Administrator/root privilege checks for explicit ``--apply`` operations."""

from __future__ import annotations

import os
import sys

from .errors import PRIVILEGE_REQUIRED, GuardError


def is_admin() -> bool:
    """Return True when the current process holds administrator/root privileges."""

    if sys.platform == "win32":  # pragma: no cover - exercised on the Windows test host
        try:
            import ctypes

            return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
        except Exception:
            return False
    geteuid = getattr(os, "geteuid", None)
    if geteuid is None:  # pragma: no cover - non-POSIX, non-Windows
        return False
    return geteuid() == 0


def require_admin(operation: str) -> None:
    """Raise ``privilege_required`` (exit code 3) unless running as admin/root."""

    if not is_admin():
        raise GuardError(
            PRIVILEGE_REQUIRED,
            f"{operation} requires administrator/root privileges",
            hint="run from an elevated terminal (Windows administrator or Linux root); dry-run/plan needs no privileges",
            exit_code=3,
        )
