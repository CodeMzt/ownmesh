#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Build a reproducible meshctl.pyz Python zipapp archive plus .sha256 sidecar.

Uses the exact zipapp wire format (``#!/usr/bin/env python3`` shebang followed
by a ZIP archive) with deterministic sorted entries, fixed timestamps, and
normalized file modes instead of wall-clock mtimes. Excludes ``__pycache__``,
``.pyc``/``.pyo`` files, dotfiles, and symlinks, and scans packaged Python
sources for private-key blocks and personal paths.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import sys
import zipfile
from datetime import datetime, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_SRC = REPO_ROOT / "tools" / "meshctl" / "meshctl"
DEFAULT_OUT = REPO_ROOT / "dist" / "release" / "meshctl.pyz"
ZIP_EPOCH_MIN = 315532800  # 1980-01-01T00:00:00Z
SHEBANG = b"#!/usr/bin/env python3\n"
MAIN_STUB = (
    "from meshctl.cli import main\n"
    "\n"
    'if __name__ == "__main__":\n'
    "    main()\n"
).encode("utf-8")

FORBIDDEN_CONTENT_RES = (
    (
        "private key block",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[ \t]*\r?\n"
            r"(?:[A-Za-z0-9+/=]{16,}[ \t]*\r?\n){2,}"
        ),
    ),
    ("Windows user path", re.compile(r"[A-Za-z]:[\\/]Users(?:[\\/]|$)")),
    (
        "POSIX personal home path",
        re.compile(r"/(?:home|Users)/(?!(?:user|test|example|runner)/)[A-Za-z0-9_.-]+/"),
    ),
)


def _zip_date_time(epoch: int | None) -> tuple[int, int, int, int, int, int]:
    if epoch is None:
        raw = os.environ.get("SOURCE_DATE_EPOCH", "").strip()
        if not raw:
            return (1980, 1, 1, 0, 0, 0)
        if not re.fullmatch(r"[0-9]+", raw):
            raise ValueError("SOURCE_DATE_EPOCH must be a non-negative integer")
        epoch = int(raw, 10)
    if isinstance(epoch, bool) or not isinstance(epoch, int) or epoch < 0:
        raise ValueError("epoch must be a non-negative integer")
    clamped = max(epoch, ZIP_EPOCH_MIN)
    dt = datetime.fromtimestamp(clamped, tz=timezone.utc)
    return (dt.year, dt.month, dt.day, dt.hour, dt.minute, dt.second)


def _scan_source(arcname: str, data: bytes) -> None:
    try:
        text = data.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise ValueError(f"{arcname} is not valid UTF-8: {exc}") from exc
    for label, pattern in FORBIDDEN_CONTENT_RES:
        if pattern.search(text):
            raise ValueError(f"{arcname} contains forbidden {label}")


def _collect_py_files(src_dir: Path) -> list[tuple[str, Path]]:
    if not src_dir.is_dir():
        raise ValueError(f"meshctl package directory not found: {src_dir}")
    if not (src_dir / "__init__.py").is_file() or not (src_dir / "cli.py").is_file():
        raise ValueError(f"{src_dir} does not look like the meshctl package")
    collected: list[tuple[str, Path]] = []
    root = src_dir.resolve()
    for current, dirnames, filenames in os.walk(root, followlinks=False):
        keep_dirs: list[str] = []
        for dirname in sorted(dirnames):
            if dirname == "__pycache__" or dirname.startswith("."):
                continue
            dpath = Path(current) / dirname
            if dpath.is_symlink():
                raise ValueError(f"refusing symlink directory in meshctl source: {dpath}")
            keep_dirs.append(dirname)
        dirnames[:] = keep_dirs
        for filename in sorted(filenames):
            if filename.startswith(".") or filename.endswith((".pyc", ".pyo")):
                continue
            fpath = Path(current) / filename
            if fpath.is_symlink():
                raise ValueError(f"refusing symlink file in meshctl source: {fpath}")
            if not filename.endswith(".py"):
                continue
            rel = fpath.relative_to(root).as_posix()
            collected.append((f"meshctl/{rel}", fpath))
    collected.sort(key=lambda pair: pair[0])
    if not collected:
        raise ValueError(f"no Python files found in {src_dir}")
    return collected


def build_meshctl_pyz(
    *,
    src_dir: Path = DEFAULT_SRC,
    out_path: Path = DEFAULT_OUT,
    epoch: int | None = None,
) -> tuple[Path, Path, str, int]:
    """Build a reproducible meshctl.pyz zipapp and return (pyz, sha_path, sha256, count)."""
    date_time = _zip_date_time(epoch)
    files = _collect_py_files(src_dir)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = out_path.with_name(f".{out_path.name}.tmp-{os.getpid()}")
    try:
        with tmp_path.open("wb") as raw_out:
            raw_out.write(SHEBANG)
            with zipfile.ZipFile(
                raw_out,
                mode="w",
                compression=zipfile.ZIP_DEFLATED,
                compresslevel=9,
                allowZip64=False,
            ) as zf:
                entries: list[tuple[str, bytes]] = [("__main__.py", MAIN_STUB)]
                for arcname, path in files:
                    data = path.read_bytes()
                    _scan_source(arcname, data)
                    entries.append((arcname, data))
                entries.sort(key=lambda pair: pair[0])
                for arcname, data in entries:
                    info = zipfile.ZipInfo(filename=arcname, date_time=date_time)
                    info.compress_type = zipfile.ZIP_DEFLATED
                    info.create_system = 3
                    info.external_attr = 0o100644 << 16
                    zf.writestr(info, data)
        os.replace(tmp_path, out_path)
    except BaseException:
        if tmp_path.exists():
            tmp_path.unlink()
        raise

    digest = hashlib.sha256(out_path.read_bytes()).hexdigest()
    sha_path = out_path.with_name(out_path.name + ".sha256")
    sha_path.write_text(f"{digest}  {out_path.name}\n", encoding="utf-8", newline="\n")
    return out_path, sha_path, digest, len(files) + 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--src", type=Path, default=DEFAULT_SRC, help="path to tools/meshctl/meshctl")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT, help="output .pyz path")
    parser.add_argument("--epoch", type=int, help="optional deterministic UTC epoch seconds")
    args = parser.parse_args(argv)
    try:
        pyz_path, sha_path, digest, count = build_meshctl_pyz(
            src_dir=args.src,
            out_path=args.out,
            epoch=args.epoch,
        )
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(f"ok: built {pyz_path} ({count} entries, sha256={digest})")
    print(f"ok: wrote {sha_path}")
    print(
        "note: meshctl.pyz bundles pure Python source only; install runtime dependencies "
        "into Python 3.12+ with: python -m pip install -r tools/meshctl/requirements.txt"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
