# SPDX-License-Identifier: GPL-3.0-or-later
"""Bounded, deterministic ZIP for the selected native source files only."""

import base64
import hashlib
import json
import re
import stat
from pathlib import Path, PureWindowsPath
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

from ohos_build import require, sha

MIB = 1024 * 1024
MAX_BYTES = 96 * MIB
MAX_FILE = 12 * MIB
MAX_COUNT = 12000
INDEX = "SHA256SUMS"
MODE = (stat.S_IFREG | 0o644) << 16
SENSITIVE = re.compile(
    rb"-{5}BEGIN [^\r\n]*PRIVATE KEY|(?:gh[pousr]_|github_pat_)[a-zA-Z0-9_]{32,}"
    rb"|(?:https?|ssh)://[^/\s:@]+:[^/\s@]+@|AKIA[A-Z0-9]{16}"
)
FORBIDDEN = {
    ".pem",
    ".key",
    ".p12",
    ".der",
    ".pfx",
    ".jks",
    ".keystore",
    ".hap",
    ".a",
    ".exe",
    ".dll",
    ".so",
    ".o",
    ".zip",
    ".pyc",
    ".env",
    ".netrc",
}


def canonical(obj):
    return (json.dumps(obj, sort_keys=True, indent=2) + "\n").encode()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def go_sum(hashes):
    """Go dirhash.Hash1, with exact module ZIP member names and uncompressed bytes."""
    body = "".join(f"{hashes[name]}  {name}\n" for name in sorted(hashes))
    return "h1:" + base64.b64encode(hashlib.sha256(body.encode()).digest()).decode()


def name_check(name):
    require(
        0 < len(name) <= 230
        and re.fullmatch(r"[A-Za-z0-9_.+@!/-]+", name)
        and all(
            p
            and not p.startswith(".")
            and not p.endswith(".")
            and not PureWindowsPath(p).is_reserved()
            for p in name.split("/")
        )
        and Path(name).suffix.lower() not in FORBIDDEN,
        "unsafe source member",
    )


def read_file(path, root):
    # No symlinks, junctions, FIFOs, or reads outside the designated checkout.
    path = path.absolute()
    require(
        path.is_relative_to(root.absolute())
        and path.resolve() == root.resolve() / path.relative_to(root.absolute())
        and path.is_file()
        and path.stat().st_size <= MAX_FILE,
        "invalid source input",
    )
    return path.read_bytes()


class Sources:
    def __init__(self, private=()):
        self.files = {}
        self.seen = set()
        self.size = 0
        self.private = {
            path.encode().lower()
            for root in private
            for path in (
                str(root.resolve()),
                root.resolve().as_posix(),
                str(root.resolve()).replace("\\", "\\\\"),
            )
        }

    def add(self, name, data):
        name_check(name)
        require(
            name.casefold() not in self.seen
            and name.split("/")[0].casefold() != INDEX.casefold(),
            "duplicate source member",
        )
        self.size += len(data)
        require(
            len(self.files) < MAX_COUNT
            and len(data) <= MAX_FILE
            and self.size <= MAX_BYTES,
            "source size limit",
        )
        # A parser comment in this exact upstream blob uses a fictional URL
        # to document an embedded '@'. No unpinned input gets this exception.
        example = (
            name == "runtime/src/net/url/url.go"
            and digest(data)
            == "17db8d6dc5764b64716060625495f308fd9179c8ab0310686e9ddfc9c5e7d6fa"
        )
        lower = data.lower()
        require(
            (example or not SENSITIVE.search(data))
            and not any(p in lower for p in self.private),
            "sensitive source input",
        )
        self.files[name] = data
        self.seen.add(name.casefold())

    def index(self):
        return "".join(
            f"{digest(self.files[name])}  {name}\n" for name in sorted(self.files)
        ).encode()

    def write(self, path):
        names = self.seen
        for name in names:
            require(
                not any(p.as_posix() in names for p in Path(name).parents),
                "file shadows source directory",
            )
        with ZipFile(path, "w", allowZip64=False) as archive:
            for name, data in sorted({**self.files, INDEX: self.index()}.items()):
                info = ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
                info.create_system = 3
                info.external_attr = MODE
                archive.writestr(
                    info, data, compress_type=ZIP_DEFLATED, compresslevel=6
                )

    def verify(self, path, expected):
        # Compare to the independently reconstructed closure. The checksum file
        # carried inside an untrusted ZIP is not a trust anchor.
        require(
            path.is_file()
            and path.stat().st_size <= MAX_BYTES
            and sha(path) == expected,
            "external archive digest",
        )
        with ZipFile(path) as archive:
            entries = archive.infolist()
            require(
                not archive.comment and len(entries) == len(self.files) + 1,
                "source inventory size",
            )
            indexed = {**self.files, INDEX: self.index()}
            for entry, name in zip(entries, sorted(indexed), strict=True):
                name_check(entry.orig_filename)
                require(
                    entry.orig_filename == name
                    and entry.file_size == len(indexed[name])
                    and entry.compress_type == ZIP_DEFLATED
                    and entry.external_attr == MODE
                    and entry.create_system == 3
                    and entry.date_time == (1980, 1, 1, 0, 0, 0)
                    and not (entry.flag_bits or entry.extra or entry.comment)
                    and archive.read(entry) == indexed[name],
                    "source inventory mismatch",
                )
