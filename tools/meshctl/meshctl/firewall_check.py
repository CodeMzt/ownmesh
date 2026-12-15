"""Check the live host verdict used by the egress service entry points."""

from __future__ import annotations

import hashlib
import os
import re
import socket
import struct
import sys
import time
import tomllib
from pathlib import Path

from .services import NODE_ID_PLACEHOLDER

_PROOF = re.compile(
    rb"OMFW1 (net:\[[0-9]{1,20}\]/user:\[[0-9]{1,20}\]) "
    rb"([0-9a-f]{64}) ([0-9a-f]{64}) [0-9a-f]{64} [0-9a-f]{64}\n"
)


def _read_config(path: Path) -> bytes:
    if path.is_symlink() or not path.is_file():
        raise ValueError("regular config file required")
    with path.open("rb") as src:
        data = src.read(1_048_577)
    if not data or len(data) > 1_048_576:
        raise ValueError("invalid size")
    return data


def _receive(path: Path) -> bytes:
    deadline = time.monotonic() + 4
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.settimeout(4)
        conn.connect(str(path))
        peer = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("iII"))
        if struct.unpack("iII", peer)[1] != 0:
            raise ValueError("untrusted verifier")
        data = bytearray()
        while len(data) < 385:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError
            conn.settimeout(remaining)
            buf = conn.recv(385 - len(data))
            if not buf:
                break
            data.extend(buf)
        return bytes(data)


def _namespace() -> bytes:
    return b"/".join(os.fsencode(os.readlink("/proc/thread-self/ns/" + ns)) for ns in ("net", "user"))


def verify(root: Path, run_root: Path, profile: str) -> tuple[str, str]:
    if profile == "control":
        return "skip", "control-only deployment"
    directory = root / "config" / "egress"
    ctl = directory / "egress-ctl.toml"
    proxy = directory / "egress-proxy.toml"
    try:
        pending = profile == "single-host" and not (root / "volumes" / "egress-state" / "state.json").exists()
        if pending and not ctl.exists() and not proxy.exists():
            return "skip", "no local egress deployment"
        a, b = _read_config(ctl), _read_config(proxy)
        if pending and tomllib.loads(a.decode("utf-8"))["egress"]["node_id"] == NODE_ID_PLACEHOLDER:
            return "skip", "egress is pending address adoption"
        if not sys.platform.startswith("linux"):
            return "fail", "an active egress node requires the Linux host verifier"
        proof = _PROOF.fullmatch(_receive(run_root / "firewall" / "check.sock"))
        if proof and proof.groups() == (
            _namespace(), hashlib.sha256(a).hexdigest().encode(), hashlib.sha256(b).hexdigest().encode()
        ):
            return "ok", "host nftables policy and both raw configuration digests match"
    except (OSError, ValueError, KeyError, TypeError, struct.error):
        pass
    return "fail", "egress verifier unavailable, or policy, namespace or configuration mismatch"
