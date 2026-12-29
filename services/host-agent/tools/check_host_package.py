# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline smoke test for the current OS's freshly built desktop host archive."""

import argparse
import json
import os
import subprocess
import tarfile
import tempfile
import zipfile
from pathlib import Path


def check(archive: Path, tmp: Path) -> None:
    windows = os.name == "nt"
    app, profile, share = (tmp / name for name in ("Host package", "Desktop profile", "共享 Photos"))
    for directory in (app, profile, share):
        directory.mkdir()
    if windows:
        with zipfile.ZipFile(archive) as bundle:
            bundle.extractall(app)
        launch = [str(app / "Start-OwnMesh.cmd")]
        env = dict(os.environ, LOCALAPPDATA=str(profile))
        system = Path(r"C:\ProgramData\OwnMesh\host-agent")
        state = profile / "OwnMesh-host"
    else:
        with tarfile.open(archive) as bundle:
            bundle.extractall(app, filter="data")
        launch = [str(app / "start-ownmesh")]
        env = dict(os.environ, HOME=str(profile))
        system = Path("/var/lib/ownmesh/host-agent")
        state = profile / ".ownmesh-host"
    config = app / "host-agent.json"
    data = {
        "state_dir": str(system), "host_key_path": str(system / "host_key"),
        "policy_keys_file": str(system / "policy-keys.json"),
        "listen": "100.64.0.30:22380", "internal_origin": "https://internal.example",
        "internal_address": "100.64.0.2", "target_id": "dev_pc", "target_name": "pc",
        "vnc_backend": "tcp://127.0.0.1:5900", "files_root": str(share),
        "initial_pins": {"host_policy_keys": [{
            "kid": "test", "purpose": "host-policy", "public_key": "A" * 43,
            "not_before": "2025-01-01T00:00:00Z", "not_after": "2030-01-01T00:00:00Z",
        }], "password_ticket_keys": []},
    }
    original = json.dumps(data, ensure_ascii=False).encode("utf-8")
    config.write_bytes(original)

    def run(*flags: str) -> bytes:
        result = subprocess.run(
            [*launch, *flags], check=False, input=b"", cwd=tmp, env=env, capture_output=True, timeout=15,
        )
        if result.returncode != 0:
            raise RuntimeError(result.stderr.decode("utf-8", "replace"))
        return result.stdout

    assert b"clipboard_helper=true" in run("-clipboard", "-check-config")
    assert not state.exists()
    first = run("-print-fingerprint")
    assert b"ssh_host_fingerprint=" in first
    assert first == run("-print-fingerprint")
    assert (state / "host_key").is_file()
    assert not list(share.iterdir())
    assert config.read_bytes() == original
    print("Desktop launcher, clipboard option, private identity reuse and untouched download OK")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        check(args.archive, Path(directory))
