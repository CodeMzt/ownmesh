"""Run the real pinned sing-box parser against synthetic control-plane fixtures."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from mobile_profile_fixture import fixture


def check(binary: Path) -> None:
    binary = binary.resolve(strict=True)
    version = subprocess.check_output([binary, "version"], timeout=10, text=True)
    expected = json.loads((Path(__file__).resolve().parents[1] / "contracts/version.json").read_bytes())
    pinned = expected["upstream"]["sing_box"]["version"]
    if version.splitlines()[0] != f"sing-box version {pinned}":
        raise RuntimeError(f"expected the official sing-box {pinned} executable")
    data = fixture()
    names = ("join", "poll", "overlay", "hy2", "socks")
    profiles = {prefix + name: obj["profiles"][name]
                for prefix, obj in (("dual/", data), ("ipv4/", data["ipv4"])) for name in names}
    failed = False
    with tempfile.TemporaryDirectory(prefix="ownmesh-check-") as root:
        path = Path(root) / "config.json"
        for name, original in profiles.items():
            envelope = original.copy()
            profile = envelope.pop("profile")
            tun, = envelope["inbounds"]
            if tun.get("type") != "tun" or tun.get("stack") != "gvisor":
                raise RuntimeError("mobile TUN requires the gVisor stack")
            endpoint, = envelope["endpoints"]
            if endpoint["state_directory"] != f"mesh/{profile['device_id']}":
                raise RuntimeError("invalid logical state directory")
            endpoint["state_directory"] = str(Path(root) / "state")
            with os.fdopen(os.open(path, os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600), "w") as out:
                json.dump(envelope, out)
            proc = subprocess.run([binary, "check", "-c", path], cwd=root, capture_output=True, timeout=15)
            if proc.returncode:
                failed = True
                # Never echo JSON or upstream error context that might include a credential.
                err = proc.stderr.decode("utf-8", "replace")
                hint = re.findall(r'unknown field "[a-zA-Z0-9_]+"|[a-z_]{2,40}\[[0-9]+\]\.[a-z_]{2,40}', err)
                if "route.default_domain_resolver" in err:
                    hint.append("missing route.default_domain_resolver")
                print("FAIL sing-box check", name, *hint[:4])
            else:
                print("PASS sing-box check", name)
        if failed:
            raise SystemExit(1)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    check(parser.parse_args().binary)
