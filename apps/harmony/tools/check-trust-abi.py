# SPDX-License-Identifier: GPL-3.0-or-later
"""Build a host c-shared library and check the real bootstrap C ABI in memory."""

import argparse
import ctypes
import hashlib
import json
import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

APP = Path(__file__).resolve().parents[1]
ROOT = APP.parents[1]


def check(valid, label):
    if not valid:
        raise SystemExit(f"Bootstrap C ABI check failed: {label}")


def configure(lib):
    lib.mesh_verify_bundle.argtypes = [
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.c_int64,
    ]
    lib.mesh_verify_bundle.restype = ctypes.c_void_p
    lib.mesh_free.argtypes = [ctypes.c_void_p]
    lib.mesh_free.restype = None
    lib.mesh_version.argtypes = []
    lib.mesh_version.restype = ctypes.c_void_p
    result = lib.mesh_version()
    try:
        check(
            result and ctypes.string_at(result) == b"ownmesh-remote-go/1",
            "engine version",
        )
    finally:
        lib.mesh_free(result)


def verify(lib, bundle, locator, expected_signer):
    data = json.dumps(bundle, ensure_ascii=False, separators=(",", ":")).encode()
    fingerprint = parse_qs(urlsplit(locator).query)["f"][0].encode()
    start = int(datetime.fromisoformat(bundle["issued_at"]).timestamp() * 1000)
    expiry = int(datetime.fromisoformat(bundle["expires"]).timestamp() * 1000)
    now = start + 1000

    def call(raw, fp, millis=now, *, success=False, size=None, fp_length=64):
        ptr = lib.mesh_verify_bundle(
            raw, len(raw) if size is None else size, fp, fp_length, millis
        )
        check(ptr, "null output")
        try:
            value = json.loads(ctypes.string_at(ptr))
        finally:
            lib.mesh_free(ptr)
        if success:
            check(
                value
                == {
                    "ok": True,
                    "v": 1,
                    "code": "",
                    "result": {"signer_kid": expected_signer},
                },
                "verdict",
            )
        else:
            check(
                value
                == {
                    "ok": False,
                    "v": 1,
                    "code": "bootstrap_invalid",
                    "message": "verification failed",
                },
                "rejection",
            )

    call(data, fingerprint, success=True)
    call(data, fingerprint, expiry - 1, success=True)
    call(data, fingerprint, expiry)
    call(data, fingerprint, start - 300001)
    call(data, fingerprint, 0)
    call(data, fingerprint, 2**63 - 1)
    call(data, b"X" * 64)
    wrong = (b"0" if fingerprint[0] != 48 else b"1") + fingerprint[1:]
    call(data, wrong)
    call(data, None)
    call(data, fingerprint, fp_length=63)
    call(None, fingerprint, size=1)
    call(b"", fingerprint)
    call(data, fingerprint, size=8193)
    call(data, fingerprint, size=2**63)
    call(data + b"\0", fingerprint)
    call(b'{"v":1,' + data[1:], fingerprint)
    signature = bundle["signature"]
    changed = ("A" if signature[0] != "A" else "B") + signature[1:]
    bad = data.replace(signature.encode(), changed.encode())
    check(bad != data, "tamper construction")
    call(bad, fingerprint)
    # Even with a matching digest for a deliberately corrupted test vector,
    # signature checks must reject it. Never use this as an enrollment anchor.
    corrupted = json.loads(bad)
    canonical = json.dumps(
        corrupted, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode()
    tampered_digest = (
        hashlib.sha256(b"OwnMesh bootstrap v1\n" + canonical).hexdigest().encode()
    )
    call(bad, tampered_digest)
    with ThreadPoolExecutor(max_workers=4) as pool:
        tasks = [
            pool.submit(
                call, data, fingerprint if i % 2 else wrong, success=bool(i % 2)
            )
            for i in range(32)
        ]
        for task in tasks:
            task.result()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--go", default="go")
    parser.add_argument("--cc", default=os.environ.get("CC", "gcc"))
    args = parser.parse_args()
    env = dict(
        os.environ, CGO_ENABLED="1", CC=args.cc, GOTOOLCHAIN="local", GOWORK="off"
    )
    output = APP / "build" / "ohos-abi-smoke"
    output.mkdir(parents=True, exist_ok=True)
    binary = output / ("verify-host.dll" if os.name == "nt" else "verify-host.so")
    subprocess.run(
        [
            args.go,
            "build",
            "-mod=readonly",
            "-buildvcs=false",
            "-trimpath",
            "-buildmode=c-shared",
            "-ldflags",
            "-s -w",
            "-o",
            binary,
            "./cabi",
        ],
        cwd=ROOT / "packages/remote-go",
        env=env,
        check=True,
    )
    lib = ctypes.CDLL(str(binary))
    configure(lib)
    vectors = json.loads(
        (ROOT / "contracts/protocol/vectors/bootstrap.json").read_text(encoding="utf8")
    )
    for item in vectors["vectors"]:
        verify(lib, item["bundle"], item["locator"], item["signer_kid"])
    proc = subprocess.run(
        [sys.executable, ROOT / "tools/mobile_profile_fixture.py"],
        stdout=subprocess.PIPE,
        check=True,
    )
    fresh = json.loads(proc.stdout)
    active = [
        key["kid"]
        for key in fresh["bundle"]["authority_keys"]
        if key["status"] == "active"
    ]
    check(len(active) == 1, "active fixture signers")
    verify(lib, fresh["bundle"], fresh["locator"], active[0])
    print(
        "Host bootstrap ABI passed: version, frozen vectors, fresh signed bundle, boundaries, tampering and concurrency."
    )


if __name__ == "__main__":
    main()
