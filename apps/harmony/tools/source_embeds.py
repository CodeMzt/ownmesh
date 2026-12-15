# SPDX-License-Identifier: GPL-3.0-or-later
"""Bind Tailscale's two Go embed assets to their original npm sources and notices."""

import base64
import hashlib
import io
import json
import tarfile
import zlib

from ohos_build import APP, require
from source_archive import digest, read_file

PIN = json.loads((APP / "tools/embedded-lock.json").read_bytes())
MODULE = "github.com/sagernet/tailscale"
GENERATOR = "util/eventbus/fetch-htmx.go"
BASE = f"kernel/vendor/{MODULE}/util/eventbus"


def inspect_gzip(data, payload, generator, npm):
    # This exact generator flushes gzip, then closes the underlying file,
    # omitting the final trailer. Never normalize or recompress the actual input.
    z = zlib.decompressobj(wbits=31)
    raw = z.decompress(data, len(payload) + 1)
    sri = base64.b64encode(hashlib.sha384(raw).digest()).decode()
    require(
        not z.eof
        and not z.unused_data
        and not z.unconsumed_tail
        and data.endswith(b"\0\0\xff\xff")
        and raw == payload
        and f'fetchHashed("https://unpkg.com/{npm}", "{sri}")' in generator,
        "embedded payload does not match Tailscale and npm",
    )
    return sri


def collect_embeds(bundle, inputs, targets):
    for target in targets.values():
        require(
            [row[1] for row in target["dependencies"] if row[0] == MODULE]
            == [PIN["tailscale"]],
            "unexpected Tailscale revision",
        )
    generator = bundle.files[BASE + "/fetch-htmx.go"].decode()
    result = {}
    for name, item in PIN["packages"].items():
        version = item["version"]
        path = inputs / f"{name}-{version}.tgz"
        require(path.is_file(), "missing pinned npm source input")
        data = read_file(path, APP / "build")
        integrity = "sha512-" + base64.b64encode(hashlib.sha512(data).digest()).decode()
        require(integrity == item["integrity"], "npm input integrity")
        # The exact tarball SHA-512 is pinned above. Read only three named files
        # directly from the tar stream, with no extraction or lifecycle scripts.
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as package:

            def read(member):
                entry = package.getmember("package/" + member)
                require(entry.isfile() and entry.size < 250000, "invalid npm input")
                return package.extractfile(entry).read()

            license_text = read("LICENSE")
            source = read(item["source"])
            payload = read(item["distribution"])
        require(
            digest(source) == item["source_sha256"]
            and digest(license_text) == item["license_sha256"],
            "unexpected npm source or license",
        )
        asset = bundle.files[BASE + "/assets/" + item["asset"]]
        sri = inspect_gzip(asset, payload, generator, name + "@" + version)
        bundle.add(f"embedded/{name}/LICENSE", license_text)
        bundle.add(f"embedded/{name}/" + item["source"], source)
        result[name] = {
            "version": version,
            "payload_sha384": sri,
            "asset_sha256": digest(asset),
            "source_sha256": digest(source),
        }
    return result
