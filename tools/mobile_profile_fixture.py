"""Test-only profiles from the production renderer and a disposable control plane.

Pipe stdout directly to an offline contract runner. Never use deployment state or
print the payload in a test failure. No network, private keys or signed releases.
"""

import io
import json
import secrets
import sys
from contextlib import redirect_stdout
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory

CONTROL = Path(__file__).resolve().parents[1] / "services" / "control-plane"
sys.path[:0] = [str(CONTROL), str(CONTROL / "tests")]


def _profiles(h):
    from app.domain.crypto import derive_egress_credential, random_token
    from app.services import bundles, devices, mobile_profile

    h.seed_device("control", kind="infrastructure", ipv4="100.64.0.2")
    seeded = h.seed_device("phone", status="pending", platform="harmonyos")
    with h.db.write() as conn:
        device = devices.get_device_row(conn, seeded["id"])
        issued = bundles.issue_bundle(
            h.runtime,
            conn,
            device,
            purpose="enroll",
            token=random_token(),
            membership_key=secrets.token_hex(24),
            now=h.now,
        )
        bundle = issued["bundle"]
    credential = derive_egress_credential(h.runtime.master_key(), device["id"], 1)
    egress = {"phase": "pending", "pin_set": []}

    def render(**kwargs):
        return mobile_profile.render(
            h.settings,
            device,
            link=bundles.link_address(device["id"]),
            rules=bundle["dns_rules"],
            egress=egress,
            **kwargs,
        )

    profiles = {
        "join": render(membership_key=bundle["membership_key"]),
        "poll": render(),
    }
    device.update(
        status="active",
        ipv4="100.64.0.11",
        ipv6="fd7a:115c:a1e0::11" if len(h.settings.mesh.cidrs) > 1 else None,
        headscale_node_id="11",
    )
    profiles["overlay"] = render()
    pin = random_token()
    egress.update(
        phase="active",
        addresses=["100.64.0.5"],
        transport="both",
        pin_set=[pin, random_token()],
        spki_sha256=pin,
    )
    profiles["hy2"] = render(credential=credential)
    device["egress_pref"] = "mesh-socks"
    profiles["socks"] = render(credential=credential)
    profiles["invalid_pin"] = deepcopy(profiles["hy2"])
    hy2 = next(
        o for o in profiles["invalid_pin"]["outbounds"] if o["type"] == "hysteria2"
    )
    hy2["tls"]["certificate_public_key_sha256"] = [
        pin
    ]  # unpadded base64url is invalid on this wire
    profiles["invalid_dns"] = deepcopy(profiles["overlay"])
    hosts = next(
        s for s in profiles["invalid_dns"]["dns"]["servers"] if s["type"] == "hosts"
    )
    hosts["predefined"][bundle["dns_rules"][0]["name"]] = ["100.64.0.9"]
    return {"bundle": bundle, "locator": issued["locator"], "profiles": profiles}


def _fixture(*, ipv4_only: bool):
    from app.domain.crypto import random_token
    from support import make_harness

    overrides = {
        "subscription": {"resolver_ip": "9.9.9.9"},
        "egress": {
            "enabled": True,
            "hy2_host": "egress.example.test",
            "hy2_port": 4443,
            "socks_port": 21088,
        },
    }
    if ipv4_only:
        overrides["mesh"] = {"cidrs": ["100.64.0.0/16"]}
    with TemporaryDirectory() as tmp:
        h = make_harness(Path(tmp), overrides=overrides, admin_password=random_token())
        try:
            return _profiles(h)
        finally:
            h.runtime.close()


def fixture():
    data = _fixture(ipv4_only=False)
    data["ipv4"] = _fixture(ipv4_only=True)
    return data


def main():
    if sys.stdout.isatty():
        raise SystemExit("Pipe this test-only stream directly to a profile checker.")
    try:
        with redirect_stdout(io.StringIO()):
            data = fixture()
    except Exception as exc:  # noqa: BLE001 - suppress all payload-bearing diagnostics at the CLI boundary
        raise SystemExit(
            f"Test profile generation failed ({type(exc).__name__})"
        ) from None
    json.dump(data, sys.stdout, separators=(",", ":"))


if __name__ == "__main__":
    main()
