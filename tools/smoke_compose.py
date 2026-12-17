"""Offline Linux smoke for rendered migrate, Headscale, control and Caddy.

Run from a clean, local Docker host. See docs/reviews/linux-integration-report-3.md.
Uses prebuilt images, a disposable state tree and one shared network namespace
without host networking or published ports. OWNMESH_SMOKE_TUN=1 opts into a TUN
in the service namespace. OWNMESH_SMOKE_DATAPLANE=1 uses two TUN clients in
separate namespaces and tests authenticated TCP, UDP and streaming telemetry.
OWNMESH_SMOKE_INVENTORY_SECONDS=15..3600 adds a third isolated TUN client and
runs two-client signed-inventory evidence after egress verification.
OWNMESH_SMOKE_PROFILES=1 opts into the two-client portal join/final profile
drill; it requires OWNMESH_SMOKE_DATAPLANE=1 and
OWNMESH_SMOKE_INVENTORY_SECONDS=35.
OWNMESH_SMOKE_LOCATOR=1 opts into the real-Caddy bootstrap locator drill on
the base Caddy/control stack (no TUN required); OWNMESH_SMOKE_LOCATOR_MASTER=1
(default) or 0 controls the global master-key rotation step. Locator mode is
mutually exclusive with OWNMESH_SMOKE_RESTORE=1 and runs after optional client
checks; when other client/profile/inventory checks may leave issued bundles
open, set OWNMESH_SMOKE_LOCATOR_MASTER=0 to skip global master rotation.
OWNMESH_SMOKE_RESTORE=1 restores a snapshot into another offline project.
OWNMESH_SMOKE_RESTORE=1 OWNMESH_SMOKE_SPLIT_RESTORE=1 opts into the
control/egress split snapshot-restore drill with a real Headscale stop/start.
"""

import json
import os
import secrets
import shlex
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
COMPOSE = shlex.split(os.getenv("COMPOSE_CMD", "docker compose"))
PYTHON = os.getenv("MESHCTL_IMAGE", "ownmesh-ci/meshctl:test")
IMAGES = {
    "MESH_IMAGE_EGRESS": os.getenv("EGRESS_IMAGE", "ownmesh-ci/egress:test"),
    "MESH_IMAGE_CONTROL": os.getenv("CONTROL_IMAGE", "ownmesh-ci/control-plane:test"),
    "MESH_IMAGE_HEADSCALE": "headscale/headscale:0.27.0",
    "MESH_IMAGE_CADDY": os.getenv("CADDY_IMAGE", "ownmesh-ci/caddy:test"),
}
PREP = """
from pathlib import Path
import sys, tomllib, json
from meshctl.bootstrap import bootstrap
from meshctl.caddy import render_caddy
root = Path('/work')
dep = tomllib.loads(Path('/repo/deploy/deployment.example.toml').read_text())
(root/'acme.json').write_text(json.dumps(render_caddy(dep)))
dep['tls']['provider'] = 'internal-ca'
bootstrap(deployment=dep, state_root=root/'state', runtime_root=root/'run',
          backup_key_dir=root/'backup', apply=True, manage_groups=False,
          admin_password=sys.stdin.read(), with_egress=True,
          image_lock_path=Path('/repo/deploy/images.lock.example.toml'))
"""
EXPORT_HOST_CONFIG = """
import os, pathlib, shutil
os.umask(0o022)
src = pathlib.Path('/work/state/config')
dst = pathlib.Path('/work/host-config')
if dst.exists():
    shutil.rmtree(dst)
shutil.copytree(src, dst)
for path in [dst, *dst.rglob('*')]:
    if path.is_dir():
        path.chmod(0o755)
    elif path.is_file():
        path.chmod(0o644)
"""
VERIFY = """
import asyncio, os, stat, urllib.request
from app.adapters.headscale import HeadscaleClient
from app.config import load_config
from app.db.database import Database
from app.services.keys import KeyService
from app.services.secrets import SecretStore
cfg = load_config('/etc/ownmesh/control.toml')
info = os.stat(cfg.server.socket_path)
assert (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) == (10001, 21001, 0o660)
async def check():
    async with HeadscaleClient(cfg) as client:
        device = 'dev_0123456789ab'
        auth = await client.create_preauth_key(device)
        assert auth['key'] and await client.node_for_device(device) is None
        await client.expire_preauth(auth['user'],auth['id'])
asyncio.run(check())
db = Database(cfg.db.path)
with db.read() as conn:
    assert KeyService(SecretStore(cfg)).sign_inventory(conn, {'smoke': True})
db.dispose()
for endpoint in ('healthz', 'readyz'):
    assert urllib.request.urlopen('http://127.0.0.1:8003/'+endpoint, timeout=3).status == 200
print('PASS control liveness, readiness, initial inventory signing and Headscale preauth')
"""


def run(*cmd, **opts):
    opts.setdefault("timeout", 120)
    return subprocess.run(cmd, check=True, **opts)


def check_tailscale_pin(name):
    """Check both mounted tools before handing the client any enrollment material."""
    contract = json.loads((ROOT / "contracts/version.json").read_text(encoding="utf-8"))
    expected = contract["upstream"]["tailscale"]["version"]
    for tool, flag in (("tailscale", "version"), ("tailscaled", "--version")):
        result = run("docker", "exec", name, f"/ts/{tool}", flag, stdout=subprocess.PIPE, timeout=10)
        first_line = result.stdout.partition(b"\n")[0].strip()
        if first_line != expected.encode("ascii"):
            raise RuntimeError(f"{tool} does not match contracts/version.json (expected {expected})")
    print("PASS Tailscale CLI and daemon version", expected)


WITH_DATA = os.getenv("OWNMESH_SMOKE_DATAPLANE") == "1"
WITH_EGRESS = WITH_DATA or os.getenv("OWNMESH_SMOKE_TUN") == "1"


def inventory_mode_from_env(env=None):
    """Validate the opt-in inventory duration without touching Docker."""
    from smoke_inventory import parse_inventory_seconds

    values = os.environ if env is None else env
    seconds = parse_inventory_seconds(values.get("OWNMESH_SMOKE_INVENTORY_SECONDS"))
    if not seconds:
        return 0
    if values.get("OWNMESH_SMOKE_RESTORE") == "1":
        raise RuntimeError("inventory smoke cannot run with OWNMESH_SMOKE_RESTORE=1")
    if values.get("OWNMESH_SMOKE_DATAPLANE") != "1":
        raise RuntimeError("inventory smoke requires OWNMESH_SMOKE_DATAPLANE=1")
    if not values.get("TAILSCALE_BIN_DIR"):
        raise RuntimeError("inventory smoke requires TAILSCALE_BIN_DIR")
    return seconds


def profiles_mode_from_env(env=None):
    """Validate the opt-in portal profile drill without touching Docker."""
    from smoke_inventory import parse_inventory_seconds

    values = os.environ if env is None else env
    raw = values.get("OWNMESH_SMOKE_PROFILES", "")
    if raw in ("", "0"):
        return False
    if raw != "1":
        raise RuntimeError("OWNMESH_SMOKE_PROFILES must be 0 or 1")
    if values.get("OWNMESH_SMOKE_DATAPLANE") != "1":
        raise RuntimeError("profile smoke requires OWNMESH_SMOKE_DATAPLANE=1")
    try:
        seconds = parse_inventory_seconds(values.get("OWNMESH_SMOKE_INVENTORY_SECONDS"))
    except ValueError as exc:
        raise RuntimeError(str(exc)) from None
    if seconds != 35:
        raise RuntimeError("profile smoke requires OWNMESH_SMOKE_INVENTORY_SECONDS=35")
    if values.get("OWNMESH_SMOKE_RESTORE") == "1":
        raise RuntimeError("profile smoke cannot run with OWNMESH_SMOKE_RESTORE=1")
    return True


def locator_mode_from_env(env=None):
    """Validate the opt-in locator drill without touching Docker."""
    from smoke_locator import locator_mode_from_env as parse_locator_mode

    return parse_locator_mode(env)


def locator_master_from_env(env=None):
    """Return the locator global master-rotation switch (default on)."""
    from smoke_locator import locator_master_from_env as parse_locator_master

    return parse_locator_master(env)


def split_restore_mode_from_env(env=None):
    """Validate the opt-in split restore flag without touching Docker."""
    values = os.environ if env is None else env
    raw = values.get("OWNMESH_SMOKE_SPLIT_RESTORE", "")
    if raw in ("", "0"):
        return False
    if raw != "1":
        raise RuntimeError("OWNMESH_SMOKE_SPLIT_RESTORE must be 0 or 1")
    if values.get("OWNMESH_SMOKE_RESTORE") != "1":
        raise RuntimeError("OWNMESH_SMOKE_SPLIT_RESTORE=1 requires OWNMESH_SMOKE_RESTORE=1")
    return True


def configure_split_restore_network(doc, *, with_tailscale, python_image):
    """Isolate the opt-in split smoke and let Headscale stop without its netns owner.

    Only the disposable Compose document is modified. The anchor is an
    unprivileged sleeper; no host network, Docker socket or published port is
    added and every service keeps a fixed non-host network mode.
    """
    services = doc.setdefault("services", {})
    anchor = {
        "image": python_image,
        "read_only": True,
        "cap_drop": ["ALL"],
        "security_opt": ["no-new-privileges:true"],
        "entrypoint": ["python", "-c"],
        "command": ["import time; time.sleep(7200)"],
        "restart": "no",
    }
    if with_tailscale:
        doc["networks"] = {"default": {"internal": True}}
    else:
        anchor["network_mode"] = "none"
    services["net-anchor"] = anchor
    for name, service in services.items():
        if name == "net-anchor":
            continue
        service["network_mode"] = "none" if name == "migrate" else "service:net-anchor"
        volumes = [str(volume) for volume in service.get("volumes", [])]
        if any("docker.sock" in volume for volume in volumes):
            raise RuntimeError("split smoke must not mount a Docker socket")
        if service.get("privileged"):
            raise RuntimeError("split smoke must not run privileged services")
    if doc.get("services", {}).get("headscale", {}).get("network_mode") != "service:net-anchor":
        raise RuntimeError("split smoke topology did not attach Headscale to the anchor")


def rewrite_egress_runtime_volumes(services, work):
    """Point optional egress services at the disposable work runtime directory."""
    mounts = ("/run/ownmesh/egress:", "/run/ownmesh/firewall:")
    for name in ("egress-ctl", "egress-proxy"):
        service = services.get(name)
        if service is None:
            continue
        service["volumes"] = [
            volume.replace("/run/ownmesh/", f"{work}/run/", 1) if volume.startswith(mounts) else volume
            for volume in service.get("volumes", [])
        ]


def check_egress(dc, helper, node, plane, admin):
    token = dc("exec", "-T", "control-plane", "python", "-c", """
from pathlib import Path
import httpx
resp = httpx.post('http://127.0.0.1:8003/ops/v1/egress/join-tokens', json={}, trust_env=False,
                  headers={'Authorization':'Bearer '+Path('/run/secrets/ops.token').read_text().strip()})
resp.raise_for_status()
print(resp.json()['token'])
""", stdout=subprocess.PIPE).stdout.strip()
    run(*helper, "-i", "-v", f"{ROOT}:/repo:ro", "-e", "PYTHONPATH=/repo/tools/meshctl", PYTHON, "-c", """
from pathlib import Path
import json, sys, tomllib
from meshctl.render import render_all
node = json.load(sys.stdin)
dep = tomllib.loads(Path('/repo/deploy/deployment.example.toml').read_text())
dep['tls']['provider'] = 'internal-ca'
cfg = render_all(dep, egress_node_id=node['id'], adopted_overlay_ipv4=next(ip for ip in node['addresses'] if '.' in ip),
                 adopted_overlay_ipv6=next((ip for ip in node['addresses'] if ':' in ip), None),
                 egress_gid=21002, http_gid=21001)
assert not cfg.issues
for name, text in cfg.files.items():
    if name.startswith('egress/'):
        (Path('/work/state/config') / name).write_text(text)
guard = Path('/work/run/firewall')
guard.mkdir(mode=0o755, exist_ok=True)
guard.chmod(0o755)
Path('/work/state/secrets/egress/join.token').write_text(node['token'])
""", input=json.dumps(dict(node, token=token.decode())).encode())
    if plane:
        plane.install(PYTHON)
    dc("up", "-d", "--no-deps", "--pull", "never", "--wait", "--wait-timeout", "25", "egress-ctl")
    run(*helper, PYTHON, "-c", """
import json, time
from pathlib import Path
for _ in range(15):
    reg = json.loads(Path('/work/state/volumes/egress-state/state.json').read_text())['registration']
    if reg['active'] and reg.get('hy2_pin_staged'):
        break
    time.sleep(1)
else:
    raise RuntimeError('egress registration did not complete')
""")
    dc("exec", "-T", "control-plane", "python", "-c", """
import hashlib, httpx, json, sqlite3, ssl
from pathlib import Path
from urllib.parse import urlsplit
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from app.domain.crypto import b64url_encode
db = sqlite3.connect('file:/var/lib/ownmesh/control.db?mode=ro', uri=True)
url, pin, hy2, pins = db.execute("SELECT metrics_url, metrics_spki_sha256, spki_sha256, pin_set_json "
                                "FROM egress_registration WHERE phase IN ('active','degraded')").fetchone()
assert pin and hy2 and pin != hy2 and json.loads(pins) == [hy2]
origin = urlsplit(url)
# Fetch public certificate without credentials. Check SPKI before trusting the
# leaf, then use a fresh verified connection with hostname checking enabled.
pem = ssl.get_server_certificate((origin.hostname, origin.port), timeout=3)
key = x509.load_pem_x509_certificate(pem.encode()).public_key()
spki = key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
assert b64url_encode(hashlib.sha256(spki).digest()) == pin
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
ctx.load_verify_locations(cadata=pem)
with httpx.Client(verify=ctx, trust_env=False, timeout=3) as client:
    endpoint = url.replace('/traffic', '/metrics')
    assert client.get(endpoint).status_code == 401
    token = Path('/run/secrets/egress.metrics_token').read_text().strip()
    assert client.get(endpoint, headers={'Authorization':'Bearer '+token}).status_code == 200
""")
    print("PASS real egress registration, HY2 pin staging, verified metrics TLS and 401/200")
    if WITH_DATA:
        plane.verify(dc, helper, PYTHON, next(ip for ip in node["addresses"] if "." in ip), admin)
    dc("stop", "egress-ctl")


def check_clients(dc, work, project, directory, helper, admin, restore=None, inventory_seconds=0, *, namespace_service="headscale", profiles=False):
    """Use real joins and the control-plane enrollment and reconciliation services."""
    if profiles:
        if restore is not None:
            raise RuntimeError("profile smoke cannot run with OWNMESH_SMOKE_RESTORE=1")
        if not WITH_DATA:
            raise RuntimeError("profile smoke requires OWNMESH_SMOKE_DATAPLANE=1")
        if inventory_seconds != 35:
            raise RuntimeError("profile smoke requires OWNMESH_SMOKE_INVENTORY_SECONDS=35")
    if inventory_seconds and restore is not None:
        raise RuntimeError("inventory smoke cannot run with OWNMESH_SMOKE_RESTORE=1")
    if inventory_seconds and not WITH_DATA:
        raise RuntimeError("inventory smoke requires OWNMESH_SMOKE_DATAPLANE=1")
    namespace = dc("ps", "-q", namespace_service, stdout=subprocess.PIPE).stdout.decode().strip()
    (work / "hosts").write_text("127.0.0.1 localhost hs.example.test\n")
    (work / "ca.crt").write_bytes(dc("exec", "-T", "caddy", "cat",
        "/data/caddy/pki/authorities/local/root.crt", stdout=subprocess.PIPE).stdout)
    # These mounts are public trust roots and synthetic names, readable even
    # when the smoke runner starts with umask 077 and clients drop DAC_OVERRIDE.
    for name in ("hosts", "ca.crt"):
        (work / name).chmod(0o644)
    setup = VERIFY.split("async def check():")[0]

    def api(body):
        source = setup + "async def op():\n    async with HeadscaleClient(cfg) as client:\n"
        source += "".join(f"        {line}\n" for line in body.splitlines()) + "asyncio.run(op())"
        return dc("exec", "-T", "control-plane", "python", "-c", source, stdout=subprocess.PIPE).stdout

    clients = []
    nodes = []
    plane = None
    profiles_runtime = None
    profile_pending = {}
    control_ipv4 = None
    if WITH_EGRESS:
        from smoke_egress import DataPlane
        plane = DataPlane(run, namespace, project, work, IMAGES["MESH_IMAGE_EGRESS"], clients)
        if profiles:
            from smoke_profiles import initial_client_hosts

            (work / "client.hosts").write_text(initial_client_hosts(plane.underlay))
        else:
            (work / "client.hosts").write_text(f"127.0.0.1 localhost\n{plane.underlay} hs.example.test\n")
        (work / "client.hosts").chmod(0o644)
    if profiles:
        from smoke_profiles import ProfilesRuntime

        profiles_runtime = ProfilesRuntime(work=work)
    try:
        total_clients = 3 if inventory_seconds else 2
        client_records = {}
        if profiles:
            from smoke_profiles import (
                create_profile_device,
                query_profile_node,
                recheck_profile_device,
                require_same_single_node,
                update_admin_hosts,
                validate_overlay_pair,
                verify_bad_prefix_rejected,
            )

            def finalize_profile_client(index):
                record = profile_pending.pop(index)
                assert control_ipv4 is not None
                current = query_profile_node(api, record["device"])
                require_same_single_node(record["node"], current)
                profiles_runtime.finalize_until(
                    record["session"],
                    ipv4=record["ipv4"],
                    ipv6=record["ipv6"],
                    control_address=control_ipv4,
                    egress_available=False,
                    deadline=record["started"] + 60.0,
                )
                record["session"].stable()
                record["session"].admin(admin)
                after_pending = query_profile_node(api, record["device"])
                require_same_single_node(record["node"], after_pending)
                print("PASS profile final IPv4/IPv6 atomic switch, admin overlay-only and stable pending ETag", index)

        for i in range(total_clients):
            name = f"{project}-client-{i}"
            infra = WITH_EGRESS and i == 1
            tun = infra or WITH_DATA or i == 2
            separate = WITH_DATA and i in (0, 2)
            network = plane.network if separate else f"container:{namespace}"
            hosts = "client.hosts" if separate else "hosts"
            is_profile = profiles and i in (0, 2)
            if is_profile:
                created = create_profile_device(api, i)
                device = created["device"]
                locator = created["locator"]
                auth = None
            else:
                auth = json.loads(api(f"""from app.runtime import Runtime
from app.services import devices
from app.services.store import now_s
import json
rt = Runtime.open(cfg)
with rt.db.write() as conn:
    created = devices.create_device(rt, conn, dict(name='smoke-{i}',kind='{"infrastructure" if infra else "client"}'), now_s(), 'smoke')
    device = devices.get_device_row(conn, created['id'])
async with devices.prepare_action(rt, device, 'enroll', now_s()) as prep:
    with rt.db.write() as conn:
        devices.action_enroll(rt, conn, device, {{}}, now_s(), 'smoke', **prep)
    print(json.dumps(dict(prep['preauth'], device=created['id'])))
rt.close()"""))
                device = auth['device']
                locator = None
            profile_mounts = profiles_runtime.mount_args() if is_profile else []
            run("docker", "run", "-d", "--pull=never", "--name", name, "--network", network,
                "--cap-drop=ALL", "--read-only", "--tmpfs", "/tmp", "--security-opt=no-new-privileges",
                "-v", f"{directory}:/ts:ro", "-v", f"{work}/ca.crt:/ca.crt:ro", "-e", "SSL_CERT_FILE=/ca.crt",
                "-v", f"{work}/{hosts}:/etc/hosts:ro", "-e", "TS_NO_LOGS_NO_SUPPORT=true",
                *(["--cap-add=NET_ADMIN", "--device=/dev/net/tun"] if tun else []),
                *profile_mounts,
                "--entrypoint=/ts/tailscaled", PYTHON, "--tun=tailscale0" if tun else "--tun=userspace-networking",
                "--state=mem:",
                "--statedir=/tmp", "--socket=/tmp/ts.sock", "--port=0", stdout=subprocess.DEVNULL)
            clients.append(name)
            check_tailscale_pin(name)
            run("docker", "exec", name, "python", "-c", """
import ssl,urllib.request
ctx = ssl.create_default_context(cafile='/ca.crt')
assert urllib.request.urlopen('https://hs.example.test/key?v=100', context=ctx, timeout=5).status == 200
            """)
            profile_session = None
            if is_profile:
                profile_session = profiles_runtime.start(
                    client_name=name,
                    device_id=device,
                    locator=locator,
                    role=f"profile-{i}",
                )
                started_at = profiles_runtime.clock()
                profile_session.join()
                print("PASS profile portal well-known, signature, one-time consume and replay rejection", i)
                join_auth_key = created["key"]
            else:
                join_auth_key = auth["key"]
            run("docker", "exec", "-i", name, "sh", "-ec", "umask 077; cat >/tmp/auth",
                input=join_auth_key.encode())
            run("docker", "exec", name, "/ts/tailscale", "--socket=/tmp/ts.sock", "up",
                "--auth-key=file:/tmp/auth", "--login-server=https://hs.example.test",
                *(["--netfilter-mode=off"] if tun else []), "--accept-dns=false", "--timeout=25s", f"--hostname=om-smoke-{i}")
            node = json.loads(api(f"print(__import__('json').dumps(await client.node_for_device('{device}')))"))
            if is_profile:
                assert node and node["user"] == created["user"] and node["preauth_id"] == created["preauth_id"]
                adopted = recheck_profile_device(api, device)
                ipv4, ipv6 = validate_overlay_pair(
                    adopted.get("ipv4"),
                    adopted.get("ipv6"),
                    node_addresses=node["addresses"],
                    adopted=adopted,
                )
                nodes.append(node)
                record = {
                    "name": name,
                    "device": device,
                    "session": profile_session,
                    "node": node,
                    "ipv4": ipv4,
                    "ipv6": ipv6,
                    "started": started_at,
                }
                client_records[i] = record
                profile_pending[i] = record
                print("PASS", "TUN" if tun else "userspace", "profile join, identity binding and IPv4/IPv6 adoption", i)
            else:
                assert node and node["user"] == auth["user"] and node["preauth_id"] == auth["id"]
                api(f"""from app.runtime import Runtime
from app.services import devices
from app.services.store import now_s
rt = Runtime.open(cfg)
with rt.db.read() as conn:
    dev = devices.get_device_row(conn, '{device}')
async with devices.prepare_action(rt, dev, 'recheck', now_s()) as prep:
    with rt.db.write() as conn:
        out = devices.action_recheck(rt, conn, dev, {{}}, now_s(), 'smoke', **prep)
        assert out['device']['status'] == 'active'
rt.close()""")
                nodes.append(node)
                client_records[i] = {"name": name, "device": device}
                print("PASS", "TUN" if tun else "userspace", "join, identity binding and address adoption", i)
            if profiles:
                if i == 1:
                    control_ipv4 = next(ip for ip in node["addresses"] if "." in ip)
                    update_admin_hosts(work / "client.hosts", control_ipv4)
                    finalize_profile_client(0)
                    verify_bad_prefix_rejected(api, client_records[0]["device"])
                    print("PASS profile control-plane rejects wrong overlay prefixes")
                elif i == 2:
                    finalize_profile_client(2)
        if profiles:
            assert not profile_pending and control_ipv4 is not None
        assert nodes[0]["id"] != nodes[1]["id"] and set(nodes[0]["addresses"]).isdisjoint(nodes[1]["addresses"])
        if inventory_seconds:
            assert len(nodes) == 3 and len(client_records) == 3
            for left in range(len(nodes)):
                for right in range(left + 1, len(nodes)):
                    assert set(nodes[left]["addresses"]).isdisjoint(nodes[right]["addresses"])
            assert len({record["device"] for record in client_records.values()}) == 3
        if restore is not None:
            assert inventory_seconds == 0 and len(nodes) == 2
        if WITH_EGRESS:
            check_egress(dc, helper, nodes[1], plane, admin)
        if profiles:
            for index in (0, 2):
                record = client_records[index]
                profiles_runtime.finalize_until(
                    record["session"],
                    ipv4=record["ipv4"],
                    ipv6=record["ipv6"],
                    control_address=control_ipv4,
                    egress_available=True,
                    deadline=profiles_runtime.clock() + 60.0,
                    timeout_message="profile egress refresh deadline exceeded",
                )
                record["session"].stable()
                after = query_profile_node(api, record["device"])
                require_same_single_node(record["node"], after)
                record["session"].finish()
                print("PASS profile egress_available false->true, stable ETag and single node", index)
        if inventory_seconds:
            from smoke_inventory import run_inventory

            client_a = client_records[0]
            client_b = client_records[2]
            assert client_a["device"] != client_b["device"]
            run_inventory(
                project=project,
                work=work,
                admin_password=admin,
                control_image=IMAGES["MESH_IMAGE_CONTROL"],
                clients=[
                    {"role": "a", "name": client_a["name"], "device": client_a["device"]},
                    {"role": "b", "name": client_b["name"], "device": client_b["device"]},
                ],
                target_device=client_b["device"],
                seconds=inventory_seconds,
            )
        if restore:
            restore()
        for node in nodes:
            api(f"await client.delete_node('{node['id']}')\nassert await client.get_node('{node['id']}') is None")
        print("PASS distinct addresses, deletion and absence checks")
    finally:
        if profiles_runtime is not None:
            profiles_runtime.close()
        for name in clients:
            run("docker", "rm", "-f", name, stdout=subprocess.DEVNULL)


def smoke(work):
    split_restore = split_restore_mode_from_env(os.environ)
    profiles = profiles_mode_from_env(os.environ)
    inventory_seconds = inventory_mode_from_env(os.environ)
    locator = locator_mode_from_env(os.environ)
    locator_master = locator_master_from_env(os.environ) if locator else False
    import yaml

    state = work / "state"
    config = state / "config"
    project = "om-smoke-" + secrets.token_hex(6)
    helper = ["docker", "run", "--rm", "--pull=never", "--network=none", "--read-only",
              "--user=0:0", "--tmpfs=/tmp", "-v", f"{work}:/work", "--entrypoint=python"]
    compose = [*COMPOSE, "--env-file", str(config / ".env"), "-p", project, "-f", str(work / "smoke.yml")]
    portal_host = "mesh.example.test"
    https_port = 443
    env = dict(os.environ, **IMAGES, MESH_STATE_ROOT=str(state), MESH_HTTP_GID="21001",
               MESH_EGRESS_GID="21002", MESH_PORTAL_HOST=portal_host, MESH_HTTPS_PORT=str(https_port))
    def dc(*args, **opts):
        return run(*compose, *args, env=env, **opts)
    try:
        admin = secrets.token_urlsafe(32)
        run(*helper, "-i", "-v", f"{ROOT}:/repo:ro", "-e", "PYTHONPATH=/repo/tools/meshctl", PYTHON, "-c", PREP,
            input=admin.encode())
        # bootstrap hardens the rendered config tree to root:control-service;
        # copy it to a disposable host-readable shadow for the non-root Compose
        # CLI and YAML reads without weakening the prepared state permissions.
        run(*helper, PYTHON, "-c", EXPORT_HOST_CONFIG)
        host_config = work / "host-config"
        if not (host_config / "compose").is_dir():
            host_config = config
        compose[:] = [*COMPOSE, "--env-file", str(host_config / ".env"), "-p", project, "-f", str(work / "smoke.yml")]
        run("docker", "run", "--rm", "--pull=never", "--network=none", "--read-only", "--tmpfs=/tmp",
            "-v", f"{work}/acme.json:/etc/caddy/acme.json:ro", IMAGES["MESH_IMAGE_CADDY"],
            "validate", "--config", "/etc/caddy/acme.json")
        for path in sorted((host_config / "compose").glob("*.yml")):
            run(*COMPOSE, "--env-file", str(host_config / ".env"), "-f", str(path), "--profile", "egress",
                "config", "-q", env=env)
        doc = yaml.safe_load((host_config / "compose/compose.single-host.yml").read_text())
        services = doc["services"]
        for name in ("overlay-client", "egress-proxy", "egress-ctl"):
            if (name == "egress-ctl" and WITH_EGRESS) or (name == "egress-proxy" and WITH_DATA):
                services[name].pop("depends_on", None)
                services[name].pop("profiles", None)
            else:
                del services[name]
        for name, svc in services.items():
            svc["network_mode"] = "none" if name in ("headscale", "migrate") else "service:headscale"
            svc["restart"] = "no"
            svc["volumes"] = [v.replace("/run/ownmesh/control:", f"{work}/run/control:", 1)
                              if v.startswith("/run/ownmesh/control:") else v for v in svc["volumes"]]
        if os.getenv("TAILSCALE_BIN_DIR"):
            # Tailscale pauses on a loopback-only host. Provide an isolated interface.
            services["headscale"].pop("network_mode")
            doc["networks"] = {"default": {"internal": True}}
        if WITH_EGRESS:
            if not os.getenv("TAILSCALE_BIN_DIR"):
                raise RuntimeError("TUN mode needs TAILSCALE_BIN_DIR")
            rewrite_egress_runtime_volumes(services, work)
        if split_restore:
            configure_split_restore_network(
                doc,
                with_tailscale=bool(os.getenv("TAILSCALE_BIN_DIR")),
                python_image=PYTHON,
            )
        (work / "smoke.yml").write_text(yaml.safe_dump(doc))
        try:
            if split_restore:
                dc("up", "-d", "--pull", "never", "--wait", "--wait-timeout", "15", "net-anchor")
            dc("up", "-d", "--pull", "never", "--wait", "--wait-timeout", "35", "headscale")
            # Pipe the lab key directly into the existing placeholder inode.
            key = dc("exec", "-T", "headscale", "/ko-app/headscale", "apikeys", "create",
                     "--expiration", "2h" if WITH_DATA else "1h", stdout=subprocess.PIPE).stdout.strip()
            if not key or b"\n" in key:
                raise ValueError("unexpected Headscale credential response")
            run(*helper, "-i", PYTHON, "-c",
                "import sys;open('/work/state/secrets/headscale.api_key','wb').write(sys.stdin.buffer.read())",
                input=key)
            dc("up", "-d", "--pull", "never", "--wait", "--wait-timeout", "55", "caddy", "control-plane", "migrate", "headscale")
            dc("exec", "-T", "control-plane", "python", "-c", VERIFY)
            for host, path, want in [
                ("mesh", "/api/v1/well-known/mesh", "200"),
                ("mesh", "/api/v1/users", "404"),
                ("hs", "/key?v=100", "200"),
                ("hs", "/api/v1/node", "404"),
                ("admin", "/api/v1/devices", "404"),
                ("internal", "/internal/v1/host-policy", "404"),
            ]:
                domain = host + ".example.test"
                code = dc("exec", "-T", "caddy", "curl", "-sS", "--max-time", "4", "-o", "/dev/null",
                          "--cacert", "/data/caddy/pki/authorities/local/root.crt", "-w", "%{http_code}",
                          "--resolve", f"{domain}:443:127.0.0.1", f"https://{domain}{path}",
                          stdout=subprocess.PIPE).stdout.decode()
                if code != want:
                    raise ValueError(f"{domain}{path} expected {want}, got {code}")
                print("PASS", domain, path, code)
            recovery = None
            if os.getenv("OWNMESH_SMOKE_RESTORE") == "1":
                from functools import partial

                from smoke_restore import drill, split_drill
                if not os.getenv("TAILSCALE_BIN_DIR"):
                    raise RuntimeError("recovery smoke requires two disposable Tailscale clients")
                if split_restore:
                    recovery = partial(split_drill, dc, run, COMPOSE, env, doc, helper, PYTHON, work, project, admin)
                else:
                    recovery = partial(drill, dc, run, COMPOSE, env, doc, helper, PYTHON, work, project)
            if directory := os.getenv("TAILSCALE_BIN_DIR"):
                check_clients(
                    dc,
                    work,
                    project,
                    Path(directory).resolve(strict=True),
                    helper,
                    admin,
                    recovery,
                    inventory_seconds=inventory_seconds,
                    namespace_service="net-anchor" if split_restore else "headscale",
                    profiles=profiles,
                )
            if locator:
                from smoke_locator import LocatorSmokeError, run_locator_smoke

                try:
                    run_locator_smoke(
                        dc,
                        run=run,
                        control_image=IMAGES["MESH_IMAGE_CONTROL"],
                        work=work,
                        portal_host=portal_host,
                        https_port=https_port,
                        master_rotation=locator_master,
                    )
                except LocatorSmokeError as error:
                    raise LocatorSmokeError(str(error)) from None
                except Exception:  # noqa: BLE001 - never expose an unfixed locator failure
                    raise LocatorSmokeError("locator smoke failed") from None
            services["control-plane"]["environment"] = {"OWNMESH_RESTORE_QUARANTINE": "1"}
            (work / "smoke.yml").write_text(yaml.safe_dump(doc))
            dc("up", "-d", "--no-deps", "--pull", "never", "--wait", "--wait-timeout", "30", "control-plane")
            dc("exec", "-T", "control-plane", "python", "-c", """
import httpx
from pathlib import Path
for port, endpoint, name in [(8003, '/ops/v1/egress/join-tokens', 'ops.token'),
                             (8002, '/internal/v1/egress/register', 'egress.service_token')]:
    token = (Path('/run/secrets') / name).read_text().strip()
    r = httpx.post(f'http://127.0.0.1:{port}{endpoint}', json={}, trust_env=False,
                   headers={'Authorization':'Bearer '+token})
    assert r.status_code == 503 and 'restore_quarantined' in r.text
""")
            print("PASS restore quarantine rejects token issuance and registration")
        except Exception:
            dc("ps", "-a")
            raise
        finally:
            dc("down", "-v", "--timeout", "4")
    finally:
        run(*helper, PYTHON, "-c", "import shutil,pathlib; "
            "[shutil.rmtree(p) for p in pathlib.Path('/work').iterdir() if p.is_dir()]")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("verification needs assertions enabled")
    with tempfile.TemporaryDirectory(prefix="om-smoke-") as directory:
        smoke(Path(directory))
