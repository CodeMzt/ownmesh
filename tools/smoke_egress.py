"""Disposable dual-TUN extensions to the single-host Compose smoke."""

import json
import os
import re
import subprocess
import time
from pathlib import Path

DOCTOR_CONFIG_EXPORT = """
from pathlib import Path
import os, shutil
os.umask(0o022)
src = Path('/work/state/config/egress')
dst = Path('/work/doctor-config')
if dst.exists():
    shutil.rmtree(dst)
(dst / 'egress').mkdir(parents=True)
for name in ('egress-ctl.toml', 'egress-proxy.toml'):
    content = (src / name).read_bytes()
    target = dst / 'egress' / name
    target.write_bytes(content)
    target.chmod(0o644)
dst.chmod(0o755)
(dst / 'egress').chmod(0o755)
"""


def container_network(run, container):
    data = json.loads(run("docker", "inspect", "-f", "{{json .NetworkSettings.Networks}}", container,
                          stdout=subprocess.PIPE).stdout)
    if len(data) != 1:
        raise RuntimeError("one isolated bridge required")
    network, net = next(iter(data.items()))
    if run("docker", "network", "inspect", "-f", "{{.Internal}}", network,
           stdout=subprocess.PIPE).stdout.strip() != b"true":
        raise RuntimeError("probe refused a non-internal bridge")
    return network, net["IPAddress"]


class DataPlane:
    """Manage fixtures only inside the new project and its internal bridge."""

    def __init__(self, run, namespace, project, work, egress_image, clients):
        self.run = run
        self.soak = int(os.getenv("OWNMESH_SMOKE_SOAK_SECONDS", "0"))
        if not 0 <= self.soak <= 3600:
            raise ValueError("short soak expects 0 to 3600 seconds")
        self.ns = namespace
        self.work = work
        self.egress_image = egress_image
        self.probe_image = os.getenv("PROBE_IMAGE", "ownmesh-local/probe:dev")
        self.network, self.underlay = container_network(run, namespace)
        self.sink = project + "-fixture"
        self.checker = project + "-verifier"
        self.config = f"{work}/state/config/egress:/etc/ownmesh/egress:ro"
        self.guard = f"{work}/run/firewall:/run/ownmesh/firewall"
        self.clients = clients
        # Script is public source. Do not make a restrictive checkout readable.
        probe = work / "probe.py"
        probe.write_bytes(Path(__file__).with_name("smoke_probe.py").read_bytes())
        probe.chmod(0o644)
        self.mount = f"{probe}:/probe.py:ro"
        self.base = ["docker", "run", "--pull=never", "--cap-drop=ALL", "--read-only",
                     "--security-opt=no-new-privileges", "--tmpfs=/tmp:nosuid,nodev,noexec", "-v", self.mount]

    def netadmin(self, namespace, *cmd, **kwargs):
        return self.run(*self.base, "--rm", "-i", "--network=container:" + namespace, "--cap-add=NET_ADMIN",
                        "--user=0:0", "--entrypoint", cmd[0], self.probe_image, *cmd[1:], **kwargs)

    def expect_blocked(self, role, uid, *, foreign=False):
        # Deliberately provide no application secrets or writable state. The
        # service must stop at the policy check before trying to read them.
        try:
            self.run(*self.base, "--rm", "--network=" + ("none" if foreign else "container:" + self.ns),
                     "--user", f"{uid}:{uid}", "--group-add=21002", "-v", self.config,
                     "-v", self.guard + ":ro", "--entrypoint=/usr/local/libexec/ownmesh/egress-" + role,
                     self.egress_image, "--config", f"/etc/ownmesh/egress/egress-{role}.toml",
                     stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        except subprocess.CalledProcessError as error:
            assert error.returncode == 1 and b"firewall: invalid verifier reply" in error.stderr, (
                "process failed outside the verifier")
        else:
            raise AssertionError("egress ran without an approved policy")

    def start_verifier(self):
        self.run(*self.base, "-d", "--name", self.checker, "--network=container:" + self.ns,
                 "--cap-add=NET_ADMIN", "--user=0:21002", "-v", self.config, "-v", self.guard,
                 self.probe_image, "/probe.py", "verifier", stdout=subprocess.DEVNULL)
        self.clients.append(self.checker)
        for _ in range(40):
            if (self.work / "run/firewall/check.sock").is_socket():
                return
            time.sleep(0.1)
        raise RuntimeError("isolated nftables checker did not start")

    def check_doctor(self, python_image, expected):
        # The doctor fixture runs as UID 10003 with the egress GID, while the
        # rendered tree keeps egress-proxy.toml at root:10002 0640. Export
        # only the two non-secret config files to a readable disposable
        # shadow; never relax the real rendered state permissions.
        self.export_doctor_config(python_image)
        root = Path(__file__).resolve().parents[1]
        self.run("docker", "run", "--rm", "--pull=never", "--cap-drop=ALL", "--read-only",
                 "--security-opt=no-new-privileges", "--network=container:" + self.ns,
                 "--user=10003:10003", "--group-add=21002",
                 "-v", f"{root}/tools/meshctl:/module:ro", "-e", "PYTHONPATH=/module",
                 "-v", f"{self.work}/doctor-config/egress:/state/config/egress:ro",
                 "-v", self.guard + ":ro", "--entrypoint=python", python_image, "-B", "-c", """
from pathlib import Path
from meshctl.firewall_check import verify
import sys
status, _ = verify(Path("/state"), Path("/run/ownmesh"), "egress")
assert status == sys.argv[1], "unexpected doctor verdict"
""", expected)

    def export_doctor_config(self, python_image):
        self.run("docker", "run", "--rm", "--pull=never", "--network=none", "--read-only",
                 "--security-opt=no-new-privileges", "--user=0:0",
                 "--cap-drop=ALL", "--cap-add=DAC_OVERRIDE", "--tmpfs=/tmp",
                 "-v", f"{self.work}:/work", "--entrypoint=python", python_image,
                 "-B", "-c", DOCTOR_CONFIG_EXPORT)

    def install(self, python_image):
        # The netfilter helpers have no access to host networking or to test credentials.
        self.run(*self.base, "-d", "--name", self.sink, "--network", self.network, self.probe_image,
                 "/probe.py", "fixture", stdout=subprocess.DEVNULL)
        self.clients.append(self.sink)
        network, sink_ip = container_network(self.run, self.sink)
        assert network == self.network
        self.netadmin(self.sink, "python", "-c",
                      "import sys;sys.path.insert(0,'/');import probe;probe.isolated();"
                      "probe.ip('addr','add',probe.SINK+'/32','dev','lo')")
        self.netadmin(self.ns, "python", "/probe.py", "setup", sink_ip)
        plan = self.run("docker", "run", "--rm", "--pull=never", "--network=none", "--read-only",
                        "--cap-drop=ALL", "--user=10003:10003", "--group-add=21002",
                        "-v", f"{self.work}/state/config/egress:/etc/ownmesh/egress:ro",
                        self.egress_image, "--config", "/etc/ownmesh/egress/egress-ctl.toml",
                        "--print-firewall-plan", "nft", stdout=subprocess.PIPE).stdout
        assert b"meta skuid 10002" in plan and b"meta skuid 10003" in plan
        self.netadmin(self.ns, "nft", "-c", "-f", "-", input=plan)
        self.start_verifier()
        self.expect_blocked("ctl", 10003)
        self.expect_blocked("proxy", 10002)
        # This is confined to a disposable bridge with no default route.
        changed = plan.replace(b"tcp dport 8002 accept", b"tcp dport 8002-8003 accept", 1)
        assert changed != plan
        self.netadmin(self.ns, "nft", "-f", "-", input=changed)
        self.check_doctor(python_image, "fail")
        self.expect_blocked("ctl", 10003)
        self.expect_blocked("proxy", 10002)
        self.netadmin(self.ns, "nft", "-f", "-", input=plan)
        self.check_doctor(python_image, "ok")
        print("PASS meshctl doctor rejected widened policy and verified the installed table")
        self.expect_blocked("ctl", 10003, foreign=True)
        self.expect_blocked("proxy", 10002, foreign=True)
        print("PASS both processes refused missing, broader and foreign-namespace firewall policies")
        self.run(*self.base, "--rm", "--network=container:" + self.ns, "--user=10002:10002",
                 self.probe_image, "/probe.py", "deny", sink_ip)
        self.run(*self.base, "--rm", "--network=container:" + self.ns, "--user=10003:10003",
                 self.probe_image, "/probe.py", "deny", sink_ip)
        table = self.netadmin(self.ns, "nft", "list", "table", "inet", "ownmesh_egress",
                              stdout=subprocess.PIPE).stdout
        assert any(int(line.split(b"counter packets ")[1].split()[0]) > 0
                   for line in table.splitlines() if b"counter packets " in line and b"drop" in line)
        print("PASS kernel nftables plan installed and drop counter increased")

    def observe(self, dc, stage):
        if not self.soak:
            return
        for role in ("control-plane", "egress-ctl", "egress-proxy"):
            result = dc("exec", "-T", role, "sh", "-c",
                        'for f in memory.current memory.peak pids.current; do '
                        'cat /sys/fs/cgroup/$f 2>/dev/null || echo 0; done',
                        stdout=subprocess.PIPE)
            counts = tuple(int(x) for x in result.stdout.split())
            assert len(counts) == 3
            print("Cgroup current, peak bytes, tasks", stage, role, counts, flush=True)

    def verify(self, dc, helper, python_image, overlay, admin):
        try:
            dc("up", "-d", "--no-deps", "--pull", "never", "--wait", "--wait-timeout", "25", "egress-proxy")
        except subprocess.CalledProcessError:
            # No user traffic has been attempted yet. Report only the supervisor's startup failure.
            result = dc("logs", "--no-color", "--tail=20", "egress-proxy", stdout=subprocess.PIPE)
            for line in result.stdout.decode(errors="replace").splitlines():
                if any(k in line for k in ("startup", "egress-proxy:", "error", "failed", "permission denied")):
                    print("Proxy startup:", re.sub(r"[A-Za-z0-9_+/=-]{24,}", "<redacted>", line)[:500])
            raise
        # Read the test client's credential in the control process. All credentials
        # travel through stdin/stdout pipes, never Docker args, environment or logs.
        private = json.loads(dc("exec", "-T", "control-plane", "python", "-c", """
import json, sqlite3, sys
from app.config import load_config
from app.domain.crypto import derive_egress_credential
from app.services.secrets import SecretStore
cfg = load_config('/etc/ownmesh/control.toml')
db = sqlite3.connect('file:/var/lib/ownmesh/control.db?mode=ro', uri=True)
uid,epoch = db.execute("SELECT d.id,c.epoch FROM devices d JOIN egress_credentials c ON d.id=c.device_id "
                       "WHERE d.name='smoke-0' AND d.status='active' AND c.status='active'").fetchone()
pin, = db.execute("SELECT spki_sha256 FROM egress_registration WHERE id=1").fetchone()
sys.stdout.write(json.dumps(dict(device=uid,credential=derive_egress_credential(
                 SecretStore(cfg).read_master_key(), uid, epoch),pin=pin)))
""", stdout=subprocess.PIPE).stdout)
        cert = self.run(*helper, python_image, "-c",
                        "print(open('/work/state/egress-tls/hy2/cert.pem').read())", stdout=subprocess.PIPE).stdout
        private.update(certificate=cert.decode(), overlay=overlay, admin=admin, underlay=self.underlay,
                       soak=self.soak, private=container_network(self.run, self.sink)[1])
        (self.work / "admin.hosts").write_text(f"127.0.0.1 localhost\n{overlay} admin.example.test\n")
        (self.work / "admin.hosts").chmod(0o644)
        self.observe(dc, "start")
        try:
            self.run(*self.base, "--rm", "-i", "--network=container:" + self.clients[0],
                     "-v", f"{self.work}/admin.hosts:/etc/hosts:ro", "-v", f"{self.work}/ca.crt:/ca.crt:ro",
                     self.probe_image, "/probe.py", "probe", input=json.dumps(private).encode(), timeout=120 + self.soak)
        except subprocess.CalledProcessError:
            dc("exec", "-T", "control-plane", "python", "-c", """
import sqlite3, json
db = sqlite3.connect('file:/var/lib/ownmesh/control.db?mode=ro', uri=True)
for name, js in db.execute('SELECT source,counters_json FROM traffic_collector_state'):
    rows = list(json.loads(js).values())
    print('Counter totals', name, len(rows), sum(bool(r[0]) for r in rows),
          sum(r[2] for r in rows), sum(r[3] for r in rows))
for row in db.execute('SELECT source, count(*), sum(samples), sum(up_bytes), sum(down_bytes) '
                      'FROM traffic_samples WHERE width=2 GROUP BY source'):
    print('History totals', *row)
""")
            raise
        self.observe(dc, "finish")
        dc("stop", "egress-proxy")
