"""Compose + deploy skeleton tests: YAML validity, host-network/no-ports/UID/mount invariants, G4-01, Dockerfile skeletons."""

from __future__ import annotations

import copy
import json
import re

import pytest
import yaml

from meshctl.compose_render import (
    check_compose_project,
    compose_files,
    single_host_project,
    split_control_project,
    split_egress_project,
)

SINGLE_SERVICES = {"migrate", "headscale", "control-plane", "caddy", "overlay-client", "egress-ctl", "egress-proxy"}
CONTROL_SERVICES = {"migrate", "headscale", "control-plane", "caddy", "overlay-client"}
EGRESS_SERVICES = {"overlay-client", "egress-ctl", "egress-proxy"}


@pytest.fixture(scope="module")
def projects(repo):
    return {name: yaml.safe_load((repo / "deploy" / "compose" / name).read_text(encoding="utf-8")) for name in compose_files()}


def test_all_three_compose_files_parse_and_pass_invariants(projects):
    expected = {
        "compose.single-host.yml": SINGLE_SERVICES,
        "compose.split-control.yml": CONTROL_SERVICES,
        "compose.split-egress.yml": EGRESS_SERVICES,
    }
    for name, project in projects.items():
        assert check_compose_project(project, expected_services=expected[name]) == [], name
        assert isinstance(project.get("services"), dict)
        assert "networks" not in project
        for svc_name, svc in project["services"].items():
            assert svc["network_mode"] == "host", (name, svc_name)
            assert "ports" not in svc, (name, svc_name)
            assert "networks" not in svc, (name, svc_name)
            assert svc["read_only"] is True, (name, svc_name)
            assert "ALL" in svc["cap_drop"], (name, svc_name)
            assert any("no-new-privileges" in o for o in svc["security_opt"]), (name, svc_name)
            assert svc["logging"]["driver"] == "json-file"
            assert svc["logging"]["options"]["max-size"] == "10m"
            assert svc["logging"]["options"]["max-file"] == "5"
            for vol in svc.get("volumes", []):
                assert "docker.sock" not in str(vol), (name, svc_name)


def test_service_uid_matrix_and_groups(projects):
    single = projects["compose.single-host.yml"]["services"]
    expected_users = {
        "control-plane": "10001:10001",
        "egress-proxy": "10002:10002",
        "egress-ctl": "10003:10003",
        "caddy": "20001:20001",
        "headscale": "20002:20002",
        # Initial fixed launcher starts as 0:0 and irreversibly drops to 20003:20003.
        "overlay-client": "0:0",
        "migrate": "10001:10001",
    }
    for svc, user in expected_users.items():
        assert single[svc]["user"] == user, svc
    assert "${MESH_HTTP_GID}" in single["control-plane"]["group_add"]
    assert "${MESH_HTTP_GID}" in single["caddy"]["group_add"]
    assert "${MESH_EGRESS_GID}" in single["egress-proxy"]["group_add"]
    assert "${MESH_EGRESS_GID}" in single["egress-ctl"]["group_add"]
    # split projects keep identical identities
    assert projects["compose.split-control.yml"]["services"]["control-plane"]["user"] == "10001:10001"
    assert projects["compose.split-egress.yml"]["services"]["egress-proxy"]["user"] == "10002:10002"
    assert projects["compose.split-egress.yml"]["services"]["egress-ctl"]["user"] == "10003:10003"


def test_control_plane_mounts_and_secrets_least_privilege(projects):
    cp = projects["compose.single-host.yml"]["services"]["control-plane"]
    vols = cp["volumes"]
    assert "control-data:/var/lib/ownmesh" in vols
    assert "auth-secrets:/var/lib/ownmesh/secrets" in vols
    assert "/run/ownmesh/control:/run/ownmesh/control" in vols  # rw, no :ro
    assert "${MESH_STATE_ROOT}/config:/etc/ownmesh:ro" in vols
    for required in (
        "secrets/master.key:/run/secrets/master.key:ro",
        "secrets/signing:/run/secrets/signing:ro",
        "secrets/ops.token:/run/secrets/ops.token:ro",
        "secrets/control/egress.service_token:/run/secrets/egress.service_token:ro",
        "secrets/control/egress.metrics_token:/run/secrets/egress.metrics_token:ro",
        "secrets/headscale.api_key:/run/secrets/headscale.api_key:ro",
    ):
        assert any(required in v for v in vols), required
    joined = " ".join(vols)
    for forbidden in ("acme-dns", "egress-tls", "backup-signing", "backup-encryption", "secrets/caddy", "secrets/overlay"):
        assert forbidden not in joined, forbidden
    assert not cp.get("cap_add")
    # healthcheck uses loopback ops liveness, never Caddy admin
    hc = " ".join(cp["healthcheck"]["test"])
    assert "HTTPConnection('127.0.0.1', 8003," in hc
    assert "request('GET', '/healthz')" in hc
    assert "getresponse().status != 200" in hc
    assert "2019" not in hc
    # depends on migrations completing and supports the loopback listeners
    assert cp["depends_on"]["migrate"]["condition"] == "service_completed_successfully"
    # no TCP port exposed to Caddy: no command/config references of a bind listener
    assert "8003" not in " ".join(cp.get("command", []))
    assert cp["entrypoint"] == ["/usr/local/bin/ownmesh-control-plane"]


def test_caddy_mounts_no_admin_and_health_via_https(projects):
    caddy = projects["compose.single-host.yml"]["services"]["caddy"]
    vols = caddy["volumes"]
    assert "/run/ownmesh/control:/run/ownmesh/control:ro" in vols
    assert "${MESH_STATE_ROOT}/config/caddy:/etc/caddy:ro" in vols
    assert "caddy-data:/data" in vols and "caddy-config:/config" in vols
    assert any("secrets/caddy/acme-dns.env" in v and v.endswith(":ro") for v in vols)
    joined = " ".join(vols)
    for forbidden in ("master.key", "secrets/signing", "control-data", "auth-secrets", "egress-tls", "egress-state"):
        assert forbidden not in joined, forbidden
    assert caddy["cap_add"] == ["NET_BIND_SERVICE"]
    hc = " ".join(caddy["healthcheck"]["test"])
    assert "ownmesh-caddy-health" in hc and "curl" not in hc
    assert "2019" not in hc and "admin" not in hc.lower()
    assert "caddy.json" in " ".join(caddy["command"])
    assert caddy["environment"]["MESH_PORTAL_HOST"] == "${MESH_PORTAL_HOST}"
    assert caddy["environment"]["MESH_HTTPS_PORT"] == "${MESH_HTTPS_PORT}"


def test_egress_proxy_services_and_g4_01(projects):
    single = projects["compose.single-host.yml"]["services"]
    proxy = single["egress-proxy"]
    ctl = single["egress-ctl"]
    assert proxy["profiles"] == ["egress"] and ctl["profiles"] == ["egress"]
    pvols = proxy["volumes"]
    pjoined = " ".join(pvols)
    assert any("egress-tls/hy2" in v and v.endswith(":ro") for v in pvols)
    assert "/run/ownmesh/egress:/run/ownmesh/egress" in pvols  # rw shared runtime dir (G4-01)
    assert not any(":ro" in v for v in pvols if "/run/ownmesh/egress:" in v and "/proxy" not in v)
    assert "/secrets/" not in pjoined
    for forbidden in ("egress.service_token", "egress.metrics_token", "master.key", "ops.token", "auth-secrets", "egress-state", "egress-tls:/var/lib/ownmesh/egress-tls"):
        assert forbidden not in pjoined, forbidden
    assert proxy["cap_add"] == ["NET_BIND_SERVICE"]
    assert proxy["healthcheck"]["test"] == ["CMD", "/usr/local/bin/egress-health", "proxy"]

    cvols = ctl["volumes"]
    assert "egress-state:/var/lib/ownmesh/egress-state" in cvols
    assert "egress-tls:/var/lib/ownmesh/egress-tls" in cvols
    assert "/run/ownmesh/egress:/run/ownmesh/egress" in cvols
    for required in (
        "config/egress:/etc/ownmesh/egress:ro",
        "secrets/egress:/run/secrets/egress:ro",
    ):
        assert any(required in v for v in cvols), required
    cjoined = " ".join(cvols)
    for forbidden in ("master.key", "ops.token", "acme-dns", "secrets/signing", "auth-secrets"):
        assert forbidden not in cjoined, forbidden
    assert "cap_add" not in ctl
    assert ctl["depends_on"]["control-plane"]["condition"] == "service_healthy"
    assert ctl["healthcheck"]["test"] == ["CMD", "/usr/local/bin/egress-health", "ctl"]
    # same digest-pinned egress image for both services
    assert proxy["image"] == ctl["image"] == "${MESH_IMAGE_EGRESS}"
    assert proxy["entrypoint"] == ["/usr/local/bin/ownmesh-egress-proxy"]
    assert ctl["entrypoint"] == ["/usr/local/bin/ownmesh-egress-ctl"]


def test_headscale_and_overlay_services(projects):
    single = projects["compose.single-host.yml"]["services"]
    hs = single["headscale"]
    assert hs["user"] == "20002:20002"
    assert hs["cap_add"] == ["NET_BIND_SERVICE"]
    assert "headscale-data:/var/lib/headscale" in hs["volumes"]
    assert "config/headscale:/etc/headscale:ro" in " ".join(hs["volumes"])
    assert hs["healthcheck"]["test"] == ["CMD", "/ko-app/headscale", "health"]
    assert "50443" not in " ".join(hs.get("command", []))
    ov = single["overlay-client"]
    assert ov["user"] == "0:0"
    assert ov["cap_drop"] == ["ALL"]
    assert ov["cap_add"] == ["SETUID", "SETGID", "NET_ADMIN"]
    assert ov["entrypoint"] == ["/usr/local/bin/ownmesh-overlay-launcher"]
    assert "command" not in ov and "privileged" not in ov
    assert "no-new-privileges:true" in ov["security_opt"]
    assert ov["read_only"] is True
    assert ov["environment"]["TS_USERSPACE"] == "false"
    assert "/dev/net/tun:/dev/net/tun" in ov["devices"]
    assert "overlay-state:/var/lib/tailscale" in ov["volumes"]
    assert ov["environment"]["TS_SOCKET"] == "/tmp/tailscaled.sock"
    assert ov["healthcheck"]["test"] == ["CMD", "/usr/local/bin/ownmesh-overlay-health"]


def test_split_projects_service_sets_and_shared_definitions(projects):
    single = projects["compose.single-host.yml"]
    control = projects["compose.split-control.yml"]
    egress = projects["compose.split-egress.yml"]
    assert set(single["services"]) == SINGLE_SERVICES
    assert set(control["services"]) == CONTROL_SERVICES
    assert set(egress["services"]) == EGRESS_SERVICES
    assert "egress-proxy" not in control["services"] and "egress-ctl" not in control["services"]
    assert "control-plane" not in egress["services"] and "caddy" not in egress["services"] and "headscale" not in egress["services"]
    # shared services are identical across files (single source of truth)
    for svc in ("migrate", "headscale", "control-plane", "caddy", "overlay-client"):
        assert control["services"][svc] == single["services"][svc], svc
    assert egress["services"]["overlay-client"] == single["services"]["overlay-client"]
    # split egress services do not carry single-host profiles
    assert "profiles" not in egress["services"]["egress-ctl"]
    assert "profiles" not in egress["services"]["egress-proxy"]
    # volume host paths (bind-backed named volumes for the host-side helper)
    assert single["volumes"]["egress-tls"]["driver_opts"]["device"] == "${MESH_STATE_ROOT}/egress-tls"
    assert single["volumes"]["control-data"]["driver_opts"]["device"] == "${MESH_STATE_ROOT}/volumes/control-data"
    assert single["volumes"]["auth-secrets"]["driver_opts"]["device"] == "${MESH_STATE_ROOT}/volumes/auth-secrets"
    assert "controls" not in yaml.safe_dump(control)
    assert "2019" not in yaml.safe_dump(single)


def test_check_compose_project_negative_cases(projects):
    base = copy.deepcopy(projects["compose.single-host.yml"])
    assert check_compose_project(base, expected_services=SINGLE_SERVICES) == []
    bad = copy.deepcopy(base)
    bad["services"]["caddy"]["ports"] = ["443:443"]
    assert any("ports" in p for p in check_compose_project(bad))
    bad = copy.deepcopy(base)
    bad["networks"] = {"bridge": {}}
    assert any("networks" in p for p in check_compose_project(bad))
    bad = copy.deepcopy(base)
    bad["services"]["control-plane"]["network_mode"] = "bridge"
    assert any("network_mode" in p for p in check_compose_project(bad))
    bad = copy.deepcopy(base)
    del bad["services"]["control-plane"]["read_only"]
    assert any("read_only" in p for p in check_compose_project(bad))
    bad = copy.deepcopy(base)
    bad["services"]["egress-proxy"]["volumes"].append("${MESH_STATE_ROOT}/secrets/egress/egress.service_token:/run/secrets/egress.service_token:ro")
    assert any("egress-proxy" in p and "tokens" in p for p in check_compose_project(bad))
    bad = copy.deepcopy(base)
    bad["services"]["caddy"]["volumes"].append("${MESH_STATE_ROOT}/secrets/master.key:/run/secrets/master.key:ro")
    assert any("caddy" in p for p in check_compose_project(bad))
    bad = copy.deepcopy(base)
    bad["services"]["control-plane"]["volumes"].append("/var/run/docker.sock:/var/run/docker.sock")
    assert any("Docker socket" in p for p in check_compose_project(bad))
    bad = copy.deepcopy(base)
    bad["services"]["overlay-client"]["healthcheck"]["test"] = ["CMD-SHELL", "tailscale status --json >/dev/null 2>&1"]
    assert any("overlay-client" in p and "healthcheck" in p for p in check_compose_project(bad))
    bad = copy.deepcopy(base)
    bad["services"]["overlay-client"]["environment"]["TS_SOCKET"] = "/tmp/other.sock"
    assert any("overlay-client" in p and "TS_SOCKET" in p for p in check_compose_project(bad))
    bad = copy.deepcopy(base)
    bad["services"]["overlay-client"]["user"] = "20003:20003"
    assert any("overlay-client" in p and "user" in p for p in check_compose_project(bad))
    bad = copy.deepcopy(base)
    bad["services"]["overlay-client"]["cap_add"].append("NET_RAW")
    assert any("overlay-client" in p and "cap_add" in p for p in check_compose_project(bad))
    bad = copy.deepcopy(base)
    bad["services"]["overlay-client"]["entrypoint"] = ["/usr/local/bin/ownmesh-overlay-entrypoint"]
    assert any("overlay-client" in p and "entrypoint" in p for p in check_compose_project(bad))
    bad = copy.deepcopy(base)
    bad["services"]["overlay-client"]["command"] = ["--help"]
    assert any("overlay-client" in p and "argv" in p for p in check_compose_project(bad))
    bad = copy.deepcopy(base)
    bad["services"]["overlay-client"]["privileged"] = True
    assert any("overlay-client" in p and "privileged" in p for p in check_compose_project(bad))
    bad = copy.deepcopy(base)
    bad["services"]["headscale"]["user"] = "0:0"
    assert any("headscale" in p for p in check_compose_project(bad))
    bad = copy.deepcopy(base)
    bad["services"]["egress-proxy"]["user"] = "10003:10003"
    assert any("egress-proxy" in p for p in check_compose_project(bad))
    # runtime-checked projects passed directly also pass
    assert check_compose_project(single_host_project(), expected_services=SINGLE_SERVICES) == []
    assert check_compose_project(split_control_project(), expected_services=CONTROL_SERVICES) == []
    assert check_compose_project(split_egress_project(), expected_services=EGRESS_SERVICES) == []


def test_dockerfiles_skeletons_and_no_latest_or_secrets(repo):
    images = repo / "deploy" / "images"
    cp = (images / "control-plane" / "Dockerfile").read_text(encoding="utf-8")
    assert "USER 10001:10001" in cp and "--gid 10001" in cp and "--uid 10001" in cp
    assert "read-only" in cp or "read_only" in cp
    assert "COPY --chown=0:0 --chmod=u=rwX,go=rX services/control-plane/app" in cp and "serve --listener all" in (images / "control-plane" / "bin" / "ownmesh-control-plane").read_text(encoding="utf-8")
    caddy = (images / "caddy" / "Dockerfile").read_text(encoding="utf-8")
    assert "deploy/images/caddy/build/go.mod" in caddy
    assert "go mod download" in caddy and "CGO_ENABLED=0 go build" in caddy
    assert "dns.providers.rfc2136" in caddy
    caddy_go_mod = (images / "caddy" / "build" / "go.mod").read_text(encoding="utf-8")
    assert "github.com/caddyserver/caddy/v2 v2.10.2" in caddy_go_mod
    assert "github.com/caddy-dns/rfc2136 v1.0.0" in caddy_go_mod
    caddy_go_sum = (images / "caddy" / "build" / "go.sum").read_text(encoding="utf-8")
    assert "github.com/caddyserver/caddy/v2 v2.10.2" in caddy_go_sum
    assert "github.com/caddy-dns/rfc2136 v1.0.0" in caddy_go_sum
    assert "xcaddy" not in caddy and "DNS_MODULE_VERSION" not in caddy
    assert "USER 20001:20001" in caddy and "addgroup -S -g 20001" in caddy and "adduser -S -u 20001" in caddy
    egress = (images / "egress" / "Dockerfile").read_text(encoding="utf-8")
    assert "10002" in egress and "10003" in egress
    assert "go build" in egress and "/usr/local/libexec/ownmesh/egress-ctl" in egress
    assert "chown 10003:10002 /var/lib/ownmesh/egress-tls && chmod 0710 /var/lib/ownmesh/egress-tls" in egress
    assert "ln -s egress-proxy /usr/local/libexec/ownmesh/ownmesh-hy2-auth" in egress
    assert "chown 10003:10003 /var/lib/ownmesh/egress-tls/metrics" in egress
    egress_readme = (images / "egress" / "README.md").read_text(encoding="utf-8")
    for needle in ("app/v2.14.0", "v3.3.3", "SHA-256", "21090", "21091", "/run/ownmesh/egress/proxy/control.sock"):
        assert needle in egress_readme, needle
    overlay = (images / "overlay-client" / "Dockerfile").read_text(encoding="utf-8")
    assert "USER 0:0" in overlay
    assert "CGO_ENABLED=0" in overlay and "go build" in overlay
    assert "ownmesh-overlay-health" in overlay and "ownmesh-overlay-healthcheck" in overlay
    assert 'ENTRYPOINT ["/usr/local/bin/ownmesh-overlay-launcher"]' in overlay
    for p in images.rglob("Dockerfile"):
        text = p.read_text(encoding="utf-8")
        assert ":latest" not in text, p
        assert "PRIVATE KEY" not in text, p
        assert "ARG " in text, p
    # scripts exist and encode G4-01 + no download/exec tricks
    prep = (repo / "deploy" / "scripts" / "host-prep.sh").read_text(encoding="utf-8")
    assert "0750" in prep and "10002" in prep and "/run/ownmesh/egress/proxy" in prep
    assert "groupadd --system" in prep and "curl" not in prep and "wget" not in prep
    conf = (repo / "deploy" / "scripts" / "ownmesh-runtime.conf").read_text(encoding="utf-8")
    assert "d /run/ownmesh/egress/proxy 0750 10002" in conf
    assert "d /run/ownmesh/control 0750 10001" in conf


def test_overlay_base_image_and_tailscale_version_pins_synced(repo):
    overlay_dockerfile = (repo / "deploy" / "images" / "overlay-client" / "Dockerfile").read_text(encoding="utf-8")
    entrypoint = (
        repo / "deploy" / "images" / "overlay-client" / "ownmesh-overlay-entrypoint"
    ).read_text(encoding="utf-8")
    version = json.loads((repo / "contracts" / "version.json").read_text(encoding="utf-8"))
    notices = (repo / "THIRD_PARTY_NOTICES.md").read_text(encoding="utf-8")
    digest = "sha256:360e10ad95ad03950f66df03e0dab66287f9f89076ee4012d50bc6adceafcdf3"
    assert f"ARG OVERLAY_CLIENT_IMAGE=tailscale/tailscale@{digest}" in overlay_dockerfile
    assert "ghcr.io/tailscale/tailscale@sha256:5dec704a" not in overlay_dockerfile
    assert "v1.88.4" in overlay_dockerfile
    assert "containerboot v1.88.4" in entrypoint
    tailscale = version["upstream"]["tailscale"]
    assert tailscale["version"] == "1.88.4"
    assert tailscale["tag"] == "v1.88.4"
    assert "| Tailscale | Client binaries for overlay join | BSD-3-Clause | `1.88.4` (tag `v1.88.4`; `contracts/version.json`) |" in notices
    # Historical smoke binaries (1.88.1) and the synthetic example lock remain intentionally untouched.
    example_lock = (repo / "deploy" / "images.lock.example.toml").read_text(encoding="utf-8")
    assert 'status = "synthetic-example-unresolved"' in example_lock
    assert 'ref = "ghcr.io/tailscale/tailscale"' in example_lock
    assert 'digest = "sha256:5dec704a5d596a1d9a165bea53345b9c69a8db08d03549208129db8b460cd4fc"' in example_lock


def test_overlay_launcher_security_contract(repo):
    launcher = (
        repo / "deploy" / "images" / "overlay-client" / "ownmesh-overlay-launcher.go"
    ).read_text(encoding="utf-8")
    required = (
        "targetUID = 20003",
        "targetGID = 20003",
        'fixedEntrypoint = "/usr/local/bin/ownmesh-overlay-entrypoint"',
        'fixedHealthcheck = "/usr/local/bin/ownmesh-overlay-healthcheck"',
        'var purpose = "entrypoint"',
        "syscall.Setgroups([]int{})",
        "syscall.Setresgid(targetGID, targetGID, targetGID)",
        "syscall.Setresuid(targetUID, targetUID, targetUID)",
        "prCapAmbientRaise",
        "no-new-privileges must be enabled",
        "final capability set must be NET_ADMIN only",
        "final capability set must be zero",
        "setCapsAllThreads(0, 0, 0)",
        "syscall.Exec(fixedEntrypoint, []string{fixedEntrypoint}, os.Environ())",
        "syscall.Exec(fixedHealthcheck, []string{fixedHealthcheck}, os.Environ())",
    )
    for needle in required:
        assert needle in launcher, needle
    for forbidden in (
        "os.Args",
        "os.Getenv",
        "os.ReadFile",
        "os.Open",
        'exec.Command',
        'os/exec',
        'net/http',
        'SYS_ADMIN',
        'NET_RAW',
        'SYS_PTRACE',
        'SETPCAP',
        'TS_CONTROL_URL',
    ):
        assert forbidden not in launcher, forbidden
    dockerfile = (repo / "deploy" / "images" / "overlay-client" / "Dockerfile").read_text(encoding="utf-8")
    assert (
        "ARG GO_BUILD_IMAGE=golang@sha256:3b99e9aac875be108f84977411858dff8155b1ee26f154a4c025139f7b3353ff"
        in dockerfile
    )
    assert "COPY --chown=0:0 --chmod=0644 deploy/images/overlay-client/ownmesh-overlay-launcher.go /build/main.go" in dockerfile
    assert "CGO_ENABLED=0 GOOS=linux go build -trimpath -buildvcs=false -ldflags=\"-s -w\"" in dockerfile
    assert '-ldflags="-s -w -X main.purpose=health" -o /out/ownmesh-overlay-health main.go' in dockerfile
    assert "COPY --from=launcher-builder --chmod=0755 /out/ownmesh-overlay-launcher /usr/local/bin/ownmesh-overlay-launcher" in dockerfile
    assert "COPY --from=launcher-builder --chmod=0755 /out/ownmesh-overlay-health /usr/local/bin/ownmesh-overlay-health" in dockerfile
    assert "COPY --chown=0:0 --chmod=0755 deploy/images/overlay-client/ownmesh-overlay-healthcheck /usr/local/bin/ownmesh-overlay-healthcheck" in dockerfile
    assert "test -x /usr/local/bin/containerboot" in dockerfile
    assert 'ENTRYPOINT ["/usr/local/bin/ownmesh-overlay-launcher"]' in dockerfile


def test_overlay_healthcheck_is_fixed_nonroot_entrypoint_without_temp_state(repo):
    script = (
        repo / "deploy" / "images" / "overlay-client" / "ownmesh-overlay-healthcheck"
    ).read_text(encoding="utf-8")
    assert "exec >/dev/null 2>&1" in script
    assert "/usr/local/bin/tailscale --socket=/tmp/tailscaled.sock status --json" in script
    assert '"BackendState"' in script and '"Running"' in script
    assert "exit 1" in script and "exit 0" in script
    for forbidden in (".ownmesh-tailscale-health", "mktemp", "cat ", "TS_CONTROL_URL", "auth_key"):
        assert forbidden not in script, forbidden
    for name, text in compose_files().items():
        project = yaml.safe_load(text)
        svc = project["services"]["overlay-client"]
        assert svc["healthcheck"]["test"] == ["CMD", "/usr/local/bin/ownmesh-overlay-health"], name
        assert "CMD-SHELL" not in yaml.safe_dump(project), name
        assert ".ownmesh-tailscale-health" not in text, name
    rendered = yaml.safe_load(compose_files()["compose.single-host.yml"])
    assert rendered["services"]["overlay-client"]["healthcheck"]["test"] == [
        "CMD",
        "/usr/local/bin/ownmesh-overlay-health",
    ]


def test_deploy_tree_contains_no_real_domains_private_keys_or_personal_paths(repo):
    deploy = repo / "deploy"
    for p in deploy.rglob("*"):
        if not p.is_file():
            continue
        try:
            text = p.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        assert "BEGIN PRIVATE KEY" not in text and "BEGIN OPENSSH PRIVATE KEY" not in text, p
        assert not re.search(r"-----BEGIN [A-Z ]*PRIVATE KEY-----", text), p
        assert not re.search(r"(?i)(password|secret|token)\s*=\s*\"[A-Za-z0-9_+/=-]{16,}\"", text) or p.name == "README.md", p
        assert "C:\\Users\\" not in text and "/home/" not in text.replace("/home/nonexistent", "").replace("/home-dir", ""), p


def test_env_example_is_secret_free(repo):
    env = (repo / "deploy" / "env.example").read_text(encoding="utf-8")
    assert "example.test" in env
    assert "MESH_DEPLOY_LOCK=sha256:" in env
    for key in ("MESH_IMAGE_CONTROL", "MESH_IMAGE_EGRESS", "MESH_IMAGE_CADDY", "MESH_IMAGE_HEADSCALE", "MESH_IMAGE_OVERLAY", "MESH_HTTP_GID", "MESH_EGRESS_GID"):
        assert key + "=" in env
    for line in env.splitlines():
        if line.startswith("MESH_IMAGE_"):
            assert "@sha256:" in line and ":latest" not in line
    for secret in ("master.key", "admin.verifier", "ops.token", "PRIVATE KEY"):
        assert secret not in env
