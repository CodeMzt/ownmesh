"""Single-host installation. Keep bootstrap and first-boot as the only state owners."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from .bootstrap import (
    MIN_ADMIN_PASSWORD_LEN, _allowed_config_paths, _assert_no_link_components,
    _resolve_admin_password, _validate_config_tree, bootstrap,
)
from .config import load_deployment, toml_dumps, validate_deployment_data
from .first_boot import (
    _check_host_prerequisites,
    _compose_env,
    _parse_env,
    _read_regular_text,
    _require_local_docker,
    first_boot,
)
from .render import IMAGE_ENV_KEYS, image_refs, load_image_lock, validate_image_lock, write_config_file
from .secret_set import parse_acme_dns_input, set_acme_dns_env
from .util import MeshctlError, is_root, repo_root, sha256_hex

STATE = Path("/srv/ownmesh")
TMPFILES = Path("/etc/tmpfiles.d/ownmesh.conf")


def _invalid(message: str) -> MeshctlError:
    return MeshctlError(message, code="UP001", exit_code=2)


def single_host(domain: str, email: str) -> dict:
    dep = load_deployment(repo_root() / "deploy" / "deployment.example.toml")
    instance = dep["instance"]
    instance.update(domain=domain, acme_email=email)
    for key in ("portal_host", "headscale_host", "admin_host", "internal_host", "egress_host"):
        instance[key] = instance[key].split(".")[0] + "." + domain
    dep["control"]["internal_url"] = "https://" + instance["internal_host"]
    errors = [i for i in validate_deployment_data(dep, strict=True) if i.severity == "error"]
    if errors:
        raise _invalid(errors[0].format_text())
    return dep


def _docker(*args: str, timeout: int = 20, optional: bool = False) -> str | None:
    try:
        result = subprocess.run(
            ["docker", *args], stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout,
            env=_compose_env(STATE),
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise MeshctlError(f"Docker {args[0]} unavailable or timed out", code="UP002") from exc
    if result.returncode:
        if optional:
            return None
        raise MeshctlError(f"Docker {' '.join(args)} failed", code="UP002",
                           hint="check the local daemon, Compose v2 and registry access, then rerun")
    return result.stdout.decode("utf-8", errors="replace").strip()


def _prepare_host(refs: dict[str, str]) -> None:
    _require_local_docker()
    _check_host_prerequisites()
    if _docker("context", "show") != "default":
        raise _invalid("select the local default Docker context")
    _docker("compose", "version")
    _docker("info", "--format", "{{.ServerVersion}}")
    # first-boot uses --pull never. No registry round trip for preloaded digests.
    for key in ("headscale", "control", "caddy", "overlay"):
        ref = refs[IMAGE_ENV_KEYS[key]]
        if _docker("image", "inspect", "--format", "{{.Id}}", ref, optional=True) is None:
            _docker("pull", ref, timeout=600)


def _host_groups() -> tuple[int, int]:
    import grp

    gids = []
    for name in ("ownmesh-http", "ownmesh-egress"):
        try:
            group = grp.getgrnam(name)
        except KeyError:
            if subprocess.run(["groupadd", "--system", name], capture_output=True).returncode:
                raise _invalid(f"cannot create system group {name}")
            group = grp.getgrnam(name)
        if group.gr_gid == 0 or group.gr_gid in gids:
            raise _invalid("use distinct non-root OwnMesh groups")
        gids.append(group.gr_gid)
    return gids[0], gids[1]


def _runtime_dirs(http: int, egress: int) -> None:
    # Do not overwrite a host's existing boot policy.
    template = repo_root() / "deploy" / "scripts" / "ownmesh-runtime.conf"
    text = template.read_text(encoding="utf-8").replace("21001", str(http)).replace("21002", str(egress))
    if TMPFILES.exists() or TMPFILES.is_symlink():
        if _read_regular_text(TMPFILES) != text:
            raise _invalid("existing tmpfiles rules differ. Review /etc/tmpfiles.d/ownmesh.conf")
    else:
        with TMPFILES.open("x", encoding="utf-8") as out:
            out.write(text)


def _resume(root: Path, dep: dict, refs: dict[str, str]) -> bool:
    if root.is_symlink() or (root / "config").is_symlink() or (root / ".ownmesh-restore.json").exists():
        raise _invalid("cannot install into linked or quarantined state")
    if not root.exists() or not any(root.iterdir()):
        return False
    cfg = root / "config"
    try:
        _validate_config_tree(cfg)
        for directory in ("secrets/caddy", "volumes/auth-secrets", "volumes/control-data",
                          "volumes/headscale-data", "volumes/overlay-state"):
            _assert_no_link_components(root / directory)
        stored = json.loads(_read_regular_text(cfg / "deployment.lock.json"))
        env = _parse_env(_read_regular_text(cfg / ".env"))
        if (not isinstance(stored, dict) or stored.get("profile") != "single-host"
                or stored.get("images") != refs or any(env.get(k) != v for k, v in refs.items())
                or (cfg / "deployment.toml").is_symlink() or load_deployment(cfg / "deployment.toml") != dep
                or not (root / "volumes/auth-secrets/admin.verifier").is_file()):
            raise ValueError
    except (ValueError, MeshctlError, OSError) as exc:
        raise _invalid("state is incomplete or differs from this install. Inspect it with meshctl doctor, "
                       "do not overwrite or remove it") from exc
    current = first_boot(config_path=cfg / "deployment.toml", apply=False)["current"]
    if current["rendered_identity"]["adopted"]:
        for rel in ("volumes/control-data/control.db", "volumes/headscale-data/state.sqlite"):
            db = root / rel
            if db.is_symlink() or not db.is_file() or db.stat().st_size == 0:
                raise _invalid(f"missing or unsafe {rel} on an enrolled host. Restore from backup first")
    checksums = stored.get("files")
    required = {".env", "control.toml", "caddy/caddy.json", "headscale/config.yaml",
                "egress/egress-ctl.toml", "compose/compose.single-host.yml"}
    if not isinstance(checksums, dict) or not required <= checksums.keys() <= _allowed_config_paths()[1]:
        raise _invalid("incomplete or unknown deployment lock entries")
    # first-boot records its pending render before replacing any files. Only
    # changes named by this interrupted operation may predate the new lock.
    pending = (current["pending_reload"] or {}).get("files", [])
    for rel, digest in checksums.items():
        path = cfg / rel
        if not path.is_file() or (sha256_hex(path.read_bytes()) != digest and rel not in pending):
            raise _invalid(f"changed or missing config/{rel}. Review the local change before retrying")
    return True


def up(*, domain: str, email: str, image_lock: Path | None, dns_file: Path | None,
       apply: bool, allow_unsigned: bool, password_stdin: bool) -> dict:
    dep = single_host(domain, email)
    root = STATE
    cfg = root / "config"
    lock = load_image_lock(image_lock)
    errors = validate_image_lock(lock)
    if errors:
        raise _invalid("invalid image lock. Check all five repository names and pinned digests")
    refs = image_refs(lock)
    report = {
        "mode": "plan", "config": (cfg / "deployment.toml").as_posix(),
        "admin": "https://" + dep["instance"]["admin_host"],
        "public_dns": [dep["instance"][k] for k in ("portal_host", "headscale_host")],
        "images": lock.get("status"), "egress": "not started",
    }
    if dns_file is not None and not apply:
        parse_acme_dns_input(_read_regular_text(dns_file, max_bytes=65536))
    if not apply:
        bootstrap(deployment=dep, state_root=root, with_egress=True, image_lock_path=image_lock)
        return report

    if not is_root() or sys.platform != "linux":
        raise _invalid("run --apply as root on the target Linux server")
    if domain.endswith((".test", ".invalid", ".example", ".localhost")):
        raise _invalid("public ACME needs a real domain")
    if image_lock is None or lock.get("resolved") is not True or lock.get("status") not in ("release", "release-unsigned"):
        raise _invalid("provide a resolved --image-lock from a matching build")
    if lock["status"] == "release-unsigned" and not allow_unsigned:
        raise _invalid("unsigned images require explicit --allow-unsigned after manual verification")
    if any(ref.startswith("-") or ":" in ref.split("@")[0].rsplit("/", 1)[-1] for ref in refs.values()):
        raise _invalid("use image repository names without tags")
    resume = _resume(root, dep, refs)
    installed = root / "secrets/caddy/acme-dns.env"
    existing = _read_regular_text(installed, max_bytes=65536) if resume else ""
    configured = any(line and not line.startswith("#") for line in existing.splitlines())
    if not configured and dns_file is None:
        raise _invalid("provide --dns-file with private RFC 2136 credentials")
    dns = _read_regular_text(dns_file, max_bytes=65536) if dns_file else existing
    values = parse_acme_dns_input(dns)
    if configured and parse_acme_dns_input(existing) != values:
        raise _invalid("DNS credentials differ. Use meshctl secret set acme-dns for a deliberate change")
    if not resume:
        bootstrap(deployment=dep, state_root=root, with_egress=True, image_lock_path=image_lock)
        password = _resolve_admin_password(None, None, password_stdin, allow_missing=False)
        if not password or len(password.strip()) < MIN_ADMIN_PASSWORD_LEN:
            raise _invalid(f"use an admin password of at least {MIN_ADMIN_PASSWORD_LEN} characters")
    _prepare_host(refs)
    http, egress = _host_groups()
    if resume:
        env = _parse_env(_read_regular_text(cfg / ".env"))
        if (str(http), str(egress)) != (env.get("MESH_HTTP_GID"), env.get("MESH_EGRESS_GID")):
            raise _invalid("installed groups differ from the rendered GIDs")
    _runtime_dirs(http, egress)
    if not resume:
        bootstrap(deployment=dep, state_root=root, with_egress=True, apply=True,
                  http_gid=http, egress_gid=egress, manage_groups=False,
                  admin_password=password, image_lock_path=image_lock)
        write_config_file(cfg, "deployment.toml", toml_dumps(dep).encode())
    if not configured:
        set_acme_dns_env(root, dns)
    boot = first_boot(config_path=cfg / "deployment.toml", apply=True)
    report.update(mode="applied", resumed=resume, address=boot["adopted"]["ipv4"],
                  warnings=boot["warnings"])
    return report
