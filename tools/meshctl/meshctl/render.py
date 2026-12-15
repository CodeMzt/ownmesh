"""Render deployment.toml into the complete non-secret runtime + Compose bundle."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from . import __version__
from .caddy import check_caddy_config, headscale_allowlist_document, render_caddy
from .compose_render import check_compose_project, compose_files
from .config import (
    DEFAULT_EGRESS_GID,
    DEFAULT_HTTP_GID,
    Issue,
    deployment_lock_digest,
    error,
    render_control_toml,
    toml_dumps,
    validate_control_data,
    validate_deployment_data,
    warning,
)
from .services import (
    ADOPTED_OVERLAY_PLACEHOLDER,
    NODE_ID_PLACEHOLDER,
    check_egress_plan,
    egress_ctl_config,
    egress_proxy_config,
    firewall_matrix,
    render_headscale_yaml,
    render_overlay_join_template,
)
from .util import MeshctlError, json_dumps_pretty, repo_root, sha256_hex

DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
IMAGE_ENV_KEYS = {
    "control": "MESH_IMAGE_CONTROL",
    "egress": "MESH_IMAGE_EGRESS",
    "caddy": "MESH_IMAGE_CADDY",
    "headscale": "MESH_IMAGE_HEADSCALE",
    "overlay": "MESH_IMAGE_OVERLAY",
}


def default_image_lock_path() -> Path:
    return repo_root() / "deploy" / "images.lock.example.toml"


def load_image_lock(path: Path | None = None) -> dict[str, Any]:
    import tomllib

    path = Path(path) if path else default_image_lock_path()
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise MeshctlError(f"cannot read image lock {path}: {exc}", code="CFG060", exit_code=2) from exc
    except tomllib.TOMLDecodeError as exc:
        raise MeshctlError(f"invalid image lock {path}: {exc}", code="CFG060", exit_code=2) from exc
    data["_path"] = path.as_posix()
    return data


def validate_image_lock(lock: dict[str, Any]) -> list[Issue]:
    issues: list[Issue] = []
    images = lock.get("images")
    if not isinstance(images, dict):
        return [error("CFG061", "images.lock", "missing [images] table", "see deploy/images.lock.example.toml")]
    for key in IMAGE_ENV_KEYS:
        entry = images.get(key)
        if not isinstance(entry, dict):
            issues.append(error("CFG061", f"images.lock.images.{key}", "missing image entry", "define ref and digest"))
            continue
        ref = entry.get("ref", "")
        digest = entry.get("digest", "")
        if not isinstance(ref, str) or not ref or ":latest" in ref or "@sha256:" in ref or " " in ref:
            issues.append(error("CFG062", f"images.lock.images.{key}.ref", f"invalid or unpinned image reference {ref!r}", "use repository name without tag; digest is recorded separately"))
        if not DIGEST_RE.fullmatch(str(digest)):
            issues.append(error("CFG062", f"images.lock.images.{key}.digest", f"digest {digest!r} is not sha256:<64 lowercase hex>", "pin the real image digest before release"))
    return issues


def image_refs(lock: dict[str, Any]) -> dict[str, str]:
    refs: dict[str, str] = {}
    for key, env_key in IMAGE_ENV_KEYS.items():
        entry = lock["images"][key]
        refs[env_key] = f"{entry['ref']}@{entry['digest']}"
    return refs


def _existing_gids(out_dir: Path | None) -> tuple[int | None, int | None, bool]:
    """Read GIDs from an existing generated .env; hand-edited files are discarded (flagged) via deployment.lock.json."""
    if not out_dir:
        return None, None, False
    env = Path(out_dir) / ".env"
    if not env.exists():
        return None, None, False
    raw = env.read_bytes()
    lock_path = Path(out_dir) / "deployment.lock.json"
    if lock_path.exists():
        try:
            lock_doc = json.loads(lock_path.read_text(encoding="utf-8"))
            recorded = (lock_doc.get("files") or {}).get(".env")
            if recorded and recorded != sha256_hex(raw):
                gids = lock_doc.get("gids") or {}
                try:
                    return int(gids.get("http")), int(gids.get("egress")), True
                except (TypeError, ValueError):
                    return None, None, True
        except (OSError, json.JSONDecodeError):
            pass
    values: dict[str, str] = {}
    for line in raw.decode("utf-8", errors="replace").splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            k, v = line.split("=", 1)
            values[k.strip()] = v.strip()

    def _int(k: str) -> int | None:
        try:
            return int(values.get(k, ""))
        except ValueError:
            return None

    return _int("MESH_HTTP_GID"), _int("MESH_EGRESS_GID"), False


@dataclass
class RenderResult:
    files: dict[str, str] = field(default_factory=dict)
    control: dict[str, Any] = field(default_factory=dict)
    warnings: list[Issue] = field(default_factory=list)
    issues: list[Issue] = field(default_factory=list)
    env: dict[str, str] = field(default_factory=dict)
    lock_digest: str = ""
    firewall: dict[str, str] = field(default_factory=dict)


# Deliberately invalid nft input. Empty files and comment-only placeholders
# pass nft -c, which could be mistaken for a successfully checked policy.
BLOCKED_NFT = "# No firewall policy generated. Do not start egress.\nOWNMESH_EGRESS_FIREWALL_NOT_READY\n"


def _egress_firewall(
    result: RenderResult, ctl_toml: str, *, enabled: bool, adopted: bool,
    binary: Path | None, dns_resolvers: tuple[str, ...], control_ips: tuple[str, ...],
) -> str:
    result.firewall = {"plan": "blocked" if enabled else "disabled", "kernel": "not_checked"}
    if not enabled or result.issues:
        return BLOCKED_NFT
    if not adopted or binary is None:
        result.warnings.append(warning(
            "EGR114", "egress/firewall.nft", "no usable firewall plan. Keep egress stopped",
            "supply the adopted identity and --egress-ctl-bin with an absolute path to a trusted egress-ctl",
        ))
        return BLOCKED_NFT

    # Never auto-execute a program found via the deployment file or PATH.
    if not binary.is_absolute() or not binary.is_file() or binary.suffix.lower() in (".cmd", ".bat"):
        result.issues.append(error("EGR115", "egress-ctl-bin", "invalid executable", "supply an absolute path to the egress-ctl binary"))
        return BLOCKED_NFT
    try:
        with tempfile.TemporaryDirectory(prefix="ownmesh-firewall-") as tmp:
            ctl_file = Path(tmp) / "egress-ctl.toml"
            ctl_file.write_bytes(ctl_toml.encode("utf-8"))
            args = [str(binary), "--config", str(ctl_file), "--print-firewall-plan", "nft"]
            for resolver in dns_resolvers:
                args.extend(["--dns-resolver", resolver])
            for address in control_ips:
                args.extend(["--control-overlay-ip", address])
            proc = subprocess.run(
                args, cwd=tmp, env={k: os.environ[k] for k in ("SYSTEMROOT", "TEMP", "TMP") if k in os.environ},
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                check=True, timeout=10,
            )
            nft = proc.stdout.decode("utf-8")
    except (OSError, UnicodeError, subprocess.SubprocessError):
        result.issues.append(error(
            "EGR115", "egress/firewall.nft", "egress-ctl could not generate an nft plan",
            "check the agent build and address inputs. Split deployment requires --control-overlay-ip and --dns-resolver",
        ))
        return BLOCKED_NFT
    if not nft.startswith("#!/usr/sbin/nft -f\n# OwnMesh egress per-UID OUTPUT policy,") or "table inet ownmesh_egress {" not in nft:
        result.issues.append(error("EGR115", "egress/firewall.nft", "unsupported generator output", "use egress-ctl from the same build"))
        return BLOCKED_NFT
    result.firewall.update(plan="rendered", sha256=sha256_hex(proc.stdout))
    return nft


def _existing_egress_identity(out_dir: Path | None, profile: str, digest: str) -> tuple[str | None, str | None, str | None]:
    """Reuse a complete binding only for the same deployment and unedited generated file."""
    import tomllib

    empty = (None, None, None)
    if not out_dir:
        return empty
    rel = "egress/egress-ctl.toml"
    try:
        lock = json.loads((out_dir / "deployment.lock.json").read_text(encoding="utf-8"))
        if lock["profile"] != profile or lock["deployment_lock"] != digest:
            return empty
        raw = (out_dir / rel).read_bytes()
        if lock["files"][rel] != sha256_hex(raw):
            return empty
        node = tomllib.loads(raw.decode("utf-8"))["egress"]
        if node["node_id"] != NODE_ID_PLACEHOLDER:
            return node["node_id"], node["overlay_ipv4"], node.get("overlay_ipv6")
    except (OSError, ValueError, TypeError, KeyError):
        pass
    return empty


def render_all(
    dep: dict[str, Any],
    *,
    profile: str = "single-host",
    image_lock: dict[str, Any] | None = None,
    http_gid: int | None = None,
    egress_gid: int | None = None,
    egress_node_id: str | None = None,
    adopted_overlay_ipv4: str | None = None,
    adopted_overlay_ipv6: str | None = None,
    egress_ctl_bin: Path | None = None,
    dns_resolvers: tuple[str, ...] = (),
    control_ips: tuple[str, ...] = (),
    out_dir: Path | None = None,
) -> RenderResult:
    result = RenderResult()
    lock = image_lock if image_lock is not None else load_image_lock()
    lock_issues = validate_image_lock(lock)
    result.issues.extend(lock_issues)
    if lock.get("resolved") is not True or lock.get("status") != "release":
        result.warnings.append(
            warning(
                "CFG092",
                "images.lock",
                f"image lock {lock.get('_path', '<inline>')} has status={lock.get('status')!r} resolved={lock.get('resolved')!r}: digests are synthetic placeholders",
                "replace with real digests from the signed release manifest before deploying",
            )
        )

    control_toml, control = render_control_toml(dep)
    result.control = control
    result.issues.extend(validate_control_data(control))

    caddy = render_caddy(dep)
    result.issues.extend(check_caddy_config(caddy, dep))

    old_http, old_egress, env_hand_edited = _existing_gids(out_dir)
    if env_hand_edited:
        result.warnings.append(warning("CFG095", ".env", "existing .env does not match deployment.lock.json (hand edit detected); edits were discarded and regenerated", "edit deployment.toml and re-render instead of editing .env"))
    if http_gid is None:
        http_gid = old_http
    if egress_gid is None:
        egress_gid = old_egress
    if http_gid is None:
        http_gid = DEFAULT_HTTP_GID
        result.warnings.append(warning("CFG091", "MESH_HTTP_GID", f"ownmesh-http GID not supplied; using skeleton default {http_gid}", "allocate the group on the host and pass --http-gid (render preserves existing .env values)"))
    if egress_gid is None:
        egress_gid = DEFAULT_EGRESS_GID
        result.warnings.append(warning("CFG091", "MESH_EGRESS_GID", f"ownmesh-egress GID not supplied; using skeleton default {egress_gid}", "allocate the group on the host and pass --egress-gid (render preserves existing .env values)"))
    if not (1 <= int(http_gid) <= 2**31 - 1) or not (1 <= int(egress_gid) <= 2**31 - 1) or http_gid == egress_gid:
        result.issues.append(error("CFG093", "gids", "group GIDs must be distinct positive integers", "allocate ownmesh-http and ownmesh-egress GIDs at install"))

    lock_digest = deployment_lock_digest(dep)
    result.lock_digest = lock_digest
    refs = image_refs(lock) if not lock_issues else {}
    state_root = dep.get("paths", {}).get("state_root", "/srv/ownmesh")
    inst = dep.get("instance", {})
    domain = inst.get("domain", "example.test")
    env = {
        "MESH_PROFILE": profile,
        "MESH_STATE_ROOT": state_root,
        "MESH_PORTAL_HOST": inst.get("portal_host", f"mesh.{domain}"),
        "MESH_HEADSCALE_HOST": inst.get("headscale_host", f"hs.{domain}"),
        "MESH_ADMIN_HOST": inst.get("admin_host", f"admin.{domain}"),
        "MESH_INTERNAL_HOST": inst.get("internal_host", f"internal.{domain}"),
        "MESH_EGRESS_HOST": inst.get("egress_host", f"egress.{domain}"),
        "MESH_HTTP_PORT": str(dep.get("ports", {}).get("http", 80)),
        "MESH_HTTPS_PORT": str(dep.get("ports", {}).get("https", 443)),
        "MESH_HY2_UDP_PORT": str(dep.get("ports", {}).get("hy2_udp", 443)),
        "MESH_HTTP_GID": str(http_gid),
        "MESH_EGRESS_GID": str(egress_gid),
        "MESH_DEPLOY_LOCK": lock_digest,
        "MESH_LOCK_IMAGE_STATUS": str(lock.get("status", "unknown")),
        **refs,
    }
    env_lines = [
        "# OwnMesh generated .env — DO NOT EDIT (meshctl config render overwrites; hand edits are discarded and flagged by validate).",
        "# Secret-free: profile, state root, digest-pinned image references, hostnames/ports, group GIDs, deployment lock hash.",
    ]
    for key, value in env.items():
        env_lines.append(f"{key}={value}")
    env_text = "\n".join(env_lines) + "\n"

    if egress_node_id is None and adopted_overlay_ipv4 is None and adopted_overlay_ipv6 is None:
        egress_node_id, adopted_overlay_ipv4, adopted_overlay_ipv6 = _existing_egress_identity(out_dir, profile, lock_digest)
    if egress_node_id is None and adopted_overlay_ipv4 is None and adopted_overlay_ipv6 is None:
        if profile != "control" and dep.get("features", {}).get("egress"):
            result.warnings.append(warning(
                "EGR111", "egress", "egress configs are templates and cannot start until Headscale assigns the node identity",
                "re-render with --egress-node-id and --adopted-overlay-ipv4, plus --adopted-overlay-ipv6 if assigned",
            ))
        egress_node_id, adopted_overlay_ipv4 = NODE_ID_PLACEHOLDER, ADOPTED_OVERLAY_PLACEHOLDER
    if dep.get("features", {}).get("egress"):
        if dep.get("egress", {}).get("tls_mode") == "acme":
            result.issues.append(error("EGR112", "egress.tls_mode", "the current egress agent cannot issue ACME certificates", "use pinned-self-signed"))
        if dep.get("traffic", {}).get("quota_bytes"):
            result.warnings.append(warning("EGR113", "traffic.quota_bytes", "quota reporting is not supported by the egress agent yet", "do not rely on quota enforcement"))
    proxy_cfg = egress_proxy_config(dep, egress_gid=egress_gid, overlay_ipv4=adopted_overlay_ipv4 or "")
    ctl_cfg = egress_ctl_config(
        dep, profile=profile, egress_gid=egress_gid, node_id=egress_node_id or "",
        overlay_ipv4=adopted_overlay_ipv4 or "", overlay_ipv6=adopted_overlay_ipv6,
    )
    matrix = firewall_matrix(dep, profile=profile, dns_resolvers=dns_resolvers, control_ips=control_ips)
    result.issues.extend(check_egress_plan(proxy_cfg, ctl_cfg, matrix))
    ctl_toml = toml_dumps(ctl_cfg, header_comment="egress-ctl runtime config — non-secret; UID 10003. Token values live only in read-only secret files.")
    nft = _egress_firewall(
        result, ctl_toml, enabled=profile != "control" and bool(dep.get("features", {}).get("egress")),
        adopted=egress_node_id != NODE_ID_PLACEHOLDER, binary=egress_ctl_bin, dns_resolvers=dns_resolvers,
        control_ips=control_ips,
    )
    matrix["firewall"] = result.firewall
    allowlist = headscale_allowlist_document()

    files: dict[str, str] = {
        "control.toml": control_toml,
        "caddy/caddy.json": json_dumps_pretty(caddy),
        "headscale/config.yaml": render_headscale_yaml(dep),
        "headscale/allowlist.json": json_dumps_pretty(allowlist),
        "egress/egress-proxy.toml": toml_dumps(proxy_cfg, header_comment="egress-proxy runtime config — non-secret; UID 10002, no control/service/metrics tokens. Re-render with the adopted Headscale identity before starting."),
        "egress/egress-ctl.toml": ctl_toml,
        "egress/firewall-matrix.json": json_dumps_pretty(matrix),
        "egress/firewall.nft": nft,
        "overlay/join.template.json": json_dumps_pretty(render_overlay_join_template(dep)),
        ".env": env_text,
    }
    for name, text in compose_files().items():
        # Validate the generated Compose YAML and invariant checks before writing.
        parsed = yaml.safe_load(text)
        expected = {
            "compose.single-host.yml": {"migrate", "headscale", "control-plane", "caddy", "overlay-client", "egress-ctl", "egress-proxy"},
            "compose.split-control.yml": {"migrate", "headscale", "control-plane", "caddy", "overlay-client"},
            "compose.split-egress.yml": {"overlay-client", "egress-ctl", "egress-proxy"},
        }[name]
        for problem in check_compose_project(parsed, expected_services=expected):
            result.issues.append(error("CFG070", f"compose/{name}", problem, "fix the compose renderer/template"))
        files[f"compose/{name}"] = text

    # YAML syntax validation of every YAML artifact (Headscale, Compose).
    try:
        headscale_doc = yaml.safe_load(files["headscale/config.yaml"])
        assert isinstance(headscale_doc, dict)
    except Exception as exc:  # noqa: BLE001
        result.issues.append(error("CFG071", "headscale/config.yaml", f"rendered YAML is invalid: {exc}", "fix the renderer"))
    try:
        json.loads(files["caddy/caddy.json"])
        json.loads(files["egress/firewall-matrix.json"])
        json.loads(files["headscale/allowlist.json"])
        json.loads(files["overlay/join.template.json"])
    except json.JSONDecodeError as exc:
        result.issues.append(error("CFG072", "render", f"rendered JSON is invalid: {exc}", "fix the renderer"))

    lock_doc = {
        "schema": 1,
        "deployment_lock": lock_digest,
        "generated_by": f"meshctl {__version__}",
        "profile": profile,
        "image_lock": {"path": lock.get("_path"), "status": lock.get("status"), "resolved": lock.get("resolved")},
        "images": refs,
        "gids": {"http": int(http_gid), "egress": int(egress_gid)},
        "control_schema": 1,
        "egress_firewall": result.firewall,
        "files": {name: sha256_hex(text.encode("utf-8")) for name, text in sorted(files.items())},
        "warnings": [i.to_dict() for i in result.warnings],
    }
    files["deployment.lock.json"] = json_dumps_pretty(lock_doc)
    result.env = env
    result.files = files
    return result


def write_render(result: RenderResult, out_dir: Path) -> list[Path]:
    out_dir = Path(out_dir)
    written: list[Path] = []
    for rel, text in sorted(result.files.items()):
        target = out_dir / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(text.encode("utf-8"))
        written.append(target)
    report = {
        "schema": 1,
        "profile": result.env.get("MESH_PROFILE"),
        "deployment_lock": result.lock_digest,
        "errors": [i.to_dict() for i in result.issues],
        "warnings": [i.to_dict() for i in result.warnings],
        "control_egress_pending": True,
        "egress_firewall": result.firewall,
    }
    report_path = out_dir / "render-report.json"
    report_path.write_bytes(json_dumps_pretty(report).encode("utf-8"))
    written.append(report_path)
    return written


def _docker_compose_config(compose_dir: Path) -> Issue | None:
    """Run `docker compose config --quiet` when Docker Compose is available; otherwise skip."""
    docker = shutil.which("docker")
    if not docker:
        return warning("CFG090", "compose", "docker not found; skipped `docker compose config --quiet` (YAML syntax + invariants were checked in-process)", "run on a Linux host with Docker Engine 27+/Compose v2.29+")
    try:
        proc = subprocess.run(
            [docker, "compose", "--env-file", str(compose_dir / ".env"), "-f", str(compose_dir / "compose" / "compose.single-host.yml"), "config", "--quiet"],
            capture_output=True,
            text=True,
            timeout=30,
            cwd=str(compose_dir),
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return warning("CFG090", "compose", f"docker compose config could not run: {exc}", "verify on a Linux host with Docker Compose v2.29+")
    if proc.returncode != 0:
        return error("CFG094", "compose", f"docker compose config --quiet failed: {proc.stderr.strip()[:400]}", "fix the rendered compose project")
    return None


def strict_validate_with_render(
    dep: dict[str, Any],
    *,
    profile: str = "single-host",
    image_lock_path: Path | None = None,
    out_dir: Path | None = None,
    run_compose: bool = True,
) -> list[Issue]:
    issues = validate_deployment_data(dep, strict=True, profile=profile)
    if any(i.severity == "error" for i in issues):
        return issues
    try:
        lock = load_image_lock(image_lock_path)
    except MeshctlError as exc:
        return issues + [error(exc.code, "images.lock", exc.message, exc.hint)]
    result = render_all(dep, profile=profile, image_lock=lock, out_dir=out_dir)
    issues.extend(result.issues)
    issues.extend(result.warnings)
    if run_compose and not any(i.severity == "error" for i in issues):
        if out_dir is None:
            with tempfile.TemporaryDirectory(prefix="ownmesh-validate-") as tmp:
                write_render(result, Path(tmp))
                issue = _docker_compose_config(Path(tmp))
                if issue:
                    issues.append(issue)
        else:
            issue = _docker_compose_config(Path(out_dir))
            if issue:
                issues.append(issue)
    return issues
