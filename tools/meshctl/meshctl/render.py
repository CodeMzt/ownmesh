"""Render deployment.toml into the complete non-secret runtime + Compose bundle."""

from __future__ import annotations

import json
import os
import re
import secrets
import shutil
import stat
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
    FIXED_UIDS,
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
    stun_ingress_notice,
)
from .util import (
    IS_WINDOWS,
    MeshctlError,
    is_root,
    json_dumps_pretty,
    repo_root,
    sha256_hex,
)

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
SPLIT_FIREWALL_DROPIN_DIR = "egress/ownmesh-firewall@.service.d"
SPLIT_FIREWALL_DROPIN_REL = f"{SPLIT_FIREWALL_DROPIN_DIR}/split.conf"
_SYSTEMD_UNQUOTED_RE = re.compile(r"^[A-Za-z0-9_./:@=+,[\]~-]+$")
_OPTIONAL_RENDER_DIRS = frozenset({SPLIT_FIREWALL_DROPIN_DIR})


def _format_systemd_arg(value: str | os.PathLike[str], label: str) -> str:
    """Validate and safely format one argument for a systemd ExecStart line."""
    text = os.fspath(value)
    if not isinstance(text, str) or not text:
        raise ValueError(f"{label} must be a non-empty string")
    for ch in text:
        code = ord(ch)
        if code < 0x20 or 0x7F <= code <= 0x9F or ch.isspace():
            raise ValueError(f"{label} must not contain whitespace or control characters")
    if _SYSTEMD_UNQUOTED_RE.fullmatch(text):
        return text
    escaped = text.replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%").replace("$", "$$")
    return f'"{escaped}"'


def _is_target_abs_path(text: str) -> bool:
    return text.startswith("/") or (IS_WINDOWS and Path(text).is_absolute())


def render_split_firewall_dropin(
    *,
    egress_ctl_bin: str | os.PathLike[str],
    ctl_config: str | os.PathLike[str],
    proxy_config: str | os.PathLike[str],
    dns_resolvers: tuple[str, ...] | list[str],
    control_ips: tuple[str, ...] | list[str],
) -> str:
    """Render the non-secret systemd drop-in for split egress firewall attestation."""
    import ipaddress

    bin_text = os.fspath(egress_ctl_bin)
    ctl_text = os.fspath(ctl_config)
    proxy_text = os.fspath(proxy_config)
    for raw, label in (
        (bin_text, "egress_ctl_bin"),
        (ctl_text, "ctl_config"),
        (proxy_text, "proxy_config"),
    ):
        _format_systemd_arg(raw, label)
        if not _is_target_abs_path(raw):
            raise ValueError(f"{label} must be an absolute path")
    resolvers = tuple(dns_resolvers)
    ips = tuple(control_ips)
    if not resolvers:
        raise ValueError("split firewall drop-in requires at least one dns_resolver")
    if not ips:
        raise ValueError("split firewall drop-in requires at least one control_overlay_ip")
    args = [
        _format_systemd_arg(bin_text, "egress_ctl_bin"),
        "--config",
        _format_systemd_arg(ctl_text, "ctl_config"),
        "--attest-firewall",
        _format_systemd_arg(proxy_text, "proxy_config"),
    ]
    for resolver in resolvers:
        args.extend(["--dns-resolver", _format_systemd_arg(resolver, "dns_resolver")])
    for address in ips:
        formatted = _format_systemd_arg(address, "control_overlay_ip")
        if "%" in address:
            raise ValueError("control_overlay_ip must not contain a zone identifier")
        try:
            parsed = ipaddress.ip_address(address)
        except ValueError as exc:
            raise ValueError(f"invalid control_overlay_ip: {address!r}") from exc
        if str(parsed) != address:
            raise ValueError(f"control_overlay_ip must be canonical: {address!r}")
        args.extend(["--control-overlay-ip", formatted])
    return "[Service]\nExecStart=\nExecStart=" + " ".join(args) + "\n"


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
    lock_status = lock.get("status")
    lock_resolved = lock.get("resolved")
    if lock_resolved is not True or lock_status != "release":
        if not isinstance(lock_status, str) or "synthetic" in lock_status.lower():
            cfg092_message = (
                f"image lock {lock.get('_path', '<inline>')} has status={lock.get('status')!r} "
                f"resolved={lock.get('resolved')!r}: digests are synthetic placeholders"
            )
            cfg092_hint = "replace with real digests from the signed release manifest before deploying"
        elif lock_resolved is True and lock_status == "release-unsigned":
            cfg092_message = (
                f"image lock {lock.get('_path', '<inline>')} has status={lock_status!r} "
                f"resolved={lock_resolved!r}: unsigned release lock; "
                "digests are not a signed release manifest"
            )
            cfg092_hint = (
                "verify the pinned GHCR digests against the unsigned release manifest and reviewed "
                "rebuild comparison, and complete release signing before production deployment"
            )
        else:
            cfg092_message = (
                f"image lock {lock.get('_path', '<inline>')} has status={lock_status!r} "
                f"resolved={lock_resolved!r}: image lock is unsigned/unresolved; "
                "digests are not a signed release manifest"
            )
            cfg092_hint = (
                "verify the pinned digests against the reviewed build and complete release "
                "signing/manifest resolution before production deployment"
            )
        result.warnings.append(
            warning(
                "CFG092",
                "images.lock",
                cfg092_message,
                cfg092_hint,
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
    if notice := stun_ingress_notice(dep, profile):
        result.warnings.append(notice)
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
    if (
        profile == "egress"
        and bool(dep.get("features", {}).get("egress"))
        and result.firewall.get("plan") == "rendered"
        and egress_ctl_bin is not None
    ):
        state_root_base = str(state_root).rstrip("/") or "/"
        try:
            files[SPLIT_FIREWALL_DROPIN_REL] = render_split_firewall_dropin(
                egress_ctl_bin=egress_ctl_bin,
                ctl_config=f"{state_root_base}/config/egress/egress-ctl.toml",
                proxy_config=f"{state_root_base}/config/egress/egress-proxy.toml",
                dns_resolvers=dns_resolvers,
                control_ips=control_ips,
            )
        except ValueError as exc:
            result.issues.append(error(
                "EGR115", SPLIT_FIREWALL_DROPIN_REL, f"cannot render split firewall drop-in: {exc}",
                "remove whitespace or control characters and supply valid absolute paths and network arguments",
            ))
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


_RENDER_PERMISSION_UNSAFE = "CFG096"
_RENDER_PERMISSION_WRITE = "CFG097"


def _is_link_path(path: Path) -> bool:
    try:
        if path.is_symlink():
            return True
        junction = getattr(path, "is_junction", None)
        return bool(junction()) if junction is not None else False
    except OSError:
        return True


def _safe_lstat(path: Path) -> os.stat_result | None:
    try:
        return path.lstat()
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise MeshctlError(
            f"cannot inspect rendered path {path}: {exc}",
            code=_RENDER_PERMISSION_UNSAFE,
            exit_code=1,
        ) from exc


def _parse_gid(value: Any) -> int | None:
    if isinstance(value, bool) or value is None:
        return None
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        return None
    return parsed if 1 <= parsed <= 2**31 - 1 else None


def _read_render_metadata_text(path: Path) -> str | None:
    st = _safe_lstat(path)
    if st is None:
        return None
    if _is_link_path(path) or not stat.S_ISREG(st.st_mode):
        raise MeshctlError(
            f"rendered path must be a regular non-symlink file: {path}",
            code=_RENDER_PERMISSION_UNSAFE,
            exit_code=1,
        )
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise MeshctlError(
            f"cannot read rendered metadata {path}: {exc}",
            code=_RENDER_PERMISSION_UNSAFE,
            exit_code=1,
        ) from exc


def _resolve_render_gids(
    *,
    result: RenderResult | None = None,
    out_dir: Path | None = None,
    http_gid: int | None = None,
    egress_gid: int | None = None,
) -> tuple[int, int]:
    found_http: int | None = None
    found_egress: int | None = None
    if result is not None:
        found_http = _parse_gid(result.env.get("MESH_HTTP_GID"))
        found_egress = _parse_gid(result.env.get("MESH_EGRESS_GID"))
    if out_dir is not None and (found_http is None or found_egress is None):
        lock_text = _read_render_metadata_text(Path(out_dir) / "deployment.lock.json")
        if lock_text is not None:
            try:
                lock_doc = json.loads(lock_text)
                gids = lock_doc.get("gids") if isinstance(lock_doc, dict) else None
                if isinstance(gids, dict):
                    found_http = found_http if found_http is not None else _parse_gid(gids.get("http"))
                    found_egress = found_egress if found_egress is not None else _parse_gid(gids.get("egress"))
            except json.JSONDecodeError:
                pass
        if found_http is None or found_egress is None:
            env_text = _read_render_metadata_text(Path(out_dir) / ".env")
            if env_text is not None:
                env_values: dict[str, str] = {}
                for raw in env_text.splitlines():
                    line = raw.strip()
                    if not line or line.startswith("#") or "=" not in line:
                        continue
                    key, value = line.split("=", 1)
                    env_values[key.strip()] = value.strip()
                found_http = found_http if found_http is not None else _parse_gid(env_values.get("MESH_HTTP_GID"))
                found_egress = found_egress if found_egress is not None else _parse_gid(env_values.get("MESH_EGRESS_GID"))
    resolved_http = found_http if found_http is not None else DEFAULT_HTTP_GID
    resolved_egress = found_egress if found_egress is not None else DEFAULT_EGRESS_GID
    if http_gid is not None:
        resolved_http = _parse_gid(http_gid) or -1
    if egress_gid is not None:
        resolved_egress = _parse_gid(egress_gid) or -1
    if resolved_http <= 0 or resolved_egress <= 0 or resolved_http == resolved_egress:
        raise MeshctlError(
            "rendered config GIDs must be distinct positive integers",
            code="CFG093",
            exit_code=2,
        )
    return int(resolved_http), int(resolved_egress)


def _render_permission_specs(http_gid: int, egress_gid: int) -> dict[str, tuple[int, int, bool]]:
    if http_gid <= 0 or egress_gid <= 0 or http_gid == egress_gid:
        raise MeshctlError("rendered config GIDs must be distinct positive integers", code="CFG093", exit_code=2)
    control_gid = int(FIXED_UIDS["control-plane"][1])
    caddy_gid = int(FIXED_UIDS["caddy"][1])
    headscale_gid = int(FIXED_UIDS["headscale"][1])
    proxy_gid = int(FIXED_UIDS["egress-proxy"][1])
    ctl_gid = int(FIXED_UIDS["egress-ctl"][1])
    # key: relative path ("" = rendered config directory itself) -> (mode, gid, is_dir)
    # Ownership is root (uid 0) on POSIX root; non-root local runs retain ownership and mode bits.
    # Egress shares a directory group for traversal; each TOML is readable only by its primary service GID.
    return {
        "": (0o750, control_gid, True),
        "caddy": (0o750, caddy_gid, True),
        "headscale": (0o750, headscale_gid, True),
        "egress": (0o750, int(egress_gid), True),
        "compose": (0o750, 0, True),
        "overlay": (0o750, 0, True),
        "control.toml": (0o640, control_gid, False),
        "caddy/caddy.json": (0o640, caddy_gid, False),
        "headscale/config.yaml": (0o640, headscale_gid, False),
        "headscale/allowlist.json": (0o640, headscale_gid, False),
        "egress/egress-proxy.toml": (0o640, proxy_gid, False),
        "egress/egress-ctl.toml": (0o640, ctl_gid, False),
        "egress/firewall-matrix.json": (0o640, 0, False),
        "egress/firewall.nft": (0o640, 0, False),
        SPLIT_FIREWALL_DROPIN_DIR: (0o755, 0, True),
        SPLIT_FIREWALL_DROPIN_REL: (0o644, 0, False),
        "overlay/join.template.json": (0o640, 0, False),
        ".env": (0o640, 0, False),
        "deployment.toml": (0o640, 0, False),
        "deployment.lock.json": (0o640, 0, False),
        "render-report.json": (0o640, 0, False),
        "compose/compose.single-host.yml": (0o640, 0, False),
        "compose/compose.split-control.yml": (0o640, 0, False),
        "compose/compose.split-egress.yml": (0o640, 0, False),
    }


def _apply_render_attr(path: Path, mode: int, gid: int, *, is_dir: bool) -> None:
    if IS_WINDOWS:
        return
    owner_uid = 0 if is_root() else None
    owner_gid = gid if owner_uid is not None else None
    try:
        if owner_uid is not None:
            os.chown(path, owner_uid, owner_gid)
        os.chmod(path, mode)
    except OSError as exc:
        raise MeshctlError(
            f"cannot apply rendered tree permissions to {path}: {exc}",
            code=_RENDER_PERMISSION_WRITE,
            exit_code=1,
        ) from exc
    st = _safe_lstat(path)
    if st is None or _is_link_path(path):
        raise MeshctlError(f"rendered target is missing or a link: {path}", code=_RENDER_PERMISSION_UNSAFE, exit_code=1)
    if (is_dir and not stat.S_ISDIR(st.st_mode)) or (not is_dir and not stat.S_ISREG(st.st_mode)):
        raise MeshctlError(f"rendered target type changed: {path}", code=_RENDER_PERMISSION_UNSAFE, exit_code=1)
    if stat.S_IMODE(st.st_mode) != mode:
        raise MeshctlError(f"rendered mode did not apply to {path}", code=_RENDER_PERMISSION_WRITE, exit_code=1)
    if owner_uid is not None and (st.st_uid != 0 or st.st_gid != gid):
        raise MeshctlError(f"rendered ownership did not apply to {path}", code=_RENDER_PERMISSION_WRITE, exit_code=1)


def _is_filesystem_root(path: Path) -> bool:
    try:
        resolved = path.resolve(strict=True)
    except OSError:
        return False
    return resolved == Path(resolved.anchor)


def _prepare_render_root(out_dir: Path) -> bool:
    created = False
    st = _safe_lstat(out_dir)
    if st is None:
        try:
            out_dir.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise MeshctlError(
                f"cannot create rendered output directory {out_dir}: {exc}",
                code=_RENDER_PERMISSION_WRITE,
                exit_code=1,
            ) from exc
        created = True
        st = _safe_lstat(out_dir)
    if st is None or _is_link_path(out_dir) or not stat.S_ISDIR(st.st_mode):
        raise MeshctlError(
            "rendered output directory must be a real directory; symlinks and junctions are rejected",
            code=_RENDER_PERMISSION_UNSAFE,
            exit_code=1,
        )
    if _is_filesystem_root(out_dir):
        raise MeshctlError(
            "refusing to render into the filesystem root directory",
            code=_RENDER_PERMISSION_UNSAFE,
            exit_code=1,
        )
    return created


def _is_managed_render_tree(out_dir: Path) -> bool:
    st = _safe_lstat(out_dir)
    if st is None or _is_link_path(out_dir) or not stat.S_ISDIR(st.st_mode) or _is_filesystem_root(out_dir):
        return False
    lock_path = out_dir / "deployment.lock.json"
    env_path = out_dir / ".env"
    lock_st = _safe_lstat(lock_path)
    env_st = _safe_lstat(env_path)
    if lock_st is None or env_st is None:
        return False
    if (
        _is_link_path(lock_path)
        or _is_link_path(env_path)
        or not stat.S_ISREG(lock_st.st_mode)
        or not stat.S_ISREG(env_st.st_mode)
        or lock_st.st_nlink != 1
        or env_st.st_nlink != 1
    ):
        return False
    try:
        lock_doc = json.loads(lock_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return False
    if not isinstance(lock_doc, dict) or lock_doc.get("schema") != 1:
        return False
    if not isinstance(lock_doc.get("generated_by"), str) or not lock_doc["generated_by"].startswith("meshctl "):
        return False
    if lock_doc.get("profile") not in ("single-host", "control", "egress"):
        return False
    files = lock_doc.get("files")
    if not isinstance(files, dict):
        return False
    required_files = {"control.toml", "caddy/caddy.json", "headscale/config.yaml", "egress/egress-ctl.toml", ".env"}
    if not required_files <= set(files):
        return False
    return isinstance(lock_doc.get("gids"), dict)


def _validate_managed_state_root(state_root: Path, out_dir: Path) -> Path:
    root = Path(state_root)
    root_st = _safe_lstat(root)
    if root_st is None or _is_link_path(root) or not stat.S_ISDIR(root_st.st_mode):
        raise MeshctlError(
            "state root must be a real non-symlink directory before ownership repair",
            code=_RENDER_PERMISSION_UNSAFE,
            exit_code=1,
        )
    if _is_filesystem_root(root):
        raise MeshctlError(
            "refusing to repair permissions on the filesystem root",
            code=_RENDER_PERMISSION_UNSAFE,
            exit_code=1,
        )
    try:
        root_resolved = root.resolve(strict=True)
        out_resolved = out_dir.resolve(strict=True)
    except OSError as exc:
        raise MeshctlError(
            "cannot resolve managed state root",
            code=_RENDER_PERMISSION_UNSAFE,
            exit_code=1,
        ) from exc
    if out_resolved != root_resolved / "config":
        raise MeshctlError(
            "permission repair requires out_dir to be exactly <state_root>/config",
            code=_RENDER_PERMISSION_UNSAFE,
            exit_code=1,
        )
    if not _is_managed_render_tree(out_dir):
        raise MeshctlError(
            "refusing permission repair on an unmanaged render tree",
            code=_RENDER_PERMISSION_UNSAFE,
            exit_code=1,
        )
    for name in ("config", "secrets", "volumes"):
        child = root / name
        child_st = _safe_lstat(child)
        if child_st is None or _is_link_path(child) or not stat.S_ISDIR(child_st.st_mode):
            raise MeshctlError(
                "state root does not match a managed OwnMesh state tree",
                code=_RENDER_PERMISSION_UNSAFE,
                exit_code=1,
            )
    return root


def _preflight_render_tree(out_dir: Path, specs: dict[str, tuple[int, int, bool]]) -> None:
    st = _safe_lstat(out_dir)
    if st is not None and (_is_link_path(out_dir) or not stat.S_ISDIR(st.st_mode)):
        raise MeshctlError(
            "rendered output directory must be a real directory; symlinks and junctions are rejected",
            code=_RENDER_PERMISSION_UNSAFE,
            exit_code=1,
        )
    for rel, (_mode, _gid, is_dir) in specs.items():
        if not rel:
            continue
        parts = rel.split("/")
        current = out_dir
        for index, part in enumerate(parts):
            current = current / part
            component_st = _safe_lstat(current)
            if component_st is None:
                break
            if _is_link_path(current):
                raise MeshctlError(
                    f"rendered target is a symlink or junction: {current}",
                    code=_RENDER_PERMISSION_UNSAFE,
                    exit_code=1,
                )
            expect_dir = index < len(parts) - 1 or is_dir
            if expect_dir and not stat.S_ISDIR(component_st.st_mode):
                raise MeshctlError(
                    f"rendered directory path is not a directory: {current}",
                    code=_RENDER_PERMISSION_UNSAFE,
                    exit_code=1,
                )
            if not expect_dir and not stat.S_ISREG(component_st.st_mode):
                raise MeshctlError(
                    f"rendered file path is not a regular file: {current}",
                    code=_RENDER_PERMISSION_UNSAFE,
                    exit_code=1,
                )
            if not expect_dir and component_st.st_nlink != 1:
                raise MeshctlError(
                    f"refusing to modify hardlinked rendered target: {current}",
                    code=_RENDER_PERMISSION_UNSAFE,
                    exit_code=1,
                )


def _ensure_render_dir(
    out_dir: Path,
    rel: str,
    mode: int,
    gid: int,
    *,
    normalize_existing: bool,
    apply_root: bool = False,
) -> None:
    if not rel:
        if apply_root:
            _apply_render_attr(out_dir, mode, gid, is_dir=True)
        return
    current = out_dir
    for part in rel.split("/"):
        current = current / part
        st = _safe_lstat(current)
        created = False
        if st is None:
            try:
                os.mkdir(current, 0o700)
            except FileExistsError:
                pass
            except OSError as exc:
                raise MeshctlError(
                    f"cannot create rendered directory {current}: {exc}",
                    code=_RENDER_PERMISSION_WRITE,
                    exit_code=1,
                ) from exc
            created = True
            st = _safe_lstat(current)
        if st is None or _is_link_path(current) or not stat.S_ISDIR(st.st_mode):
            raise MeshctlError(
                f"rendered directory is unsafe or not a directory: {current}",
                code=_RENDER_PERMISSION_UNSAFE,
                exit_code=1,
            )
        if created or normalize_existing:
            _apply_render_attr(current, mode, gid, is_dir=True)


def _fsync_render_dir(path: Path) -> None:
    if IS_WINDOWS:
        return
    try:
        fd = os.open(path, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError:
        pass


def _write_render_file_atomic(path: Path, data: bytes, mode: int, gid: int) -> None:
    st = _safe_lstat(path)
    if st is not None and (_is_link_path(path) or not stat.S_ISREG(st.st_mode)):
        raise MeshctlError(
            f"refusing to replace symlink/junction or non-regular rendered target: {path}",
            code=_RENDER_PERMISSION_UNSAFE,
            exit_code=1,
        )
    parent = path.parent
    parent_st = _safe_lstat(parent)
    if parent_st is None or _is_link_path(parent) or not stat.S_ISDIR(parent_st.st_mode):
        raise MeshctlError(
            f"rendered target parent is unsafe: {parent}",
            code=_RENDER_PERMISSION_UNSAFE,
            exit_code=1,
        )
    tmp = parent / f".{path.name}.tmp-{secrets.token_hex(8)}"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = -1
    try:
        fd = os.open(tmp, flags, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fd = -1
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        _apply_render_attr(tmp, mode, gid, is_dir=False)
        os.replace(tmp, path)
        _fsync_render_dir(parent)
    except MeshctlError:
        raise
    except OSError as exc:
        raise MeshctlError(
            f"cannot atomically write rendered file {path}: {exc}",
            code=_RENDER_PERMISSION_WRITE,
            exit_code=1,
        ) from exc
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            if _safe_lstat(tmp) is not None:
                tmp.unlink()
        except (OSError, MeshctlError):
            pass
    final_st = _safe_lstat(path)
    if final_st is None or _is_link_path(path) or not stat.S_ISREG(final_st.st_mode):
        raise MeshctlError(f"rendered target verification failed: {path}", code=_RENDER_PERMISSION_UNSAFE, exit_code=1)
    if not IS_WINDOWS:
        if stat.S_IMODE(final_st.st_mode) != mode:
            raise MeshctlError(f"rendered file mode verification failed: {path}", code=_RENDER_PERMISSION_WRITE, exit_code=1)
        if is_root() and (final_st.st_uid != 0 or final_st.st_gid != gid):
            raise MeshctlError(f"rendered file ownership verification failed: {path}", code=_RENDER_PERMISSION_WRITE, exit_code=1)


def _render_report_text(result: RenderResult) -> str:
    report = {
        "schema": 1,
        "profile": result.env.get("MESH_PROFILE"),
        "deployment_lock": result.lock_digest,
        "errors": [i.to_dict() for i in result.issues],
        "warnings": [i.to_dict() for i in result.warnings],
        "control_egress_pending": True,
        "egress_firewall": result.firewall,
    }
    return json_dumps_pretty(report)


def write_config_file(
    out_dir: Path,
    rel: str,
    data: bytes,
    *,
    http_gid: int | None = None,
    egress_gid: int | None = None,
) -> Path:
    """Safely write one known non-secret config file with deterministic service permissions."""
    out_dir = Path(out_dir)
    http, egress = _resolve_render_gids(out_dir=out_dir, http_gid=http_gid, egress_gid=egress_gid)
    specs = _render_permission_specs(http, egress)
    if rel not in specs or specs[rel][2]:
        raise MeshctlError(f"no rendered-file permission spec for {rel}", code=_RENDER_PERMISSION_UNSAFE, exit_code=1)
    root_created = _prepare_render_root(out_dir)
    _preflight_render_tree(out_dir, specs)
    if "/" in rel:
        parent_rel = rel.rsplit("/", 1)[0]
        mode, gid, _ = specs[""]
        _ensure_render_dir(out_dir, "", mode, gid, normalize_existing=False, apply_root=root_created)
        for index in range(1, len(parent_rel.split("/")) + 1):
            sub = "/".join(parent_rel.split("/")[:index])
            sub_mode, sub_gid, sub_is_dir = specs.get(sub, (0o750, 0, True))
            if not sub_is_dir:
                raise MeshctlError(f"invalid rendered parent spec for {rel}", code=_RENDER_PERMISSION_UNSAFE, exit_code=1)
            _ensure_render_dir(out_dir, sub, sub_mode, sub_gid, normalize_existing=False)
    else:
        mode, gid, _ = specs[""]
        _ensure_render_dir(out_dir, "", mode, gid, normalize_existing=False, apply_root=root_created)
    mode, gid, _ = specs[rel]
    target = out_dir / rel
    _write_render_file_atomic(target, data, mode, gid)
    return target


def repair_render_permissions(
    out_dir: Path,
    *,
    state_root: Path | None = None,
    http_gid: int | None = None,
    egress_gid: int | None = None,
) -> None:
    """Normalize existing rendered config modes/ownership without rewriting content (retry-safe, read-only plan-safe caller)."""
    out_dir = Path(out_dir)
    root_st = _safe_lstat(out_dir)
    if root_st is None or _is_link_path(out_dir) or not stat.S_ISDIR(root_st.st_mode):
        raise MeshctlError(
            "rendered config directory must be a real directory; symlinks and junctions are rejected",
            code=_RENDER_PERMISSION_UNSAFE,
            exit_code=1,
        )
    if not _is_managed_render_tree(out_dir):
        raise MeshctlError(
            "refusing permission repair on an unmanaged render tree",
            code=_RENDER_PERMISSION_UNSAFE,
            exit_code=1,
        )
    http, egress = _resolve_render_gids(out_dir=out_dir, http_gid=http_gid, egress_gid=egress_gid)
    specs = _render_permission_specs(http, egress)
    _preflight_render_tree(out_dir, specs)
    managed_root: Path | None = None
    if state_root is not None:
        managed_root = _validate_managed_state_root(Path(state_root), out_dir)
    # All link/hardlink/managed checks succeeded before any ownership or mode change.
    if managed_root is not None:
        _apply_render_attr(managed_root, 0o700, 0, is_dir=True)
    root_mode, root_gid, _ = specs[""]
    _apply_render_attr(out_dir, root_mode, root_gid, is_dir=True)
    for rel, (mode, gid, is_dir) in sorted(specs.items(), key=lambda item: (item[0].count("/"), item[0])):
        if not rel or not is_dir:
            continue
        path = out_dir / rel
        st = _safe_lstat(path)
        if st is None:
            continue
        if _is_link_path(path) or not stat.S_ISDIR(st.st_mode):
            raise MeshctlError(f"rendered directory is unsafe: {path}", code=_RENDER_PERMISSION_UNSAFE, exit_code=1)
        _apply_render_attr(path, mode, gid, is_dir=True)
    for rel, (mode, gid, is_dir) in sorted(specs.items()):
        if not rel or is_dir:
            continue
        path = out_dir / rel
        st = _safe_lstat(path)
        if st is None:
            continue
        if _is_link_path(path) or not stat.S_ISREG(st.st_mode):
            raise MeshctlError(f"rendered file is unsafe: {path}", code=_RENDER_PERMISSION_UNSAFE, exit_code=1)
        _apply_render_attr(path, mode, gid, is_dir=False)


def write_render(result: RenderResult, out_dir: Path) -> list[Path]:
    out_dir = Path(out_dir)
    http_gid, egress_gid = _resolve_render_gids(result=result)
    specs = _render_permission_specs(http_gid, egress_gid)
    root_created = _prepare_render_root(out_dir)
    managed_tree = _is_managed_render_tree(out_dir)
    _preflight_render_tree(out_dir, specs)
    needed_dirs = {
        "/".join(parts[:idx])
        for rel in result.files
        for parts in (rel.split("/"),)
        for idx in range(1, len(parts))
    }
    for rel, (mode, gid, is_dir) in sorted(specs.items(), key=lambda item: (item[0].count("/"), item[0])):
        if is_dir:
            if rel in _OPTIONAL_RENDER_DIRS and rel not in needed_dirs:
                continue
            if not rel:
                _ensure_render_dir(
                    out_dir,
                    rel,
                    mode,
                    gid,
                    normalize_existing=managed_tree,
                    apply_root=root_created or managed_tree,
                )
            else:
                _ensure_render_dir(out_dir, rel, mode, gid, normalize_existing=managed_tree)
    written: list[Path] = []
    for rel, text in sorted(result.files.items()):
        if rel not in specs or specs[rel][2]:
            raise MeshctlError(
                f"rendered output {rel} has no safe permission specification",
                code=_RENDER_PERMISSION_UNSAFE,
                exit_code=1,
            )
        mode, gid, _ = specs[rel]
        target = out_dir / rel
        _write_render_file_atomic(target, text.encode("utf-8"), mode, gid)
        written.append(target)
    mode, gid, _ = specs["render-report.json"]
    report_path = out_dir / "render-report.json"
    _write_render_file_atomic(report_path, _render_report_text(result).encode("utf-8"), mode, gid)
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
            check=False,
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
