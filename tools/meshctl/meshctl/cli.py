"""meshctl command-line interface (Typer)."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Optional

import typer

from . import __version__
from .util import MeshctlError, print_err, redact, repo_root

app = typer.Typer(
    name="meshctl",
    help="OwnMesh operator CLI: up, config validate/render, bootstrap, keys, backup/restore, host-agent pins, doctor.",
    add_completion=False,
    no_args_is_help=True,
    pretty_exceptions_enable=False,
)
config_app = typer.Typer(help="Validate/render deployment.toml and generate config skeletons.", no_args_is_help=True)
keys_app = typer.Typer(help="Inspect and rotate deployment keys (host-side file/plan helper).", no_args_is_help=True)
backup_app = typer.Typer(help="Host-side backup helper: freeze/quiesce/snapshot, encrypted archives, signed manifests, restore.", no_args_is_help=True)
restore_app = typer.Typer(help="Restore helpers: `restore --quarantine` lifts restore quarantine after reconciliation.", no_args_is_help=False, invoke_without_command=True)
host_agent_app = typer.Typer(help="Host-agent config and policy-key pin helpers.", no_args_is_help=True)
egress_app = typer.Typer(help="Egress helpers (join-token via control loopback ops API).", no_args_is_help=True)
secret_app = typer.Typer(help="Write per-service secret files from stdin without echoing values.", no_args_is_help=True)
device_app = typer.Typer(help="Issue the first device locally. Use the console for subsequent enrollment.", no_args_is_help=True)
target_app = typer.Typer(help="Target admin API client (not available in this M0.5 CLI skeleton yet).", no_args_is_help=True)
app.add_typer(config_app, name="config")
app.add_typer(keys_app, name="keys")
app.add_typer(backup_app, name="backup")
app.add_typer(restore_app, name="restore")
app.add_typer(host_agent_app, name="host-agent")
app.add_typer(egress_app, name="egress")
app.add_typer(secret_app, name="secret")
app.add_typer(device_app, name="device")
app.add_typer(target_app, name="target")

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_USAGE = 2
EXIT_VERIFY = 3
EXIT_FOLLOWUP = 4


def _emit_json(obj: Any) -> None:
    sys.stdout.write(json.dumps(obj, ensure_ascii=False, indent=2) + "\n")


def _fail(exc: MeshctlError) -> None:
    print_err(redact(f"error[{exc.code}] {exc.message}" + (f"; hint: {exc.hint}" if exc.hint else "")))
    raise typer.Exit(exc.exit_code)


def _default_config() -> Path:
    env = Path("deployment.toml")
    if env.exists():
        return env
    return repo_root() / "deploy" / "deployment.example.toml"


def _secrets_dir_from(secrets_dir: Optional[Path], state_root: Optional[Path]) -> Path:
    if secrets_dir:
        return Path(secrets_dir)
    if state_root:
        return Path(state_root) / "secrets"
    return Path("/srv/ownmesh/secrets")


@app.callback(invoke_without_command=True)
def _root(ctx: typer.Context, version: bool = typer.Option(False, "--version", help="Show meshctl version and exit.")) -> None:
    if version:
        typer.echo(f"meshctl {__version__}")
        raise typer.Exit(0)
    if ctx.invoked_subcommand is None:
        typer.echo(ctx.get_help())
        raise typer.Exit(0)


# ===========================================================================
# config
# ===========================================================================

@config_app.command("init")
def config_init(
    out: Path = typer.Option(Path("deployment.example.toml"), "--out", help="Output file (or existing directory, written as deployment.toml inside)."),
    force: bool = typer.Option(False, "--force", help="Overwrite an existing file."),
) -> None:
    """Write a commented deployment.toml example (never overwrites without --force)."""
    target = Path(out)
    if target.is_dir():
        target = target / "deployment.toml"
    if target.exists() and not force:
        _fail(MeshctlError(f"{target} already exists; refusing to overwrite", code="CFG002", hint="choose another --out path or pass --force", exit_code=EXIT_USAGE))
    source = repo_root() / "deploy" / "deployment.example.toml"
    if not source.exists():
        _fail(MeshctlError(f"template not found at {source}", code="CFG003"))
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(source.read_bytes())
    typer.echo(f"wrote {target} (synthetic example.test values; validate with `meshctl config validate --strict --config {target}`)")


@config_app.command("validate")
def config_validate(
    config: Optional[Path] = typer.Option(None, "--config", "-c", help="Path to deployment.toml (default: ./deployment.toml or deploy/deployment.example.toml)."),
    strict: bool = typer.Option(False, "--strict", help="Also check image digests, rendered control/Caddy/Compose invariants and docker compose config when available."),
    profile: str = typer.Option("single-host", "--profile", help="Deployment profile: single-host, control, or egress."),
    json_out: bool = typer.Option(False, "--json", help="Emit machine-readable issues."),
    image_lock: Optional[Path] = typer.Option(None, "--image-lock", help="Image lock TOML (default: deploy/images.lock.example.toml)."),
    no_compose: bool = typer.Option(False, "--no-compose", help="Skip `docker compose config --quiet` even if docker exists."),
) -> None:
    """Validate deployment.toml: schema, unknown/removed keys, semantic and strict render checks."""
    from .config import load_toml_text, validate_deployment_data
    from .render import strict_validate_with_render

    if profile not in ("single-host", "control", "egress"):
        _fail(MeshctlError("--profile must be single-host, control, or egress", code="CFG001", exit_code=EXIT_USAGE))
    path = Path(config) if config else _default_config()
    try:
        raw = Path(path).read_bytes().decode("utf-8")
        dep = load_toml_text(raw)
    except FileNotFoundError:
        _fail(MeshctlError(f"deployment file not found: {path}", code="CFG000", exit_code=EXIT_USAGE))
    except (OSError, UnicodeDecodeError, MeshctlError) as exc:
        if isinstance(exc, MeshctlError):
            _fail(exc)
        _fail(MeshctlError(f"cannot read {path}: {exc}", code="CFG000", exit_code=EXIT_USAGE))
    if strict:
        issues = strict_validate_with_render(dep, profile=profile, image_lock_path=image_lock, run_compose=not no_compose)
    else:
        issues = validate_deployment_data(dep, strict=False, profile=profile)
    errors = [i for i in issues if i.severity == "error"]
    if json_out:
        _emit_json({"ok": not errors, "config": str(path), "profile": profile, "strict": strict, "errors": [i.to_dict() for i in issues if i.severity == "error"], "warnings": [i.to_dict() for i in issues if i.severity != "error"]})
    else:
        for issue in issues:
            print_err(issue.format_text())
        if not issues:
            typer.echo(f"ok: {path} is valid" + (" (strict)" if strict else ""))
        elif not errors:
            typer.echo(f"ok: {path} is valid with {len(issues)} warning(s)")
    if errors:
        raise typer.Exit(EXIT_USAGE)


@config_app.command("render")
def config_render(
    config: Optional[Path] = typer.Option(None, "--config", "-c", help="Path to deployment.toml."),
    out_dir: Path = typer.Option(..., "--out-dir", "-o", help="Directory for rendered non-secret config, Compose copies, .env and lock."),
    profile: str = typer.Option("single-host", "--profile", help="Profile recorded in .env: single-host, control, or egress."),
    image_lock: Optional[Path] = typer.Option(None, "--image-lock", help="Image lock TOML."),
    http_gid: Optional[int] = typer.Option(None, "--http-gid", help="ownmesh-http group GID (preserved from existing .env when omitted)."),
    egress_gid: Optional[int] = typer.Option(None, "--egress-gid", help="ownmesh-egress group GID (preserved from existing .env when omitted)."),
    egress_node_id: Optional[str] = typer.Option(None, "--egress-node-id", help="Headscale node ID of the control node (single host) or egress node (split)."),
    adopted_overlay_ipv4: Optional[str] = typer.Option(None, "--adopted-overlay-ipv4", help="IPv4 assigned to that node by Headscale."),
    adopted_overlay_ipv6: Optional[str] = typer.Option(None, "--adopted-overlay-ipv6", help="IPv6 assigned to that node by Headscale, if present."),
    egress_ctl_bin: Optional[Path] = typer.Option(None, "--egress-ctl-bin", help="Absolute path to trusted egress-ctl. Required to generate an nft plan."),
    dns_resolver: list[str] = typer.Option([], "--dns-resolver", help="Controller DNS resolver ip:53 (repeatable, required for split egress)."),
    control_overlay_ip: list[str] = typer.Option([], "--control-overlay-ip", help="Adopted split control node IP (repeat for dual stack)."),
    json_out: bool = typer.Option(False, "--json", help="Emit machine-readable render report."),
) -> None:
    """Render control.toml, Caddy JSON, Headscale/egress/overlay configs, firewall plan, Compose copies, .env and lock."""
    from .config import load_deployment, validate_deployment_data
    from .render import load_image_lock, render_all, write_render
    from .util import MeshctlError as _ME

    if profile not in ("single-host", "control", "egress"):
        _fail(_ME("--profile must be single-host, control, or egress", code="CFG001", exit_code=EXIT_USAGE))
    path = Path(config) if config else _default_config()
    try:
        dep = load_deployment(path)
        issues = validate_deployment_data(dep, strict=True, profile=profile)
        if any(i.severity == "error" for i in issues):
            for issue in issues:
                print_err(issue.format_text())
            raise typer.Exit(EXIT_USAGE)
        lock = load_image_lock(image_lock)
        result = render_all(
            dep, profile=profile, image_lock=lock, http_gid=http_gid, egress_gid=egress_gid, out_dir=Path(out_dir),
            egress_node_id=egress_node_id, adopted_overlay_ipv4=adopted_overlay_ipv4, adopted_overlay_ipv6=adopted_overlay_ipv6,
            egress_ctl_bin=egress_ctl_bin, dns_resolvers=tuple(dns_resolver), control_ips=tuple(control_overlay_ip),
        )
        if any(i.severity == "error" for i in result.issues):
            for issue in result.issues:
                print_err(issue.format_text())
            raise typer.Exit(EXIT_USAGE)
        written = write_render(result, Path(out_dir))
    except _ME as exc:
        _fail(exc)
    summary = {
        "ok": True,
        "out_dir": Path(out_dir).as_posix(),
        "profile": profile,
        "deployment_lock": result.lock_digest,
        "files": [p.relative_to(Path(out_dir)).as_posix() for p in sorted(written)],
        "warnings": [w.to_dict() for w in result.warnings],
        "egress_firewall": result.firewall,
        "egress_phase": "pending (control.toml keeps metrics_url/spki_sha256 empty until authenticated registration)",
        "secrets": "none generated or embedded",
    }
    if json_out:
        _emit_json(summary)
    else:
        for w in result.warnings:
            print_err(w.format_text())
        typer.echo(f"Egress firewall plan {result.firewall['plan']}. Kernel enforcement was not checked.")
        typer.echo(f"rendered {len(written)} files to {Path(out_dir)} (lock {result.lock_digest})")
        for name in summary["files"]:
            typer.echo(f"  {name}")


# ===========================================================================
# bootstrap
# ===========================================================================

@app.command("bootstrap")
def bootstrap_cmd(
    config: Optional[Path] = typer.Option(None, "--config", "-c", help="deployment.toml to validate/render into <state_root>/config."),
    state_root: Optional[Path] = typer.Option(None, "--state-root", help="State root (default: paths.state_root or /srv/ownmesh)."),
    auth_secrets_dir: Optional[Path] = typer.Option(None, "--auth-secrets-dir", help="Writable auth-secrets dir (default: <state-root>/volumes/auth-secrets)."),
    backup_key_dir: Optional[Path] = typer.Option(None, "--backup-key-dir", help="Host-side backup signing key dir (default: /etc/ownmesh)."),
    runtime_root: Optional[Path] = typer.Option(None, "--runtime-root", help="Runtime dir root (default: /run/ownmesh; tests may relocate)."),
    egress_tls_dir: Optional[Path] = typer.Option(None, "--egress-tls-dir", help="Writable egress TLS dir (default: <state-root>/egress-tls)."),
    profile: str = typer.Option("single-host", "--profile", help="single-host, control, or egress."),
    apply: bool = typer.Option(False, "--apply", help="Write files/directories (default is a dry-run plan)."),
    with_egress: bool = typer.Option(False, "--with-egress", help="Also generate egress initial material (HY2/metrics P-256 pairs+pins, local join token plan)."),
    with_totp: bool = typer.Option(False, "--with-totp", help="Generate admin.totp seed and print a one-time provisioning URI."),
    admin_password: Optional[str] = typer.Option(None, "--admin-password", help="Admin password (tests only; prefer --admin-password-env/stdin)."),
    admin_password_env: Optional[str] = typer.Option(None, "--admin-password-env", help="Environment variable holding the admin password."),
    admin_password_stdin: bool = typer.Option(False, "--admin-password-stdin", help="Read admin password from the first stdin line."),
    http_gid: Optional[int] = typer.Option(None, "--http-gid", help="ownmesh-http group GID."),
    egress_gid: Optional[int] = typer.Option(None, "--egress-gid", help="ownmesh-egress group GID."),
    image_lock: Optional[Path] = typer.Option(None, "--image-lock", help="Image lock TOML."),
    manage_groups: bool = typer.Option(True, "--manage-groups/--no-manage-groups", help="As root on Linux, create missing ownmesh-http/ownmesh-egress groups via groupadd."),
    json_out: bool = typer.Option(False, "--json", help="Emit machine-readable report."),
) -> None:
    """First-install bootstrap: dirs, groups, keys, tokens, Argon2id verifier, TOTP, optional egress material. Dry-run unless --apply."""
    from .bootstrap import bootstrap
    from .config import load_deployment, validate_deployment_data

    try:
        dep = None
        config_path = Path(config) if config else None
        if config_path is not None:
            dep = load_deployment(config_path)
            issues = validate_deployment_data(dep, strict=True, profile=profile)
            errs = [i for i in issues if i.severity == "error"]
            if errs:
                for issue in errs:
                    print_err(issue.format_text())
                raise typer.Exit(EXIT_USAGE)
        root = Path(state_root) if state_root else Path((dep or {}).get("paths", {}).get("state_root", "/srv/ownmesh"))
        if dep is None and state_root is None:
            _fail(MeshctlError("pass --config deployment.toml or --state-root", code="BOOT000", exit_code=EXIT_USAGE))
        rep = bootstrap(
            deployment_path=config_path,
            deployment=dep,
            state_root=root,
            auth_secrets_dir=auth_secrets_dir,
            backup_key_dir=backup_key_dir,
            runtime_root=runtime_root,
            egress_tls_dir=egress_tls_dir,
            apply=apply,
            admin_password=admin_password,
            admin_password_env=admin_password_env,
            admin_password_stdin=admin_password_stdin,
            profile=profile,
            with_egress=with_egress,
            with_totp=with_totp,
            http_gid=http_gid,
            egress_gid=egress_gid,
            image_lock_path=image_lock,
            manage_groups=manage_groups,
        )
    except MeshctlError as exc:
        _fail(exc)
    if json_out:
        _emit_json(rep.report)
    else:
        doc = rep.report
        typer.echo(f"bootstrap {doc['mode']}: state_root={doc['state_root']} secrets={doc['secrets_dir']} auth_secrets={doc['auth_secrets_dir']}")
        for group, info in doc.get("groups", {}).items():
            typer.echo(f"  group {group} gid={info['gid']} members={info['members']}")
        for action in doc.get("group_actions", []):
            if action.get("status") not in ("planned", "exists"):
                typer.echo(f"  group action {action['group']}: {action['status']}")
        if doc.get("created"):
            typer.echo(f"  created: {len(doc['created'])} file(s)")
        if doc.get("existing"):
            typer.echo(f"  kept existing: {len(doc['existing'])} file(s)")
        if doc.get("planned"):
            typer.echo(f"  planned (dry-run): {len(doc['planned'])} path(s); re-run with --apply to create")
        for w in doc.get("warnings", []):
            print_err(f"warning: {w}")
        for lim in doc.get("limitations", []):
            print_err(f"note: {lim}")
        if doc.get("totp", {}).get("provisioning_uri"):
            typer.echo("TOTP provisioning URI (shown once): " + doc["totp"]["provisioning_uri"])


# ===========================================================================
# keys
# ===========================================================================

@keys_app.command("status")
def keys_status(
    secrets_dir: Optional[Path] = typer.Option(None, "--secrets-dir", help="Secrets root (default: <state-root>/secrets or /srv/ownmesh/secrets)."),
    state_root: Optional[Path] = typer.Option(None, "--state-root", help="State root."),
    backup_key_dir: Optional[Path] = typer.Option(None, "--backup-key-dir", help="Host-side backup key dir."),
    json_out: bool = typer.Option(False, "--json", help="Emit JSON."),
) -> None:
    """Scan key files, validate formats/modes, derive public keys and fingerprints, compare with manifest."""
    from .keys import scan_keys

    try:
        report = scan_keys(_secrets_dir_from(secrets_dir, state_root), backup_key_dir)
    except MeshctlError as exc:
        _fail(exc)
    if json_out:
        _emit_json(report)
    else:
        typer.echo(f"secrets: {report['secrets_dir']} keys={len(report['keys'])} issues={len(report['issues'])}")
        for key in report["keys"]:
            typer.echo(f"  {key['purpose']:<16} {key['kid']:<34} {key['status']:<10} {key['fingerprint']}")
        if report.get("master_key"):
            typer.echo(f"  master.key       {report['master_key']['fingerprint']}")
        for issue in report["issues"]:
            print_err(f"issue[{issue['code']}] {issue['path']}: {issue['message']}")
    if not report["ok"]:
        raise typer.Exit(EXIT_VERIFY)


@keys_app.command("rotate")
def keys_rotate(
    purpose: str = typer.Argument(..., help="host-policy, password-ticket, target-authority, audit-archive, backup-signing, instance-master, or egress-tls."),
    secrets_dir: Optional[Path] = typer.Option(None, "--secrets-dir", help="Secrets root."),
    state_root: Optional[Path] = typer.Option(None, "--state-root", help="State root."),
    backup_key_dir: Optional[Path] = typer.Option(None, "--backup-key-dir", help="Host-side backup key dir."),
    overlap: Optional[str] = typer.Option(None, "--overlap", help="Overlap window for signing keys (default 7d; target-authority 30d)."),
    plan_only: bool = typer.Option(False, "--plan-only", help="Do not write key files; only describe rotation."),
    promote: bool = typer.Option(False, "--promote", help="For instance-master only: swap master.key.new into place after writing it (DB epoch step is still required)."),
    json_out: bool = typer.Option(False, "--json", help="Emit JSON."),
) -> None:
    """Rotate a key at the file level and write a control-plane integration plan (does not modify control.db)."""
    from .keys import rotate_key

    try:
        result = rotate_key(
            purpose,
            secrets_dir=_secrets_dir_from(secrets_dir, state_root),
            backup_key_dir=backup_key_dir,
            overlap=overlap,
            apply=not plan_only,
            promote=promote,
        )
    except MeshctlError as exc:
        _fail(exc)
    if json_out:
        _emit_json(result)
    else:
        typer.echo(f"rotate {result['purpose']}: performed={result.get('performed')} new_kid={result.get('new_kid', '-')} plan={result.get('plan_path')}")
        if result.get("fingerprint"):
            typer.echo(f"  new fingerprint: {result['fingerprint']}")
        if result.get("old_kid"):
            typer.echo(f"  old kid {result['old_kid']} -> {result.get('old_status')} until {result.get('overlap_until')}")
        if result.get("plan"):
            typer.echo(f"  status: {result['plan'].get('status')}")
            for step in result["plan"].get("required_steps", result["plan"].get("required_steps", []))[:4]:
                typer.echo(f"    - {step}")
    if result["purpose"] == "egress-tls":
        if not json_out:
            print_err("note: egress-tls rotation is performed by egress-ctl staged-pin flow; no live TLS files were modified")
        raise typer.Exit(EXIT_FOLLOWUP)


@keys_app.command("pins")
def keys_pins(
    purpose: str = typer.Option("host-policy", "--purpose", help="host-policy or password-ticket."),
    secrets_dir: Optional[Path] = typer.Option(None, "--secrets-dir", help="Secrets root."),
    state_root: Optional[Path] = typer.Option(None, "--state-root", help="State root."),
    json_out: bool = typer.Option(False, "--json", help="Emit JSON."),
) -> None:
    """Print active public key objects usable as initial host-agent pins (no secret material)."""
    from .keys import load_manifest

    try:
        manifest = load_manifest(_secrets_dir_from(secrets_dir, state_root))
    except MeshctlError as exc:
        _fail(exc)
    keys = [
        {k: e.get(k) for k in ("kid", "purpose", "public_key", "not_before", "not_after", "status") if e.get(k) is not None}
        for e in manifest.get("keys", [])
        if isinstance(e, dict) and e.get("purpose") == purpose and e.get("status") == "active"
    ]
    if json_out:
        _emit_json({"purpose": purpose, "keys": keys})
    else:
        for k in keys:
            typer.echo(f"{k['kid']} {k['public_key']}")


# ===========================================================================
# backup
# ===========================================================================

@backup_app.command("init-key")
def backup_init_key(
    backup_key_dir: Path = typer.Option(Path("/etc/ownmesh"), "--backup-key-dir", help="Host-side backup key directory."),
    json_out: bool = typer.Option(False, "--json", help="Emit JSON."),
) -> None:
    """Create a host-local backup-encryption.key (32 random bytes, 0400) if missing. Keep a copy offline."""
    from .backup import encryption_key_path, ensure_encryption_key

    try:
        path, created = ensure_encryption_key(Path(backup_key_dir), None, apply=True)
    except MeshctlError as exc:
        _fail(exc)
    doc = {"encryption_key": path.as_posix(), "created": created, "note": "Symmetric AES-256-GCM key: losing it makes backups unrecoverable. Copy it offline and never store it on the server only."}
    if json_out:
        _emit_json(doc)
    else:
        typer.echo(("created " if created else "exists ") + path.as_posix())
        typer.echo("WARNING: " + doc["note"])


@backup_app.command("thaw")
def backup_thaw(
    freeze_id: str = typer.Option(..., "--freeze-id", help="Freeze id to release (idempotent if already cleared)."),
    ops_url: str = typer.Option("http://127.0.0.1:8003", "--ops-url", help="Control ops base URL."),
    token_file: Optional[Path] = typer.Option(None, "--token-file", help="Path to ops.token (default: secrets/ops.token under --state-root)."),
    state_root: Optional[Path] = typer.Option(None, "--state-root", help="State root (for default ops.token path)."),
    json_out: bool = typer.Option(False, "--json", help="Emit JSON."),
) -> None:
    """Release a maintenance freeze via POST /ops/v1/maintenance/thaw (abort helper)."""
    from .backup import MaintenanceClient

    try:
        tf = Path(token_file) if token_file else _secrets_dir_from(None, state_root) / "ops.token"
        client = MaintenanceClient(base_url=ops_url, token_file=tf)
        resp = client.thaw(freeze_id)
    except MeshctlError as exc:
        _fail(exc)
    if json_out:
        _emit_json({"ok": True, "response": resp})
    else:
        typer.echo(f"thawed freeze_id={freeze_id}")


@backup_app.command("create")
def backup_create_cmd(
    backup_dir: Optional[Path] = typer.Option(None, "--backup-dir", help="Output backup directory (default: <state-root>/backups)."),
    backup_key_dir: Path = typer.Option(Path("/etc/ownmesh"), "--backup-key-dir", help="Host-side backup key dir (signing key, encryption key)."),
    state_root: Path = typer.Option(..., "--state-root", help="Node state root (host layout: volumes/control-data, secrets, config, ...)."),
    node: str = typer.Option("single-host", "--node", help="single-host, control, or egress."),
    ops_url: str = typer.Option("http://127.0.0.1:8003", "--ops-url", help="Control ops base URL."),
    ops_token_file: Optional[Path] = typer.Option(None, "--ops-token-file", help="ops.token path (default: <state-root>/secrets/ops.token; never auth-secrets)."),
    freeze_ttl: int = typer.Option(600, "--freeze-ttl", help="Freeze TTL seconds (60-600)."),
    skip_freeze: bool = typer.Option(False, "--skip-freeze", help="Do not call freeze (required default for --node egress; tests). Requires --backup-id."),
    backup_id: Optional[str] = typer.Option(None, "--backup-id", help="Shared 32-hex backup id (required with --skip-freeze)."),
    control_db: Optional[Path] = typer.Option(None, "--control-db", help="Control DB path (default: <state-root>/volumes/control-data/control.db)."),
    headscale_db: Optional[Path] = typer.Option(None, "--headscale-db", help="Headscale SQLite path."),
    headscale_quiesce_cmd: Optional[str] = typer.Option(None, "--headscale-quiesce-cmd", help="Trusted command run before Headscale snapshot (requires matching --headscale-start-cmd)."),
    headscale_start_cmd: Optional[str] = typer.Option(None, "--headscale-start-cmd", help="Trusted command run after Headscale snapshot to restart/verify it (required with --headscale-quiesce-cmd)."),
    skip_headscale: bool = typer.Option(False, "--skip-headscale", help="Do not snapshot Headscale DB."),
    signing_key: Optional[Path] = typer.Option(None, "--signing-key", help="Host-side backup-signing-<kid>.key path."),
    encryption_key: Optional[Path] = typer.Option(None, "--encryption-key", help="backup-encryption.key path (default: <backup-key-dir>/backup-encryption.key)."),
    json_out: bool = typer.Option(False, "--json", help="Emit JSON report."),
) -> None:
    """Host-side backup: freeze -> quiesce/snapshot -> thaw -> encrypt -> ciphertext hash -> signed manifest.

    Omitting the paired Headscale quiesce/start hooks keeps the legacy
    development-only live SQLite snapshot path; that mode is explicitly marked
    in the manifest/report and is not for production backups.
    """
    from .backup import backup_create

    try:
        report = backup_create(
            backup_dir=Path(backup_dir) if backup_dir else Path(state_root) / "backups",
            backup_key_dir=Path(backup_key_dir),
            state_root=Path(state_root),
            node=node,
            ops_url=ops_url,
            ops_token_file=ops_token_file,
            freeze_ttl_s=freeze_ttl,
            skip_freeze=skip_freeze,
            backup_id=backup_id,
            control_db=control_db,
            headscale_db=headscale_db,
            headscale_quiesce_cmd=headscale_quiesce_cmd,
            headscale_start_cmd=headscale_start_cmd,
            skip_headscale=skip_headscale,
            signing_key=signing_key,
            encryption_key=encryption_key,
        )
    except MeshctlError as exc:
        _fail(exc)
    if json_out:
        _emit_json(report)
    else:
        typer.echo(f"backup {report['backup_id']} ({report['node']}) complete")
        typer.echo(f"  artifact: {report['artifact']} {report['artifacts'][0]['size']} bytes sha256={report['artifacts'][0]['sha256']}")
        typer.echo(f"  manifest: {report['manifest']} (kid {report['signing_kid']})")
        typer.echo(f"  freeze: {report['steps'].get('freeze')} thaw: {report['steps'].get('thaw')}")
        if report.get("encryption_key_created"):
            print_err(f"warning: created new backup encryption key {report['encryption_key']}; store a copy offline now")
        for w in report["warnings"]:
            print_err(f"warning: {w}")


@backup_app.command("abort")
def backup_abort_cmd(
    backup_dir: Path = typer.Option(..., "--backup-dir", help="Backup directory containing the unfinished session journal."),
    state_root: Path = typer.Option(..., "--state-root", help="Node state root used for the unfinished backup (validated against the session)."),
    ops_url: str = typer.Option("http://127.0.0.1:8003", "--ops-url", help="Trusted control ops base URL (validated against the session)."),
    ops_token_file: Optional[Path] = typer.Option(None, "--ops-token-file", help="Trusted ops.token path (default: <state-root>/secrets/ops.token)."),
    headscale_start_cmd: Optional[str] = typer.Option(None, "--headscale-start-cmd", help="Trusted Headscale start hook matching the unfinished session."),
    backup_id: Optional[str] = typer.Option(None, "--backup-id", help="Optional expected backup_id guard."),
    json_out: bool = typer.Option(False, "--json", help="Emit JSON."),
) -> None:
    """Recover an unfinished backup: verify trusted inputs, thaw, restart Headscale, clean partial outputs (idempotent)."""
    from .backup import backup_abort

    try:
        result = backup_abort(
            backup_dir=Path(backup_dir),
            state_root=Path(state_root),
            ops_url=ops_url,
            ops_token_file=ops_token_file,
            headscale_start_cmd=headscale_start_cmd,
            backup_id=backup_id,
        )
    except MeshctlError as exc:
        _fail(exc)
    if json_out:
        _emit_json(result)
    else:
        if result.get("aborted"):
            actions = ",".join(result.get("actions") or []) or "none"
            typer.echo(f"backup abort complete backup_id={result.get('backup_id')} node={result.get('node')} actions={actions}")
        else:
            typer.echo("no unfinished backup session to abort")


@backup_app.command("verify")
def backup_verify_cmd(
    manifest: list[Path] = typer.Option([], "--manifest", "-m", help="Manifest path (repeatable). Composite manifests are verified recursively."),
    archive: Optional[Path] = typer.Option(None, "--archive", "--file", help="Ciphertext archive path; resolves the sibling manifest."),
    public_key_b64u: Optional[str] = typer.Option(None, "--public-key", help="Pinned backup signing public key (base64url)."),
    public_key_file: Optional[Path] = typer.Option(None, "--public-key-file", help="Pinned backup signing public key file (.pub.json, raw 32B, or b64url text)."),
    signing_key_file: Optional[Path] = typer.Option(None, "--signing-key", help="Convenience: derive public key from host backup-signing key file."),
    backup_key_dir: Optional[Path] = typer.Option(None, "--backup-key-dir", help="Directory containing pinned backup-signing-<kid>.pub.json files."),
    json_out: bool = typer.Option(False, "--json", help="Emit JSON."),
) -> None:
    """Verify detached manifest signature and ciphertext hash/size WITHOUT decryption."""
    from .backup import verify_manifest_file

    targets = list(manifest)
    if archive is not None:
        name = Path(archive).name
        for suffix in (".tar.gz.enc", ".age", ".enc"):
            if name.endswith(suffix):
                name = name[: -len(suffix)]
                break
        targets.append(Path(archive).with_name(name + ".manifest.json"))
    if not targets:
        _fail(MeshctlError("provide --manifest <path> and/or --archive <path>", code="BAK002", exit_code=EXIT_USAGE))
    results = []
    ok_all = True
    for t in targets:
        res = verify_manifest_file(t, public_key_b64u=public_key_b64u, public_key_file=public_key_file, signing_key_file=signing_key_file, backup_key_dir=backup_key_dir)
        ok_all = ok_all and res["ok"]
        results.append(res)
    if json_out:
        _emit_json({"ok": ok_all, "results": results})
    else:
        for res in results:
            typer.echo(f"{'ok' if res['ok'] else 'FAILED'}: {res['manifest']}")
            for art in res.get("artifacts", []):
                typer.echo(f"  artifact {art['name']}: {'ok' if art.get('ok') else 'FAILED'} size={art.get('size')} sha256={art.get('sha256')}")
            for node, sub in res.get("nodes", {}).items():
                typer.echo(f"  node {node}: {'ok' if sub['ok'] else 'FAILED'}")
            for err in res["errors"]:
                print_err(f"  error: {err}")
    if not ok_all:
        raise typer.Exit(EXIT_VERIFY)


@backup_app.command("combine")
def backup_combine_cmd(
    manifest: list[Path] = typer.Option(..., "--manifest", "-m", help="Node manifests (control + egress) sharing one backup_id."),
    out_dir: Path = typer.Option(..., "--out-dir", help="Directory holding node manifests/artifacts where the composite manifest is written."),
    backup_key_dir: Path = typer.Option(Path("/etc/ownmesh"), "--backup-key-dir", help="Host-side backup key dir."),
    signing_key: Optional[Path] = typer.Option(None, "--signing-key", help="Backup signing key path."),
    public_key_file: Optional[Path] = typer.Option(None, "--public-key-file", help="Pinned public key used to verify node manifests before combining."),
    json_out: bool = typer.Option(False, "--json", help="Emit JSON."),
) -> None:
    """Combine verified control+egress node manifests under one backup_id into a signed composite manifest."""
    from .backup import backup_combine

    try:
        result = backup_combine(manifests=list(manifest), out_dir=Path(out_dir), backup_key_dir=Path(backup_key_dir), signing_key=signing_key, public_key_file=public_key_file, signing_key_file=signing_key)
    except MeshctlError as exc:
        _fail(exc)
    if json_out:
        _emit_json(result)
    else:
        typer.echo(f"composite manifest {result['manifest']} backup_id={result['backup_id']} nodes={sorted(result['nodes'])}")


@backup_app.command("restore")
def backup_restore_cmd(
    file: Optional[Path] = typer.Option(None, "--file", help="Ciphertext archive (resolves sibling manifest) or manifest path."),
    manifest: Optional[Path] = typer.Option(None, "--manifest", help="Manifest path (alternative to --file)."),
    key_file: Path = typer.Option(..., "--key-file", help="backup-encryption.key used to decrypt (offline-held)."),
    target_dir: Path = typer.Option(..., "--target-dir", help="Empty target directory to restore into (quarantined)."),
    public_key_b64u: Optional[str] = typer.Option(None, "--public-key", help="Pinned backup signing public key (base64url)."),
    public_key_file: Optional[Path] = typer.Option(None, "--public-key-file", help="Pinned backup signing public key file."),
    signing_key_file: Optional[Path] = typer.Option(None, "--signing-key", help="Convenience: derive public key from backup-signing key file."),
    backup_key_dir: Optional[Path] = typer.Option(None, "--backup-key-dir", help="Dir with pinned backup-signing public keys."),
    allow_existing: bool = typer.Option(False, "--allow-existing", help="Allow restoring into a non-empty drill directory."),
    json_out: bool = typer.Option(False, "--json", help="Emit JSON."),
) -> None:
    """Verify + decrypt + extract + integrity/high-water check + mark restored root quarantined (never lifts quarantine)."""
    from .backup import backup_restore

    try:
        result = backup_restore(
            file=file,
            manifest_path=manifest,
            key_file=key_file,
            target_dir=target_dir,
            public_key_b64u=public_key_b64u,
            public_key_file=public_key_file,
            signing_key_file=signing_key_file,
            backup_key_dir=backup_key_dir,
            allow_existing=allow_existing,
        )
    except MeshctlError as exc:
        _fail(exc)
    if json_out:
        _emit_json(result)
    else:
        typer.echo(f"restored backup {result.get('backup_id')} into {result['target_dir']} — QUARANTINED")
        typer.echo(f"  marker: {result.get('marker')}")
        typer.echo("  next: meshctl restore --quarantine --target-dir " + result["target_dir"] + " --admin-password-env VAR")


# ===========================================================================
# restore --quarantine (and --file alias)
# ===========================================================================

@restore_app.callback()
def restore_root(
    ctx: typer.Context,
    quarantine: bool = typer.Option(False, "--quarantine", help="Run offline quarantine reconciliation on a restored root."),
    file: Optional[Path] = typer.Option(None, "--file", help="Alias for `meshctl backup restore --file`."),
    manifest: Optional[Path] = typer.Option(None, "--manifest", help="Alias for `meshctl backup restore --manifest`."),
    key_file: Optional[Path] = typer.Option(None, "--key-file", help="backup-encryption.key (with --file)."),
    target_dir: Optional[Path] = typer.Option(None, "--target-dir", help="Restored root (quarantine) or empty restore target (with --file)."),
    admin_password: Optional[str] = typer.Option(None, "--admin-password", help="New admin password (tests only; prefer env/stdin)."),
    admin_password_env: Optional[str] = typer.Option(None, "--admin-password-env", help="Environment variable holding the new admin password."),
    admin_password_stdin: bool = typer.Option(False, "--admin-password-stdin", help="Read new admin password from stdin."),
    control_db: Optional[Path] = typer.Option(None, "--control-db", help="Control DB override for reconciliation."),
    headscale_url: str = typer.Option("http://127.0.0.1:8080", "--headscale-url", help="Headscale loopback HTTP API base URL."),
    headscale_api_key_file: Optional[Path] = typer.Option(None, "--headscale-api-key-file", help="Headscale API key file (default: <control-root>/secrets/headscale.api_key)."),
    confirm_node: list[str] = typer.Option([], "--confirm-node", help="Headscale node id explicitly confirmed to keep (repeatable)."),
    with_totp: bool = typer.Option(False, "--with-totp", help="Re-enroll TOTP (generate new seed; printed once)."),
    public_key_b64u: Optional[str] = typer.Option(None, "--public-key", help="Pinned backup signing public key (with --file)."),
    public_key_file: Optional[Path] = typer.Option(None, "--public-key-file", help="Pinned backup signing public key file (with --file)."),
    signing_key_file: Optional[Path] = typer.Option(None, "--signing-key", help="Backup signing key file (with --file)."),
    backup_key_dir: Optional[Path] = typer.Option(None, "--backup-key-dir", help="Backup key dir for verification (with --file)."),
    allow_existing: bool = typer.Option(False, "--allow-existing", help="Allow non-empty restore target (with --file)."),
    json_out: bool = typer.Option(False, "--json", help="Emit JSON."),
) -> None:
    """Either run `restore --quarantine` reconciliation or the `restore --file` restore alias. Must pick one."""
    if ctx.invoked_subcommand is not None:
        return
    from .backup import backup_restore

    if file is None and manifest is None and not quarantine:
        typer.echo(ctx.get_help())
        raise typer.Exit(EXIT_USAGE)
    if (file is not None or manifest is not None) and quarantine:
        _fail(MeshctlError("use either --quarantine or --file/--manifest, not both", code="RES000", exit_code=EXIT_USAGE))
    if file is not None or manifest is not None:
        if key_file is None or target_dir is None:
            _fail(MeshctlError("restore --file requires --key-file and --target-dir", code="RES000", exit_code=EXIT_USAGE))
        try:
            result = backup_restore(
                file=file,
                manifest_path=manifest,
                key_file=key_file,
                target_dir=target_dir,
                public_key_b64u=public_key_b64u,
                public_key_file=public_key_file,
                signing_key_file=signing_key_file,
                backup_key_dir=backup_key_dir,
                allow_existing=allow_existing,
            )
        except MeshctlError as exc:
            _fail(exc)
        if json_out:
            _emit_json(result)
        else:
            typer.echo(f"restored backup {result.get('backup_id')} into {result['target_dir']} — QUARANTINED; run meshctl restore --quarantine --target-dir {result['target_dir']}")
        raise typer.Exit(EXIT_OK)

    # quarantine reconciliation
    from .bootstrap import _resolve_admin_password
    from .quarantine import quarantine_reconcile

    if target_dir is None:
        _fail(MeshctlError("restore --quarantine requires --target-dir", code="RES000", exit_code=EXIT_USAGE))
    try:
        password = _resolve_admin_password(admin_password, admin_password_env, admin_password_stdin, allow_missing=True)
        result = quarantine_reconcile(
            target_dir=target_dir,
            admin_password=password,
            control_db=control_db,
            headscale_url=headscale_url,
            headscale_api_key_file=headscale_api_key_file,
            confirm_nodes=list(confirm_node),
            with_totp=with_totp,
        )
    except MeshctlError as exc:
        _fail(exc)
    if json_out:
        _emit_json(result)
    else:
        if result["status"] == "reconciled":
            typer.echo(f"restore quarantine reconciled: target={result['target_dir']} plan={result['plan']}")
            typer.echo(f"  new keys: {', '.join(k['kid'] for k in result.get('new_keys', {}).values())}")
            typer.echo(f"  db actions: {json.dumps(result.get('db_actions', {}))}")
            if result.get("totp_provisioning_uri"):
                typer.echo("  new TOTP provisioning URI (shown once): " + result["totp_provisioning_uri"])
        elif result["status"] == "already_reconciled":
            typer.echo(f"already reconciled at {result.get('reconciled_at')}")
        else:
            print_err(f"restore quarantine NOT lifted: {result.get('reason')}")
            typer.echo(f"  plan: {result.get('plan')}")
    if result["status"] == "incomplete":
        raise typer.Exit(int(result.get("exit_code", EXIT_FOLLOWUP)))


# ===========================================================================
# host-agent
# ===========================================================================

@host_agent_app.command("init-config")
def host_agent_init(
    config: Path = typer.Option(..., "--config", "-c", help="deployment.toml used to derive internal origin and overlay CIDRs."),
    out: Path = typer.Option(..., "--out", help="Host-agent non-secret config output path."),
    listen_address: str = typer.Option(..., "--listen-address", help="Adopted overlay IPv4 or IPv6 address."),
    target_id: str = typer.Option(..., "--target-id", help="Immutable target id."),
    target_name: str = typer.Option(..., "--target-name", help="Immutable target name."),
    files_root: str = typer.Option(..., "--files-root", help="Absolute managed files root path on the target platform."),
    pins_out: Optional[Path] = typer.Option(None, "--pins-out", help="Export installation pin material only (not persisted policy-keys.json; never overwrites)."),
    secrets_dir: Optional[Path] = typer.Option(None, "--secrets-dir", help="Secrets dir containing keys-manifest.json (default: <paths.secrets_dir> or <state_root>/secrets)."),
    platform: str = typer.Option("linux", "--platform", help="linux or windows."),
    resolve_internal: bool = typer.Option(False, "--resolve-internal", help="Use the adopted single-host control address without internal DNS (requires a current host agent)."),
    force: bool = typer.Option(False, "--force", help="Overwrite existing config output only (never overwrites --pins-out)."),
    json_out: bool = typer.Option(False, "--json", help="Emit JSON."),
) -> None:
    """Generate a Go host-agent config with embedded initial_pins and optionally export installation pin material."""
    from .config import load_deployment
    from .hostagent import write_host_agent_artifacts

    try:
        dep = load_deployment(config)
        paths = dep.get("paths", {})
        sec = Path(secrets_dir) if secrets_dir else Path(paths.get("secrets_dir") or Path(paths.get("state_root", "/srv/ownmesh")) / "secrets")
        result = write_host_agent_artifacts(
            dep,
            secrets_dir=sec,
            config_out=out,
            pins_out=pins_out,
            platform=platform,
            listen_address=listen_address,
            target_id=target_id,
            target_name=target_name,
            files_root=files_root,
            resolve_internal=resolve_internal,
            force=force,
        )
    except MeshctlError as exc:
        _fail(exc)
        return
    except OSError:
        _fail(MeshctlError("cannot write host-agent config or installation export", code="HA004"))
        return
    if json_out:
        _emit_json(result)
    else:
        typer.echo(f"host-agent config written: {result['config']}")
        if result.get("pins"):
            typer.echo(f"installation pins written: {result['pins']} ({len(result.get('initial_pins', []))} keys; public pins only, not policy-keys.json)")


@host_agent_app.command("verify-pins")
def host_agent_verify(
    path: Path = typer.Argument(..., help="Installation pin export from --pins-out."),
    json_out: bool = typer.Option(False, "--json", help="Emit JSON."),
) -> None:
    """Validate a meshctl installation pin export, not the agent-managed state."""
    from .hostagent import verify_policy_keys

    try:
        result = verify_policy_keys(path)
    except MeshctlError as exc:
        _fail(exc)
    if json_out:
        _emit_json(result)
    else:
        typer.echo(f"{'ok' if result['ok'] else 'FAILED'}: {result['path']} keys={len(result['keys'])} issues={len(result['issues'])}")
        for issue in result["issues"]:
            print_err(f"  [{issue['code']}] {issue['message']}")
    if not result["ok"]:
        raise typer.Exit(EXIT_VERIFY)


# ===========================================================================
# egress / device / target (thin clients / explicit placeholders)
# ===========================================================================

@egress_app.command("join-token")
def egress_join_token_cmd(
    ops_url: str = typer.Option("http://127.0.0.1:8003", "--ops-url", help="Control ops base URL."),
    token_file: Optional[Path] = typer.Option(None, "--token-file", help="Path to ops.token."),
    state_root: Optional[Path] = typer.Option(None, "--state-root", help="State root for default ops.token path."),
    ttl: Optional[int] = typer.Option(None, "--ttl", help="Optional requested ttl_s."),
    bundle_dir: Optional[Path] = typer.Option(None, "--bundle-dir", help="Split egress: write a fresh 0700 protected handoff bundle here (no token is printed)."),
    control_ca_file: Optional[Path] = typer.Option(None, "--control-ca-file", help="Optional public control CA certificate to include in the bundle."),
    json_out: bool = typer.Option(False, "--json", help="Emit JSON (contains the one-time token; handle as secret)."),
) -> None:
    """Create a one-time egress join token via POST /ops/v1/egress/join-tokens using the loopback ops bearer token."""
    from .backup import MaintenanceClient

    try:
        tf = Path(token_file) if token_file else _secrets_dir_from(None, state_root) / "ops.token"
        client = MaintenanceClient(base_url=ops_url, token_file=tf)
        resp = client.join_token(ttl)
        if bundle_dir is not None:
            if state_root is None:
                _fail(MeshctlError("--bundle-dir requires --state-root for the control state tree", code="EGH002", exit_code=EXIT_USAGE))
            from .egress_handoff import build_bundle

            bundle = build_bundle(
                state_root=Path(state_root),
                bundle_dir=Path(bundle_dir),
                join_token=resp["token"],
                ttl_s=ttl,
                control_ca_file=Path(control_ca_file) if control_ca_file else None,
            )
            report = {**bundle, "expires_at": resp.get("expires_at")}
            if json_out:
                _emit_json(report)
            else:
                typer.echo(f"bundle_dir={report['bundle_dir']}")
                typer.echo(f"files={','.join(report['files'])}")
                if report.get("expires_at"):
                    typer.echo(f"expires_at={report['expires_at']}")
                print_err("warning: transfer the private bundle only over a protected channel, install it on the egress host, then delete it; no token value is printed")
            return
    except MeshctlError as exc:
        _fail(exc)
    except OSError:
        _fail(MeshctlError("egress join-token could not access local files", code="EGH003", exit_code=EXIT_ERROR))
    if json_out:
        _emit_json(resp)
    else:
        typer.echo(f"token={resp['token']}")
        if resp.get("expires_at"):
            typer.echo(f"expires_at={resp['expires_at']}")
        print_err("warning: the join token is shown once; do not log or store it in rendered config")


@egress_app.command("join")
def egress_join_cmd(
    state_root: Path = typer.Option(Path("/srv/ownmesh"), "--state-root", help="Bootstrap state root on this host."),
    bundle_dir: Optional[Path] = typer.Option(None, "--bundle-dir", help="Split egress: install this control-issued handoff bundle and start overlay (without --identity-file it stops after overlay is ready)."),
    identity_file: Optional[Path] = typer.Option(None, "--identity-file", help="Non-secret, tamper-evident infrastructure identity from `meshctl egress adopt`."),
    join_token: Optional[Path] = typer.Option(None, "--join-token", help="Compatibility path to a control-issued one-time join token file."),
    egress_ctl_bin: Path = typer.Option(Path("/usr/local/libexec/ownmesh/egress-ctl"), "--egress-ctl-bin", help="Absolute trusted egress-ctl binary used to generate and verify the firewall plan."),
    dns_resolver: list[str] = typer.Option([], "--dns-resolver", help="Controller DNS resolver ip:53 (repeatable; required for split egress)."),
    runtime_root: Path = typer.Option(Path("/run/ownmesh"), "--runtime-root", help="Runtime root containing egress UDS and firewall check socket."),
    timeout_s: int = typer.Option(180, "--timeout", help="Bounded join timeout in seconds."),
    json_out: bool = typer.Option(False, "--json", help="Emit a non-secret JSON report."),
) -> None:
    """Install a protected handoff, start the overlay, then render/preflight/start egress and wait for real registration."""
    if identity_file is None and bundle_dir is None and join_token is None:
        print_err("error[EGR001] egress join requires --identity-file (and --bundle-dir on a new split egress node); use `meshctl egress join-token --bundle-dir ...` on the control host and `meshctl egress adopt` before completing the join.")
        raise typer.Exit(EXIT_FOLLOWUP)
    from .egress_join import egress_join

    try:
        report = egress_join(
            state_root=Path(state_root),
            bundle_dir=Path(bundle_dir) if bundle_dir else None,
            identity_file=Path(identity_file) if identity_file else None,
            join_token=Path(join_token) if join_token else None,
            egress_ctl_bin=Path(egress_ctl_bin),
            dns_resolvers=tuple(dns_resolver),
            runtime_root=Path(runtime_root),
            timeout_s=int(timeout_s),
        )
    except MeshctlError as exc:
        _fail(exc)
    except OSError:
        _fail(MeshctlError("egress join could not access local state files", code="EGJ010", exit_code=EXIT_ERROR))
    if json_out:
        _emit_json(report)
    else:
        typer.echo(f"status={report['status']} profile={report.get('profile', '-')}")
        if report["status"] == "overlay_ready":
            typer.echo(f"overlay_ips={','.join(report['overlay']['ips'])}")
            typer.echo(f"next={report['next']}")
        else:
            typer.echo(f"role={report['role']} node_id={report['node_id']} ipv4={report['ipv4']}" + (f" ipv6={report['ipv6']}" if report.get("ipv6") else ""))
            typer.echo(f"metrics_url={report['registration']['metrics_url']} subscription_rev={report['registration'].get('subscription_rev', '-')}")


@egress_app.command("adopt")
def egress_adopt_cmd(
    state_root: Path = typer.Option(Path("/srv/ownmesh"), "--state-root", help="Control host state root."),
    role: str = typer.Option(..., "--role", help="control (single-host/control host) or egress (split control host)."),
    node_id: Optional[str] = typer.Option(None, "--node-id", help="Headscale node ID; omitted means discover the unique deterministic identity."),
    ipv4: Optional[str] = typer.Option(None, "--ipv4", help="Adopted IPv4; if supplied it must exactly match Headscale."),
    ipv6: Optional[str] = typer.Option(None, "--ipv6", help="Adopted IPv6; if supplied it must exactly match Headscale."),
    identity_out: Optional[Path] = typer.Option(None, "--identity-out", help="Non-secret identity output path (default: <state-root>/identity/<role>-identity.json)."),
    timeout_s: int = typer.Option(30, "--timeout", help="Adoption command timeout in seconds."),
    json_out: bool = typer.Option(False, "--json", help="Emit a non-secret JSON report."),
) -> None:
    """Verify Headscale identity/addresses, run local control-plane adoption, and write a tamper-evident identity file."""
    from .egress_handoff import adopt_and_export_identity

    try:
        report = adopt_and_export_identity(
            state_root=Path(state_root),
            role=role,
            node_id=node_id,
            ipv4=ipv4,
            ipv6=ipv6,
            identity_out=Path(identity_out) if identity_out else None,
            timeout_s=int(timeout_s),
        )
    except MeshctlError as exc:
        _fail(exc)
    except OSError:
        _fail(MeshctlError("egress adopt could not access local state files", code="EGH043", exit_code=EXIT_ERROR))
    if json_out:
        _emit_json(report)
    else:
        typer.echo(f"status={report['status']} role={report['role']} node_id={report['node_id']} ipv4={report['ipv4']}" + (f" ipv6={report['ipv6']}" if report.get("ipv6") else ""))
        typer.echo(f"adoption={report['adoption']}")
        typer.echo(f"identity_file={report['identity_file']}")


@egress_app.command("register")
def egress_register_cmd() -> None:
    """Register the egress node with control (performed by egress-ctl UID 10003; not a CLI action)."""
    print_err("error[EGR002] egress registration is performed only by egress-ctl over its narrow allowlist (POST /internal/v1/egress/register); meshctl does not call it directly.")
    raise typer.Exit(EXIT_FOLLOWUP)


@egress_app.command("status")
def egress_status_cmd() -> None:
    """Show egress phase (requires running control plane session API; not implemented in this CLI skeleton)."""
    print_err("error[EGR003] egress status requires the control-plane admin API with an authenticated session; not implemented in this CLI skeleton.")
    raise typer.Exit(EXIT_FOLLOWUP)


@secret_app.command("set")
def secret_set_cmd(
    target: str = typer.Argument(..., help="Secret name (supported: acme-dns)."),
    state_root: Path = typer.Option(Path("/srv/ownmesh"), "--state-root", help="Bootstrapped state root."),
    stdin: bool = typer.Option(False, "--stdin", help="Read KEY=VALUE lines from standard input."),
    json_out: bool = typer.Option(False, "--json", help="Emit only key names and sha256."),
) -> None:
    """Write the Caddy ACME DNS env file atomically; values are never echoed."""
    from .secret_set import set_acme_dns_env

    if target != "acme-dns":
        _fail(MeshctlError("unknown secret; supported: acme-dns", code="SEC002", exit_code=EXIT_USAGE))
    if not stdin:
        _fail(MeshctlError("secret set requires --stdin", code="SEC002", exit_code=EXIT_USAGE))
    try:
        raw = sys.stdin.read(65537)
        if len(raw) > 65536:
            raise MeshctlError("stdin exceeds 65536 characters", code="SEC001", exit_code=EXIT_USAGE)
        result = set_acme_dns_env(Path(state_root), raw)
    except MeshctlError as exc:
        _fail(exc)
        return
    if json_out:
        _emit_json({"keys": result["keys"], "sha256": result["sha256"]})
    else:
        typer.echo(
            f"wrote {result['path']} keys={','.join(result['keys'])} sha256={result['sha256']}"
        )


def _placeholder_device_target(kind: str) -> None:
    print_err(f"error[API001] `meshctl {kind}` admin API client is not implemented in this M0.5 CLI skeleton; it requires the control-plane REST API with Fresh session auth (password+TOTP). Use the admin console or query the control-plane API once available.")
    raise typer.Exit(EXIT_FOLLOWUP)


@device_app.command("list")
def device_list_cmd() -> None:
    """List devices (not implemented in this CLI skeleton)."""
    _placeholder_device_target("device list")


@device_app.command("add")
def device_add_cmd(
    name: str = typer.Option(..., "--name"),
    platform: str = typer.Option(..., "--platform"),
    config: Path = typer.Option(..., "--config", "-c"),
    bundle_out: Path = typer.Option(..., "--bundle-out", help="Fresh private file for the signed first-device bundle."),
    state_root: Optional[Path] = typer.Option(None, "--state-root"),
    profile: str = typer.Option("single-host", "--profile", help="single-host or control."),
    json_out: bool = typer.Option(False, "--json"),
) -> None:
    """Issue the first client on the control host. Add later devices in the console."""
    from .first_boot import first_device

    try:
        report = first_device(config_path=config, state_root=state_root, profile=profile,
                              name=name, platform=platform, bundle_out=bundle_out)
    except MeshctlError as exc:
        _fail(exc)
        return
    if json_out:
        _emit_json(report)
    else:
        typer.echo(f"bundle={bundle_out} admin={report['admin_url']} fingerprint={report['fingerprint']}")

@device_app.command("revoke")
def device_revoke_cmd(name: str = typer.Argument(...)) -> None:
    """Revoke a device (not implemented in this CLI skeleton)."""
    _placeholder_device_target("device revoke")


@target_app.command("list")
def target_list_cmd() -> None:
    """List targets (not implemented in this CLI skeleton)."""
    _placeholder_device_target("target list")


@target_app.command("enroll")
def target_enroll_cmd() -> None:
    """Enroll a target certificate (not implemented in this CLI skeleton)."""
    _placeholder_device_target("target enroll")


# ===========================================================================
# doctor
# ===========================================================================

@app.command("doctor")
def doctor_cmd(
    config: Optional[Path] = typer.Option(None, "--config", "-c", help="deployment.toml to validate."),
    state_root: Optional[Path] = typer.Option(None, "--state-root", help="State root."),
    secrets_dir: Optional[Path] = typer.Option(None, "--secrets-dir", help="Secrets root."),
    auth_secrets_dir: Optional[Path] = typer.Option(None, "--auth-secrets-dir", help="Auth-secrets dir."),
    runtime_root: Optional[Path] = typer.Option(None, "--runtime-root", help="Runtime root (default /run/ownmesh)."),
    backup_key_dir: Optional[Path] = typer.Option(None, "--backup-key-dir", help="Host-side backup key dir."),
    security: bool = typer.Option(False, "--security", help="Add security-mode checks (modes/ownership, exposure notes)."),
    ops_url: Optional[str] = typer.Option(None, "--ops-url", help="Check /healthz and /readyz on the local ops listener, including Headscale status."),
    profile: str = typer.Option("single-host", "--profile", help="Deployment profile for config validation."),
    json_out: bool = typer.Option(False, "--json", help="Emit JSON."),
) -> None:
    """Basic environment/state checks (config, secrets, key modes, ops.token location, runtime dirs, egress pins)."""
    from .doctor import run_doctor

    result = run_doctor(
        config_path=Path(config) if config else None,
        state_root=state_root,
        secrets_dir=secrets_dir,
        auth_secrets_dir=auth_secrets_dir,
        runtime_root=runtime_root,
        backup_key_dir=backup_key_dir,
        security=security,
        profile=profile,
        ops_url=ops_url,
    )
    if json_out:
        _emit_json(result)
    else:
        for check in result["checks"]:
            typer.echo(f"{check['status'].upper():<4} [{check['code']}] {check['path']}: {check['message']}" + (f"; hint: {check['hint']}" if check["hint"] else ""))
        s = result["summary"]
        typer.echo(f"doctor: {'ok' if result['ok'] else 'FAILED'} ({s['ok']} ok, {s['warn']} warn, {s['fail']} fail, {s['skip']} skip)")
    if not result["ok"]:
        raise typer.Exit(int(result["exit_code"]))


@app.command("up")
def up_cmd(
    domain: str = typer.Option(..., "--domain", help="Base DNS domain without a scheme or port."),
    email: str = typer.Option(..., "--email", help="ACME contact email."),
    image_lock: Optional[Path] = typer.Option(None, "--image-lock", help="Verified images.lock.toml from this build."),
    dns_file: Optional[Path] = typer.Option(None, "--dns-file", help="Private RFC 2136 env file for first install."),
    allow_unsigned: bool = typer.Option(False, "--allow-unsigned", help="Accept manually verified development images."),
    password_stdin: bool = typer.Option(False, "--admin-password-stdin", help="Read the initial password from stdin."),
    apply: bool = typer.Option(False, "--apply", help="Install or resume on the local Linux server."),
    json_out: bool = typer.Option(False, "--json", help="Print a non-secret report."),
) -> None:
    """Preview or install a single control host, including the overlay and web console."""
    from .up import up

    try:
        report = up(domain=domain, email=email, image_lock=image_lock, dns_file=dns_file, apply=apply,
                    allow_unsigned=allow_unsigned, password_stdin=password_stdin)
    except MeshctlError as exc:
        _fail(exc)
    except OSError as exc:
        _fail(MeshctlError(f"cannot access installation files ({exc.strerror})", code="UP003"))
    if json_out:
        _emit_json(report)
        return
    typer.echo(f"Single host ({report['mode']})  {report['config']}")
    typer.echo("Public DNS  " + ", ".join(report["public_dns"]))
    typer.echo("Private console  " + report["admin"])
    if not apply:
        typer.echo("Preview only. No Docker or DNS checks, no writes. To install, supply a verified "
                   "--image-lock and private --dns-file and add --apply on the server.")
    else:
        typer.echo(f"Control overlay  {report['address']}")
        command = "./ownmesh" if (repo_root() / "ownmesh").is_file() else "meshctl"
        typer.echo(f"Next, issue the first client privately: {command} device add --config {report['config']} "
                   "--name work-pc --platform windows --bundle-out /root/first.json")
        for warning in report["warnings"]:
            typer.echo(f"warning: {warning}", err=True)
    typer.echo("Egress stays off until firewall verification and registration.")


@app.command("first-boot")
def first_boot_cmd(
    config: Path = typer.Option(..., "--config", "-c", help="deployment.toml for an explicitly configured local single-host or split-control stack."),
    state_root: Optional[Path] = typer.Option(None, "--state-root", help="Override the rendered state root; defaults to deployment paths.state_root."),
    profile: str = typer.Option("single-host", "--profile", help="Deployment profile: single-host or control (split-control)."),
    apply: bool = typer.Option(False, "--apply", help="Execute the plan. Without this flag the command is read-only."),
    timeout_s: int = typer.Option(180, "--timeout", help="Overall bounded timeout in seconds."),
    json_out: bool = typer.Option(False, "--json", help="Emit machine-readable report without secrets."),
) -> None:
    """Plan or apply single-host or split-control first boot on an existing bootstrap state tree."""
    from .first_boot import first_boot

    try:
        report = first_boot(
            config_path=config,
            state_root=state_root,
            profile=profile,
            apply=apply,
            timeout_s=timeout_s,
        )
    except MeshctlError as exc:
        _fail(exc)
    if json_out:
        _emit_json(report)
        return
    report_profile = report.get("profile", "single-host")
    if report.get("mode") == "plan":
        typer.echo(f"First-boot plan ({report_profile}, state_root={report['state_root']})")
        key = report.get("current", {}).get("headscale_api_key", {})
        typer.echo(
            f"  Headscale API key: {key.get('status')} "
            f"(verified={key.get('verified')}, placeholder_suspected={key.get('placeholder_suspected')})"
        )
        for action in report.get("actions", []):
            typer.echo(f"  - {action.get('id')}: {action.get('status')} {action.get('description', '')}".rstrip())
    else:
        adopted = report.get("adopted", {})
        typer.echo(
            f"First-boot applied ({report_profile}): node={adopted.get('node_id')} "
            f"ipv4={adopted.get('ipv4')} ipv6={adopted.get('ipv6')}"
        )
        key = report.get("headscale_api_key", {})
        typer.echo(
            f"  Headscale API key: {key.get('status')} "
            f"(rotated={key.get('rotated')}, placeholder_rejected={key.get('placeholder_rejected')})"
        )
        if ttl := key.get("issued_ttl"):
            typer.echo(f"  New Headscale service credential valid for {ttl}. Plan maintenance before expiry.")
        infrastructure = report.get("infrastructure")
        if isinstance(infrastructure, dict):
            typer.echo(
                f"  Infrastructure: role={infrastructure.get('role')} "
                f"device_id={infrastructure.get('device_id')} node_id={infrastructure.get('node_id')} "
                f"status={infrastructure.get('status')}"
            )
        if report.get("rendered_changed"):
            typer.echo("  rendered changed: " + ", ".join(report["rendered_changed"]))
    for warning in report.get("warnings", []):
        typer.echo(f"warning: {warning}", err=True)
    for limitation in report.get("limitations", []):
        typer.echo(f"limitation: {limitation}", err=True)


def main() -> None:
    try:
        app()
    except MeshctlError as exc:  # pragma: no cover - Typer handles command errors; safety net for direct calls
        _fail(exc)


if __name__ == "__main__":  # pragma: no cover
    main()
