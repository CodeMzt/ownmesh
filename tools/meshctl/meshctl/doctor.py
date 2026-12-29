"""`meshctl doctor`: basic environment/state checks with RUN/NET/TLS/SEC/CFG codes."""

from __future__ import annotations

import os
import platform
import shutil
import sys
from pathlib import Path
from typing import Any

import httpx

from . import firewall_check
from .config import load_deployment, validate_deployment_data
from .keys import scan_keys
from .services import stun_ingress_notice
from .util import IS_WINDOWS, isoformat_z, now_utc, parse_iso8601, posix_mode, read_json

CHECK_ORDER = {"fail": 0, "warn": 1, "ok": 2, "skip": 3}


def _check(code: str, status: str, path: str, message: str, hint: str = "") -> dict[str, Any]:
    return {"code": code, "status": status, "path": path, "message": message, "hint": hint}


def _readiness_check(client: httpx.Client, ops_url: str) -> dict[str, Any]:
    """Use the running control plane's last observation without loading service credentials."""
    try:
        response = client.get(ops_url.rstrip("/") + "/readyz")
        if response.status_code != 200:
            return _check("NET004", "fail", ops_url, f"ops /readyz returned HTTP {response.status_code}", "check control-plane readiness and restore mode")
        body = response.json()
    except httpx.HTTPError:
        return _check("NET004", "fail", ops_url, "ops /readyz unreachable")
    except ValueError:
        return _check("NET004", "warn", ops_url, "ops /readyz returned invalid JSON")

    if not isinstance(body, dict) or body.get("status") != "ok":
        return _check("NET004", "fail", ops_url, "ops /readyz did not confirm readiness")
    deps = body.get("dependencies")
    status = deps.get("headscale") if isinstance(deps, dict) else None
    if status == "degraded":
        reason = deps.get("headscale_error")
        if reason == "auth_rejected":
            return _check(
                "NET004", "fail", ops_url, "Headscale rejected the control-plane API credential",
                "check for an expired or revoked API key and confirm the running control plane loaded the current key",
            )
        if reason == "unreachable":
            return _check("NET004", "warn", ops_url, "Headscale API unreachable", "check the local Headscale listener and connectivity")
        if reason == "timeout":
            return _check("NET004", "warn", ops_url, "Headscale API timed out", "check Headscale load and connectivity")
        if reason == "upstream":
            return _check("NET004", "warn", ops_url, "Headscale API returned an unexpected response", "check Headscale logs")
        return _check("NET004", "warn", ops_url, "Headscale degraded", "check the control-plane and Headscale logs")
    if status == "ok":
        return _check("NET004", "ok", ops_url, "Last Headscale API operation succeeded")
    if status in ("disabled", "fake"):
        return _check("NET004", "skip", ops_url, "Headscale API checks disabled")
    return _check("NET004", "warn", ops_url, "Headscale status unknown", "retry after the next presence refresh")


def run_doctor(
    *,
    config_path: Path | None = None,
    state_root: Path | None = None,
    secrets_dir: Path | None = None,
    auth_secrets_dir: Path | None = None,
    runtime_root: Path | None = None,
    backup_key_dir: Path | None = None,
    security: bool = False,
    profile: str = "single-host",
    ops_url: str | None = None,
) -> dict[str, Any]:
    checks: list[dict[str, Any]] = []
    # ---- runtime environment ----
    if sys.version_info >= (3, 12):
        checks.append(_check("RUN001", "ok", "python", f"Python {platform.python_version()}"))
    else:
        checks.append(_check("RUN001", "fail", "python", f"Python {platform.python_version()} is older than 3.12", "install Python 3.12"))
    checks.append(_check("RUN002", "ok", "platform", f"{platform.system()} {platform.machine()}; uid_is_root={hasattr(os, 'geteuid') and os.geteuid() == 0 if not IS_WINDOWS else False}"))
    docker = shutil.which("docker")
    checks.append(
        _check(
            "RUN003",
            "ok" if docker else "warn",
            "docker",
            f"docker found at {docker}" if docker else "docker not found on PATH; Compose/real container checks cannot run here",
            "run on the Linux server host with Docker Engine 27+ and Compose v2.29+" if not docker else "",
        )
    )
    if IS_WINDOWS:
        checks.append(_check("RUN004", "warn", "platform", "Windows host: POSIX ownership/mode and container listener checks are only meaningful on the Linux server host", "run doctor on the control/egress Linux host for full coverage"))

    # ---- configuration ----
    dep = None
    if config_path is not None and Path(config_path).exists():
        try:
            dep = load_deployment(Path(config_path))
            issues = validate_deployment_data(dep, strict=True, profile=profile)
            errs = [i for i in issues if i.severity == "error"]
            if errs:
                checks.append(_check("CFG001", "fail", str(config_path), f"{len(errs)} configuration error(s): {errs[0].format_text()}", "run meshctl config validate --strict"))
            else:
                checks.append(_check("CFG001", "ok", str(config_path), "deployment.toml passes strict schema + semantic validation"))
                if security and (notice := stun_ingress_notice(dep, profile)):
                    checks.append(_check(notice.code, "skip", notice.path, notice.message, notice.hint))
            if dep.get("paths", {}).get("state_root") and state_root is None:
                state_root = Path(dep["paths"]["state_root"])
        except Exception as exc:  # noqa: BLE001
            checks.append(_check("CFG002", "fail", str(config_path), f"cannot load deployment: {exc}", "fix deployment.toml"))
    else:
        checks.append(_check("CFG002", "skip", str(config_path or "<none>"), "no deployment.toml supplied; config checks skipped"))

    root = Path(state_root) if state_root else None
    secrets = Path(secrets_dir) if secrets_dir else (root / "secrets" if root else None)
    auth = Path(auth_secrets_dir) if auth_secrets_dir else (root / "volumes" / "auth-secrets" if root else None)
    run_root = Path(runtime_root) if runtime_root else Path("/run/ownmesh")
    backup_dir = Path(backup_key_dir) if backup_key_dir else Path("/etc/ownmesh")

    if root is not None:
        state, detail = firewall_check.verify(root, run_root, profile)
        checks.append(_check(
            "NET003", state, str(run_root / "firewall/check.sock"), detail,
            "keep egress stopped, check the host verifier and nftables policy" if state == "fail" else "",
        ))
    elif profile == "egress":
        checks.append(_check("NET003", "fail", "egress", "state root required to verify egress firewall policy"))

    # ---- secrets ----
    if secrets and secrets.exists():
        scan = scan_keys(secrets, backup_dir)
        for issue in scan["issues"]:
            status = "warn" if issue["code"] in ("SEC002", "KEY103") else "fail"
            checks.append(_check(issue["code"], status, issue["path"], issue["message"], "fix ownership/mode/keys or run meshctl bootstrap --apply"))
        if not scan["issues"]:
            checks.append(_check("SEC001", "ok", secrets.as_posix(), f"secrets scan clean: {len(scan['keys'])} Ed25519 signing key(s), master key and tokens valid"))
    else:
        checks.append(_check("SEC001", "skip", str(secrets), "secrets directory not provided/found; secret checks skipped", "pass --state-root/--secrets-dir or configure paths.secrets_dir"))

    # ops.token must never live in the mutable auth-secrets store (G3-08)
    if auth and auth.exists():
        leaked = auth / "ops.token"
        if leaked.exists():
            checks.append(_check("SEC004", "fail", leaked.as_posix(), "ops.token found in the writable auth-secrets directory", "move it to the immutable secrets root secrets.dir/ops.token and delete the auth-secrets copy"))
        else:
            checks.append(_check("SEC004", "ok", auth.as_posix(), "ops.token is absent from auth-secrets (immutable root only)"))
        if os.name != "nt":
            mode = posix_mode(auth)
            if mode is not None and (mode & 0o077) != 0:
                checks.append(_check("SEC003", "warn", auth.as_posix(), f"auth-secrets directory mode {mode:04o} grants group/world access", "chmod 0700 (owner 10001:10001)"))
            verifier = auth / "admin.verifier"
            if verifier.exists():
                text = verifier.read_text(encoding="utf-8", errors="replace").strip()
                if not text.startswith("$argon2id$"):
                    checks.append(_check("SEC005", "warn", verifier.as_posix(), "admin.verifier is not Argon2id PHC (legacy scrypt may be rehashed on first login)", "verify legacy verifier format"))
                else:
                    checks.append(_check("SEC005", "ok", verifier.as_posix(), "admin.verifier is Argon2id PHC"))
            else:
                checks.append(_check("SEC005", "warn", verifier.as_posix(), "admin.verifier missing", "run meshctl bootstrap --apply with a strong admin password"))
    else:
        checks.append(_check("SEC004", "skip", str(auth), "auth-secrets directory not provided/found"))

    # egress token independence
    if secrets and secrets.exists():
        ctl = secrets / "egress"
        if ctl.exists():
            svc = ctl / "egress.service_token"
            met = ctl / "egress.metrics_token"
            if svc.exists() and met.exists():
                a = svc.read_text(encoding="ascii").split()[0] if svc.read_text(encoding="ascii").split() else ""
                b = met.read_text(encoding="ascii").split()[0] if met.read_text(encoding="ascii").split() else ""
                if a and a == b:
                    checks.append(_check("SEC006", "fail", ctl.as_posix(), "egress service and metrics tokens are identical", "generate independent tokens"))
                else:
                    checks.append(_check("SEC006", "ok", ctl.as_posix(), "egress.service_token and egress.metrics_token are distinct"))

    # ---- runtime directories (G4-01) ----
    if os.name == "nt":
        checks.append(_check("SEC010", "skip", run_root.as_posix(), "POSIX runtime directory modes/ownership cannot be checked on Windows"))
    else:
        if run_root.exists():
            def check_dir(label: str, path: Path, expected_mode: int) -> None:
                if not path.exists():
                    checks.append(_check("SEC010", "warn", path.as_posix(), f"{label} directory missing", "run meshctl bootstrap --apply on the host"))
                    return
                mode = posix_mode(path)
                if mode is not None and (mode & 0o007) != 0:
                    checks.append(_check("SEC011", "fail", path.as_posix(), f"{label} directory mode {mode:04o} is world-accessible", f"chmod {expected_mode:04o} and fix ownership"))
                else:
                    extra = ""
                    if security:
                        st = path.stat()
                        extra = f" owner uid={st.st_uid} gid={st.st_gid}"
                    checks.append(_check("SEC011", "ok", path.as_posix(), f"{label} mode {mode:04o}{extra}" if mode is not None else f"{label} present"))
            check_dir("control socket", run_root / "control", 0o750)
            check_dir("egress runtime", run_root / "egress", 0o750)
            check_dir("egress-proxy control subdir (G4-01)", run_root / "egress" / "proxy", 0o750)
            if security:
                for label, path, expect in (
                    ("control socket dir", run_root / "control", 0o750),
                    ("egress runtime dir", run_root / "egress", 0o750),
                    ("egress proxy control subdir", run_root / "egress" / "proxy", 0o750),
                ):
                    if path.exists():
                        mode = posix_mode(path)
                        if mode != expect:
                            checks.append(_check("SEC012", "warn", path.as_posix(), f"{label} mode {mode:04o} differs from required {expect:04o}", f"chmod {expect:04o}"))
        else:
            checks.append(_check("SEC010", "skip", run_root.as_posix(), "runtime root not present on this host (normal in tests/dry-run)"))

    # ---- TLS pins ----
    if root:
        pins_path = root / "egress-tls" / "pins.json"
        if pins_path.exists():
            try:
                pins = read_json(pins_path)
                not_after = parse_iso8601(str(pins.get("not_after")))
                days_left = (not_after - now_utc()).total_seconds() / 86400
                if days_left < 0:
                    checks.append(_check("TLS001", "fail", pins_path.as_posix(), f"egress TLS pins expired {-days_left:.1f} days ago", "renew via egress-ctl staged-pin flow"))
                elif days_left < 14:
                    checks.append(_check("TLS001", "warn", pins_path.as_posix(), f"egress TLS certificates expire in {days_left:.1f} days (<14)", "renew via egress-ctl staged-pin flow"))
                else:
                    checks.append(_check("TLS001", "ok", pins_path.as_posix(), f"egress TLS pins valid for {days_left:.0f} more days"))
            except Exception as exc:  # noqa: BLE001
                checks.append(_check("TLS001", "fail", pins_path.as_posix(), f"egress pins unreadable: {exc}", "regenerate pins.json via bootstrap/egress-ctl"))
        else:
            checks.append(_check("TLS001", "skip", pins_path.as_posix(), "egress pins.json not found (egress not bootstrapped here)"))

    # ---- network / ops reachability (only when explicitly asked) ----
    if ops_url:
        try:
            with httpx.Client(timeout=3.0, trust_env=False, follow_redirects=False) as client:
                resp = client.get(ops_url.rstrip("/") + "/healthz")
                if resp.status_code == 200:
                    checks.append(_check("NET001", "ok", ops_url, "ops /healthz responded 200"))
                    checks.append(_readiness_check(client, ops_url))
                else:
                    checks.append(_check("NET001", "fail", ops_url, f"ops /healthz returned HTTP {resp.status_code}", "inspect control-plane logs"))
        except (httpx.HTTPError, httpx.InvalidURL):
            checks.append(_check("NET001", "fail", ops_url, "ops listener unreachable", "ensure control-plane is running and ops_bind is loopback 127.0.0.1:8003"))
        if security:
            checks.append(_check("NET002", "skip", "listeners", "listener/public-exposure scan (ss/firewall/DNS/real Caddy probes) requires the real Linux Compose stack; not verified in this environment"))

    fails = [c for c in checks if c["status"] == "fail"]
    warns = [c for c in checks if c["status"] == "warn"]
    ok = not fails
    return {
        "schema": 1,
        "generated_at": isoformat_z(),
        "security_mode": security,
        "ok": ok,
        "exit_code": 0 if ok else 3,
        "summary": {"ok": sum(1 for c in checks if c["status"] == "ok"), "warn": len(warns), "fail": len(fails), "skip": sum(1 for c in checks if c["status"] == "skip")},
        "checks": checks,
        "not_verified_here": [
            "real Docker Compose stack listeners, Caddy admin-off probes, UDP 443 ownership (D-01/D-06/D-29/D-36)",
            "DNS records for admin/internal and public exposure scan",
            "real Headscale/Tailscale overlay, egress registration/firewall enforcement, host-agent and clients",
        ],
    }
