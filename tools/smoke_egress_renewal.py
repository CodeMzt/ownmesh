"""Disposable Linux Docker host-network acceptance for egress TLS renewal.

This fixture targets an already-rendered and running single-host deployment
(real control-plane, egress-ctl and egress-proxy containers on host network,
with the host nftables policy and firewall verifier already active). It
reissues short-lived certificates with the *same* P-256 keys (preserving the
registered SPKI pins), applies test-only renewal settings to the rendered
egress TOML files, restarts the real egress containers, verifies the
pre-switch old+new pin window, confirms the switch, and checks that the proxy
reloaded its real child processes, the old HY2 pin was retired afterward, and
the metrics same-key renewal kept its SPKI pin with a longer certificate.

The fixture is intentionally destructive to the supplied disposable state root
and uses only loopback/overlay interfaces inherited from that deployment. It
refuses to run without OWNMESH_SMOKE_RENEWAL=1. Production defaults in this
repository are unchanged; re-render with meshctl after the drill.

Offline unit tests cover environment validation, TOML section patching,
same-key short-lived certificate reissue, and lifecycle transition validation
without Docker or network access. The real host-network Docker run remains a
separate verification step (real nftables/systemd socket activation).
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import ssl
import stat
import subprocess
import sys
import tempfile
import time
import tomllib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID

REPO_ROOT = Path(__file__).resolve().parents[1]
TOOLS_ROOT = REPO_ROOT / "tools"
if str(TOOLS_ROOT) not in sys.path:
    sys.path.insert(0, str(TOOLS_ROOT))

_PROJECT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")
_PIN_RE = re.compile(r"^[A-Za-z0-9_-]{43}$")
_HEADER_RE = re.compile(r"^\[([A-Za-z0-9_.-]+)\]\s*(?:#.*)?$")
_KEY_RE = re.compile(r"^\s*([A-Za-z0-9_-]+)\s*=")
_CONFIRM_CONTAINER_PATH = "/var/lib/ownmesh/egress-state/renewal.confirm"
_RUNTIME_CONTROL_SOCKET = "/run/ownmesh/egress/proxy/control.sock"
_HOST_RUNTIME_DIR = Path("/run/ownmesh/egress")
_SHORT_LIVED_SECONDS = 900
_CTL_OVERRIDES: dict[str, dict[str, Any]] = {
    "tls": {
        "cert_validity_days": 2,
        "renew_before_days": 1,
        "renew_check_interval_s": 1,
        "drain_mode": "operator-confirm",
        "operator_confirm_file": _CONFIRM_CONTAINER_PATH,
        "drain_wait_s": 0,
        "reload_timeout_ms": 3000,
    }
}
_PROXY_OVERRIDES: dict[str, dict[str, Any]] = {"reload": {"mode": "restart"}}


class RenewalSmokeError(RuntimeError):
    """Fixed, secret-free smoke failure."""


@dataclass(frozen=True)
class RenewalContext:
    state_root: Path
    config_dir: Path
    compose_file: Path
    env_file: Path
    project: str
    egress_gid: int
    control_service: str
    python_image: str

    @property
    def egress_config_dir(self) -> Path:
        return self.config_dir / "egress"

    @property
    def ctl_config(self) -> Path:
        return self.egress_config_dir / "egress-ctl.toml"

    @property
    def proxy_config(self) -> Path:
        return self.egress_config_dir / "egress-proxy.toml"

    @property
    def tls_dir(self) -> Path:
        return self.state_root / "egress-tls"

    @property
    def egress_state_file(self) -> Path:
        return self.state_root / "volumes" / "egress-state" / "state.json"

    @property
    def confirm_host_file(self) -> Path:
        return self.state_root / "volumes" / "egress-state" / "renewal.confirm"


def parse_env(environ: Mapping[str, str]) -> RenewalContext:
    """Validate the explicit opt-in and rendered single-host state layout."""
    if environ.get("OWNMESH_SMOKE_RENEWAL") != "1":
        raise RenewalSmokeError("OWNMESH_SMOKE_RENEWAL=1 is required for the destructive renewal drill")
    raw_root = environ.get("OWNMESH_SMOKE_RENEWAL_STATE_ROOT", "").strip()
    if not raw_root:
        raise RenewalSmokeError("OWNMESH_SMOKE_RENEWAL_STATE_ROOT is required")
    state_root = Path(raw_root)
    if not state_root.is_absolute() or state_root.is_symlink() or not state_root.is_dir():
        raise RenewalSmokeError("state root must be an existing non-symlink absolute directory")
    state_root = state_root.resolve()
    project = environ.get("OWNMESH_SMOKE_RENEWAL_PROJECT", "").strip()
    if not _PROJECT_RE.fullmatch(project):
        raise RenewalSmokeError("OWNMESH_SMOKE_RENEWAL_PROJECT must be a safe Compose project name")
    config_dir = state_root / "config"
    env_file = Path(environ.get("OWNMESH_SMOKE_RENEWAL_ENV_FILE") or (config_dir / ".env"))
    compose_file = Path(
        environ.get("OWNMESH_SMOKE_RENEWAL_COMPOSE_FILE")
        or (config_dir / "compose" / "compose.single-host.yml")
    )
    for label, path in (("env file", env_file), ("compose file", compose_file)):
        if path.is_symlink() or not path.is_file():
            raise RenewalSmokeError(f"{label} must be an existing regular file")
    try:
        env_values = parse_env_file(env_file.read_text(encoding="utf-8"))
    except (OSError, UnicodeError) as exc:
        raise RenewalSmokeError("cannot read rendered .env") from exc
    if env_values.get("MESH_PROFILE") != "single-host":
        raise RenewalSmokeError("renewal fixture currently requires a single-host rendered profile")
    rendered_root = env_values.get("MESH_STATE_ROOT", "")
    if not rendered_root or Path(rendered_root).resolve() != state_root:
        raise RenewalSmokeError("rendered .env MESH_STATE_ROOT does not match the supplied state root")
    try:
        egress_gid = int(env_values.get("MESH_EGRESS_GID", ""))
    except ValueError as exc:
        raise RenewalSmokeError("rendered .env has an invalid MESH_EGRESS_GID") from exc
    if egress_gid <= 0:
        raise RenewalSmokeError("MESH_EGRESS_GID must be a positive integer")
    control_service = environ.get("OWNMESH_SMOKE_RENEWAL_CONTROL_SERVICE", "control-plane").strip()
    if not control_service or control_service.startswith("-") or any(ch.isspace() for ch in control_service):
        raise RenewalSmokeError("invalid control-plane service name")
    python_image = (
        environ.get("OWNMESH_SMOKE_RENEWAL_PYTHON_IMAGE")
        or environ.get("MESHCTL_IMAGE")
        or "ownmesh-ci/meshctl:test"
    ).strip()
    if not python_image or python_image.startswith("-") or any(ch.isspace() for ch in python_image):
        raise RenewalSmokeError("invalid Python helper image reference")
    ctx = RenewalContext(
        state_root=state_root,
        config_dir=config_dir,
        compose_file=compose_file,
        env_file=env_file,
        project=project,
        egress_gid=egress_gid,
        control_service=control_service,
        python_image=python_image,
    )
    _validate_ctx_files(ctx)
    return ctx


def parse_env_file(text: str) -> dict[str, str]:
    values: dict[str, str] = {}
    for line_no, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            raise RenewalSmokeError(f"malformed .env line {line_no}")
        key, value = line.split("=", 1)
        if not re.fullmatch(r"[A-Z0-9_]+", key):
            raise RenewalSmokeError(f"invalid .env key on line {line_no}")
        if key in values:
            raise RenewalSmokeError(f"duplicate .env key on line {line_no}")
        values[key] = value
    return values


def _validate_ctx_files(ctx: RenewalContext) -> None:
    paths = (
        ctx.ctl_config,
        ctx.proxy_config,
        ctx.egress_config_dir / "firewall.nft",
        ctx.tls_dir / "hy2" / "cert.pem",
        ctx.tls_dir / "hy2" / "key.pem",
        ctx.tls_dir / "metrics" / "cert.pem",
        ctx.tls_dir / "metrics" / "key.pem",
        ctx.egress_state_file,
    )
    for path in paths:
        if path.is_symlink() or not path.is_file():
            raise RenewalSmokeError(f"required rendered artifact missing or not a regular file: {path.name}")
    nft = (ctx.egress_config_dir / "firewall.nft").read_text(encoding="utf-8", errors="replace")
    if "OWNMESH_EGRESS_FIREWALL_NOT_READY" in nft or "table inet ownmesh_egress {" not in nft:
        raise RenewalSmokeError("rendered firewall plan is blocked or invalid")


def _toml_scalar(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, str):
        return json.dumps(value)
    raise RenewalSmokeError(f"unsupported TOML test override type: {type(value).__name__}")


def patch_toml_sections(text: str, updates: Mapping[str, Mapping[str, Any]]) -> str:
    """Replace/add keys inside top-level tables while preserving other content."""
    if not updates:
        return text
    lines = text.splitlines()
    headers: list[tuple[int, str]] = []
    for index, line in enumerate(lines):
        match = _HEADER_RE.match(line.strip())
        if match:
            headers.append((index, match.group(1)))
    known_sections = {name for _, name in headers}
    missing = [section for section in updates if section not in known_sections]
    # Walk each table block, replacing overridden keys and appending new ones.
    output: list[str] = []
    header_positions = {index: name for index, name in headers}
    index = 0
    while index < len(lines):
        line = lines[index]
        section = header_positions.get(index)
        if section is None:
            output.append(line)
            index += 1
            continue
        if section not in updates:
            output.append(line)
            index += 1
            continue
        output.append(line)
        overrides = updates[section]
        index += 1
        body: list[str] = []
        while index < len(lines) and index not in header_positions:
            body.append(lines[index])
            index += 1
        kept: list[str] = []
        for body_line in body:
            match = _KEY_RE.match(body_line)
            if match and match.group(1) in overrides:
                continue
            kept.append(body_line)
        while kept and kept[-1] == "":
            kept.pop()
        output.extend(kept)
        for key, value in overrides.items():
            output.append(f"{key} = {_toml_scalar(value)}")
        if index < len(lines):
            output.append("")
    for section in missing:
        if output and output[-1] != "":
            output.append("")
        output.append(f"[{section}]")
        for key, value in updates[section].items():
            output.append(f"{key} = {_toml_scalar(value)}")
    patched = "\n".join(output).rstrip() + "\n"
    try:
        before = tomllib.loads(text)
        after = tomllib.loads(patched)
    except tomllib.TOMLDecodeError as exc:
        raise RenewalSmokeError("patched TOML is invalid") from exc
    for section, values in updates.items():
        if not isinstance(after.get(section), dict):
            raise RenewalSmokeError(f"patched TOML lost table [{section}]")
        for key, value in values.items():
            if after[section].get(key) != value:
                raise RenewalSmokeError(f"patched TOML did not apply {section}.{key}")
    # Every non-overridden value must survive the edit.
    for section, table in before.items():
        if not isinstance(table, dict):
            continue
        for key, value in table.items():
            if section in updates and key in updates[section]:
                continue
            if after.get(section, {}).get(key) != value:
                raise RenewalSmokeError(f"patched TOML altered unrelated key {section}.{key}")
    return patched


def spki_pin(cert: x509.Certificate) -> str:
    der = cert.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return base64.urlsafe_b64encode(hashlib.sha256(der).digest()).decode("ascii").rstrip("=")


def reissue_short_lived_cert(
    cert_pem: bytes,
    key_pem: bytes,
    *,
    lifetime_seconds: int = _SHORT_LIVED_SECONDS,
    now: datetime | None = None,
) -> tuple[bytes, bytes, str]:
    """Issue a short-lived cert for the existing key; returns (cert_pem, key_pem, pin)."""
    if not 60 <= lifetime_seconds <= 86400:
        raise RenewalSmokeError("short-lived certificate duration out of range")
    try:
        old = x509.load_pem_x509_certificate(cert_pem)
        key = serialization.load_pem_private_key(key_pem, password=None)
    except (ValueError, TypeError) as exc:
        raise RenewalSmokeError("invalid existing TLS pair") from exc
    if not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(key.curve, ec.SECP256R1):
        raise RenewalSmokeError("existing egress TLS key must be P-256")
    old_pub = old.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    key_pub = key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    if old_pub != key_pub:
        raise RenewalSmokeError("existing egress certificate/key mismatch")
    old_pin = spki_pin(old)
    instant = now or datetime.now(UTC)
    if instant.tzinfo is None:
        instant = instant.replace(tzinfo=UTC)
    # X.509 validity is encoded at whole-second precision; truncate the clock so
    # the stored certificate always matches the requested window.
    instant = instant.astimezone(UTC).replace(microsecond=0)
    not_before = instant - timedelta(minutes=5)
    not_after = instant + timedelta(seconds=lifetime_seconds)
    builder = (
        x509.CertificateBuilder()
        .subject_name(old.subject)
        .issuer_name(old.subject)
        .public_key(old.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
    )
    try:
        san = old.extensions.get_extension_for_class(x509.SubjectAlternativeName)
    except x509.ExtensionNotFound:
        san = None
    if san is not None:
        builder = builder.add_extension(san.value, critical=san.critical)
    new = builder.sign(key, hashes.SHA256())
    new_pin = spki_pin(new)
    if new_pin != old_pin:
        raise RenewalSmokeError("same-key reissue changed the SPKI pin")
    if new.not_valid_after_utc != not_after:
        raise RenewalSmokeError("reissued certificate validity mismatch")
    pem = new.public_bytes(serialization.Encoding.PEM)
    return pem, key_pem, new_pin


def atomic_write_preserving(path: Path, data: bytes) -> None:
    """Atomically replace path, preserving mode and owner when running as root."""
    info = path.stat()
    tmp = path.with_name(f".{path.name}.tmp-{os.getpid()}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, stat.S_IMODE(info.st_mode))
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp, stat.S_IMODE(info.st_mode))
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            os.chown(tmp, info.st_uid, info.st_gid)
        os.replace(tmp, path)
    except Exception:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise


def certificate_pin_from_file(path: Path) -> tuple[str, datetime]:
    try:
        cert = x509.load_pem_x509_certificate(path.read_bytes())
    except (OSError, ValueError) as exc:
        raise RenewalSmokeError(f"cannot load certificate {path.name}") from exc
    return spki_pin(cert), cert.not_valid_after_utc


def fetch_tls_certificate(host: str, port: int, timeout: float = 4.0) -> x509.Certificate:
    """Fetch the real leaf certificate from an HTTPS listener on the overlay."""
    try:
        pem = ssl.get_server_certificate((host, port), timeout=timeout)
        return x509.load_pem_x509_certificate(pem.encode("ascii"))
    except (OSError, ssl.SSLError, ValueError) as exc:
        raise RenewalSmokeError("metrics TLS handshake failed") from exc


def metrics_endpoint(metrics_url: str) -> tuple[str, int]:
    parsed = urlsplit(metrics_url)
    if parsed.scheme != "https" or not parsed.hostname:
        raise RenewalSmokeError("control-plane metrics_url is not an HTTPS origin")
    try:
        port = parsed.port
    except ValueError as exc:
        raise RenewalSmokeError("control-plane metrics_url has an invalid port") from exc
    if port is None:
        port = 443
    return parsed.hostname, port


def normalize_control_snapshot(raw: Mapping[str, Any]) -> dict[str, Any]:
    """Normalize the JSON returned by the control-plane SQLite reader."""
    pin_set_raw = raw.get("pin_set", [])
    if not isinstance(pin_set_raw, list) or not all(isinstance(item, str) for item in pin_set_raw):
        raise RenewalSmokeError("control pin_set is malformed")
    pins = raw.get("tls_pins")
    if not isinstance(pins, list):
        raise RenewalSmokeError("control tls pin history is malformed")
    pin_status: dict[str, str] = {}
    for item in pins:
        if not isinstance(item, dict) or not isinstance(item.get("spki_sha256"), str):
            raise RenewalSmokeError("control tls pin entry is malformed")
        pin_status[item["spki_sha256"]] = str(item.get("status", ""))
    audit = raw.get("audit")
    if not isinstance(audit, list):
        raise RenewalSmokeError("control audit subset is malformed")
    try:
        rev = int(raw.get("subscription_rev", 0))
    except (TypeError, ValueError) as exc:
        raise RenewalSmokeError("control subscription_rev is malformed") from exc
    metrics_pin = raw.get("metrics_spki_sha256")
    active_pin = raw.get("spki_sha256")
    if not isinstance(metrics_pin, str) or not isinstance(active_pin, str):
        raise RenewalSmokeError("control registration lacks SPKI pins")
    return {
        "phase": raw.get("phase"),
        "metrics_url": raw.get("metrics_url"),
        "metrics_pin": metrics_pin,
        "active_pin": active_pin,
        "pin_set": list(pin_set_raw),
        "subscription_rev": rev,
        "tls_pins": pin_status,
        "audit": sorted(
            (item for item in audit if isinstance(item, dict)),
            key=lambda item: int(item.get("seq", 0)),
        ),
    }


def load_ctl_state(path: Path) -> dict[str, Any]:
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise RenewalSmokeError("egress-ctl state.json is unreadable") from exc
    if not isinstance(doc, dict) or not isinstance(doc.get("tls"), dict) or not isinstance(doc.get("registration"), dict):
        raise RenewalSmokeError("egress-ctl state.json is malformed")
    return doc


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise RenewalSmokeError(message)


def validate_baseline_revision(control: Mapping[str, Any], ctl_state: Mapping[str, Any]) -> None:
    """The ctl persists the last revision it saw; control may legitimately bump past it."""
    control_rev = control.get("subscription_rev", 0)
    state_rev = ctl_state.get("registration", {}).get("subscription_rev")
    _require(
        isinstance(state_rev, int) and not isinstance(state_rev, bool) and 0 < state_rev <= control_rev,
        "baseline ctl subscription_rev is not a prior control revision",
    )


def validate_pre_switch(
    control: Mapping[str, Any],
    ctl_state: Mapping[str, Any],
    proxy_status: Mapping[str, Any],
    host_hy2_pin: str,
    old_pin: str,
    new_pin: str,
    old_metrics_pin: str,
    baseline_rev: int,
) -> None:
    """Assert the real pre-switch state keeps old service live and both pins staged."""
    _require(old_pin != new_pin and _PIN_RE.fullmatch(new_pin) is not None, "invalid candidate HY2 pin")
    _require(control.get("phase") in ("active", "degraded"), "control egress phase is not active")
    _require(control.get("metrics_pin") == old_metrics_pin, "control metrics pin mismatch")
    _require(sorted(control.get("pin_set", [])) == sorted([old_pin, new_pin]), "control pin_set must hold old+new pins")
    _require(control.get("subscription_rev", 0) > baseline_rev, "control subscription_rev did not advance on stage")
    pins = control.get("tls_pins", {})
    _require(pins.get(old_pin) == "active", "old HY2 pin must remain active in control TLS history")
    _require(pins.get(new_pin) == "staged", "new HY2 pin must be staged before confirmation")
    tls = ctl_state.get("tls", {})
    reg = ctl_state.get("registration", {})
    _require(tls.get("hy2_pin") == old_pin, "ctl active HY2 pin changed before confirmation")
    _require(tls.get("staged_hy2_pin") == new_pin, "ctl staged_hy2_pin missing candidate")
    _require(tls.get("metrics_pin") == old_metrics_pin, "ctl metrics pin changed unexpectedly")
    _require(reg.get("active") is True and reg.get("hy2_pin_staged") is True, "ctl registration not active/staged")
    # The stage response must have advanced the persisted revision past the
    # baseline. Control's global revision may be higher due to unrelated bumps
    # (device changes, traffic health transitions), so only bound it above.
    staged_rev = reg.get("subscription_rev")
    _require(
        isinstance(staged_rev, int) and not isinstance(staged_rev, bool)
        and baseline_rev < staged_rev <= control.get("subscription_rev", 0),
        "ctl lost control subscription_rev after stage",
    )
    _require(host_hy2_pin == old_pin, "host HY2 certificate changed before confirmation")
    _require(proxy_status.get("ok") is True, "proxy status not OK before switch")
    _require(proxy_status.get("tls_pin") == old_pin, "proxy active TLS pin changed before confirmation")
    children = proxy_status.get("children")
    _require(isinstance(children, list) and len(children) > 0, "proxy reports no supervised children")
    _require(all(isinstance(child, dict) and child.get("running") is True for child in children),
             "proxy child process not running before switch")
    audit = control.get("audit", [])
    stage_events = [
        item for item in audit
        if item.get("action") == "egress-tls-stage" and item.get("target") == new_pin
    ]
    _require(bool(stage_events), "control audit has no egress-tls-stage for new pin")
    _require(not any(
        item.get("action") == "egress-tls-retire" and item.get("target") == new_pin and item.get("seq", 0) > stage_events[-1].get("seq", 0)
        for item in audit
    ), "candidate pin was already retired before switch")


def validate_post_switch(
    control: Mapping[str, Any],
    ctl_state: Mapping[str, Any],
    proxy_status_before: Mapping[str, Any],
    proxy_status_after: Mapping[str, Any],
    host_hy2_pin: str,
    host_metrics_pin: str,
    old_pin: str,
    new_pin: str,
    old_metrics_pin: str,
    old_metrics_not_after: datetime,
    pre_switch_rev: int,
) -> None:
    """Assert old pin retirement happened after reload and metrics kept its pin."""
    _require(control.get("phase") in ("active", "degraded"), "control egress phase is not active after switch")
    _require(control.get("metrics_pin") == old_metrics_pin, "control metrics pin changed")
    _require(control.get("pin_set") == [new_pin], "control pin_set must contain only the new HY2 pin")
    _require(control.get("active_pin") == new_pin, "control active HY2 pin is not the new pin")
    _require(control.get("subscription_rev", 0) > pre_switch_rev,
             "control subscription_rev did not cover stage and retire")
    pins = control.get("tls_pins", {})
    _require(pins.get(old_pin) == "retired", "old HY2 pin was not retired in control history")
    _require(pins.get(new_pin) == "active", "new HY2 pin is not active in control history")
    audit = control.get("audit", [])
    stage_seq = max((
        int(item.get("seq", 0)) for item in audit
        if item.get("action") == "egress-tls-stage" and item.get("target") == new_pin
    ), default=0)
    retire_seq = max((
        int(item.get("seq", 0)) for item in audit
        if item.get("action") == "egress-tls-retire" and item.get("target") == old_pin
    ), default=0)
    _require(stage_seq > 0 and retire_seq > stage_seq, "control audit order must be stage new then retire old")
    tls = ctl_state.get("tls", {})
    reg = ctl_state.get("registration", {})
    _require(tls.get("hy2_pin") == new_pin, "ctl active HY2 pin was not updated")
    _require(tls.get("staged_hy2_pin") in (None, ""), "ctl staged_hy2_pin not cleared")
    _require(not tls.get("pending_retire"), "ctl has unresolved pending pin retirement")
    _require(tls.get("last_renewal_result") == "rotated", "ctl renewal result is not rotated")
    _require(tls.get("last_renewal_error") in (None, ""), "ctl recorded a renewal error")
    _require(tls.get("metrics_pin") == old_metrics_pin, "ctl metrics pin changed during same-key renewal")
    _require(host_hy2_pin == new_pin, "host HY2 certificate pin is not the new pin")
    _require(host_metrics_pin == old_metrics_pin, "host metrics certificate pin changed")
    retired_rev = reg.get("subscription_rev")
    _require(
        isinstance(retired_rev, int) and not isinstance(retired_rev, bool)
        and pre_switch_rev < retired_rev <= control.get("subscription_rev", 0),
        "ctl lost latest control subscription_rev after retire",
    )
    try:
        new_metrics_not_after = datetime.fromisoformat(str(tls.get("metrics_not_after", "")))
    except ValueError as exc:
        raise RenewalSmokeError("ctl metrics_not_after is malformed") from exc
    _require(new_metrics_not_after > old_metrics_not_after, "metrics certificate validity was not extended")
    _require(proxy_status_before.get("ok") is True and proxy_status_after.get("ok") is True,
             "proxy status not OK across reload")
    _require(proxy_status_after.get("tls_pin") == new_pin, "proxy active TLS pin was not updated")
    _require(proxy_status_after.get("mode") == "restart", "proxy did not reload in deterministic restart mode")
    _require(bool(proxy_status_after.get("reloaded_at")), "proxy did not record reload time")
    children_before = {child.get("name"): child.get("pid") for child in proxy_status_before.get("children", [])
                       if isinstance(child, dict)}
    children_after = {child.get("name"): child.get("pid") for child in proxy_status_after.get("children", [])
                      if isinstance(child, dict)}
    _require(children_before and children_after and set(children_before) == set(children_after),
             "proxy child set changed unexpectedly on reload")
    _require(all(isinstance(pid, int) and pid > 0 for pid in children_after.values()),
             "proxy child PID invalid after reload")
    _require(all(children_before[name] != children_after[name] for name in children_after),
             "proxy did not restart real supervised children on reload")
    _require(all(child.get("running") is True for child in proxy_status_after.get("children", [])
                 if isinstance(child, dict)), "proxy child not running after reload")


def validate_old_pair_preserved_after_failure(
    control: Mapping[str, Any],
    ctl_state: Mapping[str, Any],
    proxy_status_before: Mapping[str, Any],
    proxy_status_after: Mapping[str, Any],
    host_hy2_pin: str,
    old_pin: str,
    failed_pin: str,
) -> None:
    """Pure model for failed-reload fallback (Go real-process tests exercise IO)."""
    _require(control.get("pin_set") == [old_pin], "failed renewal must keep only old pin active")
    _require(control.get("tls_pins", {}).get(old_pin) == "active", "old pin must remain active on failure")
    _require(host_hy2_pin == old_pin, "host old pair must be restored after failure")
    _require(ctl_state.get("tls", {}).get("hy2_pin") == old_pin, "ctl active pin changed on failure")
    _require(ctl_state.get("tls", {}).get("staged_hy2_pin") in (None, ""),
             "staged pin not cleared after failure")
    _require(proxy_status_before.get("tls_pin") == old_pin and proxy_status_after.get("tls_pin") == old_pin,
             "proxy must keep serving old pair on failed reload")
    audit = control.get("audit", [])
    _require(any(item.get("action") == "egress-tls-retire" and item.get("target") == failed_pin for item in audit),
             "failed candidate pin was not compensated/retired")
    _require(not any(item.get("action") == "egress-tls-retire" and item.get("target") == old_pin for item in audit),
             "old pin must never be retired on failed reload")


CONTROL_STATE_SCRIPT = r"""
import json, sqlite3
db = sqlite3.connect("file:/var/lib/ownmesh/control.db?mode=ro", uri=True)
row = db.execute(
    "SELECT phase,node_id,metrics_url,metrics_spki_sha256,spki_sha256,pin_set_json FROM egress_registration WHERE id=1"
).fetchone()
if row is None:
    raise SystemExit("egress_registration missing")
sub = db.execute("SELECT value FROM settings WHERE key='subscription_rev'").fetchone()
try:
    subscription_rev = int(json.loads(sub[0])) if sub else 0
except Exception:
    subscription_rev = 0
pins = [
    {"spki_sha256": r[0], "status": r[1], "staged_at": r[2], "activated_at": r[3], "retired_at": r[4]}
    for r in db.execute(
        "SELECT spki_sha256,status,staged_at,activated_at,retired_at FROM egress_tls_pins ORDER BY staged_at,spki_sha256"
    )
]
audit = [
    {"seq": r[0], "at": r[1], "action": r[2], "result": r[3], "target": r[4], "detail": r[5]}
    for r in db.execute(
        "SELECT seq,at,action,result,target,detail_json FROM audit_log "
        "WHERE action IN ('egress-tls-stage','egress-tls-retire') ORDER BY seq DESC LIMIT 32"
    )
]
print(json.dumps({
    "phase": row[0], "node_id": row[1], "metrics_url": row[2], "metrics_spki_sha256": row[3],
    "spki_sha256": row[4], "pin_set": json.loads(row[5] or "[]"), "subscription_rev": subscription_rev,
    "tls_pins": pins, "audit": audit,
}))
"""

PROXYCTL_PROBE_SCRIPT = r"""
import json, socket, sys
command = sys.argv[1] if len(sys.argv) > 1 else "status"
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.settimeout(3.0)
sock.connect("/run/ownmesh/egress/proxy/control.sock")
sock.sendall((json.dumps({"command": command}) + "\n").encode("ascii"))
data = bytearray()
while not data.endswith(b"\n") and len(data) < 65536:
    chunk = sock.recv(65536)
    if not chunk:
        break
    data.extend(chunk)
print(data.decode("utf-8", "replace").strip())
"""


def _compose_argv(ctx: RenewalContext, *args: str) -> list[str]:
    return [
        "docker", "compose",
        "--project-directory", str(ctx.config_dir),
        "--env-file", str(ctx.env_file),
        "-f", str(ctx.compose_file),
        "-p", ctx.project,
        *args,
    ]


def _run(argv: Sequence[str], *, timeout: float = 60.0, input_text: str | None = None) -> str:
    try:
        proc = subprocess.run(
            list(argv), input=input_text, text=True, capture_output=True,
            timeout=timeout, check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise RenewalSmokeError("required command could not be executed") from exc
    if proc.returncode != 0:
        raise RenewalSmokeError(f"command failed (exit {proc.returncode}): {argv[0]}")
    return proc.stdout


def _control_snapshot(ctx: RenewalContext) -> dict[str, Any]:
    out = _run(_compose_argv(ctx, "exec", "-T", ctx.control_service, "python", "-c", CONTROL_STATE_SCRIPT))
    lines = [line for line in out.splitlines() if line.strip()]
    if not lines:
        raise RenewalSmokeError("control state reader produced no output")
    try:
        raw = json.loads(lines[-1])
    except json.JSONDecodeError as exc:
        raise RenewalSmokeError("control state reader returned malformed JSON") from exc
    if not isinstance(raw, dict):
        raise RenewalSmokeError("control state reader returned non-object JSON")
    return normalize_control_snapshot(raw)


def _proxy_status(ctx: RenewalContext) -> dict[str, Any]:
    if not _HOST_RUNTIME_DIR.is_dir():
        raise RenewalSmokeError("host egress runtime directory is missing")
    with tempfile.TemporaryDirectory(prefix="ownmesh-renewal-probe-") as tmp:
        path = Path(tmp)
        os.chmod(path, 0o755)
        script = path / "proxyctl_probe.py"
        script.write_text(PROXYCTL_PROBE_SCRIPT, encoding="utf-8")
        os.chmod(script, 0o644)
        argv = [
            "docker", "run", "--rm", "--pull", "never", "--network", "none", "--read-only",
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
            "--user", "10003:10003", "--group-add", str(ctx.egress_gid),
            "-v", f"{_HOST_RUNTIME_DIR}:/run/ownmesh/egress:ro",
            "-v", f"{path}:/probe:ro",
            "--entrypoint", "python", ctx.python_image, "-B", "/probe/proxyctl_probe.py", "status",
        ]
        out = _run(argv, timeout=20)
    try:
        doc = json.loads(out.strip())
    except json.JSONDecodeError as exc:
        raise RenewalSmokeError("proxy control.sock status is malformed") from exc
    if not isinstance(doc, dict):
        raise RenewalSmokeError("proxy control.sock status is not an object")
    return doc


def _wait(description: str, timeout: float, probe: Any) -> Any:
    deadline = time.monotonic() + timeout
    last_error: Exception | None = None
    while time.monotonic() < deadline:
        try:
            value = probe()
            if value:
                return value
        except RenewalSmokeError as exc:
            last_error = exc
        time.sleep(0.25)
    if last_error is not None:
        raise RenewalSmokeError(f"timed out waiting for {description}: {last_error}") from last_error
    raise RenewalSmokeError(f"timed out waiting for {description}")


def _verify_metrics_certificate(metrics_url: str, expected_pin: str, *, minimum_not_after: datetime | None = None) -> datetime:
    host, port = metrics_endpoint(metrics_url)
    cert = fetch_tls_certificate(host, port)
    if spki_pin(cert) != expected_pin:
        raise RenewalSmokeError("metrics TLS leaf SPKI does not match registered pin")
    if cert.not_valid_after_utc <= datetime.now(UTC):
        raise RenewalSmokeError("metrics TLS certificate is expired")
    if minimum_not_after is not None and cert.not_valid_after_utc <= minimum_not_after:
        raise RenewalSmokeError("metrics TLS listener did not reload extended certificate")
    return cert.not_valid_after_utc


def run_renewal_smoke(ctx: RenewalContext, *, lifetime_seconds: int = _SHORT_LIVED_SECONDS) -> dict[str, Any]:
    """Execute the destructive renewal drill on a disposable Linux Docker host."""
    if sys.platform != "linux" or not hasattr(os, "geteuid") or os.geteuid() != 0:
        raise RenewalSmokeError("real renewal smoke requires Linux and root")
    baseline_control = _control_snapshot(ctx)
    baseline_state = load_ctl_state(ctx.egress_state_file)
    _require(baseline_control["phase"] in ("active", "degraded"), "baseline egress is not active")
    old_pin = str(baseline_state["tls"].get("hy2_pin", ""))
    old_metrics_pin = str(baseline_state["tls"].get("metrics_pin", ""))
    _require(_PIN_RE.fullmatch(old_pin) is not None and _PIN_RE.fullmatch(old_metrics_pin) is not None,
             "baseline state lacks TLS pins")
    _require(baseline_control["pin_set"] == [old_pin], "baseline control pin_set must contain exactly the active HY2 pin")
    _require(baseline_control["metrics_pin"] == old_metrics_pin, "baseline metrics pin mismatch")
    _require(baseline_control["active_pin"] == old_pin, "baseline active pin mismatch")
    _require(baseline_state["registration"].get("active") is True and
             baseline_state["registration"].get("hy2_pin_staged") is True, "baseline registration is not active")
    validate_baseline_revision(baseline_control, baseline_state)
    baseline_proxy = _proxy_status(ctx)
    _require(baseline_proxy.get("ok") is True and baseline_proxy.get("tls_pin") == old_pin,
             "baseline proxy control.sock is not serving the old pin")
    host_hy2_pin_before, _ = certificate_pin_from_file(ctx.tls_dir / "hy2" / "cert.pem")
    host_metrics_pin_before, metrics_not_after_before = certificate_pin_from_file(ctx.tls_dir / "metrics" / "cert.pem")
    _require(host_hy2_pin_before == old_pin and host_metrics_pin_before == old_metrics_pin,
             "baseline host TLS files do not match registered pins")
    _verify_metrics_certificate(baseline_control["metrics_url"] or "", old_metrics_pin)

    _run(_compose_argv(ctx, "stop", "egress-ctl", "egress-proxy"))
    hy2_cert_path = ctx.tls_dir / "hy2" / "cert.pem"
    hy2_key_path = ctx.tls_dir / "hy2" / "key.pem"
    metrics_cert_path = ctx.tls_dir / "metrics" / "cert.pem"
    metrics_key_path = ctx.tls_dir / "metrics" / "key.pem"
    hy2_cert, hy2_key = hy2_cert_path.read_bytes(), hy2_key_path.read_bytes()
    metrics_cert, metrics_key = metrics_cert_path.read_bytes(), metrics_key_path.read_bytes()
    new_hy2_cert, _, pin = reissue_short_lived_cert(
        hy2_cert, hy2_key, lifetime_seconds=lifetime_seconds
    )
    _require(pin == old_pin, "HY2 same-key reissue changed pin")
    new_metrics_cert, _, metrics_pin = reissue_short_lived_cert(
        metrics_cert, metrics_key, lifetime_seconds=lifetime_seconds
    )
    _require(metrics_pin == old_metrics_pin, "metrics same-key reissue changed pin")
    short_metrics_not_after = x509.load_pem_x509_certificate(new_metrics_cert).not_valid_after_utc
    if short_metrics_not_after >= metrics_not_after_before:
        raise RenewalSmokeError("short-lived metrics certificate was not shortened")
    atomic_write_preserving(hy2_cert_path, new_hy2_cert)
    atomic_write_preserving(metrics_cert_path, new_metrics_cert)
    ctl_text = ctx.ctl_config.read_text(encoding="utf-8")
    proxy_text = ctx.proxy_config.read_text(encoding="utf-8")
    patched_ctl = patch_toml_sections(ctl_text, _CTL_OVERRIDES)
    patched_proxy = patch_toml_sections(proxy_text, _PROXY_OVERRIDES)
    atomic_write_preserving(ctx.ctl_config, patched_ctl.encode("utf-8"))
    atomic_write_preserving(ctx.proxy_config, patched_proxy.encode("utf-8"))
    try:
        ctx.confirm_host_file.unlink()
    except FileNotFoundError:
        pass

    _run(_compose_argv(ctx, "up", "-d", "--no-deps", "--pull", "never", "--force-recreate", "--wait",
                       "--wait-timeout", "30", "egress-ctl"), timeout=120)
    pre_switch = _wait("ctl to stage a fresh HY2 pin", 30, lambda: _pre_switch_snapshot(ctx, old_pin, old_metrics_pin))
    _run(_compose_argv(ctx, "up", "-d", "--no-deps", "--pull", "never", "--force-recreate", "--wait",
                       "--wait-timeout", "30", "egress-proxy"), timeout=120)
    proxy_before = _wait("proxy control.sock to report old active pair", 20, lambda: _proxy_old_ready(ctx, old_pin))
    pre_switch = _wait("pre-switch control+state consistency", 10, lambda: _pre_switch_snapshot(ctx, old_pin, old_metrics_pin))
    staged_pin = str(pre_switch["state"]["tls"]["staged_hy2_pin"])
    host_hy2_pin_still_old, _ = certificate_pin_from_file(hy2_cert_path)
    validate_pre_switch(
        pre_switch["control"], pre_switch["state"], proxy_before,
        host_hy2_pin_still_old, old_pin, staged_pin, old_metrics_pin,
        baseline_control["subscription_rev"],
    )
    print("PASS egress renewal pre-switch old+new pins coexist and old pair remains live", flush=True)

    # Operator confirmation file is in the ctl-writable state volume.
    tmp_confirm = ctx.confirm_host_file.with_name(".renewal.confirm.tmp")
    tmp_confirm.write_text(staged_pin + "\n", encoding="utf-8")
    os.chmod(tmp_confirm, 0o644)
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        os.chown(tmp_confirm, 10003, ctx.egress_gid)
    os.replace(tmp_confirm, ctx.confirm_host_file)

    post_switch = _wait("HY2 rotation and metrics renewal to complete", 45,
                        lambda: _post_switch_snapshot(ctx, old_pin, staged_pin, old_metrics_pin))
    proxy_after = _wait("proxy reload to report the new active pin", 20,
                        lambda: _proxy_new_ready(ctx, staged_pin))
    host_hy2_pin_after, _ = certificate_pin_from_file(hy2_cert_path)
    host_metrics_pin_after, _ = certificate_pin_from_file(metrics_cert_path)
    validate_post_switch(
        post_switch["control"], post_switch["state"], proxy_before, proxy_after,
        host_hy2_pin_after, host_metrics_pin_after, old_pin, staged_pin,
        old_metrics_pin, short_metrics_not_after, pre_switch["control"]["subscription_rev"],
    )
    new_metrics_served_not_after = _verify_metrics_certificate(
        post_switch["control"]["metrics_url"] or "", old_metrics_pin,
        minimum_not_after=short_metrics_not_after,
    )
    if new_metrics_served_not_after <= short_metrics_not_after:
        raise RenewalSmokeError("metrics certificate did not extend beyond the short-lived pair")
    try:
        ctx.confirm_host_file.unlink()
    except FileNotFoundError:
        pass
    print("PASS egress renewal proxy reloaded real children and retired old pin after switch", flush=True)
    print("PASS egress renewal metrics same-key pin preserved and TLS reloaded", flush=True)
    return {
        "old_hy2_pin": old_pin,
        "new_hy2_pin": staged_pin,
        "metrics_pin": old_metrics_pin,
        "pre_switch_subscription_rev": pre_switch["control"]["subscription_rev"],
        "post_switch_subscription_rev": post_switch["control"]["subscription_rev"],
    }


def _pre_switch_snapshot(ctx: RenewalContext, old_pin: str, old_metrics_pin: str) -> dict[str, Any] | None:
    state = load_ctl_state(ctx.egress_state_file)
    staged = state["tls"].get("staged_hy2_pin")
    if not staged or staged == old_pin or state["tls"].get("hy2_pin") != old_pin:
        return None
    control = _control_snapshot(ctx)
    if old_pin not in control["pin_set"] or staged not in control["pin_set"]:
        return None
    if control["tls_pins"].get(staged) != "staged" or control["metrics_pin"] != old_metrics_pin:
        return None
    return {"state": state, "control": control}


def _post_switch_snapshot(
    ctx: RenewalContext, old_pin: str, new_pin: str, old_metrics_pin: str
) -> dict[str, Any] | None:
    state = load_ctl_state(ctx.egress_state_file)
    tls = state["tls"]
    if tls.get("hy2_pin") != new_pin or tls.get("staged_hy2_pin") or tls.get("last_renewal_result") != "rotated":
        return None
    if tls.get("last_renewal_error") or tls.get("metrics_pin") != old_metrics_pin:
        return None
    control = _control_snapshot(ctx)
    if control["pin_set"] != [new_pin] or control["tls_pins"].get(old_pin) != "retired":
        return None
    return {"state": state, "control": control}


def _proxy_old_ready(ctx: RenewalContext, old_pin: str) -> dict[str, Any] | None:
    status = _proxy_status(ctx)
    if (
        status.get("ok") is True
        and status.get("tls_pin") == old_pin
        and status.get("children")
        and all(isinstance(child, dict) and child.get("running") is True for child in status["children"])
    ):
        return status
    return None


def _proxy_new_ready(ctx: RenewalContext, new_pin: str) -> dict[str, Any] | None:
    status = _proxy_status(ctx)
    if (
        status.get("ok") is True
        and status.get("tls_pin") == new_pin
        and status.get("mode") == "restart"
        and all(isinstance(child, dict) and child.get("running") is True for child in status.get("children", []))
    ):
        return status
    return None


def main(argv: Sequence[str] | None = None, environ: Mapping[str, str] | None = None) -> int:
    _ = argv
    try:
        ctx = parse_env(os.environ if environ is None else environ)
        result = run_renewal_smoke(ctx)
    except RenewalSmokeError as exc:
        print(f"egress renewal smoke failed: {exc}", file=sys.stderr)
        return 1
    print(
        "PASS egress renewal lifecycle complete: "
        f"subscription_rev {result['pre_switch_subscription_rev']} -> {result['post_switch_subscription_rev']}",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
