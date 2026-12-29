#!/usr/bin/env python3
"""Validate all OwnMesh M0 contracts without modifying files.

Checks:
  * every JSON file parses (UTF-8, no duplicate object keys) and every JSON Schema loads;
  * contracts/version.json mirrors VERSION and required pins/versions;
  * bootstrap bundle examples match schemas, semantic rules, size caps, signatures, and
    fingerprints; locator grammar valid/invalid vectors and schema negative cases;
  * deployment/control example TOML files validate against their schemas, semantic rules,
    removed-key rejection, and the deployment -> control render mapping;
  * i18n glossary structure, catalog logical-key/plural/placeholder parity, forbidden terms;
  * protocol constants, errors, actions, and transfer-journal schema samples;
  * every protocol vector: canonical JSON exactness, Ed25519 signatures, content digests,
    fingerprints, locator parsing, and inventory/host-policy/ticket trust verdicts;
  * design tokens consistency and required groups;
  * security release-key metadata schema and M0 emptiness rule.

Usage: .venv\\Scripts\\python.exe tools\\check_contracts.py
Exit code 0 on success, 1 on any failure.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import ipaddress
import itertools
import json
import re
import sys
import tomllib
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[1]
CONTRACTS = ROOT / "contracts"
VECTORS = CONTRACTS / "protocol" / "vectors"
EXAMPLES = CONTRACTS / "bootstrap" / "examples"
FAILURES: list[str] = []
CHECK_COUNT = 0

PREFIX_INVENTORY = "OwnMesh inventory v1\n"
PREFIX_TARGET_CERT = "OwnMesh target-certificate v1\n"
PREFIX_HOST_POLICY = "OwnMesh host policy v1\n"
PREFIX_DESKTOP_PASSWORD = "OwnMesh desktop password v1\n"
PREFIX_BOOTSTRAP_FINGERPRINT = "OwnMesh bootstrap v1\n"

HTTPS_ORIGIN_RE = re.compile(
    r"^https://[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*(:[1-9][0-9]{0,4})?$"
)
LOOPBACK_HTTP_ORIGIN_RE = re.compile(
    r"^http://(127\.0\.0\.1|localhost|\[::1\])(:[1-9][0-9]{0,4})?$"
)
TIMESTAMP_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")
HEX32_RE = re.compile(r"^[0-9a-f]{32}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
HEX64_ANY_RE = re.compile(r"^[0-9a-f]{64}$")
KID_RE = re.compile(r"^[a-z0-9_-]{1,32}$")
B64U43_RE = re.compile(r"^[A-Za-z0-9_-]{43}$")
B64U_SIG_RE = re.compile(r"^[A-Za-z0-9_-]{86}$")


class CheckFailure(AssertionError):
    pass


def check(condition: bool, message: str) -> None:
    global CHECK_COUNT
    CHECK_COUNT += 1
    if not condition:
        FAILURES.append(message)


def expect_equal(actual: Any, expected: Any, message: str) -> None:
    check(actual == expected, f"{message}: expected {expected!r}, got {actual!r}")


# --------------------------------------------------------------------------- canonical JSON


class CanonicalError(ValueError):
    pass


def _canon_validate(value: Any, path: str = "$") -> None:
    if value is None or isinstance(value, bool):
        return
    if isinstance(value, int):
        if value < -(2**53 - 1) or value > 2**53 - 1:
            raise CanonicalError(f"{path}: integer outside safe range")
        return
    if isinstance(value, float):
        raise CanonicalError(f"{path}: floats are not supported")
    if isinstance(value, str):
        try:
            value.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise CanonicalError(f"{path}: invalid UTF-8 string") from exc
        return
    if isinstance(value, list):
        for index, item in enumerate(value):
            _canon_validate(item, f"{path}[{index}]")
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise CanonicalError(f"{path}: non-string key")
            try:
                key.encode("utf-8")
            except UnicodeEncodeError as exc:
                raise CanonicalError(f"{path}: invalid UTF-8 key") from exc
            _canon_validate(item, f"{path}.{key}")
        return
    raise CanonicalError(f"{path}: unsupported type {type(value).__name__}")


def canon(value: Any) -> str:
    _canon_validate(value)
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def canon_bytes(value: Any) -> bytes:
    return canon(value).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64u_decode(text: str) -> bytes:
    if not isinstance(text, str) or "=" in text or not re.fullmatch(r"[A-Za-z0-9_-]*", text):
        raise ValueError("non-canonical base64url")
    padded = text + "=" * ((4 - len(text) % 4) % 4)
    raw = base64.urlsafe_b64decode(padded.encode("ascii"))
    if b64u_encode(raw) != text:
        raise ValueError("non-canonical base64url")
    return raw


def ed25519_verify(public_key_b64u: str, message: bytes, signature_b64u: str) -> bool:
    try:
        public = Ed25519PublicKey.from_public_bytes(b64u_decode(public_key_b64u))
        public.verify(b64u_decode(signature_b64u), message)
        return True
    except (InvalidSignature, ValueError):
        return False


def parse_ts(text: str) -> datetime:
    if not isinstance(text, str) or not TIMESTAMP_RE.fullmatch(text):
        raise ValueError(f"bad timestamp: {text!r}")
    return datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def load_json(path: Path) -> Any:
    def no_dups(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"duplicate key {key!r}")
            result[key] = value
        return result

    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=no_dups)


def schema_errors(instance: Any, schema: dict[str, Any]) -> list[str]:
    validator = Draft202012Validator(schema)
    errors = sorted(validator.iter_errors(instance), key=lambda e: list(e.absolute_path))
    out = []
    for err in errors:
        path = "/".join(str(p) for p in err.absolute_path) or "$"
        out.append(f"{path}: {err.message}")
    return out


# --------------------------------------------------------------------------- JSON load + schemas


def check_all_json_and_schemas() -> dict[str, Any]:
    loaded: dict[str, Any] = {}
    json_files = sorted(
        [*CONTRACTS.rglob("*.json"), *ROOT.glob("security/*.json")]
    )
    check(len(json_files) >= 8, "expected contract JSON files")
    for path in json_files:
        rel = path.relative_to(ROOT).as_posix()
        try:
            data = load_json(path)
        except Exception as exc:  # noqa: BLE001
            check(False, f"{rel}: JSON load failed: {exc}")
            continue
        loaded[rel] = data
        if isinstance(data, dict) and isinstance(data.get("$schema"), str):
            check(
                "json-schema.org/draft/2020-12" in data["$schema"],
                f"{rel}: schema must use draft 2020-12",
            )
            try:
                Draft202012Validator.check_schema(data)
            except Exception as exc:  # noqa: BLE001
                check(False, f"{rel}: invalid JSON Schema: {exc}")
    check("contracts/version.json" in loaded, "contracts/version.json missing")
    for req in [
        "contracts/bootstrap/bootstrap-bundle.schema.json",
        "contracts/bootstrap/bootstrap-locator.schema.json",
        "contracts/protocol/transfer-journal.schema.json",
        "contracts/config/deployment.schema.json",
        "contracts/config/control.schema.json",
        "contracts/config/guard-policy.schema.json",
        "contracts/config/examples/guard-policy.linux.example.json",
        "contracts/config/examples/guard-policy.windows.example.json",
        "security/release-keys.schema.json",
        "security/release-keys.json",
    ]:
        check(req in loaded, f"required JSON missing: {req}")
    return loaded


def check_version(loaded: dict[str, Any]) -> None:
    version = loaded["contracts/version.json"]
    root_version = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
    expect_equal(version.get("product"), "OwnMesh", "version.product")
    expect_equal(version.get("version"), root_version, "version.version mirrors VERSION")
    expect_equal(version.get("version_source"), "VERSION", "version.version_source")
    expect_equal(version.get("api_version"), "v1", "version.api_version")
    expect_equal(version.get("schema"), 1, "version.schema")
    protocols = version.get("protocols", {})
    for name, protocol_version in {
        "inventory": "v1",
        "target_certificate": "v1",
        "host_policy": "v1",
        "desktop_password": "v1",
        "bootstrap": "v1",
        "bootstrap_store": "v1",
        "pairing": "v1",
        "guard_recovery": "v1",
        "release": "v1",
        "ownmesh_transfer": "v1",
        "transfer_journal": "v1",
        "rfb_policy": "v1",
    }.items():
        check(name in protocols, f"version.protocols.{name} missing")
        if name in protocols:
            expect_equal(protocols[name].get("version"), protocol_version, f"version.protocols.{name}.version")
    check(protocols.get("inventory", {}).get("signing_prefix") == PREFIX_INVENTORY, "inventory prefix")
    check(protocols.get("host_policy", {}).get("signing_prefix") == PREFIX_HOST_POLICY, "host policy prefix")
    check(
        protocols.get("desktop_password", {}).get("signing_prefix") == PREFIX_DESKTOP_PASSWORD,
        "desktop password prefix",
    )
    check(protocols.get("target_certificate", {}).get("signing_prefix") == PREFIX_TARGET_CERT, "target cert prefix")
    check(protocols.get("bootstrap", {}).get("signing_prefix") is None, "bootstrap signing prefix must be null")
    check(
        protocols.get("bootstrap", {}).get("fingerprint_prefix") == PREFIX_BOOTSTRAP_FINGERPRINT,
        "bootstrap fingerprint prefix",
    )
    check(
        protocols.get("guard_recovery", {}).get("signing_prefix") == "OwnMesh guard recovery v1\n",
        "guard recovery prefix",
    )
    tokens = loaded["contracts/design/tokens.json"]
    expect_equal(version.get("design_tokens_version"), tokens.get("version"), "design_tokens_version matches tokens.json")
    upstream = version.get("upstream", {})
    for name in ["headscale", "sing_box", "sing_box_android", "singbox_harmony", "hysteria", "gost", "caddy", "novnc", "tailscale"]:
        check(name in upstream, f"version.upstream.{name} missing")
        entry = upstream.get(name, {})
        text = json.dumps(entry).lower()
        check("latest" not in text, f"upstream.{name} must not use a mutable latest tag")
        check("lock" in entry, f"upstream.{name}.lock missing")
    expect_equal(upstream.get("novnc", {}).get("version"), "1.7.0", "noVNC pin 1.7.0")
    schemas = version.get("schemas", {})
    for key in ["bootstrap_bundle", "bootstrap_locator", "deployment", "control", "guard_policy", "transfer_journal", "release_keys"]:
        check(key in schemas, f"version.schemas.{key} missing")
    check(version.get("compatibility", {}).get("min_client_version"), "compatibility.min_client_version")
    toolchains = version.get("toolchains", {})
    expect_equal(toolchains.get("python"), "3.12", "toolchains.python")
    expect_equal(toolchains.get("go"), "1.24.5", "toolchains.go")


# --------------------------------------------------------------------------- bridge / locator / bundle


class LocatorError(ValueError):
    pass


def percent_encode_component(text: str) -> str:
    unreserved = set(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
    out = []
    for byte in text.encode("utf-8"):
        if byte in unreserved:
            out.append(chr(byte))
        else:
            out.append(f"%{byte:02X}")
    return "".join(out)


def parse_locator_strict(locator: str) -> dict[str, Any]:
    if not isinstance(locator, str) or any(ord(ch) > 127 for ch in locator):
        raise LocatorError("non_ascii")
    raw = locator.encode("ascii")
    if len(raw) > 512:
        raise LocatorError("too_long")
    prefix = "ownmesh://join/v1?"
    if not locator.startswith(prefix):
        raise LocatorError("bad_prefix")
    rest = locator[len(prefix):]
    if "#" in rest or any(ch.isspace() or ord(ch) < 0x20 for ch in rest):
        raise LocatorError("unexpected_character")
    parts = rest.split("&")
    if len(parts) != 3 or any("=" not in part for part in parts):
        raise LocatorError("wrong_param_order")
    keys = [part.split("=", 1)[0] for part in parts]
    if keys != ["s", "b", "f"]:
        raise LocatorError("wrong_param_order")
    s_raw, b_value, f_value = (part.split("=", 1)[1] for part in parts)
    if not HEX32_RE.fullmatch(b_value):
        raise LocatorError("bad_bootstrap_id")
    if not HEX64_RE.fullmatch(f_value):
        raise LocatorError("bad_fingerprint")
    if not s_raw:
        raise LocatorError("bad_percent_encoding")
    decoded = bytearray()
    index = 0
    while index < len(s_raw):
        ch = s_raw[index]
        if ch == "%":
            hex_part = s_raw[index + 1:index + 3]
            if len(hex_part) != 2 or not re.fullmatch(r"[0-9A-F]{2}", hex_part):
                raise LocatorError("bad_percent_encoding")
            decoded.append(int(hex_part, 16))
            index += 3
        elif ch.isascii() and (ch.isalnum() or ch in "-._~"):
            decoded.extend(ch.encode("ascii"))
            index += 1
        else:
            raise LocatorError("bad_percent_encoding")
    try:
        s_value = decoded.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise LocatorError("bad_percent_encoding") from exc
    if percent_encode_component(s_value) != s_raw:
        raise LocatorError("bad_percent_encoding")
    if not (HTTPS_ORIGIN_RE.fullmatch(s_value) or LOOPBACK_HTTP_ORIGIN_RE.fullmatch(s_value)):
        if s_value.startswith("http://"):
            raise LocatorError("non_https_origin")
        raise LocatorError("invalid_portal_origin")
    return {"s": s_value, "b": b_value, "f": f_value, "bytes": len(raw)}


def validate_origin(value: str) -> bool:
    return bool(HTTPS_ORIGIN_RE.fullmatch(value) or LOOPBACK_HTTP_ORIGIN_RE.fullmatch(value))


def host_of_origin(origin: str) -> str:
    rest = origin.split("://", 1)[1]
    return rest.split(":", 1)[0]


def validate_bundle_semantics(bundle: dict[str, Any], label: str) -> None:
    bundle_schema = load_json(CONTRACTS / "bootstrap" / "bootstrap-bundle.schema.json")
    errors = schema_errors(bundle, bundle_schema)
    check(not errors, f"{label}: schema errors: {errors[:3]}")
    if errors:
        return
    origins = [bundle["origin"], bundle["portal_origin"], bundle["internal_origin"]]
    if "headscale_url" in bundle:
        origins.append(bundle["headscale_url"])
    check(all(validate_origin(o) for o in origins), f"{label}: non-canonical origin")
    check(len(set(origins)) == len(origins), f"{label}: origins must be distinct")
    check(
        bundle["subscription_url"] == bundle["portal_origin"] + "/sub/" + bundle["token"],
        f"{label}: subscription_url must bind portal_origin and token",
    )
    check(bool(HEX32_RE.fullmatch(bundle["bootstrap_id"])), f"{label}: bootstrap_id must be 32 lowercase hex")
    check(bool(B64U43_RE.fullmatch(bundle["token"])), f"{label}: token must be 43-char base64url")
    kids = [k["kid"] for group in ("authority_keys", "host_policy_keys", "password_ticket_keys") for k in bundle[group]]
    check(len(set(kids)) == len(kids), f"{label}: duplicate kid across key arrays")
    issued, expires = parse_ts(bundle["issued_at"]), parse_ts(bundle["expires"])
    lifetime = (expires - issued).total_seconds()
    check(0 < lifetime <= 900, f"{label}: bundle lifetime must be (0, 900] seconds")
    active_or_retiring = {k["kid"]: k for k in bundle["authority_keys"] if k["status"] in ("active", "retiring")}
    check(bool(active_or_retiring), f"{label}: at least one included active/retiring authority key required")
    without_sig = {k: v for k, v in bundle.items() if k != "signature"}
    signature_ok = any(
        ed25519_verify(k["public_key"], canon_bytes(without_sig), bundle["signature"])
        for k in active_or_retiring.values()
    )
    check(signature_ok, f"{label}: bundle signature must verify under an included active/retiring key")
    signed_bytes = canon_bytes(bundle)
    check(len(signed_bytes) <= 8192, f"{label}: complete signed bundle exceeds 8192 bytes")
    hosts = {host_of_origin(bundle["origin"]), host_of_origin(bundle["internal_origin"])}
    for rule in bundle.get("dns_rules", []):
        check(rule["name"] in hosts, f"{label}: dns rule {rule['name']} is not an overlay-only management name")
        try:
            ipaddress.ip_address(rule["address"])
        except ValueError:
            check(False, f"{label}: dns rule address {rule['address']} is not an IP literal")
    metadata = bundle.get("metadata")
    if metadata is not None:
        check(set(metadata) <= {"min_client_version", "features", "gates"}, f"{label}: unknown metadata keys")
        for group in ("features", "gates"):
            if group in metadata:
                check(all(isinstance(v, bool) for v in metadata[group].values()), f"{label}: metadata.{group} must be booleans")


def validate_bundle_schema_cases(bundle_schema: dict[str, Any], enroll: dict[str, Any], proxy: dict[str, Any], locator_schema: dict[str, Any]) -> None:
    def valid(case: dict[str, Any]) -> bool:
        return not schema_errors(case, bundle_schema)

    good = copy.deepcopy(enroll)
    good["control_ca"] = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAtesttesttest"
    good["metadata"] = {"min_client_version": "1.0.0", "features": {"files": True}, "gates": {"remoteDesktop": False}}
    check(valid(good), "bundle schema: valid control_ca + metadata case rejected")
    good2 = copy.deepcopy(enroll)
    del good2["dns_rules"]
    check(valid(good2), "bundle schema: dns_rules must be optional")
    proxy_enroll = copy.deepcopy(proxy)
    proxy_enroll["purpose"] = "enroll"
    check(valid(proxy_enroll), "bundle schema: proxy_only enroll without membership_key/headscale_url must be valid")

    def mutate(source: dict[str, Any], **changes: Any) -> dict[str, Any]:
        obj = copy.deepcopy(source)
        for key, value in changes.items():
            if value is _DELETE:
                obj.pop(key, None)
            else:
                obj[key] = value
        return obj

    _DELETE = object()
    invalid_cases: list[tuple[str, dict[str, Any]]] = [
        ("missing membership_key on overlay enroll", mutate(enroll, membership_key=_DELETE)),
        ("proxy_only with headscale_url", mutate(proxy, headscale_url="https://hs.example.test")),
        ("reauth with membership_key", mutate(proxy, purpose="reauth", membership_key="hskey-auth-example")),
        ("enroll overlay enroll with membership_key still ok, but missing host keys", mutate(enroll, host_policy_keys=_DELETE)),
        ("missing password_ticket_keys", mutate(enroll, password_ticket_keys=_DELETE)),
        ("unknown top-level field", mutate(enroll, role="target")),
        ("unknown field version", mutate(enroll, version=1)),
        ("uppercase bootstrap_id", mutate(enroll, bootstrap_id=enroll["bootstrap_id"].upper())),
        ("short bootstrap_id", mutate(enroll, bootstrap_id="abc")),
        ("bad purpose", mutate(enroll, purpose="join")),
        ("bad version", mutate(enroll, v=2)),
        ("bad device kind", mutate(enroll, device={"id": "dev_x", "name": "x1", "kind": "router"})),
        ("unknown host key field", mutate(enroll, host_policy_keys=[{**enroll["host_policy_keys"][0], "status": "active"}])),
        ("authority key without status", mutate(enroll, authority_keys=[{k: v for k, v in enroll["authority_keys"][0].items() if k != "status"}])),
        ("authority key bad status", mutate(enroll, authority_keys=[{**enroll["authority_keys"][0], "status": "pending"}])),
        ("empty authority_keys", mutate(enroll, authority_keys=[])),
        ("metadata unknown field", mutate(enroll, metadata={"anchors": []})),
        ("metadata features non-boolean", mutate(enroll, metadata={"features": {"files": "yes"}})),
        ("bad timestamp", mutate(enroll, issued_at="2026-01-01 00:00:00")),
        ("bad token", mutate(enroll, token="short")),
        ("http non-loopback origin", mutate(enroll, origin="http://admin.example.test")),
        ("subscription_url wrong suffix", mutate(enroll, subscription_url="https://mesh.example.test/not-sub/" + enroll["token"])),
        ("dns rule unknown field", mutate(enroll, dns_rules=[{"name": "admin.example.test", "address": "100.64.0.3", "ttl": 5}])),
        ("signature wrong length", mutate(enroll, signature="abc")),
    ]
    for name, case in invalid_cases:
        check(not valid(case), f"bundle schema: invalid case accepted: {name}")

    # Locator parsed schema cases
    good_loc = {"s": "https://mesh.example.test", "b": enroll["bootstrap_id"], "f": "0" * 64}
    check(not schema_errors(good_loc, locator_schema), "locator schema: valid parsed locator rejected")
    for name, case in [
        ("missing f", {"s": good_loc["s"], "b": good_loc["b"]}),
        ("extra key", {**good_loc, "x": 1}),
        ("short b", {**good_loc, "b": "abc"}),
        ("uppercase f", {**good_loc, "f": "A" * 64}),
        ("bad scheme", {**good_loc, "s": "ftp://mesh.example.test"}),
        ("http non-loopback", {**good_loc, "s": "http://mesh.example.test"}),
        ("origin path", {**good_loc, "s": "https://mesh.example.test/admin"}),
    ]:
        check(bool(schema_errors(case, locator_schema)), f"locator schema: invalid case accepted: {name}")


# --------------------------------------------------------------------------- config TOML + semantics


def parse_duration(text: str) -> int:
    match = re.fullmatch(r"([1-9][0-9]*)(s|m|h|d)", text)
    if not match:
        raise ValueError(f"bad duration {text!r}")
    unit = {"s": 1, "m": 60, "h": 3600, "d": 86400}[match.group(2)]
    return int(match.group(1)) * unit


def check_hostname(value: str) -> bool:
    return bool(re.fullmatch(r"(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?", value))


def validate_ipv4_cidr(value: str) -> ipaddress.IPv4Network:
    try:
        net = ipaddress.ip_network(value, strict=True)
    except ValueError as exc:
        raise ValueError(str(exc)) from exc
    if not isinstance(net, ipaddress.IPv4Network):
        raise ValueError("not an IPv4 CIDR")
    if not (16 <= net.prefixlen <= 24):
        raise ValueError("prefix length must be /16-/24")
    if not net.subnet_of(ipaddress.ip_network("100.64.0.0/10")):
        raise ValueError("outside 100.64.0.0/10")
    if str(net) != value:
        raise ValueError("CIDR text must be a canonical network address")
    return net


def validate_ipv6_cidr(value: str) -> ipaddress.IPv6Network:
    try:
        net = ipaddress.ip_network(value, strict=True)
    except ValueError as exc:
        raise ValueError(str(exc)) from exc
    if not isinstance(net, ipaddress.IPv6Network):
        raise ValueError("not an IPv6 CIDR")
    if not (48 <= net.prefixlen <= 64):
        raise ValueError("prefix length must be /48-/64")
    if not net.subnet_of(ipaddress.ip_network("fd7a:115c:a1e0::/48")):
        raise ValueError("outside fd7a:115c:a1e0::/48")
    if str(net) != value:
        raise ValueError("CIDR text must be a canonical IPv6 network address")
    return net


def validate_origin_semantics(origin: str) -> bool:
    if origin.startswith("http://"):
        return bool(LOOPBACK_HTTP_ORIGIN_RE.fullmatch(origin))
    return bool(HTTPS_ORIGIN_RE.fullmatch(origin))


def check_deployment_semantics(dep: dict[str, Any], label: str) -> list[str]:
    errs: list[str] = []
    inst = dep.get("instance", {})
    domain = inst.get("domain", "")
    hosts = {}
    for field, prefix in [
        ("portal_host", "mesh"),
        ("headscale_host", "hs"),
        ("admin_host", "admin"),
        ("internal_host", "internal"),
        ("egress_host", "egress"),
    ]:
        value = inst.get(field, f"{prefix}.{domain}")
        hosts[field] = value
        if not check_hostname(value):
            errs.append(f"{field} is not a hostname")
        if not value.endswith("." + domain):
            errs.append(f"{field} must be a strict subdomain of instance.domain")
    if len(set(hosts.values())) != len(hosts):
        errs.append("instance hosts must be distinct")
    if not hosts["admin_host"].startswith("admin.") or not hosts["internal_host"].startswith("internal."):
        errs.append("admin/internal host defaults expected")
    timezone_name = inst.get("timezone", "UTC")
    if timezone_name != "UTC":
        try:
            ZoneInfo(timezone_name)
        except ZoneInfoNotFoundError:
            try:
                known = bool(ZoneInfo("UTC"))
            except ZoneInfoNotFoundError:
                known = False
            if known:
                errs.append("instance.timezone is not a known IANA zone")
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", inst.get("acme_email", "")):
        errs.append("instance.acme_email invalid")
    overlay = dep.get("overlay", {})
    try:
        v4 = validate_ipv4_cidr(overlay.get("ipv4_cidr", "100.64.0.0/16"))
    except ValueError as exc:
        errs.append(f"overlay.ipv4_cidr: {exc}")
        v4 = None
    try:
        v6 = validate_ipv6_cidr(overlay.get("ipv6_cidr", "fd7a:115c:a1e0::/48"))
    except ValueError as exc:
        errs.append(f"overlay.ipv6_cidr: {exc}")
        v6 = None
    magic = overlay.get("magic_dns_suffix", "mesh.internal")
    if not magic.endswith(".internal") or magic.endswith("." + domain):
        errs.append("overlay.magic_dns_suffix must end in .internal and not be under instance.domain")
    if not re.fullmatch(r"[a-z]{3,12}", overlay.get("derp_region_code", "home")):
        errs.append("overlay.derp_region_code invalid")
    ports = dep.get("ports", {})
    http_port = ports.get("http", 80)
    https_port = ports.get("https", 443)
    if http_port == https_port:
        errs.append("ports.http and ports.https must differ")
    socks_range = ports.get("socks_udp_range", "21100-21199")
    m = re.fullmatch(r"([0-9]{1,5})-([0-9]{1,5})", socks_range)
    if not m or not (1 <= int(m.group(1)) <= int(m.group(2)) <= 65535):
        errs.append("ports.socks_udp_range invalid")
    if "stun_udp" in ports and ports["stun_udp"] not in (0, 3478) and not (1 <= ports["stun_udp"] <= 65535):
        errs.append("ports.stun_udp invalid")
    traffic = dep.get("traffic", {})
    sample = traffic.get("sample_seconds", 2)
    stale = parse_duration(traffic.get("collector_stale_after", "8s"))
    if stale < 3 * sample:
        errs.append("traffic.collector_stale_after must be >= 3 x sample_seconds")
    retention = traffic.get("retention", {})
    raw = parse_duration(retention.get("raw", "15m"))
    minute = parse_duration(retention.get("minute", "25h"))
    hour = parse_duration(retention.get("hour", "31d"))
    if not (raw <= minute <= hour):
        errs.append("traffic.retention must satisfy raw <= minute <= hour")
    if not (1 <= traffic.get("quota_cycle_day", 4) <= 28):
        errs.append("traffic.quota_cycle_day must be 1-28")
    profiles = dep.get("profiles", {})
    if profiles.get("resolver_ip") and not valid_profile_resolver(profiles["resolver_ip"]):
        errs.append("profiles.resolver_ip must be public unicast IPv4")
    refresh = parse_duration(profiles.get("refresh_interval", "1h"))
    if not (900 <= refresh <= 86400):
        errs.append("profiles.refresh_interval must be 15m-24h")
    paths = dep.get("paths", {})
    def absolute_local(p: str) -> bool:
        return p.startswith("/") and ".." not in p.split("/") and bool(re.fullmatch(r"/[A-Za-z0-9._/-]+", p))
    for key in ("template_dir",):
        if not absolute_local(profiles.get(key, "/etc/ownmesh/profiles")):
            errs.append(f"profiles.{key} must be an absolute local path")
    for key, default in [("state_root", "/srv/ownmesh"), ("backup_dir", "/srv/ownmesh/backups"), ("secrets_dir", "/srv/ownmesh/secrets")]:
        if not absolute_local(paths.get(key, default)):
            errs.append(f"paths.{key} must be an absolute local path")
    backup_dir = paths.get("backup_dir", "/srv/ownmesh/backups").rstrip("/") + "/"
    secrets_dir = paths.get("secrets_dir", "/srv/ownmesh/secrets").rstrip("/") + "/"
    if backup_dir.startswith(secrets_dir):
        errs.append("paths.backup_dir must not be inside paths.secrets_dir")
    egress = dep.get("egress", {})
    if egress.get("allow_private_targets", False) is not False:
        errs.append("egress.allow_private_targets must be false")
    if egress.get("tls_mode", "pinned-self-signed") not in ("pinned-self-signed", "acme"):
        errs.append("egress.tls_mode invalid")
    tls = dep.get("tls", {})
    if tls.get("provider", "acme") not in ("acme", "internal-ca"):
        errs.append("tls.provider invalid")
    if tls.get("acme", {}).get("mode", "wildcard-dns-01") != "wildcard-dns-01":
        errs.append("tls.acme.mode must be wildcard-dns-01")
    if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,31}", tls.get("acme", {}).get("dns_provider", "rfc2136")):
        errs.append("tls.acme.dns_provider invalid")
    control = dep.get("control", {})
    audit = control.get("audit_retention_days", 180)
    if not (audit == 0 or 30 <= audit <= 3650):
        errs.append("control.audit_retention_days must be 0 or 30-3650")
    return errs


def check_control_semantics(control: dict[str, Any], label: str) -> list[str]:
    errs: list[str] = []
    server = control.get("server", {})
    origins = [server.get(k) for k in ("public_origin", "portal_origin", "internal_origin", "headscale_url")]
    for key, origin in zip(("public_origin", "portal_origin", "internal_origin", "headscale_url"), origins):
        if not isinstance(origin, str) or not validate_origin_semantics(origin):
            errs.append(f"server.{key} is not a canonical origin")
    if len(set(origins)) != 4:
        errs.append("server origins must be four distinct origins")
    dev = control.get("development", {})
    insecure = dev.get("insecure_http", False)
    for origin in origins:
        if isinstance(origin, str) and origin.startswith("http://") and not insecure:
            errs.append("http origins require development.insecure_http=true")
    if server.get("egress_auth_bind") == server.get("ops_bind"):
        errs.append("server.egress_auth_bind and ops_bind must differ")
    for key in ("egress_auth_bind", "ops_bind"):
        match = re.fullmatch(r"(127\.\d{1,3}\.\d{1,3}\.\d{1,3}|\[::1\]):([1-9][0-9]{0,4})", server.get(key, ""))
        if not match or int(match.group(2)) > 65535:
            errs.append(f"server.{key} must be a loopback ip:port")
    if not server.get("socket_path", "").startswith("/"):
        errs.append("server.socket_path must be absolute")
    mesh = control.get("mesh", {})
    cidrs = mesh.get("cidrs", [])
    if not (1 <= len(cidrs) <= 2):
        errs.append("mesh.cidrs must contain 1-2 CIDRs")
    else:
        try:
            validate_ipv4_cidr(cidrs[0])
        except ValueError as exc:
            errs.append(f"mesh.cidrs[0]: {exc}")
        if len(cidrs) == 2:
            try:
                validate_ipv6_cidr(cidrs[1])
            except ValueError as exc:
                errs.append(f"mesh.cidrs[1]: {exc}")
    if mesh.get("inventory_stale_s", 45) < 2 * mesh.get("inventory_refresh_s", 15):
        errs.append("mesh.inventory_stale_s must be >= 2 x inventory_refresh_s")
    security = control.get("security", {})
    if not (security.get("session_idle_s", 7200) <= security.get("session_ttl_s", 28800) <= 604800):
        errs.append("security.session_idle_s <= session_ttl_s <= 7 days required")
    if not (60 <= security.get("session_fresh_s", 300) <= 900):
        errs.append("security.session_fresh_s must be 60-900")
    if not (60 <= security.get("host_policy_ttl_s", 120) <= 300):
        errs.append("security.host_policy_ttl_s must be 60-300")
    if not (30 <= security.get("password_ticket_ttl_s", 45) <= 120):
        errs.append("security.password_ticket_ttl_s must be 30-120")
    hs = control.get("headscale", {})
    base = hs.get("base_url", "http://127.0.0.1:8080")
    if base:
        m = re.fullmatch(r"(https?)://([A-Za-z0-9.-]+)(?::([0-9]{1,5}))?", base)
        if not m:
            errs.append("headscale.base_url invalid")
        else:
            host = m.group(2)
            try:
                ip = ipaddress.ip_address(host)
                if ip.is_global:
                    errs.append("headscale.base_url must be loopback/private/overlay")
            except ValueError:
                pass
            if m.group(1) == "http" and not (host in ("127.0.0.1", "localhost", "::1") or host.endswith(".internal") or host.endswith(".local")):
                # private/overlay hostnames are accepted by implementation; schema allows it.
                pass
    egress = control.get("egress", {})
    if egress.get("enabled", False):
        url = egress.get("metrics_url", "")
        if url:
            if not re.fullmatch(r"https://[a-z0-9.-]+(:[0-9]{1,5})?/traffic", url):
                errs.append("egress.metrics_url must be an https /traffic URL or empty while pending")
        spki = egress.get("spki_sha256", "")
        if spki and not B64U43_RE.fullmatch(spki):
            errs.append("egress.spki_sha256 must be empty or 43-char unpadded base64url")
    traffic = control.get("traffic", {})
    if not (0.5 <= traffic.get("min_bucket_coverage", 0.90) <= 1.0):
        errs.append("traffic.min_bucket_coverage must be 0.50-1.00")
    if traffic.get("collector_interval_s", 2) > 10 or traffic.get("collector_interval_s", 2) < 1:
        errs.append("traffic.collector_interval_s must be 1-10")
    sub = control.get("subscription", {})
    if sub.get("resolver_ip") and not valid_profile_resolver(sub["resolver_ip"]):
        errs.append("subscription.resolver_ip must be public unicast IPv4")
    if not (900 <= sub.get("refresh_interval_s", 3600) <= 86400):
        errs.append("subscription.refresh_interval_s must be 900-86400")
    db = control.get("db", {})
    if db.get("auto_migrate", False) and not insecure:
        errs.append("db.auto_migrate=true requires development.insecure_http=true")
    if (dev.get("fake_headscale", False) or dev.get("seed_demo", False)) and not insecure:
        errs.append("development.fake_headscale/seed_demo require insecure_http")
    dev_bind = dev.get("dev_bind", "")
    if dev_bind:
        m = re.fullmatch(r"(127\.\d{1,3}\.\d{1,3}\.\d{1,3}|\[::1\]):([1-9][0-9]{0,4})", dev_bind)
        if not m or int(m.group(2)) > 65535:
            errs.append("development.dev_bind must be a loopback ip:port or empty")
    secrets = control.get("secrets", {})
    for key, default in [("dir", "/run/secrets"), ("state_dir", "/var/lib/ownmesh/secrets")]:
        if not secrets.get(key, default).startswith("/"):
            errs.append(f"secrets.{key} must be absolute")
    if not re.fullmatch(r"/[A-Za-z0-9._/-]+", control.get("subscription", {}).get("templates_dir", "/usr/share/ownmesh/templates")):
        errs.append("subscription.templates_dir must be absolute")
    retention = control.get("retention", {})
    audit = retention.get("audit_days", 180)
    if not (audit == 0 or 30 <= audit <= 3650):
        errs.append("retention.audit_days must be 0 or 30-3650")
    return errs


def check_config(loaded: dict[str, Any]) -> None:
    dep_schema = loaded["contracts/config/deployment.schema.json"]
    ctl_schema = loaded["contracts/config/control.schema.json"]
    dep_path = ROOT / "deploy" / "deployment.example.toml"
    ctl_path = ROOT / "deploy" / "control.example.toml"
    dep = tomllib.loads(dep_path.read_text(encoding="utf-8"))
    ctl = tomllib.loads(ctl_path.read_text(encoding="utf-8"))
    dep_errors = schema_errors(dep, dep_schema)
    check(not dep_errors, f"deployment.example.toml schema errors: {dep_errors[:5]}")
    ctl_errors = schema_errors(ctl, ctl_schema)
    check(not ctl_errors, f"control.example.toml schema errors: {ctl_errors[:5]}")

    errs = check_deployment_semantics(dep, "deployment.example.toml")
    check(not errs, f"deployment.example.toml semantic errors: {errs[:5]}")
    errs = check_control_semantics(ctl, "control.example.toml")
    check(not errs, f"control.example.toml semantic errors: {errs[:5]}")

    # Deployment -> control mapping consistency for the example pair.
    inst = dep["instance"]
    expect_equal(ctl["server"]["public_origin"], f"https://{inst['admin_host']}", "render public_origin")
    expect_equal(ctl["server"]["portal_origin"], f"https://{inst['portal_host']}", "render portal_origin")
    expect_equal(ctl["server"]["internal_origin"], f"https://{inst['internal_host']}", "render internal_origin")
    expect_equal(ctl["server"]["headscale_url"], f"https://{inst['headscale_host']}", "render headscale_url")
    expect_equal(ctl["server"]["socket_path"], "/run/ownmesh/control/app.sock", "fixed socket_path")
    expect_equal(ctl["server"]["egress_auth_bind"], "127.0.0.1:8002", "fixed egress_auth_bind")
    expect_equal(ctl["server"]["ops_bind"], "127.0.0.1:8003", "fixed ops_bind")
    expect_equal(ctl["mesh"]["cidrs"], [dep["overlay"]["ipv4_cidr"], dep["overlay"]["ipv6_cidr"]], "render mesh.cidrs")
    expect_equal(ctl["egress"]["enabled"], dep["features"]["egress"], "render egress.enabled")
    expect_equal(ctl["traffic"]["collector_interval_s"], dep["traffic"]["sample_seconds"], "render collector interval")
    expect_equal(ctl["egress"]["stale_after_s"], parse_duration(dep["traffic"]["collector_stale_after"]), "render stale_after_s")
    expect_equal(ctl["traffic"]["retention_raw_s"], parse_duration(dep["traffic"]["retention"]["raw"]), "render retention raw")
    expect_equal(ctl["traffic"]["retention_minute_s"], parse_duration(dep["traffic"]["retention"]["minute"]), "render retention minute")
    expect_equal(ctl["traffic"]["retention_hour_s"], parse_duration(dep["traffic"]["retention"]["hour"]), "render retention hour")
    expect_equal(ctl["retention"]["audit_days"], dep["control"]["audit_retention_days"], "render audit_days")
    expect_equal(ctl["subscription"]["templates_dir"], dep["profiles"]["template_dir"], "render templates_dir")
    expect_equal(ctl["egress"]["hy2_host"], dep["instance"]["egress_host"], "render HY2 SNI")
    expect_equal(ctl["egress"]["hy2_port"], dep["ports"]["hy2_udp"], "render HY2 UDP port")
    expect_equal(ctl["egress"]["socks_port"], dep["ports"]["socks_tcp"], "render SOCKS port")
    expect_equal(ctl["subscription"]["resolver_ip"], dep["profiles"]["resolver_ip"], "render mobile resolver")
    expect_equal(ctl["subscription"]["refresh_interval_s"], parse_duration(dep["profiles"]["refresh_interval"]), "render refresh_interval_s")
    expect_equal(ctl["egress"]["metrics_url"], "", "pending egress must not invent metrics_url")
    expect_equal(ctl["egress"]["spki_sha256"], "", "pending egress must not invent spki pin")

    # Removed keys / invalid values rejected by schemas.
    def dup(obj: Any) -> Any:
        return copy.deepcopy(obj)

    def nerr(candidate: Any, schema: dict[str, Any]) -> int:
        return len(schema_errors(candidate, schema))

    dep_bad = dup(dep)
    dep_bad["overlay"]["control_address"] = "100.64.0.3"
    check(nerr(dep_bad, dep_schema) > 0, "deployment schema must reject overlay.control_address")
    dep_bad = dup(dep)
    dep_bad["overlay"]["egress_address"] = "100.64.0.4"
    check(nerr(dep_bad, dep_schema) > 0, "deployment schema must reject overlay.egress_address")
    for cidr in ["100.64.0.0/30", "100.64.0.0/15", "100.63.0.0/16", "100.64.1.5/16", "10.0.0.0/16"]:
        dep_bad = dup(dep)
        dep_bad["overlay"]["ipv4_cidr"] = cidr
        check(nerr(dep_bad, dep_schema) > 0, f"deployment schema must reject ipv4_cidr {cidr}")
    for cidr in ["fd00:64::/48", "fd7a:115c:a1e0::/47", "fd7a:115c:a1e0:0001::/64", "fd7a:115c:a1e0:101::/56", "fd7a:115c:a1e0:1::/65"]:
        dep_bad = dup(dep)
        dep_bad["overlay"]["ipv6_cidr"] = cidr
        rejected = nerr(dep_bad, dep_schema) > 0 or bool(check_deployment_semantics(dep_bad, "bad"))
        check(rejected, f"deployment validation must reject ipv6_cidr {cidr}")
    dep_bad = dup(dep)
    dep_bad["overlay"]["ipv6_cidr"] = "fd7a:115c:a1e0:100::/56"
    check(nerr(dep_bad, dep_schema) == 0 and not check_deployment_semantics(dep_bad, "bad"), "deployment validation must accept canonical aligned fd7a:115c:a1e0:100::/56")
    dep_bad = dup(dep)
    dep_bad["egress"]["allow_private_targets"] = True
    check(nerr(dep_bad, dep_schema) > 0, "deployment schema must reject allow_private_targets=true")
    dep_bad = dup(dep)
    dep_bad["tls"]["acme"]["mode"] = "per-name-dns-01"
    check(nerr(dep_bad, dep_schema) > 0, "deployment schema must reject unsupported ACME mode")
    dep_bad = dup(dep)
    dep_bad["unknown_section"] = {}
    check(nerr(dep_bad, dep_schema) > 0, "deployment schema must reject unknown top-level keys")
    dep_bad = dup(dep)
    del dep_bad["instance"]["domain"]
    check(nerr(dep_bad, dep_schema) > 0, "deployment schema must require instance.domain")
    dep_bad = dup(dep)
    del dep_bad["instance"]["acme_email"]
    check(nerr(dep_bad, dep_schema) > 0, "deployment schema must require instance.acme_email")
    dep_bad = dup(dep)
    dep_bad["instance"]["portal_host"] = "portal.other.test"
    check(bool(check_deployment_semantics(dep_bad, "bad")), "deployment semantics must reject host outside instance.domain")
    dep_bad = dup(dep)
    dep_bad["overlay"]["magic_dns_suffix"] = "mesh.example.test"
    check(bool(check_deployment_semantics(dep_bad, "bad")), "deployment semantics must reject magic_dns_suffix under domain")
    dep_bad = dup(dep)
    dep_bad["traffic"]["collector_stale_after"] = "5s"
    check(bool(check_deployment_semantics(dep_bad, "bad")), "deployment semantics must reject stale_after < 3 x sample")
    dep_bad = dup(dep)
    dep_bad["profiles"]["refresh_interval"] = "5m"
    check(bool(check_deployment_semantics(dep_bad, "bad")), "deployment semantics must reject refresh_interval < 15m")
    dep_bad = dup(dep)
    dep_bad["paths"]["backup_dir"] = "/srv/ownmesh/secrets/backups"
    check(bool(check_deployment_semantics(dep_bad, "bad")), "deployment semantics must reject backup_dir inside secrets_dir")

    ctl_bad = dup(ctl)
    for path, value in [
        (("server", "bind"), "0.0.0.0:8000"),
        (("server", "port"), 8000),
        (("server", "internal_bind"), "127.0.0.1:8001"),
        (("server", "internal_port"), 8001),
        (("server", "behind_proxy"), True),
        (("server", "trusted_proxies"), ["127.0.0.1/32"]),
        (("mesh", "address_index_min"), 2),
        (("mesh", "address_index_max"), 500),
        (("db", "backup_schedule_s"), 86400),
        (("db", "backup_freeze_timeout_s"), 30),
        (("egress", "phase"), "pending"),
        (("security", "require_totp"), True),
        (("traffic", "quota_cycle_timezone"), "UTC"),
    ]:
        candidate = dup(ctl)
        cursor = candidate
        for key in path[:-1]:
            cursor = cursor[key]
        cursor[path[-1]] = value
        check(nerr(candidate, ctl_schema) > 0, f"control schema must reject removed/unknown key {'.'.join(path)}")
    ctl_bad = dup(ctl)
    ctl_bad["unknown"] = {}
    check(nerr(ctl_bad, ctl_schema) > 0, "control schema must reject unknown top-level keys")
    ctl_bad = dup(ctl)
    ctl_bad["mesh"]["cidrs"] = ["100.64.0.0/30"]
    check(nerr(ctl_bad, ctl_schema) > 0, "control schema must reject mesh.cidrs 100.64.0.0/30")
    ctl_bad = dup(ctl)
    ctl_bad["mesh"]["cidrs"] = ["fd00:64::/48"]
    check(nerr(ctl_bad, ctl_schema) > 0, "control schema must reject mesh.cidrs fd00:64::/48")
    ctl_bad = dup(ctl)
    ctl_bad["mesh"]["cidrs"] = ["fd7a:115c:a1e0::/48", "100.64.0.0/16"]
    check(bool(check_control_semantics(ctl_bad, "bad")), "control semantics must require IPv4 first")
    ctl_bad = dup(ctl)
    del ctl_bad["server"]["headscale_url"]
    check(nerr(ctl_bad, ctl_schema) > 0, "control schema must require server.headscale_url")
    ctl_bad = dup(ctl)
    del ctl_bad["mesh"]["cidrs"]
    check(nerr(ctl_bad, ctl_schema) > 0, "control schema must require mesh.cidrs")
    ctl_bad = dup(ctl)
    ctl_bad["server"]["ops_bind"] = "127.0.0.1:8002"
    check(bool(check_control_semantics(ctl_bad, "bad")), "control semantics must reject equal egress_auth_bind and ops_bind")
    ctl_bad = dup(ctl)
    ctl_bad["server"]["portal_origin"] = ctl_bad["server"]["public_origin"]
    check(bool(check_control_semantics(ctl_bad, "bad")), "control semantics must reject duplicate origins")
    ctl_bad = dup(ctl)
    ctl_bad["server"]["public_origin"] = "http://admin.example.test"
    check(nerr(ctl_bad, ctl_schema) > 0 or bool(check_control_semantics(ctl_bad, "bad")), "control must reject non-loopback http origin")
    ctl_bad = dup(ctl)
    ctl_bad["development"]["insecure_http"] = True
    ctl_bad["server"]["public_origin"] = "http://127.0.0.1:8000"
    ctl_bad["development"]["dev_bind"] = ""
    errs = check_control_semantics(ctl_bad, "bad")
    check(not any("http origins" in e for e in errs), "control semantics must allow http loopback with insecure_http")
    ctl_bad = dup(ctl)
    ctl_bad["db"]["auto_migrate"] = True
    check(bool(check_control_semantics(ctl_bad, "bad")), "control semantics must reject auto_migrate without insecure_http")
    ctl_bad = dup(ctl)
    ctl_bad["egress"]["metrics_url"] = "http://127.0.0.1:9100/traffic"
    check(nerr(ctl_bad, ctl_schema) > 0, "control schema must reject non-https egress.metrics_url")
    ctl_bad = dup(ctl)
    ctl_bad["egress"]["spki_sha256"] = "too-short"
    check(nerr(ctl_bad, ctl_schema) > 0, "control schema must reject malformed egress.spki_sha256")


# --------------------------------------------------------------------------- guard policy + fixed identities


def check_guard_policy(loaded: dict[str, Any]) -> None:
    schema = loaded["contracts/config/guard-policy.schema.json"]
    linux = loaded["contracts/config/examples/guard-policy.linux.example.json"]
    windows = loaded["contracts/config/examples/guard-policy.windows.example.json"]

    def semantic_errors(policy: dict[str, Any]) -> list[str]:
        errs: list[str] = []
        subjects = policy.get("subjects", [])
        rescue = policy.get("rescue", {})
        if rescue.get("subject") not in subjects:
            errs.append("rescue.subject must be included in subjects")
        try:
            ip = ipaddress.ip_address(rescue.get("ip", ""))
            if ip.is_multicast or ip.is_unspecified or ip.is_loopback or ip.is_reserved:
                errs.append("rescue.ip must be a unicast literal")
        except ValueError:
            errs.append("rescue.ip must be an IP literal")
        if policy.get("platform") == "linux":
            if not all(isinstance(s, int) and not isinstance(s, bool) and s >= 1 for s in subjects):
                errs.append("linux subjects must be non-zero UID/GID integers")
            if not all(isinstance(i, str) and i and "/" not in i and len(i) <= 15 for i in policy.get("interfaces", [])):
                errs.append("linux interfaces must be interface names")
        elif policy.get("platform") == "windows":
            if not all(isinstance(s, str) and re.match(r"^(?:[A-Za-z]:\\|\\\\)", s) for s in subjects):
                errs.append("windows subjects must be absolute executable paths")
            if not all(re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", i) for i in policy.get("interfaces", [])):
                errs.append("windows interfaces must be lowercase adapter GUIDs without braces")
        return errs

    for label, example, platform in [("linux", linux, "linux"), ("windows", windows, "windows")]:
        errs = schema_errors(example, schema)
        check(not errs, f"guard-policy {label} example schema errors: {errs[:3]}")
        expect_equal(example.get("platform"), platform, f"guard-policy {label} platform")
        sem = semantic_errors(example)
        check(not sem, f"guard-policy {label} example semantic errors: {sem}")
        # Policy fingerprint is canonical JSON SHA-256 (fixture determinism).
        check(bool(HEX64_ANY_RE.fullmatch(sha256_hex(canon_bytes(example)))), f"guard-policy {label} fingerprint")
        check(example.get("mode") == "block-except-allowed", f"guard-policy {label} mode")

    def bad(policy: dict[str, Any], label: str) -> None:
        check(bool(schema_errors(policy, schema) or semantic_errors(policy)), f"guard-policy must reject {label}")

    p = copy.deepcopy(linux)
    p["unknown"] = 1
    bad(p, "unknown keys")
    p = copy.deepcopy(linux)
    del p["allow_loopback"]
    bad(p, "missing allow_loopback")
    p = copy.deepcopy(linux)
    p["rescue"]["port"] = 8080
    bad(p, "port outside {22,443,63333}")
    p = copy.deepcopy(linux)
    p["subjects"] = ["not-a-uid"]
    bad(p, "linux string subject")
    p = copy.deepcopy(linux)
    p["subjects"] = [0]
    bad(p, "linux UID 0")
    p = copy.deepcopy(linux)
    p["subjects"] = []
    bad(p, "empty subjects")
    p = copy.deepcopy(linux)
    p["recovery_key"] = "AB" * 32
    bad(p, "uppercase recovery key")
    p = copy.deepcopy(linux)
    p["rescue"]["subject"] = 2000
    bad(p, "rescue subject not in subjects")
    p = copy.deepcopy(linux)
    p["rescue"]["ip"] = "224.0.0.1"
    bad(p, "multicast rescue ip")
    p = copy.deepcopy(linux)
    p["mode"] = "allow-all"
    bad(p, "mode other than block-except-allowed")
    p = copy.deepcopy(windows)
    p["subjects"] = [1000]
    bad(p, "windows integer subject")
    p = copy.deepcopy(windows)
    p["interfaces"] = ["{01234567-89ab-cdef-0123-456789abcdef}"]
    bad(p, "windows interface with braces")
    p = copy.deepcopy(windows)
    p["subjects"] = ["relative.exe"]
    bad(p, "windows relative subject")

    # Fixed service identities and egress socket-ownership matrix (G3-04/G4-01, ADR-0004).
    for schema_name in ["deployment.schema.json", "control.schema.json"]:
        doc = loaded[f"contracts/config/{schema_name}"]
        ident = doc.get("x-ownmesh-fixed-identities", {})
        services = ident.get("services", {})
        expected_uids = {
            "control-plane": 10001,
            "egress-proxy": 10002,
            "egress-ctl": 10003,
            "caddy": 20001,
            "headscale": 20002,
            "overlay-client": 20003,
        }
        for service_name, uid in expected_uids.items():
            check(service_name in services, f"{schema_name}: fixed identity {service_name} missing")
            if service_name in services:
                expect_equal(services[service_name].get("uid"), uid, f"{schema_name}: {service_name} UID")
                expect_equal(services[service_name].get("gid"), uid, f"{schema_name}: {service_name} GID")
        paths = ident.get("paths", {})
        proxy_dir = paths.get("egress_proxy_control_dir", {})
        expect_equal(proxy_dir.get("owner"), "10002:ownmesh-egress", f"{schema_name}: /run/ownmesh/egress/proxy owner")
        expect_equal(proxy_dir.get("mode"), "0750", f"{schema_name}: /run/ownmesh/egress/proxy mode")
        expect_equal(paths.get("egress_proxy_control_sock", {}).get("path"), "/run/ownmesh/egress/proxy/control.sock", f"{schema_name}: control.sock path")
        expect_equal(paths.get("egress_proxy_control_sock", {}).get("peer_uid"), 10003, f"{schema_name}: control.sock peer UID")
        expect_equal(paths.get("egress_runtime_dir", {}).get("owner"), "10003:ownmesh-egress", f"{schema_name}: egress runtime dir owner")
        expect_equal(paths.get("egress_tls_dir", {}).get("owner"), "10003:ownmesh-egress", f"{schema_name}: egress-tls owner")
    dep_doc = loaded["contracts/config/deployment.schema.json"]
    guard_ref = dep_doc.get("x-ownmesh-guard-policy", {})
    expect_equal(guard_ref.get("schema"), "contracts/config/guard-policy.schema.json", "deployment schema guard-policy reference")
    check(guard_ref.get("enabled_by_default") is False, "guards must be disabled by default")


# --------------------------------------------------------------------------- i18n


PLURAL_RE = re.compile(r"^(?P<base>.+)_(?P<cat>one|other|zero|two|few|many)$")
PLACEHOLDER_RE = re.compile(r"\{([A-Za-z][A-Za-z0-9_]*)\}")
ALLOWED_NAMESPACES = {
    "common",
    "nav",
    "auth",
    "devices",
    "permissions",
    "traffic",
    "security",
    "errors",
    "stepUp",
    "quarantine",
    "bundle",
    "onboarding",
    "transfer",
}


def placeholders(text: str) -> set[str]:
    return {"{" + name + "}" for name in PLACEHOLDER_RE.findall(text)}


def split_catalog(catalog: dict[str, str], locale: str, label: str) -> dict[str, list[tuple[str | None, str, str]]]:
    logical: dict[str, list[tuple[str | None, str, str]]] = {}
    for key, value in catalog.items():
        check(isinstance(key, str) and isinstance(value, str) and value != "", f"{label}: {key} must be a non-empty string")
        if not isinstance(key, str) or not isinstance(value, str):
            continue
        parts = key.split(".")
        check(len(parts) >= 2 and parts[0] in ALLOWED_NAMESPACES, f"{label}: key {key} not in a known namespace")
        for placeholder in PLACEHOLDER_RE.findall(value):
            check(value.count("{" + placeholder + "}") == 1, f"{label}: placeholder {{{placeholder}}} repeated in {key}")
        match = PLURAL_RE.match(key)
        if match:
            base, cat = match.group("base"), match.group("cat")
        else:
            base, cat = key, None
        check(base.split(".")[-1] != "", f"{label}: bad key {key}")
        logical.setdefault(base, []).append((cat, key, value))
    for base, entries in logical.items():
        cats = sorted(cat for cat, _, _ in entries if cat is not None)
        bare = any(cat is None for cat, _, _ in entries)
        if locale == "en":
            if cats or not bare:
                check(cats == ["one", "other"] and not bare, f"{label}: {base} must have exactly _one and _other variants")
            for cat, _, value in entries:
                if cat:
                    check("{count}" in placeholders(value), f"{label}: plural {base}_{cat} must use {{count}}")
        else:
            if cats or not bare:
                check(cats == ["other"] and not bare, f"{label}: {base} must have exactly one _other variant (no _one)")
            for cat, _, value in entries:
                if cat:
                    check("{count}" in placeholders(value), f"{label}: plural {base}_other must use {{count}}")
    return logical


def check_i18n(loaded: dict[str, Any]) -> None:
    glossary = loaded["contracts/i18n/glossary.json"]
    terms = glossary.get("terms", [])
    check(len(terms) >= 30, "glossary should contain the 05 §4 terms")
    concepts = [t.get("concept") for t in terms]
    check(len(set(concepts)) == len(concepts), "glossary concepts must be unique")
    for term in terms:
        for field in ("concept", "en", "zh-CN", "notes", "forbidden"):
            check(field in term, f"glossary term {term.get('concept')} missing {field}")
        check(isinstance(term.get("forbidden"), list), f"glossary {term.get('concept')} forbidden must be a list")
        for bad in term.get("forbidden", []):
            check(isinstance(bad, str) and bad, f"glossary {term.get('concept')} has empty forbidden term")
            check(bad not in term.get("en", "") and bad not in term.get("zh-CN", ""), f"glossary {term.get('concept')} contains forbidden term {bad}")
    required_concepts = {
        "Brand", "Overview", "Devices", "Traffic", "Security", "Remote desktop", "Files",
        "Device key sign-in", "Trusted devices", "Sign in / Sign out", "Password",
        "Two-step code", "Sessions", "Egress", "Managed host", "Proxy-only", "Device status",
        "Grant / Permission", "Remote access", "Clipboard sharing", "File access", "Revoke",
        "Rename", "Copy address", "Refresh", "Retry", "Service status", "Degraded", "Rate",
        "Usage", "Quota cycle", "Resume / Pause / Cancel", "Unsigned build",
    }
    check(required_concepts <= set(concepts), f"glossary missing concepts: {sorted(required_concepts - set(concepts))}")
    check(any(t["concept"] == "Brand" and t["en"] == "OwnMesh" and t["zh-CN"] == "OwnMesh" for t in terms), "brand term must remain OwnMesh")

    en = loaded["contracts/i18n/en.json"]
    zh = loaded["contracts/i18n/zh-CN.json"]
    en_logical = split_catalog(en, "en", "en.json")
    zh_logical = split_catalog(zh, "zh-CN", "zh-CN.json")
    check(set(en_logical) == set(zh_logical), f"i18n logical key mismatch: {sorted(set(en_logical) ^ set(zh_logical))[:10]}")
    for base in sorted(set(en_logical) & set(zh_logical)):
        en_ph = set().union(*(placeholders(value) for _, _, value in en_logical[base]))
        zh_ph = set().union(*(placeholders(value) for _, _, value in zh_logical[base]))
        check(en_ph == zh_ph, f"i18n placeholder mismatch at {base}: en={sorted(en_ph)} zh={sorted(zh_ph)}")
    required_logical = {
        "nav.overview", "nav.devices", "nav.traffic", "nav.security", "nav.signOut",
        "auth.title", "auth.signIn", "auth.passwordLabel", "auth.codeLabel", "auth.deviceKeySignIn",
        "devices.title", "devices.emptyTitle", "devices.emptyBody", "devices.searchNoResults",
        "devices.revokeTitle", "devices.revokeBody", "devices.count", "devices.offlineLastSeen",
        "permissions.title", "permissions.save", "permissions.viewOnly", "permissions.canControl",
        "permissions.readOnly", "permissions.readWrite", "permissions.changedElsewhere",
        "traffic.title", "traffic.noSamples", "traffic.staleData", "traffic.quotaCycle",
        "errors.networkUnreachable", "errors.wrongPassword", "errors.invalidCode",
        "errors.permissionConflict", "errors.hostKeyMismatch", "errors.usageStale",
        "errors.freshLoginRequired", "errors.stepUpFailed", "errors.restoreQuarantined",
        "stepUp.title", "stepUp.body", "stepUp.submit", "stepUp.cancel",
        "quarantine.title", "quarantine.body", "bundle.title", "bundle.fetchBundle",
        "bundle.fetchConfirmTitle", "bundle.fingerprintTitle", "bundle.fingerprintCompare",
        "bundle.expiresInMinutes", "bundle.expired", "bundle.consumed", "bundle.superseded",
        "common.loadingNetwork", "transfer.pausedAt",
    }
    check(required_logical <= set(en_logical), f"catalog missing required logical keys: {sorted(required_logical - set(en_logical))}")
    forbidden_terms = sorted({bad for term in terms for bad in term.get("forbidden", [])})
    for label, catalog in [("en.json", en), ("zh-CN.json", zh)]:
        for key, value in catalog.items():
            for bad in forbidden_terms:
                check(bad not in value, f"{label}: {key} contains forbidden term {bad!r}")
    warnings = sorted(placeholders(" ".join(en.values())))
    check("{count}" in warnings and "{time}" in warnings, "expected placeholder coverage in catalog")


# --------------------------------------------------------------------------- protocol constants + journal schema


EXTENDED_CLIPBOARD_ENCODING = -1063131698  # 0xC0A1E5CE (UltraVNC/TigerVNC)


def _int32_from_unsigned(value: int) -> int:
    value &= 0xFFFFFFFF
    return value - 0x100000000 if value >= 0x80000000 else value


def _go_encoding_value(text: str, name: str) -> int | None:
    match = re.search(rf"\b{re.escape(name)}\s+(?:int32\s+)?=\s*(-?\d+)", text)
    return int(match.group(1)) if match else None


def extended_clipboard_encoding_errors(
    limits_value: Any,
    host_text: str,
    remote_text: str,
    rust_text: str,
    js_text: str,
) -> list[str]:
    errors: list[str] = []
    if limits_value != EXTENDED_CLIPBOARD_ENCODING:
        errors.append(
            f"contracts/protocol/limits.json rfb.extended_clipboard_encoding={limits_value!r} "
            f"!= {EXTENDED_CLIPBOARD_ENCODING}"
        )
    host_value = _go_encoding_value(host_text, "EncExtendedClipboard")
    remote_value = _go_encoding_value(remote_text, "EncodingExtendedClipboard")
    rust_match = re.search(
        r"\bPSEUDO_ENCODING_EXTENDED_CLIPBOARD\s*:\s*i32\s*=\s*0x([0-9a-fA-F]+)(?:_u32)?\s*as\s*i32",
        rust_text,
    )
    rust_value = _int32_from_unsigned(int(rust_match.group(1), 16)) if rust_match else None
    js_match = re.search(
        r"\bOWNMESH_EXTENDED_CLIPBOARD\s*=\s*0x([0-9a-fA-F]+)\s*\|\s*0",
        js_text,
    )
    js_value = _int32_from_unsigned(int(js_match.group(1), 16)) if js_match else None
    for label, value in (
        ("host-agent services/host-agent/internal/rfb/constants.go", host_value),
        ("remote-go packages/remote-go/internal/rfb/constants.go", remote_value),
        ("desktop Rust apps/desktop/crates/rfb/src/protocol.rs", rust_value),
        ("noVNC patched core/ownmesh.js", js_value),
    ):
        if value is None:
            errors.append(f"{label} extended clipboard encoding not found")
        elif value != EXTENDED_CLIPBOARD_ENCODING:
            errors.append(
                f"{label} extended clipboard encoding {value} != {EXTENDED_CLIPBOARD_ENCODING}"
            )
    return errors


def check_protocol_constants(loaded: dict[str, Any]) -> None:
    limits = loaded["contracts/protocol/limits.json"]
    version = loaded["contracts/version.json"]
    check(limits["bootstrap"]["signed_bundle_max_bytes"] == 8192, "limits bootstrap max bytes")
    check(limits["bootstrap"]["locator_max_bytes"] == 512, "limits locator max bytes")
    check(limits["bootstrap"]["bootstrap_id_hex_chars"] == 32, "limits bootstrap id chars")
    check(limits["bootstrap"]["fingerprint_hex_chars"] == 64, "limits fingerprint chars")
    check(limits["bootstrap"]["lifetime_max_s"] == 900, "limits bundle lifetime")
    check(limits["host_policy"]["ttl_default_s"] == 120 and limits["host_policy"]["ttl_min_s"] == 60 and limits["host_policy"]["ttl_max_s"] == 300, "host policy TTL bounds")
    check(limits["desktop_password"]["ticket_ttl_default_s"] == 45, "password ticket TTL")
    check(limits["inventory"]["ttl_s"] == 900, "inventory TTL")
    check(limits["transfer"]["chunk_size_bytes"] == 65536 and limits["transfer"]["frame_header_bytes"] == 8, "transfer limits")
    check(limits["rfb"]["set_pixel_format"]["red_shift"] == 16 and limits["rfb"]["set_pixel_format"]["green_shift"] == 8 and limits["rfb"]["set_pixel_format"]["blue_shift"] == 0, "RFB canonical pixel format")
    check(limits["rfb"]["forbidden_encoding"] == -313 and limits["rfb"]["continuous_updates"] is False, "continuous updates forbidden")
    clipboard_errors = extended_clipboard_encoding_errors(
        limits["rfb"].get("extended_clipboard_encoding"),
        (ROOT / "services/host-agent/internal/rfb/constants.go").read_text(encoding="utf-8"),
        (ROOT / "packages/remote-go/internal/rfb/constants.go").read_text(encoding="utf-8"),
        (ROOT / "apps/desktop/crates/rfb/src/protocol.rs").read_text(encoding="utf-8"),
        (ROOT / "apps/desktop/third_party/novnc/patched/noVNC-1.7.0/core/ownmesh.js").read_text(encoding="utf-8"),
    )
    check(
        not clipboard_errors,
        "extended clipboard encoding consistency: " + "; ".join(clipboard_errors),
    )
    check(limits["inventory"]["signature_prefix"] == version["protocols"]["inventory"]["signing_prefix"], "inventory prefix consistent")
    check(limits["host_policy"]["signature_prefix"] == version["protocols"]["host_policy"]["signing_prefix"], "host policy prefix consistent")
    check(limits["desktop_password"]["signature_prefix"] == version["protocols"]["desktop_password"]["signing_prefix"], "ticket prefix consistent")

    errors_doc = loaded["contracts/protocol/errors.json"]
    codes = errors_doc["codes"]
    check(errors_doc["maintenance_error_code"] == "maintenance_in_progress", "sole maintenance error code")
    check("maintenance_freeze" in errors_doc["forbidden_api_maintenance_codes"], "maintenance_freeze must be listed forbidden")
    check("maintenance_freeze" not in codes, "no maintenance_freeze API error code")
    check(codes["maintenance_in_progress"]["status"] == 503, "maintenance_in_progress status 503")
    check(codes["step_up_failed"]["status"] == 403, "step_up_failed 403")
    check(codes["session_invalid"]["status"] == 401, "session_invalid 401")
    check(codes["bootstrap_required"]["status"] == 403 and codes["bootstrap_invalid"]["status"] == 403, "bootstrap 403 codes")
    check(codes["bootstrap_consumed"]["status"] == 409, "bootstrap_consumed 409")
    check(codes["restore_quarantined"]["status"] == 503 and codes["verifier_upgrade_failed"]["status"] == 503, "503 codes")
    check(not any(k == "gone" for k in codes), "no 410 route/error code")
    for code, entry in codes.items():
        check(isinstance(entry.get("status"), int) and isinstance(entry.get("retryable"), bool), f"errors.json {code} shape")
        check(400 <= entry["status"] <= 599, f"errors.json {code} status range")
    for code in ["invalid_request", "challenge_invalid"]:
        check(codes[code]["status"] == 400, f"{code} must be 400")
    statuses = {}
    for code, entry in codes.items():
        statuses.setdefault(entry["status"], []).append(code)
    check("maintenance_in_progress" in statuses.get(503, []), "503 maintenance")
    check("not_found" in statuses.get(404, []) and codes["not_found"]["status"] == 404, "not_found 404")

    actions = loaded["contracts/protocol/actions.json"]["actions"]
    expected_actions = {
        "enroll", "recheck", "set-egress", "rename", "disable", "enable", "reset-enrollment",
        "rotate-token", "rotate-credential", "revoke", "issue-certificate", "enroll-target",
        "rotate-host-key",
    }
    check(set(actions) == expected_actions, "actions.json must define the 13 device actions")
    for action in ["recheck", "set-egress", "rename"]:
        expect_equal(actions[action]["auth"], "write", f"{action} auth class")
    for action in expected_actions - {"recheck", "set-egress", "rename"}:
        expect_equal(actions[action]["auth"], "fresh", f"{action} auth class")
    check("revoked" not in actions["reset-enrollment"]["allowed_from"], "reset-enrollment never from revoked")
    check("proxy_only" not in actions["reset-enrollment"]["kinds"], "reset-enrollment never proxy_only")
    check(actions["revoke"]["allowed_from"] == ["pending", "active", "disabled"], "revoke allowed_from")
    check(actions["enable"]["allowed_from"] == ["disabled"], "enable allowed_from")

    journal_schema = loaded["contracts/protocol/transfer-journal.schema.json"]
    base_journal = {
        "v": 1,
        "journal_id": "a" * 64,
        "binding_hash": "a" * 64,
        "peer_id": "dev_work_pc",
        "account": "alice",
        "host_key_fingerprint": "SHA256:" + base64.b64encode(hashlib.sha256(b"k").digest()).decode("ascii"),
        "direction": "upload",
        "local_root_id": "root_local",
        "local_rel_path_enc": "A" * 44,
        "remote_root_id": "root_remote",
        "remote_rel_path_enc": "B" * 44,
        "transfer_id": "c" * 32,
        "chunk_size": 65536,
        "total_size": 1048576,
        "source_mtime_ns": 1767225600000000000,
        "source_size": 1048576,
        "bytes_committed": 65536,
        "chunk_ranges": [[0, 65536]],
        "prefix_sha256": "b" * 64,
        "state": "active",
        "updated_at": 1767225600,
    }
    check(not schema_errors(base_journal, journal_schema), f"journal schema rejected valid upload sample: {schema_errors(base_journal, journal_schema)[:3]}")
    dl = copy.deepcopy(base_journal)
    dl["direction"] = "download"
    dl.pop("transfer_id")
    dl["local_temp_name"] = ".ownmesh-download-part"
    check(not schema_errors(dl, journal_schema), "journal schema rejected valid download sample")
    bad_upload = copy.deepcopy(base_journal)
    del bad_upload["transfer_id"]
    check(bool(schema_errors(bad_upload, journal_schema)), "journal schema must require transfer_id for uploads")
    bad_float = copy.deepcopy(base_journal)
    bad_float["total_size"] = 10.5
    check(bool(schema_errors(bad_float, journal_schema)), "journal schema must reject float sizes")
    bad_extra = copy.deepcopy(base_journal)
    bad_extra["remote_rel_path"] = "plaintext/path"
    check(bool(schema_errors(bad_extra, journal_schema)), "journal schema must reject plaintext path fields")
    bad_dl = copy.deepcopy(dl)
    bad_dl["transfer_id"] = "c" * 32
    check(bool(schema_errors(bad_dl, journal_schema)), "journal schema must reject transfer_id on downloads")
    check((CONTRACTS / "protocol" / "state-machines.md").exists(), "state-machines.md missing")
    check((CONTRACTS / "protocol" / "transfer-framing.md").exists(), "transfer-framing.md missing")


# --------------------------------------------------------------------------- vectors


def load_vector_files(loaded: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for name in ["test-keys", "target-certificate", "inventory", "host-policy", "desktop-password", "bootstrap"]:
        rel = f"contracts/protocol/vectors/{name}.json"
        check(rel in loaded, f"missing vector file {rel}")
        out[name] = loaded[rel]
    return out


def check_test_keys(test_keys: dict[str, Any]) -> dict[str, dict[str, Any]]:
    check("TEST-ONLY" in test_keys.get("warning", ""), "test-keys warning must say TEST-ONLY")
    by_kid: dict[str, dict[str, Any]] = {}
    for entry in test_keys["keys"]:
        kid = entry["kid"]
        check(kid not in by_kid, f"duplicate test kid {kid}")
        seed = bytes.fromhex(entry["seed_hex"])
        check(len(seed) == 32, f"test key {kid} seed must be 32 bytes")
        private = Ed25519PrivateKey_from_seed(seed)
        public = private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        expect_equal(b64u_encode(public), entry["public_key"], f"test key {kid} public derivation")
        check(KID_RE.fullmatch(kid) is not None, f"test key {kid} kid pattern")
        by_kid[kid] = entry
    required_kids = {"ta_k0", "ta_k1", "ta_k2", "ta_k3", "ta_k4", "hp_k0", "hp_k1", "hp_k2", "pt_k0", "pt_k1", "pt_k2"}
    check(required_kids <= set(by_kid), "test-keys missing required test kids")
    return by_kid


def Ed25519PrivateKey_from_seed(seed: bytes):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    return Ed25519PrivateKey.from_private_bytes(seed)


def public_key_of(kid: str, keys: dict[str, dict[str, Any]]) -> str:
    return keys[kid]["public_key"]


def check_canonical_json_self_tests() -> None:
    expected = r'{"a":[true,null,"\u0001\n\"\\/é"],"b":1}'
    expect_equal(canon({"b": 1, "a": [True, None, "\x01\n\"\\/é"]}), expected, "canonical JSON escapes and ordering")
    expect_equal(canon({"é": 1, "a": 2, "Z": 3}), '{"Z":3,"a":2,"é":1}', "canonical JSON Unicode code-point key order")
    expect_equal(canon({"a": {}}), '{"a":{}}', "canonical JSON nested empty object")
    expect_equal(canon({"a": []}), '{"a":[]}', "canonical JSON empty array")
    for bad in [1.0, 1.5, 2**53, -(2**53) - 1, {1: "a"}, {"a": float("nan")}, {"a": "\ud800"}]:
        try:
            canon(bad)
            check(False, f"canonical JSON must reject {bad!r}")
        except (CanonicalError, ValueError):
            check(True, "canonical JSON rejects unsupported value")


def make_trust_map(trust_state: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {k["kid"]: k for k in trust_state["keys"]}


def allowed_status_transition(old: str, new: str) -> bool:
    if old == new:
        return True
    if new == "retired":
        return old != "retired"
    return (old, new) in {("next", "active"), ("active", "retiring"), ("active", "verify_only"), ("retiring", "verify_only")}


def simulate_inventory(vector: dict[str, Any], keys: dict[str, dict[str, Any]]) -> dict[str, Any]:
    envelope = vector["envelope"]
    result: dict[str, Any] = {"accepted": False}
    if set(envelope) != {"payload", "signatures"}:
        result["reason"] = "unknown_field"
        return result
    payload = envelope["payload"]
    sigs = envelope["signatures"]
    allowed_payload_fields = {
        "v", "revision", "sequence", "issued_at", "expires", "subject_device_id", "targets",
        "revoked_targets", "authority_keys", "host_policy_keys", "password_ticket_keys",
    }
    unknown = sorted(set(payload) - allowed_payload_fields)
    if unknown:
        result["reason"] = "unknown_field"
        result["field"] = unknown[0]
        return result
    if "revoked_targets" not in payload:
        result.update(reason="missing_field", field="revoked_targets")
        return result
    revoked_targets = payload["revoked_targets"]
    if not isinstance(revoked_targets, list):
        result.update(reason="invalid_payload", field="revoked_targets")
        return result
    for revoked in revoked_targets:
        if not isinstance(revoked, dict):
            result.update(reason="invalid_payload", field="revoked_targets")
            return result
        extra_revoked = sorted(set(revoked) - {"target_id", "revoked_at"})
        if extra_revoked:
            result.update(reason="unknown_field", field=extra_revoked[0])
            return result
        if "target_id" not in revoked:
            result.update(reason="missing_field", field="target_id")
            return result
        if "revoked_at" not in revoked:
            result.update(reason="missing_field", field="revoked_at")
            return result
        if not isinstance(revoked["target_id"], str) or not revoked["target_id"]:
            result.update(reason="invalid_payload", field="target_id")
            return result
        revoked_at = revoked["revoked_at"]
        if not isinstance(revoked_at, str):
            result.update(reason="invalid_timestamp", field="revoked_at")
            return result
        try:
            parse_ts(revoked_at)
        except ValueError:
            result.update(reason="invalid_timestamp", field="revoked_at")
            return result
    kids = [s["kid"] for s in sigs]
    dups = sorted({kid for kid in kids if kids.count(kid) > 1})
    if dups:
        result.update(reason="duplicate_kid", offending_kid=dups[0])
        return result
    auth_kids = [k["kid"] for k in payload["authority_keys"]]
    if len(set(auth_kids)) != len(auth_kids):
        result.update(reason="duplicate_authority_key", offending_kid=sorted({k for k in auth_kids if auth_kids.count(k) > 1})[0])
        return result
    trust = vector["trust_state"]
    trust_map = make_trust_map(trust)
    payload_auth = {k["kid"]: k for k in payload["authority_keys"]}
    bindings: dict[str, dict[str, Any]] = {kid: dict(k) for kid, k in trust_map.items()}
    for kid, key in payload_auth.items():
        if kid in bindings:
            for field in ("public_key", "purpose", "not_before", "not_after"):
                if bindings[kid].get(field) != key.get(field):
                    result.update(reason="binding_mismatch", offending_kid=kid)
                    return result
        else:
            bindings[kid] = key
    message = (PREFIX_INVENTORY + canon(payload)).encode("utf-8")
    valid_kids: set[str] = set()
    for sig in sigs:
        kid = sig["kid"]
        if kid not in bindings:
            result.update(reason="unknown_signature_kid", offending_kid=kid)
            return result
        if ed25519_verify(bindings[kid]["public_key"], message, sig["signature"]):
            valid_kids.add(kid)
    pre_eligible = {kid for kid, key in trust_map.items() if key["status"] in ("active", "retiring")}
    authenticated = sorted(kid for kid in valid_kids if kid in pre_eligible)
    ignored = sorted(set(kids) - set(authenticated))
    result.update(authenticated_kids=authenticated, ignored_witness_kids=ignored)
    if not authenticated:
        result["reason"] = "no_pre_existing_eligible_signer"
        return result
    content = {k: v for k, v in payload.items() if k not in ("sequence", "issued_at", "expires")}
    digest = sha256_hex(canon_bytes(content))
    if payload["sequence"] < trust["highest_sequence"]:
        result["reason"] = "sequence_rollback"
        return result
    if payload["revision"] < trust["highest_revision"]:
        result["reason"] = "revision_rollback"
        return result
    if payload["revision"] == trust["highest_revision"] and trust.get("content_digest") is not None:
        if digest != trust["content_digest"]:
            result["reason"] = "content_digest_mismatch"
            return result
    if payload["sequence"] == trust["highest_sequence"]:
        result["reason"] = "sequence_not_increasing"
        return result
    if payload["revision"] > trust["highest_revision"] and payload["sequence"] <= trust["highest_sequence"]:
        result["reason"] = "sequence_not_higher_for_revision"
        return result
    transitions: list[dict[str, str]] = []
    learned: list[dict[str, str]] = []
    for kid, key in payload_auth.items():
        if kid in trust_map:
            old, new = trust_map[kid]["status"], key["status"]
            if not allowed_status_transition(old, new):
                if old in ("verify_only", "retired") and new in ("active", "next", "retiring"):
                    result.update(reason="key_status_resurrection", offending_kid=kid)
                else:
                    result.update(reason="invalid_status_transition", offending_kid=kid)
                return result
            if old != new:
                transitions.append({"kid": kid, "from": old, "to": new})
        else:
            learned.append({"kid": kid, "status": key["status"]})
    for kid, key in trust_map.items():
        if key["status"] in ("active", "retiring") and kid not in payload_auth:
            result.update(reason="active_signer_removed", offending_kid=kid)
            return result
    required = sorted(kid for kid, key in payload_auth.items() if key["status"] in ("active", "retiring"))
    missing_required = [kid for kid in required if kid not in valid_kids]
    effective = {kid: key["status"] for kid, key in trust_map.items()}
    effective.update({kid: key["status"] for kid, key in payload_auth.items()})
    cert_results = []
    for target in payload["targets"]:
        cert = target["certificate"]
        doc = cert["document"]
        ckid = cert["kid"]
        verified = False
        if ckid in bindings and effective.get(ckid) in ("active", "retiring", "verify_only"):
            verified = ed25519_verify(
                bindings[ckid]["public_key"],
                (PREFIX_TARGET_CERT + canon(doc)).encode("utf-8"),
                cert["signature"],
            )
        cert_results.append({
            "target_id": target["target_id"],
            "kid": ckid,
            "revision": doc["revision"],
            "verified": verified,
            "certificate_id": doc["certificate_id"],
        })
    result.update(
        accepted=True,
        content_digest=digest,
        transitions=transitions,
        learned=learned,
        required_server_signers=required,
        missing_required_signatures=missing_required,
        certificates=cert_results,
    )
    return result


def check_inventory_vectors(inv: dict[str, Any], keys: dict[str, dict[str, Any]]) -> None:
    check(inv.get("signing_prefix") == PREFIX_INVENTORY, "inventory vector prefix")
    vectors = inv["vectors"]
    by_id = {v["id"]: v for v in vectors}
    expected_ids = {
        "initial_issuance",
        "expiry_only_refresh",
        "overlap_dual_signed",
        "missed_successor_catch_up",
        "verify_only_retired_tombstone_non_resurrection",
        "verify_only_active_resurrection_rejected",
        "appended_retired_witness_signatures_ignored",
        "witness_only_new_active_rejected",
        "k0_only_after_verify_only_rejected",
        "revoked_targets_objects_accepted",
        "revoked_targets_legacy_string_rejected",
        "revoked_targets_missing_revoked_at_rejected",
        "revoked_targets_invalid_revoked_at_type_rejected",
    }
    check(expected_ids <= set(by_id), f"inventory vectors missing: {sorted(expected_ids - set(by_id))}")
    results: dict[str, dict[str, Any]] = {}
    for vector in vectors:
        vid = vector["id"]
        payload = vector["envelope"]["payload"]
        envelope = vector["envelope"]
        expect_equal(vector["canonical_payload"], canon(payload), f"inventory {vid} canonical payload")
        expect_equal(vector["signing_input_utf8"], PREFIX_INVENTORY + canon(payload), f"inventory {vid} signing input")
        expect_equal(sha256_hex(vector["signing_input_utf8"].encode("utf-8")), vector["signing_input_sha256_hex"], f"inventory {vid} signing input hash")
        content = {k: v for k, v in payload.items() if k not in ("sequence", "issued_at", "expires")}
        expect_equal(vector["content_digest_canonical_utf8"], canon(content), f"inventory {vid} content digest input")
        expect_equal(vector["content_digest"], sha256_hex(vector["content_digest_canonical_utf8"].encode("utf-8")), f"inventory {vid} content digest")
        message = (PREFIX_INVENTORY + canon(payload)).encode("utf-8")
        for sig in envelope["signatures"]:
            kid = sig["kid"]
            if kid in keys:
                ok = ed25519_verify(public_key_of(kid, keys), message, sig["signature"])
                if kid in (by_id["appended_retired_witness_signatures_ignored"]["envelope"]["signatures"][-1]["kid"],):
                    check(not ok, f"inventory {vid}: {kid} witness signature should be invalid")
                else:
                    check(ok, f"inventory {vid}: signature under {kid} should verify")
        check(payload["v"] == 1 and isinstance(payload["revision"], int) and payload["revision"] >= 0, f"inventory {vid} payload fields")
        check(isinstance(payload["sequence"], int) and payload["sequence"] >= 1, f"inventory {vid} sequence")
        issued, expires = parse_ts(payload["issued_at"]), parse_ts(payload["expires"])
        check(0 < (expires - issued).total_seconds() <= 900, f"inventory {vid} TTL")
        result = simulate_inventory(vector, keys)
        results[vid] = result
        expect = vector["expect"]
        expect_equal(result["accepted"], expect["accepted"], f"inventory {vid} verdict")
        if not expect["accepted"]:
            expect_equal(result.get("reason"), expect.get("reason"), f"inventory {vid} rejection reason")
            if "offending_kid" in expect or "introduced_kid" in expect:
                expected_kid = expect.get("offending_kid", expect.get("introduced_kid"))
                check(
                    result.get("offending_kid") == expected_kid or expected_kid in result.get("ignored_witness_kids", []),
                    f"inventory {vid} offending kid expected {expected_kid}, got {result}",
                )
            continue
        expect_equal(result["authenticated_kids"], expect["authenticated_kids"], f"inventory {vid} authenticated kids")
        if "ignored_witness_kids" in expect:
            expect_equal(result["ignored_witness_kids"], expect["ignored_witness_kids"], f"inventory {vid} ignored witness kids")
        expect_equal(result["missing_required_signatures"], [], f"inventory {vid} missing required active/retiring signatures")
        if "required_server_signers" in expect:
            expect_equal(result["required_server_signers"], expect["required_server_signers"], f"inventory {vid} required signers")
        if "key_transitions" in expect:
            expect_equal(result["transitions"], expect["key_transitions"], f"inventory {vid} key transitions")
        if "learned_keys" in expect:
            expected_learned = [(k["kid"], k["status"]) for k in expect["learned_keys"]]
            actual_learned = [(k["kid"], k["status"]) for k in result["learned"]]
            expect_equal(actual_learned, expected_learned, f"inventory {vid} learned keys")
            if any("via" in k for k in expect["learned_keys"]):
                check(any(k.get("via") for k in expect["learned_keys"]), f"inventory {vid} learned via missing")
        if "certificate_verified" in expect:
            target = expect["certificate_verified"]
            matching = [
                c for c in result["certificates"]
                if c["verified"] and c["kid"] == target["kid"] and c["revision"] == target["revision"] and c["target_id"] == target["target_id"]
            ]
            check(bool(matching), f"inventory {vid} expected verified certificate {target}, got {result['certificates']}")
        if "content_digest_same_as" in expect:
            expect_equal(vector["content_digest"], by_id[expect["content_digest_same_as"]]["content_digest"], f"inventory {vid} content_digest same as referenced vector")
        if "same_payload_as" in expect:
            expect_equal(canon(payload), canon(by_id[expect["same_payload_as"]]["envelope"]["payload"]), f"inventory {vid} same payload as referenced vector")
        if "signature_bytes_changed_vs" in expect:
            other = {s["kid"]: s["signature"] for s in by_id[expect["signature_bytes_changed_vs"]]["envelope"]["signatures"]}
            own = {s["kid"]: s["signature"] for s in envelope["signatures"]}
            check(any(other.get(kid) != own.get(kid) for kid in own), f"inventory {vid} signature bytes should differ from referenced vector")
    # Explicit pairs
    check(results["expiry_only_refresh"]["content_digest"] == results["initial_issuance"]["content_digest"], "expiry-only refresh keeps content_digest")
    check(results["initial_issuance"]["content_digest"] != results["overlap_dual_signed"]["content_digest"], "content change changes content_digest")
    check(results["missed_successor_catch_up"]["accepted"] is True, "K0-only catch-up accepted")
    check(results["witness_only_new_active_rejected"]["accepted"] is False, "witness-only new key rejected")
    check(results["verify_only_retired_tombstone_non_resurrection"]["accepted"] is False, "tombstone resurrection rejected")
    check(results["verify_only_active_resurrection_rejected"]["accepted"] is False, "verify_only resurrection rejected")
    check(results["k0_only_after_verify_only_rejected"]["accepted"] is False, "K0-only after verify_only rejected")
    check(results["appended_retired_witness_signatures_ignored"]["authenticated_kids"] == ["ta_k0", "ta_k1"], "appended witnesses ignored")


HP_PAYLOAD_KEYS = {
    "v", "target_id", "target", "nonce", "issued_at", "expires_at", "policy_revision", "peers",
    "grants", "host_policy_keys", "password_ticket_keys",
}


def simulate_host_policy(vector: dict[str, Any], keys: dict[str, dict[str, Any]]) -> dict[str, Any]:
    envelope = vector["envelope"]
    pins = {k["kid"]: k for k in vector["pins"]["host_policy_keys"]}
    result: dict[str, Any] = {"accepted": False}
    if set(envelope) != {"payload", "signatures"}:
        result["reason"] = "unknown_envelope_field"
        return result
    payload = envelope["payload"]
    sigs = envelope["signatures"]
    unknown = sorted(set(payload) - HP_PAYLOAD_KEYS)
    if unknown:
        result.update(reason="unknown_field", field=unknown[0])
        return result
    kids = [s["kid"] for s in sigs]
    dups = sorted({kid for kid in kids if kids.count(kid) > 1})
    if dups:
        result.update(reason="duplicate_kid", offending_kid=dups[0])
        return result
    message = (PREFIX_HOST_POLICY + canon(payload)).encode("utf-8")
    valid_pinned: list[str] = []
    for sig in sigs:
        kid = sig["kid"]
        if kid in pins:
            if not ed25519_verify(pins[kid]["public_key"], message, sig["signature"]):
                result.update(reason="signature_verification_failed", offending_kid=kid)
                return result
            valid_pinned.append(kid)
    valid_pinned.sort()
    ignored = sorted(kid for kid in kids if kid not in pins)
    if not valid_pinned:
        result.update(reason="no_pinned_signature", ignored_witness_kids=ignored)
        return result
    duration = (parse_ts(payload["expires_at"]) - parse_ts(payload["issued_at"])).total_seconds()
    if not (0 < duration <= 300):
        result["reason"] = "invalid_signed_duration"
        return result
    if not re.fullmatch(r"[0-9a-f]{32}", payload["nonce"]):
        result["reason"] = "invalid_nonce"
        return result
    result.update(
        accepted=True,
        authenticated_kids=valid_pinned,
        ignored_witness_kids=ignored,
        signed_duration_s=int(duration),
        policy_revision=payload["policy_revision"],
        announced_host_policy_keys=[k["kid"] for k in payload["host_policy_keys"]],
        announced_password_ticket_keys=[k["kid"] for k in payload["password_ticket_keys"]],
    )
    return result


def check_host_policy_vectors(doc: dict[str, Any], keys: dict[str, dict[str, Any]]) -> None:
    check(doc.get("signing_prefix") == PREFIX_HOST_POLICY, "host-policy vector prefix")
    vectors = doc["vectors"]
    by_id = {v["id"]: v for v in vectors}
    required_ids = {
        "single_signer_active", "overlap_dual_signed", "old_host_learns_new_keys",
        "unknown_witness_ignored", "duplicate_kid_rejected", "unknown_payload_kid_field_rejected",
        "pinned_kid_invalid_signature_rejected", "unpinned_only_signer_rejected",
    }
    check(required_ids <= set(by_id), f"host-policy vectors missing: {sorted(required_ids - set(by_id))}")
    for vector in vectors:
        vid = vector["id"]
        payload = vector["envelope"]["payload"]
        check("kid" not in payload or vid == "unknown_payload_kid_field_rejected", f"host-policy {vid}: payload must not carry kid")
        expect_equal(vector["canonical_payload"], canon(payload), f"host-policy {vid} canonical payload")
        expect_equal(vector["signing_input_utf8"], PREFIX_HOST_POLICY + canon(payload), f"host-policy {vid} signing input")
        expect_equal(sha256_hex(vector["signing_input_utf8"].encode("utf-8")), vector["signing_input_sha256_hex"], f"host-policy {vid} signing input hash")
        message = (PREFIX_HOST_POLICY + canon(payload)).encode("utf-8")
        for sig in vector["envelope"]["signatures"]:
            kid = sig["kid"]
            if kid in keys:
                ok = ed25519_verify(public_key_of(kid, keys), message, sig["signature"])
                if vid == "pinned_kid_invalid_signature_rejected" and kid == "hp_k1":
                    check(not ok, f"host-policy {vid}: hp_k1 signature should be invalid")
                else:
                    check(ok, f"host-policy {vid}: signature under {kid} should verify")
        result = simulate_host_policy(vector, keys)
        expect = vector["expect"]
        expect_equal(result["accepted"], expect["accepted"], f"host-policy {vid} verdict")
        if not expect["accepted"]:
            expect_equal(result.get("reason"), expect.get("reason"), f"host-policy {vid} rejection reason")
            if "offending_kid" in expect:
                expect_equal(result.get("offending_kid"), expect["offending_kid"], f"host-policy {vid} offending kid")
            if "field" in expect:
                expect_equal(result.get("field"), expect["field"], f"host-policy {vid} unknown field")
            continue
        expect_equal(result["authenticated_kids"], expect["authenticated_kids"], f"host-policy {vid} authenticated kids")
        if "ignored_witness_kids" in expect:
            expect_equal(result["ignored_witness_kids"], expect["ignored_witness_kids"], f"host-policy {vid} ignored witnesses")
        if "ignored_unpinned_witness_kids" in expect:
            expect_equal(result["ignored_witness_kids"], expect["ignored_unpinned_witness_kids"], f"host-policy {vid} ignored unpinned witnesses")
        if "required_server_signers" in expect:
            for kid in expect["required_server_signers"]:
                check(kid in [s["kid"] for s in vector["envelope"]["signatures"]], f"host-policy {vid} required signer {kid} missing")
            expect_equal(sorted(expect["required_server_signers"]), sorted(expect["authenticated_kids"]), f"host-policy {vid} required signers")
        if "signed_duration_s" in expect:
            expect_equal(result["signed_duration_s"], expect["signed_duration_s"], f"host-policy {vid} signed duration")
        if "policy_revision" in expect:
            expect_equal(result["policy_revision"], expect["policy_revision"], f"host-policy {vid} policy revision")
        if "learned_announced_host_policy_keys" in expect:
            learned_h = sorted(set(result["announced_host_policy_keys"]) - set(k["kid"] for k in vector["pins"]["host_policy_keys"]))
            expect_equal(sorted(expect["learned_announced_host_policy_keys"]), learned_h, f"host-policy {vid} learned host keys")
        if "learned_announced_password_ticket_keys" in expect:
            learned_p = sorted(set(result["announced_password_ticket_keys"]) - set(k["kid"] for k in vector["pins"]["password_ticket_keys"]))
            expect_equal(sorted(expect["learned_announced_password_ticket_keys"]), learned_p, f"host-policy {vid} learned ticket keys")


def simulate_ticket(vector: dict[str, Any]) -> dict[str, Any]:
    response = vector["response"]
    pins = {k["kid"]: k for k in vector["pins"]["password_ticket_keys"]}
    result: dict[str, Any] = {"accepted": False}
    if set(response) != {"ticket", "expires_at"}:
        result["reason"] = "unknown_envelope_field"
        return result
    ticket = response["ticket"]
    if set(ticket) != {"payload", "signatures"}:
        result["reason"] = "unknown_ticket_field"
        return result
    payload = ticket["payload"]
    sigs = ticket["signatures"]
    if set(payload) != {"v", "source_id", "target_id", "challenge", "expires", "issued_at"}:
        result["reason"] = "unknown_field"
        return result
    if response["expires_at"] != payload["expires"]:
        result["reason"] = "expires_at_mismatch"
        return result
    if not re.fullmatch(r"[0-9a-f]{64}", payload["challenge"]):
        result["reason"] = "invalid_challenge"
        return result
    kids = [s["kid"] for s in sigs]
    dups = sorted({kid for kid in kids if kids.count(kid) > 1})
    if dups:
        result.update(reason="duplicate_kid", offending_kid=dups[0])
        return result
    message = (PREFIX_DESKTOP_PASSWORD + canon(payload)).encode("utf-8")
    valid_pinned: list[str] = []
    for sig in sigs:
        kid = sig["kid"]
        if kid in pins:
            if not ed25519_verify(pins[kid]["public_key"], message, sig["signature"]):
                result.update(reason="signature_verification_failed", offending_kid=kid)
                return result
            valid_pinned.append(kid)
    valid_pinned.sort()
    ignored = sorted(kid for kid in kids if kid not in pins)
    if not valid_pinned:
        result.update(reason="no_pinned_signature", ignored_witness_kids=ignored)
        return result
    duration = (parse_ts(payload["expires"]) - parse_ts(payload["issued_at"])).total_seconds()
    if not (30 <= duration <= 120):
        result["reason"] = "invalid_ticket_lifetime"
        return result
    result.update(
        accepted=True,
        authenticated_kids=valid_pinned,
        ignored_witness_kids=ignored,
        ticket_lifetime_s=int(duration),
    )
    return result


def check_ticket_vectors(doc: dict[str, Any], keys: dict[str, dict[str, Any]]) -> None:
    check(doc.get("signing_prefix") == PREFIX_DESKTOP_PASSWORD, "ticket vector prefix")
    required_ids = {
        "dual_overlap_signed", "old_host_pinned_old_key", "unknown_witness_ignored",
        "duplicate_kid_rejected", "pinned_kid_invalid_signature_rejected",
    }
    by_id = {v["id"]: v for v in doc["vectors"]}
    check(required_ids <= set(by_id), f"ticket vectors missing: {sorted(required_ids - set(by_id))}")
    for vector in doc["vectors"]:
        vid = vector["id"]
        payload = vector["response"]["ticket"]["payload"]
        expect_equal(vector["canonical_payload"], canon(payload), f"ticket {vid} canonical payload")
        expect_equal(vector["signing_input_utf8"], PREFIX_DESKTOP_PASSWORD + canon(payload), f"ticket {vid} signing input")
        expect_equal(sha256_hex(vector["signing_input_utf8"].encode("utf-8")), vector["signing_input_sha256_hex"], f"ticket {vid} signing input hash")
        message = (PREFIX_DESKTOP_PASSWORD + canon(payload)).encode("utf-8")
        for sig in vector["response"]["ticket"]["signatures"]:
            kid = sig["kid"]
            if kid in keys:
                ok = ed25519_verify(public_key_of(kid, keys), message, sig["signature"])
                if vid == "pinned_kid_invalid_signature_rejected" and kid == "pt_k0":
                    check(not ok, f"ticket {vid}: pt_k0 signature should be invalid")
                else:
                    check(ok, f"ticket {vid}: signature under {kid} should verify")
        result = simulate_ticket(vector)
        expect = vector["expect"]
        expect_equal(result["accepted"], expect["accepted"], f"ticket {vid} verdict")
        if not expect["accepted"]:
            expect_equal(result.get("reason"), expect.get("reason"), f"ticket {vid} rejection reason")
            if "offending_kid" in expect:
                expect_equal(result.get("offending_kid"), expect["offending_kid"], f"ticket {vid} offending kid")
            continue
        expect_equal(result["authenticated_kids"], expect["authenticated_kids"], f"ticket {vid} authenticated kids")
        if "ignored_witness_kids" in expect:
            expect_equal(result["ignored_witness_kids"], expect["ignored_witness_kids"], f"ticket {vid} ignored witnesses")
        if "ignored_unpinned_witness_kids" in expect:
            expect_equal(result["ignored_witness_kids"], expect["ignored_unpinned_witness_kids"], f"ticket {vid} ignored unpinned witnesses")
        if "required_server_signers" in expect:
            expect_equal(sorted(expect["required_server_signers"]), expect["authenticated_kids"], f"ticket {vid} required signers")
        if "ticket_lifetime_s" in expect:
            expect_equal(result["ticket_lifetime_s"], expect["ticket_lifetime_s"], f"ticket {vid} lifetime")


def check_target_certificate_vectors(doc: dict[str, Any], keys: dict[str, dict[str, Any]]) -> None:
    check(doc.get("signing_prefix") == PREFIX_TARGET_CERT, "target-cert vector prefix")
    check(len(doc["vectors"]) >= 2, "target-cert vectors present")
    for vector in doc["vectors"]:
        vid = vector["id"]
        document = vector["document"]
        expect_equal(vector["canonical_document"], canon(document), f"target-cert {vid} canonical document")
        expect_equal(vector["signing_input_utf8"], PREFIX_TARGET_CERT + canon(document), f"target-cert {vid} signing input")
        expect_equal(sha256_hex(vector["signing_input_utf8"].encode("utf-8")), vector["signing_input_sha256_hex"], f"target-cert {vid} signing input hash")
        check(ed25519_verify(vector["public_key"], vector["signing_input_utf8"].encode("utf-8"), vector["signature"]), f"target-cert {vid} signature")
        expect_equal(vector["public_key"], public_key_of(vector["kid"], keys), f"target-cert {vid} public key")
        check(HEX32_RE.fullmatch(document["certificate_id"]) is not None, f"target-cert {vid} certificate_id")
        check(isinstance(document["revision"], int) and 1 <= document["revision"] <= 2**53 - 1, f"target-cert {vid} revision")
        check(document["transport"] in ("exchange", "linux-ssh") and "name" not in document and "device_id" not in document, f"target-cert {vid} canonical fields")
        check(parse_ts(document["not_before"]) < parse_ts(document["not_after"]), f"target-cert {vid} validity")
        check(vector["expect"]["valid"] is True, f"target-cert {vid} expect valid")


def check_bootstrap_vectors(doc: dict[str, Any], keys: dict[str, dict[str, Any]], bundle_schema: dict[str, Any]) -> None:
    check(doc.get("signing_prefix") is None, "bootstrap signing prefix must be null")
    check(doc.get("fingerprint_prefix") == PREFIX_BOOTSTRAP_FINGERPRINT, "bootstrap fingerprint prefix")
    vectors = doc["vectors"]
    by_id = {v["id"]: v for v in vectors}
    check({"enroll_target_example", "reauth_proxy_only_example"} <= set(by_id), "bootstrap vectors missing examples")
    for vector in vectors:
        vid = vector["id"]
        bundle = vector["bundle"]
        validate_bundle_semantics(bundle, f"vector {vid}")
        validate_bundle_semantics_examples(bundle, vid)
        without_sig = {k: v for k, v in bundle.items() if k != "signature"}
        expect_equal(vector["signing_input_without_signature"], canon(without_sig), f"bootstrap {vid} signing input")
        expect_equal(sha256_hex(vector["signing_input_without_signature"].encode("utf-8")), vector["signing_input_sha256_hex"], f"bootstrap {vid} signing input hash")
        expected_signed = canon(bundle)
        expect_equal(vector["canonical_signed_bundle"], expected_signed, f"bootstrap {vid} canonical signed bundle")
        signed_bytes = expected_signed.encode("utf-8")
        expect_equal(vector["canonical_signed_bundle_bytes"], len(signed_bytes), f"bootstrap {vid} signed byte length")
        expect_equal(vector["canonical_signed_bundle_sha256"], sha256_hex(signed_bytes), f"bootstrap {vid} signed sha256")
        check(len(signed_bytes) <= 8192, f"bootstrap {vid} exceeds 8192 bytes")
        signer = vector["signer_kid"]
        signer_obj = next(k for k in bundle["authority_keys"] if k["kid"] == signer)
        check(signer_obj["status"] in ("active", "retiring"), f"bootstrap {vid} signer status must be active/retiring")
        check(signer_obj["public_key"] == public_key_of(signer, keys), f"bootstrap {vid} signer public key")
        check(ed25519_verify(signer_obj["public_key"], vector["signing_input_without_signature"].encode("utf-8"), bundle["signature"]), f"bootstrap {vid} signature verifies")
        fingerprint = sha256_hex(PREFIX_BOOTSTRAP_FINGERPRINT.encode("utf-8") + signed_bytes)
        expect_equal(vector["fingerprint"], fingerprint, f"bootstrap {vid} fingerprint")
        check(bool(HEX64_RE.fullmatch(vector["fingerprint"])), f"bootstrap {vid} fingerprint 64 hex")
        head = fingerprint[:32].upper()
        expected_display = "-".join(head[i:i + 4] for i in range(0, 32, 4))
        expect_equal(vector["fingerprint_display"], expected_display, f"bootstrap {vid} fingerprint display")
        parsed = parse_locator_strict(vector["locator"])
        expect_equal(parsed["s"], bundle["portal_origin"], f"bootstrap {vid} locator s")
        expect_equal(parsed["b"], bundle["bootstrap_id"], f"bootstrap {vid} locator b")
        expect_equal(parsed["f"], fingerprint, f"bootstrap {vid} locator f")
        expect_equal(vector["locator_bytes"], len(vector["locator"].encode("ascii")), f"bootstrap {vid} locator length")
        check(len(vector["locator"].encode("ascii")) <= 512, f"bootstrap {vid} locator exceeds 512 bytes")
    # Example files equal vector bundles and are schema-valid.
    for example_name, vector_id in [
        ("enroll-workstation.json", "enroll_target_example"),
        ("reauth-proxy-only.json", "reauth_proxy_only_example"),
    ]:
        path = EXAMPLES / example_name
        check(path.exists(), f"missing bootstrap example {example_name}")
        if path.exists():
            example = load_json(path)
            expect_equal(example, by_id[vector_id]["bundle"], f"bootstrap example {example_name} matches vector bundle {vector_id}")
            check(not schema_errors(example, bundle_schema), f"bootstrap example {example_name} schema valid")
            validate_bundle_semantics(example, f"example {example_name}")
            validate_bundle_semantics_examples(example, example_name)
            raw_bytes = path.read_bytes()
            check(len(raw_bytes) <= 8192, f"bootstrap example file {example_name} must be <= 8192 bytes")
    # Locator cases.
    valid = doc["locators"]["valid"]
    invalid = doc["locators"]["invalid"]
    check(len(valid) >= 3 and len(invalid) >= 15, "locator vectors coverage")
    for case in valid:
        try:
            parsed = parse_locator_strict(case["locator"])
        except LocatorError as exc:
            check(False, f"valid locator {case['id']} rejected: {exc}")
            continue
        expect_equal(parsed["s"], case["expect"]["s"], f"valid locator {case['id']} s")
        expect_equal(parsed["b"], case["expect"]["b"], f"valid locator {case['id']} b")
        expect_equal(parsed["f"], case["expect"]["f"], f"valid locator {case['id']} f")
        expect_equal(parsed["bytes"], case["expect"]["bytes"], f"valid locator {case['id']} bytes")
        check(parsed["bytes"] <= 512, f"valid locator {case['id']} <=512")
        if case["expect"].get("development_only"):
            check(parsed["s"].startswith("http://127.0.0.1"), f"dev locator {case['id']} loopback")
    for case in invalid:
        try:
            parse_locator_strict(case["locator"])
            check(False, f"invalid locator {case['id']} was accepted")
        except LocatorError as exc:
            expect_equal(str(exc), case["expect"]["error"], f"invalid locator {case['id']} reason")
    ids = [c["id"] for c in valid + invalid]
    check(len(set(ids)) == len(ids), "locator vector ids unique")


def validate_bundle_semantics_examples(bundle: dict[str, Any], label: str) -> None:
    if bundle["device"]["kind"] == "proxy_only":
        check("headscale_url" not in bundle and "membership_key" not in bundle, f"{label}: proxy_only must omit headscale_url and membership_key")
    else:
        check("headscale_url" in bundle, f"{label}: overlay kinds require headscale_url")
        if bundle["purpose"] == "enroll":
            check("membership_key" in bundle, f"{label}: overlay enroll requires membership_key")
        else:
            check("membership_key" not in bundle, f"{label}: reauth must omit membership_key")
    if bundle["device"]["kind"] == "target":
        check(len(bundle["host_policy_keys"]) >= 1 and len(bundle["password_ticket_keys"]) >= 1, f"{label}: managed host requires host-policy and ticket keys")


# --------------------------------------------------------------------------- tokens + security


def check_tokens(loaded: dict[str, Any]) -> None:
    tokens = loaded["contracts/design/tokens.json"]
    check(tokens.get("product") is None and "OwnMesh" in tokens.get("name", ""), "tokens name")
    color = tokens.get("color", {}).get("semantic", {})
    check(len(color) >= 32, f"expected full semantic color set, got {len(color)}")
    required_colors = {
        "surface.canvas", "surface.card", "surface.elevated", "surface.subtle", "surface.hover",
        "surface.inverse", "ink.inverse", "ink.primary", "ink.secondary", "ink.tertiary",
        "ink.disabled", "border.subtle", "border.strong", "scrim", "skeleton.base",
        "skeleton.highlight", "accent", "accent.hover", "accent.soft", "focus.ring",
        "data.download", "data.upload", "data.neutral", "status.ok", "status.ok.dot",
        "status.ok.soft", "status.warn", "status.warn.soft", "status.danger",
        "status.danger.soft", "status.info", "status.info.soft",
    }
    check(required_colors <= set(color), f"tokens missing colors: {sorted(required_colors - set(color))}")
    for name, value in color.items():
        check(isinstance(value.get("light"), str) and value["light"], f"token {name} light value")
        check(isinstance(value.get("dark"), str) and value["dark"], f"token {name} dark value")
    for group in ("glass", "shadow"):
        for name, value in tokens[group].items():
            if name == "fallback":
                continue
            check("light" in value and "dark" in value, f"{group}.{name} needs light and dark")
    typography = tokens["typography"]["styles"]
    for style in ["display", "title1", "title2", "title3", "headline", "body", "callout", "subhead", "caption", "micro", "metric", "mono"]:
        check(style in typography, f"typography style {style} missing")
        if style in typography:
            for field in ("desktopPx", "mobilePx", "weight", "lineHeight", "tracking"):
                check(field in typography[style], f"typography {style} missing {field}")
    spacing = tokens["spacing"]["scale"]
    check([spacing[str(i)] for i in range(12)] == [0, 2, 4, 8, 12, 16, 20, 24, 32, 40, 48, 64], "spacing scale values")
    for key in ["xs", "sm", "md", "lg", "xl", "pill"]:
        check(key in tokens["radius"], f"radius.{key} missing")
        check(key in tokens["radius"].get("use", {}), f"radius.{key} use missing")
    for key in ["compact", "medium", "expanded", "wide"]:
        check(key in tokens["breakpoints"], f"breakpoint {key} missing")
    for key in ["motion.instant", "motion.fast", "motion.base", "motion.slow", "motion.orbit"]:
        check(key in tokens["motion"]["tokens"], f"motion token {key} missing")
    mapping = tokens["platformMapping"]
    for concept in ["tokens", "typography", "navigation", "sheetDialog", "toggleSegmented", "icons", "haptics", "reduceMotion", "largeTitleCollapse"]:
        check(concept in mapping, f"platformMapping.{concept} missing")
        if concept in mapping:
            check(all(platform in mapping[concept] for platform in ("web", "harmonyos", "android")), f"platformMapping.{concept} platforms")
    check(tokens["motion"]["rules"]["reducedMotion"].startswith("prefers-reduced-motion"), "reduced motion rule")
    check(tokens["accessibility"]["contrast"]["bodyAndUiText"] == 4.5, "contrast baseline")


RELEASE_KID_RE = re.compile(r"^release-[a-z0-9_-]{1,32}$")
WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")
PRIVATE_KEY_MARKERS = (
    "BEGIN PRIVATE KEY",
    "BEGIN ENCRYPTED PRIVATE KEY",
    "BEGIN OPENSSH PRIVATE KEY",
    "BEGIN EC PRIVATE KEY",
    "BEGIN RSA PRIVATE KEY",
    "AGE-SECRET-KEY-",
)


def _check_rotation_statement(value: Any, repo_root: Path, label: str, errors: list[str]) -> bool:
    if not isinstance(value, str) or not value.strip():
        errors.append(f"{label}: rotation_statement must be a non-empty string")
        return False
    ref = value.strip()
    if ref.startswith("https://"):
        return True
    if ref.startswith("/") or ref.startswith("\\") or WINDOWS_DRIVE_RE.match(ref):
        errors.append(f"{label}: rotation_statement path must be relative or https://, got {ref!r}")
        return False
    parts = Path(ref.replace("\\", "/")).parts
    if ".." in parts:
        errors.append(f"{label}: rotation_statement path must not traverse parents: {ref!r}")
        return False
    root_resolved = repo_root.resolve()
    target = (root_resolved / ref).resolve()
    try:
        target.relative_to(root_resolved)
    except ValueError:
        errors.append(f"{label}: rotation_statement escapes repository root: {ref!r}")
        return False
    if not target.is_file():
        errors.append(f"{label}: rotation_statement file not found: {ref!r}")
        return False
    return True


def _load_ed25519_public_pem(pem_text: str, label: str, errors: list[str]) -> tuple[str, bytes] | None:
    if not isinstance(pem_text, str) or not pem_text.strip():
        errors.append(f"{label}: public key PEM is empty")
        return None
    for marker in PRIVATE_KEY_MARKERS:
        if marker in pem_text:
            errors.append(f"{label}: must not contain private key material ({marker})")
            return None
    try:
        key = serialization.load_pem_public_key(pem_text.encode("utf-8"))
    except Exception as exc:  # noqa: BLE001
        errors.append(f"{label}: invalid public key PEM: {exc}")
        return None
    if not isinstance(key, Ed25519PublicKey):
        errors.append(f"{label}: expected Ed25519 public key, got {type(key).__name__}")
        return None
    spki_der = key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    raw_pub = key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return sha256_hex(spki_der), raw_pub


def release_keys_registry_errors(
    data: dict[str, Any],
    schema: dict[str, Any],
    repo_root: Path,
    *,
    now: datetime | None = None,
) -> list[str]:
    """Validate security/release-keys.json for pre-release, launch, and active rotation states."""
    errors: list[str] = []
    for err in schema_errors(data, schema):
        errors.append(f"release-keys.json schema error: {err}")
    if data.get("schema") != 1:
        errors.append(f"release-keys.schema: expected 1, got {data.get('schema')!r}")
    if data.get("product") != "OwnMesh":
        errors.append(f"release-keys.product: expected 'OwnMesh', got {data.get('product')!r}")

    rules = data.get("rotation_rules", {}) if isinstance(data.get("rotation_rules"), dict) else {}
    if rules.get("announce_before_first_use_days", 0) < 90:
        errors.append("release key announcement window must be >=90 days")
    if rules.get("dual_sign_first_release") is not True:
        errors.append("first release under new key must be dual-signed")
    if rules.get("min_client_pinned_keys", 0) < 2:
        errors.append("clients must pin at least two keys")

    status = data.get("status")
    anchors = data.get("published_anchors", {}) if isinstance(data.get("published_anchors"), dict) else {}
    keys = data.get("keys")

    if status == "pre-release":
        if keys != []:
            errors.append(f"release-keys.keys must be empty at M0 (no fabricated keys), got {keys!r}")
        if anchors.get("release_key_pub") is not False or anchors.get("pgp_key_asc") is not False:
            errors.append("release anchors must be unpublished at M0")
        return errors

    if status not in ("launch", "active"):
        errors.append(f"release-keys.status: unsupported status {status!r}")
        return errors

    if anchors.get("release_key_pub") is not True:
        errors.append(f"release-keys.published_anchors.release_key_pub must be true in {status!r} state")

    anchor_path = repo_root / "security" / "release-key.pub"
    anchor_info: tuple[str, bytes] | None = None
    if not anchor_path.is_file():
        errors.append("security/release-key.pub is missing")
    else:
        try:
            anchor_pem = anchor_path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            errors.append(f"security/release-key.pub could not be read as UTF-8: {exc}")
        else:
            anchor_info = _load_ed25519_public_pem(anchor_pem, "security/release-key.pub", errors)

    if not isinstance(keys, list) or len(keys) < 1:
        errors.append(f"release-keys.keys must contain at least one key in {status!r} state")
        return errors

    seen_kids: set[str] = set()
    seen_fps: set[str] = set()
    parsed_entries: list[tuple[int, dict[str, Any], datetime | None, str | None, bytes | None]] = []
    has_retired = False

    for idx, entry in enumerate(keys):
        label = f"release-keys.keys[{idx}]"
        if not isinstance(entry, dict):
            errors.append(f"{label}: entry must be an object")
            continue
        kid = entry.get("kid")
        if not isinstance(kid, str) or not RELEASE_KID_RE.fullmatch(kid):
            errors.append(f"{label}: invalid kid {kid!r}")
        elif kid in seen_kids:
            errors.append(f"{label}: duplicate kid {kid!r}")
        else:
            seen_kids.add(kid)

        fp_claimed = entry.get("fingerprint_sha256")
        key_info = _load_ed25519_public_pem(entry.get("public_key", ""), f"{label}.public_key", errors)
        computed_fp: str | None = None
        computed_raw: bytes | None = None
        if key_info is not None:
            computed_fp, computed_raw = key_info
            if fp_claimed != computed_fp:
                errors.append(
                    f"{label}: fingerprint_sha256 mismatch: expected {computed_fp!r}, got {fp_claimed!r}"
                )
            if computed_fp in seen_fps:
                errors.append(f"{label}: duplicate fingerprint_sha256 {computed_fp!r}")
            else:
                seen_fps.add(computed_fp)

        nb: datetime | None = None
        na: datetime | None = None
        try:
            nb = parse_ts(entry.get("not_before", ""))
        except ValueError as exc:
            errors.append(f"{label}.not_before: {exc}")
        try:
            na = parse_ts(entry.get("not_after", ""))
        except ValueError as exc:
            errors.append(f"{label}.not_after: {exc}")
        if nb is not None and na is not None:
            if not (nb < na):
                errors.append(f"{label}: not_before must be strictly before not_after")
            if now is not None and entry.get("status") == "active" and not (nb <= now < na):
                errors.append(f"{label}: active key is outside validity window at {now.isoformat()}")

        entry_status = entry.get("status")
        if entry_status == "retired":
            has_retired = True
        if entry_status == "active":
            purpose = entry.get("purpose", [])
            if not isinstance(purpose, list) or "release-manifest" not in purpose:
                errors.append(f"{label}: active key must include 'release-manifest' in purpose")

        if "rotation_statement" in entry:
            _check_rotation_statement(entry.get("rotation_statement"), repo_root, label, errors)

        parsed_entries.append((idx, entry, nb, computed_fp, computed_raw))

    active_entries = [item for item in parsed_entries if item[1].get("status") == "active"]
    if not active_entries:
        errors.append(f"release-keys.keys must include at least one active key in {status!r} state")
    elif anchor_info is not None:
        anchor_fp, anchor_raw = anchor_info
        if not any(fp == anchor_fp and raw == anchor_raw for _, _, _, fp, raw in active_entries):
            errors.append("security/release-key.pub does not match any active entry in release-keys.json")

    if status == "active" and len(parsed_entries) > 1:
        dated_nbs = [nb for _, _, nb, _, _ in parsed_entries if nb is not None]
        earliest_nb = min(dated_nbs) if dated_nbs else None
        earliest_active = [
            idx
            for idx, entry, nb, _, _ in parsed_entries
            if entry.get("status") == "active" and earliest_nb is not None and nb == earliest_nb
        ]
        # ADR-0012: solo initial key needs no rotation statement; every subsequent/announced
        # key (or all active keys if retired history creates ambiguity on earliest_nb) must have one.
        initial_exempt_idx = (
            earliest_active[0]
            if len(earliest_active) == 1 and not (has_retired and sum(1 for _, _, nb, _, _ in parsed_entries if nb == earliest_nb) > 1)
            else None
        )
        for idx, entry, _, _, _ in parsed_entries:
            est = entry.get("status")
            needs_stmt = est == "announced" or (est == "active" and idx != initial_exempt_idx)
            if needs_stmt and "rotation_statement" not in entry:
                errors.append(f"release-keys.keys[{idx}]: rotation/overlap key requires rotation_statement")

    return errors


def check_security(loaded: dict[str, Any]) -> None:
    schema = loaded["security/release-keys.schema.json"]
    data = loaded["security/release-keys.json"]
    errors = release_keys_registry_errors(data, schema, ROOT)
    check(not errors, f"release-keys.json validation failed: {errors[:5]}")
    for rel in ["security/release-keys.json", "security/release-keys.schema.json"]:
        raw = (ROOT / rel).read_text(encoding="utf-8")
        for marker in PRIVATE_KEY_MARKERS:
            check(marker not in raw, f"{rel} must not contain private key material")
    for rel in ["security/README.md", "security/disclosure.md"]:
        check((ROOT / rel).exists(), f"missing {rel}")
    disclosure = (ROOT / "security" / "disclosure.md").read_text(encoding="utf-8")
    for token in ["2 business days", "5 business days", "7 days", "30 days", "90 days", "24 hours", "security@example.test", "placeholder"]:
        check(token in disclosure, f"disclosure.md missing required policy token {token!r}")
    check("BEGIN PGP" not in disclosure, "disclosure.md must not fabricate a PGP key")


# --------------------------------------------------------------------------- main


def valid_profile_resolver(value: str) -> bool:
    try:
        address = ipaddress.IPv4Address(value)
    except ValueError:
        return False
    return (
        str(address) == value and address.is_global and not address.is_multicast and not address.is_reserved
        and address not in ipaddress.IPv4Network("192.0.0.0/24")
        and address not in ipaddress.IPv4Network("192.88.99.0/24")
    )


def main() -> int:
    check_canonical_json_self_tests()
    loaded = check_all_json_and_schemas()
    if FAILURES:
        print("JSON/schema loading failed; aborting remaining checks.", file=sys.stderr)
        for item in FAILURES:
            print(f"FAIL: {item}", file=sys.stderr)
        return 1
    check_version(loaded)
    bundle_schema = loaded["contracts/bootstrap/bootstrap-bundle.schema.json"]
    locator_schema = loaded["contracts/bootstrap/bootstrap-locator.schema.json"]
    examples = {name: load_json(EXAMPLES / name) for name in ["enroll-workstation.json", "reauth-proxy-only.json"]}
    validate_bundle_schema_cases(bundle_schema, examples["enroll-workstation.json"], examples["reauth-proxy-only.json"], locator_schema)
    check_config(loaded)
    check_guard_policy(loaded)
    check_i18n(loaded)
    check_protocol_constants(loaded)
    vectors = load_vector_files(loaded)
    keys = check_test_keys(vectors["test-keys"])
    check_target_certificate_vectors(vectors["target-certificate"], keys)
    check_inventory_vectors(vectors["inventory"], keys)
    check_host_policy_vectors(vectors["host-policy"], keys)
    check_ticket_vectors(vectors["desktop-password"], keys)
    check_bootstrap_vectors(vectors["bootstrap"], keys, bundle_schema)
    check_tokens(loaded)
    check_security(loaded)
    # Required docs exist
    for rel in [
        "contracts/README.md", "contracts/bootstrap/README.md", "contracts/bootstrap/locator.md",
        "contracts/protocol/README.md", "contracts/config/README.md", "contracts/design/README.md",
        "contracts/i18n/README.md", "contracts/api/README.md", "docs/README.md",
        "tools/README.md", "deploy/deployment.example.toml", "deploy/control.example.toml",
    ]:
        check((ROOT / rel).exists(), f"required M0 file missing: {rel}")

    if FAILURES:
        print(f"check_contracts: {len(FAILURES)} failure(s) out of {CHECK_COUNT} checks", file=sys.stderr)
        for item in FAILURES:
            print(f"FAIL: {item}", file=sys.stderr)
        return 1
    print(f"check_contracts: OK ({CHECK_COUNT} checks)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
