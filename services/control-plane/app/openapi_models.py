"""Wire contracts for handlers returning pre-encoded responses.

These declarations describe the success bodies and are checked against ASGI responses.
Keep them out of the HTTP serialization path, including the SSE hot loop.
"""

from typing import Annotated, Literal, NotRequired, TypedDict

from pydantic import BaseModel, ConfigDict, Field, WithJsonSchema, with_config

from app.domain.crypto import B64URL43_RE, DEVICE_NAME_RE, SSH_FINGERPRINT_RE

Timestamp = Annotated[str, Field(pattern=r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")]
Count = Annotated[int, Field(ge=0)]
Base64Url32 = Annotated[str, Field(pattern=B64URL43_RE.pattern)]
Source = Literal["all", "hy2", "socks"]
Phase = Literal["pending", "active", "degraded"]

# Resolved after Pydantic creates its local definitions. Share the canonical
# signed bootstrap schema without copying key or signer constraints by hand.
Bundle = Annotated[dict, WithJsonSchema({"x-bootstrap-ref": "bundle"})]
AuthorityKey = Annotated[dict, WithJsonSchema({"x-bootstrap-ref": "authorityKey"})]
HostKey = Annotated[dict, WithJsonSchema({"x-bootstrap-ref": "hostPolicyKey"})]
TicketKey = Annotated[dict, WithJsonSchema({"x-bootstrap-ref": "passwordTicketKey"})]


class Wire(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Problem(BaseModel):
    type: str = Field(pattern=r"^urn:ownmesh:problem:[a-z0-9_]+$")
    title: str
    status: int
    detail: str
    instance: str
    code: str
    request_id: str
    retryable: bool
    error: str
    errors: list[dict] | None = None
    retry_after_s: Count | None = None
    recovery: str | None = None


class Proof(Wire):
    nonce: str
    public: str
    signature: str


class Credentials(Wire):
    password: str = Field(json_schema_extra={"writeOnly": True})
    code: str | None = Field(default=None, json_schema_extra={"writeOnly": True})


class ProofLogin(Wire):
    proof: Proof


class LoginChallenge(Wire):
    purpose: Literal["login"]


class RegisterChallenge(Wire):
    purpose: Literal["register"]
    sshPublic: str | None = None


class PasswordChallenge(Wire):
    target: str = Field(min_length=1)
    challenge: str = Field(pattern="^[0-9a-f]{32,64}$")


class DesktopChallenge(PasswordChallenge):
    purpose: Literal["desktop-password"]


class Challenge(Wire):
    nonce: str
    message: str
    expires_at: Timestamp


class PairLogin(Proof, LoginChallenge):
    pass


class PairRegister(Proof, RegisterChallenge):
    label: str | None = Field(default=None, max_length=64)


class Paired(Wire):
    id: str
    kind: Literal["admin_login"]
    ssh_key_id: str | None


class DeviceRef(Wire):
    id: str
    name: str
    kind: str


class SessionDevice(DeviceRef):
    status: str


class SessionRef(Wire):
    id: str
    expires_at: Timestamp


class Anonymous(Wire):
    authenticated: Literal[False]
    totp_required: bool
    https: bool
    fresh: Literal[False]
    fresh_until: None


class LoggedIn(Wire):
    authenticated: Literal[True]
    csrf: str
    device: DeviceRef
    expires_at: Timestamp
    fresh: bool
    fresh_until: Timestamp | None


class Authenticated(Wire):
    authenticated: Literal[True]
    csrf: str
    device: SessionDevice
    totp_required: bool
    https: bool
    fresh: bool
    fresh_until: Timestamp | None
    session: SessionRef


class StepUp(Wire):
    fresh: Literal[True]
    fresh_until: Timestamp


class SessionRow(Wire):
    id: str
    address: str | None
    device: str
    device_id: str
    kind: str
    created_at: Timestamp
    last_used_at: Timestamp
    fresh: bool
    fresh_until: Timestamp | None
    current: bool


class Sessions(Wire):
    sessions: list[SessionRow]
    totp_enabled: bool
    https: bool


class TrustedKey(Wire):
    id: str
    public_point_sha256: Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")] | None = None
    device: str
    device_id: str
    kind: str
    label: str | None
    created_at: Timestamp
    last_used_at: Timestamp | None


class TrustedKeys(Wire):
    keys: list[TrustedKey]
    limit: Count


Remote = Literal["deny", "view", "control"]
Files = Literal["deny", "read", "write"]
Kind = Literal["client", "target", "infrastructure", "proxy_only"]
Preference = Literal["hy2", "mesh-socks"]
Order = Annotated[int, Field(ge=0, le=100000)]
Label = Annotated[str, Field(min_length=1, max_length=48)]


class Grant(Wire):
    remote: Remote
    files: Files
    clipboard: bool


@with_config(ConfigDict(extra="forbid"))
class GrantInput(TypedDict):
    """Clipboard defaults to control mode and cannot be enabled for other modes."""

    remote: Remote
    files: Files
    clipboard: NotRequired[bool]


class NamedGrant(GrantInput):
    source: str
    target: str


class Rule(Grant):
    source: str
    target: str
    source_id: str
    target_id: str


class SavedRule(Wire):
    rule: Rule
    policy_revision: Count
    inventory_revision: Count


class Rules(Wire):
    sources: list[DeviceRef]
    targets: list[DeviceRef]
    rules: list[Rule]


class Access(Rules):
    policy_revision: Count


class Caller(Wire):
    device_id: str
    name: str
    kind: str
    platform: str
    features: list[str]


class Limits(Wire):
    max_targets: Count
    max_sessions: Count


class Versions(Wire):
    ownmesh_transfer: str
    ownmesh_rfb: str


class Capabilities(Rules):
    caller: Caller
    effective: dict[str, Grant]
    limits: Limits
    protocol_versions: Versions


@with_config(ConfigDict(extra="forbid"))
class Display(TypedDict, total=False):
    title: Label
    model: Label
    order: Order


@with_config(ConfigDict(extra="forbid"))
class NewDevice(TypedDict):
    name: Annotated[str, Field(pattern=DEVICE_NAME_RE.pattern)]
    platform: NotRequired[Annotated[str, Field(max_length=32)]]
    display: NotRequired[Display]


class CreateDevice(NewDevice):
    kind: Kind


class CreatePinnedDevice(NewDevice):
    kind: Literal["client", "target"]
    transport: Literal["exchange", "linux-ssh"]
    ssh_host_fingerprint: Annotated[str, Field(pattern=SSH_FINGERPRINT_RE.pattern)]


@with_config(ConfigDict(extra="forbid", json_schema_extra={"minProperties": 1}))
class PatchDevice(TypedDict, total=False):
    display_title: Label
    display_model: Label
    display_order: Order
    egress_pref: Preference


class Presentation(Wire):
    title: str
    model: str
    order: Order


class TargetIdentity(Wire):
    device_id: str
    revision: Count


class Device(DeviceRef):
    kind: Kind
    platform: str
    status: Literal["pending", "active", "disabled", "revoked"]
    enabled: bool
    presentation: Presentation
    addresses: list[str]
    ipv4: str | None
    ipv6: str | None
    address_conflict: str | None
    egress_pref: Preference
    online: bool
    last_seen: None
    egress: None
    egress_usage: None
    manageable: bool
    source_eligible: bool
    target_eligible: bool
    can_change_egress: bool
    access: Grant | None
    created_at: Timestamp
    updated_at: Timestamp
    disabled_at: Timestamp | None
    revoked_at: Timestamp | None
    purge_after: Timestamp | None
    transport: str | None = None
    ssh_fingerprint: str | None = None
    target_identity: TargetIdentity | None = None


class RevokedDevice(Device):
    cleanup_pending: Literal[True]


class DeviceRevision(Wire):
    revision: Count
    stale: bool


class Devices(Wire):
    devices: list[Device]
    inventory: DeviceRevision
    activity: list = Field(max_length=0)


class Totals(Wire):
    upload_bytes: Count | None
    download_bytes: Count | None


class Rates(Wire):
    """Observed bytes per second. Missing or insufficient coverage gives null."""

    upload_bps: Count | None
    download_bps: Count | None


class Point(Rates):
    at: Timestamp


class DeviceUsage(Totals):
    device: str


class History(Wire):
    range: Literal["5m", "24h", "7d", "30d"]
    source: Source
    device: str | None
    generated_at: Timestamp
    stale: bool
    interval: Literal[2, 60, 3600]
    total: Totals
    devices: list[DeviceUsage]
    points: list[Point]


class Cycle(Wire):
    start: Count
    end: Count
    quota_bytes: Count


class DeviceRates(Totals, Rates):
    source: Source


class Current(DeviceRates):
    at: Timestamp
    stale: bool
    device: str | None
    devices: dict[str, DeviceRates] | None = None
    cycle: Cycle | None = None
    unattributed_bytes: Count | None = None


class Live(Wire):
    range: Literal["live"]
    generated_at: Timestamp
    stale: bool
    current: Current


class Invalidate(Wire):
    resources: list[str]
    rev: dict[str, int]


class StreamError(Wire):
    code: Literal["session_invalid", "stream_overflow", "unavailable"]


class Service(Wire):
    id: str
    status: str


class Egress(Wire):
    phase: Phase
    registered_at: Timestamp | None
    metrics_url: str | None
    selected_pin: str | None


class TrafficSummary(Totals):
    available: bool
    source: Literal["all"]
    range: Literal["5m"]
    stale: bool
    at: Timestamp | None


class Counts(Wire):
    pending: Count
    active: Count
    disabled: Count
    revoked: Count


class Inventory(DeviceRevision):
    counts: Counts


class Activity(Wire):
    seq: int
    at: Timestamp
    actor_type: str
    actor_id: str | None
    action: str
    target: str | None
    result: str


class Overview(Wire):
    collected_at: Timestamp
    services: list[Service]
    egress: Egress
    traffic: TrafficSummary
    inventory: Inventory
    activity: list[Activity]


class Usage(Totals):
    device: str
    range: str
    source: str
    at: Timestamp
    stale: bool
    cycle: Cycle | None = None


class Health(Wire):
    status: Literal["ok"]
    service: Literal["ownmesh-control"]
    version: str


class Readiness(Wire):
    status: Literal["ok", "not_ready"]
    mode: Literal["normal", "quarantined"]
    version: str
    dependencies: dict[str, str | dict]
    schema_version: str | None = None
    restore: dict[str, str | None] | None = None


class FreezeRef(Wire):
    freeze_id: str = Field(pattern="^[0-9a-f]{32}$")


class Freeze(FreezeRef):
    ttl_s: int = Field(default=600, ge=60, le=600)


class HighWater(Wire):
    subjects: dict[str, Count]
    targets: dict[str, Count]


class Frozen(FreezeRef):
    expires_at: Timestamp
    inventory_rev: Count
    high_water: HighWater
    schema_version: str


class Thawed(FreezeRef):
    thawed: Literal[True]
    was_frozen: bool


class JoinToken(Wire):
    token: Base64Url32
    expires_at: Timestamp


class VerifyCredential(Wire):
    protocol: Literal["hy2", "socks5"]
    username: str = Field(min_length=1)
    password: str = Field(min_length=1, json_schema_extra={"writeOnly": True})


class Denied(Wire):
    ok: Literal[False]


class Granted(Wire):
    ok: Literal[True]
    device_id: str
    epoch: Count


class Addresses(Wire):
    ipv4: str = Field(json_schema_extra={"format": "ipv4"})
    ipv6: Annotated[str, Field(json_schema_extra={"format": "ipv6"})] | None = None


class Register(Wire):
    join_token: Base64Url32 = Field(json_schema_extra={"writeOnly": True})
    node_id: str = Field(min_length=1, max_length=128)
    addresses: Addresses
    metrics_port: int = Field(ge=1, le=65535)
    spki_sha256: Base64Url32
    certificate_pem: str = Field(max_length=16384)
    transport: Literal["hy2", "socks5", "both"] = "both"


class Registration(Wire):
    phase: Literal["active"]
    subscription_rev: Count
    metrics_url: str


class ChangePin(Wire):
    """The proxy pin must differ from the metrics certificate pin."""

    action: Literal["stage", "retire"]
    spki_sha256: Base64Url32


class Pins(Wire):
    pin_set: list[Base64Url32]
    subscription_rev: Count


class Discovery(Wire):
    instance_id: str
    api_base: str
    origin: str
    portal_origin: str
    internal_origin: str
    headscale_url: str
    authority_keys: list[AuthorityKey]
    host_policy_keys: list[HostKey]
    password_ticket_keys: list[TicketKey]
    endpoints: dict[str, str]
    contract_version: str
    min_client_version: str
    updated_at: Timestamp


class HostAgentPins(Wire):
    host_policy_keys: list[HostKey] = Field(min_length=1)
    password_ticket_keys: list[TicketKey]


@with_config(ConfigDict(extra="forbid", strict=True))
class HostAgentConfig(TypedDict):
    """Strict `services/host-agent` config. Public pins only, no secrets."""

    listen: str
    host_key_path: str
    state_dir: str
    policy_keys_file: str
    internal_origin: str
    internal_address: NotRequired[Annotated[str, Field(json_schema_extra={"format": "ipv4"})]]
    max_policy_ttl: NotRequired[Annotated[str, Field(pattern=r"^([6-9][0-9]|[12][0-9]{2}|300)s$")]]
    target_id: Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")]
    target_name: Annotated[str, Field(pattern=DEVICE_NAME_RE.pattern)]
    vnc_backend: Literal["tcp://127.0.0.1:5900"]
    files_root: Annotated[str, Field(min_length=1, max_length=512)]
    initial_pins: HostAgentPins


class RestoreStatus(Wire):
    quarantined: bool
    schema_version: str
    inventory_rev: Count | None
    restore_id: str | None = None
    backup_id: str | None = None
    restored_at: Timestamp | None = None
    reconciled_at: Timestamp | None = None
