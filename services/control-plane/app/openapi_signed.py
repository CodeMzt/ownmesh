"""Device actions and the signed inventory, policy and password ticket envelopes."""

from typing import Annotated, Literal, NotRequired, TypedDict

from pydantic import ConfigDict, Field, with_config

from app.domain.crypto import HEX32_RE, HEX64_RE, SSH_FINGERPRINT_RE
from app.openapi_models import (
    AuthorityKey,
    Bundle,
    Count,
    Device,
    Grant,
    HostKey,
    Label,
    PasswordChallenge,
    Preference,
    Proof,
    RevokedDevice,
    TicketKey,
    Timestamp,
    Wire,
)

Transport = Literal["exchange", "linux-ssh"]
Fingerprint = Annotated[str, Field(pattern=SSH_FINGERPRINT_RE.pattern)]
Hex32 = Annotated[str, Field(pattern=HEX32_RE.pattern)]


class Signature(Wire):
    kid: str = Field(pattern=r"^[a-z0-9_-]{1,32}$")
    signature: str = Field(pattern=r"^[A-Za-z0-9_-]{86}$")


class Signed(Wire):
    signatures: list[Signature] = Field(min_length=1)


class Pin(Wire):
    transport: Transport
    ssh_host_fingerprint: Fingerprint


class Identity(Pin):
    target_id: str
    addresses: list[str]


class CertificateFields(Identity):
    not_before: Timestamp
    not_after: Timestamp
    revision: Count
    certificate_id: str


class CertificateDocument(CertificateFields):
    v: Literal[1]


class SignedCertificate(Signature):
    document: CertificateDocument


class InventoryTarget(Identity):
    name: str
    grant: Grant
    certificate: SignedCertificate


class RevokedTarget(Wire):
    target_id: str
    revoked_at: Timestamp


class HostKeys(Wire):
    host_policy_keys: list[HostKey]
    password_ticket_keys: list[TicketKey]


class InventoryPayload(HostKeys):
    v: Literal[1]
    revision: Count
    sequence: Count
    issued_at: Timestamp
    expires: Timestamp
    subject_device_id: str
    targets: list[InventoryTarget]
    revoked_targets: list[RevokedTarget]
    authority_keys: list[AuthorityKey]


class SignedInventory(Signed):
    payload: InventoryPayload


class Peer(Wire):
    id: str
    name: str
    addresses: list[str]


class HostGrant(Grant):
    source_id: str
    name: str
    public_key: str = Field(pattern="^[A-Za-z0-9_-]{87}$")


class PolicyPayload(HostKeys):
    v: Literal[1]
    target_id: str
    target: str
    nonce: Hex32
    issued_at: Timestamp
    expires_at: Timestamp
    policy_revision: Count
    peers: list[Peer]
    grants: list[HostGrant]


class SignedPolicy(Signed):
    payload: PolicyPayload


class AuthorizePassword(PasswordChallenge):
    proof: Proof


class TicketPayload(Wire):
    v: Literal[1]
    source_id: str
    target_id: str
    challenge: str = Field(pattern="^[0-9a-f]{32,64}$")
    expires: Timestamp
    issued_at: Timestamp


class SignedTicket(Signed):
    payload: TicketPayload


class Authorized(Wire):
    ticket: SignedTicket
    expires_at: Timestamp


class IssueBundle(Wire):
    action: Literal["enroll", "rotate-token"]


class SetState(Wire):
    action: Literal["disable", "enable", "reset-enrollment"]


class Recheck(Wire):
    action: Literal["recheck"]


class Rename(Wire):
    action: Literal["rename"]
    display_title: Label


class SetEgress(Wire):
    action: Literal["set-egress"]
    egress_pref: Preference


class RotateCredential(Wire):
    action: Literal["rotate-credential"]


class Revoke(Wire):
    action: Literal["revoke"]
    confirmation: str = Field(description="The immutable device name.")


class EnrollTarget(Pin):
    action: Literal["enroll-target"]


@with_config(ConfigDict(extra="forbid"))
class RotateHostKey(TypedDict):
    action: Literal["rotate-host-key"]
    ssh_host_fingerprint: Fingerprint
    transport: NotRequired[Transport]


class IssueCertificate(Wire):
    action: Literal["issue-certificate"]


class ChangedDevice(Wire):
    ok: Literal[True]
    device: Device


class IssuedBundle(ChangedDevice):
    bundle: Bundle
    locator: str = Field(max_length=512, pattern=r"^ownmesh://join/v1\?")
    fingerprint: str = Field(pattern=HEX64_RE.pattern)
    fingerprint_display: str
    bootstrap_id: Hex32
    expires_at: Timestamp


class BundleReceipt(ChangedDevice):
    replay_secret_omitted: Literal[True]


class RotatedCredential(ChangedDevice):
    credential_epoch: Count
    subscription_rev: Count


class Observed(Wire):
    status: Literal["pending", "active", "disabled", "revoked"]
    ipv4: str | None
    ipv6: str | None
    address_conflict: str | None


class Rechecked(ChangedDevice):
    changed: bool
    observed: Observed


class Revoked(Wire):
    ok: Literal[True]
    device: RevokedDevice
    cleanup_pending: Literal[True]


class Certificate(SignedCertificate, CertificateFields):
    pass


class IssuedCertificate(Wire):
    ok: Literal[True]
    certificate: Certificate


class EnrolledPin(Pin):
    device_id: str


class EnrolledTarget(IssuedCertificate):
    target: EnrolledPin


# Keep each request coupled to its sole success schema. The exporter checks
# these against the runtime's Fresh/Write partition and emits the mapping.
ACTIONS = {
    IssueBundle: IssuedBundle,
    SetState: ChangedDevice,
    Rename: ChangedDevice,
    SetEgress: ChangedDevice,
    Recheck: Rechecked,
    RotateCredential: RotatedCredential,
    Revoke: Revoked,
    EnrollTarget: EnrolledTarget,
    RotateHostKey: IssuedCertificate,
    IssueCertificate: IssuedCertificate,
}
