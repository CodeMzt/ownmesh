"""Subscription JSON variants. Clients still enforce trust and address bindings."""

from typing import Annotated, Literal, NotRequired, TypedDict

from pydantic import ConfigDict, Field, with_config

from app.openapi_models import Base64Url32, Count, DeviceRef, Preference, Wire

Port = Annotated[int, Field(ge=1, le=65535)]
Empty = Annotated[list, Field(max_length=0)]


class Direct(Wire):
    type: Literal["direct"]
    tag: Literal["direct"]


class DesktopTun(Wire):
    type: Literal["tun"]
    tag: Literal["bootstrap-tun", "overlay-tun"]
    address: list[str]
    auto_route: bool
    strict_route: Literal[False]


class DesktopRoute(Wire):
    rules: Empty
    final: Literal["direct"]
    auto_detect_interface: bool


class DesktopEgress(Wire):
    phase: Literal["active", "degraded"]
    type: Preference
    server: str | None
    port: Port | None
    available: Literal[True]
    pins: list[Base64Url32]
    username: str
    credential_epoch: int | None = None
    password: str | None = None


class DesktopOutbound(Wire):
    type: Preference
    tag: Literal["egress"]
    server: str | None
    server_port: Port | None
    pin_set: list[Base64Url32]
    username: str
    credential_epoch: int | None = None
    password: str | None = None


class DNSRule(Wire):
    name: str
    address: str


@with_config(ConfigDict(extra="forbid"))
class DesktopProfile(TypedDict):
    profile_version: Literal[1]
    type: Literal["ownmesh-profile"]
    device: DeviceRef
    control_url: str
    state_directory: str
    inbounds: tuple[DesktopTun]
    route: DesktopRoute


class DesktopJoin(DesktopProfile):
    phase: Literal["join"]
    link_address: str
    auth_key: NotRequired[str]
    routes: Empty
    outbounds: tuple[Direct]
    egress_available: Literal[False]
    egress: None
    dns_rules: Empty
    pins: Empty


class DesktopFinal(DesktopProfile):
    phase: Literal["final"]
    addresses: list[str]
    routes: list[str]
    outbounds: tuple[Direct] | tuple[Direct, DesktopOutbound]
    egress_available: bool
    egress: DesktopEgress | None
    dns_rules: list[DNSRule]
    pins: list[Base64Url32]


class VPN(Wire):
    ipv4_cidr: tuple[str]
    ipv6_cidr: list[str] = Field(max_length=1)
    dns4: list[str] = Field(max_length=1)
    dns6: Empty
    mtu: Literal[1280]


class MobileMetadata(Wire):
    schema_version: Literal[1]
    kind: Literal["mobile"]
    device_id: str
    vpn: VPN
    refresh_interval_seconds: Count


class JoinMetadata(MobileMetadata):
    phase: Literal["join"]
    egress_available: Literal[False]


class OverlayMetadata(MobileMetadata):
    phase: Literal["final"]
    egress_available: Literal[False]


class EgressMetadata(MobileMetadata):
    phase: Literal["final"]
    egress_available: Literal[True]


@with_config(ConfigDict(extra="forbid"))
class OverlayEndpoint(TypedDict):
    type: Literal["tailscale"]
    tag: Literal["overlay"]
    control_url: str
    state_directory: Annotated[str, Field(pattern=r"^mesh/[a-zA-Z0-9_.-]+$")]
    domain_resolver: Literal["bootstrap-dns"]


class JoinEndpoint(OverlayEndpoint):
    """Only the first consumption carries a membership key. Later join polls omit it."""

    auth_key: NotRequired[Annotated[str, Field(pattern=r"^[!-~]{16,512}$")]]


class Tun(Wire):
    type: Literal["tun"]
    tag: Literal["tun"]
    stack: Literal["gvisor"]
    mtu: Literal[1280]
    address: list[str] = Field(min_length=1, max_length=2)


class JoinTun(Tun):
    auto_route: Literal[False]
    strict_route: Literal[False]


class FinalTun(Tun):
    auto_route: Literal[True]
    strict_route: Literal[True]
    route_address: tuple[Literal["0.0.0.0/0"]] | tuple[Literal["0.0.0.0/0"], Literal["::/0"]]
    dns_address: tuple[str]


class Resolver(Wire):
    type: Literal["udp"]
    server: str = Field(json_schema_extra={"format": "ipv4"})
    server_port: Literal[53]


class BootstrapDNS(Resolver):
    tag: Literal["bootstrap-dns"]


class TunnelDNS(Resolver):
    tag: Literal["tunnel-dns"]
    detour: Literal["egress"]


class Hosts(Wire):
    type: Literal["hosts"]
    tag: Literal["overlay-hosts"]
    predefined: dict[str, tuple[str]] = Field(min_length=2, max_length=2)


class HostsRule(Wire):
    action: Literal["route"]
    server: Literal["overlay-hosts"]
    domain: tuple[str, str]


class JoinDNS(Wire):
    servers: tuple[BootstrapDNS]
    rules: Empty
    final: Literal["bootstrap-dns"]


class OverlayDNS(Wire):
    servers: tuple[BootstrapDNS, Hosts]
    rules: tuple[HostsRule]
    final: Literal["bootstrap-dns"]


class EgressDNS(Wire):
    servers: tuple[BootstrapDNS, Hosts, TunnelDNS]
    rules: tuple[HostsRule]
    final: Literal["tunnel-dns"]


class Hijack(Wire):
    port: Literal[53]
    action: Literal["hijack-dns"]


class RouteMesh(Wire):
    ip_cidr: list[str]
    action: Literal["route"]
    outbound: Literal["overlay"]


class RouteLAN(Wire):
    ip_cidr: list[str]
    action: Literal["route"]
    outbound: Literal["direct"]


class Reject(Wire):
    ip_cidr: list[str]
    action: Literal["reject"]


class JoinRoute(Wire):
    rules: Empty
    final: Literal["direct"]


class OverlayRoute(Wire):
    rules: tuple[Hijack, RouteMesh, RouteLAN, Reject]
    final: Literal["direct"]
    default_domain_resolver: Literal["bootstrap-dns"]


class EgressRoute(Wire):
    rules: tuple[Hijack, RouteMesh, RouteLAN, Reject]
    final: Literal["egress"]
    default_domain_resolver: Literal["tunnel-dns"]


class PinnedTLS(Wire):
    enabled: Literal[True]
    server_name: str
    certificate_public_key_sha256: list[Annotated[str, Field(pattern=r"^[A-Za-z0-9+/]{43}=$")]] = Field(min_length=1)


class Hysteria(Wire):
    type: Literal["hysteria2"]
    tag: Literal["egress-hy2"]
    server: str
    server_port: Port
    password: str
    domain_resolver: Literal["bootstrap-dns"]
    tls: PinnedTLS


class Socks(Wire):
    type: Literal["socks"]
    tag: Literal["egress-socks"]
    version: Literal["5"]
    server: str
    server_port: Port
    username: str
    password: Base64Url32
    detour: Literal["overlay"]


ExitTag = Literal["egress-hy2", "egress-socks"]


class Selector(Wire):
    type: Literal["selector"]
    tag: Literal["egress"]
    outbounds: list[ExitTag] = Field(min_length=1, max_length=2)
    default: ExitTag


class MobileJoin(Wire):
    profile: JoinMetadata
    endpoints: tuple[JoinEndpoint]
    inbounds: tuple[JoinTun]
    outbounds: tuple[Direct]
    route: JoinRoute
    dns: JoinDNS


class MobileOverlay(Wire):
    profile: OverlayMetadata
    endpoints: tuple[OverlayEndpoint]
    inbounds: tuple[FinalTun]
    outbounds: tuple[Direct]
    route: OverlayRoute
    dns: OverlayDNS


class MobileEgress(Wire):
    profile: EgressMetadata
    endpoints: tuple[OverlayEndpoint]
    inbounds: tuple[FinalTun]
    outbounds: tuple[Direct, Hysteria | Socks, Selector] | tuple[Direct, Hysteria, Socks, Selector]
    route: EgressRoute
    dns: EgressDNS
