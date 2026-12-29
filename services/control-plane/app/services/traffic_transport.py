"""Bounded HTTPS pull. Authenticate the connected socket before sending credentials."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import ipaddress
import ssl
import time
from dataclasses import dataclass, field

import h11
from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from app.domain.crypto import B64URL43_RE, b64url_encode

MAX_BYTES = 1024 * 1024


class MetricsError(Exception):
    """Only fixed, non-sensitive reason codes may cross the transport boundary."""


@dataclass(frozen=True)
class Endpoint:
    ip: str
    port: int
    pin: str = field(repr=False)
    node: str
    registered_at: int


def verify_peer(der: bytes, endpoint: Endpoint) -> None:
    try:
        cert = x509.load_der_x509_certificate(der)
        key = cert.public_key()
        sans = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
            raise MetricsError("tls_key")
        spki = key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        if not hmac.compare_digest(endpoint.pin, b64url_encode(hashlib.sha256(spki).digest())):
            raise MetricsError("tls_pin")
        if ipaddress.ip_address(endpoint.ip) not in sans.get_values_for_type(x509.IPAddress):
            raise MetricsError("tls_san")
        if not cert.not_valid_before_utc.timestamp() <= time.time() < cert.not_valid_after_utc.timestamp():
            raise MetricsError("tls_expired")
    except (ValueError, TypeError, x509.ExtensionNotFound, x509.DuplicateExtension, UnsupportedAlgorithm):
        raise MetricsError("tls_certificate") from None


async def _response(reader, http: h11.Connection, *, kicking: bool = False) -> bytes:
    body = bytearray()
    while True:
        event = http.next_event()
        if event is h11.NEED_DATA:
            http.receive_data(await reader.read(16384))
        elif isinstance(event, h11.Response):
            headers = dict(event.headers)
            if kicking and event.status_code == 202:
                raise MetricsError("kick_pending")
            if event.status_code != 200:
                raise MetricsError("metrics_http")
            if headers.get(b"content-type", b"").split(b";", 1)[0].strip().lower() != b"application/json":
                raise MetricsError("metrics_format")
            if headers.get(b"content-encoding", b"identity") != b"identity":
                raise MetricsError("metrics_format")
            if int(headers.get(b"content-length", b"0")) > MAX_BYTES:
                raise MetricsError("metrics_size")
        elif isinstance(event, h11.Data):
            if len(body) + len(event.data) > MAX_BYTES:
                raise MetricsError("metrics_size")
            body.extend(event.data)
        elif isinstance(event, h11.EndOfMessage):
            return bytes(body)
        else:
            raise MetricsError("metrics_protocol")


async def fetch(endpoint: Endpoint, token: str, timeout: float, *, kick: bytes | None = None) -> bytes:
    if not token or not B64URL43_RE.fullmatch(token):
        raise MetricsError("metrics_credentials")
    # Only literal, previously adopted IPs are accepted. No resolver, proxy,
    # redirect, connection reuse or second handshake after pin verification.
    ip = ipaddress.ip_address(endpoint.ip)
    host = f"[{ip}]" if ip.version == 6 else str(ip)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.set_alpn_protocols(["http/1.1"])
    # The trust anchor for the self-signed metrics certificate is its enrolled
    # P-256 SPKI. verify_peer also checks IP SAN and validity before *any* HTTP.
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    try:
        async with asyncio.timeout(timeout):
            reader, writer = await asyncio.open_connection(str(ip), endpoint.port, ssl=context)
            try:
                verify_peer(writer.get_extra_info("ssl_object").getpeercert(binary_form=True), endpoint)
                http = h11.Connection(h11.CLIENT, max_incomplete_event_size=16384)
                headers = [
                    ("Host", f"{host}:{endpoint.port}"),
                    ("Authorization", "Bearer " + token),
                    ("Accept", "application/json"),
                    ("Accept-Encoding", "identity"),
                    ("Connection", "close"),
                ]
                if kick is None:
                    writer.write(http.send(h11.Request(method="GET", target="/traffic", headers=headers)))
                else:
                    headers.extend([("Content-Type", "application/json"), ("Content-Length", str(len(kick)))])
                    writer.write(http.send(h11.Request(method="POST", target="/kick", headers=headers)))
                    writer.write(http.send(h11.Data(data=kick)))
                writer.write(http.send(h11.EndOfMessage()))
                await writer.drain()
                return await _response(reader, http, kicking=kick is not None)
            finally:
                writer.close()
    except TimeoutError:
        raise MetricsError("metrics_timeout") from None
    except (OSError, h11.ProtocolError, ValueError):
        raise MetricsError("metrics_transport") from None
