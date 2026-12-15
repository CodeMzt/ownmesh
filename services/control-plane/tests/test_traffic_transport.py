"""TLS pin and HTTP framing tests with real local TLS sockets."""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import ssl
from datetime import UTC, datetime, timedelta

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from app.adapters.egress_metrics import HttpEgressMetricsAdapter
from app.domain.crypto import b64url_encode, random_token
from app.services.traffic_transport import Endpoint, MetricsError, fetch


def _certificate(path, *, ip="127.0.0.1", expired=False):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "metrics.test")])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name)
        .serial_number(x509.random_serial_number()).public_key(key.public_key())
        .not_valid_before(now - timedelta(days=2))
        .not_valid_after(now + timedelta(days=-1 if expired else 1))
        .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address(ip))]), critical=False)
        .sign(key, hashes.SHA256())
    )
    path.write_bytes(
        cert.public_bytes(serialization.Encoding.PEM)
        + key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(path)
    path.unlink()
    public = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return ctx, b64url_encode(hashlib.sha256(public).digest())


@pytest.mark.parametrize("case", ["ok", "wrong-pin", "expired", "missing-ip", "oversized", "redirect", "timeout"])
def test_tls_peer_verified_before_request(tmp_path, case, monkeypatch, caplog):
    ctx, pin = _certificate(tmp_path / "tls.pem", expired=case == "expired",
                            ip="127.0.0.2" if case == "missing-ip" else "127.0.0.1")
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:1")
    token = random_token(32)
    sent = []
    done = asyncio.Event()

    async def server(reader, writer):
        try:
            try:
                data = await reader.readuntil(b"\r\n\r\n")
            except asyncio.IncompleteReadError as exc:
                data = exc.partial
            if data:
                sent.append(b"Authorization: Bearer " + token.encode() in data and data.startswith(b"GET /traffic "))
                if case == "timeout":
                    await reader.read()
                    return
                if case == "oversized":
                    reply = b"200 OK\r\nContent-Type: application/json\r\nContent-Length: 1048577\r\n\r\n"
                elif case == "redirect":
                    reply = b"302 Found\r\nLocation: https://127.0.0.1:1\r\nContent-Length: 0\r\n\r\n"
                else:
                    reply = b"200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n"
                writer.write(b"HTTP/1.1 " + reply)
                await writer.drain()
        finally:
            writer.close()
            done.set()

    async def run():
        async with await asyncio.start_server(server, "127.0.0.1", 0, ssl=ctx) as listener:
            port = listener.sockets[0].getsockname()[1]
            end = Endpoint("127.0.0.1", port, "x"*43 if case == "wrong-pin" else pin, "23", 1)
            if case == "ok":
                assert await fetch(end, token, 3) == b"{}"
            else:
                with pytest.raises(MetricsError) as error:
                    await fetch(end, token, 0.5 if case == "timeout" else 3)
                assert token not in str(error.value) + caplog.text
            await asyncio.wait_for(done.wait(), timeout=3)

    asyncio.run(run())
    assert sent == ([] if case in ("wrong-pin", "expired", "missing-ip") else [True])


@pytest.mark.parametrize("pin_kind", ["good", "wrong"])
def test_http_adapter_preserves_pinned_tls_before_credentials(tmp_path, pin_kind, monkeypatch, caplog):
    ctx, pin = _certificate(tmp_path / "adapter-tls.pem")
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:1")
    token = random_token(32)
    sent = []
    done = asyncio.Event()

    async def server(reader, writer):
        try:
            try:
                data = await reader.readuntil(b"\r\n\r\n")
            except asyncio.IncompleteReadError as exc:
                data = exc.partial
            if data:
                sent.append(
                    b"Authorization: Bearer " + token.encode() in data
                    and data.startswith(b"GET /traffic ")
                )
                writer.write(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                    b"Transfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n"
                )
                await writer.drain()
        finally:
            writer.close()
            done.set()

    async def run():
        async with await asyncio.start_server(server, "127.0.0.1", 0, ssl=ctx) as listener:
            port = listener.sockets[0].getsockname()[1]
            adapter = HttpEgressMetricsAdapter()
            end = Endpoint("127.0.0.1", port, pin if pin_kind == "good" else "x" * 43, "23", 1)
            if pin_kind == "good":
                assert await adapter.fetch(end, token, 3) == b"{}"
            else:
                with pytest.raises(MetricsError) as error:
                    await adapter.fetch(end, token, 3)
                assert token not in str(error.value) + caplog.text
            await asyncio.wait_for(done.wait(), timeout=3)

    asyncio.run(run())
    assert sent == ([True] if pin_kind == "good" else [])
