"""Unit and loopback wire tests for the Trojan relay and its integrations."""

from __future__ import annotations

import asyncio
import hashlib
import socket
import ssl
import struct
from types import SimpleNamespace

import pytest

from camoufox_pm.core import browser_session as bs
from camoufox_pm.core import proxy_check
from camoufox_pm.core.browser_session import BrowserSessionManager
from camoufox_pm.core.models import ProxyConfig, ProxyType
from camoufox_pm.core.trojan_relay import (
    DEFAULT_ALPN,
    TrojanRelay,
    validate_trojan_settings,
)
from tests.support.proxy_protocols import certificates


def _parse_target(data: bytes) -> tuple[str, int]:
    atyp = data[0]
    if atyp == 1:
        host = socket.inet_ntoa(data[1:5])
        offset = 5
    elif atyp == 3:
        length = data[1]
        host = data[2 : 2 + length].decode("ascii")
        offset = 2 + length
    elif atyp == 4:
        host = socket.inet_ntop(socket.AF_INET6, data[1:17])
        offset = 17
    else:
        raise ValueError("Unsupported address type")
    return host, struct.unpack(">H", data[offset : offset + 2])[0]


class _MockTrojanServer:
    """Minimal TLS Trojan upstream; captures ALPN/SNI and bridges to a target."""

    def __init__(self, certs, password: str) -> None:
        self.ca, self.cert, self.key = certs
        self.password = password
        self.port = 0
        self.seen: dict[str, object] = {}
        self._server: asyncio.Server | None = None
        self._tasks: set[asyncio.Task[None]] = set()

    async def start(self) -> int:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(self.cert, self.key)
        context.set_alpn_protocols(list(DEFAULT_ALPN))
        context.set_servername_callback(
            lambda _sock, name, _ctx: self.seen.__setitem__("sni", name)
        )
        self._server = await asyncio.start_server(
            self._handle, "127.0.0.1", 0, ssl=context
        )
        self.port = self._server.sockets[0].getsockname()[1]
        return self.port

    async def close(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
        for task in list(self._tasks):
            task.cancel()
        if self._tasks:
            await asyncio.gather(*self._tasks, return_exceptions=True)

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        task = asyncio.current_task()
        assert task is not None
        self._tasks.add(task)
        target_writer: asyncio.StreamWriter | None = None
        try:
            tls = writer.get_extra_info("ssl_object")
            self.seen["alpn"] = tls.selected_alpn_protocol() if tls is not None else None
            password_hash = await reader.readuntil(b"\r\n")
            expected = hashlib.sha224(self.password.encode("utf-8")).hexdigest().encode("ascii")
            if password_hash[:-2] != expected:
                return
            command = (await reader.readexactly(1))[0]
            if command != 0x01:
                return
            atyp = (await reader.readexactly(1))[0]
            if atyp == 1:
                address = await reader.readexactly(4)
            elif atyp == 3:
                length = (await reader.readexactly(1))[0]
                address = bytes([length]) + await reader.readexactly(length)
            elif atyp == 4:
                address = await reader.readexactly(16)
            else:
                return
            port_bytes = await reader.readexactly(2)
            if await reader.readexactly(2) != b"\r\n":
                return
            host, port = _parse_target(bytes([atyp]) + address + port_bytes)
            self.seen["target"] = (host, port)
            target_reader, target_writer = await asyncio.open_connection(host, port)

            async def c2t() -> None:
                while data := await reader.read(65536):
                    target_writer.write(data)
                    await target_writer.drain()
                target_writer.write_eof()

            async def t2c() -> None:
                while data := await target_reader.read(65536):
                    writer.write(data)
                    await writer.drain()
                # SSL transports do not support write_eof().
                if writer.can_write_eof():
                    writer.write_eof()

            await asyncio.gather(c2t(), t2c())
        except (asyncio.CancelledError, asyncio.IncompleteReadError, ConnectionError, OSError):
            pass
        finally:
            self._tasks.discard(task)
            for stream in (writer, target_writer):
                if stream is not None:
                    stream.close()
                    try:
                        await stream.wait_closed()
                    except OSError:
                        pass


def _trusting_context(ca_path) -> ssl.SSLContext:
    context = ssl.create_default_context(cafile=str(ca_path))
    context.set_alpn_protocols(list(DEFAULT_ALPN))
    return context


async def _socks5_http_get(relay_port: int, target_port: int) -> tuple[bytes, bytes]:
    reader, writer = await asyncio.open_connection("127.0.0.1", relay_port)
    try:
        writer.write(b"\x05\x01\x00")
        await writer.drain()
        assert await reader.readexactly(2) == b"\x05\x00"
        request = (
            b"\x05\x01\x00\x01"
            + socket.inet_aton("127.0.0.1")
            + struct.pack(">H", target_port)
        )
        writer.write(request)
        await writer.drain()
        reply = await reader.readexactly(10)
        if reply[1] != 0:
            return reply, b""
        writer.write(b"GET /ip HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        await writer.drain()
        # A TLS transport cannot send write_eof(), so read the response body
        # directly rather than waiting for the peer's close_notify.
        return reply, await asyncio.wait_for(reader.read(65536), 5.0)
    finally:
        writer.close()
        await writer.wait_closed()


async def _http_target() -> tuple[asyncio.Server, int]:
    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            await reader.read(1024)
            body = b"203.0.113.88\n"
            writer.write(
                b"HTTP/1.1 200 OK\r\nContent-Length: "
                + str(len(body)).encode()
                + b"\r\nConnection: close\r\n\r\n"
                + body
            )
            await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    return server, server.sockets[0].getsockname()[1]


def test_trojan_validation():
    assert validate_trojan_settings("trojan://host.example:443", "pw") == (
        "host.example",
        443,
        b"pw",
    )
    assert validate_trojan_settings("host.example:443", "pw")[0] == "host.example"
    with pytest.raises(ValueError, match="host:port"):
        validate_trojan_settings("http://host.example:443", "pw")
    with pytest.raises(ValueError, match="separately"):
        validate_trojan_settings("trojan://user:pw@host.example:443", "pw")
    with pytest.raises(ValueError, match="password"):
        validate_trojan_settings("trojan://host.example:443", None)
    config = ProxyConfig(type=ProxyType.TROJAN, server="host.example:443", password="pw")
    assert config.to_camoufox_format() == {
        "server": "trojan://host.example:443",
        "password": "pw",
    }


@pytest.mark.asyncio
async def test_trojan_relay_end_to_end_with_tls(tmp_path):
    target, target_port = await _http_target()
    upstream = _MockTrojanServer(certificates(tmp_path), "relay-secret")
    upstream_port = await upstream.start()
    relay = TrojanRelay(
        f"trojan://127.0.0.1:{upstream_port}",
        "relay-secret",
        ssl_context=_trusting_context(upstream.ca),
    )
    await relay.start()
    try:
        reply, response = await _socks5_http_get(relay.port, target_port)
        assert reply == b"\x05\x00\x00\x01" + bytes(6)
        assert response.endswith(b"203.0.113.88\n")
        assert upstream.seen["alpn"] == "h2"
        # TLS omits SNI for IP literals; the hostname is still used for verification.
        assert upstream.seen["sni"] is None
        assert upstream.seen["target"] == ("127.0.0.1", target_port)
    finally:
        await relay.close()
        await upstream.close()
        target.close()
        await target.wait_closed()


@pytest.mark.asyncio
async def test_trojan_wrong_password_closes_without_leaking_tasks(tmp_path):
    target, target_port = await _http_target()
    upstream = _MockTrojanServer(certificates(tmp_path), "correct-password")
    upstream_port = await upstream.start()
    relay = TrojanRelay(
        f"trojan://127.0.0.1:{upstream_port}",
        "wrong-password",
        negotiation_timeout=2.0,
        ssl_context=_trusting_context(upstream.ca),
    )
    await relay.start()
    try:
        # Trojan has no upstream auth reply, so the local SOCKS reply is sent
        # optimistically; a wrong password simply yields no tunneled response.
        _reply, response = await _socks5_http_get(relay.port, target_port)
        assert b"200 OK" not in response
    finally:
        await relay.close()
        await upstream.close()
        target.close()
        await target.wait_closed()
        assert relay._closed and not relay._tasks


@pytest.mark.asyncio
async def test_trojan_untrusted_certificate_is_not_bypassed(tmp_path):
    target, target_port = await _http_target()
    upstream = _MockTrojanServer(certificates(tmp_path), "relay-secret")
    upstream_port = await upstream.start()
    # Default context trusts certifi only, never the ephemeral test CA.
    relay = TrojanRelay(f"trojan://127.0.0.1:{upstream_port}", "relay-secret")
    await relay.start()
    try:
        reply, response = await _socks5_http_get(relay.port, target_port)
        assert reply[1] != 0
        assert b"200 OK" not in response
    finally:
        await relay.close()
        await upstream.close()
        target.close()
        await target.wait_closed()


@pytest.mark.asyncio
async def test_proxy_check_resolve_exit_ip_over_trojan(tmp_path, monkeypatch):
    async def handle_ip(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            await reader.read(1024)
            body = b"198.51.100.77"
            writer.write(
                b"HTTP/1.1 200 OK\r\nContent-Length: "
                + str(len(body)).encode()
                + b"\r\nConnection: close\r\n\r\n"
                + body
            )
            await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    target = await asyncio.start_server(handle_ip, "127.0.0.1", 0)
    target_port = target.sockets[0].getsockname()[1]
    upstream = _MockTrojanServer(certificates(tmp_path), "relay-pass")
    upstream_port = await upstream.start()
    trusted = _trusting_context(upstream.ca)

    class TrustingRelay(TrojanRelay):
        def __init__(self, *args, **kwargs) -> None:
            kwargs["ssl_context"] = trusted
            super().__init__(*args, **kwargs)

    monkeypatch.setattr(proxy_check, "TrojanRelay", TrustingRelay)
    monkeypatch.setattr(proxy_check, "IP_ENDPOINTS", (f"http://127.0.0.1:{target_port}",))
    try:
        proxy = ProxyConfig(
            type=ProxyType.TROJAN,
            server=f"127.0.0.1:{upstream_port}",
            password="relay-pass",
        )
        ip, latency = await proxy_check.resolve_exit_ip(proxy, timeout=5.0)
        assert ip == "198.51.100.77"
        assert latency >= 0
    finally:
        await upstream.close()
        target.close()
        await target.wait_closed()


class _FakeBrowser:
    def __init__(self) -> None:
        self._listeners: dict[str, list] = {}
        self.closed = False

    def on(self, event: str, cb) -> None:
        self._listeners.setdefault(event, []).append(cb)

    async def close(self) -> None:
        self.closed = True


class _FakeCamoufox:
    def __init__(self) -> None:
        self.browser = _FakeBrowser()
        self._impl_obj = SimpleNamespace(_connection=SimpleNamespace(_transport=None))

    async def start(self):
        return self.browser

    async def __aexit__(self, *args):
        await self.browser.close()


@pytest.mark.asyncio
async def test_browser_session_uses_trojan_relay(monkeypatch):
    options_seen = []
    fake = _FakeCamoufox()
    relays: list[TrojanRelay] = []

    class RecordingRelay(TrojanRelay):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            relays.append(self)

    def launch(**options):
        options_seen.append(options)
        return fake

    monkeypatch.setattr(bs, "CAMOUFOX_AVAILABLE", True)
    monkeypatch.setattr(bs, "AsyncCamoufox", launch)
    monkeypatch.setattr(bs, "TrojanRelay", RecordingRelay)

    manager = BrowserSessionManager()
    original = {
        "proxy": {
            "server": "trojan://127.0.0.1:443",
            "password": "my-trojan-password",
        }
    }
    session = await manager.launch("p-trojan", original)
    try:
        assert session.socks_relay is relays[0]
        assert options_seen[0]["proxy"]["server"].startswith("socks5://127.0.0.1:")
        assert set(options_seen[0]["proxy"]) == {"server"}
        assert options_seen[0]["firefox_user_prefs"]["network.proxy.socks_remote_dns"] is True
        assert original["proxy"]["password"] == "my-trojan-password"
    finally:
        await manager.close("p-trojan")
    assert relays[0]._closed
