"""Unit and loopback wire tests for Shadowsocks relay and session lifecycle."""

from __future__ import annotations

import asyncio
import base64
import ipaddress
import os
import socket
import struct
import time
from types import SimpleNamespace

import pytest
from cryptography.exceptions import InvalidTag

from camoufox_pm.core import browser_session as bs
from camoufox_pm.core import proxy_check
from camoufox_pm.core.browser_session import BrowserSessionManager
from camoufox_pm.core.models import ProxyConfig, ProxyType
from camoufox_pm.core.shadowsocks_relay import (
    _BLAKE3_IV,
    _TAG_LEN,
    SS_CIPHERS,
    ShadowsocksRelay,
    _blake3_hash,
    _derive_aead_subkey,
    _encrypt_aead_chunk,
    _make_aead,
    _make_stream_cipher,
    _NonceCounter,
    _read_aead_chunk,
    blake3_derive_key,
    normalize_ss_method,
    validate_shadowsocks_settings,
)


def _parse_ss_addr(data: bytes) -> tuple[str, int, int]:
    """Parse SOCKS-style ATYP+ADDR+PORT prefix and return (host, port, consumed)."""
    atyp = data[0]
    if atyp == 1:
        host = str(ipaddress.IPv4Address(data[1:5]))
        port = struct.unpack(">H", data[5:7])[0]
        return host, port, 7
    if atyp == 3:
        length = data[1]
        host = data[2 : 2 + length].decode("ascii")
        port = struct.unpack(">H", data[2 + length : 4 + length])[0]
        return host, port, 4 + length
    if atyp == 4:
        host = str(ipaddress.IPv6Address(data[1:17]))
        port = struct.unpack(">H", data[17:19])[0]
        return host, port, 19
    raise ValueError(f"Unsupported ATYP: {atyp}")


class _MockShadowsocksServer:
    """Minimal in-process Shadowsocks server supporting AEAD, Stream, and SS-2022."""

    def __init__(self, method: str, password: str) -> None:
        self.method, self.master_key = validate_shadowsocks_settings(method, password)
        self.spec = SS_CIPHERS[self.method]
        self._server: asyncio.Server | None = None
        self._tasks: set[asyncio.Task[None]] = set()
        self.port: int = 0

    async def start(self) -> int:
        self._server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        sock = self._server.sockets[0]
        self.port = sock.getsockname()[1]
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
            if self.spec.kind == "stream":
                iv = await reader.readexactly(self.spec.iv_or_salt_len)
                dec = _make_stream_cipher(self.method, self.master_key, iv, encrypt=False)
                first = dec.update(await reader.read(4096))
                host, port, consumed = _parse_ss_addr(first)
                target_reader, target_writer = await asyncio.open_connection(host, port)
                if len(first) > consumed:
                    target_writer.write(first[consumed:])
                    await target_writer.drain()

                s_iv = os.urandom(self.spec.iv_or_salt_len)
                enc = _make_stream_cipher(self.method, self.master_key, s_iv, encrypt=True)
                writer.write(s_iv)
                await writer.drain()

                async def c2t() -> None:
                    while chunk := await reader.read(65536):
                        target_writer.write(dec.update(chunk))
                        await target_writer.drain()
                    if target_writer.can_write_eof():
                        target_writer.write_eof()

                async def t2c() -> None:
                    while chunk := await target_reader.read(65536):
                        writer.write(enc.update(chunk))
                        await writer.drain()
                    if writer.can_write_eof():
                        writer.write_eof()

                await asyncio.gather(c2t(), t2c())
                return

            if self.spec.kind == "aead":
                salt_len = self.spec.iv_or_salt_len
                c_salt = await reader.readexactly(salt_len)
                c_aead = _make_aead(
                    self.method,
                    _derive_aead_subkey(self.method, self.master_key, c_salt, "aead"),
                )
                c_nonce = _NonceCounter()
                first = await _read_aead_chunk(reader, c_aead, c_nonce)
                assert first is not None
                host, port, consumed = _parse_ss_addr(first)
                target_reader, target_writer = await asyncio.open_connection(host, port)
                if len(first) > consumed:
                    target_writer.write(first[consumed:])
                    await target_writer.drain()

                s_salt = os.urandom(salt_len)
                s_aead = _make_aead(
                    self.method,
                    _derive_aead_subkey(self.method, self.master_key, s_salt, "aead"),
                )
                s_nonce = _NonceCounter()
                writer.write(s_salt)
                await writer.drain()

                async def c2t_aead() -> None:
                    while (chunk := await _read_aead_chunk(reader, c_aead, c_nonce)) is not None:
                        target_writer.write(chunk)
                        await target_writer.drain()
                    if target_writer.can_write_eof():
                        target_writer.write_eof()

                async def t2c_aead() -> None:
                    while chunk := await target_reader.read(65536):
                        writer.write(_encrypt_aead_chunk(s_aead, s_nonce, chunk))
                        await writer.drain()
                    if writer.can_write_eof():
                        writer.write_eof()

                await asyncio.gather(c2t_aead(), t2c_aead())
                return

            # Shadowsocks 2022
            salt_len = self.spec.iv_or_salt_len
            c_salt = await reader.readexactly(salt_len)
            c_aead = _make_aead(
                self.method,
                _derive_aead_subkey(self.method, self.master_key, c_salt, "ss2022"),
            )
            c_nonce = _NonceCounter()
            fixed = c_aead.decrypt(
                c_nonce.next_bytes(), await reader.readexactly(1 + 8 + 2 + _TAG_LEN), None
            )
            req_type, _ts, var_len = struct.unpack(">BQH", fixed)
            assert req_type == 0
            var = c_aead.decrypt(
                c_nonce.next_bytes(), await reader.readexactly(var_len + _TAG_LEN), None
            )
            host, port, consumed = _parse_ss_addr(var)
            pad_len = struct.unpack(">H", var[consumed : consumed + 2])[0]
            init_payload = var[consumed + 2 + pad_len :]

            target_reader, target_writer = await asyncio.open_connection(host, port)
            if init_payload:
                target_writer.write(init_payload)
                await target_writer.drain()

            async def c2t_2022() -> None:
                while (chunk := await _read_aead_chunk(reader, c_aead, c_nonce)) is not None:
                    target_writer.write(chunk)
                    await target_writer.drain()
                if target_writer.can_write_eof():
                    target_writer.write_eof()

            c2t_task = asyncio.create_task(c2t_2022())
            try:
                s_salt = os.urandom(salt_len)
                s_aead = _make_aead(
                    self.method,
                    _derive_aead_subkey(self.method, self.master_key, s_salt, "ss2022"),
                )
                s_nonce = _NonceCounter()
                first_reply = await asyncio.wait_for(target_reader.read(4096), 3.0)
                resp_hdr = (
                    struct.pack(">BQ", 1, int(time.time()))
                    + c_salt
                    + struct.pack(">H", len(first_reply))
                )
                packet = s_salt + s_aead.encrypt(s_nonce.next_bytes(), resp_hdr, None)
                if first_reply:
                    packet += s_aead.encrypt(s_nonce.next_bytes(), first_reply, None)
                writer.write(packet)
                await writer.drain()

                async def t2c_2022() -> None:
                    if not first_reply:
                        return
                    while chunk := await target_reader.read(65536):
                        writer.write(_encrypt_aead_chunk(s_aead, s_nonce, chunk))
                        await writer.drain()
                    if writer.can_write_eof():
                        writer.write_eof()

                await asyncio.gather(c2t_task, t2c_2022())
            finally:
                if not c2t_task.done():
                    c2t_task.cancel()
                    await asyncio.gather(c2t_task, return_exceptions=True)
        except (asyncio.CancelledError, ConnectionError, InvalidTag, asyncio.IncompleteReadError):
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


def test_blake3_known_vectors():
    assert _blake3_hash(b"", list(_BLAKE3_IV), 0, 32).hex() == (
        "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
    )
    assert _blake3_hash(bytes(range(251)), list(_BLAKE3_IV), 0, 32).hex() == (
        "2a43e6bf5d7dfe202bf9653c94aacb221a20cd5e449602684d9ffbd38d9a8920"
    )
    derived = blake3_derive_key("shadowsocks 2022 session subkey", b"k" * 32, 32)
    assert len(derived) == 32


def test_shadowsocks_validation_and_aliases():
    assert normalize_ss_method("CHACHA20-POLY1305") == "chacha20-ietf-poly1305"
    assert normalize_ss_method("aead_aes_256_gcm") == "aes-256-gcm"

    with pytest.raises(ValueError, match="Unsupported Shadowsocks"):
        normalize_ss_method("rc4-md5")
    with pytest.raises(ValueError, match="password"):
        validate_shadowsocks_settings("aes-256-gcm", "")
    with pytest.raises(ValueError, match="Multi-user"):
        validate_shadowsocks_settings("2022-blake3-aes-256-gcm", "user1:key1")
    with pytest.raises(ValueError, match="32 bytes"):
        validate_shadowsocks_settings(
            "2022-blake3-aes-256-gcm", base64.b64encode(b"too-short").decode()
        )
    with pytest.raises(ValueError, match="separately"):
        ShadowsocksRelay("ss://aes-256-gcm:pw@127.0.0.1:8388", "aes-256-gcm", "pw")


async def _socks5_http_get(relay_port: int, target_port: int) -> bytes:
    reader, writer = await asyncio.open_connection("127.0.0.1", relay_port)
    try:
        writer.write(b"\x05\x01\x00")
        await writer.drain()
        assert await reader.readexactly(2) == b"\x05\x00"
        req = b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack(">H", target_port)
        writer.write(req)
        await writer.drain()
        reply = await reader.readexactly(10)
        assert reply[:2] == b"\x05\x00"
        writer.write(b"GET /ip HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        await writer.drain()
        return await reader.read()
    finally:
        writer.close()
        await writer.wait_closed()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("method", "password"),
    [
        ("aes-128-gcm", "secret-128"),
        ("aes-256-gcm", "secret-256"),
        ("chacha20-ietf-poly1305", "secret-chacha"),
        ("aes-256-cfb", "stream-cfb"),
        ("aes-128-ctr", "stream-ctr"),
        ("chacha20-ietf", "stream-chacha"),
        ("2022-blake3-aes-128-gcm", base64.b64encode(b"1" * 16).decode()),
        ("2022-blake3-aes-256-gcm", base64.b64encode(b"2" * 32).decode()),
        ("2022-blake3-chacha20-poly1305", base64.b64encode(b"3" * 32).decode()),
    ],
)
async def test_shadowsocks_relay_end_to_end_ciphers(method, password):
    async def handle_http(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await reader.read(1024)
        body = b"203.0.113.88\n"
        writer.write(
            f"HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode()
            + body
        )
        await writer.drain()
        writer.close()
        await writer.wait_closed()

    target_srv = await asyncio.start_server(handle_http, "127.0.0.1", 0)
    target_port = target_srv.sockets[0].getsockname()[1]
    ss_server = _MockShadowsocksServer(method, password)
    ss_port = await ss_server.start()
    relay = ShadowsocksRelay(f"ss://127.0.0.1:{ss_port}", method, password)
    await relay.start()
    try:
        response = await _socks5_http_get(relay.port, target_port)
        assert response.endswith(b"203.0.113.88\n")
    finally:
        await relay.close()
        await ss_server.close()
        target_srv.close()
        await target_srv.wait_closed()


@pytest.mark.asyncio
async def test_shadowsocks_wrong_password_closes_without_leaking_tasks():
    target_srv = await asyncio.start_server(lambda r, w: w.wait_closed(), "127.0.0.1", 0)
    target_port = target_srv.sockets[0].getsockname()[1]
    ss_server = _MockShadowsocksServer("aes-256-gcm", "correct-password")
    ss_port = await ss_server.start()
    relay = ShadowsocksRelay(
        f"ss://127.0.0.1:{ss_port}", "aes-256-gcm", "wrong-password", negotiation_timeout=1.0
    )
    await relay.start()
    try:
        response = await _socks5_http_get(relay.port, target_port)
        assert b"200 OK" not in response
    finally:
        await relay.close()
        await ss_server.close()
        target_srv.close()
        await target_srv.wait_closed()
        assert relay._closed and not relay._tasks


@pytest.mark.asyncio
async def test_proxy_check_resolve_exit_ip_over_shadowsocks(monkeypatch):
    async def handle_ip(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await reader.read(1024)
        body = b"198.51.100.77"
        writer.write(
            f"HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode()
            + body
        )
        await writer.drain()
        writer.close()
        await writer.wait_closed()

    target_srv = await asyncio.start_server(handle_ip, "127.0.0.1", 0)
    target_port = target_srv.sockets[0].getsockname()[1]
    ss_server = _MockShadowsocksServer("aes-256-gcm", "relay-pass")
    ss_port = await ss_server.start()
    monkeypatch.setattr(proxy_check, "IP_ENDPOINTS", (f"http://127.0.0.1:{target_port}",))
    try:
        proxy = ProxyConfig(
            type=ProxyType.SHADOWSOCKS,
            server=f"127.0.0.1:{ss_port}",
            method="aes-256-gcm",
            password="relay-pass",
        )
        ip, latency_ms = await proxy_check.resolve_exit_ip(proxy, timeout=3.0)
        assert ip == "198.51.100.77"
        assert latency_ms >= 0
    finally:
        await ss_server.close()
        target_srv.close()
        await target_srv.wait_closed()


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
async def test_browser_session_uses_shadowsocks_relay(monkeypatch):
    options_seen = []
    fake = _FakeCamoufox()
    relays: list[ShadowsocksRelay] = []

    class RecordingRelay(ShadowsocksRelay):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            relays.append(self)

    def launch(**options):
        options_seen.append(options)
        return fake

    monkeypatch.setattr(bs, "CAMOUFOX_AVAILABLE", True)
    monkeypatch.setattr(bs, "AsyncCamoufox", launch)
    monkeypatch.setattr(bs, "ShadowsocksRelay", RecordingRelay)

    manager = BrowserSessionManager()
    original = {
        "proxy": {
            "server": "ss://127.0.0.1:8388",
            "method": "aes-256-gcm",
            "password": "my-ss-password",
        }
    }
    session = await manager.launch("p-ss", original)
    try:
        assert session.socks_relay is relays[0]
        assert options_seen[0]["proxy"]["server"].startswith("socks5://127.0.0.1:")
        assert set(options_seen[0]["proxy"]) == {"server"}
        assert options_seen[0]["firefox_user_prefs"]["network.proxy.socks_remote_dns"] is True
        assert original["proxy"]["password"] == "my-ss-password"
    finally:
        await manager.close("p-ss")
    assert relays[0]._closed
