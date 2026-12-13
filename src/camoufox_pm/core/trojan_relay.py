"""Session-owned TCP relay from local unauthenticated SOCKS5 to upstream Trojan.

A Trojan endpoint is a TLS server: after the TLS handshake the client sends
``password\\r\\n`` followed by a SOCKS-style address header, then tunnels the raw
connection. Only the loopback listener is unauthenticated; the password stays
in memory and TLS verification is never skipped.
"""

from __future__ import annotations

import asyncio
import hashlib
import ssl
from urllib.parse import urlsplit

import certifi

from .socks_relay import SocksRelay

DEFAULT_ALPN = ("h2", "http/1.1")


def validate_trojan_settings(server: str, password: str | None) -> tuple[str, int, bytes]:
    """Validate a Trojan endpoint and password without echoing either.

    Accepts both the stored canonical ``host:port`` and a ``trojan://`` URL.
    """
    if not isinstance(server, str) or not server:
        raise ValueError("Trojan requires trojan://host:port")
    url = server if server.lower().startswith("trojan://") else "trojan://" + server
    try:
        parsed = urlsplit(url)
    except ValueError:
        raise ValueError("Trojan requires trojan://host:port") from None
    if (
        parsed.scheme != "trojan"
        or not parsed.hostname
        or parsed.port is None
        or not 1 <= parsed.port <= 65535
        or parsed.path
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError("Trojan requires trojan://host:port")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("Provide the Trojan password separately")
    if not password or any(ord(char) < 32 or ord(char) == 127 for char in password):
        raise ValueError("Trojan requires a password without control characters")
    return parsed.hostname, parsed.port, password.encode("utf-8")


def default_trojan_context() -> ssl.SSLContext:
    """A verifying TLS context with the ALPN every Clash Trojan node expects."""
    context = ssl.create_default_context(cafile=certifi.where())
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    context.set_alpn_protocols(list(DEFAULT_ALPN))
    return context


class TrojanRelay(SocksRelay):
    """Local SOCKS5 listener forwarding to a Trojan-over-TLS server."""

    def __init__(
        self,
        server: str,
        password: str | None,
        *,
        negotiation_timeout: float = 10.0,
        max_connections: int = 128,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        host, port, secret = validate_trojan_settings(server, password)
        self._host = host
        self._port = port
        self._password = secret
        self._timeout = negotiation_timeout
        self._max_connections = max_connections
        self._server: asyncio.Server | None = None
        self._tasks: set[asyncio.Task[None]] = set()
        self._writers: set[asyncio.StreamWriter] = set()
        self._closed = False
        self.port: int | None = None
        # Tests may inject a context that trusts an ephemeral CA; verification
        # stays enabled either way.
        self._ssl_context = ssl_context or default_trojan_context()
        self._ssl_context.set_alpn_protocols(list(DEFAULT_ALPN))

    async def _serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        upstream_writer: asyncio.StreamWriter | None = None
        negotiated = False
        connected = False
        try:

            async def negotiate() -> asyncio.StreamReader:
                nonlocal upstream_writer, negotiated, connected
                version, count = await reader.readexactly(2)
                if version != 5 or count == 0:
                    raise ConnectionError("Invalid SOCKS5 greeting")
                methods = await reader.readexactly(count)
                if 0 not in methods:
                    writer.write(b"\x05\xff")
                    await writer.drain()
                    raise ConnectionError("No acceptable SOCKS5 auth method")
                writer.write(b"\x05\x00")
                await writer.drain()
                negotiated = True

                header = await reader.readexactly(4)
                if header[:3] != b"\x05\x01\x00":
                    writer.write(b"\x05\x07\x00\x01" + bytes(6))
                    await writer.drain()
                    raise ConnectionError("Unsupported SOCKS5 command")
                address = await self._read_socks_address(reader, header[3])
                destination_port = await reader.readexactly(2)
                # Trojan request = CMD(0x01 CONNECT) + SOCKS-style address.
                request = b"\x01" + bytes([header[3]]) + address + destination_port

                upstream_reader, upstream_writer = await asyncio.open_connection(
                    self._host, self._port, ssl=self._ssl_context, server_hostname=self._host
                )
                # Wire format: hex(SHA224(password)) CRLF request CRLF payload...
                # The hash, not the plaintext password, authenticates the client.
                password_hash = hashlib.sha224(self._password).hexdigest().encode("ascii")
                upstream_writer.write(password_hash + b"\r\n" + request + b"\r\n")
                await upstream_writer.drain()
                writer.write(b"\x05\x00\x00\x01" + bytes(6))
                await writer.drain()
                connected = True
                return upstream_reader

            upstream_reader = await asyncio.wait_for(negotiate(), self._timeout)
            assert upstream_writer is not None
            pumps = [
                asyncio.create_task(self._pump(reader, upstream_writer)),
                asyncio.create_task(self._pump(upstream_reader, writer)),
            ]
            try:
                await asyncio.gather(*pumps)
            finally:
                for pump in pumps:
                    pump.cancel()
                await asyncio.gather(*pumps, return_exceptions=True)
        except asyncio.CancelledError:
            pass
        except Exception:
            if negotiated and not connected:
                try:
                    writer.write(b"\x05\x01\x00\x01" + bytes(6))
                    await asyncio.wait_for(writer.drain(), 1.0)
                except (ConnectionError, OSError, asyncio.TimeoutError):
                    pass
            # Never log Trojan exceptions: they may embed the password.
        finally:
            await self._cleanup_streams(writer, upstream_writer)

    async def close(self) -> None:
        self._password = b""
        await super().close()
