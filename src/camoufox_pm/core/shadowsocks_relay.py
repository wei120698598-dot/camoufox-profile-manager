"""Session-owned TCP relay from local unauthenticated SOCKS5 to upstream Shadowsocks.

Supports Shadowsocks AEAD (AES-GCM, ChaCha20-Poly1305), legacy stream ciphers
(AES-CFB, AES-CTR, ChaCha20-IETF), and Shadowsocks 2022 (2022-blake3-*).
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import os
import struct
import time
from dataclasses import dataclass
from typing import Any, Literal
from urllib.parse import urlsplit

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

try:
    from cryptography.hazmat.decrepit.ciphers.modes import CFB as _DECREPIT_CFB

    _CFB_MODE: Any = _DECREPIT_CFB
except ImportError:  # pragma: no cover - older cryptography releases
    _CFB_MODE = modes.CFB

from .socks_relay import SocksRelay

_MAX_AEAD_PAYLOAD = 0x3FFF
_TAG_LEN = 16
_SS2022_CONTEXT = "shadowsocks 2022 session subkey"
_SS2022_MAX_TIME_DIFF = 30


@dataclass(frozen=True)
class CipherSpec:
    kind: Literal["aead", "stream", "ss2022"]
    key_len: int
    iv_or_salt_len: int


SS_CIPHERS: dict[str, CipherSpec] = {
    "aes-128-gcm": CipherSpec("aead", 16, 16),
    "aes-192-gcm": CipherSpec("aead", 24, 24),
    "aes-256-gcm": CipherSpec("aead", 32, 32),
    "chacha20-ietf-poly1305": CipherSpec("aead", 32, 32),
    "aes-128-cfb": CipherSpec("stream", 16, 16),
    "aes-192-cfb": CipherSpec("stream", 24, 16),
    "aes-256-cfb": CipherSpec("stream", 32, 16),
    "aes-128-ctr": CipherSpec("stream", 16, 16),
    "aes-192-ctr": CipherSpec("stream", 24, 16),
    "aes-256-ctr": CipherSpec("stream", 32, 16),
    "chacha20-ietf": CipherSpec("stream", 32, 12),
    "2022-blake3-aes-128-gcm": CipherSpec("ss2022", 16, 16),
    "2022-blake3-aes-256-gcm": CipherSpec("ss2022", 32, 32),
    "2022-blake3-chacha20-poly1305": CipherSpec("ss2022", 32, 32),
}

SS_CIPHER_ALIASES: dict[str, str] = {
    "chacha20-poly1305": "chacha20-ietf-poly1305",
    "aead_aes_128_gcm": "aes-128-gcm",
    "aead_aes_192_gcm": "aes-192-gcm",
    "aead_aes_256_gcm": "aes-256-gcm",
    "aead_chacha20_poly1305": "chacha20-ietf-poly1305",
}


def normalize_ss_method(method: str | None) -> str:
    """Normalize a Shadowsocks cipher name and validate support."""
    normalized = (method or "").strip().lower()
    normalized = SS_CIPHER_ALIASES.get(normalized, normalized)
    if normalized not in SS_CIPHERS:
        supported = ", ".join(SS_CIPHERS)
        raise ValueError(f"Unsupported Shadowsocks encryption method. Choose one of: {supported}.")
    return normalized


def _evp_bytes_to_key(password: bytes, key_len: int) -> bytes:
    """Legacy OpenSSL EVP_BytesToKey (MD5, no salt) used by Shadowsocks."""
    blocks: list[bytes] = []
    total = 0
    while total < key_len:
        data = password if not blocks else blocks[-1] + password
        digest = hashlib.md5(data).digest()
        blocks.append(digest)
        total += len(digest)
    return b"".join(blocks)[:key_len]


def _decode_ss2022_psk(password: str, key_len: int) -> bytes:
    raw = password.strip()
    if ":" in raw:
        raise ValueError("Multi-user Shadowsocks 2022 identity keys are unsupported.")
    padded = raw + "=" * (-len(raw) % 4)
    try:
        key = base64.b64decode(padded, validate=True)
    except Exception:
        raise ValueError(
            f"Shadowsocks 2022 password must be a base64-encoded {key_len}-byte key."
        ) from None
    if len(key) != key_len:
        raise ValueError(f"Shadowsocks 2022 password must decode to exactly {key_len} bytes.")
    return key


def validate_shadowsocks_settings(method: str | None, password: str | None) -> tuple[str, bytes]:
    """Validate Shadowsocks cipher method and password/PSK without leaking secrets."""
    canonical = normalize_ss_method(method)
    if not password:
        raise ValueError("Shadowsocks requires a password.")
    spec = SS_CIPHERS[canonical]
    if spec.kind == "ss2022":
        return canonical, _decode_ss2022_psk(password, spec.key_len)
    return canonical, _evp_bytes_to_key(password.encode("utf-8"), spec.key_len)


# --- Compact pure-Python BLAKE3 (for Shadowsocks 2022 key derivation) ---------

_BLAKE3_IV = (
    0x6A09E667,
    0xBB67AE85,
    0x3C6EF372,
    0xA54FF53A,
    0x510E527F,
    0x9B05688C,
    0x1F83D9AB,
    0x5BE0CD19,
)
_MSG_PERMUTATION = (2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8)
_CHUNK_START = 1 << 0
_CHUNK_END = 1 << 1
_PARENT = 1 << 2
_ROOT = 1 << 3
_DERIVE_KEY_CONTEXT = 1 << 5
_DERIVE_KEY_MATERIAL = 1 << 6
_BLOCK_LEN = 64
_CHUNK_LEN = 1024


def _rotr32(val: int, n: int) -> int:
    return ((val >> n) | (val << (32 - n))) & 0xFFFFFFFF


def _g(state: list[int], a: int, b: int, c: int, d: int, mx: int, my: int) -> None:
    state[a] = (state[a] + state[b] + mx) & 0xFFFFFFFF
    state[d] = _rotr32(state[d] ^ state[a], 16)
    state[c] = (state[c] + state[d]) & 0xFFFFFFFF
    state[b] = _rotr32(state[b] ^ state[c], 12)
    state[a] = (state[a] + state[b] + my) & 0xFFFFFFFF
    state[d] = _rotr32(state[d] ^ state[a], 8)
    state[c] = (state[c] + state[d]) & 0xFFFFFFFF
    state[b] = _rotr32(state[b] ^ state[c], 7)


def _compress(
    chaining_value: list[int],
    block_words: list[int],
    counter: int,
    block_len: int,
    flags: int,
) -> list[int]:
    state = [
        chaining_value[0],
        chaining_value[1],
        chaining_value[2],
        chaining_value[3],
        chaining_value[4],
        chaining_value[5],
        chaining_value[6],
        chaining_value[7],
        _BLAKE3_IV[0],
        _BLAKE3_IV[1],
        _BLAKE3_IV[2],
        _BLAKE3_IV[3],
        counter & 0xFFFFFFFF,
        (counter >> 32) & 0xFFFFFFFF,
        block_len,
        flags,
    ]
    m = list(block_words)
    for round_idx in range(7):
        _g(state, 0, 4, 8, 12, m[0], m[1])
        _g(state, 1, 5, 9, 13, m[2], m[3])
        _g(state, 2, 6, 10, 14, m[4], m[5])
        _g(state, 3, 7, 11, 15, m[6], m[7])
        _g(state, 0, 5, 10, 15, m[8], m[9])
        _g(state, 1, 6, 11, 12, m[10], m[11])
        _g(state, 2, 7, 8, 13, m[12], m[13])
        _g(state, 3, 4, 9, 14, m[14], m[15])
        if round_idx < 6:
            m = [m[i] for i in _MSG_PERMUTATION]
    for i in range(8):
        state[i] ^= state[i + 8]
        state[i + 8] ^= chaining_value[i]
    return state


def _words_from_bytes(data: bytes) -> list[int]:
    padded = data + b"\x00" * (-len(data) % 4)
    return list(struct.unpack(f"<{len(padded) // 4}I", padded))


def _blake3_hash(data: bytes, key_words: list[int], flags: int, out_len: int = 32) -> bytes:
    """Compute BLAKE3 digest for arbitrary-length inputs."""
    cv_stack: list[list[int]] = []
    pos = 0
    chunk_counter = 0

    def process_chunk(chunk: bytes, counter: int) -> tuple[list[int], list[int], int, int, int]:
        cv = list(key_words)
        num_blocks = max(1, (len(chunk) + _BLOCK_LEN - 1) // _BLOCK_LEN)
        last_words = [0] * 16
        last_len = 0
        last_flags = flags
        for blk_idx in range(num_blocks):
            block = chunk[blk_idx * _BLOCK_LEN : (blk_idx + 1) * _BLOCK_LEN]
            b_flags = flags
            if blk_idx == 0:
                b_flags |= _CHUNK_START
            if blk_idx == num_blocks - 1:
                b_flags |= _CHUNK_END
            words = _words_from_bytes(block.ljust(_BLOCK_LEN, b"\x00"))
            if blk_idx == num_blocks - 1:
                last_words, last_len, last_flags = words, len(block), b_flags
            else:
                cv = _compress(cv, words, counter, len(block), b_flags)[:8]
        return cv, last_words, counter, last_len, last_flags

    if not data:
        node = process_chunk(b"", 0)
    else:
        node = None
        while pos < len(data):
            chunk = data[pos : pos + _CHUNK_LEN]
            pos += len(chunk)
            is_last = pos >= len(data)
            cur = process_chunk(chunk, chunk_counter)
            if is_last and not cv_stack:
                node = cur
                break
            cv = _compress(cur[0], cur[1], cur[2], cur[3], cur[4])[:8]
            total_chunks = chunk_counter + 1
            while total_chunks & 1 == 0 and cv_stack:
                left = cv_stack.pop()
                if is_last and not cv_stack:
                    node = (list(key_words), left + cv, 0, _BLOCK_LEN, flags | _PARENT)
                    break
                cv = _compress(list(key_words), left + cv, 0, _BLOCK_LEN, flags | _PARENT)[:8]
                total_chunks >>= 1
            if node is not None:
                break
            if is_last:
                while len(cv_stack) > 1:
                    left = cv_stack.pop()
                    cv = _compress(list(key_words), left + cv, 0, _BLOCK_LEN, flags | _PARENT)[:8]
                left = cv_stack.pop()
                node = (list(key_words), left + cv, 0, _BLOCK_LEN, flags | _PARENT)
                break
            cv_stack.append(cv)
            chunk_counter += 1

    assert node is not None
    cv_in, block_words, counter, block_len, root_flags = node
    out = bytearray()
    out_counter = 0
    while len(out) < out_len:
        words = _compress(cv_in, block_words, out_counter, block_len, root_flags | _ROOT)
        out.extend(struct.pack("<16I", *words))
        out_counter += 1
    return bytes(out[:out_len])


def blake3_derive_key(context: str, key_material: bytes, length: int = 32) -> bytes:
    """BLAKE3 KDF mode per specification (context hash -> keyed material hash)."""
    ctx_hash = _blake3_hash(context.encode("utf-8"), list(_BLAKE3_IV), _DERIVE_KEY_CONTEXT, 32)
    ctx_words = list(struct.unpack("<8I", ctx_hash))
    return _blake3_hash(key_material, ctx_words, _DERIVE_KEY_MATERIAL, length)


# --- Cipher stream wrappers --------------------------------------------------


def _make_aead(method: str, subkey: bytes) -> AESGCM | ChaCha20Poly1305:
    if "chacha20" in method:
        return ChaCha20Poly1305(subkey)
    return AESGCM(subkey)


def _derive_aead_subkey(method: str, master_key: bytes, salt: bytes, kind: str) -> bytes:
    key_len = SS_CIPHERS[method].key_len
    if kind == "ss2022":
        return blake3_derive_key(_SS2022_CONTEXT, master_key + salt, key_len)
    return HKDF(
        algorithm=hashes.SHA1(),
        length=key_len,
        salt=salt,
        info=b"ss-subkey",
    ).derive(master_key)


class _NonceCounter:
    __slots__ = ("_val",)

    def __init__(self) -> None:
        self._val = 0

    def next_bytes(self) -> bytes:
        nonce = self._val.to_bytes(12, "little")
        self._val += 1
        return nonce


def _make_stream_cipher(method: str, key: bytes, iv: bytes, *, encrypt: bool):
    cipher: Cipher[Any]
    if method.endswith("-cfb"):
        cipher = Cipher(algorithms.AES(key), _CFB_MODE(iv))
    elif method.endswith("-ctr"):
        cipher = Cipher(algorithms.AES(key), modes.CTR(iv))
    elif method == "chacha20-ietf":
        cipher = Cipher(algorithms.ChaCha20(key, b"\x00\x00\x00\x00" + iv), mode=None)
    else:  # pragma: no cover - guarded by SS_CIPHERS
        raise ValueError(f"Unsupported stream cipher: {method}")
    return cipher.encryptor() if encrypt else cipher.decryptor()


def _encrypt_aead_chunk(
    aead: AESGCM | ChaCha20Poly1305, nonce: _NonceCounter, payload: bytes
) -> bytes:
    out = bytearray()
    offset = 0
    while offset < len(payload):
        piece = payload[offset : offset + _MAX_AEAD_PAYLOAD]
        offset += len(piece)
        out.extend(aead.encrypt(nonce.next_bytes(), struct.pack(">H", len(piece)), None))
        out.extend(aead.encrypt(nonce.next_bytes(), piece, None))
    return bytes(out)


async def _read_aead_chunk(
    reader: asyncio.StreamReader,
    aead: AESGCM | ChaCha20Poly1305,
    nonce: _NonceCounter,
) -> bytes | None:
    try:
        enc_len = await reader.readexactly(2 + _TAG_LEN)
    except asyncio.IncompleteReadError as exc:
        if not exc.partial:
            return None
        raise ConnectionError("Truncated Shadowsocks AEAD length block") from None
    raw_len = aead.decrypt(nonce.next_bytes(), enc_len, None)
    length = struct.unpack(">H", raw_len)[0]
    if length == 0 or length > _MAX_AEAD_PAYLOAD:
        raise ConnectionError("Invalid Shadowsocks AEAD chunk length")
    enc_payload = await reader.readexactly(length + _TAG_LEN)
    return aead.decrypt(nonce.next_bytes(), enc_payload, None)


class ShadowsocksRelay(SocksRelay):
    """Local unauthenticated SOCKS5 listener forwarding to a Shadowsocks server."""

    def __init__(
        self,
        server: str,
        method: str,
        password: str,
        *,
        negotiation_timeout: float = 10.0,
        max_connections: int = 128,
    ) -> None:
        parsed = urlsplit(server)
        if (
            parsed.scheme != "ss"
            or not parsed.hostname
            or parsed.port is None
            or not 1 <= parsed.port <= 65535
            or parsed.path
            or parsed.query
            or parsed.fragment
        ):
            raise ValueError("Shadowsocks requires ss://host:port")
        if parsed.username is not None or parsed.password is not None:
            raise ValueError("Provide Shadowsocks credentials separately")

        canonical_method, master_key = validate_shadowsocks_settings(method, password)
        # Initialize shared SocksRelay state without going through SOCKS4/5 cred validation.
        self._host = parsed.hostname
        self._port = parsed.port
        self._version = 5
        self._username = self._password = b""
        self._method = canonical_method
        self._spec = SS_CIPHERS[canonical_method]
        self._master_key = master_key
        self._timeout = negotiation_timeout
        self._max_connections = max_connections
        self._server: asyncio.Server | None = None
        self._tasks: set[asyncio.Task[None]] = set()
        self._writers: set[asyncio.StreamWriter] = set()
        self._closed = False
        self.port: int | None = None

    async def _serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        upstream_writer: asyncio.StreamWriter | None = None
        negotiated = False
        connected = False
        try:

            async def negotiate() -> tuple[asyncio.StreamReader, bytes]:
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
                target_addr = bytes([header[3]]) + address + destination_port

                upstream_reader, upstream_writer = await asyncio.open_connection(
                    self._host, self._port
                )
                writer.write(b"\x05\x00\x00\x01" + bytes(6))
                await writer.drain()
                connected = True
                return upstream_reader, target_addr

            upstream_reader, target_addr = await asyncio.wait_for(negotiate(), self._timeout)
            assert upstream_writer is not None

            if self._spec.kind == "stream":
                await self._pump_stream(
                    reader, writer, upstream_reader, upstream_writer, target_addr
                )
            elif self._spec.kind == "aead":
                await self._pump_aead(reader, writer, upstream_reader, upstream_writer, target_addr)
            else:
                await self._pump_ss2022(
                    reader, writer, upstream_reader, upstream_writer, target_addr
                )
        except asyncio.CancelledError:
            pass
        except Exception:
            if negotiated and not connected:
                try:
                    writer.write(b"\x05\x01\x00\x01" + bytes(6))
                    await asyncio.wait_for(writer.drain(), 1.0)
                except (ConnectionError, OSError, asyncio.TimeoutError):
                    pass
            # Never log Shadowsocks exceptions/secrets.
        finally:
            await self._cleanup_streams(writer, upstream_writer)

    async def _pump_stream(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        upstream_reader: asyncio.StreamReader,
        upstream_writer: asyncio.StreamWriter,
        target_addr: bytes,
    ) -> None:
        iv = os.urandom(self._spec.iv_or_salt_len)
        enc = _make_stream_cipher(self._method, self._master_key, iv, encrypt=True)
        upstream_writer.write(iv + enc.update(target_addr))
        await upstream_writer.drain()

        async def c2s() -> None:
            while data := await reader.read(65536):
                upstream_writer.write(enc.update(data))
                await upstream_writer.drain()
            if upstream_writer.can_write_eof():
                upstream_writer.write_eof()
                await upstream_writer.drain()

        async def s2c() -> None:
            server_iv = await asyncio.wait_for(
                upstream_reader.readexactly(self._spec.iv_or_salt_len), self._timeout
            )
            dec = _make_stream_cipher(self._method, self._master_key, server_iv, encrypt=False)
            while data := await upstream_reader.read(65536):
                writer.write(dec.update(data))
                await writer.drain()
            if writer.can_write_eof():
                writer.write_eof()
                await writer.drain()

        await self._run_pumps(c2s(), s2c())

    async def _pump_aead_c2s(
        self,
        reader: asyncio.StreamReader,
        upstream_writer: asyncio.StreamWriter,
        c_aead: AESGCM | ChaCha20Poly1305,
        c_nonce: _NonceCounter,
    ) -> None:
        while data := await reader.read(65536):
            upstream_writer.write(_encrypt_aead_chunk(c_aead, c_nonce, data))
            await upstream_writer.drain()
        if upstream_writer.can_write_eof():
            upstream_writer.write_eof()
            await upstream_writer.drain()

    async def _pump_aead_s2c_body(
        self,
        upstream_reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        s_aead: AESGCM | ChaCha20Poly1305,
        s_nonce: _NonceCounter,
    ) -> None:
        while (chunk := await _read_aead_chunk(upstream_reader, s_aead, s_nonce)) is not None:
            writer.write(chunk)
            await writer.drain()
        if writer.can_write_eof():
            writer.write_eof()
            await writer.drain()

    async def _pump_aead(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        upstream_reader: asyncio.StreamReader,
        upstream_writer: asyncio.StreamWriter,
        target_addr: bytes,
    ) -> None:
        salt_len = self._spec.iv_or_salt_len
        client_salt = os.urandom(salt_len)
        c_subkey = _derive_aead_subkey(self._method, self._master_key, client_salt, "aead")
        c_aead = _make_aead(self._method, c_subkey)
        c_nonce = _NonceCounter()

        upstream_writer.write(client_salt + _encrypt_aead_chunk(c_aead, c_nonce, target_addr))
        await upstream_writer.drain()

        async def s2c() -> None:
            try:
                server_salt = await asyncio.wait_for(
                    upstream_reader.readexactly(salt_len), self._timeout
                )
            except asyncio.IncompleteReadError:
                if writer.can_write_eof():
                    writer.write_eof()
                    await writer.drain()
                raise ConnectionError("Shadowsocks upstream closed before response") from None
            s_subkey = _derive_aead_subkey(self._method, self._master_key, server_salt, "aead")
            s_aead = _make_aead(self._method, s_subkey)
            await self._pump_aead_s2c_body(upstream_reader, writer, s_aead, _NonceCounter())

        await self._run_pumps(self._pump_aead_c2s(reader, upstream_writer, c_aead, c_nonce), s2c())

    async def _pump_ss2022(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        upstream_reader: asyncio.StreamReader,
        upstream_writer: asyncio.StreamWriter,
        target_addr: bytes,
    ) -> None:
        salt_len = self._spec.iv_or_salt_len
        client_salt = os.urandom(salt_len)
        c_subkey = _derive_aead_subkey(self._method, self._master_key, client_salt, "ss2022")
        c_aead = _make_aead(self._method, c_subkey)
        c_nonce = _NonceCounter()

        padding_len = int.from_bytes(os.urandom(1), "big") % 64
        padding = os.urandom(padding_len)
        var_header = target_addr + struct.pack(">H", padding_len) + padding
        fixed_header = struct.pack(">BQH", 0, int(time.time()), len(var_header))
        packet = (
            client_salt
            + c_aead.encrypt(c_nonce.next_bytes(), fixed_header, None)
            + c_aead.encrypt(c_nonce.next_bytes(), var_header, None)
        )
        upstream_writer.write(packet)
        await upstream_writer.drain()

        async def s2c() -> None:
            try:
                server_salt = await asyncio.wait_for(
                    upstream_reader.readexactly(salt_len), self._timeout
                )
            except asyncio.IncompleteReadError:
                if writer.can_write_eof():
                    writer.write_eof()
                    await writer.drain()
                raise ConnectionError("Shadowsocks upstream closed before response") from None
            s_subkey = _derive_aead_subkey(self._method, self._master_key, server_salt, "ss2022")
            s_aead = _make_aead(self._method, s_subkey)
            s_nonce = _NonceCounter()

            fixed_resp_len = 1 + 8 + salt_len + 2 + _TAG_LEN
            enc_resp_hdr = await upstream_reader.readexactly(fixed_resp_len)
            resp_hdr = s_aead.decrypt(s_nonce.next_bytes(), enc_resp_hdr, None)
            resp_type, resp_ts = struct.unpack(">BQ", resp_hdr[:9])
            req_salt = resp_hdr[9 : 9 + salt_len]
            init_len = struct.unpack(">H", resp_hdr[9 + salt_len : 11 + salt_len])[0]
            if (
                resp_type != 1
                or abs(int(time.time()) - resp_ts) > _SS2022_MAX_TIME_DIFF
                or req_salt != client_salt
                or init_len > _MAX_AEAD_PAYLOAD
            ):
                raise ConnectionError("Invalid Shadowsocks 2022 response header")

            if init_len > 0:
                enc_init = await upstream_reader.readexactly(init_len + _TAG_LEN)
                writer.write(s_aead.decrypt(s_nonce.next_bytes(), enc_init, None))
                await writer.drain()

            await self._pump_aead_s2c_body(upstream_reader, writer, s_aead, s_nonce)

        await self._run_pumps(self._pump_aead_c2s(reader, upstream_writer, c_aead, c_nonce), s2c())

    async def _run_pumps(self, c2s_coro, s2c_coro) -> None:
        pumps = [asyncio.create_task(c2s_coro), asyncio.create_task(s2c_coro)]
        try:
            await asyncio.gather(*pumps)
        finally:
            for pump in pumps:
                pump.cancel()
            await asyncio.gather(*pumps, return_exceptions=True)

    async def close(self) -> None:
        self._master_key = b""
        await super().close()
