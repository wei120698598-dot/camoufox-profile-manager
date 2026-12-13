"""Bounded proxy-list parsing with credential-safe validation errors."""

import base64
import ipaddress
import re
from urllib.parse import parse_qsl, unquote, urlsplit

from .models import ProxyConfig, ProxyType

MAX_IMPORT_LINES = 100
MAX_IMPORT_CHARS = 64_000


def normalize_proxy_server(server: str) -> str:
    """Return canonical host:port, requiring brackets around IPv6 addresses."""
    if not server or any(char.isspace() or ord(char) < 32 for char in server):
        raise ValueError("Server must contain a host and port without whitespace.")
    if any(char in server for char in "/?#@%\\"):
        raise ValueError("Server must contain only a host and port.")
    if not re.fullmatch(r"(?:\[[0-9a-fA-F:.]+\]|[^:\[\]]+):[0-9]+", server):
        raise ValueError("Server must use host:port or [IPv6]:port.")
    try:
        parsed = urlsplit("//" + server)
        host, port = parsed.hostname, parsed.port
    except ValueError:
        raise ValueError("Server must contain a valid host and port.") from None
    if not host or port is None or not 1 <= port <= 65535:
        raise ValueError("Server requires an explicit port between 1 and 65535.")
    if ":" in host:
        try:
            host = "[" + ipaddress.IPv6Address(host).compressed + "]"
        except ValueError:
            raise ValueError("Invalid IPv6 server address.") from None
    else:
        try:
            host = host.rstrip(".").encode("idna").decode("ascii").lower()
        except UnicodeError:
            raise ValueError("Invalid server hostname.") from None
        if len(host) > 253 or not all(
            re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
            for label in host.split(".")
        ):
            raise ValueError("Invalid server hostname.")
        if re.fullmatch(r"[0-9.]+", host) and "." in host:
            try:
                host = str(ipaddress.IPv4Address(host))
            except ValueError:
                raise ValueError("Invalid IPv4 server address.") from None
    return f"{host}:{port}"


def _credential(value: str | None) -> str | None:
    if value is None:
        return None
    if re.search(r"%(?![0-9a-fA-F]{2})", value):
        raise ValueError("Credentials contain invalid percent encoding.")
    try:
        decoded = unquote(value, errors="strict")
    except UnicodeError:
        raise ValueError("Credentials must use valid UTF-8 encoding.") from None
    if any(ord(char) < 32 or ord(char) == 127 for char in decoded):
        raise ValueError("Credentials cannot contain control characters.")
    return decoded or None


def _decode_ss_base64(token: str) -> str:
    padded = token.strip() + "=" * (-len(token.strip()) % 4)
    for decoder in (base64.urlsafe_b64decode, base64.b64decode):
        try:
            raw = decoder(padded.encode("ascii"))
            return raw.decode("utf-8")
        except Exception:
            continue
    raise ValueError("Invalid Shadowsocks base64 encoding.")


def _parse_ss_line(line: str) -> ProxyConfig:
    without_fragment = line.split("#", 1)[0].strip()
    if "?" in without_fragment:
        _, query = without_fragment.split("?", 1)
        if query:
            raise ValueError(
                "Shadowsocks transport plugins and query parameters are unsupported; "
                "use a plain Shadowsocks endpoint."
            )
        without_fragment = without_fragment.split("?", 1)[0]

    parsed = urlsplit(without_fragment)
    if parsed.path not in {"", "/"}:
        raise ValueError("Proxy URLs cannot include a path, query or fragment.")
    netloc = parsed.netloc
    if not netloc:
        raise ValueError("Invalid Shadowsocks URL.")

    if "@" in netloc:
        if netloc.count("@") > 1:
            raise ValueError("Encode special characters in credentials.")
        userinfo, authority = netloc.rsplit("@", 1)
        if not userinfo:
            raise ValueError("Shadowsocks requires a cipher method and password.")
        if ":" in userinfo or "%" in userinfo:
            raw_method, raw_password = userinfo.split(":", 1) if ":" in userinfo else (userinfo, "")
            method = _credential(raw_method)
            password = _credential(raw_password)
            if "%" in userinfo and method and ":" in method and not password:
                method, password = method.split(":", 1)
        else:
            decoded = _decode_ss_base64(userinfo)
            if ":" not in decoded:
                raise ValueError("Shadowsocks credentials must be encoded as method:password.")
            method, password = decoded.split(":", 1)
        server = normalize_proxy_server(authority)
    else:
        decoded = _decode_ss_base64(netloc)
        if "@" not in decoded or ":" not in decoded.split("@", 1)[0]:
            raise ValueError("Invalid Shadowsocks URL.")
        creds, authority = decoded.rsplit("@", 1)
        method, password = creds.split(":", 1)
        server = normalize_proxy_server(authority)

    if any(ord(char) < 32 or ord(char) == 127 for char in (method or "") + (password or "")):
        raise ValueError("Credentials cannot contain control characters.")
    config = ProxyConfig(
        type=ProxyType.SHADOWSOCKS,
        server=server,
        method=(method or "").strip().lower() or None,
        password=password or None,
    )
    config.validate_authentication()
    return config


def _parse_trojan_uri(line: str) -> ProxyConfig:
    """Parse ``trojan://password@host:port?alpn=...&sni=...#name``.

    ALPN and SNI are recognized but ignored: the relay always uses the fixed
    defaults. Any other option (notably skip-cert-verify) fails closed.
    """
    parsed = urlsplit(line)
    if parsed.path not in {"", "/"}:
        raise ValueError("Proxy URLs cannot include a path.")
    if parsed.netloc.count("@") > 1:
        raise ValueError("Encode special characters in credentials.")
    authority = parsed.netloc.rsplit("@", 1)[-1]
    server = normalize_proxy_server(authority)
    raw_password = parsed.netloc.rsplit("@", 1)[0] if "@" in parsed.netloc else ""
    password = _credential(raw_password)
    if not password:
        raise ValueError("Trojan requires a password.")
    for key, _ in parse_qsl(parsed.query, keep_blank_values=True):
        if key.lower() not in {"alpn", "sni"}:
            raise ValueError(f"Unsupported Trojan URL option: {key.lower()}.")
    config = ProxyConfig(type=ProxyType.TROJAN, server=server, password=password)
    config.validate_authentication()
    return config


def _parse_line(line: str) -> ProxyConfig:
    if len(line) > 2048 or any(char.isspace() or ord(char) < 32 for char in line):
        raise ValueError("Proxy lines must be at most 2048 characters without whitespace.")
    if line.lower().startswith(("ss://", "shadowsocks://")):
        return _parse_ss_line(line)
    if line.lower().startswith("trojan://"):
        return _parse_trojan_uri(line)
    try:
        parsed = urlsplit(line if "://" in line else "http://" + line)
    except ValueError:
        raise ValueError("Invalid proxy URL.") from None
    if parsed.scheme not in {item.value for item in ProxyType} | {
        "socks4a",
        "socks5h",
        "shadowsocks",
    }:
        raise ValueError("Use http, https, socks4, socks5, ss or trojan.")
    if parsed.path or parsed.query or parsed.fragment or "?" in line or "#" in line:
        raise ValueError("Proxy URLs cannot include a path, query or fragment.")
    authority = parsed.netloc.rsplit("@", 1)[-1]
    server = normalize_proxy_server(authority)
    if parsed.netloc.count("@") > 1:
        raise ValueError("Encode special characters in credentials.")
    username, password = _credential(parsed.username), _credential(parsed.password)
    if password and not username:
        raise ValueError("A password requires a username.")
    config = ProxyConfig(
        type=ProxyType(parsed.scheme), server=server, username=username, password=password
    )
    config.validate_authentication()
    return config


def _looks_like_clash_yaml(text: str) -> bool:
    """A Clash config has a proxies list or indented ``type: trojan`` nodes."""
    if "proxies:" in text:
        return True
    return any(re.match(r"^\s*-?\s*type:\s*trojan\b", line) for line in text.splitlines())


def _clash_node_line(raw_lines: list[str], index: int) -> int:
    markers = [
        number
        for number, line in enumerate(raw_lines, 1)
        if re.match(r"^\s*-?\s*type:\s*trojan\b", line)
    ]
    return markers[index - 1] if index <= len(markers) else index


def _parse_clash_yaml(text: str) -> list[tuple[int, ProxyConfig]]:
    """Parse a Clash node, a ``proxies:`` list, or a full Clash configuration."""
    import yaml

    try:
        document = yaml.safe_load(text)
    except yaml.YAMLError:
        raise ValueError("Invalid Clash YAML proxy configuration.") from None
    if isinstance(document, dict):
        nodes = document.get("proxies")
        if nodes is None:
            nodes = [document]
        if not isinstance(nodes, list):
            raise ValueError("Clash 'proxies' must be a list.")
    elif isinstance(document, list):
        nodes = document
    else:
        raise ValueError("Clash YAML must contain a proxy node or a proxies list.")
    if not 1 <= len(nodes) <= MAX_IMPORT_LINES:
        raise ValueError("Provide between 1 and 100 proxy nodes.")

    raw_lines = text.splitlines()
    result: list[tuple[int, ProxyConfig]] = []
    for index, node in enumerate(nodes, 1):
        number = _clash_node_line(raw_lines, index)
        if not isinstance(node, dict):
            raise ValueError(f"Line {number}: a Clash proxy node must be a mapping.")
        node_type = node.get("type")
        if not isinstance(node_type, str) or node_type.strip().lower() != "trojan":
            raise ValueError(f"Line {number}: only type trojan is supported in Clash YAML import.")
        if node.get("skip-cert-verify") in (True, 1, "true", "True", "yes", "Yes"):
            raise ValueError(
                f"Line {number}: skip-cert-verify is not supported; certificate verification "
                "is always enabled."
            )
        host, port, password = node.get("server"), node.get("port"), node.get("password")
        if not isinstance(host, str) or not host.strip():
            raise ValueError(f"Line {number}: a Trojan server is required.")
        port_text = "" if isinstance(port, bool) or port is None else str(port).strip()
        if not port_text.isdigit():
            raise ValueError(f"Line {number}: a numeric Trojan port is required.")
        if not isinstance(password, str) or not password:
            raise ValueError(f"Line {number}: a Trojan password is required.")
        if any(ord(char) < 32 or ord(char) == 127 for char in password):
            raise ValueError(f"Line {number}: credentials cannot contain control characters.")
        try:
            server = normalize_proxy_server(f"{host.strip()}:{int(port_text)}")
        except ValueError as exc:
            raise ValueError(f"Line {number}: {exc}") from None
        # alpn, sni and udp are intentionally ignored: TLS uses the fixed
        # defaults and this manager does not tunnel UDP.
        config = ProxyConfig(type=ProxyType.TROJAN, server=server, password=password)
        config.validate_authentication()
        result.append((number, config))
    return result


def parse_proxy_import(text: str) -> list[tuple[int, ProxyConfig]]:
    """Validate the whole batch before the caller performs any database writes."""
    if len(text) > MAX_IMPORT_CHARS:
        raise ValueError("Proxy import exceeds 64000 characters.")
    if not text.strip():
        raise ValueError("Provide between 1 and 100 nonempty proxy lines.")
    if _looks_like_clash_yaml(text):
        return _parse_clash_yaml(text)
    lines = [
        (number, line.strip()) for number, line in enumerate(text.splitlines(), 1) if line.strip()
    ]
    if not lines or len(lines) > MAX_IMPORT_LINES:
        raise ValueError("Provide between 1 and 100 nonempty proxy lines.")
    result = []
    for number, line in lines:
        try:
            result.append((number, _parse_line(line)))
        except ValueError as exc:
            raise ValueError(f"Line {number}: {exc}") from None
    return result
