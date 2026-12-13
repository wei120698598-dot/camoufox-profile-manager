"""Proxy import preserves credentials without exposing them in diagnostics."""

import pytest

from camoufox_pm.core.proxy_import import normalize_proxy_server, parse_proxy_import


def test_protocols_credentials_and_line_numbers():
    entries = parse_proxy_import(
        "\nEXAMPLE.org:8080\n\nsocks5://user:p%40ss%3Aword@[2001:db8::1]:1080"
    )
    assert [number for number, _ in entries] == [2, 4]
    assert entries[0][1].server == "example.org:8080"
    assert entries[0][1].type.value == "http"
    assert entries[1][1].password == "p@ss:word"
    assert entries[1][1].server == "[2001:db8::1]:1080"


@pytest.mark.parametrize(
    "server",
    [
        "host",
        "host:0",
        "host:65536",
        "user:pass@host:80",
        "host:80/path",
        "host:80?x",
        "host:80#x",
        "host:8 0",
        "2001:db8::1:80",
        "999.2.3.4:80",
        "-host:80",
        "[fe80::1%en0]:80",
        "[::1]suffix:80",
        "host:+80",
        "host:８０",
    ],
)
def test_invalid_servers(server):
    with pytest.raises(ValueError):
        normalize_proxy_server(server)


@pytest.mark.parametrize("tail", ["/path", "?query", "#fragment", "/", "?", "#"])
def test_url_errors_do_not_echo_credentials(tail):
    with pytest.raises(ValueError) as error:
        parse_proxy_import("good.test:80\nhttp://user:private-secret@host:80" + tail)
    assert "Line 2" in str(error.value)
    assert "private-secret" not in str(error.value)


@pytest.mark.parametrize("password", ["bad%", "bad%GG", "%FF", "%00", "%0A", "%7F"])
def test_invalid_encoded_credentials(password):
    with pytest.raises(ValueError):
        parse_proxy_import(f"socks5://user:{password}@host:1080")


def test_bounds_and_empty_import():
    for text in ("\n ", "host:80\n" * 101, "x" * 64001, "x" * 2049):
        with pytest.raises(ValueError):
            parse_proxy_import(text)
    assert len(parse_proxy_import("host:80\n" * 100)) == 100


def test_idna_and_ipv6_normalization():
    assert normalize_proxy_server("BÜCHER.example:443") == "xn--bcher-kva.example:443"
    assert normalize_proxy_server("[2001:0db8:0:0:0:0:0:1]:1080") == "[2001:db8::1]:1080"


@pytest.mark.parametrize("scheme", ["http", "https", "socks4", "socks5"])
def test_supported_protocols(scheme):
    assert parse_proxy_import(f"{scheme}://localhost:1080")[0][1].type.value == scheme


def test_shadowsocks_import_variants():
    import base64

    sip002_userinfo = base64.urlsafe_b64encode(b"aes-256-gcm:sip002-secret").decode().rstrip("=")
    legacy_payload = (
        base64.urlsafe_b64encode(b"chacha20-ietf-poly1305:legacy-secret@198.51.100.2:8388")
        .decode()
        .rstrip("=")
    )
    entries = parse_proxy_import(
        "\n".join(
            [
                f"ss://{sip002_userinfo}@jp.example.com:8388#TokyoNode",
                "ss://aes-128-gcm:plain-secret@[2001:db8::9]:9443",
                f"shadowsocks://{legacy_payload}#LegacyNode",
            ]
        )
    )
    assert len(entries) == 3
    assert [(e[1].type.value, e[1].method, e[1].server, e[1].password) for e in entries] == [
        ("ss", "aes-256-gcm", "jp.example.com:8388", "sip002-secret"),
        ("ss", "aes-128-gcm", "[2001:db8::9]:9443", "plain-secret"),
        ("ss", "chacha20-ietf-poly1305", "198.51.100.2:8388", "legacy-secret"),
    ]


def test_shadowsocks_rejects_plugins_without_leaking_password():
    with pytest.raises(ValueError) as exc:
        parse_proxy_import("ss://aes-256-gcm:top-secret-pw@jp.example:8388/?plugin=obfs-local")
    assert "plugins" in str(exc.value).lower()
    assert "top-secret-pw" not in str(exc.value)


CLASH_NODE = """name: 日本-OS-3-流量倍率:1
type: trojan
server: os-3.hydraing.com
port: 443
password: clash-secret
alpn:
  - h2
  - http/1.1
udp: true
"""


def test_trojan_yaml_node_and_uri_import():
    entries = parse_proxy_import(CLASH_NODE)
    assert [(number, c.type.value, c.server, c.password) for number, c in entries] == [
        (2, "trojan", "os-3.hydraing.com:443", "clash-secret")
    ]
    uri = parse_proxy_import("trojan://p%40ss@host.example:443?alpn=h2,http/1.1&sni=x#Node")
    assert uri[0][1].type.value == "trojan"
    assert uri[0][1].server == "host.example:443"
    assert uri[0][1].password == "p@ss"


def test_trojan_clash_proxies_list_with_multiple_nodes():
    text = """proxies:
  - name: first
    type: trojan
    server: a.example
    port: 443
    password: first-secret
  - name: second
    type: trojan
    server: b.example
    port: 8443
    password: second-secret
"""
    entries = parse_proxy_import(text)
    assert [(number, c.server) for number, c in entries] == [
        (3, "a.example:443"),
        (8, "b.example:8443"),
    ]
    assert [c.password for _, c in entries] == ["first-secret", "second-secret"]


def test_trojan_import_rejects_certificate_opt_out_and_unknown_options():
    for text in (
        "trojan://pw@host.example:443?skip-cert-verify=true",
        "trojan://pw@host.example:443?obfs=1",
        CLASH_NODE.replace("udp: true", "skip-cert-verify: true"),
    ):
        with pytest.raises(ValueError) as error:
            parse_proxy_import(text)
        message = str(error.value).lower()
        assert "skip-cert-verify" in message or "unsupported trojan url option" in message
        assert "clash-secret" not in message and "pw@host" not in message
