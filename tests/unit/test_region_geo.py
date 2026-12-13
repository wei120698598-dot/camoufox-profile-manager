"""Unit tests for region geolocation defaults, postal codes, and auto-config from proxy."""

from __future__ import annotations

import pytest
from camoucore.locales import handle_locales

from camoufox_pm.core import proxy_check
from camoufox_pm.core.database import StorageManager
from camoufox_pm.core.fingerprint_generator import FingerprintGenerator
from camoufox_pm.core.models import (
    BrowserSettings,
    Profile,
)
from camoufox_pm.core.profile_manager import ProfileManager
from camoufox_pm.core.proxy_check import ProxyCheckResult, ProxyLocation
from camoufox_pm.core.region_geo import (
    REGION_DEFAULTS,
    is_public_routable_ip,
    languages_for_country,
    locale_for_languages,
    postal_code_for_location,
)


def test_required_regions_and_all_languages_validate():
    for code in ("JP", "HK", "SG", "KR", "US", "CN"):
        assert code in REGION_DEFAULTS
    for code, entry in REGION_DEFAULTS.items():
        # Every region entry must accept normalized language tags without errors.
        handle_locales(list(entry.languages), {})
        assert entry.timezone
        assert entry.postal_code
        assert entry.locale
        assert languages_for_country(code) == list(entry.languages)


@pytest.mark.parametrize(
    ("country", "timezone", "city", "expected_prefix"),
    [
        ("JP", "Asia/Tokyo", "Osaka", "530-0001"),
        ("JP", "Asia/Tokyo", None, "100-0001"),
        ("HK", "Asia/Hong_Kong", "Hong Kong", "999077"),
        ("SG", "Asia/Singapore", None, "018989"),
        ("KR", "Asia/Seoul", "Busan", "48058"),
        ("KR", "Asia/Seoul", None, "04524"),
        ("US", "America/Los_Angeles", None, "90001"),
        ("US", "America/New_York", None, "10001"),
        ("CN", "Asia/Shanghai", "Shanghai", "200000"),
        ("CN", "Asia/Shanghai", "Shenzhen", "518000"),
        ("CN", "Asia/Shanghai", None, "100000"),
    ],
)
def test_postal_code_resolution(country, timezone, city, expected_prefix):
    assert postal_code_for_location(country, timezone=timezone, city=city) == expected_prefix


def test_postal_code_by_coordinates_and_unknown_country():
    # Near San Jose / Silicon Valley
    assert postal_code_for_location("US", latitude=37.3382, longitude=-121.8863) == "95101"
    assert postal_code_for_location("ZZ") is None
    assert locale_for_languages(["ja-JP", "ja"], "JP") == "ja_JP"


def test_public_routable_ip_filter():
    assert is_public_routable_ip("8.8.8.8") is True
    assert is_public_routable_ip("1.1.1.1") is True
    for non_public in ("127.0.0.1", "10.0.0.1", "192.168.1.5", "203.0.113.10", "::1", "not-an-ip"):
        assert is_public_routable_ip(non_public) is False


def test_browser_settings_postal_code_excluded_from_camoufox_config_and_cleared():
    bs = BrowserSettings(timezone="Asia/Tokyo", languages=["ja-JP", "ja"], postal_code="100-0001")
    profile = Profile(name="jp-profile", browser_settings=bs)
    launch_opts = profile.to_camoufox_launch_options()
    assert "postal_code" not in launch_opts.get("config", {})
    assert bs.has_geography() is True
    bs.clear_geography()
    assert bs.postal_code is None
    assert bs.timezone is None


@pytest.mark.asyncio
async def test_fingerprint_generator_sets_postal_code_for_region():
    fp = FingerprintGenerator()
    for region, expected_postal in [("JP", "100-0001"), ("HK", "999077"), ("KR", "04524")]:
        settings = await fp.generate_fingerprint({"region": region})
        assert settings.postal_code == expected_postal
        assert settings.timezone == REGION_DEFAULTS[region].timezone
        assert settings.languages == list(REGION_DEFAULTS[region].languages)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("country", "timezone", "postal", "expected_lang", "expected_locale"),
    [
        ("JP", "Asia/Tokyo", "100-0001", "ja-JP", "ja_JP"),
        ("HK", "Asia/Hong_Kong", "999077", "zh-HK", "zh_HK"),
        ("SG", "Asia/Singapore", "018989", "en-SG", "en_SG"),
        ("KR", "Asia/Seoul", "04524", "ko-KR", "ko_KR"),
        ("US", "America/Los_Angeles", "90001", "en-US", "en_US"),
        ("CN", "Asia/Shanghai", "200000", "zh-CN", "zh_CN"),
    ],
)
async def test_create_profile_auto_from_proxy_syncs_timezone_language_and_postal(
    tmp_path, monkeypatch, country, timezone, postal, expected_lang, expected_locale
):
    storage = StorageManager(str(tmp_path / "test.db"))
    await storage.initialize()
    manager = ProfileManager(storage, str(tmp_path / "profiles"))

    async def fake_check(proxy, settings, *, timeout=10.0):
        return ProxyCheckResult(
            reachable=True,
            latency_ms=12,
            location=ProxyLocation(
                ip="203.0.113.50",
                country=country,
                timezone=timezone,
                latitude=35.0,
                longitude=135.0,
            ),
            postal_code=postal,
            languages=languages_for_country(country),
        )

    monkeypatch.setattr(proxy_check, "check", fake_check)
    try:
        profile = await manager.create_profile(
            name=f"auto-{country}",
            proxy_config={
                "type": "ss",
                "server": "node.example:8388",
                "method": "aes-256-gcm",
                "password": "pw",
            },
            auto_from_proxy=True,
        )
        assert profile.browser_settings.timezone == timezone
        assert profile.browser_settings.postal_code == postal
        assert profile.browser_settings.languages[0] == expected_lang
        assert profile.browser_settings.locale == expected_locale
    finally:
        await storage.close()


@pytest.mark.asyncio
async def test_create_profile_auto_from_proxy_preserves_explicit_overrides(tmp_path, monkeypatch):
    storage = StorageManager(str(tmp_path / "test.db"))
    await storage.initialize()
    manager = ProfileManager(storage, str(tmp_path / "profiles"))

    async def fake_check(proxy, settings, *, timeout=10.0):
        return ProxyCheckResult(
            reachable=True,
            latency_ms=10,
            location=ProxyLocation(ip="203.0.113.51", country="JP", timezone="Asia/Tokyo"),
            postal_code="100-0001",
            languages=["ja-JP", "ja"],
        )

    monkeypatch.setattr(proxy_check, "check", fake_check)
    try:
        profile = await manager.create_profile(
            name="override",
            browser_settings={"timezone": "Asia/Osaka", "postal_code": "530-0001"},
            proxy_config={"type": "http", "server": "1.2.3.4:8080"},
            auto_from_proxy=True,
        )
        assert profile.browser_settings.timezone == "Asia/Osaka"
        assert profile.browser_settings.postal_code == "530-0001"
        assert profile.browser_settings.languages == ["ja-JP", "ja"]
    finally:
        await storage.close()
