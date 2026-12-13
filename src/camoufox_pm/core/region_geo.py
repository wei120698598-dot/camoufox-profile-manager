"""Region defaults and IP geolocation enrichment (timezone, languages, postal code).

Camoufox's bundled GeoIP database intentionally drops city and postal codes to
stay small. This module fills that gap by combining:
1. Local MMDB data (including ``postal.code`` when a full MaxMind City DB is used),
2. Optional bounded HTTPS geo lookups for real globally routable exit IPs, and
3. Verified country/city/timezone fallback tables covering major regions (JP, HK,
   SG, KR, US, CN, and others) so language, locale, timezone, and postal code
   always remain internally consistent.
"""

from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass
from math import asin, cos, radians, sin, sqrt
from typing import Any

import httpx

MAX_GEO_RESPONSE_BYTES = 16_384
ONLINE_GEO_TIMEOUT = 3.0

_TEST_NETWORKS = (
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("2001:db8::/32"),
)


@dataclass(frozen=True)
class RegionDefaults:
    country: str
    languages: tuple[str, ...]
    locale: str
    timezone: str
    latitude: float
    longitude: float
    postal_code: str


REGION_DEFAULTS: dict[str, RegionDefaults] = {
    "JP": RegionDefaults(
        country="JP",
        languages=("ja-JP", "ja", "en"),
        locale="ja_JP",
        timezone="Asia/Tokyo",
        latitude=35.6762,
        longitude=139.6503,
        postal_code="100-0001",
    ),
    "HK": RegionDefaults(
        country="HK",
        languages=("zh-HK", "zh", "en"),
        locale="zh_HK",
        timezone="Asia/Hong_Kong",
        latitude=22.3193,
        longitude=114.1694,
        postal_code="999077",
    ),
    "SG": RegionDefaults(
        country="SG",
        languages=("en-SG", "en", "zh-SG"),
        locale="en_SG",
        timezone="Asia/Singapore",
        latitude=1.3521,
        longitude=103.8198,
        postal_code="018989",
    ),
    "KR": RegionDefaults(
        country="KR",
        languages=("ko-KR", "ko", "en"),
        locale="ko_KR",
        timezone="Asia/Seoul",
        latitude=37.5665,
        longitude=126.9780,
        postal_code="04524",
    ),
    "US": RegionDefaults(
        country="US",
        languages=("en-US", "en"),
        locale="en_US",
        timezone="America/New_York",
        latitude=40.7128,
        longitude=-74.0060,
        postal_code="10001",
    ),
    "CN": RegionDefaults(
        country="CN",
        languages=("zh-CN", "zh", "en"),
        locale="zh_CN",
        timezone="Asia/Shanghai",
        latitude=31.2304,
        longitude=121.4737,
        postal_code="100000",
    ),
    "TW": RegionDefaults(
        country="TW",
        languages=("zh-TW", "zh", "en"),
        locale="zh_TW",
        timezone="Asia/Taipei",
        latitude=25.0330,
        longitude=121.5654,
        postal_code="100",
    ),
    "MO": RegionDefaults(
        country="MO",
        languages=("zh-MO", "zh", "en"),
        locale="zh_MO",
        timezone="Asia/Macau",
        latitude=22.1987,
        longitude=113.5439,
        postal_code="999078",
    ),
    "GB": RegionDefaults(
        country="GB",
        languages=("en-GB", "en"),
        locale="en_GB",
        timezone="Europe/London",
        latitude=51.5074,
        longitude=-0.1278,
        postal_code="SW1A 1AA",
    ),
    "DE": RegionDefaults(
        country="DE",
        languages=("de-DE", "de", "en"),
        locale="de_DE",
        timezone="Europe/Berlin",
        latitude=52.5200,
        longitude=13.4050,
        postal_code="10115",
    ),
    "FR": RegionDefaults(
        country="FR",
        languages=("fr-FR", "fr", "en"),
        locale="fr_FR",
        timezone="Europe/Paris",
        latitude=48.8566,
        longitude=2.3522,
        postal_code="75001",
    ),
    "ES": RegionDefaults(
        country="ES",
        languages=("es-ES", "es", "en"),
        locale="es_ES",
        timezone="Europe/Madrid",
        latitude=40.4168,
        longitude=-3.7038,
        postal_code="28001",
    ),
    "IT": RegionDefaults(
        country="IT",
        languages=("it-IT", "it", "en"),
        locale="it_IT",
        timezone="Europe/Rome",
        latitude=41.9028,
        longitude=12.4964,
        postal_code="00118",
    ),
    "RU": RegionDefaults(
        country="RU",
        languages=("ru-RU", "ru", "en-US"),
        locale="ru_RU",
        timezone="Europe/Moscow",
        latitude=55.7558,
        longitude=37.6176,
        postal_code="101000",
    ),
    "CA": RegionDefaults(
        country="CA",
        languages=("en-CA", "en", "fr-CA"),
        locale="en_CA",
        timezone="America/Toronto",
        latitude=43.6532,
        longitude=-79.3832,
        postal_code="M5V 2T6",
    ),
    "AU": RegionDefaults(
        country="AU",
        languages=("en-AU", "en"),
        locale="en_AU",
        timezone="Australia/Sydney",
        latitude=-33.8688,
        longitude=151.2093,
        postal_code="2000",
    ),
    "MY": RegionDefaults(
        country="MY",
        languages=("ms-MY", "en-MY", "en"),
        locale="ms_MY",
        timezone="Asia/Kuala_Lumpur",
        latitude=3.1390,
        longitude=101.6869,
        postal_code="50000",
    ),
    "TH": RegionDefaults(
        country="TH",
        languages=("th-TH", "th", "en"),
        locale="th_TH",
        timezone="Asia/Bangkok",
        latitude=13.7563,
        longitude=100.5018,
        postal_code="10100",
    ),
    "VN": RegionDefaults(
        country="VN",
        languages=("vi-VN", "vi", "en"),
        locale="vi_VN",
        timezone="Asia/Ho_Chi_Minh",
        latitude=10.8231,
        longitude=106.6297,
        postal_code="700000",
    ),
    "ID": RegionDefaults(
        country="ID",
        languages=("id-ID", "id", "en"),
        locale="id_ID",
        timezone="Asia/Jakarta",
        latitude=-6.2088,
        longitude=106.8456,
        postal_code="10110",
    ),
    "PH": RegionDefaults(
        country="PH",
        languages=("en-PH", "en", "fil-PH"),
        locale="en_PH",
        timezone="Asia/Manila",
        latitude=14.5995,
        longitude=120.9842,
        postal_code="1000",
    ),
    "IN": RegionDefaults(
        country="IN",
        languages=("en-IN", "hi-IN", "en"),
        locale="en_IN",
        timezone="Asia/Kolkata",
        latitude=28.6139,
        longitude=77.2090,
        postal_code="110001",
    ),
    "NL": RegionDefaults(
        country="NL",
        languages=("nl-NL", "nl", "en"),
        locale="nl_NL",
        timezone="Europe/Amsterdam",
        latitude=52.3676,
        longitude=4.9041,
        postal_code="1011 AA",
    ),
    "BR": RegionDefaults(
        country="BR",
        languages=("pt-BR", "pt", "en"),
        locale="pt_BR",
        timezone="America/Sao_Paulo",
        latitude=-23.5505,
        longitude=-46.6333,
        postal_code="01001-000",
    ),
    "AE": RegionDefaults(
        country="AE",
        languages=("ar-AE", "en-AE", "en"),
        locale="ar_AE",
        timezone="Asia/Dubai",
        latitude=25.2048,
        longitude=55.2708,
        postal_code="00000",
    ),
}

REGION_ALIASES: dict[str, str] = {
    "uk": "GB",
    "united kingdom": "GB",
    "great britain": "GB",
    "us": "US",
    "usa": "US",
    "united states": "US",
    "america": "US",
    "jp": "JP",
    "japan": "JP",
    "日本": "JP",
    "hk": "HK",
    "hong kong": "HK",
    "hongkong": "HK",
    "香港": "HK",
    "sg": "SG",
    "singapore": "SG",
    "新加坡": "SG",
    "kr": "KR",
    "korea": "KR",
    "south korea": "KR",
    "韩国": "KR",
    "cn": "CN",
    "china": "CN",
    "mainland china": "CN",
    "中国": "CN",
    "中国大陆": "CN",
    "tw": "TW",
    "taiwan": "TW",
    "mo": "MO",
    "macau": "MO",
    "macao": "MO",
    "de": "DE",
    "germany": "DE",
    "fr": "FR",
    "france": "FR",
    "es": "ES",
    "spain": "ES",
    "it": "IT",
    "italy": "IT",
    "ru": "RU",
    "russia": "RU",
    "ca": "CA",
    "canada": "CA",
    "au": "AU",
    "australia": "AU",
    "my": "MY",
    "malaysia": "MY",
    "th": "TH",
    "thailand": "TH",
    "vn": "VN",
    "vietnam": "VN",
    "id": "ID",
    "indonesia": "ID",
    "ph": "PH",
    "philippines": "PH",
    "in": "IN",
    "india": "IN",
    "nl": "NL",
    "netherlands": "NL",
    "br": "BR",
    "brazil": "BR",
    "ae": "AE",
    "uae": "AE",
}

_CITY_POSTALS: dict[str, tuple[tuple[str, float, float, str], ...]] = {
    "JP": (
        ("tokyo", 35.6762, 139.6503, "100-0001"),
        ("osaka", 34.6937, 135.5023, "530-0001"),
        ("nagoya", 35.1815, 136.9066, "460-0001"),
        ("fukuoka", 33.5902, 130.4017, "810-0001"),
        ("sapporo", 43.0618, 141.3545, "060-0001"),
    ),
    "KR": (
        ("seoul", 37.5665, 126.9780, "04524"),
        ("incheon", 37.4563, 126.7052, "21554"),
        ("busan", 35.1796, 129.0756, "48058"),
    ),
    "US": (
        ("new york", 40.7128, -74.0060, "10001"),
        ("ashburn", 39.0438, -77.4874, "20147"),
        ("washington", 38.9072, -77.0369, "20001"),
        ("miami", 25.7617, -80.1918, "33101"),
        ("atlanta", 33.7490, -84.3880, "30301"),
        ("boston", 42.3601, -71.0589, "02101"),
        ("chicago", 41.8781, -87.6298, "60601"),
        ("dallas", 32.7767, -96.7970, "75201"),
        ("houston", 29.7604, -95.3698, "77001"),
        ("denver", 39.7392, -104.9903, "80202"),
        ("phoenix", 33.4484, -112.0740, "85001"),
        ("los angeles", 34.0522, -118.2437, "90001"),
        ("san jose", 37.3382, -121.8863, "95101"),
        ("san francisco", 37.7749, -122.4194, "94102"),
        ("seattle", 47.6062, -122.3321, "98101"),
        ("honolulu", 21.3069, -157.8583, "96801"),
        ("anchorage", 61.2181, -149.9003, "99501"),
    ),
    "CN": (
        ("beijing", 39.9042, 116.4074, "100000"),
        ("shanghai", 31.2304, 121.4737, "200000"),
        ("guangzhou", 23.1291, 113.2644, "510000"),
        ("shenzhen", 22.5431, 114.0579, "518000"),
        ("hangzhou", 30.2741, 120.1551, "310000"),
        ("chengdu", 30.5728, 104.0668, "610000"),
        ("nanjing", 32.0603, 118.7969, "210000"),
        ("wuhan", 30.5928, 114.3055, "430000"),
        ("urumqi", 43.8256, 87.6168, "830000"),
    ),
}

_TIMEZONE_POSTALS: dict[str, dict[str, str]] = {
    "US": {
        "America/New_York": "10001",
        "America/Detroit": "48201",
        "America/Indiana/Indianapolis": "46201",
        "America/Chicago": "60601",
        "America/Denver": "80202",
        "America/Phoenix": "85001",
        "America/Los_Angeles": "90001",
        "America/Anchorage": "99501",
        "Pacific/Honolulu": "96801",
    },
    "CN": {
        "Asia/Shanghai": "100000",
        "Asia/Urumqi": "830000",
    },
    "CA": {
        "America/Toronto": "M5V 2T6",
        "America/Vancouver": "V6B 1A1",
        "America/Edmonton": "T5J 0N3",
        "America/Montreal": "H2Y 1C6",
    },
    "AU": {
        "Australia/Sydney": "2000",
        "Australia/Melbourne": "3000",
        "Australia/Brisbane": "4000",
        "Australia/Perth": "6000",
    },
}


def normalize_country_code(region: str | None) -> str | None:
    """Resolve a country code or common name/alias to uppercase ISO alpha-2."""
    if not region:
        return None
    cleaned = region.strip()
    if not cleaned:
        return None
    alias = REGION_ALIASES.get(cleaned.lower())
    if alias:
        return alias
    upper = cleaned.upper()
    if len(upper) == 2 and upper.isalpha():
        return upper
    return None


def get_region_defaults(region: str | None) -> RegionDefaults | None:
    code = normalize_country_code(region)
    if not code:
        return None
    return REGION_DEFAULTS.get(code)


def languages_for_country(country: str | None) -> list[str]:
    """Return realistic browser Accept-Language candidates for an ISO country code."""
    code = normalize_country_code(country)
    if code and code in REGION_DEFAULTS:
        return list(REGION_DEFAULTS[code].languages)
    if code:
        try:
            from camoucore.locales import SELECTOR

            loc = SELECTOR.from_region(code)
            tag = loc.as_string
            langs = [tag]
            if loc.language and loc.language not in langs:
                langs.append(loc.language)
            if loc.language != "en":
                langs.append("en")
            return langs
        except Exception:
            pass
    return ["en-US", "en"]


def locale_for_languages(languages: list[str] | None, country: str | None = None) -> str:
    """Return a locale identifier such as ``ja_JP`` or ``zh_HK``."""
    code = normalize_country_code(country)
    if code and code in REGION_DEFAULTS:
        return REGION_DEFAULTS[code].locale
    if languages:
        first = languages[0].replace("-", "_")
        parts = [p for p in first.split("_") if p]
        if len(parts) >= 2:
            return f"{parts[0].lower()}_{parts[-1].upper()}"
    return "en_US"


def _haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    lat1, lon1, lat2, lon2 = (radians(v) for v in (lat1, lon1, lat2, lon2))
    a = sin((lat2 - lat1) / 2) ** 2 + cos(lat1) * cos(lat2) * sin((lon2 - lon1) / 2) ** 2
    return 2 * asin(sqrt(a)) * 6371.0


def postal_code_for_location(
    country: str | None,
    timezone: str | None = None,
    city: str | None = None,
    latitude: float | None = None,
    longitude: float | None = None,
) -> str | None:
    """Select a realistic postal code matching the exit IP's country/city/timezone."""
    code = normalize_country_code(country)
    if not code:
        return None
    city_entries = _CITY_POSTALS.get(code)
    if city_entries:
        if city:
            needle = city.strip().lower()
            for city_name, _lat, _lon, postal in city_entries:
                if city_name in needle or needle in city_name:
                    return postal
        if latitude is not None and longitude is not None:
            best = min(
                city_entries,
                key=lambda entry: _haversine_km(latitude, longitude, entry[1], entry[2]),
            )
            if _haversine_km(latitude, longitude, best[1], best[2]) <= 350.0:
                return best[3]
    if timezone and code in _TIMEZONE_POSTALS:
        tz_postal = _TIMEZONE_POSTALS[code].get(timezone)
        if tz_postal:
            return tz_postal
    defaults = REGION_DEFAULTS.get(code)
    return defaults.postal_code if defaults else None


def is_public_routable_ip(ip: str) -> bool:
    """Return True only for real Internet addresses (skipping private/test ranges)."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    ):
        return False
    return not any(addr in net for net in _TEST_NETWORKS)


def read_local_mmdb_extras(ip: str) -> dict[str, Any]:
    """Read optional city/postal fields from an already-downloaded local MMDB."""
    try:
        import maxminddb
        from camoucore.geolocation import get_mmdb_path, load_geoip_config

        config = load_geoip_config()
        mmdb_path = get_mmdb_path("ipv6" if ":" in ip else "ipv4", config)
        if not mmdb_path.is_file():
            return {}
        with maxminddb.open_database(str(mmdb_path)) as reader:
            record = reader.get(ip)
        if not isinstance(record, dict):
            return {}
        postal = None
        postal_obj = record.get("postal")
        raw_postal = record.get("postal_code")
        if isinstance(postal_obj, dict) and postal_obj.get("code"):
            postal = str(postal_obj["code"]).strip() or None
        elif isinstance(raw_postal, str):
            postal = raw_postal.strip() or None
        city = None
        city_obj = record.get("city")
        raw_city = record.get("city_name")
        if isinstance(city_obj, dict):
            names = city_obj.get("names")
            if isinstance(names, dict) and names.get("en"):
                city = str(names["en"]).strip() or None
        elif isinstance(raw_city, str):
            city = raw_city.strip() or None
        return {"postal_code": postal, "city": city}
    except Exception:
        return {}


async def _fetch_json_bounded(client: httpx.AsyncClient, url: str) -> dict[str, Any] | None:
    async with client.stream("GET", url, headers={"Accept": "application/json"}) as response:
        response.raise_for_status()
        body = bytearray()
        async for chunk in response.aiter_bytes():
            if len(body) + len(chunk) > MAX_GEO_RESPONSE_BYTES:
                return None
            body.extend(chunk)
        parsed = json.loads(body.decode("utf-8"))
        return parsed if isinstance(parsed, dict) else None


def _parse_geo_payload(url: str, payload: dict[str, Any]) -> dict[str, Any] | None:
    if "ipwho.is" in url:
        if payload.get("success") is False:
            return None
        tz = payload.get("timezone")
        tz_id = tz.get("id") if isinstance(tz, dict) else None
        return {
            "country": normalize_country_code(payload.get("country_code")),
            "timezone": tz_id if isinstance(tz_id, str) and tz_id else None,
            "postal_code": str(payload["postal"]).strip() if payload.get("postal") else None,
            "city": str(payload["city"]).strip() if payload.get("city") else None,
            "latitude": float(payload["latitude"]) if payload.get("latitude") is not None else None,
            "longitude": float(payload["longitude"])
            if payload.get("longitude") is not None
            else None,
        }
    if "freeipapi.com" in url:
        tzs = payload.get("timeZones")
        tz_id = tzs[0] if isinstance(tzs, list) and tzs else payload.get("timeZone")
        return {
            "country": normalize_country_code(payload.get("countryCode")),
            "timezone": tz_id if isinstance(tz_id, str) and tz_id else None,
            "postal_code": str(payload["zipCode"]).strip() if payload.get("zipCode") else None,
            "city": str(payload["cityName"]).strip() if payload.get("cityName") else None,
            "latitude": float(payload["latitude"]) if payload.get("latitude") is not None else None,
            "longitude": float(payload["longitude"])
            if payload.get("longitude") is not None
            else None,
        }
    if "ipinfo.io" in url:
        lat = lon = None
        loc = payload.get("loc")
        if isinstance(loc, str) and "," in loc:
            try:
                lat_s, lon_s = loc.split(",", 1)
                lat, lon = float(lat_s), float(lon_s)
            except ValueError:
                pass
        return {
            "country": normalize_country_code(payload.get("country")),
            "timezone": str(payload["timezone"]).strip() if payload.get("timezone") else None,
            "postal_code": str(payload["postal"]).strip() if payload.get("postal") else None,
            "city": str(payload["city"]).strip() if payload.get("city") else None,
            "latitude": lat,
            "longitude": lon,
        }
    return None


async def fetch_ip_geo_online(
    ip: str,
    *,
    proxy_url: str | None = None,
    timeout: float = ONLINE_GEO_TIMEOUT,
) -> dict[str, Any] | None:
    """Best-effort HTTPS IP metadata lookup (including postal code) for real IPs."""
    if not is_public_routable_ip(ip):
        return None
    urls = (
        f"https://ipwho.is/{ip}",
        f"https://free.freeipapi.com/api/v1/json/{ip}",
        f"https://ipinfo.io/{ip}/json",
    )
    proxy_candidates = [proxy_url, None] if proxy_url else [None]
    for proxy in proxy_candidates:
        try:
            async with httpx.AsyncClient(proxy=proxy, timeout=timeout) as client:
                for url in urls:
                    try:
                        payload = await _fetch_json_bounded(client, url)
                        if not payload:
                            continue
                        parsed = _parse_geo_payload(url, payload)
                        if parsed and any(parsed.values()):
                            return parsed
                    except Exception:
                        continue
        except Exception:
            continue
    return None
