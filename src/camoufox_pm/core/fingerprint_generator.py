"""Browser fingerprint generator.

Produces high-level constraints only (os, screen, region-derived locale,
timezone and geolocation, and hardware characteristics). Camoufox owns the
concrete fingerprint — user-agent, WebGL, canvas and fonts — so those are never
hand-crafted here; doing so would break the fingerprint's internal consistency.
"""

import random
from typing import Any

from .models import BrowserSettings
from .region_geo import (
    REGION_ALIASES,
    REGION_DEFAULTS,
    get_region_defaults,
    normalize_country_code,
)


class FingerprintGenerator:
    """Generate realistic, Camoufox-friendly browser constraints."""

    def __init__(self) -> None:
        # Realistic screen resolutions per operating system.
        self.os_screen_combinations = {
            "windows": ["1920x1080", "1366x768", "1536x864", "1440x900", "1600x900", "2560x1440"],
            "macos": ["1440x900", "1680x1050", "1920x1080", "2560x1600", "2880x1800", "3840x2160"],
            "linux": ["1920x1080", "1366x768", "1280x1024", "1600x900", "1440x900", "2560x1440"],
        }

        # Derived from region_geo so both legacy region names ("us", "uk", "japan")
        # and ISO country codes ("JP", "HK", "SG", "KR", "US", "CN") stay in sync.
        self.language_sets: dict[str, list[str]] = {}
        self.locale_map: dict[str, str] = {}
        self.timezone_map: dict[str, str] = {}
        self.coords_map: dict[str, dict[str, float]] = {}
        self.postal_map: dict[str, str] = {}
        for code, defaults in REGION_DEFAULTS.items():
            for key in (code, code.lower()):
                self.language_sets[key] = list(defaults.languages)
                self.locale_map[key] = defaults.locale
                self.timezone_map[key] = defaults.timezone
                self.coords_map[key] = {"lat": defaults.latitude, "lon": defaults.longitude}
                self.postal_map[key] = defaults.postal_code
        for alias, code in REGION_ALIASES.items():
            alias_defaults = REGION_DEFAULTS.get(code)
            if alias_defaults is None:
                continue
            self.language_sets[alias] = list(alias_defaults.languages)
            self.locale_map[alias] = alias_defaults.locale
            self.timezone_map[alias] = alias_defaults.timezone
            self.coords_map[alias] = {
                "lat": alias_defaults.latitude,
                "lon": alias_defaults.longitude,
            }
            self.postal_map[alias] = alias_defaults.postal_code

        # Realistic (cores, memory GB) hardware pairs.
        self.hardware_specs = [
            {"cores": 2, "memory": 4},
            {"cores": 4, "memory": 8},
            {"cores": 6, "memory": 8},
            {"cores": 8, "memory": 16},
            {"cores": 12, "memory": 16},
            {"cores": 16, "memory": 32},
        ]

    async def generate_fingerprint(
        self, constraints: dict[str, Any] | BrowserSettings | None = None
    ) -> BrowserSettings:
        """Generate a set of high-level browser constraints."""
        if isinstance(constraints, BrowserSettings):
            constraints = constraints.model_dump()

        os_choice = (constraints or {}).get("os") or random.choice(["windows", "macos", "linux"])
        region = (constraints or {}).get("region")

        screen = random.choice(self.os_screen_combinations[os_choice])
        hardware = random.choice(self.hardware_specs)

        # A new profile is a machine, not a place. Where it appears to be comes
        # from its proxy: Camoufox derives the timezone, the coordinates and the
        # WebRTC address from the exit address, but only for the values a profile
        # leaves unset. Picking a random country here — as this used to — gave
        # every new profile a timezone and coordinates that contradicted whatever
        # proxy it was later given, and coordinates additionally turn the whole
        # IP lookup off. Geography is pinned only when a region is asked for.
        settings = BrowserSettings(
            os=os_choice,
            screen=screen,
            hardware_concurrency=hardware["cores"],
            device_memory=hardware["memory"],
            max_touch_points=0,  # desktop operating systems only
        )
        if region:
            defaults = get_region_defaults(region)
            if defaults:
                settings.languages = list(defaults.languages)
                settings.locale = defaults.locale
                settings.timezone = defaults.timezone
                settings.postal_code = defaults.postal_code
                settings.geolocation = self._geolocation_for_region(
                    normalize_country_code(region) or region
                )
            else:
                settings.languages = self.language_sets.get(region, ["en-US", "en"])
                settings.locale = self.locale_map.get(region, "en_US")
                settings.timezone = self.timezone_map.get(region, "UTC")
                settings.postal_code = self.postal_map.get(region)
                settings.geolocation = self._geolocation_for_region(region)
        return settings

    async def reset_fingerprint(self, profile_id: str) -> BrowserSettings:
        """Regenerate a fingerprint from scratch."""
        return await self.generate_fingerprint()

    async def rotate_fingerprint(self, current: BrowserSettings) -> BrowserSettings:
        """Rotate a fingerprint, keeping the same operating system."""
        return await self.generate_fingerprint({"os": current.os})

    def _geolocation_for_region(self, region: str) -> dict[str, float]:
        """Return approximate coordinates for a region with a small random offset."""
        base = self.coords_map.get(region, {"lat": 0.0, "lon": 0.0})
        return {
            "lat": base["lat"] + random.uniform(-0.5, 0.5),
            "lon": base["lon"] + random.uniform(-0.5, 0.5),
        }
