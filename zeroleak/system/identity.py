"""Align the Windows region, format, time zone and location sensor with the VPN exit."""

from __future__ import annotations

import ctypes
import logging
from ctypes import wintypes
from dataclasses import dataclass
from typing import Any

from ..tables import IANA_TO_WINDOWS_TZ
from .shell import powershell_steps, quote
from .state import NEUTRAL_CULTURE, US_GEO_ID

log = logging.getLogger(__name__)

_GEO_ISO2, _GEO_ID = 0x4, 0x12


@dataclass(frozen=True)
class Place:
    """Where this computer seems to be. The defaults hide the real place while the exit is unknown."""

    timezone: str = "UTC"  # the name that Windows uses
    geo_id: int = US_GEO_ID
    country: str = "United States"


_SCRIPT = r"""
Step 'Home region' { Set-WinHomeLocation -GeoId @@GEO@@ }
Step 'Regional format' { Set-Culture -CultureInfo '@@CULTURE@@' }
Step 'Location sensor' {
    Stop-Service -Name 'lfsvc' -Force -ErrorAction SilentlyContinue
    Set-Service -Name 'lfsvc' -StartupType Disabled
}
Step 'Automatic time zone' {
    Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\tzautoupdate' -Name Start -Value 4
}
Step 'Time zone' {
    tzutil.exe /s @@TZ@@ | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "tzutil exit code $LASTEXITCODE" }
}
"""


def _geo_data(country_code: str, kind: int) -> str:
    try:
        function = ctypes.WinDLL("kernel32").GetGeoInfoEx
    except AttributeError:  # Windows 10 before version 1709
        return ""
    function.argtypes = (wintypes.LPCWSTR, ctypes.c_int, wintypes.LPWSTR, ctypes.c_int)
    text = ctypes.create_unicode_buffer(80)
    return text.value if function(country_code, kind, text, len(text)) else ""


def geo_id_of(country_code: str) -> int:
    """The number that Windows has for a country, 0 when it knows no such country."""
    code = country_code.strip().upper()
    # Windows also answers with 'World' for some codes, but only countries have a code of two letters.
    if len(code) != 2 or _geo_data(code, _GEO_ISO2).upper() != code or code == "XX":
        return 0
    number = _geo_data(code, _GEO_ID)
    return int(number) if number.isdigit() else 0


def windows_zone_of(iana_zone: str) -> str:
    """The Windows name of a time zone such as Europe/Berlin, or an empty string."""
    if not iana_zone:
        return ""
    for library in ("icu", "icuin"):  # part of Windows 10 since 2019 and 2017
        try:
            function = ctypes.CDLL(library).ucal_getWindowsTimeZoneID
        except (OSError, AttributeError):
            continue
        function.argtypes = (wintypes.LPCWSTR, ctypes.c_int32, wintypes.LPWSTR, ctypes.c_int32, ctypes.POINTER(ctypes.c_int))
        name, status = ctypes.create_unicode_buffer(128), ctypes.c_int(0)
        length = function(iana_zone, len(iana_zone), name, len(name), ctypes.byref(status))
        if status.value <= 0 and length > 0:  # positive numbers are errors
            return name.value
        break
    return IANA_TO_WINDOWS_TZ.get(iana_zone, "")


def place_of(exit_info: dict[str, Any]) -> Place:
    """What Windows has to show, so that it fits the country in which the VPN comes out."""
    zone = windows_zone_of(str(exit_info.get("timezone") or "")) or Place.timezone
    geo_id = geo_id_of(str(exit_info.get("country_code") or ""))
    if not geo_id:
        return Place(zone)
    return Place(zone, geo_id, str(exit_info.get("country") or exit_info["country_code"]))


def apply(place: Place) -> tuple[list[str], list[str]]:
    """Returns (what was applied, what failed)."""
    planned = {
        "Home region": f"home region {place.country}",
        "Regional format": f"regional format {NEUTRAL_CULTURE}",
        "Location sensor": "location sensor paused",
        "Time zone": f"time zone {place.timezone}",
    }
    script = _SCRIPT
    for mark, value in (("@@GEO@@", str(place.geo_id)), ("@@CULTURE@@", NEUTRAL_CULTURE), ("@@TZ@@", quote(place.timezone))):
        script = script.replace(mark, value)
    errors = powershell_steps(script, label="apply identity protection")
    failed = tuple(error.split(":", 1)[0] for error in errors)
    if any(name not in planned and name != "Automatic time zone" for name in failed):
        return [], errors  # the script itself did not run
    return [text for name, text in planned.items() if name not in failed], errors
