"""Lists for the default-location form: time zones, regions and regional formats."""

from __future__ import annotations

import logging
import winreg
from typing import Any

from ..paths import REGIONS_FILE
from ..storage import read_json, write_json
from .shell import powershell_json

log = logging.getLogger(__name__)

_TIME_ZONES_KEY = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Time Zones"

_CATALOG_SCRIPT = r"""
$regions = @{}
$formats = New-Object System.Collections.ArrayList
foreach ($c in [System.Globalization.CultureInfo]::GetCultures('SpecificCultures')) {
    if (-not $c.Name) { continue }
    $null = $formats.Add([pscustomobject]@{ value = [string]$c.Name; label = [string]$c.EnglishName })
    try {
        $r = New-Object System.Globalization.RegionInfo($c.Name)
        if ($r.GeoId -gt 0 -and $r.TwoLetterISORegionName.Length -eq 2) { $regions[[string]$r.GeoId] = [string]$r.EnglishName }
    } catch { }
}
$list = @($regions.GetEnumerator() | Sort-Object Value | ForEach-Object { [pscustomobject]@{ value = [int]$_.Key; label = [string]$_.Value } })
ConvertTo-Json -Depth 3 -Compress -InputObject ([pscustomobject]@{ regions = $list; formats = @($formats | Sort-Object label) })
"""


def time_zones() -> list[dict[str, str]]:
    zones = []
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, _TIME_ZONES_KEY) as root:
        for index in range(winreg.QueryInfoKey(root)[0]):
            name = winreg.EnumKey(root, index)
            try:
                with winreg.OpenKey(root, name) as key:
                    zones.append({"value": name, "label": str(winreg.QueryValueEx(key, "Display")[0])})
            except OSError:
                log.debug("Time zone %s has no display name", name)
    return sorted(zones, key=_offset_order)


def _offset_order(zone: dict[str, str]) -> tuple[int, str]:
    """Sort '(UTC+03:30) Tehran' by its offset."""
    label = zone["label"]
    try:
        sign = -1 if label[4] == "-" else 1
        minutes = sign * (int(label[5:7]) * 60 + int(label[8:10]))
    except (IndexError, ValueError):
        minutes = 0
    return minutes, label


def name_of(geo_id: int) -> str:
    """The English name of a region, or an empty string while the list has not been read yet."""
    known = (read_json(REGIONS_FILE) or {}).get("regions") or []
    return next((str(region.get("label")) for region in known if region.get("value") == geo_id), "")


def catalog() -> dict[str, Any]:
    cached = read_json(REGIONS_FILE)
    if not isinstance(cached, dict) or not cached.get("regions"):
        cached = powershell_json(_CATALOG_SCRIPT, label="read region catalog", timeout=60) or {}
        if cached.get("regions"):
            write_json(REGIONS_FILE, cached)
    return {
        "timezones": time_zones(),
        "regions": cached.get("regions") or [],
        "formats": cached.get("formats") or [],
    }
