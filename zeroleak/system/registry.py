"""Fast, read-only access to the Windows settings that matter for the VPN.

PowerShell needs about five seconds to collect these values because it loads several
modules. The registry holds the same data and answers in milliseconds.
"""

from __future__ import annotations

import ctypes
import hashlib
import logging
import socket
import time
import winreg
from collections.abc import Iterator
from typing import Any

import psutil

from ..constants import FIREWALL_GROUP, IKEV2_NAMES, OTHER_NRPT_COMMENT, OTHER_RULE_PREFIX, OTHER_TUN_NAME, TUN_NAME
from . import regions, wfp

log = logging.getLogger(__name__)

_HKLM, _HKCU = winreg.HKEY_LOCAL_MACHINE, winreg.HKEY_CURRENT_USER
_ACCESS = winreg.KEY_READ | winreg.KEY_WOW64_64KEY
_SERVICES = r"SYSTEM\CurrentControlSet\Services"
_FIREWALL = _SERVICES + r"\SharedAccess\Parameters\FirewallPolicy"
_NETWORK = r"SYSTEM\CurrentControlSet\Control\Network\{4D36E972-E325-11CE-BFC1-08002BE10318}"
_START_TYPES = {2: "Automatic", 3: "Manual", 4: "Disabled"}
FORMATS_KEY = r"Control Panel\International"


def value(root: int, path: str, name: str, default: Any = None) -> Any:
    try:
        with winreg.OpenKey(root, path, 0, _ACCESS) as key:
            return winreg.QueryValueEx(key, name)[0]
    except OSError:
        return default


def _subkeys(path: str) -> list[str]:
    try:
        with winreg.OpenKey(_HKLM, path, 0, _ACCESS) as key:
            return [winreg.EnumKey(key, index) for index in range(winreg.QueryInfoKey(key)[0])]
    except OSError:
        return []


def _adapters() -> list[dict[str, Any]]:
    stats = psutil.net_if_stats()
    adapters = []
    for guid in _subkeys(_NETWORK):
        name = value(_HKLM, rf"{_NETWORK}\{guid}\Connection", "Name")
        if not name or name in (TUN_NAME, OTHER_TUN_NAME, *IKEV2_NAMES) or name not in stats:
            continue
        v4, v6 = (rf"{_SERVICES}\{family}\Parameters\Interfaces\{guid}" for family in ("Tcpip", "Tcpip6"))
        adapters.append(
            {
                "guid": guid,
                "name": name,
                "status": "Up" if stats[name].isup else "Disconnected",
                "static_v4": value(_HKLM, v4, "NameServer", "") or "",
                "static_v6": value(_HKLM, v6, "NameServer", "") or "",
                "dhcp_v4": value(_HKLM, v4, "DhcpNameServer", "") or "",
                "mtu": stats[name].mtu,
            }
        )
    return adapters


def _firewall_profiles() -> list[dict[str, str]]:
    profiles = []
    for name, key in (("Domain", "DomainProfile"), ("Private", "StandardProfile"), ("Public", "PublicProfile")):
        path = rf"{_FIREWALL}\{key}"
        profiles.append(
            {
                "name": name,
                "enabled": {0: "False", 1: "True"}.get(value(_HKLM, path, "EnableFirewall"), "NotConfigured"),
                "inbound": {0: "Allow", 1: "Block"}.get(value(_HKLM, path, "DefaultInboundAction"), "NotConfigured"),
                "outbound": {0: "Allow", 1: "Block"}.get(value(_HKLM, path, "DefaultOutboundAction"), "NotConfigured"),
            }
        )
    return profiles


def _rules() -> Iterator[tuple[str, str]]:
    """(identifier, definition) of every local firewall rule."""
    try:
        with winreg.OpenKey(_HKLM, _FIREWALL + r"\FirewallRules", 0, _ACCESS) as key:
            for index in range(winreg.QueryInfoKey(key)[1]):
                name, definition, _ = winreg.EnumValue(key, index)
                yield name, str(definition)
    except OSError as exc:
        log.warning("Firewall rules cannot be read: %s", exc)


def _is_own(definition: str) -> bool:
    return f"|EmbedCtxt={FIREWALL_GROUP}|" in definition


def _count_rules() -> tuple[int, int]:
    """(rules of this app, rules of another copy of ZeroLeak)"""
    own = other = 0
    for _, definition in _rules():
        own += _is_own(definition)
        other += f"|Name={OTHER_RULE_PREFIX}" in definition
    return own, other


def paused_rules(names: list[str]) -> list[str]:
    """Those of ``names`` that still exist and are switched off."""
    wanted = set(names)
    return sorted(name for name, definition in _rules() if name in wanted and "|Active=FALSE|" in definition)


def read_guard_state() -> dict[str, Any]:
    """The few values Guardian compares every few seconds."""
    raw_geo = str(value(_HKCU, r"Control Panel\International\Geo", "Nation", "") or "")
    return {
        "locked": wfp.is_locked(),
        "adapters": _adapters(),
        "timezone": _time_zone().removesuffix("_dstoff"),
        "geo_id": int(raw_geo) if raw_geo.isdigit() else -1,
        "culture": str(value(_HKCU, FORMATS_KEY, "LocaleName", "") or ""),
        "location_status": _location_status(),
    }


def _region_name(geo_id: int) -> str:
    return regions.name_of(geo_id) or str(value(_HKCU, r"Control Panel\International\Geo", "Name", "") or "")


def _formats() -> dict[str, str]:
    """How the user writes dates, numbers and money, with all own changes to the usual way of a country."""
    try:
        with winreg.OpenKey(_HKCU, FORMATS_KEY, 0, _ACCESS) as key:
            values = [winreg.EnumValue(key, index) for index in range(winreg.QueryInfoKey(key)[1])]
    except OSError:
        return {}
    return {name: text for name, text, kind in values if kind == winreg.REG_SZ}


def _time_zone() -> str:
    path = r"SYSTEM\CurrentControlSet\Control\TimeZoneInformation"
    name = str(value(_HKLM, path, "TimeZoneKeyName", "") or "").split("\0", 1)[0]
    return name + "_dstoff" if name and value(_HKLM, path, "DynamicDaylightTimeDisabled") == 1 else name


def _location_status() -> str:
    try:
        return "Running" if psutil.win_service_get("lfsvc").status() == "running" else "Stopped"
    except (psutil.Error, OSError):
        return "Unknown"


def _dns_policy_leftovers() -> int:
    path = _SERVICES + r"\Dnscache\Parameters\DnsPolicyConfig"
    return sum(value(_HKLM, rf"{path}\{key}", "Comment") == OTHER_NRPT_COMMENT for key in _subkeys(path))


def read_state() -> dict[str, Any]:
    """Everything :mod:`zeroleak.system.state` needs, except the IPv6 transition tunnels."""
    raw_geo = str(value(_HKCU, r"Control Panel\International\Geo", "Nation", "") or "")
    geo_id = int(raw_geo) if raw_geo.isdigit() else -1
    internet = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
    own_rules, other_rules = _count_rules()
    other_adapter = psutil.net_if_stats().get(OTHER_TUN_NAME)
    return {
        "adapters": _adapters(),
        "kill_switch": wfp.is_locked(),
        "firewall_profiles": _firewall_profiles(),
        "timezone": _time_zone(),
        "auto_timezone_start": value(_HKLM, _SERVICES + r"\tzautoupdate", "Start", -1),
        "geo_id": geo_id,
        "geo_name": _region_name(geo_id) if geo_id > 0 else "",
        "culture": str(value(_HKCU, FORMATS_KEY, "LocaleName", "") or ""),
        "formats": _formats(),
        "location_status": _location_status(),
        "location_start": _START_TYPES.get(value(_HKLM, _SERVICES + r"\lfsvc", "Start"), "Unknown"),
        "smart_name_policy": value(
            _HKLM, r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient", "DisableSmartNameResolution", -1
        ),
        "nrpt_leftovers": _dns_policy_leftovers(),
        "proxy_enabled": int(value(_HKCU, internet, "ProxyEnable", 0) or 0),
        "proxy_server": str(value(_HKCU, internet, "ProxyServer", "") or ""),
        "proxy_script": str(value(_HKCU, internet, "AutoConfigURL", "") or ""),
        "own_rules": own_rules,
        "other_rules": other_rules,
        "other_tunnel_up": bool(other_adapter and other_adapter.isup),
    }


def _gateway_address() -> str:
    """Default gateway of the first connected physical adapter."""
    for adapter in _adapters():
        if adapter["status"] != "Up":
            continue
        path = rf"{_SERVICES}\Tcpip\Parameters\Interfaces\{adapter['guid']}"
        for name in ("DhcpDefaultGateway", "DefaultGateway"):
            gateways = [g for g in (value(_HKLM, path, name) or []) if g and g != "0.0.0.0"]
            if gateways:
                return str(gateways[0])
    return ""


_network_cache: tuple[float, str] = (0.0, "")


def network_id() -> str:
    """Anonymous name of the current network: a hash of the router's hardware address.

    Lets the app remember which anti-filtering method worked at home, at work, and so on.
    """
    global _network_cache
    if _network_cache[1] and time.monotonic() - _network_cache[0] < 30:
        return _network_cache[1]
    gateway = _gateway_address()
    if not gateway:
        return "unknown"
    hardware = (ctypes.c_ubyte * 6)()
    length = ctypes.c_ulong(6)
    try:
        target = ctypes.c_ulong(int.from_bytes(socket.inet_aton(gateway), "little"))
        ctypes.windll.iphlpapi.SendARP(target, 0, ctypes.byref(hardware), ctypes.byref(length))
    except (OSError, AttributeError) as exc:
        log.debug("Router address is not available: %s", exc)
    _network_cache = (time.monotonic(), hashlib.sha256(gateway.encode() + bytes(hardware)).hexdigest()[:12])
    return _network_cache[1]
