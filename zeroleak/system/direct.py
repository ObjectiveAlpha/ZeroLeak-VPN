"""Change Windows settings with functions of Windows itself, without PowerShell.

While the computer shuts down, Windows starts no other program any more. This is how the
settings go back at that time. Otherwise PowerShell does it, see :mod:`zeroleak.system.state`.
"""

from __future__ import annotations

import ctypes
import logging
import winreg
from collections.abc import Callable
from ctypes import wintypes
from typing import Any

from . import state as system_state
from .registry import FORMATS_KEY
from .wfp import Guid

log = logging.getLogger(__name__)

_NAME_SERVER, _FOR_IPV6 = 0x2, 0x1
_NO_MORE_ITEMS = 259
_NO_CHANGE = 0xFFFFFFFF
_SERVICE_START = {"Automatic": 2, "Manual": 3, "Disabled": 4}


class _DnsSettings(ctypes.Structure):
    """DNS_INTERFACE_SETTINGS, version 1."""

    _fields_ = (
        ("version", wintypes.ULONG), ("flags", ctypes.c_ulonglong), ("domain", wintypes.LPWSTR), ("name_server", wintypes.LPWSTR),
        ("search_list", wintypes.LPWSTR), ("registration", wintypes.ULONG), ("register_name", wintypes.ULONG),
        ("llmnr", wintypes.ULONG), ("query_name", wintypes.ULONG), ("profile_name_server", wintypes.LPWSTR),
    )  # fmt: skip


class _TimeZone(ctypes.Structure):
    """DYNAMIC_TIME_ZONE_INFORMATION."""

    _fields_ = (
        ("bias", wintypes.LONG),
        ("standard_name", wintypes.WCHAR * 32), ("standard_date", wintypes.WORD * 8), ("standard_bias", wintypes.LONG),
        ("daylight_name", wintypes.WCHAR * 32), ("daylight_date", wintypes.WORD * 8), ("daylight_bias", wintypes.LONG),
        ("key", wintypes.WCHAR * 128), ("daylight_disabled", wintypes.BOOLEAN),
    )  # fmt: skip


class _Privilege(ctypes.Structure):
    """TOKEN_PRIVILEGES with one entry."""

    _fields_ = (("count", wintypes.DWORD), ("luid_low", wintypes.DWORD), ("luid_high", wintypes.LONG), ("attributes", wintypes.DWORD))


_user32 = ctypes.WinDLL("user32", use_last_error=True)
_kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
_advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
_iphlpapi = ctypes.WinDLL("iphlpapi")
_user32.SendMessageTimeoutW.argtypes = (
    wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPCWSTR, wintypes.UINT, wintypes.UINT, ctypes.c_void_p,
)  # fmt: skip
_kernel32.GetCurrentProcess.restype = wintypes.HANDLE
_kernel32.CloseHandle.argtypes = (wintypes.HANDLE,)
_advapi32.OpenProcessToken.argtypes = (wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE))
_advapi32.LookupPrivilegeValueW.argtypes = (wintypes.LPCWSTR, wintypes.LPCWSTR, ctypes.c_void_p)
_advapi32.AdjustTokenPrivileges.argtypes = (
    wintypes.HANDLE, wintypes.BOOL, ctypes.POINTER(_Privilege), wintypes.DWORD, ctypes.c_void_p, ctypes.c_void_p,
)  # fmt: skip
_advapi32.OpenSCManagerW.argtypes = (wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD)
_advapi32.OpenSCManagerW.restype = wintypes.HANDLE
_advapi32.OpenServiceW.argtypes = (wintypes.HANDLE, wintypes.LPCWSTR, wintypes.DWORD)
_advapi32.OpenServiceW.restype = wintypes.HANDLE
_advapi32.CloseServiceHandle.argtypes = (wintypes.HANDLE,)
_advapi32.ChangeServiceConfigW.argtypes = (
    wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD, wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR,
    ctypes.c_void_p, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.LPCWSTR,
)  # fmt: skip


def _checked(result: Any) -> Any:
    """Many functions of Windows return 0 when they fail."""
    if not result:
        raise ctypes.WinError(ctypes.get_last_error())
    return result


# --------------------------------------------------------------------------- single settings


def set_dns(guid: str, servers: str, *, version: int = 4) -> None:
    """The fixed servers of an adapter for one version of IP, with commas. An empty text: whatever the router says."""
    if function := getattr(_iphlpapi, "SetInterfaceDnsSettings", None):
        function.argtypes = (Guid, ctypes.POINTER(_DnsSettings))
        flags = _NAME_SERVER | (_FOR_IPV6 if version == 6 else 0)
        if code := function(Guid.parse(guid), _DnsSettings(version=1, flags=flags, name_server=servers)):
            raise ctypes.WinError(code)
        return
    service = "Tcpip6" if version == 6 else "Tcpip"
    path = rf"SYSTEM\CurrentControlSet\Services\{service}\Parameters\Interfaces\{guid}"  # Windows 10 before 2004
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path, 0, winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY) as key:
        winreg.SetValueEx(key, "NameServer", 0, winreg.REG_SZ, servers)


def find_time_zone(name: str) -> _TimeZone | None:
    zone, index = _TimeZone(), 0
    while (code := _advapi32.EnumDynamicTimeZoneInformation(index, ctypes.byref(zone))) == 0:
        if zone.key == name:
            return zone
        index += 1
    if code != _NO_MORE_ITEMS:
        raise ctypes.WinError(code)
    return None


def _allow_time_zone_change() -> None:
    """Every user has this privilege, but it is off until a program asks for it."""
    token, wanted = wintypes.HANDLE(), _Privilege(count=1, attributes=0x2)
    _checked(_advapi32.OpenProcessToken(_kernel32.GetCurrentProcess(), 0x20, ctypes.byref(token)))
    try:
        _advapi32.LookupPrivilegeValueW(None, "SeTimeZonePrivilege", ctypes.addressof(wanted) + _Privilege.luid_low.offset)
        _advapi32.AdjustTokenPrivileges(token, False, ctypes.byref(wanted), 0, None, None)
    finally:
        _kernel32.CloseHandle(token)


def set_time_zone(name: str) -> None:
    """``name`` as in the registry, with ``_dstoff`` at its end when the clock is not changed in summer."""
    zone = find_time_zone(name.removesuffix("_dstoff"))
    if zone is None:
        raise OSError(f"Windows knows no time zone '{name}'")
    zone.daylight_disabled = name.endswith("_dstoff")
    _allow_time_zone_change()
    _checked(_kernel32.SetDynamicTimeZoneInformation(ctypes.byref(zone)))


def set_automatic_time_zone(start: int) -> None:
    """3: Windows may choose the time zone from the location. 4: it may not."""
    path = r"SYSTEM\CurrentControlSet\Services\tzautoupdate"
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path, 0, winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY) as key:
        winreg.SetValueEx(key, "Start", 0, winreg.REG_DWORD, start)


def set_region(geo_id: int) -> None:
    _checked(_kernel32.SetUserGeoID(geo_id))


def set_formats(values: dict[str, str]) -> None:
    """How the user writes dates, numbers and money. The names are those of the registry."""
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, FORMATS_KEY, 0, winreg.KEY_SET_VALUE) as key:
        for name, text in values.items():
            winreg.SetValueEx(key, name, 0, winreg.REG_SZ, text)


def announce_formats() -> None:
    """Tell open programs that the formats have changed."""
    everybody, setting_changed, skip_hung_programs = 0xFFFF, 0x1A, 0x2
    _user32.SendMessageTimeoutW(everybody, setting_changed, 0, "intl", skip_hung_programs, 1000, None)


def set_service_start(name: str, start: str) -> None:
    """``start`` is Automatic, Manual or Disabled."""
    manager = _checked(_advapi32.OpenSCManagerW(None, None, 0x1))
    try:
        service = _checked(_advapi32.OpenServiceW(manager, name, 0x2))
        try:
            unchanged = (None,) * 7
            _checked(_advapi32.ChangeServiceConfigW(service, _NO_CHANGE, _SERVICE_START[start], _NO_CHANGE, *unchanged))
        finally:
            _advapi32.CloseServiceHandle(service)
    finally:
        _advapi32.CloseServiceHandle(manager)


# --------------------------------------------------------------------------- all of them


def restore(state: dict[str, Any], current: dict[str, Any]) -> list[str]:
    """Bring everything that the VPN changes from ``current`` to ``state``. Returns problems."""
    problems = []

    def attempt(name: str, action: Callable[..., None], *values: Any) -> None:
        try:
            action(*values)
            log.info("Restored without PowerShell: %s", name)
        except OSError as exc:
            log.error("Not restored without PowerShell: %s: %s", name, exc)
            problems.append(f"{name}: {exc}")

    def differs(key: str) -> bool:
        return state.get(key) != current.get(key)

    saved = {adapter.get("guid"): adapter for adapter in state.get("adapters") or []}
    for adapter in current.get("adapters") or []:
        if system_state.has_tunnel_dns(adapter):
            servers = system_state.fixed_dns(saved.get(adapter["guid"]) or {})
            attempt(f"DNS of {adapter['name']}", set_dns, adapter["guid"], ",".join(servers))
    if state.get("timezone") and differs("timezone"):
        attempt("Time zone", set_time_zone, state["timezone"])
    if state.get("auto_timezone_start") in (3, 4) and differs("auto_timezone_start"):
        attempt("Automatic time zone", set_automatic_time_zone, state["auto_timezone_start"])
    if int(state.get("geo_id") or -1) > 0 and differs("geo_id"):
        attempt("Home region", set_region, int(state["geo_id"]))
    if formats := system_state.lost_formats(state, current):
        attempt("Regional format", set_formats, formats)
    if state.get("location_start") in _SERVICE_START and differs("location_start"):
        attempt("Location service", set_service_start, "lfsvc", state["location_start"])
    return problems
