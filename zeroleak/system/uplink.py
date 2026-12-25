"""The network adapter that leads to the internet outside the tunnel.

While the VPN is on, Windows sends every connection into the virtual adapter. Two parts of the
app have to go around it: the test of other servers, and the second core that carries XHTTP
servers. Both ask here for the real adapter.
"""

from __future__ import annotations

import ctypes
import logging
import socket
from ctypes import wintypes
from dataclasses import dataclass
from typing import Any

from ..constants import IKEV2_NAMES, OTHER_TUN_NAME, TUN_NAME

log = logging.getLogger(__name__)

_BUFFER_TOO_SMALL = 122
_ALIAS_LENGTH = 257


@dataclass(frozen=True)
class Uplink:
    name: str  # as Windows shows it, for example "Wi-Fi"
    address: str  # its IPv4 address


class _Route(ctypes.Structure):  # MIB_IPFORWARDROW
    _fields_ = [
        (name, wintypes.DWORD)
        for name in (
            "destination", "mask", "policy", "next_hop", "index", "kind", "protocol", "age", "next_hop_as",
            "metric", "metric2", "metric3", "metric4", "metric5",
        )
    ]  # fmt: skip


class _Address(ctypes.Structure):  # MIB_IPADDRROW
    _fields_ = [
        ("address", wintypes.DWORD),
        ("index", wintypes.DWORD),
        ("mask", wintypes.DWORD),
        ("broadcast", wintypes.DWORD),
        ("reassembly", wintypes.DWORD),
        ("unused", wintypes.USHORT),
        ("kind", wintypes.USHORT),
    ]


def _table(function: str, row: type[ctypes.Structure]) -> list[Any]:
    """Read one of the network tables of Windows."""
    reader = getattr(ctypes.WinDLL("iphlpapi"), function)
    reader.argtypes, reader.restype = [ctypes.c_void_p, ctypes.POINTER(wintypes.ULONG), wintypes.BOOL], wintypes.DWORD
    size = wintypes.ULONG(0)
    result = reader(None, ctypes.byref(size), False)
    for _ in range(3):  # the table can grow between two calls
        if result != _BUFFER_TOO_SMALL:
            break
        buffer = ctypes.create_string_buffer(size.value)
        result = reader(buffer, ctypes.byref(size), False)
        if result == 0:
            count = wintypes.DWORD.from_buffer(buffer).value
            return list((row * count).from_buffer(buffer, ctypes.sizeof(wintypes.DWORD)))
    if result:
        log.debug("%s failed with code %s", function, result)
    return []


def _name_of(index: int) -> str:
    library = ctypes.WinDLL("iphlpapi")
    luid = ctypes.c_uint64()
    if library.ConvertInterfaceIndexToLuid(wintypes.DWORD(index), ctypes.byref(luid)):
        return ""
    name = ctypes.create_unicode_buffer(_ALIAS_LENGTH)
    failed = library.ConvertInterfaceLuidToAlias(ctypes.byref(luid), name, ctypes.c_size_t(_ALIAS_LENGTH))
    return "" if failed else name.value


def _dotted(value: int) -> str:
    return socket.inet_ntoa(value.to_bytes(4, "little"))


def find() -> Uplink | None:
    """The adapter with the best way to the internet, or None when this computer is offline."""
    try:
        addresses = {row.index: _dotted(row.address) for row in _table("GetIpAddrTable", _Address) if row.address}
        ways = [row for row in _table("GetIpForwardTable", _Route) if row.destination == 0 and row.mask == 0]
        for way in sorted(ways, key=lambda row: row.metric):
            name = _name_of(way.index)
            if name and name not in (TUN_NAME, OTHER_TUN_NAME, *IKEV2_NAMES) and way.index in addresses:
                return Uplink(name, addresses[way.index])
    except OSError as exc:
        log.warning("The network adapters cannot be read: %s", exc)
    return None
