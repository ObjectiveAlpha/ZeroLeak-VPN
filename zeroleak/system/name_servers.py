"""The DNS servers of the network adapters: what Windows really uses, and how to change it."""

from __future__ import annotations

import ipaddress
import logging
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Any

from ..constants import IKEV2_NAMES, OTHER_TUN_NAME, TUN_NAME
from ..errors import UserError
from . import direct, registry, uplink
from . import state as system_state
from .shell import powershell_json, powershell_steps, quote_list

log = logging.getLogger(__name__)

# Windows is asked what it uses, which also shows servers that a router announces over IPv6.
_READ_SCRIPT = r"""
$ErrorActionPreference = 'SilentlyContinue'
$skip = @@SKIP@@
$items = @(Get-NetAdapter | Where-Object { $_.Status -eq 'Up' -and $skip -notcontains $_.Name } | ForEach-Object {
    $v4 = @((Get-DnsClientServerAddress -InterfaceIndex $_.ifIndex -AddressFamily IPv4).ServerAddresses | ForEach-Object { [string]$_ })
    $v6 = @((Get-DnsClientServerAddress -InterfaceIndex $_.ifIndex -AddressFamily IPv6).ServerAddresses | ForEach-Object { [string]$_ })
    [pscustomobject]@{ guid = [string]$_.InterfaceGuid; name = [string]$_.Name; v4 = $v4; v6 = $v6 }
})
ConvertTo-Json -Depth 4 -Compress -InputObject ([pscustomobject]@{ adapters = $items })
"""
_PLACEHOLDERS = "fec0:"  # Windows shows these addresses when an adapter has no DNS over IPv6


@dataclass(frozen=True)
class ActiveDns:
    guid: str
    name: str
    v4: tuple[str, ...]
    v6: tuple[str, ...]

    @property
    def servers(self) -> tuple[str, ...]:
        return self.v4 + self.v6


def _addresses(items: Iterable[str]) -> tuple[str, ...]:
    return tuple(str(ipaddress.ip_address(item.partition("%")[0])) for item in items if not item.lower().startswith(_PLACEHOLDERS))


def read_active() -> list[ActiveDns]:
    """The servers that Windows uses at this moment, for every adapter that leads somewhere."""
    skip = quote_list([TUN_NAME, OTHER_TUN_NAME, *IKEV2_NAMES])
    data = powershell_json(_READ_SCRIPT.replace("@@SKIP@@", skip), label="read active DNS", timeout=40)
    if not isinstance(data, dict):
        raise UserError("Windows did not say which DNS servers it uses. Try again.", "dns_unreadable")
    way = uplink.find()
    found = []
    for item in data.get("adapters") or []:
        adapter = ActiveDns(str(item["guid"]).upper(), str(item["name"]), _addresses(item.get("v4") or []), _addresses(item.get("v6") or []))
        if adapter.servers or (way and way.name == adapter.name):
            found.append(adapter)
    return found


def split(servers: list[str]) -> tuple[list[str], list[str]]:
    """(IPv4, IPv6)"""
    return [s for s in servers if ":" not in s], [s for s in servers if ":" in s]


def give(adapters: list[dict[str, Any]], on_step: Callable[[str], None] | None = None) -> list[str]:
    """Set the fixed servers of these adapters and forget old answers. Without servers the router decides. Returns problems."""
    script = system_state.dns_script({"adapters": adapters}, registry.read_state())
    return powershell_steps(script, label="change DNS", on_step=on_step)


def give_at_shutdown(adapters: list[dict[str, Any]]) -> None:
    """The same with functions of Windows itself, because no other program starts any more."""
    for adapter in adapters:
        for family, version in (("static_v4", 4), ("static_v6", 6)):
            servers = system_state.fixed_dns(adapter) if version == 4 else system_state.split_dns(adapter.get("static_v6"))
            try:
                direct.set_dns(adapter["guid"], ",".join(servers), version=version)
            except OSError as exc:
                log.error("%s of %s was not restored: %s", family, adapter["name"], exc)
