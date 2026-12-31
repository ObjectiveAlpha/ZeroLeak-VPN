"""The Kill Switch: nothing leaves this computer outside the tunnel.

It consists of filters in the Windows Filtering Platform (:mod:`zeroleak.system.wfp`). They
decide before the Windows Firewall is asked, so its settings and the permissions of other
programs stay as they are, and locking takes a few milliseconds.

A lock can also consist of rules of the Windows Firewall. The last part of this module removes
such a lock when it is found at the start.
"""

from __future__ import annotations

import ipaddress
import logging
import sys
import time
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass

import psutil

from ..constants import FIREWALL_GROUP, TUN_DNS, TUN_NAME
from ..errors import ConnectError
from . import wfp
from .shell import powershell_steps, quote, quote_list
from .state import DEFAULT_PROFILES, State
from .wfp import ACCEPT_V4, ACCEPT_V6, CONNECT_V4, CONNECT_V6, Condition, Filter

log = logging.getLogger(__name__)

_TCP, _UDP, _ESP, _ICMPV6 = 6, 17, 50, 58
_OUT = (CONNECT_V4, CONNECT_V6)
_BOTH_WAYS = (CONNECT_V4, CONNECT_V6, ACCEPT_V4, ACCEPT_V6)

# The filter with the highest matching weight decides.
_ALWAYS, _TUNNEL, _NEEDED, _PORTS, _LOCAL_PROXY, _HOME, _REST = 15, 14, 13, 12, 11, 8, 0

_LOOKUP_SLOTS = range(224, 232)
_TUNNEL_SLOTS = range(232, 240)
_SERVER_SLOTS = range(240, 256)
_ADDRESSES_PER_FILTER = 100

_PRIVATE_V4 = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16")
_BROADCAST = "255.255.255.255/32"
_LINK_LOCAL_V6 = "fe80::/10"
# Printers, shared folders and the page of the router, including the search for them
_HOME_V4 = (*_PRIVATE_V4, "224.0.0.0/4", _BROADCAST)
_HOME_V6 = (_LINK_LOCAL_V6, "fc00::/7", "ff02::/16", "ff05::/16")

_DNS_PORTS = (53, 853)
_LOOKUP_PORTS = (*_DNS_PORTS, 443)
_NAME_PORTS = (137, 138, 5355)  # NetBIOS and LLMNR call names of websites into the local network
_STUN_PORTS = (3478, 3479, 5349, 5350, 19302, 19303, 19304, 19305)


@dataclass(frozen=True)
class LockPlan:
    """What may leave outside the tunnel, and what is refused."""

    cores: tuple[str, ...]  # the programs that carry the tunnel
    server_ips: tuple[str, ...] = ()  # this app may test them while everything is locked
    local_proxy: str = ""  # another proxy program on this computer that is used as the server
    everything: bool = True  # the Kill Switch; without it only the ports below are closed
    home_network: bool = True
    close_dns: bool = True
    close_names: bool = True
    close_stun: bool = True


def _own_exe() -> str:
    """The program file that Windows sees for this process."""
    try:
        return psutil.Process().exe() or sys.executable
    except (psutil.Error, OSError):
        return sys.executable


def _each(name: str, layers: Iterable[str], permit: bool, weight: int, *conditions: Condition, final: bool = False) -> list[Filter]:
    return [Filter(name, layer, permit, weight, conditions, final) for layer in layers]


def _address_service() -> list[Filter]:
    """DHCP and IPv6 neighbor discovery: without them the network adapter loses its address."""
    udp = wfp.protocol(_UDP)
    v4 = (udp, wfp.local_port(68), wfp.remote_port(67))
    v6 = (udp, wfp.local_port(546), wfp.remote_port(547))
    routers = [wfp.remote(network) for network in (_BROADCAST, *_PRIVATE_V4)]
    filters = [
        Filter("DHCP request", CONNECT_V4, True, _NEEDED, (*v4, *routers)),
        Filter("DHCP answer", ACCEPT_V4, True, _NEEDED, v4),
        Filter("DHCPv6 request", CONNECT_V6, True, _NEEDED, (*v6, wfp.remote("ff02::1:2/128"), wfp.remote("ff05::1:3/128"))),
        Filter("DHCPv6 answer", ACCEPT_V6, True, _NEEDED, (*v6, wfp.remote(_LINK_LOCAL_V6))),
    ]

    def neighbor(kind: int, layer: str, *remote: Condition) -> Filter:
        # For ICMP, Windows stores the type as local port and the code as remote port.
        conditions = (wfp.protocol(_ICMPV6), wfp.local_port(kind), wfp.remote_port(0), *remote)
        return Filter(f"IPv6 neighbor discovery {kind}", layer, True, _NEEDED, conditions)

    return [
        *filters,
        neighbor(133, CONNECT_V6, wfp.remote("ff02::2/128")),
        neighbor(134, ACCEPT_V6, wfp.remote(_LINK_LOCAL_V6)),
        *(neighbor(kind, layer) for kind in (135, 136) for layer in (CONNECT_V6, ACCEPT_V6)),
        neighbor(137, ACCEPT_V6, wfp.remote(_LINK_LOCAL_V6)),
    ]


def _server_filters(server_ips: Iterable[str]) -> dict[int, Filter]:
    """Only this app may reach the servers directly, to find out which of them answers."""
    own, filters, logins = wfp.program(_own_exe()), [], []
    ikev2 = (wfp.protocol(_UDP), *map(wfp.remote_port, (500, 4500)))  # sent by Windows itself, not by this app
    addresses = [ipaddress.ip_address(ip) for ip in dict.fromkeys(server_ips)]
    for version, layer in ((4, CONNECT_V4), (6, CONNECT_V6)):
        group = [wfp.remote(str(ip)) for ip in addresses if ip.version == version and not ip.is_loopback]
        for start in range(0, len(group), _ADDRESSES_PER_FILTER):
            part = group[start : start + _ADDRESSES_PER_FILTER]
            filters.append(Filter("Server check of this app", layer, True, _NEEDED, (own, *part)))
            logins.append(Filter("IKEv2 login", layer, True, _NEEDED, (*ikev2, *part)))
            logins.append(Filter("IKEv2 data", layer, True, _NEEDED, (wfp.protocol(_ESP), *part)))
    return dict(zip(_SERVER_SLOTS, filters + logins, strict=False))


def _lookup_filters(dns_servers: Iterable[str]) -> dict[int, Filter]:
    """Only this app may ask these DNS servers. The DNS of Windows, and so every other program, stays closed."""
    own, ports, filters = wfp.program(_own_exe()), [wfp.remote_port(port) for port in _LOOKUP_PORTS], []
    addresses = [ipaddress.ip_address(ip) for ip in dict.fromkeys(dns_servers)]
    for version, layer in ((4, CONNECT_V4), (6, CONNECT_V6)):
        if group := [wfp.remote(str(ip)) for ip in addresses if ip.version == version]:
            filters.append(Filter("Server lookup of this app", layer, True, _NEEDED, (own, *ports, *group)))
    return dict(zip(_LOOKUP_SLOTS, filters, strict=False))


def _tunnel_filters() -> dict[int, Filter]:
    luid = wfp.interface_luid(TUN_NAME)
    if not luid:
        raise ConnectError("Windows did not create the virtual network adapter in time.", "adapter_timeout")
    return dict(zip(_TUNNEL_SLOTS, _each("Tunnel", _BOTH_WAYS, True, _TUNNEL, wfp.interface(luid)), strict=False))


def build_filters(plan: LockPlan) -> dict[int, Filter]:
    """The lock without the tunnel, which is added when its adapter exists. Slot: filter."""
    filters = _each("Loopback", _BOTH_WAYS, True, _ALWAYS, wfp.loopback())
    for core in plan.cores:
        filters += _each("VPN core", _OUT, True, _ALWAYS, wfp.program(core), final=True)
        filters += _each("VPN core", (ACCEPT_V4, ACCEPT_V6), True, _ALWAYS, wfp.program(core))
    if plan.close_dns:
        filters += _each("DNS outside the tunnel", _OUT, False, _PORTS, *map(wfp.remote_port, _DNS_PORTS))
    if plan.close_names:
        filters += _each("Local name search", _OUT, False, _PORTS, wfp.protocol(_UDP), *map(wfp.remote_port, _NAME_PORTS))
    if plan.close_stun:
        filters += _each("WebRTC address search", _OUT, False, _PORTS, wfp.protocol(_UDP), *map(wfp.remote_port, _STUN_PORTS))
    placed: dict[int, Filter] = {}
    if plan.everything:
        placed.update(zip(wfp.BLOCK_SLOTS, _each("Everything else", _BOTH_WAYS, False, _REST), strict=True))
        placed.update(_server_filters(plan.server_ips))
        filters += _address_service()
        if plan.local_proxy:
            filters += _each("Local proxy program", _BOTH_WAYS, True, _LOCAL_PROXY, wfp.program(plan.local_proxy))
        if plan.home_network:
            for networks, layers in ((_HOME_V4, (CONNECT_V4, ACCEPT_V4)), (_HOME_V6, (CONNECT_V6, ACCEPT_V6))):
                filters += _each("Home network", layers, True, _HOME, *map(wfp.remote, networks))
    placed.update(enumerate(filters, start=wfp.BLOCK_SLOTS.stop))
    return placed


# --------------------------------------------------------------------------- locking


def _failure(exc: OSError) -> ConnectError:
    if isinstance(exc, wfp.WfpError) and exc.service_is_off:
        return ConnectError(
            "The Kill Switch needs the Windows service \"Base Filtering Engine\", which is switched off. "
            "Start it in the Windows app Services, then connect again.",
            "firewall_failed",
        )
    return ConnectError(f"The Kill Switch could not be enabled: {exc}", "firewall_failed")


def lock(plan: LockPlan, *, tunnel_is_up: bool = False) -> None:
    """Apply a plan in one step. A lock that is already there is replaced without a gap.

    The lock survives a crash and a restart of the computer until :func:`unlock` removes it.
    The closed ports alone (``everything=False``) are gone after a restart.
    """
    try:
        placed = build_filters(plan)
        if tunnel_is_up:
            placed |= _tunnel_filters()
        with wfp.Engine() as engine:
            engine.replace(wfp.SLOTS, placed, persistent=plan.everything)
            missing = set(placed) - engine.existing(placed)
    except OSError as exc:
        raise _failure(exc) from exc
    if missing:
        raise ConnectError("The Kill Switch could not be enabled: Windows dropped some of the filters.", "firewall_failed")
    log.info("Kill Switch: %s filters, %s", len(placed), "everything is locked" if plan.everything else "only ports are closed")


def _change(slots: range, filters: dict[int, Filter]) -> None:
    try:
        with wfp.Engine() as engine:
            engine.replace(slots, filters)
    except OSError as exc:
        raise _failure(exc) from exc


def revoke_tunnel() -> None:
    """After a drop: remove the tunnel exception so everything stays blocked."""
    try:
        _change(_TUNNEL_SLOTS, {})
    except ConnectError as exc:  # the adapter itself is gone, so nothing can use the exception
        log.warning("%s", exc)


def allow_servers(server_ips: Iterable[str]) -> None:
    """While locked: this app may try these servers, to find one that answers."""
    _change(_SERVER_SLOTS, _server_filters(server_ips))


@contextmanager
def lookup_allowed(dns_servers: Iterable[str]) -> Iterator[None]:
    """While locked: this app may look up its VPN servers, and only as long as that takes."""
    _change(_LOOKUP_SLOTS, _lookup_filters(dns_servers))
    try:
        yield
    finally:
        _change(_LOOKUP_SLOTS, {})


def unlock() -> list[str]:
    """Remove the Kill Switch. Returns problems."""
    try:
        with wfp.Engine() as engine:
            engine.clear()
    except OSError as exc:
        log.error("The Kill Switch cannot be removed: %s", exc)
        return [f"Kill Switch: {exc}"]
    log.info("Kill Switch removed")
    return []


# --------------------------------------------------------------------------- the virtual adapter


def _step(name: str, body: str) -> str:
    return "Step " + quote(name) + " { " + body + " }"


def attach_tunnel(
    core_pid: int,
    *,
    filtered: bool,
    pin_dns: bool,
    on_step: Callable[[str], None],
    timeout: float = 14.0,
) -> None:
    """Wait for the virtual adapter, let it through the lock and point DNS at it."""
    deadline = time.monotonic() + timeout
    while not ((adapter := psutil.net_if_stats().get(TUN_NAME)) and adapter.isup):
        if not psutil.pid_exists(core_pid):
            raise ConnectError(
                "The VPN core stopped while creating the network adapter. Its message is in Logs.", "core_exited"
            )
        if time.monotonic() > deadline:
            raise ConnectError("Windows did not create the virtual network adapter in time.", "adapter_timeout")
        time.sleep(0.2)
    if filtered:
        _change(_TUNNEL_SLOTS, _tunnel_filters())

    tunnel = quote(TUN_NAME)
    lines = [
        _step(
            "Adapter options",
            f"Set-NetIPInterface -InterfaceAlias {tunnel} -DadTransmits 0 -RouterDiscovery Disabled -InterfaceMetric 1",
        )
    ]
    if pin_dns:
        lines.append(
            "foreach ($a in @(Get-NetAdapter | Where-Object { $_.Name -ne " + tunnel + " -and $_.Status -eq 'Up' })) "
            '{ Step "Pin DNS of $($a.Name)" { Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex '
            "-ServerAddresses " + quote(TUN_DNS) + " } }"
        )
    lines.append(_step("DNS cache", "ipconfig.exe /flushdns | Out-Null; nbtstat.exe -R | Out-Null"))
    powershell_steps("\n".join(lines), label="attach tunnel", on_step=on_step)


# --------------------------------------------------------------------------- a lock made with the Windows Firewall


def remove_old_lock(profiles: list[State] | None = None) -> list[str]:
    """Delete the rules of such a lock and give the Windows Firewall its defaults back."""
    lines = [
        _step(
            "Remove VPN rules",
            f"Get-NetFirewallRule -Group {quote(FIREWALL_GROUP)} -ErrorAction SilentlyContinue | Remove-NetFirewallRule",
        )
    ]
    for item in profiles or DEFAULT_PROFILES:
        lines.append(
            _step(
                f"Firewall profile {item['name']}",
                f"Set-NetFirewallProfile -Name {item['name']} -Enabled {item['enabled']} "
                f"-DefaultInboundAction {item['inbound']} -DefaultOutboundAction {item['outbound']}",
            )
        )
    errors = powershell_steps("\n".join(lines) + "\n", label="remove a lock of the Windows Firewall")
    log.info("A lock of the Windows Firewall was removed%s", " with errors" if errors else "")
    return errors


def resume_rules(names: list[str]) -> list[str]:
    """Switch rules of other programs back on that a strict lock has paused."""
    if not names:
        return []
    script = (
        f"$names = {quote_list(names)}\n"
        "for ($i = 0; $i -lt $names.Count; $i += 40) {\n"
        "  $part = @($names[$i..([Math]::Min($i + 39, $names.Count - 1))])\n"
        '  Step "Firewall rules of other programs" { Enable-NetFirewallRule -Name $part -ErrorAction SilentlyContinue }\n'
        "}\n"
    )
    return powershell_steps(script, label=f"resume {len(names)} other rules", timeout=180)


def remove_other_rules(prefix: str) -> list[str]:
    return powershell_steps(
        _step(
            "Remove leftover VPN rules",
            f"Get-NetFirewallRule -DisplayName {quote(prefix + '*')} -ErrorAction SilentlyContinue | Remove-NetFirewallRule",
        ),
        label="remove leftover VPN rules",
    )
