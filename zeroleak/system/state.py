"""Read, restore and compare the Windows settings that the VPN is able to change.

A *state* is a plain dictionary so it can be stored as JSON. Adapters are identified by
their interface GUID, because interface indexes change after a reboot or driver update.
"""

from __future__ import annotations

import hashlib
import ipaddress
import logging
import re
import winreg
from typing import Any

from ..constants import (
    DEFAULT_TUN_MTU,
    OTHER_NRPT_COMMENT,
    TUNNEL_DNS_SERVERS,
)
from ..errors import UserError
from . import registry
from .shell import powershell_json, powershell_steps, quote, quote_list

log = logging.getLogger(__name__)

State = dict[str, Any]

_PROFILE_NAMES = ("Domain", "Private", "Public")
_PROFILE_ACTIONS = {"Allow", "Block", "NotConfigured"}
_PROFILE_ENABLED = {"True", "False", "NotConfigured"}
_SERVICE_START = {"Automatic", "Manual", "Disabled"}
_TEREDO_TYPES = {"Default", "Relay", "Client", "Server", "Disabled", "Automatic", "Enterpriseclient", "Natawareclient"}
_TRANSITION_STATES = {"Default", "Automatic", "Enabled", "Disabled"}
US_GEO_ID = 244
NEUTRAL_CULTURE = "en-US"  # used all over the world, so it fits every exit country
_TZAUTOUPDATE_KEY = r"HKLM:\SYSTEM\CurrentControlSet\Services\tzautoupdate"

DEFAULT_PROFILES: list[State] = [
    {"name": name, "enabled": "True", "inbound": "Block", "outbound": "Allow"} for name in _PROFILE_NAMES
]

_TRANSITION_SCRIPT = r"""
$ErrorActionPreference = 'SilentlyContinue'
ConvertTo-Json -Compress -InputObject ([pscustomobject]@{
    teredo = [string](Get-NetTeredoConfiguration).Type
    isatap = [string](Get-NetIsatapConfiguration).State
    sixtofour = [string](Get-Net6to4Configuration).State
})
"""

# Read once per start, while Windows is unchanged; only PowerShell knows these values.
_transition: State = {}


def read_transition_tunnels() -> None:
    """Remember the IPv6 transition settings for all backups of this run."""
    data = powershell_json(_TRANSITION_SCRIPT, label="read IPv6 transition tunnels", timeout=30)
    if isinstance(data, dict):
        _transition.update(data)


def capture() -> State:
    """Take a snapshot of every setting the VPN may change. Read-only and fast."""
    data = {**registry.read_state(), **_transition}
    if not data["timezone"]:
        raise UserError("Windows did not return its current network and region settings.", "capture_failed")
    log.debug("Captured state: %s", data)
    return data


def machine_id() -> str:
    """Anonymous identifier that ties a backup to the computer it was made on."""
    try:
        access = winreg.KEY_READ | winreg.KEY_WOW64_64KEY
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography", 0, access) as key:
            guid = str(winreg.QueryValueEx(key, "MachineGuid")[0])
    except OSError:
        guid = "unknown"
    return hashlib.sha256(guid.encode()).hexdigest()[:16]


# --------------------------------------------------------------------------- inspection


def _dns_items(raw: str | None) -> list[str]:
    return [item for item in re.split(r"[,\s]+", raw or "") if item]


def split_dns(raw: str | None) -> list[str]:
    """Parse a registry DNS list, dropping servers that only exist inside a tunnel."""
    servers: list[str] = []
    for item in _dns_items(raw):
        try:
            ipaddress.ip_address(item)
        except ValueError:
            continue
        if item not in TUNNEL_DNS_SERVERS and item not in servers:
            servers.append(item)
    return servers


def fixed_dns(adapter: State) -> list[str]:
    """DNS servers the user has really fixed.

    Some VPN apps write the router's automatic DNS back as fixed servers. When both lists are
    equal the adapter counts as automatic, so it keeps working in other networks.
    """
    servers = split_dns(adapter.get("static_v4"))
    return [] if servers and set(servers) == set(split_dns(adapter.get("dhcp_v4"))) else servers


def looks_spoofed(state: State) -> bool:
    """A disabled location service together with other settings that this app changes while it is connected.

    The region is often the country of the exit and says nothing alone. The United States do, and so does
    the neutral format together with the time zone service.
    """
    if state.get("location_start") != "Disabled":
        return False
    neutral = state.get("culture") == NEUTRAL_CULTURE and state.get("auto_timezone_start") == 4
    return int(state.get("geo_id") or -1) == US_GEO_ID or neutral


def has_tunnel_dns(adapter: State) -> bool:
    return any(item in TUNNEL_DNS_SERVERS for item in _dns_items(adapter.get("static_v4")))


def policy_blocks_outbound(state: State) -> bool:
    """The Windows Firewall refuses outgoing traffic by default: a choice of the user, or an old lock."""
    return any(p.get("outbound") == "Block" for p in state.get("firewall_profiles") or [])


def has_old_lock(state: State) -> bool:
    """A Kill Switch that consists of rules of the Windows Firewall."""
    return bool(state.get("own_rules")) and policy_blocks_outbound(state)


def is_outbound_blocked(state: State) -> bool:
    """Whether a Kill Switch of this app blocks the internet."""
    return bool(state.get("kill_switch")) or has_old_lock(state)


def find_taint(state: State) -> list[str]:
    """Reasons why a snapshot does not show the computer's normal, VPN-free settings."""
    reasons = []
    if state.get("other_tunnel_up"):
        reasons.append("Another copy of ZeroLeak was connected")
    if any(has_tunnel_dns(adapter) for adapter in state.get("adapters") or []):
        reasons.append("An adapter was still using VPN DNS")
    if is_outbound_blocked(state):
        reasons.append("The firewall was blocking outgoing traffic")
    if looks_spoofed(state):
        reasons.append("Region and location service look as if a VPN had changed them")
    if state.get("own_rules") or state.get("other_rules"):
        reasons.append("VPN firewall rules were present")
    return reasons


def optimal_mtu(state: State) -> int:
    """TUN MTU that fits inside the physical adapter without fragmentation."""
    active = [
        adapter
        for adapter in state.get("adapters") or []
        if adapter.get("status") == "Up" and 1280 <= int(adapter.get("mtu") or 0) <= 1500
    ]
    if not active:
        return DEFAULT_TUN_MTU
    return max(1280, min(int(adapter["mtu"]) for adapter in active) - 80)


def firewall_profiles(state: State) -> list[State]:
    """Validated firewall defaults; a snapshot of a locked firewall yields the Windows defaults."""
    profiles = [
        item
        for item in state.get("firewall_profiles") or []
        if item.get("name") in _PROFILE_NAMES
        and item.get("enabled") in _PROFILE_ENABLED
        and item.get("inbound") in _PROFILE_ACTIONS
        and item.get("outbound") in ("Allow", "NotConfigured")
    ]
    return profiles if len(profiles) == len(_PROFILE_NAMES) else DEFAULT_PROFILES


def with_home_profile(state: State, home: State) -> State:
    """Overlay the user's default location on top of a snapshot."""
    merged = dict(state)
    if home.get("timezone"):
        merged["timezone"] = home["timezone"]
    if int(home.get("geo_id") or -1) > 0:
        merged["geo_id"], merged["geo_name"] = int(home["geo_id"]), home.get("geo_name", "")
    if home.get("culture"):
        merged["culture"] = home["culture"]
    merged["location_start"] = "Manual" if home.get("location_service", True) else "Disabled"
    mode = home.get("dns_mode", "keep")
    if mode != "keep":
        servers = list(home.get("dns_servers") or []) if mode == "custom" else []
        v4 = ",".join(ip for ip in servers if ":" not in ip)
        v6 = ",".join(ip for ip in servers if ":" in ip)
        merged["adapters"] = [{**a, "static_v4": v4, "static_v6": v6} for a in state.get("adapters") or []]
    return merged


def lost_formats(state: State, current: State) -> dict[str, str]:
    """The user's own way to write dates and numbers, as far as Windows has another one now.

    ``Set-Culture`` only knows the usual way of a country, so it drops every change of the user.
    """
    own, now = state.get("formats") or {}, current.get("formats") or {}
    if own.get("LocaleName") != state.get("culture"):  # the default location has another format than the backup
        return {}
    return {name: text for name, text in own.items() if now.get(name) != text}


def compare(target: State, current: State) -> list[dict[str, str]]:
    """Settings that differ from the target, after a restore or during a diagnosis."""
    differences: list[dict[str, str]] = []

    def check(key: str, label: str, expected: Any, actual: Any) -> None:
        if expected != actual:
            differences.append(
                {"key": key, "label": label, "expected": str(expected or "—"), "actual": str(actual or "—")}
            )

    if target.get("timezone"):
        check("timezone", "Time zone", target["timezone"], current.get("timezone"))

    target_geo, current_geo = int(target.get("geo_id") or -1), int(current.get("geo_id") or -1)
    if target_geo > 0 and target_geo != current_geo:
        check(
            "region",
            "Home region",
            target.get("geo_name") or f"GeoID {target_geo}",
            current.get("geo_name") or f"GeoID {current_geo}",
        )
    if target.get("culture"):
        check("culture", "Regional format", target["culture"], current.get("culture"))
    if target.get("location_start") in _SERVICE_START:
        check("location", "Location service", target["location_start"], current.get("location_start"))

    live = {adapter.get("guid"): adapter for adapter in current.get("adapters") or []}
    for adapter in target.get("adapters") or []:
        now = live.get(adapter.get("guid"))
        if now is not None:
            expected = ", ".join(fixed_dns(adapter)) or "Automatic"
            leftover = [item for item in _dns_items(now.get("static_v4")) if item in TUNNEL_DNS_SERVERS]
            actual = ", ".join(leftover or fixed_dns(now)) or "Automatic"
            check("dns", f"DNS of {adapter.get('name')}", expected, actual)
    return differences


# --------------------------------------------------------------------------- restore

_DNS_LOOP = r"""
foreach ($a in @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $plan.ContainsKey([string]$_.InterfaceGuid) })) {
    Step "DNS of $($a.Name)" {
        $servers = @($plan[[string]$a.InterfaceGuid])
        Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ResetServerAddresses
        if ($servers.Count -gt 0) { Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ServerAddresses $servers }
    }
}
"""


def dns_script(state: State, current: State) -> str:
    """Give adapters their own DNS back: fixed servers when they had any, else automatic.

    Adapters that already have the right servers are left alone. An adapter that is not in
    the backup is only touched when it still uses the DNS of a tunnel.
    """
    saved = {adapter.get("guid"): adapter for adapter in state.get("adapters") or []}
    plan = []
    for adapter in current.get("adapters") or []:
        guid = str(adapter.get("guid") or "")
        target = saved.get(guid)
        if not re.fullmatch(r"\{[0-9A-Fa-f-]{36}\}", guid) or (target is None and not has_tunnel_dns(adapter)):
            continue
        wanted = fixed_dns(target) + split_dns(target.get("static_v6")) if target else []
        present = _dns_items(adapter.get("static_v4")) + _dns_items(adapter.get("static_v6"))
        if wanted != present:
            plan.append(f"$plan[{quote(guid)}] = {quote_list(wanted)}")
    flush = "Step 'DNS cache' { ipconfig.exe /flushdns | Out-Null; nbtstat.exe -R | Out-Null }\n"
    return ("$plan = @{}\n" + "\n".join(plan) + _DNS_LOOP if plan else "") + flush


def identity_script(state: State, only: set[str] | None = None) -> str:
    """Time zone, region, format, location sensor and IPv6 transition tunnels."""

    def wanted(name: str) -> bool:
        return only is None or name in only

    lines = []
    if wanted("region") and int(state.get("geo_id") or -1) > 0:
        lines.append(f"Step 'Home region' {{ Set-WinHomeLocation -GeoId {int(state['geo_id'])} }}")

    if wanted("culture") and re.fullmatch(r"[A-Za-z0-9-]{2,20}", str(state.get("culture") or "")):
        lines.append(f"Step 'Regional format' {{ Set-Culture -CultureInfo {quote(state['culture'])} }}")

    start = state.get("location_start")
    if wanted("location") and start in _SERVICE_START:
        lines.append(f"Step 'Location service' {{ Set-Service -Name 'lfsvc' -StartupType {start} }}")
        if state.get("location_status") == "Running" and start != "Disabled":
            lines.append("Step 'Location service start' { Start-Service -Name 'lfsvc' }")

    if wanted("timezone") and state.get("timezone"):
        lines.append(
            f"Step 'Time zone' {{ tzutil.exe /s {quote(state['timezone'])} | Out-Null; "
            "if ($LASTEXITCODE -ne 0) { throw \"tzutil exit code $LASTEXITCODE\" } }"
        )
        auto_start = int(state.get("auto_timezone_start", -1))
        if auto_start in (3, 4):
            lines.append(
                f"Step 'Automatic time zone' {{ Set-ItemProperty {quote(_TZAUTOUPDATE_KEY)} -Name Start -Value {auto_start} }}"
            )

    if wanted("transition"):
        teredo = state.get("teredo") if state.get("teredo") in _TEREDO_TYPES else "Default"
        isatap = state.get("isatap") if state.get("isatap") in _TRANSITION_STATES else "Default"
        sixtofour = state.get("sixtofour") if state.get("sixtofour") in _TRANSITION_STATES else "Default"
        lines += [
            f"Step 'Teredo' {{ Set-NetTeredoConfiguration -Type {teredo} }}",
            f"Step 'ISATAP' {{ Set-NetIsatapConfiguration -State {isatap} }}",
            f"Step '6to4' {{ Set-Net6to4Configuration -State {sixtofour} }}",
        ]
    if wanted("nrpt"):
        lines.append(
            "Step 'DNS policy rules' { Get-DnsClientNrptRule -ErrorAction SilentlyContinue | "
            f"Where-Object {{ $_.Comment -eq {quote(OTHER_NRPT_COMMENT)} }} | Remove-DnsClientNrptRule -Force }}"
        )
    return "\n".join(lines) + "\n"


def needed_identity_steps(state: State, current: State, *, transition: bool) -> set[str]:
    """Only what really differs, so a restore does not load modules for nothing."""
    needed = {item["key"] for item in compare(state, current)} & {"timezone", "region", "culture", "location"}
    if state.get("auto_timezone_start") != current.get("auto_timezone_start"):
        needed.add("timezone")
    if transition:
        needed.add("transition")
    if current.get("nrpt_leftovers"):
        needed.add("nrpt")
    return needed


def restore_identity(state: State, only: set[str]) -> list[str]:
    return powershell_steps(identity_script(state, only), label="restore " + "+".join(sorted(only)))


def restore_dns(state: State) -> list[str]:
    return powershell_steps(dns_script(state, registry.read_state()), label="restore DNS")
