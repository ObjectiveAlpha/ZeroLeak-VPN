"""Build sing-box configurations. Pure functions without side effects."""

from __future__ import annotations

import copy
import hashlib
import ipaddress
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from ..constants import TUN_IPV4_CIDR, TUN_IPV6_CIDR, TUN_NAME
from ..paths import TAILSCALE_DIR
from . import live_rules, tactics
from .tactics import ENDPOINT_TYPES, IKEV2, OPENCONNECT, OPENVPN, TAILSCALE, WIREGUARD, Tactic

PROXY_TAG = "proxy-out"
DIRECT_TAG = "direct"

SINK_TAG = "blocked"

_VIA_TAG = "via"
_DNS_TAG = "remote-dns"
_NAMES_TAG = "server-names"

_NEEDS_VERSION = {OPENVPN: (1, 14), OPENCONNECT: (1, 14), TAILSCALE: (1, 14), "snell": (1, 14), "naive": (1, 13), "anytls": (1, 12)}

Version = tuple[int, int]


@dataclass(frozen=True)
class TunnelOptions:
    version: Version
    mtu: int
    clash_port: int
    clash_secret: str
    is_local_proxy: bool = False
    local_proxy_exe: str | None = None
    direct_apps: list[str] = field(default_factory=list)
    direct_domains: list[str] = field(default_factory=list)
    direct_cidrs: list[str] = field(default_factory=list)
    block_lists: list[Path] = field(default_factory=list)
    block_exceptions: list[str] = field(default_factory=list)
    sink_port: int = 0
    core_exes: tuple[str, ...] = ()  # their test connections must not run through the tunnel a second time
    live: bool = False  # direct rules come from files that the core reloads by itself


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def prepare_outbound(
    outbound: dict[str, Any], *, version: Version, tactic: Tactic, server_ip: str | None = None
) -> dict[str, Any]:
    """Copy an outbound, pin it to a resolved IP and apply an anti-filtering tactic."""
    result = copy.deepcopy(outbound)
    result["tag"] = PROXY_TAG
    if version < _NEEDS_VERSION.get(result["type"], (0, 0)):
        raise ValueError("The installed VPN core is too old for this server. Replace it in Settings.")
    if result["type"] == IKEV2:
        result["address"] = server_ip or result["server"]
        return result
    if result["type"] in ENDPOINT_TYPES:
        _pin_endpoint(result, server_ip)
        return result
    original_host = str(result.get("server") or "")
    if server_ip:
        result["server"] = server_ip
        if "via" in result:
            result["via"]["server"] = server_ip
        if not _is_ip(original_host):
            _keep_host_header(result, original_host)
    tactics.apply(result, tactic, version)
    return result


def _pin_endpoint(outbound: dict[str, Any], server_ip: str | None) -> None:
    kind = outbound["type"]
    if kind == TAILSCALE:
        # The computer stays the same one in the user's network, also after a restart.
        folder = hashlib.sha256(outbound["auth_key"].encode()).hexdigest()[:16]
        outbound["state_directory"] = str(TAILSCALE_DIR / folder)
    if kind in (OPENCONNECT, TAILSCALE):  # they need the name, so the core learns its address
        host = urlsplit(outbound["server" if kind == OPENCONNECT else "control_url"]).hostname or ""
        if server_ip and not _is_ip(host):
            outbound["names"] = {host: [server_ip]}
            outbound["domain_resolver"] = _NAMES_TAG
        return
    if server_ip and outbound["type"] == WIREGUARD:
        outbound["peers"][0]["address"] = server_ip
    elif server_ip:
        for remote in outbound["servers"]:  # different ports of one server
            remote["server"] = server_ip


def _place(prepared: dict[str, Any]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """(the parts of the core's configuration for this server, DNS servers it needs)"""
    outbound = {key: value for key, value in prepared.items() if key not in ("via", "names")}
    if outbound["type"] == IKEV2:
        adapter = {"type": "direct", "tag": PROXY_TAG, "bind_interface": prepared["interface"], "domain_resolver": _DNS_TAG}
        return {"outbounds": [adapter]}, []
    if outbound["type"] in ENDPOINT_TYPES:
        names = [{"type": "hosts", "tag": _NAMES_TAG, "predefined": prepared["names"]}] if "names" in prepared else []
        return {"endpoints": [outbound], "outbounds": []}, names
    if "via" in prepared:
        outbound["detour"] = _VIA_TAG
        return {"outbounds": [outbound, {**prepared["via"], "tag": _VIA_TAG}]}, []
    return {"outbounds": [outbound]}, []


def _network(address: str) -> str:
    return str(ipaddress.ip_network(address))


def _keep_host_header(outbound: dict[str, Any], host: str) -> None:
    """Once the server is an IP, transports over HTTP need the name as Host header."""
    transport = outbound.get("transport")
    if not isinstance(transport, dict):
        return
    name = (outbound.get("tls") or {}).get("server_name") or host
    if transport.get("type") == "ws":
        transport.setdefault("headers", {}).setdefault("Host", name)
    elif transport.get("type") in ("httpupgrade", "xhttp") and not transport.get("host"):
        transport["host"] = name


def build_tunnel_config(outbound: dict[str, Any], options: TunnelOptions) -> dict[str, Any]:
    """The system-wide TUN configuration."""
    modern = options.version >= (1, 12)

    def direct(match: dict[str, Any]) -> dict[str, Any]:
        rule = {**match, "outbound": DIRECT_TAG}
        return {**rule, "action": "route"} if modern else rule

    rules: list[dict[str, Any]] = []
    if options.local_proxy_exe:
        rules.append(direct({"process_path": [options.local_proxy_exe]}))
    if options.core_exes:
        rules.append(direct({"process_path": list(options.core_exes)}))
    if modern:
        rules.append({"action": "sniff"})
    if options.live:
        rules.append(direct({"rule_set": [live_rules.APPS]}))
    elif options.direct_apps:
        rules.append(direct({"process_path": options.direct_apps}))
    if modern:
        rules.append(
            {
                "type": "logical",
                "mode": "or",
                "rules": [{"protocol": "dns"}, {"port": 53}],
                "action": "hijack-dns",
            }
        )
    else:
        rules.append({"protocol": "dns", "outbound": "dns-out"})
    rules.append(direct({"ip_is_private": True}))
    list_tags = [path.stem for path in options.block_lists] if modern and options.sink_port else []
    if list_tags:
        allowed = {"rule_set": [live_rules.EXCEPTIONS]} if options.live else {"domain_suffix": options.block_exceptions}
        rules += _block_rules(list_tags, allowed if options.live or options.block_exceptions else {})
    if options.live:
        rules.append(direct({"rule_set": [live_rules.SITES]}))
    else:
        if options.direct_domains:
            rules.append(direct({"domain_suffix": options.direct_domains}))
        if options.direct_cidrs:
            rules.append(direct({"ip_cidr": options.direct_cidrs}))

    if modern:
        dns_server = {
            "tag": _DNS_TAG,
            "type": "https",
            "server": "1.1.1.1",
            "server_port": 443,
            "path": "/dns-query",
            "detour": PROXY_TAG,
        }
    else:
        dns_server = {"tag": _DNS_TAG, "address": "https://1.1.1.1/dns-query", "detour": PROXY_TAG}

    server, names = _place(outbound)
    outbounds = [*server["outbounds"], {"type": "direct", "tag": DIRECT_TAG}]
    if not modern:
        outbounds.append({"type": "dns", "tag": "dns-out"})
    route: dict[str, Any] = {
        "auto_detect_interface": True,
        **({"default_domain_resolver": _DNS_TAG} if names else {}),  # needed as soon as there are two DNS servers
        "find_process": True,
        "rules": rules,
        "final": PROXY_TAG,
    }
    if list_tags:
        outbounds.append(
            {"type": "socks", "tag": SINK_TAG, "server": "127.0.0.1", "server_port": options.sink_port, "version": "5"}
        )
    rule_sets = live_rules.rule_sets() if options.live else []
    if list_tags:
        rule_sets += [{"type": "local", "tag": path.stem, "format": "binary", "path": str(path)} for path in options.block_lists]
    if rule_sets:
        route["rule_set"] = rule_sets

    return {
        "log": {"level": "warn", "timestamp": False},
        "dns": {"servers": [dns_server, *names], "strategy": "ipv4_only", "final": _DNS_TAG},
        "inbounds": [
            {
                "type": "tun",
                "tag": "tun-in",
                "interface_name": TUN_NAME,
                "address": [TUN_IPV4_CIDR, TUN_IPV6_CIDR],
                "mtu": min(options.mtu, outbound.get("mtu", options.mtu)),
                "auto_route": True,
                **({"route_exclude_address": [_network(outbound["address"])]} if outbound["type"] == IKEV2 else {}),
                "strict_route": not options.is_local_proxy,
                "stack": "gvisor",
            }
        ],
        **server,
        "outbounds": outbounds,
        "route": route,
        "experimental": {
            "clash_api": {
                "external_controller": f"127.0.0.1:{options.clash_port}",
                "secret": options.clash_secret,
            }
        },
    }


def _block_rules(list_tags: list[str], allowed: dict[str, Any]) -> list[dict[str, Any]]:
    """Refuse UDP right away; send TCP to the local sink, which counts and closes it."""

    def rule(network: str, action: dict[str, Any]) -> dict[str, Any]:
        conditions: list[dict[str, Any]] = [{"rule_set": list_tags}, {"network": network}]
        if allowed:
            conditions.append({**allowed, "invert": True})
        return {"type": "logical", "mode": "and", "rules": conditions, **action}

    return [rule("udp", {"action": "reject"}), rule("tcp", {"action": "route", "outbound": SINK_TAG})]


def build_probe_config(outbound: dict[str, Any], listen_port: int) -> dict[str, Any]:
    """A loopback SOCKS5 listener that forwards through one server, for speed tests."""
    # These servers take addresses, not names. The names are looked up at the other end too, because
    # the provider may answer wrongly and the Kill Switch closes the DNS of Windows.
    names = {"type": "https", "tag": _DNS_TAG, "server": "1.1.1.1", "detour": PROXY_TAG}
    server, own_names = _place(outbound)
    if outbound["type"] in (*ENDPOINT_TYPES, IKEV2):
        extra = {"dns": {"servers": [names, *own_names], "final": _DNS_TAG, "strategy": "ipv4_only"}, "route": {"final": PROXY_TAG}}
    else:
        extra = {}
    return {
        "log": {"level": "error"},
        **extra,
        "inbounds": [{"type": "socks", "tag": "probe", "listen": "127.0.0.1", "listen_port": listen_port}],
        **server,
    }
