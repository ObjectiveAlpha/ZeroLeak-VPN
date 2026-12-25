"""A second core for servers that sing-box does not understand: the XHTTP transport.

Xray connects to the server and offers it to sing-box as a SOCKS5 proxy on this computer. The
tunnel, the routes and the block lists stay with sing-box. Its sockets are tied to the real
network adapter, so they never run into the tunnel that they carry.

The outbounds have the format of sing-box plus the part ``xray``, see
:func:`zeroleak.core.links._for_xray`. Pure functions without side effects.
"""

from __future__ import annotations

import copy
import ipaddress
from collections.abc import Callable
from typing import Any

from .config import PROXY_TAG

Outbound = dict[str, Any]
Resolve = Callable[[str], str]

_USER = "zeroleak"
_LOCAL = "127.0.0.1"
_VMESS_CIPHERS = ("aes-128-gcm", "chacha20-poly1305")

# The same tricks as in zeroleak.core.tactics: many small TLS records in one packet, or the
# first message in many small packets.
_SPLIT_RECORDS = {"packets": "tlshello", "length": "100-200", "delay": 0}
_SPLIT_PACKETS = {"packets": "1-1", "length": "10-30", "delay": "2-5"}


def needed_for(outbound: Outbound) -> bool:
    return "xray" in outbound


def front(port: int, password: str) -> Outbound:
    """The outbound with which sing-box reaches Xray."""
    return {
        "type": "socks",
        "tag": PROXY_TAG,
        "server": _LOCAL,
        "server_port": port,
        "version": "5",
        "username": _USER,
        "password": password,
    }


def _is_public(address: str) -> bool:
    try:
        return ipaddress.ip_address(address).is_global
    except ValueError:
        return True  # a name


def _account(outbound: Outbound) -> tuple[str, dict[str, Any]]:
    """(protocol, its settings)"""
    kind, options = outbound["type"], outbound["xray"]
    server = {"address": outbound["server"], "port": outbound["server_port"]}
    if kind == "vless":
        account = {**server, "id": outbound["uuid"], "encryption": options.get("encryption") or "none"}
        return kind, account | ({"flow": options["flow"]} if options.get("flow") else {})
    if kind == "vmess":
        cipher = outbound.get("security")  # the server accepts any, and Xray refuses the ones without protection
        return kind, {**server, "id": outbound["uuid"], "security": cipher if cipher in _VMESS_CIPHERS else "auto"}
    if kind == "trojan":
        return kind, {**server, "password": outbound["password"]}
    raise ValueError(f"XHTTP is not possible with {kind}.")


def _security(outbound: Outbound) -> dict[str, Any]:
    tls, options = outbound.get("tls"), outbound["xray"]
    if not tls:
        return {"security": "none"}
    settings: dict[str, Any] = {"serverName": tls["server_name"]}
    if fingerprint := (tls.get("utls") or {}).get("fingerprint"):
        settings["fingerprint"] = fingerprint
    if reality := tls.get("reality"):
        settings |= {"publicKey": reality["public_key"], "shortId": reality.get("short_id") or ""}
        settings |= {key: options[key] for key in ("spiderX", "mldsa65Verify") if options.get(key)}
        return {"security": "reality", "realitySettings": settings}
    if tls.get("alpn"):
        settings["alpn"] = tls["alpn"]
    settings |= {
        key: options[key] for key in ("pinnedPeerCertSha256", "verifyPeerCertByName", "echConfigList") if options.get(key)
    }
    return {"security": "tls", "tlsSettings": settings}


def _second_way(download: dict[str, Any], adapter: str, resolve: Resolve) -> dict[str, Any]:
    """Some links fetch the answers from another address. It is looked up now, because later this
    would need the tunnel that is being built."""
    way = copy.deepcopy(download)
    name = str(way.get("address") or "")
    try:
        ipaddress.ip_address(name)
    except ValueError:
        way["address"] = resolve(name)
        if way.get("security") == "tls":
            way["tlsSettings"] = {"serverName": name, **(way.get("tlsSettings") or {})}
        elif way.get("security") != "reality":
            way["xhttpSettings"] = {"host": name, **(way.get("xhttpSettings") or {})}
    if isinstance(way.get("tlsSettings"), dict):
        way["tlsSettings"].pop("allowInsecure", None)  # Xray refuses the whole configuration with it
    if adapter and _is_public(way["address"]):
        way["sockopt"] = {**(way.get("sockopt") or {}), "interface": adapter}
    return way


def _transport(outbound: Outbound, adapter: str, resolve: Resolve) -> dict[str, Any]:
    source = outbound["transport"]
    settings = {"path": source.get("path") or "/", "host": source.get("host") or "", "mode": source.get("mode") or "auto"}
    if extra := copy.deepcopy(source.get("extra") or {}):
        if isinstance(extra.get("downloadSettings"), dict) and extra["downloadSettings"].get("address"):
            extra["downloadSettings"] = _second_way(extra["downloadSettings"], adapter, resolve)
        settings["extra"] = extra
    return settings


def build_config(
    outbound: Outbound, *, port: int, adapter: str = "", password: str = "", resolve: Resolve = lambda host: host
) -> dict[str, Any]:
    """Xray's configuration for one prepared outbound.

    ``adapter`` is the real network adapter. ``resolve`` finds the address of a name.
    """
    protocol, account = _account(outbound)
    stream: dict[str, Any] = {
        "network": "xhttp",
        "xhttpSettings": _transport(outbound, adapter, resolve),
        **_security(outbound),
    }
    if adapter and _is_public(str(outbound["server"])):
        stream["sockopt"] = {"interface": adapter}
    tls = outbound.get("tls") or {}
    split = _SPLIT_RECORDS if tls.get("record_fragment") else _SPLIT_PACKETS if tls.get("fragment") else None
    if split:
        stream["finalmask"] = {"tcp": [{"type": "fragment", "settings": split}]}
    login = {"auth": "password", "accounts": [{"user": _USER, "pass": password}]} if password else {"auth": "noauth"}
    return {
        "log": {"loglevel": "warning", "access": "none"},
        "inbounds": [
            {"tag": "tunnel", "listen": _LOCAL, "port": port, "protocol": "socks", "settings": {**login, "udp": True, "ip": _LOCAL}}
        ],
        "outbounds": [{"tag": PROXY_TAG, "protocol": protocol, "settings": account, "streamSettings": stream}],
    }
