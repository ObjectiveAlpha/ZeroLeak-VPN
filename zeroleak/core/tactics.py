"""Ways to get a server connection past filtering.

Filters recognise VPN traffic by the first packets of a connection. Each tactic changes
how these packets look. Which one works depends on the provider, so they are tried.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

_QUIC_TYPES = ("hysteria2", "hysteria", "tuic")
WIREGUARD, OPENVPN, OPENCONNECT, TAILSCALE = "wireguard", "openvpn-client", "openconnect", "tailscale"
IKEV2 = "ikev2"  # Windows makes this connection, and the core sends its traffic through it
ENDPOINT_TYPES = (WIREGUARD, OPENVPN, OPENCONNECT, TAILSCALE)  # whole networks, which the core keeps apart from its other servers
LOGIN_TYPES = (OPENVPN, OPENCONNECT, TAILSCALE)  # not ready as soon as the core runs
ONE_AT_A_TIME = (*ENDPOINT_TYPES, IKEV2)  # a second connection with the same login ends the first one
MUX_TYPES = ("vless", "vmess", "trojan", "shadowsocks")


def _transport(outbound: dict[str, Any]) -> str:
    return str((outbound.get("transport") or {}).get("type") or "")


def uses_udp(outbound: dict[str, Any]) -> bool:
    """The server only answers on UDP, or its TCP port says nothing about it."""
    if outbound.get("type") in (*_QUIC_TYPES, WIREGUARD, TAILSCALE, IKEV2) or outbound.get("quic"):
        return True
    if outbound.get("type") == OPENVPN:
        return any(remote["network"] == "udp" for remote in outbound["servers"])
    return _transport(outbound) == "xhttp" and (outbound.get("tls") or {}).get("alpn") == ["h3"]


def _is_fixed(outbound: dict[str, Any]) -> bool:
    """No tactic changes the first packets of these servers."""
    return uses_udp(outbound) or outbound.get("type") in ("socks", "naive", *ENDPOINT_TYPES)


def _can_bundle(outbound: dict[str, Any]) -> bool:
    """XHTTP bundles its connections by itself."""
    return outbound.get("type") in MUX_TYPES and not outbound.get("flow") and _transport(outbound) != "xhttp"


@dataclass(frozen=True)
class Tactic:
    id: str
    label: str
    fragment: bool = False
    record_fragment: bool = False
    fast_open: bool = False
    multiplex: bool = False
    fingerprint: str = ""


STANDARD = Tactic("standard", "Standard connection")
ALL_TACTICS = (
    STANDARD,
    Tactic("record", "Split TLS records", record_fragment=True),
    Tactic("fragment", "Split TCP packets", fragment=True, fast_open=True),
    Tactic("disguise", "Look like Firefox", record_fragment=True, fingerprint="firefox"),
    Tactic("bundle", "Bundled connections", record_fragment=True, multiplex=True),
)


def manual(tls_fragment: bool, multiplex: bool) -> Tactic:
    """The user's own switches, when automatic tuning is off."""
    return Tactic("manual", "Your own settings", fragment=tls_fragment, fast_open=tls_fragment, multiplex=multiplex)


def suitable(outbound: dict[str, Any], version: tuple[int, int]) -> list[Tactic]:
    """Tactics that make a difference for this server and core."""
    if _is_fixed(outbound):
        return [STANDARD]
    has_tls = isinstance(outbound.get("tls"), dict) and version >= (1, 12)
    can_bundle = _can_bundle(outbound)
    return [
        tactic
        for tactic in ALL_TACTICS
        if tactic is STANDARD or (tactic.multiplex and can_bundle) or (has_tls and not tactic.multiplex)
    ]


def apply(outbound: dict[str, Any], tactic: Tactic, version: tuple[int, int]) -> None:
    """Change a sing-box outbound in place."""
    if _is_fixed(outbound):
        return
    if tactic.fast_open:
        outbound["tcp_fast_open"] = True
    tls = outbound.get("tls")
    if isinstance(tls, dict):
        if version >= (1, 12):
            if tactic.fragment:
                tls["fragment"] = True
                tls["fragment_fallback_delay"] = "500ms"
            if tactic.record_fragment:
                tls["record_fragment"] = True
        if tactic.fingerprint:
            tls["utls"] = {"enabled": True, "fingerprint": tactic.fingerprint}
    if tactic.multiplex and _can_bundle(outbound):
        outbound["multiplex"] = {
            "enabled": True,
            "protocol": "h2mux",
            "max_connections": 4,
            "min_streams": 4,
            "padding": True,
        }
