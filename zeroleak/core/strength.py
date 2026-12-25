"""How well a server link protects its traffic. Used by Guardian to refuse weak servers."""

from __future__ import annotations

from typing import Any

from .proxy_link import ProxyLink
from .tactics import OPENVPN

_WEAK_CIPHERS = {"none", "zero", "plain", "rc4", "rc4-md5", "table"}
_OLD_OPENVPN_CIPHERS = ("BF-", "DES", "CAST5", "NONE")


def _weakness_of_openvpn(outbound: dict[str, Any], tls: dict[str, Any]) -> str:
    if outbound.get("mode") == "static_key":
        return "This OpenVPN server uses one fixed key, so whoever gets that key can read everything you ever sent."
    if any(name.startswith(_OLD_OPENVPN_CIPHERS) for name in outbound.get("data_ciphers", [])):
        return "This server uses an encryption method that is not safe."
    checks = ("server_name", "peer_fingerprint", "remote_certificate_eku", "ns_certificate_type")
    if tls.get("remote_certificate_tls") != "server" and not any(tls.get(name) for name in checks):
        return "The OpenVPN file does not say how to recognize the server, so another customer could pretend to be the server."
    return ""


def weakness_of(link: ProxyLink) -> str:
    """Why this server is not safe enough, or an empty string."""
    outbound = link.outbound
    kind = outbound.get("type")
    tls = outbound.get("tls") if isinstance(outbound.get("tls"), dict) else {}
    if kind == "socks":
        return "SOCKS5 does not encrypt traffic."
    if kind == "http" and not tls:
        return "This HTTP proxy does not encrypt traffic."
    if kind == "ssh" and not outbound.get("host_key"):
        return "The key of this SSH server is not known, so someone on the way could pretend to be the server."
    if kind == OPENVPN:
        return _weakness_of_openvpn(outbound, tls)
    if tls.get("insecure"):
        return "The server's certificate is not checked, so someone on the way could pretend to be the server."
    if kind in ("vless", "trojan") and not tls.get("enabled", bool(tls)) and not (outbound.get("xray") or {}).get("encryption"):
        return "The connection to this server is not encrypted (no TLS)."
    if kind == "vmess" and not tls and str(outbound.get("security") or "auto").lower() in _WEAK_CIPHERS:
        return "The connection to this server is not encrypted (no TLS)."
    if kind == "shadowsocks" and str(outbound.get("method") or "").lower() in _WEAK_CIPHERS:
        return "This server uses an encryption method that is not safe."
    return ""
