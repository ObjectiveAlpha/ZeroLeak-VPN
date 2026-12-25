"""Parse share links (VLESS, VMess, Trojan, Shadowsocks, Hysteria2, TUIC, SOCKS5) and pasted text.

WireGuard, OpenVPN and the less common protocols have modules of their own.

Every parser returns a :class:`ProxyLink` whose ``outbound`` is a ready sing-box outbound. The
only exception are XHTTP servers: their outbound has a part ``xray`` and is translated by
:mod:`zeroleak.core.xray`.
"""

from __future__ import annotations

import ipaddress
import json
import re
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qs, quote, unquote, urlsplit

from . import more_links, openvpn, wireguard
from .proxy_link import Outbound, Params, ProxyLink, csv, decode_base64, is_true, split_url, valid_port


# --------------------------------------------------------------------------- shared parts


def _build_tls(params: Params, server: str, default_tls: bool) -> Outbound | None:
    security = (params.get("security") or ("tls" if default_tls else "none")).lower()
    if security not in ("tls", "reality"):
        return None
    tls: Outbound = {"enabled": True, "server_name": params.get("sni") or params.get("peer") or server}
    if is_true(params.get("allowInsecure"), params.get("insecure")):
        tls["insecure"] = True
    if alpn := csv(params.get("alpn")):
        tls["alpn"] = alpn
    if fingerprint := params.get("fp") or ("chrome" if security == "reality" else ""):
        tls["utls"] = {"enabled": True, "fingerprint": fingerprint}
    if security == "reality":
        if not params.get("pbk"):
            raise ValueError("The Reality link has no public key (pbk).")
        tls["reality"] = {"enabled": True, "public_key": params["pbk"], "short_id": params.get("sid") or ""}
    return tls


def _build_transport(params: Params) -> Outbound | None:
    network = (params.get("type") or params.get("net") or "tcp").lower()
    host = params.get("host") or ""
    path = params.get("path") or "/"

    if network == "ws":
        base_path, marker, early_data = path.partition("?ed=")
        transport: Outbound = {"type": "ws", "path": (base_path or "/") if marker else path}
        if host:
            transport["headers"] = {"Host": host}
        if early_data.isdigit():
            transport["max_early_data"] = int(early_data)
            transport["early_data_header_name"] = "Sec-WebSocket-Protocol"
        return transport
    if network == "grpc":
        service = params.get("serviceName") or params.get("path") or ""
        return {"type": "grpc", "service_name": service.lstrip("/")}
    if network == "httpupgrade":
        transport = {"type": "httpupgrade", "path": path}
        if host:
            transport["host"] = host
        return transport
    if network in ("http", "h2") or (network == "tcp" and (params.get("headerType") or "").lower() == "http"):
        transport = {"type": "http", "path": path}
        if host:
            transport["host"] = csv(host)
        return transport
    if network in ("xhttp", "splithttp"):
        mode = (params.get("mode") or "").lower()
        return {
            "type": "xhttp",
            "path": path,
            "host": host,
            "mode": mode if mode in _XHTTP_MODES else "auto",
            "extra": _json_object(params.get("extra") or ""),
        }
    if network in ("kcp", "mkcp", "quic"):
        raise ValueError(f"The '{network}' transport is not supported.")
    return None


_XHTTP_MODES = ("auto", "packet-up", "stream-up", "stream-one")

# Name in Xray's settings: name in the link
_XRAY_OPTIONS = {
    "encryption": "encryption",
    "flow": "flow",
    "spiderX": "spx",
    "mldsa65Verify": "pqv",
    "pinnedPeerCertSha256": "pcs",
    "verifyPeerCertByName": "vcn",
    "echConfigList": "ech",
}


def _json_object(raw: str) -> dict[str, Any]:
    if not raw:
        return {}
    for text in (raw, unquote(raw)):  # some panels encode it twice
        try:
            value = json.loads(text)
        except ValueError:
            continue
        if isinstance(value, dict):
            return value
    raise ValueError("The XHTTP options in this link are damaged (extra).")


def _is_private(server: str) -> bool:
    try:
        return ipaddress.ip_address(server).is_private
    except ValueError:
        return False


def _for_xray(outbound: Outbound, params: Params) -> Outbound:
    """Add what only Xray understands. Its presence marks a server that needs Xray."""
    options = {name: params[key] for name, key in _XRAY_OPTIONS.items() if params.get(key)}
    encrypted = outbound["type"] == "vless" and options.get("encryption", "none") != "none"
    if not encrypted:
        options.pop("encryption", None)
        options.pop("flow", None)  # over XHTTP it only works together with this encryption
    if "tls" in outbound:
        outbound["tls"].pop("insecure", None)  # Xray always checks the certificate
    elif outbound["type"] != "vmess" and not encrypted and not _is_private(outbound["server"]):
        raise ValueError("This XHTTP server is not encrypted (no TLS), and the Xray core refuses such servers.")
    if "spiderX" in options and not options["spiderX"].startswith("/"):
        options["spiderX"] = "/" + options["spiderX"]
    outbound.pop("packet_encoding", None)
    outbound["xray"] = options
    return outbound


def _attach(outbound: Outbound, tls: Outbound | None, transport: Outbound | None, params: Params) -> Outbound:
    if tls:
        outbound["tls"] = tls
    if transport:
        outbound["transport"] = transport
        if transport["type"] == "xhttp":
            return _for_xray(outbound, params)
    return outbound


# --------------------------------------------------------------------------- protocols


def _parse_vmess(uri: str) -> ProxyLink:
    body, _, fragment = uri[len("vmess://") :].partition("#")
    try:
        cfg = json.loads(decode_base64(body))
    except ValueError as exc:
        raise ValueError("The VMess link cannot be decoded.") from exc
    if not isinstance(cfg, dict):
        raise ValueError("The VMess link cannot be decoded.")

    def text(key: str) -> str:
        return str(cfg.get(key) or "").strip()

    server, user = text("add"), text("id")
    if not server or not user:
        raise ValueError("The VMess link has no server address or UUID.")
    port = valid_port(cfg.get("port"))
    params = {
        "security": "tls" if text("tls").lower() == "tls" else "none",
        "sni": text("sni") or text("host"),
        "fp": text("fp"),
        "alpn": text("alpn"),
        "type": text("net") or "tcp",
        "headerType": text("type"),
        "host": text("host"),
        "path": text("path") or "/",
        "serviceName": text("path"),
        "allowInsecure": text("allowInsecure"),
        "mode": text("mode") or text("type"),
        "extra": json.dumps(cfg["extra"]) if isinstance(cfg.get("extra"), dict) else text("extra"),
    }
    tls = _build_tls(params, server, default_tls=False)
    outbound = {
        "type": "vmess",
        "server": server,
        "server_port": port,
        "uuid": user,
        "security": text("scy") or "auto",
        "alter_id": int(text("aid")) if text("aid").isdigit() else 0,
    }
    return ProxyLink(
        "VMess",
        server,
        port,
        unquote(fragment).strip() or text("ps") or f"{server}:{port}",
        f"{params['type'].upper()} + {'TLS' if tls else 'PLAIN'}",
        _attach(outbound, tls, _build_transport(params), params),
    )


def _parse_shadowsocks(uri: str) -> ProxyLink:
    body, _, fragment = uri[len("ss://") :].partition("#")
    body, _, query = body.partition("?")
    body = body.rstrip("/")
    if "@" in body:
        userinfo, endpoint = body.rsplit("@", 1)
        userinfo = unquote(userinfo)
        if ":" not in userinfo:
            userinfo = decode_base64(userinfo)
    else:
        userinfo, separator, endpoint = decode_base64(body).rpartition("@")
        if not separator:
            raise ValueError("The Shadowsocks link is not valid.")
    method, separator, password = userinfo.partition(":")
    server, colon, raw_port = endpoint.rpartition(":")
    server = server.strip("[] ")
    if not separator or not colon or not server:
        raise ValueError("The Shadowsocks link has no cipher, password or port.")
    port = valid_port(raw_port)
    outbound = {
        "type": "shadowsocks",
        "server": server,
        "server_port": port,
        "method": method.strip(),
        "password": password,
    }
    remark = unquote(fragment).strip() or f"{server}:{port}"
    plugin = _add_plugin(outbound, query)
    return ProxyLink("Shadowsocks", server, port, remark, method.strip() + (f" + {plugin}" if plugin else ""), outbound)


def _add_plugin(outbound: Outbound, query: str) -> str:
    """The disguise of a Shadowsocks server. Returns its name."""
    params = {key: values[0] for key, values in parse_qs(query).items()}
    if params.get("shadow-tls"):  # Shadowrocket: Base64 of a JSON object
        options = _json_object(decode_base64(params["shadow-tls"]))
        name = "shadow-tls"
    else:
        name, _, raw = params.get("plugin", "").partition(";")
        options = {key: value for key, _, value in (item.partition("=") for item in raw.split(";")) if key}
    if not name:
        return ""
    if name == "shadow-tls":
        version = str(options.get("version") or next((v for v in "123" if f"v{v}" in options), "1"))
        if version not in ("1", "2", "3") or not options.get("host"):
            raise ValueError("The ShadowTLS options in this link are damaged.")
        outbound["via"] = {
            "type": "shadowtls",
            "server": str(options.get("address") or outbound["server"]),
            "server_port": valid_port(options.get("port") or outbound["server_port"]),
            "version": int(version),
            "tls": {"enabled": True, "server_name": str(options["host"]), "utls": {"enabled": True, "fingerprint": "chrome"}},
        }
        if outbound["via"]["server"] != outbound["server"]:
            raise ValueError("The ShadowTLS options in this link are damaged.")
        if version != "1":
            outbound["via"]["password"] = str(options.get("password") or options.get("passwd") or "")
        return "ShadowTLS"
    if name in ("obfs-local", "simple-obfs"):
        outbound["plugin"] = "obfs-local"
    elif name == "v2ray-plugin":
        outbound["plugin"] = name
    else:
        raise ValueError(f"The Shadowsocks plugin '{name[:30]}' is not supported.")
    outbound["plugin_opts"] = raw
    return name


def _parse_vless(uri: str) -> ProxyLink:
    parts, server, port, remark, params = split_url(uri)
    user = unquote(parts.username or "").strip()
    if not user:
        raise ValueError("The VLESS link has no UUID.")
    transport = _build_transport(params)
    outbound: Outbound = {
        "type": "vless",
        "server": server,
        "server_port": port,
        "uuid": user,
        "packet_encoding": "xudp",
    }
    if transport is None or transport["type"] != "xhttp":
        if (params.get("encryption") or "none").lower() != "none":
            raise ValueError("This server uses VLESS encryption, which is only supported together with XHTTP.")
        flow = (params.get("flow") or "").strip()
        if flow and not transport:
            outbound["flow"] = flow.removesuffix("-udp443")
    detail = f"{(params.get('type') or 'tcp').upper()} + {(params.get('security') or 'none').upper()}"
    return ProxyLink(
        "VLESS", server, port, remark, detail, _attach(outbound, _build_tls(params, server, False), transport, params)
    )


def _parse_trojan(uri: str) -> ProxyLink:
    parts, server, port, remark, params = split_url(uri)
    password = unquote(parts.username or "").strip()
    if not password:
        raise ValueError("The Trojan link has no password.")
    outbound = {"type": "trojan", "server": server, "server_port": port, "password": password}
    detail = f"{(params.get('type') or 'tcp').upper()} + {(params.get('security') or 'tls').upper()}"
    tls = _build_tls(params, server, default_tls=True)
    return ProxyLink("Trojan", server, port, remark, detail, _attach(outbound, tls, _build_transport(params), params))


def _parse_hysteria2(uri: str) -> ProxyLink:
    parts, server, port, remark, params = split_url(uri)
    password = unquote(parts.username or "").strip()
    if parts.password:  # "user:password" authentication
        password = f"{password}:{unquote(parts.password)}"
    outbound: Outbound = {
        "type": "hysteria2",
        "server": server,
        "server_port": port,
        "password": password,
        "tls": {
            "enabled": True,
            "server_name": params.get("sni") or server,
            "insecure": is_true(params.get("insecure"), params.get("allowInsecure")),
        },
    }
    if (params.get("obfs") or "").lower() == "salamander" and params.get("obfs-password"):
        outbound["obfs"] = {"type": "salamander", "password": params["obfs-password"]}
    return ProxyLink("Hysteria2", server, port, remark, "QUIC + TLS", outbound)


def _parse_tuic(uri: str) -> ProxyLink:
    parts, server, port, remark, params = split_url(uri)
    tls: Outbound = {
        "enabled": True,
        "server_name": params.get("sni") or server,
        "insecure": is_true(params.get("allow_insecure"), params.get("insecure")),
    }
    if alpn := csv(params.get("alpn")):
        tls["alpn"] = alpn
    outbound = {
        "type": "tuic",
        "server": server,
        "server_port": port,
        "uuid": unquote(parts.username or "").strip(),
        "password": unquote(parts.password or "").strip(),
        "congestion_control": params.get("congestion_control") or "bbr",
        "udp_relay_mode": params.get("udp_relay_mode") or "native",
        "tls": tls,
    }
    return ProxyLink("TUIC", server, port, remark, "QUIC + TLS", outbound)


def _parse_socks(uri: str) -> ProxyLink:
    parts, server, port, remark, _ = split_url(uri)
    username, password = unquote(parts.username or "").strip(), unquote(parts.password or "")
    if username and not password:  # some clients store Base64("user:password")
        try:
            decoded = decode_base64(username)
        except ValueError:
            decoded = ""
        if ":" in decoded and decoded.isprintable():
            username, password = decoded.split(":", 1)
    return ProxyLink("SOCKS5", server, port, remark, "proxy", socks_outbound(server, port, username, password))


def socks_outbound(server: str, port: int, username: str = "", password: str = "") -> Outbound:
    outbound: Outbound = {"type": "socks", "server": server, "server_port": port, "version": "5"}
    if username:
        outbound["username"] = username
    if password:
        outbound["password"] = password
    return outbound


def build_socks_uri(host: str, port: int, username: str, password: str, name: str) -> str:
    auth = f"{quote(username, safe='')}:{quote(password, safe='')}@" if username or password else ""
    return f"socks5://{auth}{host}:{port}#{quote(name)}"


_PARSERS: dict[str, Callable[[str], ProxyLink]] = {
    "vless": _parse_vless,
    "vmess": _parse_vmess,
    "trojan": _parse_trojan,
    "ss": _parse_shadowsocks,
    "hysteria2": _parse_hysteria2,
    "hy2": _parse_hysteria2,
    "tuic": _parse_tuic,
    "socks": _parse_socks,
    "socks5": _parse_socks,
    **dict.fromkeys(wireguard.SCHEMES, wireguard.parse_link),
    openvpn.SCHEME: openvpn.parse_link,
    **more_links.PARSERS,
}


def parse_link(raw: str) -> ProxyLink:
    """Parse one share link; raises ``ValueError`` with a readable message."""
    uri = raw.strip()
    scheme, separator, _ = uri.partition("://")
    if not separator:
        raise ValueError("Paste a vless://, vmess://, trojan://, ss://, hy2://, tuic://, wireguard:// or socks5:// link.")
    parser = _PARSERS.get(scheme.lower())
    if parser is None:
        raise ValueError(f"'{scheme[:20]}://' links are not supported.")
    if uri[len(scheme) :].lower().startswith("://import-profile/"):
        raise ValueError("This link belongs to the OpenVPN app. Download the .ovpn file from your provider and use that.")
    if scheme != scheme.lower():
        uri = scheme.lower() + uri[len(scheme) :]
    return parser(uri)


# --------------------------------------------------------------------------- pasted text


@dataclass(frozen=True)
class PastedInput:
    """What a pasted text turned out to be: empty, subscription, links or invalid."""

    kind: str
    message: str
    url: str = ""
    links: tuple[tuple[str, ProxyLink], ...] = ()

    @property
    def needs_login(self) -> bool:
        return any(link.needs_login for _, link in self.links)


def _from_file(text: str) -> list[str] | None:
    """The links that stand for a WireGuard or OpenVPN file; ``None`` for any other text."""
    for kind in (wireguard, openvpn):
        if kind.looks_like(text):
            return kind.links_in(text)
    return None


def extract_links(text: str) -> tuple[list[tuple[str, ProxyLink]], str]:
    """Parse all links in plain or Base64 text, or a whole configuration file. Returns (links, first error)."""
    try:
        converted = _from_file(text)
        if converted is None and "://" not in text:
            text = decode_base64(text)
            converted = _from_file(text)
    except ValueError as exc:
        # A text that is no Base64 either has no message of its own.
        return [], str(exc) if wireguard.looks_like(text) or openvpn.looks_like(text) else ""
    if converted is not None:
        text = "\n".join(converted)
    links: list[tuple[str, ProxyLink]] = []
    first_error = ""
    for line in text.splitlines():
        candidate = line.strip()
        if "://" not in candidate:
            continue
        try:
            links.append((candidate, parse_link(candidate)))
        except ValueError as exc:
            first_error = first_error or str(exc)
    return links, first_error


def classify_input(raw: str) -> PastedInput:
    """Recognise a subscription address, a single link, a list of links or a Base64 bundle."""
    text = raw.strip()
    if not text:
        return PastedInput("empty", "Paste a server link, a list of links, a subscription address, or the text of a WireGuard or OpenVPN file.")
    if len(text.split()) == 1 and text.lower().startswith(("http://", "https://")):
        return PastedInput("subscription", f"Subscription from {urlsplit(text).hostname or 'unknown host'}", url=text)
    links, error = extract_links(text)
    if not links:
        return PastedInput("invalid", error or "This is not a server link, a subscription address, or a WireGuard or OpenVPN file.")
    if len(links) == 1:
        return PastedInput("links", links[0][1].summary, links=tuple(links))
    protocols = ", ".join(sorted({link.protocol for _, link in links}))
    return PastedInput("links", f"{len(links)} servers ({protocols})", links=tuple(links))


def new_server_entry(uri: str, link: ProxyLink, source: str, name: str = "") -> dict[str, Any]:
    """A new record for the server list."""
    return {
        "id": uuid.uuid4().hex[:10],
        "name": name or link.remark or f"{link.protocol} {link.server}",
        "protocol": link.protocol,
        "server": link.server,
        "port": link.port,
        "mode": "socks5" if link.protocol == "SOCKS5" else "v2ray",
        "uri": uri,
        "source": source,
        "latency_ms": -1,
        "dl_100kb_kbps": -1.0,
        "dl_100kb_text": "—",
    }


_INFO_NAME = re.compile("[\u23f3\u231b\U0001f4c5\U0001f4ca\U0001f4c6]")
_INFO_HOSTS = {"127.0.0.1", "0.0.0.0", "1.1.1.1", "8.8.8.8", "localhost"}


def is_subscription_note(entry: dict[str, Any]) -> bool:
    """Panels add a fake server whose name shows the remaining data and days."""
    host = str(entry.get("server") or "").lower()
    return host.endswith(".time") or (bool(_INFO_NAME.search(str(entry.get("name") or ""))) and host in _INFO_HOSTS)


def link_of(entry: dict[str, Any]) -> ProxyLink:
    """The parsed link of a stored server, including manually entered SOCKS5 servers."""
    if entry.get("mode") == "socks5" and entry.get("socks_host"):
        host, port = str(entry["socks_host"]).strip(), valid_port(entry.get("socks_port") or 1080)
        outbound = socks_outbound(host, port, str(entry.get("socks_user") or ""), str(entry.get("socks_pass") or ""))
        return ProxyLink("SOCKS5", host, port, str(entry.get("name") or host), "proxy", outbound)
    return parse_link(str(entry.get("uri") or ""))
