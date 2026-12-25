"""Links of the less common protocols, and the form in which such a server is typed in.

HTTP proxy, NaiveProxy, AnyTLS, Hysteria 1, SSH, Snell, OpenConnect, Tailscale and IKEv2. Where no
app has agreed on a link (SSH, Snell, OpenConnect, Tailscale, IKEv2), ZeroLeak uses its own:
``scheme://user:password@host:port?option=value#name``.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import Any
from urllib.parse import quote, unquote, urlsplit, urlunsplit

from .proxy_link import Outbound, Params, ProxyLink, csv, is_true, split_url
from .tactics import IKEV2, OPENCONNECT, TAILSCALE

TAILSCALE_CONTROL = "controlplane.tailscale.com"
FLAVORS = {
    "anyconnect": "Cisco AnyConnect",
    "gp": "GlobalProtect",
    "fortinet": "Fortinet",
    "pulse": "Pulse Secure",
    "nc": "Network Connect",
    "f5": "F5",
}


def _tls(params: Params, server: str) -> Outbound:
    tls: Outbound = {"enabled": True, "server_name": params.get("sni") or params.get("peer") or server}
    if is_true(params.get("insecure"), params.get("allowInsecure")):
        tls["insecure"] = True
    if alpn := csv(params.get("alpn")):
        tls["alpn"] = alpn
    if fingerprint := params.get("fp"):
        tls["utls"] = {"enabled": True, "fingerprint": fingerprint}
    return tls


def _login(parts: Any) -> tuple[str, str]:
    return unquote(parts.username or ""), unquote(parts.password or "")


def _with_port(uri: str, port: int) -> str:
    """Add the usual port of a protocol when the link has none."""
    parts = urlsplit(uri)
    try:
        if parts.port:
            return uri
    except ValueError as exc:
        raise ValueError("The link has no valid port.") from exc
    return urlunsplit(parts._replace(netloc=f"{parts.netloc.rstrip(':')}:{port}"))


def _parse_http(uri: str) -> ProxyLink:
    parts, server, port, remark, params = split_url(uri)
    outbound: Outbound = {"type": "http", "server": server, "server_port": port}
    user, password = _login(parts)
    if user:
        outbound |= {"username": user, "password": password}
    if secure := is_true(params.get("tls")):
        outbound["tls"] = _tls(params, server)
    return ProxyLink("HTTP proxy", server, port, remark, "TLS" if secure else "PLAIN", outbound)


def _parse_naive(uri: str) -> ProxyLink:
    parts, server, port, remark, params = split_url(_with_port(uri, 443))
    user, password = _login(parts)
    quic = parts.scheme == "naive+quic"
    outbound: Outbound = {
        "type": "naive",
        "server": server,
        "server_port": port,
        "username": user,
        "password": password,
        "tls": {"enabled": True, "server_name": params.get("sni") or server},
    }
    if quic:
        outbound["quic"] = True
    return ProxyLink("NaiveProxy", server, port, remark, "QUIC + TLS" if quic else "HTTP/2 + TLS", outbound)


def _parse_anytls(uri: str) -> ProxyLink:
    parts, server, port, remark, params = split_url(_with_port(uri, 443))
    password = ":".join(filter(None, _login(parts)))
    if not password:
        raise ValueError("The AnyTLS link has no password.")
    outbound = {"type": "anytls", "server": server, "server_port": port, "password": password, "tls": _tls(params, server)}
    return ProxyLink("AnyTLS", server, port, remark, "TCP + TLS", outbound)


def _number(raw: str | None, default: int) -> int:
    match = re.match(r"\d+", raw or "")
    return int(match[0]) or default if match else default


def _parse_hysteria(uri: str) -> ProxyLink:
    _, server, port, remark, params = split_url(uri)
    if (params.get("protocol") or "udp") != "udp":
        raise ValueError("This Hysteria server uses a disguise (faketcp or wechat) that is not supported.")
    tls = _tls(params, server)
    tls.pop("utls", None)
    outbound: Outbound = {
        "type": "hysteria",
        "server": server,
        "server_port": port,
        "up_mbps": _number(params.get("upmbps"), 10),
        "down_mbps": _number(params.get("downmbps"), 50),
        "tls": tls,
    }
    if auth := params.get("auth") or params.get("auth_str"):
        outbound["auth_str"] = auth
    if obfs := params.get("obfsParam") or ("" if params.get("obfs") == "xplus" else params.get("obfs")):
        outbound["obfs"] = obfs
    return ProxyLink("Hysteria", server, port, remark, "QUIC + TLS", outbound)


def _parse_ssh(uri: str) -> ProxyLink:
    parts, server, port, remark, params = split_url(_with_port(uri, 22))
    user, password = _login(parts)
    if not password and not params.get("private_key"):
        raise ValueError("The SSH server needs a password or a private key.")
    outbound: Outbound = {"type": "ssh", "server": server, "server_port": port, "user": user or "root"}
    if password:
        outbound["password"] = password
    if key := params.get("private_key"):
        if "PRIVATE KEY" not in key:
            raise ValueError("The private key of the SSH server is damaged.")
        outbound["private_key"] = key.replace("\r", "").strip().splitlines()
        if params.get("passphrase"):
            outbound["private_key_passphrase"] = params["passphrase"]
    if key := params.get("host_key"):
        outbound["host_key"] = [line.strip() for line in key.splitlines() if line.strip()]
    return ProxyLink("SSH", server, port, remark, "Key" if params.get("private_key") else "Password", outbound)


def _parse_snell(uri: str) -> ProxyLink:
    parts, server, port, remark, params = split_url(uri)
    psk = ":".join(filter(None, _login(parts))) or params.get("psk", "")
    if not psk:
        raise ValueError("The Snell server has no password (PSK).")
    version = {"4": 4, "5": 4, "6": 6}.get(params.get("version") or "4")  # 5 speaks like 4
    if version is None:
        raise ValueError("Only Snell versions 4, 5 and 6 are supported.")
    outbound: Outbound = {"type": "snell", "server": server, "server_port": port, "version": version, "psk": psk}
    if (params.get("obfs") or "").lower() == "http" and version == 4:
        outbound |= {"obfs_mode": "http", "obfs_host": params.get("obfs-host") or "bing.com"}
    return ProxyLink("Snell", server, port, remark, f"v{version}", outbound)


def _parse_openconnect(uri: str) -> ProxyLink:
    parts, server, port, remark, params = split_url(_with_port(uri, 443))
    user, password = _login(parts)
    flavor = (params.get("flavor") or "anyconnect").lower()
    if flavor not in FLAVORS:
        raise ValueError(f"OpenConnect does not know the kind '{flavor[:20]}'.")
    if not user or not password:
        raise ValueError("The OpenConnect server needs a user name and a password.")
    host = f"[{server}]" if ":" in server else server
    outbound: Outbound = {
        "type": OPENCONNECT,
        "server": f"https://{host}:{port}{parts.path if parts.path != '/' else ''}",
        "flavor": flavor,
        "username": user,
        "password": password,
    }
    if group := params.get("group"):
        outbound["auth_group"] = group
    if fingerprint := params.get("fingerprint"):
        outbound["tls"] = {"peer_fingerprint": [fingerprint]}
    elif is_true(params.get("insecure")):
        outbound["tls"] = {"insecure": True}
    return ProxyLink("OpenConnect", server, port, remark, FLAVORS[flavor], outbound)


def _parse_tailscale(uri: str) -> ProxyLink:
    parts, server, port, remark, params = split_url(_with_port(uri, 443))
    key, exit_node = _login(parts)[0], params.get("exit_node", "")
    if not key.startswith("tskey-") and server == TAILSCALE_CONTROL or not key:
        raise ValueError("Tailscale needs an auth key. It starts with tskey-auth-.")
    if not exit_node:
        raise ValueError("Tailscale needs the name or address of an exit node, or nothing leads to the internet.")
    outbound = {
        "type": TAILSCALE,
        "auth_key": key,
        "control_url": f"https://{server}:{port}",
        "exit_node": exit_node,
        "hostname": "zeroleak",
    }
    return ProxyLink("Tailscale", server, port, remark if parts.fragment else exit_node, f"Exit node {exit_node}", outbound)


def _parse_ikev2(uri: str) -> ProxyLink:
    parts, server, port, remark, _ = split_url(_with_port(uri, 500))
    user, password = _login(parts)
    if not user or not password:
        raise ValueError("The IKEv2 server needs a user name and a password.")
    outbound = {"type": IKEV2, "server": server, "username": user, "password": password}
    return ProxyLink("IKEv2", server, port, remark if parts.fragment else server, "IPsec", outbound)


PARSERS: dict[str, Callable[[str], ProxyLink]] = {
    "http-proxy": _parse_http,
    "naive+https": _parse_naive,
    "naive+quic": _parse_naive,
    "anytls": _parse_anytls,
    "hysteria": _parse_hysteria,
    "hy": _parse_hysteria,
    "ssh": _parse_ssh,
    "snell": _parse_snell,
    "openconnect": _parse_openconnect,
    "tailscale": _parse_tailscale,
    "ikev2": _parse_ikev2,
}

# --------------------------------------------------------------------------- the form

# Kinds that can be typed in, and their options besides address, port, user name and password
FORMS: dict[str, tuple[str, ...]] = {
    "http-proxy": ("tls", "sni", "insecure"),
    "ssh": ("private_key", "passphrase", "host_key"),
    "openconnect": ("flavor", "group", "insecure", "fingerprint"),
    "ikev2": (),
    "tailscale": ("exit_node",),
    "anytls": ("sni", "insecure"),
    "snell": ("version", "obfs", "obfs-host"),
}
_ONLY_PASSWORD = ("tailscale", "anytls", "snell")  # it stands where others have the user name


def build(kind: str, form: dict[str, Any]) -> str:
    """The link of a server that was typed in. :func:`PARSERS` finds out what is missing."""

    def text(name: str) -> str:
        return str(form.get(name) or "").strip()

    host, port = text("host") or (TAILSCALE_CONTROL if kind == "tailscale" else ""), text("port")
    if not host or any(c.isspace() or c in "/@#?" for c in host):
        raise ValueError("Enter the address of the server.")
    if port and not (port.isdigit() and 0 < int(port) < 65536):
        raise ValueError("The port must be a number between 1 and 65535.")
    if kind in ("http-proxy", "snell") and not port:
        raise ValueError("Enter the port of the server.")
    user, password = text("username"), str(form.get("password") or "")
    secret = quote(password, safe="") if kind in _ONLY_PASSWORD else quote(user, safe="") + (f":{quote(password, safe='')}" if password else "")
    host = f"[{host}]" if host.count(":") > 1 and host[0] != "[" else host
    options = "&".join(f"{name}={quote(text(name), safe='')}" for name in FORMS[kind] if text(name) not in ("", "0", "false", "False"))
    name = quote(text("name"), safe="")
    return (
        f"{kind}://{secret + '@' if secret else ''}{host}{':' + port if port else ''}"
        f"{'?' + options if options else ''}{'#' + name if name else ''}"
    )


def form_of(uri: str) -> dict[str, Any] | None:
    """The fields of such a link, or ``None`` when it is another kind."""
    kind = urlsplit(uri).scheme
    if kind not in FORMS:
        return None
    parts = urlsplit(uri)
    _, server, _, _, params = split_url(_with_port(uri, 1))
    user, password = _login(parts)
    if kind in _ONLY_PASSWORD:
        user, password = "", ":".join(filter(None, (user, password)))
    form = {"kind": kind, "host": server, "port": parts.port or "", "username": user, "password": password}
    return {**form, "options": {name: params.get(name, "") for name in FORMS[kind]}}
