"""WireGuard: configuration files (wg-quick) and wireguard:// links.

A file is stored as a link. That keeps one line per server, and other apps can read it too.
The core only gets the one peer that leads to the internet.
"""

from __future__ import annotations

import base64
import binascii
import ipaddress
import re
from typing import Any
from urllib.parse import quote, unquote

from .proxy_link import ProxyLink, valid_port
from .tactics import WIREGUARD

SCHEMES = ("wireguard", "wg")

_SECTION = re.compile(r"^[ \t]*\[(interface|peer)\][ \t]*(?:[#;].*)?\r?$", re.I | re.M)
_LINK = re.compile(r"(?:wireguard|wg)://(?:(?P<key>[^@?#]*)@)?(?P<endpoint>[^?#]*)(?:\?(?P<query>[^#]*))?(?:#(?P<name>.*))?", re.I | re.S)
_INTERNET = ipaddress.ip_address("1.1.1.1")
_EVERYTHING = ["0.0.0.0/0", "::/0"]

# Names of the same value in the links of different apps, in lower case and without "-" and "_".
_NAMES = {
    "privatekey": "private_key",
    "secretkey": "private_key",
    "publickey": "public_key",
    "peerpublickey": "public_key",
    "presharedkey": "pre_shared_key",
    "psk": "pre_shared_key",
    "address": "address",
    "ip": "address",
    "localaddress": "address",
    "reserved": "reserved",
    "clientid": "reserved",
    "mtu": "mtu",
    "keepalive": "keepalive",
    "persistentkeepalive": "keepalive",
}

Fields = dict[str, str]


def _fields(raw: Fields) -> Fields:
    return {_NAMES[name]: value for name, value in raw.items() if name in _NAMES and value}


def _refuse_amnezia(raw: Fields) -> None:
    """Extra junk packets do no harm, but changed headers and sizes are another protocol."""
    changed = [n for n in range(1, 5) if raw.get(f"h{n}", str(n)) != str(n) or raw.get(f"s{n}", "0") not in ("", "0")]
    if changed:
        raise ValueError("This is an AmneziaWG server. ZeroLeak only supports standard WireGuard.")


def _key(raw: str, what: str) -> str:
    text = "".join(raw.split()).replace("-", "+").replace("_", "/").rstrip("=")
    try:
        data = base64.b64decode(text + "=" * (-len(text) % 4), validate=True)
    except (binascii.Error, ValueError):
        data = b""
    if len(data) != 32:
        raise ValueError(f"The {what} in this WireGuard config is missing or damaged.")
    return base64.b64encode(data).decode()


def _addresses(raw: str) -> list[str]:
    result = []
    for item in re.split(r"[,\s]+", raw.strip()):
        if not item:
            continue
        try:
            result.append(str(ipaddress.ip_interface(item)))
        except ValueError:
            raise ValueError(f"'{item[:40]}' is not a valid address in this WireGuard config.") from None
    if not any(ipaddress.ip_interface(item).version == 4 for item in result):
        raise ValueError("This WireGuard config has no IPv4 address (Address).")
    return result


def _reserved(raw: str) -> list[int]:
    """Three bytes that Cloudflare WARP wants, as numbers or as Base64."""
    numbers = re.findall(r"\d+", raw) if re.fullmatch(r"[\[\]\d,\s]+", raw) else []
    if not numbers:
        try:
            numbers = list(base64.b64decode(raw + "=" * (-len(raw) % 4), validate=True))
        except (binascii.Error, ValueError):
            numbers = []
    values = [int(n) for n in numbers]
    if len(values) != 3 or max(values) > 255:
        raise ValueError("The Reserved value of this WireGuard config must be three numbers from 0 to 255.")
    return values


def _endpoint(raw: str) -> tuple[str, int]:
    host, _, port = raw.strip().rstrip("/").rpartition(":")
    host = host.strip("[] ")
    if not host or re.search(r"[\s/@]", host):
        raise ValueError("This WireGuard config has no server address (Endpoint).")
    return host, valid_port(port)


def _number(raw: str) -> int:
    return int(raw) if raw.isdigit() else 0


def _build(endpoint: str, fields: Fields, name: str) -> ProxyLink:
    server, port = _endpoint(endpoint)
    peer: dict[str, Any] = {
        "address": server,
        "port": port,
        "public_key": _key(fields.get("public_key", ""), "public key"),
        "allowed_ips": list(_EVERYTHING),
    }
    if fields.get("pre_shared_key"):
        peer["pre_shared_key"] = _key(fields["pre_shared_key"], "preshared key")
    if keepalive := _number(fields.get("keepalive", "")):
        peer["persistent_keepalive_interval"] = min(keepalive, 65535)
    if fields.get("reserved"):
        peer["reserved"] = _reserved(fields["reserved"])
    outbound: dict[str, Any] = {
        "type": WIREGUARD,
        "address": _addresses(fields.get("address", "")),
        "private_key": _key(fields.get("private_key", ""), "private key"),
        "peers": [peer],
    }
    if 576 <= (mtu := _number(fields.get("mtu", ""))) <= 9000:
        outbound["mtu"] = mtu
    return ProxyLink("WireGuard", server, port, name or f"{server}:{port}", "WARP" if "reserved" in peer else "UDP", outbound)


def parse_link(uri: str) -> ProxyLink:
    match = _LINK.fullmatch(uri.strip())
    if match is None:
        raise ValueError("The WireGuard link is not valid.")
    raw: Fields = {}
    for part in (match["query"] or "").split("&"):
        name, _, value = part.partition("=")
        raw[re.sub(r"[-_]", "", name.lower())] = unquote(value).strip()  # "+" belongs to the keys and is no space here
    _refuse_amnezia(raw)
    fields = _fields(raw)
    if match["key"]:
        fields["private_key"] = unquote(match["key"])
    return _build(match["endpoint"], fields, unquote(match["name"] or "").strip())


# --------------------------------------------------------------------------- files


def looks_like(text: str) -> bool:
    return any(match[1].lower() == "interface" for match in _SECTION.finditer(text))


def _sections(text: str) -> list[tuple[str, Fields, str]]:
    """(kind, values, first comment) of every section."""
    marks = list(_SECTION.finditer(text))
    result = []
    for mark, following in zip(marks, [*marks[1:], None], strict=True):
        values: Fields = {}
        comment = ""
        for line in text[mark.end() : following.start() if following else None].splitlines():
            line = line.strip()
            if line.startswith(("#", ";")):
                comment = comment or line.lstrip("#; ").strip()
                continue
            name, equals, value = line.partition("=")
            if equals:
                name, value = name.strip().lower(), re.split(r"\s[#;]", value)[0].strip()
                values[name] = f"{values[name]},{value}" if values.get(name) else value  # Address may be repeated
        result.append((mark[1].lower(), values, comment))
    return result


def _leads_to_internet(peer: Fields) -> bool:
    for item in re.split(r"[,\s]+", peer.get("allowedips", "")):
        try:
            if item and _INTERNET in ipaddress.ip_network(item, strict=False):
                return True
        except ValueError:
            continue
    return False


def _to_link(interface: Fields, peers: list[tuple[Fields, str]]) -> str:
    _refuse_amnezia(interface)
    if not peers:
        raise ValueError("This WireGuard config has no [Peer] section.")
    peer, comment = next((p for p in peers if _leads_to_internet(p[0])), (None, ""))
    if peer is None:
        raise ValueError("This WireGuard config only leads to a private network, so it cannot carry your internet traffic.")
    name = re.sub(r"^name\s*[=:]\s*", "", comment, flags=re.I)
    link = _build(peer.get("endpoint", ""), _fields({**interface, **peer}), name if len(name) <= 60 else "")
    return build_link(link)


def build_link(link: ProxyLink) -> str:
    outbound, peer = link.outbound, link.outbound["peers"][0]
    host = f"[{link.server}]" if ":" in link.server else link.server
    values = {
        "publickey": peer["public_key"],
        "presharedkey": peer.get("pre_shared_key"),
        "address": ",".join(outbound["address"]),
        "reserved": ",".join(map(str, peer.get("reserved", []))),
        "mtu": outbound.get("mtu"),
        "keepalive": peer.get("persistent_keepalive_interval"),
    }
    query = "&".join(f"{name}={quote(str(value), safe='')}" for name, value in values.items() if value)
    return f"wireguard://{quote(outbound['private_key'], safe='')}@{host}:{link.port}?{query}#{quote(link.remark)}"


def links_in(text: str) -> list[str]:
    """The links of all configurations in a text. Raises ``ValueError`` when one of them cannot work."""
    configs: list[tuple[Fields, list[tuple[Fields, str]]]] = []
    for kind, values, comment in _sections(text):
        if kind == "interface":
            configs.append((values, []))
        elif configs:
            configs[-1][1].append((values, comment))
    return [_to_link(interface, peers) for interface, peers in configs]
