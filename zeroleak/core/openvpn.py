"""OpenVPN: .ovpn files with certificates and keys inside.

A server is stored as ``openvpn://`` plus the Base64 text of its file, so that the list keeps one
line per server. The user name and password are kept in the file in an ``<auth-user-pass>`` block,
which OpenVPN itself reads too.
"""

from __future__ import annotations

import base64
import re
import shlex
from pathlib import Path
from typing import Any
from urllib.parse import quote, unquote

from .proxy_link import ProxyLink, decode_base64, valid_port
from .tactics import OPENVPN

SCHEME = "openvpn"

_BLOCK = re.compile(r"^[ \t]*<([a-z0-9-]+)>[ \t]*\r?\n(.*?)^[ \t]*</\1>[ \t]*(?:\r?\n|\Z)", re.I | re.M | re.S)
_REMOTE = re.compile(r"^[ \t]*remote[ \t]+\S", re.I | re.M)
_TYPICAL = re.compile(r"^[ \t]*(?:client|tls-client|dev[ \t]+(?:tun|tap)\S*|auth-user-pass.*|<(?:ca|secret|connection)>)[ \t]*(?:[#;].*)?\r?$", re.I | re.M)
_PEM = re.compile(r"-----BEGIN [^-]+-----.*?-----END [^-]+-----", re.S)
_LOGIN = "auth-user-pass"
_FILES = ("ca", "cert", "key", "extra-certs", "tls-auth", "tls-crypt", "tls-crypt-v2", "secret", _LOGIN)
_MOST_SERVERS = 20
_LARGEST_FILE = 64 * 1024

_DEFAULT_CIPHERS = ["AES-256-GCM", "AES-128-GCM", "CHACHA20-POLY1305"]
_NOT_SUPPORTED = {
    "http-proxy": "This OpenVPN file goes through an HTTP proxy, which is not supported.",
    "socks-proxy": "This OpenVPN file goes through a SOCKS proxy, which is not supported.",
    "pkcs12": "This OpenVPN file keeps its certificate in a PKCS12 file, which is not supported.",
    "scramble": "This OpenVPN server uses the \"scramble\" patch, which is not supported.",
    "static-challenge": "This OpenVPN server asks for a new code at every connection, which is not supported.",
}

Lines = list[list[str]]
Blocks = dict[str, str]


# --------------------------------------------------------------------------- reading the file


def _words(line: str) -> list[str]:
    line = line.strip()
    if not line or line[0] in "#;":
        return []
    try:
        words = shlex.split(line)
    except ValueError:  # a lonely quotation mark
        words = line.split()
    for index, word in enumerate(words):
        if index and word[:1] in ("#", ";"):
            words = words[:index]
            break
    return [words[0].lower().removeprefix("--"), *words[1:]] if words else []


def _read(text: str) -> tuple[Lines, Blocks, list[str]]:
    """(directives, blocks, <connection> blocks)"""
    blocks: Blocks = {}
    connections: list[str] = []
    for match in _BLOCK.finditer(text):
        name = match[1].lower()
        if name == "connection":
            connections.append(match[2])
        else:
            blocks[name] = match[2]
    lines = [words for line in _BLOCK.sub("", text).splitlines() if (words := _words(line))]
    return lines, blocks, connections


def looks_like(text: str) -> bool:
    return bool(_REMOTE.search(text) and _TYPICAL.search(text))


def _network(raw: str) -> str:
    return "tcp" if raw.lower().startswith("tcp") else "udp"


def _remotes(lines: Lines, connections: list[str]) -> list[dict[str, Any]]:
    """Every server address of the file, in its order and without repetitions."""

    def in_part(part: Lines, port: str, network: str) -> list[dict[str, Any]]:
        values = {words[0]: words[1] for words in part if len(words) > 1 and words[0] != "remote"}
        port, network = values.get("port", values.get("rport", port)), values.get("proto", network)
        return [
            {
                "server": words[1].strip("[]"),
                "server_port": valid_port(words[2] if len(words) > 2 else port),
                "network": _network(words[3] if len(words) > 3 else network),
            }
            for words in part
            if words[0] == "remote" and len(words) > 1
        ]

    defaults = {words[0]: words[1] for words in lines if len(words) > 1}
    port, network = defaults.get("port", defaults.get("rport", "1194")), defaults.get("proto", "udp")
    found: list[dict[str, Any]] = []
    for part in [*([words for words in map(_words, text.splitlines()) if words] for text in connections), lines]:
        found += [remote for remote in in_part(part, port, network) if remote not in found]
    if not found:
        raise ValueError("This OpenVPN file has no server address (remote).")
    return found


def _login(blocks: Blocks) -> tuple[str, str]:
    lines = [line.strip("\r") for line in blocks.get(_LOGIN, "").split("\n")]
    return lines[0].strip(), lines[1] if len(lines) > 1 else ""


# --------------------------------------------------------------------------- changing the file


def split_login(text: str) -> tuple[str, str, str]:
    """(the file without the login, user name, password)"""
    user, password = _login(_read(text)[1])
    if not user:
        return text, "", ""
    return _BLOCK.sub(lambda m: f"{_LOGIN}\n" if m[1].lower() == _LOGIN else m[0], text), user, password


def with_login(text: str, user: str, password: str) -> str:
    """Put the login into the file, in place of an older one."""
    if not user or "\n" in user or "\n" in password:
        return text
    bare = split_login(text)[0]
    kept = "\n".join(line for line in bare.splitlines() if _words(line)[:1] != [_LOGIN])
    return f"{kept}\n<{_LOGIN}>\n{user}\n{password}\n</{_LOGIN}>\n"


def inline_files(text: str, folder: Path) -> str:
    """Take over certificates and keys that lie next to the file, as OpenVPN itself does."""
    _, blocks, _ = _read(text)
    added, result = [], []
    for line in text.splitlines():
        words = _words(line)
        name = words[0] if words else ""
        if name in _FILES and name not in blocks and len(words) > 1 and words[1] != "[inline]":
            candidate = folder / words[1]
            # Only files next to this one: a foreign configuration must not be able to read other folders.
            if candidate.parent == folder and candidate.is_file() and candidate.stat().st_size <= _LARGEST_FILE:
                added.append(f"<{name}>\n{candidate.read_text(encoding='utf-8', errors='replace').strip()}\n</{name}>")
                if name in ("tls-auth", "secret") and len(words) > 2:
                    added.append(f"key-direction {words[2]}")
                continue
        result.append(line)
    return "\n".join([*result, *added]) + "\n" if added else text


def _only(text: str, server: str) -> str:
    """The same file with the addresses of one server."""

    def keep(line: str) -> bool:
        words = _words(line)
        return words[:1] != ["remote"] or (len(words) > 1 and words[1].strip("[]") == server)

    def block(match: re.Match[str]) -> str:
        if match[1].lower() != "connection":
            return match[0]
        return match[0] if any(words[:1] == ["remote"] and words[1:2] == [server] for words in map(_words, match[2].splitlines())) else ""

    return "\n".join(line for line in _BLOCK.sub(block, text).splitlines() if keep(line)) + "\n"


# --------------------------------------------------------------------------- links


def text_of(uri: str) -> str:
    """The file inside a link."""
    return decode_base64(uri.partition("://")[2].partition("#")[0])


def _to_link(text: str, name: str) -> str:
    return f"{SCHEME}://{base64.urlsafe_b64encode(text.encode()).decode().rstrip('=')}#{quote(name)}"


def links_in(text: str) -> list[str]:
    """One link per server. A server with several ports stays together, and the core tries them in turn."""
    text = text.replace("\r\n", "\n").strip() + "\n"
    lines, _, connections = _read(text)
    servers = list(dict.fromkeys(remote["server"] for remote in _remotes(lines, connections)))
    title = next((" ".join(words[2:]) for words in lines if words[0] == "setenv" and words[1:2] == ["FRIENDLY_NAME"]), "")
    if len(servers) == 1:
        return [_to_link(text, title)]
    return [_to_link(_only(text, server), f"{title} {server}".strip()) for server in servers[:_MOST_SERVERS]]


def parse_link(uri: str) -> ProxyLink:
    text = text_of(uri)
    if not looks_like(text):
        raise ValueError("The OpenVPN link is damaged.")
    outbound = _build(text)
    first = outbound["servers"][0]
    networks = " + ".join(sorted({remote["network"].upper() for remote in outbound["servers"]}, reverse=True))
    name = unquote(uri.partition("#")[2]).strip() or f"{first['server']}:{first['server_port']}"
    return ProxyLink("OpenVPN", first["server"], first["server_port"], name, networks, outbound)


# --------------------------------------------------------------------------- the core's configuration


class _Options:
    """The directives of a file by name. The last one counts."""

    def __init__(self, lines: Lines, blocks: Blocks) -> None:
        self._values = {words[0]: words[1:] for words in lines}
        self._blocks = blocks

    def __contains__(self, name: str) -> bool:
        return name in self._values or name in self._blocks

    def get(self, name: str, default: str = "", position: int = 0) -> str:
        words = self._values.get(name, [])
        return words[position] if len(words) > position else default

    def block(self, name: str) -> str:
        return self._blocks.get(name, "")

    def direction(self, of: str) -> str:
        raw = self.get("key-direction") or self.get(of, position=1)
        return {"0": "server", "1": "client"}.get(raw, "")

    def number(self, name: str, position: int = 0) -> int:
        raw = self.get(name, position=position)
        return int(raw) if raw.isdigit() else 0

    def material(self, name: str) -> list[str]:
        """Certificates and keys, without the comments around them."""
        if name in self._blocks:
            parts = _PEM.findall(self._blocks[name].replace("\r", ""))
            if not parts:
                raise ValueError(f"The <{name}> part of this OpenVPN file is damaged.")
            return [line.strip() for part in parts for line in part.splitlines() if line.strip()]
        if name in self._values:
            raise ValueError(
                f"This OpenVPN file needs the separate file '{self.get(name)[:80]}'. "
                "Keep both in the same folder and use \"Open file\"."
            )
        return []


def _seconds(value: int) -> str:
    return f"{value}s"


def _tls(options: _Options) -> dict[str, Any]:
    tls: dict[str, Any] = {}
    if authority := options.material("ca"):
        tls["certificate"] = authority
    if prints := _fingerprints(options):
        tls["peer_fingerprint"] = prints
    if not tls:
        raise ValueError("This OpenVPN file has no certificate of the provider (<ca>).")
    certificate, key = options.material("cert"), options.material("key")
    if bool(certificate) != bool(key):
        raise ValueError("This OpenVPN file has only one half of your certificate and key (<cert> and <key>).")
    if key:
        if any("ENCRYPTED" in line for line in key):
            raise ValueError("The private key in this OpenVPN file is protected by a password, which is not supported.")
        tls["client_certificate"], tls["client_key"] = certificate + options.material("extra-certs"), key

    for name, kind in (("tls-crypt-v2", "tls_crypt_v2"), ("tls-crypt", "tls_crypt"), ("tls-auth", "tls_auth")):
        if name in options:
            tls["control_wrap"] = {"type": kind, "key": options.material(name)}
            if name == "tls-auth" and (direction := options.direction(name)):
                tls["control_wrap"]["direction"] = direction
            break

    if expected := options.get("verify-x509-name"):
        tls["server_name"] = expected
        kind = options.get("verify-x509-name", "subject", 1)
        tls["server_name_type"] = kind if kind in ("name", "name-prefix") else "subject"
    if purpose := options.get("remote-cert-eku"):
        tls["remote_certificate_eku"] = purpose
    elif options.get("remote-cert-tls") == "server":
        tls["remote_certificate_tls"] = "server"
    else:
        tls["remote_certificate_tls"] = "none"  # OpenVPN does not check it without this directive either
        if options.get("ns-cert-type") == "server":
            tls["ns_certificate_type"] = "server"
    for name, target in (("tls-version-min", "version_min"), ("tls-version-max", "version_max")):
        if (value := options.get(name)) in ("1.0", "1.1", "1.2", "1.3"):
            tls[target] = value
    if (profile := options.get("tls-cert-profile")) in ("insecure", "legacy", "preferred", "suiteb"):
        tls["certificate_profile"] = profile
    return tls


def _fingerprints(options: _Options) -> list[str]:
    raw = f"{options.get('peer-fingerprint')}\n{options.block('peer-fingerprint')}"
    found = [re.sub(r"[^0-9a-f]", "", line.lower()) for line in raw.splitlines()]
    return [item for item in found if len(item) == 64]


def _ciphers(options: _Options) -> dict[str, Any]:
    raw = options.get("data-ciphers") or options.get("ncp-ciphers")
    ciphers: list[str] = []
    for name in raw.upper().split(":") if raw else ["DEFAULT"]:
        name = name.lstrip("?")
        ciphers += _DEFAULT_CIPHERS if name == "DEFAULT" else [name] if name else []
    old = options.get("cipher").upper()
    if old and old not in ciphers:
        ciphers.append(old)
    result: dict[str, Any] = {"data_ciphers": list(dict.fromkeys(ciphers))}
    if fallback := options.get("data-ciphers-fallback").upper() or old:
        result["data_ciphers_fallback"] = fallback
    return result


def _compression(options: _Options) -> dict[str, Any]:
    """Accepts packed data from the server, but never packs anything itself: that would weaken the encryption."""
    if "comp-lzo" in options:
        mode = options.get("comp-lzo", "adaptive")
        return {"compression_lzo": "no"} if mode in ("no", "none") else {"compression_lzo": "asym", "allow_compression": "asym"}
    if "compress" in options:
        method = options.get("compress", "stub")
        if method == "lzo":
            return {"compression_lzo": "asym", "allow_compression": "asym"}
        if method in ("lz4", "lz4-v2"):
            return {"compression": method, "allow_compression": "asym"}
        if method in ("stub", "stub-v2"):
            return {"compression": method}
    return {}


def _static(options: _Options) -> dict[str, Any]:
    """The old mode with one shared key and no certificates."""
    local, peer = options.get("ifconfig"), options.get("ifconfig", position=1)
    if not local or not peer:
        raise ValueError("This OpenVPN file with a static key has no addresses (ifconfig).")
    result: dict[str, Any] = {
        "mode": "static_key",
        "static_key": options.material("secret"),
        "address": [f"{local}/30"],
        "peer_address": peer,
        "cipher": options.get("cipher", "BF-CBC").upper(),
    }
    if direction := options.direction("secret"):
        result["key_direction"] = direction
    return result


def _build(text: str) -> dict[str, Any]:
    lines, blocks, connections = _read(text)
    options = _Options(lines, blocks)
    for name, message in _NOT_SUPPORTED.items():
        if name in options or any(words[0] == name for part in connections for words in map(_words, part.splitlines()) if words):
            raise ValueError(message)
    if options.get("dev-type", options.get("dev")).lower().startswith("tap"):
        raise ValueError("This OpenVPN file uses a TAP adapter. Only TUN is supported.")

    outbound: dict[str, Any] = {"type": OPENVPN, "servers": _remotes(lines, connections)}
    if "remote-random" in options:
        outbound["remote_random"] = True
    if "secret" in options:
        outbound |= _static(options)
    else:
        outbound["tls"] = _tls(options)
        outbound |= _ciphers(options)
        if _LOGIN in options:
            outbound["username"], outbound["password"] = _login(blocks)
        if options.number("reneg-sec"):
            outbound["renegotiate_interval"] = _seconds(options.number("reneg-sec"))
        elif options.get("reneg-sec") == "0":
            outbound["renegotiate_disabled"] = True
    if digest := options.get("auth"):
        outbound["auth"] = digest.upper()
    outbound |= _compression(options)
    if 576 <= options.number("tun-mtu") <= 9000:
        outbound["mtu"] = options.number("tun-mtu")
    only_udp = all(remote["network"] == "udp" for remote in outbound["servers"])
    if only_udp and options.number("fragment") >= 68:
        outbound["fragment"] = options.number("fragment")
    if options.get("mssfix") == "0":
        outbound["mss_fix_disabled"] = True
    elif options.number("mssfix"):
        outbound["mss_fix"] = options.number("mssfix")
    if interval := options.number("ping") or options.number("keepalive"):
        outbound["ping_interval"] = _seconds(interval)
    if restart := options.number("ping-restart") or options.number("keepalive", 1):
        outbound["ping_restart"] = _seconds(restart)
    return outbound
