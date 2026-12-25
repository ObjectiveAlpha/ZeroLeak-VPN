"""What every kind of server link and configuration file is turned into."""

from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass
from typing import Any
from urllib.parse import SplitResult, parse_qs, unquote, urlsplit

from . import tactics

Outbound = dict[str, Any]
Params = dict[str, str]

_TRUE = {"1", "true", "yes"}


@dataclass(frozen=True)
class ProxyLink:
    protocol: str
    server: str
    port: int
    remark: str
    detail: str
    outbound: Outbound

    @property
    def summary(self) -> str:
        return f"{self.protocol} ({self.detail}) • {self.server}:{self.port} • {self.remark}"

    @property
    def uses_udp(self) -> bool:
        """Opening a TCP connection says nothing about this server."""
        return tactics.uses_udp(self.outbound)

    @property
    def needs_login(self) -> bool:
        """The file asks for a user name and password, and none was entered yet."""
        return self.outbound.get("type") == tactics.OPENVPN and self.outbound.get("username") == ""


def decode_base64(raw: str) -> str:
    """Decode standard or URL-safe Base64 with missing padding."""
    cleaned = "".join(raw.split()).replace("-", "+").replace("_", "/")
    cleaned += "=" * (-len(cleaned) % 4)
    try:
        return base64.b64decode(cleaned).decode("utf-8", errors="replace")
    except (binascii.Error, ValueError) as exc:
        raise ValueError("The text is not valid Base64.") from exc


def valid_port(raw: Any) -> int:
    try:
        port = int(raw)
    except (TypeError, ValueError):
        port = 0
    if not 0 < port < 65536:
        raise ValueError("The link has no valid port.")
    return port


def is_true(*values: str | None) -> bool:
    return any(str(value or "").lower() in _TRUE for value in values)


def csv(raw: str | None) -> list[str]:
    return [item.strip() for item in (raw or "").split(",") if item.strip()]


def split_url(uri: str) -> tuple[SplitResult, str, int, str, Params]:
    parts = urlsplit(uri)
    server = (parts.hostname or "").strip()
    if not server:
        raise ValueError("The link has no server address.")
    try:
        port = valid_port(parts.port)
    except ValueError as exc:
        raise ValueError("The link has no valid port.") from exc
    params = {
        key: values[0] if key == "extra" else unquote(values[0])
        for key, values in parse_qs(parts.query, keep_blank_values=True).items()
    }
    return parts, server, port, unquote(parts.fragment).strip() or f"{server}:{port}", params
