"""Decode raw IPv4 packets into readable rows. No I/O."""

from __future__ import annotations

import socket
import struct
import time
from dataclasses import dataclass

_HTTP_PREFIXES = (b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ", b"OPTIONS ", b"PATCH ", b"HTTP/1.")
_PROTOCOLS = {1: "ICMP", 6: "TCP", 17: "UDP"}


@dataclass
class Packet:
    id: int
    time: str
    outbound: bool
    transport: str
    protocol: str
    local_port: int
    remote_ip: str
    remote_port: int
    host: str
    summary: str
    text: str
    payload: bytes
    process: str = "System"

    @property
    def is_control(self) -> bool:
        return self.transport == "TCP" and not self.payload

    @property
    def address(self) -> str:
        name = self.host or self.remote_ip
        return f"{name}:{self.remote_port}" if self.remote_port else name


def tls_server_name(payload: bytes) -> str:
    """Server name from a TLS ClientHello, or an empty string."""
    try:
        if len(payload) < 43 or payload[0] != 0x16 or payload[5] != 0x01:
            return ""
        position = 43
        position += 1 + payload[position]  # session id
        position += 2 + struct.unpack_from("!H", payload, position)[0]  # cipher suites
        position += 1 + payload[position]  # compression methods
        end = min(len(payload), position + 2 + struct.unpack_from("!H", payload, position)[0])
        position += 2
        while position + 4 <= end:
            kind, size = struct.unpack_from("!HH", payload, position)
            position += 4
            if kind == 0 and payload[position + 2] == 0:
                length = struct.unpack_from("!H", payload, position + 3)[0]
                return payload[position + 5 : position + 5 + length].decode("ascii", errors="ignore")
            position += size
    except (IndexError, struct.error):
        pass
    return ""


def dns_query_name(payload: bytes) -> str:
    """Name of the first question in a DNS message."""
    labels, position = [], 12
    while position < len(payload):
        length = payload[position]
        if length == 0 or length & 0xC0:
            break
        labels.append(payload[position + 1 : position + 1 + length].decode("ascii", errors="ignore"))
        position += 1 + length
    return ".".join(labels)


def hex_dump(data: bytes, limit: int = 4096) -> str:
    if not data:
        return "(no payload: control or handshake packet)"
    lines = []
    for offset in range(0, min(len(data), limit), 16):
        row = data[offset : min(offset + 16, limit)]
        hex_part = " ".join(f"{byte:02X}" for byte in row).ljust(47)
        ascii_part = "".join(chr(byte) if 32 <= byte <= 126 else "." for byte in row)
        lines.append(f"{offset:04X}   {hex_part}   {ascii_part}")
    if len(data) > limit:
        lines.append(f"... {len(data) - limit} more bytes")
    return "\n".join(lines)


def _describe(transport: str, ports: tuple[int, int], payload: bytes) -> tuple[str, str, str, str]:
    """(protocol, host, one-line summary, decoded text) of a payload."""
    if not payload:
        return transport, "", "Control packet, no payload", ""
    if payload.startswith(_HTTP_PREFIXES):
        text = payload.decode("utf-8", errors="replace")
        lines = text.splitlines()
        host = next((line.split(":", 1)[1].strip() for line in lines[1:20] if line.lower().startswith("host:")), "")
        return "HTTP", host, lines[0].strip(), text
    if 53 in ports:
        body = payload[2:] if transport == "TCP" else payload  # DNS over TCP has a length prefix
        name = dns_query_name(body)
        kind = "DNS answer" if len(body) > 2 and body[2] & 0x80 else "DNS query"
        return "DNS", name, f"{kind}: {name}" if name else f"DNS message ({len(payload)} bytes)", ""
    if name := tls_server_name(payload):
        return "HTTPS", name, f"TLS connection to {name}", ""
    if 443 in ports:
        return "HTTPS", "", f"Encrypted data ({len(payload)} bytes)", ""
    preview = "".join(chr(byte) if 32 <= byte <= 126 else "." for byte in payload[:90])
    return transport, "", f"{len(payload)} bytes: {preview}", ""


def parse(raw: bytes, local_ip: str, packet_id: int) -> Packet | None:
    """Parse one captured packet; ``None`` for loopback or malformed data."""
    if len(raw) < 20 or raw[0] >> 4 != 4:
        return None
    header = (raw[0] & 0x0F) * 4
    source, destination = socket.inet_ntoa(raw[12:16]), socket.inet_ntoa(raw[16:20])
    if len(raw) < header + 8 or source.startswith("127.") or destination.startswith("127."):
        return None

    transport = _PROTOCOLS.get(raw[9], f"IP {raw[9]}")
    source_port = destination_port = 0
    payload = b""
    if transport == "TCP":
        if len(raw) < header + 20:
            return None
        source_port, destination_port = struct.unpack_from("!HH", raw, header)
        payload = raw[header + (raw[header + 12] >> 4) * 4 :]
    elif transport == "UDP":
        source_port, destination_port = struct.unpack_from("!HH", raw, header)
        payload = raw[header + 8 :]
    elif transport == "ICMP":
        payload = raw[header + 8 :]

    outbound = source == local_ip
    protocol, host, summary, text = _describe(transport, (source_port, destination_port), payload)
    return Packet(
        id=packet_id,
        time=time.strftime("%H:%M:%S"),
        outbound=outbound,
        transport=transport,
        protocol=protocol,
        local_port=source_port if outbound else destination_port,
        remote_ip=destination if outbound else source,
        remote_port=destination_port if outbound else source_port,
        host=host,
        summary=summary,
        text=text,
        payload=payload,
    )
