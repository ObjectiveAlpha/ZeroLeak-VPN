"""DNS, WebRTC (STUN) and IPv6 leak tests."""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import random
import socket
import struct
import uuid
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Protocol

import psutil

from ..constants import TUN_NAME
from ..system.shell import powershell
from ..tables import SANCTIONED_COUNTRY_CODES
from .probes import http_get

log = logging.getLogger(__name__)

_STUN_SERVERS = (("stun.l.google.com", 19302), ("stun.cloudflare.com", 3478))
_STUN_COOKIE = 0x2112A442

# The tunnel asks 1.1.1.1 and nobody else, so every other answer took a way outside the VPN.
_VPN_RESOLVER = "cloudflare"
_VPN_RESOLVER_NETWORKS = tuple(  # https://www.cloudflare.com/ips/
    ipaddress.ip_network(text)
    for text in (
        "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18", "108.162.192.0/18",
        "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
        "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22", "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32",
        "2405:b500::/32", "2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32",
    )
)  # fmt: skip

# Answers with the address of the visitor. An IPv6 address instead of a name, because the DNS
# of the tunnel never returns IPv6 addresses and a name would therefore always look safe.
_IPV6_ECHO = "https://[2606:4700:4700::1111]/cdn-cgi/trace"


# --------------------------------------------------------------------------- DNS


class Reporter(Protocol):
    """Receives the steps while a test is running."""

    def enter(self, step_id: str, detail: str = "") -> None: ...

    def note(self, detail: str) -> None: ...

    def result(self, status: str, detail: str) -> None: ...


_LIGHTS = {"safe": "done", "unknown": "warn", "leak": "failed"}


def _resolvers_from_ip_api(report: Reporter) -> list[dict[str, str]]:
    found = []
    for number in (1, 2):
        report.note(f"Question {number} of 2")
        if answer := who_answers():
            found.append(answer)
    return found


def who_answers() -> dict[str, str]:
    """The DNS server that asks for a new name on behalf of this computer. Empty when the test server is silent."""
    try:
        info = json.loads(http_get(f"http://{uuid.uuid4().hex}.edns.ip-api.com/json", 5.0)[1].decode("utf-8")).get("dns") or {}
    except (OSError, ValueError) as exc:
        log.debug("The DNS server cannot be seen from outside: %s", exc)
        return {}
    return {"ip": info["ip"], "info": info.get("geo") or "Unknown"} if info.get("ip") else {}


def _resolvers_from_bash_ws(report: Reporter) -> list[dict[str, str]]:
    test_id = str(random.randint(1_000_000, 9_999_999))
    for index in range(1, 5):
        report.note(f"Question {index} of 4")
        try:
            socket.gethostbyname(f"{index}.{test_id}.bash.ws")
        except OSError:
            pass  # the name does not have to exist, only the query matters
    report.note("Reading who asked")
    try:
        _, body = http_get(f"https://bash.ws/dnsleak/test/{test_id}?json", 7.0)
        entries = json.loads(body.decode("utf-8"))
    except (OSError, ValueError) as exc:
        log.debug("bash.ws DNS probe failed: %s", exc)
        return []
    found = []
    for entry in entries:
        if entry.get("type") == "dns" and entry.get("ip"):
            country, asn = entry.get("country_name") or entry.get("country") or "", entry.get("asn") or ""
            found.append({"ip": entry["ip"], "info": f"{country} ({asn})" if asn else country or "Unknown"})
    return found


def _adapter_dns() -> str:
    result = powershell(
        "(Get-DnsClientServerAddress -AddressFamily IPv4 | Where-Object { $_.ServerAddresses.Count -gt 0 } | "
        "ForEach-Object { \"$($_.InterfaceAlias): $($_.ServerAddresses -join ', ')\" }) -join ' | '",
        label="read adapter DNS",
    )
    return result.out or "Unknown"


DNS_STEPS = ("adapter_dns", "dns_ask_1", "dns_ask_2", "dns_judge")
DEEP_STEPS = ("webrtc", "ipv6", *DNS_STEPS)


def _is_vpn_resolver(resolver: dict[str, str]) -> bool:
    if _VPN_RESOLVER in resolver["info"].lower():
        return True
    try:
        address = ipaddress.ip_address(resolver["ip"])
    except ValueError:
        return False
    return any(address.version == network.version and address in network for network in _VPN_RESOLVER_NETWORKS)


def judge_dns(resolvers: list[dict[str, str]], exit_country_code: str, connected: bool) -> tuple[str, str]:
    """(verdict, sentence for the user) for the DNS servers that were seen from outside."""
    if not resolvers:
        return "unknown", "The test servers did not answer, so there is no result."
    if not connected:
        return "unknown", "The VPN is off. These are the DNS servers you use without it."
    reasons = [
        f"{r['ip']} ({r['info']}) answered, which is not the DNS of the VPN" for r in resolvers if not _is_vpn_resolver(r)
    ]
    if exit_country_code.upper() in SANCTIONED_COUNTRY_CODES:
        reasons.append(f"The exit address itself is in a restricted country ({exit_country_code})")
    return ("leak", "; ".join(reasons)) if reasons else ("safe", "Only the DNS of the VPN answered.")


def dns_leak_test(exit_country_code: str, report: Reporter, *, connected: bool) -> dict[str, Any]:
    """Find out which DNS servers really answer this computer's queries."""

    def describe(found: list[dict[str, str]]) -> None:
        text = ", ".join(dict.fromkeys(f"{r['ip']} ({r['info']})" for r in found))
        report.result("done" if found else "warn", text or "The test server did not answer")

    report.enter("adapter_dns")
    adapter_dns = _adapter_dns()
    report.result("done", adapter_dns)
    report.enter("dns_ask_1")
    first = _resolvers_from_ip_api(report)
    describe(first)
    report.enter("dns_ask_2")
    second = _resolvers_from_bash_ws(report)
    describe(second)
    report.enter("dns_judge")
    resolvers = list({r["ip"]: r for r in first + second}.values())
    verdict, status = judge_dns(resolvers, exit_country_code, connected)
    log.info("DNS leak test: %s - %s", verdict, status)
    report.result(_LIGHTS[verdict], status)
    return {"verdict": verdict, "status": status, "resolvers": resolvers, "adapter_dns": adapter_dns}


# --------------------------------------------------------------------------- WebRTC


def _stun_address(host: str, port: int, source: str = "", timeout: float = 3.5) -> str:
    """Public IP that a WebRTC peer would see (RFC 5389 binding request), sent from ``source``."""
    transaction = os.urandom(12)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            if source:
                sock.bind((source, 0))
            sock.sendto(struct.pack("!HHI12s", 0x0001, 0, _STUN_COOKIE, transaction), (host, port))
            data = sock.recvfrom(1024)[0]
    except OSError as exc:
        log.debug("STUN %s failed: %s", host, exc)
        return ""
    if len(data) < 20:
        return ""
    message_type, length, _, reply_id = struct.unpack("!HHI12s", data[:20])
    if message_type != 0x0101 or reply_id != transaction:
        return ""
    position, end = 20, min(len(data), 20 + length)
    while position + 4 <= end:
        kind, size = struct.unpack("!HH", data[position : position + 4])
        value = data[position + 4 : position + 4 + size]
        if len(value) >= 8 and value[1] == 0x01:
            if kind == 0x0020:  # XOR-MAPPED-ADDRESS
                return socket.inet_ntoa(struct.pack("!I", struct.unpack("!I", value[4:8])[0] ^ _STUN_COOKIE))
            if kind == 0x0001:  # MAPPED-ADDRESS
                return socket.inet_ntoa(value[4:8])
        position += 4 + ((size + 3) & ~3)
    return ""


def _local_addresses() -> list[str]:
    """IPv4 addresses of the active adapters. Browsers send WebRTC requests from each of them."""
    stats = psutil.net_if_stats()
    return [
        item.address
        for name, items in psutil.net_if_addrs().items()
        if name in stats and stats[name].isup
        for item in items
        if item.family == socket.AF_INET and not item.address.startswith(("127.", "169.254."))
    ]


def webrtc_addresses() -> list[str]:
    """Public addresses that a website could learn through WebRTC."""
    questions = [(host, port, source) for host, port in _STUN_SERVERS for source in ("", *_local_addresses())]
    with ThreadPoolExecutor(max_workers=len(questions), thread_name_prefix="stun") as pool:
        answers = list(pool.map(lambda question: _stun_address(*question), questions))
    return list(dict.fromkeys(address for address in answers if address))


def _webrtc_test(exit_ip: str) -> dict[str, Any]:
    seen = webrtc_addresses()
    exposed = [ip for ip in seen if exit_ip and ip != exit_ip]
    if not seen:
        return {"verdict": "safe", "status": "STUN is blocked, so WebRTC reveals no address.", "ips": []}
    if exposed:
        return {"verdict": "leak", "status": f"WebRTC reveals {', '.join(exposed)} instead of {exit_ip}.", "ips": seen}
    if not exit_ip:
        return {"verdict": "unknown", "status": f"WebRTC shows {', '.join(seen)}; the exit IP is unknown.", "ips": seen}
    return {"verdict": "safe", "status": "WebRTC shows only the VPN address.", "ips": seen}


# --------------------------------------------------------------------------- IPv6


def _own_ipv6_networks() -> list[ipaddress.IPv6Network]:
    """The public IPv6 networks of this computer, without the virtual adapter of the VPN."""
    networks = []
    for name, items in psutil.net_if_addrs().items():
        for item in items if name != TUN_NAME else ():
            if item.family == socket.AF_INET6:
                address = ipaddress.IPv6Address(item.address.split("%", 1)[0])
                if address.is_global:
                    networks.append(ipaddress.IPv6Network((address, 64), strict=False))
    return networks


def _seen_ipv6() -> str:
    """The IPv6 address that a website sees, or an empty string when IPv6 does not get out."""
    try:
        _, body = http_get(_IPV6_ECHO, 4.0)
    except (OSError, ValueError) as exc:
        log.debug("IPv6 probe failed (expected when protected): %s", exc)
        return ""
    lines = dict(line.split("=", 1) for line in body.decode("utf-8", errors="replace").splitlines() if "=" in line)
    address = lines.get("ip", "")
    return address if ":" in address else ""


def _ipv6_test() -> dict[str, Any]:
    own, seen = _own_ipv6_networks(), _seen_ipv6()
    if seen and any(ipaddress.IPv6Address(seen) in network for network in own):
        return {"verdict": "leak", "status": f"IPv6 traffic leaves directly as {seen}.", "ip": seen}
    if seen:
        return {"verdict": "safe", "status": f"IPv6 goes through the VPN as {seen}.", "ip": seen}
    status = "This computer has an IPv6 address, but nothing leaves through it." if own else "No IPv6 leaves this computer."
    return {"verdict": "safe", "status": status, "ip": ""}


def deep_leak_test(exit_ip: str, exit_country_code: str, report: Reporter, *, connected: bool) -> dict[str, Any]:
    """All three leak tests with one overall verdict."""
    report.enter("webrtc")
    webrtc = _webrtc_test(exit_ip)
    report.result(_LIGHTS[webrtc["verdict"]], webrtc["status"])
    report.enter("ipv6")
    ipv6 = _ipv6_test()
    report.result(_LIGHTS[ipv6["verdict"]], ipv6["status"])
    dns = dns_leak_test(exit_country_code, report, connected=connected)
    verdicts = {webrtc["verdict"], ipv6["verdict"], dns["verdict"]}
    overall = "leak" if "leak" in verdicts else "unknown" if "unknown" in verdicts else "safe"
    log.info("Deep leak test: %s | WebRTC: %s | IPv6: %s", overall, webrtc["status"], ipv6["status"])
    return {"verdict": overall, "webrtc": webrtc, "ipv6": ipv6, "dns": dns}
