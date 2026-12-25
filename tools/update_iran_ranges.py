"""Write zeroleak/iran_ranges.py from two independent public sources.

    python tools/update_iran_ranges.py

An address only counts as Iranian when the registry (RIPE NCC) and the location database
(MaxMind, as published for sing-box) agree. A range that is Iranian on paper but used in
another country would send people there around the VPN and show their real address.
Run this before a release; the networks change a little every month.
"""

from __future__ import annotations

import ipaddress
import json
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CORE = ROOT / "ZeroLeak_Core" / "sing-box.exe"
TARGET = ROOT / "zeroleak" / "iran_ranges.py"

REGISTRY_URL = "https://stat.ripe.net/data/country-resource-list/data.json?resource=IR&v4_format=prefix"
LOCATION_URL = "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-ir.srs"

SMALLEST = 256  # addresses; smaller pieces are leftovers of the comparison
INSIDE = ("185.143.232.10",)  # ArvanCloud
OUTSIDE = ("1.1.1.1", "8.8.8.8", "188.245.10.1", "91.98.10.1", "46.224.10.1")

Network = ipaddress.IPv4Network


def _fetch(url: str) -> bytes:
    with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "ip-range-update"}), timeout=60) as answer:
        return answer.read()


def _networks(items: list[str]) -> list[Network]:
    found: list[Network] = []
    for text in items:
        first, dash, last = text.partition("-")
        if dash:
            found += ipaddress.summarize_address_range(ipaddress.IPv4Address(first.strip()), ipaddress.IPv4Address(last.strip()))
        else:
            found.append(ipaddress.IPv4Network(text, strict=False))
    return sorted(ipaddress.collapse_addresses(found))


def _registry() -> tuple[list[Network], str]:
    data = json.loads(_fetch(REGISTRY_URL))["data"]
    return _networks(data["resources"]["ipv4"]), str(data["query_time"])[:10]


def _locations() -> list[Network]:
    with tempfile.TemporaryDirectory() as folder:
        packed, plain = Path(folder) / "ir.srs", Path(folder) / "ir.json"
        packed.write_bytes(_fetch(LOCATION_URL))
        subprocess.run([str(CORE), "rule-set", "decompile", str(packed), "-o", str(plain)], check=True)
        rules = json.loads(plain.read_text(encoding="utf-8"))["rules"]
    return _networks([text for rule in rules for text in rule["ip_cidr"] if ":" not in text])


def _common(left: list[Network], right: list[Network]) -> list[Network]:
    result: list[Network] = []
    i = j = 0
    while i < len(left) and j < len(right):
        first = max(left[i].network_address, right[j].network_address)
        last = min(left[i].broadcast_address, right[j].broadcast_address)
        if first <= last:
            result += ipaddress.summarize_address_range(first, last)
        if left[i].broadcast_address < right[j].broadcast_address:
            i += 1
        else:
            j += 1
    return [network for network in ipaddress.collapse_addresses(result) if network.num_addresses >= SMALLEST]


def _check(networks: list[Network]) -> int:
    """Refuse a list that is obviously wrong. Returns the number of addresses."""
    total = sum(network.num_addresses for network in networks)
    if not 8_000_000 < total < 14_000_000:
        raise SystemExit(f"Refused: {total:,} addresses is not plausible for Iran.")
    for text, expected in [(t, True) for t in INSIDE] + [(t, False) for t in OUTSIDE]:
        if any(ipaddress.IPv4Address(text) in network for network in networks) != expected:
            raise SystemExit(f"Refused: {text} is {'missing' if expected else 'in the list'}.")
    return total


def main() -> int:
    registry, day = _registry()
    networks = _common(registry, _locations())
    total = _check(networks)
    lines, line = [], ""
    for network in networks:
        if len(line) + len(str(network)) > 108:
            lines.append(line.rstrip())
            line = ""
        line += f"{network} "
    lines.append(line.rstrip())
    TARGET.write_text(
        '"""Networks inside Iran. Written by tools/update_iran_ranges.py; do not edit by hand.\n\n'
        f"Registry of {day}: {len(networks)} ranges, {total:,} addresses. Each one is Iranian in the registry of\n"
        'RIPE NCC and in the location database of MaxMind.\n"""\n\n'
        "from __future__ import annotations\n\n"
        'IRAN_RANGES: tuple[str, ...] = tuple(\n    """\n' + "\n".join(lines) + '\n""".split()\n)\n',
        encoding="utf-8",
        newline="\n",
    )
    print(f"{TARGET.name}: {len(networks)} ranges, {total:,} addresses, registry of {day}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
