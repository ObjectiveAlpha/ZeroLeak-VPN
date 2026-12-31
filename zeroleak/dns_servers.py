"""Public DNS servers for the DNS changer. The user can delete them and add others.

Services that have closed are left out, so every entry of the list can answer.
"""

from __future__ import annotations

from dataclasses import dataclass

STANDARD, SECURE, FAMILY = "standard", "secure", "family"


@dataclass(frozen=True)
class PublicDns:
    id: str
    name: str
    group: str  # standard: changes nothing, secure: blocks dangerous websites, family: adult websites too
    servers: tuple[str, ...]


def _group(group: str, *rows: tuple[str, str, str]) -> tuple[PublicDns, ...]:
    return tuple(PublicDns(key, name, group, tuple(servers.split())) for key, name, servers in rows)


PUBLIC_DNS = (
    *_group(
        STANDARD,
        ("google", "Google", "8.8.8.8 8.8.4.4 2001:4860:4860::8888 2001:4860:4860::8844"),
        ("cloudflare", "Cloudflare", "1.1.1.1 1.0.0.1 2606:4700:4700::1111 2606:4700:4700::1001"),
        ("opendns", "OpenDNS", "208.67.222.222 208.67.220.220"),
        ("opendns-2", "OpenDNS 2", "208.67.222.220 208.67.220.222"),
        ("yandex", "Yandex", "77.88.8.1 77.88.8.8 2a02:6b8::feed:ff 2a02:6b8:0:1::feed:ff"),
        ("quad9-open", "Quad9 without filter", "9.9.9.10 149.112.112.10 2620:fe::10 2620:fe::fe:10"),
        ("nextdns", "NextDNS", "45.90.28.230 45.90.30.230 2a07:a8c0::46:1af1 2a07:a8c1::46:1af1"),
        ("dns4eu", "DNS4EU", "86.54.11.100 86.54.11.200 2a13:1001::86:54:11:100 2a13:1001::86:54:11:200"),
        ("dns-watch", "DNS.WATCH", "84.200.70.40 84.200.69.80 2001:1608:10:25::9249:d69b 2001:1608:10:25::1c04:b12f"),
        ("hurricane", "Hurricane Electric", "74.82.42.42"),
        ("verisign", "Verisign", "64.6.64.6 64.6.65.6"),
        ("neustar-1", "Neustar 1", "156.154.70.1 156.154.71.1 2610:a1:1018::1 2610:a1:1019::1"),
        ("neustar-2", "Neustar 2", "156.154.70.5 156.154.71.5 2610:a1:1018::5 2610:a1:1019::5"),
        ("ultradns", "UltraDNS", "204.69.234.1 204.74.101.1"),
        ("level3-a", "Level 3 A", "209.244.0.3 209.244.0.4"),
        ("level3-b", "Level 3 B", "4.2.2.1 4.2.2.2"),
        ("level3-c", "Level 3 C", "4.2.2.3 4.2.2.4"),
        ("level3-d", "Level 3 D", "4.2.2.5 4.2.2.6"),
        ("qwest", "Qwest", "205.171.3.65 205.171.2.65"),
        ("dyn", "Dyn", "216.146.35.35 216.146.36.36"),
        ("orange", "Orange", "195.92.195.94 195.92.195.95"),
        ("shecan", "Shecan", "178.22.122.100 185.51.200.2"),
        ("electro", "Electro", "78.157.42.100 78.157.42.101"),
    ),
    *_group(
        SECURE,
        ("quad9", "Quad9", "9.9.9.9 149.112.112.112 2620:fe::fe 2620:fe::9"),
        ("cloudflare-secure", "Cloudflare Malware", "1.1.1.2 1.0.0.2 2606:4700:4700::1112 2606:4700:4700::1002"),
        ("adguard", "AdGuard", "94.140.14.14 94.140.15.15 2a10:50c0::ad1:ff 2a10:50c0::ad2:ff"),
        ("yandex-safe", "Yandex Safe", "77.88.8.88 77.88.8.2 2a02:6b8::feed:bad 2a02:6b8:0:1::feed:bad"),
        ("cleanbrowsing-secure", "CleanBrowsing Security", "185.228.168.9 185.228.169.9 2a0d:2a00:1::2 2a0d:2a00:2::2"),
        ("dns4eu-secure", "DNS4EU Protective", "86.54.11.13 86.54.11.213 2a13:1001::86:54:11:13 2a13:1001::86:54:11:213"),
        ("comodo-secure", "Comodo Secure", "8.26.56.26 8.20.247.20"),
        ("comodo", "Comodo", "156.154.70.22 156.154.71.22"),
        ("neustar-threat", "Neustar Threat Protection", "156.154.70.2 156.154.71.2 2610:a1:1018::2 2610:a1:1019::2"),
        ("safedns", "SafeDNS", "195.46.39.39 195.46.39.40"),
    ),
    *_group(
        FAMILY,
        ("cloudflare-family", "Cloudflare Family", "1.1.1.3 1.0.0.3 2606:4700:4700::1113 2606:4700:4700::1003"),
        ("opendns-family", "OpenDNS Family", "208.67.222.123 208.67.220.123"),
        ("adguard-family", "AdGuard Family", "94.140.14.15 94.140.15.16 2a10:50c0::bad1:ff 2a10:50c0::bad2:ff"),
        ("yandex-family", "Yandex Family", "77.88.8.7 77.88.8.3 2a02:6b8::feed:a11 2a02:6b8:0:1::feed:a11"),
        ("cleanbrowsing-family", "CleanBrowsing Family", "185.228.168.168 185.228.169.168 2a0d:2a00:1:: 2a0d:2a00:2::"),
        ("cleanbrowsing-adult", "CleanBrowsing Adult", "185.228.168.10 185.228.169.11 2a0d:2a00:1::1 2a0d:2a00:2::1"),
        ("dns4eu-family", "DNS4EU Child Protection", "86.54.11.11 86.54.11.211 2a13:1001::86:54:11:11 2a13:1001::86:54:11:211"),
        ("neustar-family", "Neustar Family", "156.154.70.3 156.154.71.3 2610:a1:1018::3 2610:a1:1019::3"),
        ("neustar-business", "Neustar Business", "156.154.70.4 156.154.71.4 2610:a1:1018::4 2610:a1:1019::4"),
    ),
)
