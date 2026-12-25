"""Check which popular services open: directly, through the VPN, or through any server."""

from __future__ import annotations

import hashlib
import logging
import re
import socket
import ssl
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from ..errors import UserError
from .probes import socks5_connect

log = logging.getLogger(__name__)

OPEN, REFUSED, CLOSED = "open", "refused", "closed"


@dataclass(frozen=True)
class Site:
    id: str
    name: str
    group: str
    host: str
    path: str = "/"
    refused_text: str = ""  # appears in the answer when the country is not served


SITES = (
    Site("chatgpt", "ChatGPT", "AI", "api.openai.com", "/compliance/cookie_requirements", "unsupported_country"),
    Site("claude", "Claude", "AI", "claude.ai", "/login", "app-unavailable-in-region"),
    Site("gemini", "Gemini", "AI", "gemini.google.com", "/app"),
    Site("youtube", "YouTube", "Video and music", "www.youtube.com", "/generate_204"),
    Site("netflix", "Netflix", "Video and music", "www.netflix.com", "/title/80018499"),
    Site("spotify", "Spotify", "Video and music", "open.spotify.com"),
    Site("telegram", "Telegram", "Social", "web.telegram.org"),
    Site("instagram", "Instagram", "Social", "www.instagram.com", "/accounts/login/"),
    Site("x", "X (Twitter)", "Social", "x.com"),
    Site("whatsapp", "WhatsApp", "Social", "web.whatsapp.com"),
    Site("discord", "Discord", "Social", "discord.com", "/login"),
    Site("steam", "Steam", "Games", "store.steampowered.com"),
    Site("epic", "Epic Games", "Games", "store.epicgames.com", "/en-US/"),
    Site("playstation", "PlayStation", "Games", "store.playstation.com", "/en-us/pages/latest"),
    Site("github", "GitHub", "Work", "github.com", "/login"),
    Site("google_play", "Google Play", "Work", "play.google.com", "/store/apps"),
    Site("paypal", "PayPal", "Money", "www.paypal.com", "/signin"),
    Site("binance", "Binance", "Money", "www.binance.com", "/en"),
)

_REFUSED_CODES = (403, 451)
CUSTOM_GROUP = "My websites"
MAX_CUSTOM = 40

# OpenSSL reasons that only mean "Windows has not loaded this issuer yet"
_UNKNOWN_ISSUER = (2, 20)


def parse_custom(address: str, name: str = "") -> dict[str, str]:
    """A website typed by the user, checked and ready to be stored."""
    text = address.strip()
    parts = urlsplit(text if "://" in text else f"https://{text}")
    try:
        host = (parts.hostname or "").strip(".").encode("idna").decode("ascii").lower()
        port = parts.port
    except (UnicodeError, ValueError):
        host, port = "", None
    if not re.fullmatch(r"(?=.{4,253}$)([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z0-9-]{2,}", host) or port not in (None, 80, 443):
        raise UserError("Enter the address of a website, for example example.com.", "bad_site")
    path = re.sub(r"[^\x21-\x7e]", "", parts.path + (f"?{parts.query}" if parts.query else "")) or "/"
    label = " ".join(name.split())[:40] or str(parts.hostname).strip(".").removeprefix("www.")[:40]
    return {"id": "my_" + hashlib.sha256((host + path).encode()).hexdigest()[:10], "name": label, "host": host, "path": path}


def all_sites(custom: list[dict[str, Any]]) -> list[Site]:
    """The built-in services followed by the user's own websites."""
    own = [
        Site(str(item["id"]), str(item["name"]), CUSTOM_GROUP, str(item["host"]), str(item.get("path") or "/"))
        for item in custom
        if isinstance(item, dict) and item.get("id") and item.get("name") and item.get("host")
    ]
    return [*SITES, *own]


def _request(sock: socket.socket, site: Site, timeout: float, *, verify: bool) -> tuple[int, str]:
    context = ssl.create_default_context()
    if not verify:
        context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
    with context.wrap_socket(sock, server_hostname=site.host) as tls:
        tls.settimeout(timeout)
        tls.sendall(
            (
                f"GET {site.path} HTTP/1.1\r\nHost: {site.host}\r\nConnection: close\r\nAccept: text/html,*/*\r\n"
                "Accept-Language: en-US,en;q=0.9\r\nAccept-Encoding: identity\r\n"
                "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
                "Chrome/140.0.0.0 Safari/537.36\r\n\r\n"
            ).encode()
        )
        data = b""
        while len(data) < 24_000:
            chunk = tls.recv(8192)
            if not chunk:
                break
            data += chunk
    text = data.decode("utf-8", errors="replace")
    match = re.match(r"HTTP/\d(?:\.\d)? (\d{3})", text)
    if not match:
        raise OSError("no valid answer")
    return int(match.group(1)), text


def _judge(site: Site, code: int, text: str) -> str:
    lowered = text.lower()
    if site.refused_text and site.refused_text in lowered:
        return REFUSED
    if "cf-mitigated: challenge" in lowered:
        return OPEN  # only a "are you human" page, which a browser passes
    return REFUSED if code in _REFUSED_CODES else OPEN


def check(site: Site, proxy_port: int = 0, timeout: float = 9.0) -> dict[str, Any]:
    """Result for one service. ``proxy_port`` is a local SOCKS5 port, 0 means direct."""
    started = time.perf_counter()
    code = 0

    def load(verify: bool) -> tuple[int, str]:
        if proxy_port:
            with socks5_connect(("127.0.0.1", proxy_port), "", "", (site.host, 443), timeout) as sock:
                return _request(sock, site, timeout, verify=verify)
        with socket.create_connection((site.host, 443), timeout=timeout) as sock:
            return _request(sock, site, timeout, verify=verify)

    try:
        try:
            code, text = load(True)
        except ssl.SSLCertVerificationError as exc:
            if exc.verify_code not in _UNKNOWN_ISSUER:
                raise
            # Browsers fetch missing issuers themselves. Nothing private is sent here, so look at the page anyway.
            code, text = load(False)
        result = _judge(site, code, text)
    except (OSError, ValueError) as exc:
        log.debug("%s does not open: %s", site.name, exc)
        result = CLOSED
    return {"id": site.id, "result": result, "code": code, "ms": int((time.perf_counter() - started) * 1000)}


def check_all(
    sites: list[Site], on_result: Callable[[dict[str, Any]], None], proxy_port: int = 0, timeout: float = 9.0
) -> list[dict[str, Any]]:
    results = []
    with ThreadPoolExecutor(max_workers=10, thread_name_prefix="sites") as pool:
        for future in as_completed([pool.submit(check, site, proxy_port, timeout) for site in sites]):
            results.append(future.result())
            on_result(results[-1])
    log.info("Site check: %s", ", ".join(f"{r['id']}={r['result']}" for r in results))
    return results


def catalog(custom: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        {"id": s.id, "name": s.name, "group": s.group, "host": s.host, "custom": s.group == CUSTOM_GROUP}
        for s in all_sites(custom)
    ]
