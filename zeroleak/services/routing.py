"""What leaves directly instead of through the VPN: domains, address ranges and apps."""

from __future__ import annotations

import ipaddress
import logging
import os
import re
import threading
from bisect import bisect_right
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import psutil

from ..core import live_rules
from ..errors import UserError
from ..iran_ranges import IRAN_RANGES
from ..tables import SANCTION_SENSITIVE_DOMAINS, SANCTION_SENSITIVE_EXECUTABLES
from .settings import SettingsStore

log = logging.getLogger(__name__)

_DOMAIN = re.compile(r"(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?")


def _normalize_target(raw: str) -> tuple[str, bool]:
    """Turn user input into (domain or CIDR, is_address)."""
    text = raw.strip().lower()
    if "://" in text:
        text = urlsplit(text).hostname or ""
    try:
        network = ipaddress.ip_network(text, strict=False)
        return (str(network.network_address) if network.num_addresses == 1 else str(network)), True
    except ValueError:
        pass
    text = text.split("/", 1)[0].removeprefix("*.").strip(".")
    host, _, port = text.partition(":")
    if port.isdigit():
        text = host
    try:
        text = text.encode("idna").decode("ascii")
    except UnicodeError:
        text = ""
    if not text or not _DOMAIN.fullmatch(text):
        raise UserError("Enter a domain, an IP address or a range such as 185.143.232.0/22.", "bad_target")
    # A rule covers the domain and everything below it, so "www." would only make it narrower.
    if text.startswith("www.") and text.count(".") >= 2:
        text = text.removeprefix("www.")
    return text, False


class RoutingRules:
    def __init__(self, settings: SettingsStore) -> None:
        self._settings = settings
        self._lock = threading.RLock()
        self._seen: set[str] = set()
        self._span_cache: tuple[tuple[str, ...], list[tuple[int, int]]] = ((), [])

    # ------------------------------------------------------------------ for the tunnel

    @property
    def paused(self) -> bool:
        """Guardian lets nothing leave without the VPN; the lists stay saved."""
        return self._settings.values.guardian

    def direct_domains(self) -> list[str]:
        values = self._settings.values
        if self.paused:
            return []
        base = [".ir"] if values.smart_iran_bypass else []
        return list(dict.fromkeys(base + values.custom_bypass_domains))

    def direct_cidrs(self) -> list[str]:
        values = self._settings.values
        if self.paused:
            return []
        base = list(IRAN_RANGES) if values.smart_iran_bypass else []
        return list(dict.fromkeys(base + values.custom_bypass_ips))

    def direct_apps(self) -> list[str]:
        if self.paused:
            return []
        return [path for path in self._settings.values.split_direct_apps if Path(path).exists()]

    def write_live_rules(self) -> bool:
        """Hand the present lists to the running core. Returns True when something changed."""
        exceptions = list(self._settings.values.adblock_exceptions)
        return live_rules.write(self.direct_domains(), self.direct_cidrs(), self.direct_apps(), exceptions)

    def goes_direct(self, host: str, address: str, app: str) -> bool:
        """Whether the present rules send a connection outside the VPN."""
        host = host.lower()
        if app and any(os.path.normcase(app) == os.path.normcase(path) for path in self.direct_apps()):
            return True
        if host and any(host == d.lstrip(".") or host.endswith("." + d.lstrip(".")) for d in self.direct_domains()):
            return True
        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            return False
        if ip.version != 4:
            return False
        spans = self._spans()
        index = bisect_right(spans, (int(ip), 2**32)) - 1
        return index >= 0 and int(ip) <= spans[index][1]

    def _spans(self) -> list[tuple[int, int]]:
        """The direct ranges as sorted (first, last) numbers without overlaps, for a fast lookup."""
        ranges = tuple(self.direct_cidrs())
        if self._span_cache[0] != ranges:
            networks = (ipaddress.ip_network(text, strict=False) for text in ranges)
            merged = ipaddress.collapse_addresses(network for network in networks if network.version == 4)
            spans = sorted((int(network.network_address), int(network.broadcast_address)) for network in merged)
            self._span_cache = (ranges, spans)
        return self._span_cache[1]

    # ------------------------------------------------------------------ targets

    @staticmethod
    def normalize(raw: str) -> tuple[str, bool]:
        """(domain or address, is_address) as it is stored."""
        return _normalize_target(raw)

    def add_target(self, raw: str) -> str:
        """Returns a description of the change, or '' when the target was already listed."""
        target, is_address = self.normalize(raw)
        values = self._settings.values
        if not is_address and values.split_safety_lock:
            for protected in SANCTION_SENSITIVE_DOMAINS:
                if target == protected or target.endswith("." + protected):
                    raise UserError(
                        f"{target} blocks or limits some countries. Sending it outside the VPN would reveal your real "
                        "location. Turn off the Safety lock if you really want this.",
                        "safety_lock",
                    )
        with self._lock:
            bucket = values.custom_bypass_ips if is_address else values.custom_bypass_domains
            if target in bucket:
                return ""
            bucket.append(target)
            values.custom_bypass_counts.setdefault(target, 0)
            self._settings.save()
        log.info("Direct route added: %s", target)
        return f"{target} added"

    def remove_target(self, target: str) -> str:
        values = self._settings.values
        with self._lock:
            values.custom_bypass_domains = [d for d in values.custom_bypass_domains if d != target]
            values.custom_bypass_ips = [ip for ip in values.custom_bypass_ips if ip != target]
            values.custom_bypass_counts.pop(target, None)
            self._settings.save()
        log.info("Direct route removed: %s", target)
        return f"{target} removed"

    def clear_targets(self) -> str:
        values = self._settings.values
        with self._lock:
            values.custom_bypass_domains, values.custom_bypass_ips, values.custom_bypass_counts = [], [], {}
            self._settings.save()
        log.info("All custom direct routes removed")
        return "Custom addresses removed"

    # ------------------------------------------------------------------ exceptions for ad blocking

    def add_block_exception(self, raw: str) -> None:
        target, is_address = self.normalize(raw)
        if is_address:
            raise UserError("Enter the name of a website, for example example.com.", "bad_target")
        with self._lock:
            if target not in self._settings.values.adblock_exceptions:
                self._settings.values.adblock_exceptions.append(target)
                self._settings.save()

    def remove_block_exception(self, target: str) -> None:
        with self._lock:
            values = self._settings.values
            values.adblock_exceptions = [site for site in values.adblock_exceptions if site != target]
            self._settings.save()

    # ------------------------------------------------------------------ counters

    def reset_counts(self) -> None:
        values = self._settings.values
        with self._lock:
            values.custom_bypass_counts = dict.fromkeys(values.custom_bypass_counts, 0)
            self._seen.clear()
            self._settings.save()

    def forget_connections(self) -> None:
        with self._lock:
            self._seen.clear()

    def count_connections(self, connections: list[dict[str, Any]]) -> bool:
        """Count new connections per custom target. Returns True when a counter changed."""
        values = self._settings.values
        if not values.custom_bypass_domains and not values.custom_bypass_ips:
            return False
        changed = False
        with self._lock:
            networks = [(text, ipaddress.ip_network(text, strict=False)) for text in values.custom_bypass_ips]
            if len(self._seen) > 10_000:
                self._seen.clear()
            for conn in connections:
                conn_id = str(conn.get("id") or "")
                if not conn_id or conn_id in self._seen:
                    continue
                self._seen.add(conn_id)
                meta = conn.get("metadata") or {}
                host = str(meta.get("host") or "").lower()
                hits = [d for d in values.custom_bypass_domains if host == d or host.endswith("." + d)]
                try:
                    address = ipaddress.ip_address(str(meta.get("destinationIP") or ""))
                    hits += [text for text, network in networks if address in network]
                except ValueError:
                    pass
                for hit in hits:
                    values.custom_bypass_counts[hit] = values.custom_bypass_counts.get(hit, 0) + 1
                    changed = True
        return changed

    # ------------------------------------------------------------------ apps

    def add_app(self, raw_path: str) -> str:
        path = Path(raw_path).resolve()
        if path.suffix.lower() != ".exe" or not path.is_file():
            raise UserError("Choose a Windows program (.exe).", "bad_app")
        values = self._settings.values
        if values.split_safety_lock and path.name.lower() in SANCTION_SENSITIVE_EXECUTABLES:
            raise UserError(
                f"{path.name} would reveal your real address and location outside the VPN. Turn off the Safety lock "
                "if you really want this.",
                "safety_lock",
            )
        with self._lock:
            if any(os.path.normcase(p) == os.path.normcase(str(path)) for p in values.split_direct_apps):
                return ""
            values.split_direct_apps.append(str(path))
            self._settings.save()
        log.info("Direct app added: %s", path)
        return f"{path.name} added"

    def remove_app(self, path: str) -> str:
        values = self._settings.values
        with self._lock:
            values.split_direct_apps = [p for p in values.split_direct_apps if p != path]
            self._settings.save()
        log.info("Direct app removed: %s", path)
        return f"{Path(path).name} removed"

    def clear_apps(self) -> str:
        self._settings.values.split_direct_apps = []
        self._settings.save()
        log.info("All direct apps removed")
        return "Apps removed"

    @staticmethod
    def running_apps() -> list[dict[str, str]]:
        """Programs that are open right now, without Windows' own components."""
        windows = os.path.normcase(os.environ.get("SystemRoot", r"C:\Windows")) + os.sep
        paths = set()
        for proc in psutil.process_iter(["exe"]):
            path = proc.info["exe"]
            if path and not os.path.normcase(path).startswith(windows):
                paths.add(path)
        return sorted(({"name": Path(p).name, "path": p} for p in paths), key=lambda a: a["name"].lower())
