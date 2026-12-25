"""Privacy score: how much this computer still reveals about its real location."""

from __future__ import annotations

import logging
import threading
from typing import Any

from ..constants import TUN_DNS
from ..events import EventHub
from ..system import identity, registry
from ..system.backups import SessionJournal
from ..system.state import split_dns
from ..tables import SANCTIONED_COUNTRY_CODES, SANCTIONED_GEO_IDS
from .connection import ConnectionManager
from .routing import RoutingRules
from .settings import SettingsStore

log = logging.getLogger(__name__)


class PrivacyScore:
    def __init__(
        self,
        connection: ConnectionManager,
        settings: SettingsStore,
        routing: RoutingRules,
        journal: SessionJournal,
        events: EventHub,
    ) -> None:
        self._connection = connection
        self._settings = settings
        self._routing = routing
        self._journal = journal
        self._events = events
        self._running = threading.Lock()
        self.last: dict[str, Any] = {"score": None, "checks": []}

    def scan_async(self) -> None:
        threading.Thread(target=self.scan, name="privacy-scan", daemon=True).start()

    def scan(self) -> None:
        if not self._running.acquire(blocking=False):
            return
        try:
            self._events.publish("privacy_scanning")
            checks = self._evaluate(registry.read_state())
            self.last = {"score": sum(c["points"] for c in checks if c["passed"]), "checks": checks}
            log.info("Privacy score: %s/100", self.last["score"])
        except Exception:
            log.exception("Privacy scan failed")
        finally:
            self._running.release()
            self._events.publish("privacy", self.last)

    def _evaluate(self, facts: dict[str, Any]) -> list[dict[str, Any]]:
        checks: list[dict[str, Any]] = []

        def add(title: str, points: int, passed: bool, detail: str) -> None:
            checks.append({"title": title, "points": points, "passed": passed, "detail": detail})

        connected, exit_info = self._connection.connected, self._connection.exit_info
        country = str(exit_info.get("country_code") or "").upper()
        if not connected:
            detail = "The VPN is off, so websites see your real address."
        elif not exit_info.get("ip"):
            detail = "The exit address is not known yet."
        else:
            detail = f"{exit_info['ip']} {exit_info.get('country') or '(country unknown)'}"
        clean_exit = connected and bool(exit_info.get("ip")) and bool(country) and country not in SANCTIONED_COUNTRY_CODES
        add("Exit address", 20, clean_exit, detail)

        locked = self._journal.firewall_locked
        add("Kill Switch", 20, locked, "Only VPN traffic can leave." if locked else "Traffic can leave without the VPN.")

        # Only adapters in use matter: a disconnected one keeps old servers but asks nobody.
        active = [a for a in facts.get("adapters") or [] if a.get("status") == "Up"]
        pinned = bool(active) and all(str(a.get("static_v4") or "") == TUN_DNS for a in active)
        shown = ", ".join(dict.fromkeys(ip for a in active for ip in split_dns(a.get("static_v4") or a.get("dhcp_v4"))))
        others = f"Adapters use {shown}." if shown else "No network adapter has a DNS server."
        add("DNS", 15, pinned, "All adapters use the VPN's DNS." if pinned else others)

        guard = locked or connected and self._settings.values.webrtc_guard
        add("WebRTC", 10, guard, "Browsers cannot search for your real address." if guard else "Browsers can search for your real address.")

        add("Direct routes", 10, *self._direct_routes())

        # Browsers tell every website the time zone, so it has to fit the country of the address.
        expected = identity.place_of(exit_info) if clean_exit and exit_info.get("timezone") else None
        timezone = str(facts.get("timezone") or "").removesuffix("_dstoff")
        if expected:
            passed = timezone == expected.timezone
            detail = timezone if passed else f"Windows shows {timezone or 'no time zone'}, the VPN exit has {expected.timezone}."
        else:
            passed, detail = bool(timezone) and "iran" not in timezone.lower(), timezone or "Unknown"
        add("Time zone", 10, passed, detail)

        geo_id, region = int(facts.get("geo_id") or -1), str(facts.get("geo_name") or "Unknown")
        if expected:
            passed = geo_id == expected.geo_id
            detail = region if passed else f"Windows shows {region}, the VPN exit is in {expected.country}."
        else:
            passed, detail = geo_id > 0 and geo_id not in SANCTIONED_GEO_IDS, region
        add("Home region", 5, passed, detail)

        culture, location = str(facts.get("culture") or ""), str(facts.get("location_status") or "Unknown")
        neutral = bool(culture) and not culture.lower().startswith("fa") and location != "Running"
        add("Format and location sensor", 10, neutral, f"Format {culture or 'unknown'}, location service {location.lower()}")
        return checks

    def _direct_routes(self) -> tuple[bool, str]:
        """Whatever leaves without the VPN shows the real address to its website."""
        if self._routing.paused:
            return True, "Guardian sends everything through the VPN."
        values = self._settings.values
        own = len(self._routing.direct_apps()) + len(values.custom_bypass_domains) + len(values.custom_bypass_ips)
        if values.smart_iran_bypass and own:
            return False, f"Iranian websites and your own list ({own}) open without the VPN and see your real address."
        if values.smart_iran_bypass:
            return False, "Iranian websites open without the VPN and see your real address."
        if own:
            return False, f"Your own list ({own}) opens without the VPN, so your real address is visible there."
        return True, "Everything goes through the VPN."
