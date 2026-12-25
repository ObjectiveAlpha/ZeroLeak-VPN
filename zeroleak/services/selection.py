"""Automatic decisions: the best server, and the tactic that gets past filtering."""

from __future__ import annotations

import logging
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from ..core.config import prepare_outbound
from ..core.links import ProxyLink
from ..core.strength import weakness_of
from ..core.tactics import Tactic, manual, suitable
from ..network import probes
from ..paths import TACTICS_FILE
from ..storage import read_json, write_json
from ..system import registry
from ..tables import SANCTIONED_COUNTRY_CODES
from .history import History
from .settings import SettingsStore

log = logging.getLogger(__name__)

Entry = dict[str, Any]
Candidate = tuple[Entry, ProxyLink]

_SPEED_ROUND = 5
_MOST_UDP_TESTS = 12  # each one takes a second or two, because a small core has to be started


class ServerChooser:
    """Ranks servers by fresh measurements plus their record of the last two weeks."""

    def __init__(self, settings: SettingsStore, history: History) -> None:
        self._settings = settings
        self._history = history

    def _score(self, ping: int, kbps: float, reliability: float) -> float:
        ping_score = 1 / (1 + (ping or 400) / 150)
        speed_score = kbps / (kbps + 250) if kbps > 0 else 0.0
        ping_weight, speed_weight = {"ping": (0.65, 0.1), "speed": (0.1, 0.65)}.get(
            self._settings.values.smart_goal, (0.35, 0.35)
        )
        return ping_weight * ping_score + speed_weight * speed_score + 0.3 * reliability

    def only_strong(self, candidates: list[Candidate]) -> list[Candidate]:
        """For Guardian: well encrypted servers whose exit is not known to be in a restricted country."""

        def acceptable(entry: Entry, link: ProxyLink) -> bool:
            country = str((entry.get("location") or {}).get("country_code") or "").upper()
            return not weakness_of(link) and country not in SANCTIONED_COUNTRY_CODES

        strong = [item for item in candidates if acceptable(*item)]
        log.info("Guardian accepts %s of %s servers", len(strong), len(candidates))
        return strong

    def by_latency(self, candidates: list[Candidate], timeout: float = 3.0) -> list[Candidate]:
        """Reachable servers, best first."""
        if not candidates:
            return []
        reliability = self._history.reliability()
        over_udp = sorted((item for item in candidates if item[1].uses_udp), key=lambda item: -reliability.get(item[0]["id"], 0.5))
        untested = {entry["id"] for entry, _ in over_udp[_MOST_UDP_TESTS:]}

        def ping_of(item: Candidate) -> int:
            return 0 if item[0]["id"] in untested else probes.server_latency(item[0], timeout)

        with ThreadPoolExecutor(max_workers=20, thread_name_prefix="choose-ping") as pool:
            pings = list(pool.map(ping_of, candidates))
        scored, unknown = [], []
        for (entry, link), ping in zip(candidates, pings, strict=True):
            if ping:
                kbps = float(entry.get("dl_100kb_kbps") or -1)
                score = self._score(ping, kbps, reliability.get(entry["id"], 0.5))
                scored.append((score - (0.5 if kbps == 0 else 0), entry, link))  # failed its last download
            elif entry["id"] in untested:
                unknown.append((entry, link))
        scored.sort(key=lambda item: item[0], reverse=True)
        log.info("Server choice: %s of %s servers answer", len(scored), len(candidates))
        return [(entry, link) for _, entry, link in scored] + unknown

    def by_download(
        self, candidates: list[Candidate], measure: Callable[[Entry], dict[str, Any]], on_note: Callable[[str], None]
    ) -> list[Candidate]:
        """Download through the best few servers and keep those that really pass traffic."""
        reliability = self._history.reliability()
        for start in range(0, min(len(candidates), 3 * _SPEED_ROUND), _SPEED_ROUND):
            batch = candidates[start : start + _SPEED_ROUND]
            on_note(f"Testing the {len(batch)} best servers")
            with ThreadPoolExecutor(max_workers=_SPEED_ROUND, thread_name_prefix="choose-speed") as pool:
                results = list(pool.map(lambda item: measure(item[0]), batch))
            working = [
                (self._score(int(entry.get("latency_ms") or 0), float(result["kbps"]), reliability.get(entry["id"], 0.5)), entry, link)
                for (entry, link), result in zip(batch, results, strict=True)
                if result["ok"]
            ]
            if working:
                working.sort(key=lambda item: item[0], reverse=True)
                log.info("Server choice: '%s' is the best", working[0][1].get("name"))
                return [(entry, link) for _, entry, link in working]
        return []


class TacticFinder:
    """Finds a working tactic and remembers it per network and server."""

    def __init__(self, settings: SettingsStore) -> None:
        self._settings = settings
        data = read_json(TACTICS_FILE, {})
        self._memory: dict[str, dict[str, str]] = data if isinstance(data, dict) else {}

    def _remembered(self, network: str, server: str) -> str:
        known = self._memory.get(network) or {}
        return known.get(server) or known.get("*") or ""

    def _remember(self, network: str, server: str, tactic: Tactic) -> None:
        known = self._memory.setdefault(network, {})
        if known.get(server) != tactic.id or known.get("*") != tactic.id:
            known[server] = known["*"] = tactic.id
            write_json(TACTICS_FILE, self._memory)

    def forget(self) -> None:
        self._memory = {}
        write_json(TACTICS_FILE, self._memory)

    def preferred(self, entry: Entry, link: ProxyLink, version: tuple[int, int]) -> Tactic:
        """Best guess without testing."""
        values = self._settings.values
        if not values.auto_tune:
            return manual(values.tls_fragment, values.mux_enabled)
        options = suitable(link.outbound, version)
        remembered = self._remembered(registry.network_id(), entry["id"])
        return next((t for t in options if t.id == remembered), options[0])

    def find(
        self, entry: Entry, link: ProxyLink, address: str, version: tuple[int, int], on_note: Callable[[str], None]
    ) -> Tactic | None:
        """Test the preferred tactic first, then all others at once. ``None``: nothing works."""
        first = self.preferred(entry, link, version)

        def works(tactic: Tactic) -> int:
            outbound = prepare_outbound(link.outbound, version=version, tactic=tactic, server_ip=address)
            return probes.outbound_works(outbound)

        on_note(first.label)
        if works(first):
            if first.id != "manual":
                self._remember(registry.network_id(), entry["id"], first)
            return first
        others = [t for t in suitable(link.outbound, version) if t.id != first.id]
        if not others or not self._settings.values.auto_tune:
            return None
        on_note(f"{first.label} is blocked. Trying {len(others)} other methods")
        log.info("Tactic '%s' does not work for '%s', trying %s", first.id, entry.get("name"), [t.id for t in others])
        with ThreadPoolExecutor(max_workers=len(others), thread_name_prefix="tune") as pool:
            timings = list(pool.map(works, others))
        working = sorted((ms, index) for index, ms in enumerate(timings) if ms)
        if not working:
            return None
        chosen = others[working[0][1]]
        log.info("Tactic '%s' works for '%s'", chosen.id, entry.get("name"))
        on_note(f"Found a way: {chosen.label}")
        self._remember(registry.network_id(), entry["id"], chosen)
        return chosen

