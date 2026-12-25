"""Guardian: watches the protection while connected, repairs it, and cuts the internet when it cannot.

This is a decision engine that runs entirely on this computer. It compares Windows with what
it should look like every few seconds, learns the normal ping of the connection, looks more
often after an incident, and picks the reaction: note, repair, or block and change the server.
"""

from __future__ import annotations

import logging
import math
import threading
import time
from collections import deque
from dataclasses import dataclass
from typing import Any

from ..constants import TUN_DNS
from ..events import EventHub
from ..network import leaks, probes
from ..system import browsers, registry
from ..system.state import NEUTRAL_CULTURE
from .connection import ConnectionManager, Phase
from .settings import SettingsStore

log = logging.getLogger(__name__)

_CALM, _ALERT = 4.0, 1.5  # seconds between two looks at Windows
_ALERT_TIME = 120.0
_ADDRESS_EVERY = 60.0
_MAX_REPAIRS = 3  # of the same kind within ten minutes

# id: weight in the risk value
_WEIGHTS = {"firewall": 45, "dns": 20, "address": 45, "webrtc": 30, "identity": 15, "browsers": 10}


@dataclass
class _Finding:
    ok: bool
    detail: str


class _PingModel:
    """Learns mean and spread of the ping, so only unusual values count as unusual."""

    def __init__(self) -> None:
        self.mean = 0.0
        self.variance = 0.0
        self.count = 0
        self.strange = 0

    def is_unusual(self, ping: int) -> bool:
        """True once, when the third unusual value in a row arrives."""
        if self.count >= 8 and ping > self.mean * 2 and ping > self.mean + 4 * math.sqrt(self.variance):
            self.strange += 1
            return self.strange == 3
        self.strange = 0
        weight = max(0.08, 1 / (self.count + 1))
        difference = ping - self.mean
        self.mean += weight * difference
        self.variance = (1 - weight) * (self.variance + weight * difference * difference)
        self.count += 1
        return False


class Guardian:
    def __init__(self, connection: ConnectionManager, settings: SettingsStore, events: EventHub) -> None:
        self._connection = connection
        self._settings = settings
        self._events = events
        self._lock = threading.Lock()
        self._feed: deque[dict[str, str]] = deque(maxlen=60)
        self._running = False
        self._reset()

    def _reset(self) -> None:
        self._findings: dict[str, _Finding] = {}
        self._looks = 0
        self._repaired = 0
        self._repairs: dict[str, list[float]] = {}
        self._ping = _PingModel()
        self._last_ping = 0
        self._last_address = ""
        self._alert_until = 0.0
        self._cut = False

    # ------------------------------------------------------------------ for the UI

    @property
    def enabled(self) -> bool:
        return self._settings.values.guardian

    def _risk(self) -> int:
        return min(100, sum(_WEIGHTS[name] for name, finding in self._findings.items() if not finding.ok))

    def view(self) -> dict[str, Any]:
        with self._lock:
            risk = self._risk()
            return {
                "enabled": self.enabled,
                "watching": self._running,
                "risk": risk,
                "level": "off" if not self._running else "danger" if risk >= 40 else "watch" if risk else "safe",
                "checks": [{"id": name, "ok": f.ok, "detail": f.detail} for name, f in self._findings.items()],
                "feed": list(self._feed)[:30],
                "looks": self._looks,
                "repaired": self._repaired,
            }

    def publish(self) -> None:
        self._events.publish("guardian", self.view())

    def _note(self, kind: str, text: str) -> None:
        """Add a line to the diary. ``kind`` is 'info', 'fixed', 'warning' or 'danger'."""
        log.log(logging.WARNING if kind in ("warning", "danger") else logging.INFO, "Guardian: %s", text)
        with self._lock:
            self._feed.appendleft({"time": time.strftime("%H:%M:%S"), "kind": kind, "text": text})

    # ------------------------------------------------------------------ life cycle

    def update(self) -> None:
        """Start or stop watching, after a change of the connection or of the mode."""
        should_run = self.enabled and self._connection.phase is Phase.CONNECTED
        start = False
        with self._lock:
            if should_run and not self._running:
                self._reset()
                self._running = start = True
        if start:
            threading.Thread(target=self._watch, args=(self._connection.ticket,), name="guardian", daemon=True).start()
        self.publish()

    def _is_current(self, ticket: int) -> bool:
        return self.enabled and self._connection.ticket == ticket and self._connection.connected

    def _watch(self, ticket: int) -> None:
        self._note("info", "Guardian is watching this connection")
        try:
            deadline = time.monotonic() + 25
            while self._is_current(ticket) and self._connection.progress.running and time.monotonic() < deadline:
                time.sleep(0.5)  # the last step of connecting still changes Windows
            next_address = time.monotonic()
            while self._is_current(ticket):
                self._look(ticket)
                if time.monotonic() >= next_address and self._is_current(ticket):
                    self._check_address(ticket)
                    alert = time.monotonic() < self._alert_until
                    next_address = time.monotonic() + (_ADDRESS_EVERY / 3 if alert else _ADDRESS_EVERY)
                if self._cut:
                    break
                self.publish()
                time.sleep(_ALERT if time.monotonic() < self._alert_until else _CALM)
        except Exception as exc:
            log.exception("Guardian stopped unexpectedly")
            self._note("danger", f"Unexpected error: {exc}")
        finally:
            with self._lock:
                self._running = False
            self.publish()
        if not self._cut:
            self.update()  # a new connection may have started in the meantime

    # ------------------------------------------------------------------ looking at Windows

    def _look(self, ticket: int) -> None:
        facts = registry.read_guard_state()
        self._looks += 1

        ok = facts["locked"]
        self._judge(ticket, "firewall", ok, "Only the tunnel may leave" if ok else "The Kill Switch was removed from outside")

        using = [a for a in facts["adapters"] if a["status"] == "Up" and (a["static_v4"] or a["dhcp_v4"])]
        open_dns = [a["name"] for a in using if a["static_v4"] != TUN_DNS]
        detail = "All adapters ask inside the tunnel" if not open_dns else f"{', '.join(open_dns)} uses another DNS server"
        self._judge(ticket, "dns", not open_dns, detail)

        place = self._connection.place
        if place:
            wrong = [
                label
                for label, same in (
                    ("time zone", facts["timezone"] == place.timezone),
                    ("region", facts["geo_id"] == place.geo_id),
                    ("format", facts["culture"] == NEUTRAL_CULTURE),
                    ("location service", facts["location_status"] != "Running"),
                )
                if not same
            ]
            detail = f"Windows shows {place.timezone}" if not wrong else f"Changed back by someone: {'; '.join(wrong)}"
            self._judge(ticket, "identity", not wrong, detail)

        closed = browsers.is_protected()
        self._judge(ticket, "browsers", closed, "Location and direct WebRTC are off" if closed else "A browser may ask for your location")

        ping = self._connection.ping
        if ping and ping != self._last_ping:
            self._last_ping = ping
            if self._ping.is_unusual(ping):
                self._note("warning", f"The connection is unusually slow: {ping} ms, normal is {self._ping.mean:.0f} ms")

    def _judge(self, ticket: int, name: str, ok: bool, detail: str) -> None:
        """Remember a result and react to a problem."""
        before = self._findings.get(name)
        with self._lock:
            self._findings[name] = _Finding(ok, detail)
        if ok:
            return
        self._alert_until = time.monotonic() + _ALERT_TIME
        if before is None or before.ok or before.detail != detail:
            self._note("warning", detail)
            self.publish()
        recent = [t for t in self._repairs.get(name, []) if time.monotonic() - t < 600]
        if len(recent) >= _MAX_REPAIRS:
            if name == "firewall":  # without the lock there is no protection, so do not go on like this
                self._cut_off(ticket, "Another program keeps removing the Kill Switch.")
            return
        self._repairs[name] = [*recent, time.monotonic()]
        if self._connection.guard_repair(name, ticket):
            self._repaired += 1
            self._note("fixed", f"Repaired: {_REPAIRED[name]}")

    # ------------------------------------------------------------------ looking from outside

    def _check_address(self, ticket: int) -> None:
        """What do websites see? This is the only check that uses the internet, through the tunnel."""
        info = probes.exit_details()
        if not self._is_current(ticket) or not info.get("ok"):
            return
        if problem := self._connection.exit_problem(info):
            self._remember("address", False, problem)
            self._cut_off(ticket, problem)
            return
        address, country = str(info["ip"]), str(info.get("country") or "")
        self._remember("address", True, f"Websites see {address}, {country}" if country else f"Websites see {address}")
        if self._last_address and address != self._last_address:
            self._note("info", f"The server changed your address to {address}")
            self._connection.refresh_exit()
        self._last_address = address

        for seen in leaks.webrtc_addresses():
            if seen == address:
                continue
            place = probes.locate_address(seen)
            if place and (problem := self._connection.exit_problem(place)):
                self._remember("webrtc", False, f"WebRTC reveals {seen}")
                self._cut_off(ticket, f"WebRTC reveals {seen}. {problem}")
                return
        self._remember("webrtc", True, "Browsers show no other address")

    def _remember(self, name: str, ok: bool, detail: str) -> None:
        with self._lock:
            self._findings[name] = _Finding(ok, detail)

    def _cut_off(self, ticket: int, reason: str) -> None:
        self._note("danger", f"Internet blocked. {reason} Another server is used.")
        self._cut = True
        self._connection.guard_cut(reason, ticket)


_REPAIRED = {
    "firewall": "the Kill Switch is on again",
    "dns": "DNS goes through the tunnel again",
    "identity": "time zone and region fit the VPN again",
    "browsers": "browsers cannot ask for your location",
}
