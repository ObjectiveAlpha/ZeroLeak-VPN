"""Test every website with every server at the same time, with live results.

Each server gets its own small core on a local port. Nothing in Windows is changed and the
present connection is not touched. Stopping ends these cores, so all waiting tests end too.
"""

from __future__ import annotations

import logging
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from ..core import binaries
from ..core.config import prepare_outbound
from ..core.links import ProxyLink
from ..errors import UserError
from ..events import EventHub
from ..network import probes, sites
from .selection import TacticFinder
from .servers import Entry, ServerStore
from .settings import SettingsStore

log = logging.getLogger(__name__)

_SERVERS_AT_ONCE = 6
_SITE_TIMEOUT = 6.0


class _Run:
    """One press of the button. Results of an older run are ignored."""

    def __init__(self) -> None:
        self.stopped = threading.Event()
        self.lock = threading.Lock()
        self.cores: set[subprocess.Popen[bytes]] = set()
        self.started = time.perf_counter()

    def register(self, core: subprocess.Popen[bytes]) -> None:
        with self.lock:
            self.cores.add(core)
        if self.stopped.is_set():
            core.terminate()

    def stop(self) -> None:
        self.stopped.set()
        with self.lock:
            for core in self.cores:
                if core.poll() is None:
                    core.terminate()


class SiteMatrix:
    def __init__(self, settings: SettingsStore, servers: ServerStore, finder: TacticFinder, events: EventHub) -> None:
        self._settings = settings
        self._servers = servers
        self._finder = finder
        self._events = events
        self._lock = threading.Lock()
        self._run: _Run | None = None
        self._rows: list[dict[str, Any]] = []
        self._finished = ""

    def view(self) -> dict[str, Any]:
        with self._lock:
            return {
                "running": self._run is not None,
                "finished": self._finished,
                "rows": [{**row, "cells": dict(row["cells"])} for row in self._rows],
            }

    # ------------------------------------------------------------------ control

    def start(self) -> None:
        self._servers.usable()  # explains why there is nothing to test
        if not (candidates := self._servers.testable()):
            raise UserError("Your only server is in use, and it allows one connection at a time. Test the websites through the VPN instead.", "in_use")
        if not binaries.is_ready():
            raise UserError("The VPN core has to be installed first.", "core_missing")
        with self._lock:
            if self._run is not None:
                raise UserError("A check is already running.", "busy")
            run = self._run = _Run()
            self._finished = ""
            self._rows = [
                {"id": entry["id"], "name": str(entry.get("name") or "Server"), "state": "waiting", "ping": 0, "cells": {}}
                for entry, _ in candidates
            ]
        self._events.publish("matrix", self.view())
        threading.Thread(target=self._work, args=(run, candidates), name="site-matrix", daemon=True).start()

    def stop(self) -> None:
        with self._lock:
            run, self._run = self._run, None
            for row in self._rows:
                if row["state"] in ("waiting", "connecting", "testing"):
                    row["state"] = "stopped"
        if run is not None:
            log.info("Website check of all servers stopped by the user")
            self._events.publish("matrix", self.view())
            run.stop()

    # ------------------------------------------------------------------ work

    def _update(self, run: _Run, server_id: str, **changes: Any) -> None:
        with self._lock:
            if self._run is not run:
                return
            row = next((r for r in self._rows if r["id"] == server_id), None)
            if row is None:
                return
            row.update(changes)
        self._events.publish("matrix_row", {"id": server_id, **changes})

    def _cell(self, run: _Run, server_id: str, result: dict[str, Any]) -> None:
        with self._lock:
            row = next((r for r in self._rows if r["id"] == server_id), None)
            if self._run is not run or row is None:
                return
            row["cells"][result["id"]] = result
        self._events.publish("matrix_cell", {"server": server_id, **result})

    def _work(self, run: _Run, candidates: list[tuple[Entry, ProxyLink]]) -> None:
        targets = sites.all_sites(self._settings.values.custom_sites)
        log.info("Checking %s websites with %s servers", len(targets), len(candidates))
        try:
            version = binaries.core_version()
            probes.resolver.warm([link.server for _, link in candidates], 4.0)
            with ThreadPoolExecutor(max_workers=_SERVERS_AT_ONCE, thread_name_prefix="matrix") as pool:
                for entry, link in candidates:
                    pool.submit(self._test_server, run, entry, link, version, targets)
        except Exception as exc:
            log.exception("The website check failed")
            self._events.toast(f"Unexpected error: {exc}", "error")
        with self._lock:
            if self._run is not run:
                return
            self._run = None
            self._finished = time.strftime("%H:%M")
        log.info("Website check of all servers finished in %.1fs", time.perf_counter() - run.started)
        self._events.publish("matrix", self.view())

    def _test_server(
        self, run: _Run, entry: Entry, link: ProxyLink, version: tuple[int, int], targets: list[sites.Site]
    ) -> None:
        server_id = entry["id"]
        if run.stopped.is_set():
            return
        self._update(run, server_id, state="connecting")
        try:
            address = probes.resolver.resolve(link.server)[0]
            tactic = self._finder.preferred(entry, link, version)
            if not self._test_sites(run, server_id, link, address, version, tactic, targets) and not run.stopped.is_set():
                # The usual method is blocked for this server, so look for another way once.
                found = self._finder.find(entry, link, address, version, lambda _: None)
                works = found is not None and self._test_sites(run, server_id, link, address, version, found, targets)
                if not works:
                    self._update(run, server_id, state="no_traffic")
        except (OSError, ValueError, UserError) as exc:
            log.info("Website check with '%s' is not possible: %s", entry.get("name"), exc)
            self._update(run, server_id, state="no_traffic")
        except Exception:
            log.exception("Website check with '%s' failed", entry.get("name"))
            self._update(run, server_id, state="no_traffic")

    def _test_sites(
        self,
        run: _Run,
        server_id: str,
        link: ProxyLink,
        address: str,
        version: tuple[int, int],
        tactic: Any,
        targets: list[sites.Site],
    ) -> bool:
        """Returns False when the server passes no traffic with this method."""
        outbound = prepare_outbound(link.outbound, version=version, tactic=tactic, server_ip=address)
        with probes.temporary_core(outbound, run.register) as port:
            delay = probes.proxy_delay(port)
            if not delay or run.stopped.is_set():
                return False
            self._update(run, server_id, state="testing", ping=delay)
            sites.check_all(targets, lambda result: self._cell(run, server_id, result), port, _SITE_TIMEOUT)
        self._update(run, server_id, state="done")
        return True
