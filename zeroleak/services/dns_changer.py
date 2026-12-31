"""The DNS changer: Windows asks other DNS servers, and nothing else changes.

It is the second mode of the app, without a tunnel. The former servers are written to a file before
anything changes. They come back when the user wants that, when the app closes, when Windows shuts
down, and at the next start in case none of this was possible.
"""

from __future__ import annotations

import ipaddress
import logging
import re
import socket
import threading
import time
import uuid
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from ..dns_servers import PUBLIC_DNS
from ..errors import UserError
from ..events import EventHub
from ..network import dns, leaks
from ..paths import DNS_FILE
from ..storage import read_json, write_json
from ..system import conflicts, name_servers, registry
from ..system import state as system_state
from .jobs import Job
from .settings import SettingsStore

log = logging.getLogger(__name__)

APPLY_STEPS = ("dns_try", "dns_before", "dns_set", "dns_read", "dns_lookup", "dns_seen")
CHECK_STEPS = ("dns_try", "dns_read", "dns_lookup", "dns_seen")
BACK_STEPS = ("dns_former", "dns_read_former", "dns_lookup")
OWN = "own"
MAX_SERVERS = 4
_TEST_NAMES = ("example.com", "www.wikipedia.org", "www.microsoft.com")
_LOOK_AGAIN = 5.0  # seconds between two looks at the adapters while a DNS is chosen

Entry = dict[str, Any]
Adapter = dict[str, Any]


def parse_servers(text: str) -> list[str]:
    """The addresses in a text of the user, in any usual way of writing a list."""
    servers = []
    for item in filter(None, re.split(r"[\s,;،]+", text)):
        try:
            address = ipaddress.ip_address(item)
        except ValueError:
            raise UserError(f"'{item}' is not a valid DNS server address.", "bad_dns") from None
        if address.is_unspecified or address.is_multicast:
            raise UserError(f"'{item}' is not a valid DNS server address.", "bad_dns")
        servers.append(str(address))
    servers = list(dict.fromkeys(servers))
    if not servers:
        raise UserError("Enter at least one DNS server.", "bad_dns")
    if len(servers) > MAX_SERVERS:
        raise UserError(f"Enter no more than {MAX_SERVERS} addresses.", "bad_dns")
    if not name_servers.split(servers)[0]:
        raise UserError("At least one of the addresses has to be an IPv4 address, such as 1.1.1.1.", "bad_dns")
    return servers


class DnsChanger:
    def __init__(self, settings: SettingsStore, events: EventHub) -> None:
        self._settings = settings
        self._events = events
        self._operation = threading.Lock()
        self.vpn_is_off: Callable[[], bool] = lambda: True
        self.on_change: Callable[[], None] = lambda: None  # e.g. the icon next to the clock
        data = read_json(DNS_FILE, {})
        self._saved: dict[str, Any] = data if isinstance(data, dict) and isinstance(data.get("adapters"), list) else {}
        self._active: Entry | None = None  # set as soon as this run of the app has changed the DNS
        self._changed_by_others = False
        self._closed = False
        self._run = 0  # every change ends the loop of the one before

    # ------------------------------------------------------------------ list

    def items(self) -> list[Entry]:
        values = self._settings.values
        public = [
            {"id": item.id, "name": item.name, "group": item.group, "servers": list(item.servers)}
            for item in PUBLIC_DNS
            if item.id not in values.dns_hidden
        ]
        own = []
        for item in values.dns_custom:
            try:
                own.append({"id": str(item["id"]), "name": str(item["name"]), "group": OWN, "servers": parse_servers(" ".join(item["servers"]))})
            except (KeyError, TypeError, UserError) as exc:
                log.warning("A DNS entry in the settings is damaged: %s", exc)
        return own + public

    def _find(self, key: str) -> Entry:
        entry = next((item for item in self.items() if item["id"] == key), None)
        if entry is None:
            raise UserError("This DNS is no longer in the list.", "not_found")
        return entry

    def add(self, name: str, text: str) -> str:
        servers = parse_servers(text)
        items = self.items()
        if same := next((item for item in items if item["servers"] == servers), None):
            raise UserError(f"These addresses are already in the list: {same['name']}", "duplicate")
        entry = {"id": f"own-{uuid.uuid4().hex[:8]}", "name": name.strip()[:60] or servers[0], "servers": servers}
        self._settings.values.dns_custom.append(entry)
        self._settings.save()
        log.info("DNS added: %s %s", entry["name"], servers)
        self.publish()
        return str(entry["id"])

    def delete(self, key: str) -> None:
        entry = self._find(key)
        if self._active and self._active["id"] == key:
            raise UserError("This DNS is in use. Restore your former DNS first.", "in_use")
        values = self._settings.values
        if entry["group"] == OWN:
            values.dns_custom = [item for item in values.dns_custom if item.get("id") != key]
        else:
            values.dns_hidden.append(key)
        self._settings.save()
        log.info("DNS deleted: %s", entry["name"])
        self.publish()

    def bring_back(self) -> None:
        """Show the deleted entries of the original list again. Own entries stay."""
        self._settings.values.dns_hidden = []
        self._settings.save()
        self.publish()

    # ------------------------------------------------------------------ view

    @property
    def active(self) -> bool:
        return self._active is not None

    @property
    def active_name(self) -> str:
        return str(self._active["name"]) if self._active else ""

    def view(self) -> dict[str, Any]:
        return {
            "items": self.items(),
            "hidden": sum(item.id in self._settings.values.dns_hidden for item in PUBLIC_DNS),
            "active": self._active,
            "changed_by_others": self._changed_by_others,
            "adapters": [
                {"name": adapter["name"], "former": ", ".join(self._fixed(adapter)), "own": bool(self._fixed(adapter))}
                for adapter in self._saved.get("adapters") or []
            ],
        }

    def publish(self) -> None:
        self._events.publish("dns", self.view())

    # ------------------------------------------------------------------ tests

    @staticmethod
    def _answer_time(servers: list[str]) -> tuple[int, str]:
        """(milliseconds, server that answered). The first address counts, the others are its deputies."""
        for server in name_servers.split(servers)[0]:
            for name in _TEST_NAMES[:2]:
                try:
                    answer = dns.ask(server, name, 2.0)
                except OSError:
                    break  # silent, so the next name would only take longer
                if answer.settled:
                    return answer.ms, server
        return 0, ""

    def test(self) -> int:
        """Ask every server of the list. Returns how many answer; the results arrive one by one."""

        def measure(entry: Entry) -> bool:
            ms = self._answer_time(entry["servers"])[0]
            self._events.publish("dns_tested", {"id": entry["id"], "ms": ms})
            return ms > 0

        with ThreadPoolExecutor(max_workers=12, thread_name_prefix="dns-test") as pool:
            return sum(pool.map(measure, self.items()))

    # ------------------------------------------------------------------ change

    def _begin(self) -> None:
        if not self._operation.acquire(blocking=False):
            raise UserError("The DNS is being changed at this moment. Wait until that is finished.", "busy")

    def apply(self, key: str) -> dict[str, Any]:
        """Use other DNS servers, then read everything again from Windows to be sure."""
        entry = self._find(key)
        self._begin()
        try:
            if self._closed or not self.vpn_is_off():
                raise UserError("Disconnect the VPN first. While it is on, Windows uses the DNS inside the tunnel.", "connected")
            conflicts.ensure_no_conflict()
            return self._apply(entry, Job(self._events, "dns_change", APPLY_STEPS))
        finally:
            self._operation.release()
            self.publish()
            self.on_change()

    def _apply(self, entry: Entry, job: Job) -> dict[str, Any]:
        job.enter("dns_try", ", ".join(entry["servers"][:2]))
        ms = self._try(entry, job)

        job.enter("dns_before")
        before = name_servers.read_active()
        if not before:
            raise self._failed(job, "No network is connected, so there is no DNS to change.", "no_network")
        operator_before = self._who_answers()
        job.result("done", "; ".join(f"{a.name}: {', '.join(a.servers) or '-'}" for a in before))

        try:
            after, others = self._change(entry, before, job)
        except BaseException:
            # A change that does not work, or that nobody can check, must not stay.
            self._run += 1
            self._active = None
            self._give_back()
            raise
        operator = self._show_operator(job)
        known = {server for adapter in before for server in adapter.servers}
        log.info("DNS changed to %s %s, operator '%s' instead of '%s'", entry["name"], entry["servers"], operator, operator_before)
        return {
            **self._result(entry, ms, after, others, operator),
            # With other servers but the same operator, somebody on the line may answer in their place.
            "redirected": bool(operator) and operator == operator_before and not known & set(entry["servers"]),
        }

    def _change(self, entry: Entry, before: list[name_servers.ActiveDns], job: Job) -> tuple[list[name_servers.ActiveDns], list[str]]:
        job.enter("dns_set", entry["name"])
        self._save(entry, before)
        wanted = self._wanted(entry, before)
        errors = name_servers.give(wanted, job.note)

        job.enter("dns_read")
        after, wrong, others = self._compare(wanted)
        if wrong:
            log.warning("The DNS did not change on the first try: %s %s", wrong, errors)
            errors = name_servers.give(wanted, job.note)
            after, wrong, others = self._compare(wanted)
        if wrong:
            raise self._failed(job, f"Windows did not take the new DNS for {', '.join(wrong)}. Your former DNS is back.")
        self._report_adapters(job, after, others)

        job.enter("dns_lookup")
        if not (took := self._windows_finds_names()):
            raise self._failed(job, f"Windows finds no websites with {entry['name']}. Your former DNS is back.")
        job.result("done", f"{took} ms")
        self._active = {key: entry[key] for key in ("id", "name", "servers")}
        self._changed_by_others = False
        self._settings.values.dns_choice = entry["id"]
        self._settings.save()
        self._start_watch()
        return after, others

    def _result(self, entry: Entry, ms: int, after: list[name_servers.ActiveDns], others: list[str], operator: str) -> dict[str, Any]:
        return {"name": entry["name"], "ms": ms, "adapters": [self._row(a) for a in after], "others": others, "operator": operator}

    def check(self) -> dict[str, Any]:
        """Look at everything again without changing anything."""
        self._begin()
        try:
            entry = self._active
            if entry is None:
                raise UserError("No DNS is chosen at the moment.", "not_active")
            job = Job(self._events, "dns_check", CHECK_STEPS)
            job.enter("dns_try", ", ".join(entry["servers"][:2]))
            ms = self._try(entry, job)
            job.enter("dns_read")
            after, wrong, others = self._compare(self._wanted(entry, name_servers.read_active()))
            if wrong:
                raise self._failed(job, f"Another program has changed the DNS of {', '.join(wrong)}. Choose your DNS again.", "dns_changed")
            self._report_adapters(job, after, others)
            job.enter("dns_lookup")
            if not (took := self._windows_finds_names()):
                raise self._failed(job, "Windows finds no websites at the moment. Check your internet or choose another DNS.", "dns_silent")
            job.result("done", f"{took} ms")
            return {**self._result(entry, ms, after, others, self._show_operator(job)), "redirected": False}
        finally:
            self._operation.release()

    @staticmethod
    def _failed(job: Job, message: str, code: str = "dns_failed") -> UserError:
        job.result("failed", "")
        log.error("DNS: %s", message)
        return UserError(message, code)

    def _try(self, entry: Entry, job: Job) -> int:
        ms, server = self._answer_time(entry["servers"])
        if not ms:
            raise self._failed(job, f"{entry['name']} does not answer from your network. Nothing was changed.", "dns_silent")
        job.result("done", f"{server}: {ms} ms")
        return ms

    # ------------------------------------------------------------------ parts of a change

    @staticmethod
    def _fixed(adapter: Adapter) -> list[str]:
        return system_state.fixed_dns(adapter) + system_state.split_dns(adapter.get("static_v6"))

    def _save(self, entry: Entry, active: list[name_servers.ActiveDns]) -> None:
        """Write down the former servers before they change. What is saved already is older, and so the right one."""
        saved = {adapter["guid"]: adapter for adapter in self._saved.get("adapters") or []}
        present = {str(adapter["guid"]).upper(): adapter for adapter in registry.read_state()["adapters"]}
        for item in active:
            if item.guid in present and present[item.guid]["guid"] not in saved:
                adapter = present[item.guid]
                saved[adapter["guid"]] = {key: adapter.get(key, "") for key in ("guid", "name", "static_v4", "static_v6", "dhcp_v4")}
        given = [*(self._saved.get("given") or []), *entry["servers"]]
        self._saved = {"given": list(dict.fromkeys(given)), "adapters": list(saved.values())}
        write_json(DNS_FILE, self._saved)

    def _wanted(self, entry: Entry, active: list[name_servers.ActiveDns]) -> list[Adapter]:
        """Every connected adapter with its new servers. IPv6 servers are for adapters that use IPv6."""
        v4, v6 = name_servers.split(entry["servers"])
        names = {adapter["guid"].upper(): adapter["guid"] for adapter in self._saved.get("adapters") or []}
        return [
            {"guid": names[a.guid], "name": a.name, "static_v4": ",".join(v4), "static_v6": ",".join(v6 if a.v6 else []), "dhcp_v4": ""}
            for a in active
            if a.guid in names
        ]

    @staticmethod
    def _compare(wanted: list[Adapter]) -> tuple[list[name_servers.ActiveDns], list[str], list[str]]:
        """Ask Windows again. Returns (all adapters, those with other servers, IPv6 servers that are still used besides)."""
        after = name_servers.read_active()
        now = {adapter.guid: adapter for adapter in after}
        wrong, others = [], []
        for adapter in wanted:
            seen = now.get(adapter["guid"].upper())
            if seen is None:
                continue  # unplugged in the meantime
            v6 = system_state.split_dns(adapter["static_v6"])
            if list(seen.v4) != system_state.split_dns(adapter["static_v4"]) or (v6 and list(seen.v6) != v6):
                wrong.append(adapter["name"])
            elif not v6:
                others += seen.v6
        return after, wrong, list(dict.fromkeys(others))

    @staticmethod
    def _row(adapter: name_servers.ActiveDns) -> dict[str, str]:
        return {"name": adapter.name, "servers": ", ".join(adapter.servers)}

    def _report_adapters(self, job: Job, after: list[name_servers.ActiveDns], others: list[str]) -> None:
        text = "; ".join(f"{row['name']}: {row['servers']}" for row in map(self._row, after))
        job.result("warn" if others else "done", text)

    @staticmethod
    def _windows_finds_names() -> int:
        """Look up websites the way every program does. Milliseconds, 0 when nothing is found."""
        for _ in range(2):
            for name in _TEST_NAMES:
                started = time.perf_counter()
                try:
                    socket.getaddrinfo(name, 443, type=socket.SOCK_STREAM)
                    return max(1, int((time.perf_counter() - started) * 1000))
                except OSError as exc:
                    log.debug("Windows does not find %s: %s", name, exc)
            time.sleep(0.5)
        return 0

    @staticmethod
    def _who_answers() -> str:
        """The operator of the DNS server that a website sees when this computer asks for a new name."""
        found = leaks.who_answers()
        return str(found["info"]) if found else ""

    def _show_operator(self, job: Job) -> str:
        job.enter("dns_seen")
        operator = self._who_answers()
        job.result("done" if operator else "warn", operator or "The test server did not answer")
        job.finish()
        return operator

    # ------------------------------------------------------------------ back

    def _give_back(self, on_step: Callable[[str], None] | None = None) -> bool:
        """Restore the adapters that still have a DNS of this app. True when nothing is left to do."""
        saved = self._saved.get("adapters") or []
        if not saved:
            self._forget()
            return True
        mine = self._still_mine()
        errors = name_servers.give(mine, on_step) if mine else []
        left = self._still_mine() if mine else []
        if left:
            log.warning("Trying to restore the DNS once more: %s", errors)
            errors = name_servers.give(left, on_step)
            left = self._still_mine()
        present = {adapter["guid"] for adapter in registry.read_state()["adapters"]}
        # An adapter that is unplugged at the moment gets its servers back when the app finds it again.
        left += [adapter for adapter in saved if adapter["guid"] not in present]
        if left:
            self._saved = {**self._saved, "adapters": left}
            write_json(DNS_FILE, self._saved)
        else:
            self._forget()
        log.info("Former DNS restored, %s adapters left", len(left))
        return not any(adapter["guid"] in present for adapter in left)

    def _still_mine(self) -> list[Adapter]:
        """Saved adapters whose fixed servers came from this app. Others were changed by somebody else and stay."""
        given = set(self._saved.get("given") or [])
        present = {adapter["guid"]: adapter for adapter in registry.read_state()["adapters"]}
        mine = []
        for adapter in self._saved.get("adapters") or []:
            now = present.get(adapter["guid"])
            fixed = system_state.split_dns(now.get("static_v4")) + system_state.split_dns(now.get("static_v6")) if now else []
            if fixed and set(fixed) <= given and fixed != self._fixed(adapter):
                mine.append(adapter)
        return mine

    def _forget(self) -> None:
        self._saved = {}
        DNS_FILE.unlink(missing_ok=True)

    def restore(self) -> dict[str, Any]:
        """The user wants the former DNS back."""
        self._begin()
        try:
            return self._restore(Job(self._events, "dns_back", BACK_STEPS))
        finally:
            self._operation.release()
            self.publish()
            self.on_change()

    def _restore(self, job: Job) -> dict[str, Any]:
        job.enter("dns_former")
        self._run += 1
        complete = self._give_back(job.note)
        if complete:
            self._active = None
        job.enter("dns_read_former")
        after = name_servers.read_active()
        if not complete:
            raise self._failed(job, "Windows did not take the former DNS back for every adapter. Try again.")
        self._report_adapters(job, after, [])
        job.enter("dns_lookup")
        took = self._windows_finds_names()
        job.result("done" if took else "warn", f"{took} ms" if took else "Windows finds no websites at the moment")
        job.finish()
        return {"adapters": [self._row(a) for a in after], "works": bool(took)}

    def make_way(self) -> None:
        """The VPN is about to connect. It brings its own DNS, and must find the settings of the user."""
        with self._operation:
            if self._active is None:
                return
            self._run += 1
            self._active = None
            self._give_back()
        self._events.toast("The VPN uses its own DNS, so your former DNS was restored first.", "info")
        self.publish()
        self.on_change()

    # ------------------------------------------------------------------ start and end of the app

    def finish_leftovers(self) -> bool:
        """At the start: the app could not restore the DNS last time. True when something was changed now."""
        with self._operation:
            if not self._saved or self._active:
                return False
            open_work = bool(self._still_mine())
            self._give_back()
            return open_work

    def close(self) -> None:
        """The app closes. Returns when the former DNS is back."""
        with self._operation:
            self._closed = True
            self._run += 1
            if self._saved:
                self._active = None
                self._give_back()

    def leave_for_shutdown(self) -> None:
        """Windows ends in a moment. The file stays, so the next start checks the result."""
        free = self._operation.acquire(timeout=2)
        try:
            self._closed = True
            self._run += 1
            if self._saved:
                self._active = None
                name_servers.give_at_shutdown(self._still_mine())
        finally:
            if free:
                self._operation.release()

    # ------------------------------------------------------------------ while it is on

    def _start_watch(self) -> None:
        self._run += 1
        threading.Thread(target=self._watch, args=(self._run,), name="dns-watch", daemon=True).start()

    def _watch(self, run: int) -> None:
        """An adapter that connects later, such as a cable instead of Wi-Fi, gets the chosen DNS too."""
        while run == self._run:
            time.sleep(_LOOK_AGAIN)
            if run != self._run or not self._operation.acquire(blocking=False):
                continue
            try:
                if run == self._run and self._active:
                    self._follow(self._active)
            except (UserError, OSError) as exc:
                log.warning("The adapters could not be compared: %s", exc)
            finally:
                self._operation.release()

    def _follow(self, entry: Entry) -> None:
        known = {adapter["guid"]: adapter for adapter in self._saved.get("adapters") or []}
        up = [adapter for adapter in registry.read_state()["adapters"] if adapter["status"] == "Up"]
        if any(adapter["guid"] not in known and (adapter["dhcp_v4"] or adapter["static_v4"]) for adapter in up):
            active = [item for item in name_servers.read_active() if item.guid not in {guid.upper() for guid in known}]
            if active:
                self._save(entry, active)
                errors = name_servers.give(self._wanted(entry, active))
                log.info("The chosen DNS is used for %s too, problems: %s", [item.name for item in active], errors)
                self.publish()
        v4 = name_servers.split(entry["servers"])[0]
        changed = any(adapter["guid"] in known and system_state.split_dns(adapter["static_v4"]) != v4 for adapter in up)
        if changed != self._changed_by_others:
            self._changed_by_others = changed
            if changed:
                log.warning("Another program has changed the DNS")
            self.publish()
