"""The server list: storage, import, editing and batch tests."""

from __future__ import annotations

import json
import logging
import threading
import urllib.request
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any

from ..core import binaries, more_links, openvpn, xray
from ..core.links import (
    ProxyLink,
    build_socks_uri,
    classify_input,
    is_subscription_note,
    link_of,
    new_server_entry,
)
from ..core.tactics import ONE_AT_A_TIME
from ..errors import UserError
from ..events import EventHub
from ..network import probes, subscription
from ..paths import PLAIN_SERVERS_FILE, SERVERS_FILE
from ..storage import read_json, read_secret, write_secret
from ..utils import format_kbps
from .selection import Candidate, TacticFinder
from .settings import SettingsStore

log = logging.getLogger(__name__)

Entry = dict[str, Any]

_OPENVPN_LINK = f"{openvpn.SCHEME}://"
_PING_WORKERS = 8
_SPEED_WORKERS = 4
# What only some servers need: the message when it is not installed. The code of the error is "<name>_missing".
_EXTRA_PARTS = {
    "xray": "This server uses XHTTP. ZeroLeak needs a second core for it, Xray, which is not installed yet.",
    "cronet": "This is a NaiveProxy server. The core needs one more file for it, libcronet.dll, which is not installed yet.",
}


def _speed_fields(result: dict[str, Any]) -> dict[str, Any]:
    if not result["ok"]:
        return {"dl_100kb_kbps": 0.0, "dl_100kb_text": "Failed"}
    if result["kbps"] <= 0:  # traffic passed, but no test file could be loaded
        return {"dl_100kb_kbps": -1.0, "dl_100kb_text": "—"}
    text = f"{format_kbps(result['kbps'])} ({result['elapsed_ms']}ms)"
    return {"dl_100kb_kbps": float(result["kbps"]), "dl_100kb_text": text}


def _valid(entries: Any) -> list[Entry]:
    return [e for e in entries if isinstance(e, dict) and e.get("id")] if isinstance(entries, list) else []


class ServerStore:
    def __init__(self, settings: SettingsStore, finder: TacticFinder, events: EventHub) -> None:
        self._settings = settings
        self._finder = finder
        self._checked: dict[str, tuple[str, str]] = {}
        self.open_way: Callable[[Iterable[str]], None] = lambda _: None  # past the Kill Switch, for tests
        self.in_use: Callable[[], str] = str  # the id of the connected server
        self._events = events
        self._lock = threading.RLock()
        self._testing: dict[str, set[str]] = {"ping": set(), "speed": set()}
        self._batch: dict[str, threading.Event] = {}
        self._version: tuple[int, int] | None = None
        self._entries: list[Entry] = []
        self._subscription = ""  # its address contains the login of the user
        self._load()
        log.info("Loaded %s servers", len(self._entries))

    # ------------------------------------------------------------------ storage

    def _load(self) -> None:
        existed = SERVERS_FILE.exists()
        stored = read_secret(SERVERS_FILE)
        if isinstance(stored, dict):
            self._entries = _valid(stored.get("servers"))
            self._subscription = str(stored.get("subscription") or "")
        elif existed:
            self._events.toast(
                "The saved servers cannot be opened. They were probably saved on another computer, so add them again.", "error"
            )
        if PLAIN_SERVERS_FILE.exists() or self._settings.values.sub_url:
            self._encrypt_old_list()

    def _encrypt_old_list(self) -> None:
        """Links and passwords must not stay in a readable file.

        Its entries count as the newer ones. It is deleted when the encrypted copy has been read back.
        """
        values = self._settings.values
        entries = _valid(read_json(PLAIN_SERVERS_FILE))
        known = {e["id"] for e in entries} | {e.get("uri") for e in entries}
        self._entries = entries + [e for e in self._entries if e["id"] not in known and e.get("uri") not in known]
        self._subscription = values.sub_url or self._subscription
        try:
            self._save()
            if read_secret(SERVERS_FILE) != self._content():
                raise OSError("the encrypted copy is not complete")
            PLAIN_SERVERS_FILE.unlink(missing_ok=True)
        except OSError as exc:
            log.error("The server list could not be encrypted: %s", exc)
            return
        if values.sub_url:
            values.sub_url = ""
            self._settings.save()
        log.info("The server list is encrypted now")

    def _content(self) -> dict[str, Any]:
        return {"servers": self._entries, "subscription": self._subscription}

    def _save(self) -> None:
        with self._lock:
            write_secret(SERVERS_FILE, self._content())

    # ------------------------------------------------------------------ reading

    def all(self) -> list[Entry]:
        with self._lock:
            return list(self._entries)

    def find(self, server_id: str) -> Entry | None:
        with self._lock:
            return next((e for e in self._entries if e["id"] == server_id), None)

    def get(self, server_id: str) -> Entry:
        entry = self.find(server_id)
        if entry is None:
            raise UserError("This server is no longer in the list.", "not_found")
        return entry

    @property
    def selected(self) -> Entry | None:
        return self.find(self._settings.values.selected_server_id)

    def _check(self, entry: Entry) -> tuple[str, str]:
        """(why this server can never work, the extra part that it needs)"""
        key = str(entry.get("uri") or entry["id"])
        if key not in self._checked:
            try:
                outbound = link_of(entry).outbound
                part = "xray" if xray.needed_for(outbound) else "cronet" if outbound["type"] == "naive" else ""
                self._checked[key] = "", part
            except ValueError as exc:
                self._checked[key] = str(exc), ""
        return self._checked[key]

    def _missing(self, entry: Entry) -> str:
        """The part that has to be installed before this server can be used."""
        part = self._check(entry)[1]
        installed = {"xray": binaries.has_xray, "cronet": binaries.has_cronet}
        return part if part and not installed[part]() else ""

    def require_core(self, entry: Entry) -> ProxyLink:
        """The parsed link, if this computer has everything the server needs."""
        problem, _ = self._check(entry)
        if problem:
            raise UserError(problem, "bad_link")
        if part := self._missing(entry):
            raise UserError(_EXTRA_PARTS[part], f"{part}_missing")
        return link_of(entry)

    def candidates(self) -> list[Candidate]:
        """Servers that can be used, with their parsed links."""
        usable = [e for e in self.all() if not is_subscription_note(e) and not self._check(e)[0] and not self._missing(e)]
        return [(entry, link_of(entry)) for entry in usable]

    def testable(self) -> list[Candidate]:
        """Without the server in use, when a test would log in a second time and end the connection."""
        active = self.in_use()
        return [(e, link) for e, link in self.candidates() if e["id"] != active or link.outbound["type"] not in ONE_AT_A_TIME]

    def usable(self, code: str = "no_servers") -> list[Candidate]:
        """Like :meth:`candidates`, but explains an empty list."""
        candidates = self.candidates()
        if not candidates:
            if part := next(filter(None, map(self._missing, self.all())), ""):
                raise UserError(_EXTRA_PARTS[part], f"{part}_missing")
            raise UserError("Add a server first.", code)
        return candidates

    def _view(self, entry: Entry) -> dict[str, Any]:
        """Entry for the UI: no links or passwords."""
        location = entry.get("location") or {}
        return {
            "problem": self._check(entry)[0],
            "needs": self._missing(entry),
            "country": location.get("country", ""),
            "country_code": location.get("country_code", ""),
            "lat": location.get("lat"),
            "lon": location.get("lon"),
            "id": entry["id"],
            "name": str(entry.get("name") or "Server"),
            "protocol": str(entry.get("protocol") or "Proxy"),
            "server": str(entry.get("server") or ""),
            "port": entry.get("port") or 0,
            "from_subscription": str(entry.get("source") or "").startswith("http"),
            "ping": int(entry.get("latency_ms", -1)),
            "kbps": float(entry.get("dl_100kb_kbps", -1.0)),
            "testing_ping": entry["id"] in self._testing["ping"],
            "testing_speed": entry["id"] in self._testing["speed"],
        }

    def public(self) -> dict[str, Any]:
        with self._lock:
            return {
                "items": [self._view(e) for e in self._entries if not is_subscription_note(e)],
                "notes": [str(e.get("name")) for e in self._entries if is_subscription_note(e)],
                "selected": self._settings.values.selected_server_id,
                "has_subscription": bool(self._subscription),
                "batch": sorted(self._batch),
            }

    def edit_form(self, server_id: str) -> dict[str, Any]:
        """All fields of one server, only sent when the user opens it for editing."""
        entry = self.get(server_id)
        if entry.get("mode") == "socks5":
            link = link_of(entry)
            return {
                "id": server_id,
                "name": entry.get("name", ""),
                "kind": "socks",
                "host": link.server,
                "port": link.port,
                "username": link.outbound.get("username", ""),
                "password": link.outbound.get("password", ""),
            }
        uri = str(entry.get("uri") or "")
        form = {"id": server_id, "name": entry.get("name", ""), "kind": "link", "text": uri}
        if fields := more_links.form_of(uri):
            return form | fields
        if uri.startswith(_OPENVPN_LINK):
            form["text"], form["username"], form["password"] = openvpn.split_login(openvpn.text_of(uri))
        return form

    def links(self, ids: list[str]) -> str:
        """The links of some servers, one per line, for the clipboard. All servers when no id is given."""
        wanted = set(ids)
        chosen = [e for e in self.all() if (not wanted or e["id"] in wanted) and not is_subscription_note(e)]
        return "\n".join(str(e["uri"]) for e in chosen if e.get("uri"))

    def for_clipboard(self, ids: list[str]) -> tuple[str, int]:
        """(text, number of servers). One OpenVPN server is copied as a file that other apps can read."""
        text = self.links(ids)
        count = len(text.splitlines())
        return (openvpn.text_of(text) if count == 1 and text.startswith(_OPENVPN_LINK) else text), count

    # ------------------------------------------------------------------ changes

    def _changed(self) -> None:
        self._save()
        self.publish()

    def publish(self) -> None:
        self._events.publish("servers", self.public())

    def select(self, server_id: str) -> None:
        self._settings.values.selected_server_id = server_id if self.find(server_id) else ""
        self._settings.save()
        self.publish()

    def update_fields(self, server_id: str, **changes: Any) -> None:
        with self._lock:
            entry = self.find(server_id)
            if entry is not None:
                entry.update(changes)

    def _add(self, entries: list[Entry]) -> list[Entry]:
        """Insert entries at the top, skipping links that are already listed."""
        with self._lock:
            known = {e.get("uri") for e in self._entries}
            fresh = [e for e in entries if e["uri"] not in known]
            self._entries = fresh + self._entries
        self._changed()
        return fresh

    def _replace(self, server_id: str, updated: Entry) -> Entry:
        with self._lock:
            index = next((i for i, e in enumerate(self._entries) if e["id"] == server_id), -1)
            if index < 0:
                raise UserError("This server is no longer in the list.", "not_found")
            updated = {**updated, "id": server_id, "source": self._entries[index].get("source", "Manual")}
            self._entries[index] = updated
        self._changed()
        return updated

    def save_text(
        self,
        text: str,
        name: str,
        server_id: str = "",
        allow_invalid_certificate: bool = False,
        login: tuple[str, str] = ("", ""),
    ) -> dict[str, Any]:
        """Add or edit from pasted text: a link, several links, a subscription address or a configuration file.

        ``login``: user name and password for an OpenVPN file.
        """
        pasted = classify_input(openvpn.with_login(text, login[0].strip(), login[1]) if openvpn.looks_like(text) else text)
        if pasted.kind in ("empty", "invalid"):
            raise UserError(pasted.message, "bad_input")
        if pasted.kind == "subscription":
            return self.refresh_subscription(pasted.url, allow_invalid_certificate)
        if pasted.needs_login:
            raise UserError("This OpenVPN server needs the user name and password that your provider gave you.", "login_missing")
        if server_id:
            if len(pasted.links) != 1:
                raise UserError("Enter exactly one link when editing a server.", "bad_input")
            uri, link = pasted.links[0]
            entry = self._replace(server_id, new_server_entry(uri, link, "Manual", name))
            log.info("Server updated: %s", entry["name"])
            self.select(server_id)
            return {"added": 0, "first_id": server_id}

        single = len(pasted.links) == 1
        source = "Manual" if single else "Bundle Import"
        entries = [new_server_entry(uri, link, source, name if single else "") for uri, link in pasted.links]
        fresh = self._add(entries)
        if not fresh:
            existing = next((e for e in self.all() if e.get("uri") == entries[0]["uri"]), None)
            if existing:
                self.select(existing["id"])
            return {"added": 0, "first_id": existing["id"] if existing else ""}
        self.select(fresh[0]["id"])
        log.info("Added %s server(s)", len(fresh))
        return {"added": len(fresh), "first_id": fresh[0]["id"]}

    def save_socks(self, form: dict[str, Any], server_id: str = "") -> dict[str, Any]:
        """Add or edit a manually entered SOCKS5 server."""
        host = str(form.get("host") or "").strip()
        raw_port = str(form.get("port") or "1080").strip()
        if not host or any(c.isspace() or c in "/@#?" for c in host):
            raise UserError("Enter the address of the SOCKS5 server.", "bad_input")
        if not raw_port.isdigit() or not 0 < int(raw_port) < 65536:
            raise UserError("The port must be a number between 1 and 65535.", "bad_input")
        port, user, password = int(raw_port), str(form.get("username") or "").strip(), str(form.get("password") or "")
        name = str(form.get("name") or "").strip() or f"SOCKS5 {host}:{port}"
        link = ProxyLink("SOCKS5", host, port, name, "proxy", {})
        entry = new_server_entry(build_socks_uri(host, port, user, password, name), link, "Manual", name)
        entry.update(socks_host=host, socks_port=port, socks_user=user, socks_pass=password)
        if server_id:
            entry = self._replace(server_id, entry)
        else:
            self._add([entry])
        self.select(entry["id"])
        log.info("SOCKS5 server saved: %s", name)
        return {"added": 0 if server_id else 1, "first_id": entry["id"]}

    def save_typed(self, form: dict[str, Any], server_id: str = "") -> dict[str, Any]:
        """Add or edit a server whose fields were typed in."""
        kind = str(form.get("kind") or "")
        if kind == "socks":
            return self.save_socks(form, server_id)
        if kind not in more_links.FORMS:
            raise UserError("ZeroLeak does not know this kind of server.", "bad_input")
        try:
            uri = more_links.build(kind, form)
            more_links.PARSERS[kind](uri)
        except ValueError as exc:
            raise UserError(str(exc), "bad_input") from exc
        return self.save_text(uri, str(form.get("name") or "").strip(), server_id)

    def refresh_subscription(self, url: str = "", allow_invalid_certificate: bool = False) -> dict[str, Any]:
        """Replace the servers of one subscription and keep everything else."""
        url = url or self._subscription
        if not url:
            raise UserError("No subscription has been added yet.", "no_subscription")
        fetched = subscription.fetch(url, allow_invalid_certificate=allow_invalid_certificate)
        with self._lock:
            old = {e.get("uri"): e for e in self._entries if e.get("source") == url}
            for index, entry in enumerate(fetched):
                previous = old.get(entry["uri"])
                if previous:  # keep identity and test results of unchanged servers
                    fetched[index] = {**entry, **{k: v for k, v in previous.items() if k != "name"}}
            self._entries = fetched + [e for e in self._entries if e.get("source") != url]
            self._subscription = url
        if self.selected is None:
            self._settings.values.selected_server_id = fetched[0]["id"]
            self._settings.save()
        self._changed()
        log.info("Subscription loaded: %s servers", len(fetched))
        return {"added": len(fetched), "first_id": fetched[0]["id"], "subscription": True}

    def delete(self, ids: list[str]) -> None:
        with self._lock:
            self._entries = [e for e in self._entries if e["id"] not in ids]
        if self.selected is None:
            self._settings.values.selected_server_id = ""
            self._settings.save()
        self._changed()
        log.info("Deleted %s server(s)", len(ids))

    def clear(self) -> None:
        self.delete([e["id"] for e in self.all()])

    # ------------------------------------------------------------------ tests

    def test(self, kind: str, server_id: str) -> dict[str, Any]:
        """Ping or speed-test one server that is not in use."""
        entry = self.get(server_id)
        link = self.require_core(entry)
        if not binaries.is_ready() and link.protocol != "SOCKS5" and (kind == "speed" or link.uses_udp):
            raise UserError("The VPN core has to be installed first.", "core_missing")
        self._mark_testing(kind, [server_id], True)
        try:
            self._prepare_test([link])
            return self._measure(kind, entry)
        finally:
            self._mark_testing(kind, [server_id], False)
            self._changed()

    def _prepare_test(self, links: list[ProxyLink]) -> None:
        """Find the addresses, and let this app reach them although the Kill Switch is on."""
        probes.resolver.warm([link.server for link in links], 6.0)
        self.open_way(ip for link in links for ip in probes.resolver.known(link.server))

    def measure_speed(self, entry: Entry) -> dict[str, Any]:
        """100 KB download through one server, using the tactic that works in this network."""
        try:
            link = link_of(entry)
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}
        with self._lock:
            if self._version is None:
                self._version = binaries.core_version() if binaries.is_ready() else (1, 13)
            version = self._version
        result = probes.server_speed(entry, version=version, tactic=self._finder.preferred(entry, link, version))
        self.update_fields(entry["id"], **_speed_fields(result))
        if not result["ok"]:
            log.info("Speed test of '%s' failed: %s", entry.get("name"), result["error"])
        return result

    def _measure(self, kind: str, entry: Entry) -> dict[str, Any]:
        if kind == "speed":
            return self.measure_speed(entry)
        latency = probes.server_latency(entry)
        self.update_fields(entry["id"], latency_ms=latency)
        return {"ok": True, "avg_ms": latency} if latency else {"ok": False, "error": "The server did not answer"}

    def record_tunnel_result(self, kind: str, server_id: str, result: dict[str, Any]) -> None:
        """Store a measurement that was taken through the active tunnel."""
        if kind == "speed":
            self.update_fields(server_id, **_speed_fields(result))
        elif result["ok"]:
            self.update_fields(server_id, latency_ms=result["avg_ms"])
        self._changed()

    def _mark_testing(self, kind: str, ids: list[str], active: bool) -> None:
        with self._lock:
            if active:
                self._testing[kind].update(ids)
            else:
                self._testing[kind].difference_update(ids)
        self.publish()

    def toggle_batch(self, kind: str) -> bool:
        """Start testing every server, or stop the running test. Returns True when started."""
        with self._lock:
            running = self._batch.get(kind)
            if running is not None:
                running.set()
                log.info("Stopping the %s test", kind)
                return False
            self.usable()
            cancel = self._batch[kind] = threading.Event()
        threading.Thread(target=self._run_batch, args=(kind, cancel), name=f"batch-{kind}", daemon=True).start()
        return True

    def _run_batch(self, kind: str, cancel: threading.Event) -> None:
        candidates = self.testable()
        entries = [entry for entry, _ in candidates]
        log.info("Testing %s of %s servers", kind, len(entries))
        self._mark_testing(kind, [e["id"] for e in entries], True)
        workers = _PING_WORKERS if kind == "ping" else _SPEED_WORKERS

        def job(entry: Entry) -> str:
            if not cancel.is_set():
                self._measure(kind, entry)
            with self._lock:
                self._testing[kind].discard(entry["id"])
            return entry["id"]

        try:
            self._prepare_test([link for _, link in candidates])
            with ThreadPoolExecutor(max_workers=workers, thread_name_prefix=f"test-{kind}") as pool:
                futures = [pool.submit(job, entry) for entry in entries]
                for done, future in enumerate(as_completed(futures), 1):
                    entry = self.find(future.result())
                    self._events.publish(
                        "server_tested",
                        {"kind": kind, "done": done, "total": len(entries), "server": self._view(entry) if entry else None},
                    )
        finally:
            with self._lock:
                self._testing[kind].clear()
                self._batch.pop(kind, None)
                self._sort_by_result(kind)
                self._changed()
        self._report_batch(kind)

    def _sort_by_result(self, kind: str) -> None:
        if kind == "ping":
            # A server that answers but failed its download is of no use, so it goes below the others.
            self._entries.sort(
                key=lambda e: (
                    e.get("latency_ms", -1) <= 0,
                    float(e.get("dl_100kb_kbps", -1)) == 0,
                    e.get("latency_ms", -1),
                )
            )
        else:
            self._entries.sort(key=lambda e: float(e.get("dl_100kb_kbps", -1.0)), reverse=True)

    def _report_batch(self, kind: str) -> None:
        field = "latency_ms" if kind == "ping" else "dl_100kb_kbps"
        working = [e for e in self.all() if float(e.get(field, -1)) > 0]
        if working:
            best = working[0]
            result = f"{best['latency_ms']} ms" if kind == "ping" else format_kbps(best["dl_100kb_kbps"])
            message = f"{len(working)} servers work. Fastest: {best['name']} ({result})"
            self._events.toast(message, "success")
        else:
            message = "No server passed the test."
            self._events.toast(message, "error")
        log.info(message)

    # ------------------------------------------------------------------ locations

    def set_location(self, server_id: str, info: dict[str, Any]) -> None:
        """Remember where a server's traffic really comes out, for the map."""
        if info.get("lat") is None or info.get("lon") is None:
            return
        self.update_fields(server_id, location={k: info.get(k) for k in ("country", "country_code", "city", "lat", "lon")})
        self._changed()

    def locate(self) -> int:
        """Look up the country of all servers. Sends their addresses to ip-api.com."""
        by_address: dict[str, list[str]] = {}
        candidates = self.candidates()
        probes.resolver.warm([link.server for _, link in candidates], 6.0)
        for entry, link in candidates:
            for address in probes.resolver.known(link.server)[:1]:
                by_address.setdefault(address, []).append(entry["id"])
        addresses = list(by_address)[:100]
        if not addresses:
            raise UserError("No server address could be found.", "no_addresses")
        request = urllib.request.Request(
            "http://ip-api.com/batch?fields=status,country,countryCode,city,lat,lon,query",
            data=json.dumps(addresses).encode(),
            headers={"Content-Type": "application/json", "User-Agent": "Mozilla/5.0"},
        )
        try:
            with urllib.request.urlopen(request, timeout=12) as response:
                answers = json.loads(response.read().decode("utf-8"))
        except (OSError, ValueError) as exc:
            raise UserError(f"The location service did not answer: {exc}", "lookup_failed") from exc
        found = 0
        for answer in answers if isinstance(answers, list) else []:
            if answer.get("status") != "success":
                continue
            place = {k: answer.get(k) for k in ("country", "city", "lat", "lon")} | {"country_code": answer.get("countryCode")}
            for server_id in by_address.get(answer.get("query"), []):
                self.update_fields(server_id, location=place)
                found += 1
        self._changed()
        log.info("Locations found for %s servers", found)
        return found
