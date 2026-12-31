"""A computer in memory: the Windows settings, the filters of the Kill Switch, the VPN core and the internet.

The real modules of the app run against it. PowerShell scripts are understood just far enough to
apply what the app writes, and every change is compared with the session journal at that moment.
"""

from __future__ import annotations

import copy
import json
import re
import socket
import threading
import time
from collections import namedtuple
from collections.abc import Callable
from typing import Any
from unittest import mock

import psutil

import tests  # redirects all paths to a temporary folder
from zeroleak import paths
from zeroleak.constants import TUN_DNS, TUN_NAME
from zeroleak.core import binaries
from zeroleak.network import dns, leaks, probes
from zeroleak.services import connection, dns_changer, maintenance, recovery
from zeroleak.system import browsers, conflicts, direct, firewall, identity, ikev2, name_servers, registry, uplink, wfp
from zeroleak.system import state as system_state
from zeroleak.system.uplink import Uplink

WIFI = "{11111111-2222-3333-4444-555555555555}"
CABLE = "{66666666-7777-8888-9999-000000000000}"
Stats = namedtuple("Stats", "isup duplex speed mtu flags")
_COUNTRIES = {116: "Iran", 244: "United States", 61: "Denmark"}
_USUAL_FORMATS = {"fa-IR": {"sShortDate": "yyyy/MM/dd", "iFirstDayOfWeek": "5"}, "en-US": {"sShortDate": "M/d/yyyy", "iFirstDayOfWeek": "6"}}

_PROFILES = [{"name": name, "enabled": "True", "inbound": "Block", "outbound": "Allow"} for name in ("Domain", "Private", "Public")]
HOME = {
    "adapters": [
        {"guid": WIFI, "name": "Wi-Fi", "status": "Up", "static_v4": "", "static_v6": "", "dhcp_v4": "192.168.1.1", "mtu": 1500},
        {"guid": CABLE, "name": "Ethernet", "status": "Disconnected", "static_v4": "9.9.9.9", "static_v6": "", "dhcp_v4": "", "mtu": 1500},
    ],
    "firewall_profiles": _PROFILES,
    "timezone": "Iran Standard Time",
    "auto_timezone_start": 3,
    "geo_id": 116,
    "geo_name": "Iran",
    "culture": "fa-IR",
    "formats": {"LocaleName": "fa-IR", "sShortDate": "yyyy-MM-dd", "iFirstDayOfWeek": "5"},  # the date is the user's own choice
    "location_status": "Running",
    "location_start": "Manual",
    "smart_name_policy": -1,
    "nrpt_leftovers": 0,
    "proxy_enabled": 0,
    "proxy_server": "",
    "proxy_script": "",
    "own_rules": 0,
    "other_rules": 0,
    "other_tunnel_up": False,
}
US_EXIT = {
    "ip": "198.51.100.7", "country": "United States", "country_code": "US", "city": "New York", "lat": 40.7, "lon": -74.0,
    "isp": "Example", "timezone": "America/New_York",
}  # fmt: skip


def link(number: int) -> str:
    """A server with a fixed address, so no name has to be looked up."""
    return f"vless://11111111-1111-4111-8111-{number:012d}@203.0.113.{number}:443?security=tls&type=tcp&sni=example.com#Server {number}"


def wait_for(condition: Callable[[], bool], what: str, timeout: float = 8.0) -> None:
    deadline = time.monotonic() + timeout
    while not condition():
        if time.monotonic() > deadline:
            raise AssertionError(f"Timeout: {what}")
        time.sleep(0.01)


def address_in(outbound: dict) -> str:
    """The address of a server, wherever its kind keeps it."""
    return str((outbound.get("peers") or [{}])[0].get("address") or (outbound.get("servers") or [outbound])[0].get("server"))


class FakeCore:
    """Stands in for CoreEngine. The virtual adapter exists exactly as long as it runs."""

    def __init__(self, windows: FakeWindows) -> None:
        self._windows = windows
        self.config: dict[str, Any] = {}
        self.last_configs: dict[str, dict[str, Any]] = {}
        self.xray_config: dict[str, Any] | None = None
        self.pid = 0

    @property
    def running(self) -> bool:
        return bool(self.pid)

    def new_api_credentials(self) -> tuple[int, str]:
        return 19190, "secret"

    def start(self, config: dict[str, Any], xray_config: dict[str, Any] | None = None) -> None:
        if xray_config:
            self.start_xray(xray_config)
        self.config, self.pid, self.last_configs = config, 4242, {"sing-box": config}
        self._windows.note("core started")

    def start_xray(self, config: dict[str, Any]) -> None:
        self.xray_config = config
        self._windows.note("xray started")

    def stop(self) -> None:
        if self.pid:
            self.pid, self.xray_config = 0, None
            self._windows.note("core stopped")

    def server(self) -> str:
        if self.xray_config:
            return str(self.xray_config["outbounds"][0]["settings"]["address"])
        return address_in((self.config.get("endpoints") or self.config["outbounds"])[0])

    def delay(self, timeout: float = 0) -> int:
        return 50 if self.running and self.server() not in self._windows.dead_servers else 0

    def connections(self) -> dict[str, Any]:
        return {"downloadTotal": 0, "uploadTotal": 0, "connections": []}

    def close_connections(self) -> None: ...

    def last_messages(self) -> str:
        return ""


class FakeWindows:
    """Use it as a context manager; inside, the app only sees this computer."""

    def __init__(self, state: dict[str, Any] | None = None) -> None:
        self.dialed: dict[str, tuple[str, ...]] = {}  # IKEv2 connections of Windows
        self.state = copy.deepcopy(state or HOME)
        self.filters: dict[int, wfp.Filter] = {}
        self.paused_rules: set[str] = set()
        self.history: list[str] = []  # everything that happened, in this order
        self.mistakes: list[str] = []  # changes of Windows that the journal did not know about
        self.dead_servers: set[str] = set()
        self.router_v6 = ""  # a DNS server that the router announces over IPv6
        self.silent_dns: set[str] = set()  # DNS servers that do not answer
        self.useless_dns: set[str] = set()  # they answer this app, but Windows finds nothing with them
        self.names: dict[str, str] = {}  # what the DNS servers of the internet know
        self.failing_steps: set[str] = set()
        self.shuts_down = False  # Windows starts no other program any more
        self.filter_error: OSError | None = None
        self.exit = dict(US_EXIT)
        self.uplink: Uplink | None = Uplink("Wi-Fi", "192.168.1.20")
        self.gate: dict[str, tuple[threading.Event, threading.Event]] = {}
        self.cores: list[FakeCore] = []
        self._patches: list[Any] = []

    # ------------------------------------------------------------------ observing

    def note(self, event: str) -> None:
        self.history.append(event)

    def journal(self) -> dict[str, Any]:
        return json.loads(paths.SESSION_FILE.read_text(encoding="utf-8")) if paths.SESSION_FILE.exists() else {}

    def _expect(self, entry: str, change: str) -> None:
        """Every change of Windows must be in the journal before it happens."""
        journal = self.journal()
        if not (journal.get("active") and journal.get(entry)):
            self.mistakes.append(f"{change}, but the journal has no '{entry}'")

    @property
    def locked(self) -> bool:
        return set(wfp.BLOCK_SLOTS) <= set(self.filters)

    @property
    def tunnel_allowed(self) -> bool:
        return any(slot in self.filters for slot in firewall._TUNNEL_SLOTS)

    @property
    def tunnel_up(self) -> bool:
        return any(core.running for core in self.cores)

    def hold(self, step: str) -> tuple[threading.Event, threading.Event]:
        """Stop the script at this step. Returns (step was reached, let it go on)."""
        self.gate[step] = (threading.Event(), threading.Event())
        return self.gate[step]

    def read(self) -> dict[str, Any]:
        return copy.deepcopy({**self.state, "kill_switch": self.locked})

    def _read_guard_state(self) -> dict[str, Any]:
        wanted = ("adapters", "timezone", "geo_id", "culture", "location_status")
        return copy.deepcopy({"locked": self.locked, **{key: self.state[key] for key in wanted}})

    def start_again(self) -> None:
        """What a restart of the computer changes by itself."""
        self.shuts_down = False
        for core in self.cores:
            core.stop()
        if not self.locked:  # only the lock is made to last
            self.filters = {}
        if self.state["location_start"] != "Disabled":
            self.state["location_status"] = "Running"

    # ------------------------------------------------------------------ PowerShell

    def run_script(self, script: str, *, label: str = "", timeout: float = 0, on_step: Callable[[str], None] | None = None) -> list[str]:
        if self.shuts_down:
            return [f"{label}: Windows PowerShell did not complete the operation"]
        errors = []
        dns_plan = dict(re.findall(r"\$plan\['(\{[^}]+\})'\] = @\(([^)]*)\)", script))
        for name, body in re.findall(r"Step ['\"](.+?)['\"] \{(.*?)(?=\bStep ['\"]|\Z)", script, re.DOTALL):
            for step, action in self._actions(name, body, dns_plan):
                if on_step:
                    on_step(step)
                if step in self.gate:
                    reached, go_on = self.gate.pop(step)
                    reached.set()
                    go_on.wait(10)
                if step in self.failing_steps:
                    errors.append(f"{step}: refused")
                    continue
                self.note(step)
                action()
        return errors

    def _actions(self, name: str, body: str, dns_plan: dict[str, str]) -> list[tuple[str, Callable[[], None]]]:
        def put(**values: Any) -> Callable[[], None]:
            return lambda: self.state.update(values)

        def set_culture(culture: str) -> Callable[[], None]:
            return put(culture=culture, formats={"LocaleName": culture, **_USUAL_FORMATS.get(culture, {})})

        def first(pattern: str) -> str:
            match = re.search(pattern, body)
            if not match:
                raise AssertionError(f"Step '{name}' is not understood: {body}")
            return match.group(1)

        if name.startswith("Pin DNS of"):
            self._expect("dns_pinned", "DNS was changed")
            up = [a for a in self.state["adapters"] if a["status"] == "Up"]
            return [(f"Pin DNS of {a['name']}", lambda a=a: a.update(static_v4=TUN_DNS)) for a in up]
        if name.startswith("DNS of"):
            wanted = {guid: ",".join(re.findall(r"'([^']+)'", servers)) for guid, servers in dns_plan.items()}


            def give(adapter: dict[str, Any]) -> None:
                servers = [server for server in wanted[adapter["guid"]].split(",") if server]
                for key, colon in (("static_v4", False), ("static_v6", True)):
                    adapter[key] = ",".join(server for server in servers if (":" in server) == colon)

            return [
                (f"DNS of {a['name']}", lambda a=a: give(a))
                for a in self.state["adapters"]
                if a["guid"] in wanted
            ]
        if name == "Location sensor":
            self._expect("identity_changed", "The region was changed")
            return [(name, put(location_start="Disabled", location_status="Stopped"))]
        actions: dict[str, Callable[[], Callable[[], None]]] = {
            "Home region": lambda: put(geo_id=(geo := int(first(r"-GeoId (\d+)"))), geo_name=_COUNTRIES.get(geo, str(geo))),
            "Regional format": lambda: set_culture(first(r"-CultureInfo '([^']+)'")),
            "Location service": lambda: put(location_start=first(r"-StartupType (\w+)")),
            "Location service start": lambda: put(location_status="Running"),
            "Time zone": lambda: put(timezone=first(r"tzutil.exe /s '([^']+)'")),
            "Automatic time zone": lambda: put(auto_timezone_start=int(first(r"-Value (\d)"))),
            "Remove VPN rules": lambda: put(own_rules=0),
        }
        if name in actions:
            return [(name, actions[name]())]
        if name.startswith("Firewall profile"):
            profile = next(p for p in self.state["firewall_profiles"] if p["name"] == name.rsplit(" ", 1)[1])
            outbound = first(r"-DefaultOutboundAction (\w+)")
            return [(name, lambda: profile.update(outbound=outbound))]
        if name == "Firewall rules of other programs":
            return [(name, lambda: self.paused_rules.clear())]
        return [(name, lambda: None)]

    # ------------------------------------------------------------------ settings without PowerShell

    def _set(self, step: str, **values: Any) -> None:
        if step in self.failing_steps:
            raise OSError(f"{step}: refused")
        self.note(step)
        self.state.update(values)

    def _set_dns(self, guid: str, servers: str, *, version: int = 4) -> None:
        adapter = next(a for a in self.state["adapters"] if a["guid"] == guid)
        self._set(f"DNS of {adapter['name']}")
        adapter[f"static_v{version}"] = servers

    def _set_formats(self, values: dict[str, str]) -> None:
        formats = {**self.state["formats"], **values}
        self._set("Formats", formats=formats, culture=formats["LocaleName"])

    # ------------------------------------------------------------------ filters

    def _engine_type(self) -> type:
        windows = self

        class Engine:
            def __init__(self, *, dynamic: bool = False) -> None: ...

            def __enter__(self) -> Engine:
                if windows.filter_error:
                    raise windows.filter_error
                return self

            def __exit__(self, *_: object) -> None: ...

            def existing(self, slots: Any = wfp.SLOTS) -> set[int]:
                return set(slots) & set(windows.filters)

            def replace(self, slots: Any, filters: dict[int, wfp.Filter], *, persistent: bool = False) -> None:
                assert set(filters) <= set(slots)
                before = windows.locked
                if set(filters) & set(wfp.BLOCK_SLOTS):
                    windows._expect("firewall_locked", "The computer was locked")
                    assert persistent, "the lock would be gone after a restart"
                elif filters:
                    windows._expect("filters", "Filters were set")
                windows.filters = {s: f for s, f in windows.filters.items() if s not in set(slots)} | dict(filters)
                if windows.locked != before:
                    windows.note("locked" if windows.locked else "unlocked")
                if set(slots) == set(firewall._TUNNEL_SLOTS):
                    windows.note("tunnel allowed" if filters else "tunnel revoked")

            def clear(self) -> None:
                if windows.locked:
                    windows.note("unlocked")
                windows.filters = {}

        return Engine

    def _dial(self, name: str, *login: str) -> None:
        self.note("ikev2")
        if login[-1] == "wrong":
            raise ikev2.DialError("The IKEv2 server refused the user name or password.")
        self.dialed[name] = login

    # ------------------------------------------------------------------ DNS

    def _active_dns(self) -> list[name_servers.ActiveDns]:
        return [
            name_servers.ActiveDns(a["guid"], a["name"], *(tuple(filter(None, text.split(","))) for text in (
                a["static_v4"] or a["dhcp_v4"], a["static_v6"] or self.router_v6)))
            for a in self.state["adapters"] if a["status"] == "Up"
        ]  # fmt: skip

    def _ask(self, server: str, *_: Any) -> dns.Answer:
        if server in self.silent_dns:
            raise OSError("silent")
        return dns.Answer(dns.OK, ("203.0.113.80",), 20)

    def _dns_in_use(self) -> str:
        return next((a.v4[0] for a in self._active_dns() if a.v4), "")

    def _getaddrinfo(self, *_: Any, **__: Any) -> list[Any]:
        if self._dns_in_use() in self.silent_dns | self.useless_dns | {"", TUN_DNS}:
            raise socket.gaierror(11001, "getaddrinfo failed")
        return []

    # ------------------------------------------------------------------ the internet

    def _alive(self, server: str) -> bool:
        return server not in self.dead_servers

    def _gethostbyname(self, name: str) -> tuple[str, list[str], list[str]]:
        """The DNS of Windows: behind the lock it only works through the tunnel."""
        if name not in self.names or (self.locked and not self.tunnel_allowed):
            raise socket.gaierror(11001, "getaddrinfo failed")
        return name, [], [self.names[name]]

    def _find_names(self, names: list[str], *_: Any) -> dict[str, list[str]]:
        """The questions of this app itself."""
        permits = [f for f in self.filters.values() if f.name == "Server lookup of this app"]
        self.note("names asked")
        if self.uplink is None or (self.locked and not permits):
            return {}
        return {name: [self.names[name]] for name in names if name in self.names}

    def _server_latency(self, entry: dict[str, Any], *_: Any, **__: Any) -> int:
        address = (probes.resolver.known(entry["server"]) or [""])[0]
        return 40 + int(address.rsplit(".", 1)[-1]) if address and self._alive(address) else 0

    def _tunnel_alive(self, *_: Any) -> bool:
        return any(core.delay() for core in self.cores)

    def _net_if_stats(self) -> dict[str, Any]:
        up = {a["name"]: Stats(a["status"] == "Up", 2, 1000, a["mtu"], "") for a in self.state["adapters"]}
        return up | ({TUN_NAME: Stats(True, 2, 0, 1420, "")} if self.tunnel_up else {})

    def _new_core(self) -> FakeCore:
        self.cores.append(FakeCore(self))
        return self.cores[-1]

    # ------------------------------------------------------------------ switching over

    def __enter__(self) -> FakeWindows:
        tests.empty(paths.DATA_DIR)
        tests.empty(paths.CORE_DIR)
        paths.SINGBOX_EXE.touch()
        probes.resolver.__init__()
        system_state._transition.clear()

        def patch(target: Any, name: str, value: Any) -> None:
            self._patches.append(mock.patch.object(target, name, value))

        for module in (firewall, identity, maintenance, name_servers, recovery, system_state):
            patch(module, "powershell_steps", self.run_script)
        patch(direct, "set_dns", self._set_dns)
        patch(direct, "set_time_zone", lambda name: self._set("Time zone", timezone=name))
        patch(direct, "set_automatic_time_zone", lambda start: self._set("Automatic time zone", auto_timezone_start=start))
        patch(direct, "set_region", lambda geo: self._set("Home region", geo_id=geo, geo_name=_COUNTRIES[geo]))
        patch(direct, "set_formats", self._set_formats)
        patch(direct, "announce_formats", lambda: None)
        patch(direct, "set_service_start", lambda name, start: self._set("Location service", location_start=start))
        patch(registry, "read_state", self.read)
        patch(registry, "read_guard_state", self._read_guard_state)
        patch(registry, "paused_rules", lambda names: sorted(set(names) & self.paused_rules))
        patch(registry, "network_id", lambda: "home")
        patch(wfp, "Engine", self._engine_type())
        patch(wfp, "interface_luid", lambda alias: 0x35008000000000 if self.tunnel_up else 0)
        patch(uplink, "find", lambda: self.uplink)
        patch(ikev2, "dial", self._dial)
        patch(ikev2, "hang_up", lambda name=ikev2.ENTRY: self.dialed.pop(name, None))
        patch(ikev2, "clean_up", self.dialed.clear)
        patch(psutil, "net_if_stats", self._net_if_stats)
        patch(psutil, "pid_exists", lambda pid: any(core.pid == pid for core in self.cores))
        patch(conflicts, "core_processes", lambda: ([], []))
        patch(binaries, "is_ready", lambda: True)
        patch(binaries, "core_version", lambda: (1, 14))
        patch(connection, "CoreEngine", self._new_core)
        patch(browsers, "plan", list)
        patch(socket, "gethostbyname_ex", self._gethostbyname)
        patch(dns, "find", self._find_names)
        patch(dns, "ask", self._ask)
        patch(name_servers, "read_active", self._active_dns)
        patch(leaks, "who_answers", lambda: {"ip": self._dns_in_use(), "info": f"Operator of {self._dns_in_use()}"})
        patch(dns_changer, "socket", mock.Mock(getaddrinfo=self._getaddrinfo))
        patch(probes, "server_latency", self._server_latency)
        patch(probes, "server_speed", lambda entry, **_: {"ok": bool(self._server_latency(entry)), "error": "", "kbps": 500.0, "elapsed_ms": 200})
        patch(probes, "outbound_works", lambda outbound, *_: 120 if self._alive(address_in(outbound)) else 0)
        patch(probes, "tunnel_alive", self._tunnel_alive)
        patch(probes, "exit_through", lambda *_: dict(self.exit))
        patch(probes, "exit_details", lambda *_: {"ok": True, "latency_ms": 90, **self.exit})
        for item in self._patches:
            item.start()
        return self

    def __exit__(self, *_: object) -> None:
        for item in reversed(self._patches):
            item.stop()
        self._patches.clear()
