"""The VPN connection: connect, monitor, fail over, disconnect.

Every user command gets a new *ticket*. Background work remembers the ticket it was started
with and stops as soon as a newer command exists. ``_operation`` guarantees that only one
job changes Windows at a time.
"""

from __future__ import annotations

import ipaddress
import logging
import os
import secrets
import socket
import ssl
import threading
import time
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor, wait
from dataclasses import dataclass, replace
from enum import Enum
from pathlib import Path
from typing import Any, TypeVar

import psutil

from ..constants import TUN_DNS, TUN_NAME, XRAY_PORT
from ..core import binaries, live_rules, xray
from ..core.config import DIRECT_TAG, SINK_TAG, TunnelOptions, build_tunnel_config, prepare_outbound
from ..core.engine import CoreEngine, free_loopback_port
from ..core.links import ProxyLink, link_of
from ..core.strength import weakness_of
from ..core.tactics import IKEV2, LOGIN_TYPES, TAILSCALE, Tactic
from ..errors import Cancelled, ConnectError, UserError
from ..events import EventHub
from ..logs import step
from ..network import dns, probes
from ..network.capture import PacketCapture
from ..network.probes import resolver
from ..paths import SINGBOX_EXE, XRAY_EXE
from ..system import browsers, conflicts, firewall, identity, ikev2, registry, uplink, wfp
from ..system import state as system_state
from ..system.backups import SessionJournal
from ..system.firewall import LockPlan
from ..system.identity import Place
from ..tables import SANCTIONED_COUNTRY_CODES
from ..utils import format_bytes
from .blocker import Blocker
from .history import History
from .jobs import Job
from .progress import Progress
from .recovery import Recovery
from .routing import RoutingRules
from .selection import Candidate, ServerChooser, TacticFinder
from .servers import Entry, ServerStore
from .settings import SettingsStore
from .usage import UsageTracker

log = logging.getLogger(__name__)

MAX_ATTEMPTS = 4
MAX_CONNECTION_ROWS = 200
RETRY_PAUSES = (10, 20, 30, 60)  # seconds between the attempts while the Kill Switch keeps everything closed
# Trying again changes nothing here, the user has to do something first.
_HOPELESS = {"firewall_failed", "capture_failed", "weak_server", "core_missing", "xray_missing", "no_server"}
_STAYS_BLOCKED = "Only ZeroLeak may go online until the VPN is back. Everything else stays blocked."

_T = TypeVar("_T")


def _attach_step(name: str) -> str:
    """Progress step that belongs to a step of the firewall script."""
    return "dns" if "DNS" in name else "adapter"


def _restore_step(name: str) -> str:
    if name == "Kill Switch":
        return "firewall"
    if name.startswith("DNS of") or name == "DNS cache":
        return "dns_back"
    return "check" if name == "Check" else "identity_back"


def _core_programs() -> tuple[str, ...]:
    """The programs that carry the VPN. Windows can only let existing files through."""
    return tuple(str(path) for path in (SINGBOX_EXE, XRAY_EXE) if path.exists())


@dataclass
class _Carrier:
    """The connection to an XHTTP server, which Xray makes on behalf of sing-box."""

    outbound: dict[str, Any]
    port: int
    password: str
    adapter: str = ""

    def config(self) -> dict[str, Any]:
        def resolve(host: str) -> str:
            return (resolver.known(host) or resolver.resolve(host))[0]

        return xray.build_config(
            self.outbound, port=self.port, password=self.password, adapter=self.adapter, resolve=resolve
        )


class Phase(str, Enum):
    DISCONNECTED = "disconnected"
    CONNECTING = "connecting"
    CONNECTED = "connected"
    DISCONNECTING = "disconnecting"
    LOCKED = "locked"  # the tunnel is down and the kill switch blocks the internet


class ConnectionManager:
    def __init__(
        self,
        settings: SettingsStore,
        servers: ServerStore,
        usage: UsageTracker,
        routing: RoutingRules,
        recovery: Recovery,
        journal: SessionJournal,
        history: History,
        blocker: Blocker,
        finder: TacticFinder,
        events: EventHub,
    ) -> None:
        self._settings = settings
        self._servers = servers
        self._usage = usage
        self._routing = routing
        self._recovery = recovery
        self._journal = journal
        self._history = history
        self._blocker = blocker
        self._finder = finder
        self._chooser = ServerChooser(settings, history)
        self._events = events
        self.progress = Progress(events)
        self._engine = CoreEngine()
        self.capture = PacketCapture(self._host_of)
        self.on_change: Callable[[], None] = lambda: None  # e.g. refresh the privacy score
        self.on_phase: Callable[[Phase], None] = lambda _: None  # tray icon, keep-awake
        self.before_connecting: Callable[[], None] = lambda: None  # the DNS changer gives Windows its own DNS back

        self._operation = threading.Lock()
        self._exit_lookup = threading.Lock()
        self._ticket = 0
        self._closed = False  # the app is closing, nothing new may start
        # The filters themselves are asked too, in case the data folder was deleted in the meantime.
        locked = journal.firewall_locked or wfp.is_locked()
        self._phase = Phase.LOCKED if locked else Phase.DISCONNECTED
        self._detail = "The Kill Switch is still on from the last session." if locked else ""
        self._requested = ""
        self._tactic: Tactic | None = None
        self._ping = 0
        self._speed = (0.0, 0.0)
        self._active: Entry | None = None
        self._active_label = ""
        self._since = 0.0
        self._exit: dict[str, Any] = {}
        self._connections: list[dict[str, Any]] = []
        self._hosts: dict[str, str] = {}
        self._routes_changed = False
        self._live = False  # the running core reloads direct rules by itself
        self._lock_plan: LockPlan | None = None
        self._testable: set[str] = set()  # servers that this app may reach past the Kill Switch
        self._testable_lock = threading.Lock()
        self._carrier: _Carrier | None = None
        self._ikev2 = False  # Windows has a connection for us
        self._logs_in_first = False  # the server is not ready as soon as the core runs
        self._place: Place | None = None  # what Windows shows at the moment instead of the real place
        self._wanted = ""  # the server to come back to after a drop
        self._from_lock = False  # this attempt started behind the Kill Switch, and stopping it must not open anything
        self._locked_before = False
        self._failures = 0
        self._retry_at = 0.0  # when the next attempt starts, by the clock of time.monotonic()
        self._no_network = False
        resolver.offline = locked
        resolver.ask_alone = self._ask_past_the_lock
        servers.open_way = self.let_through
        servers.in_use = lambda: self.active_id

    # ------------------------------------------------------------------ status

    @property
    def connected(self) -> bool:
        return self._phase is Phase.CONNECTED

    @property
    def phase(self) -> Phase:
        return self._phase

    @property
    def ticket(self) -> int:
        """Identifies the present connection; changes with every new command."""
        return self._ticket

    @property
    def ping(self) -> int:
        return self._ping

    @property
    def tries_again(self) -> bool:
        """The internet is still blocked after an automatic attempt, which is no news for the user."""
        return self._failures > 1

    @property
    def core_configs(self) -> dict[str, dict[str, Any]]:
        """What the cores were started with last. Contains logins."""
        return self._engine.last_configs

    @property
    def place(self) -> Place | None:
        """The place that Windows shows at the moment instead of the real one."""
        return self._place

    @property
    def exit_info(self) -> dict[str, Any]:
        return dict(self._exit)

    @property
    def active_id(self) -> str:
        return self._active["id"] if self._active and self._phase in (Phase.CONNECTED, Phase.CONNECTING) else ""

    def status(self) -> dict[str, Any]:
        return {
            "phase": self._phase.value,
            "detail": self._detail,
            "tactic": self._tactic.label if self._tactic and self.connected else "",
            "ping": self._ping if self.connected else 0,
            "active_id": self.active_id,
            "active_label": self._active_label if self.connected else "",
            "connected_seconds": int(time.time() - self._since) if self.connected else 0,
            "firewall_locked": self._journal.firewall_locked,
            "session_open": self._journal.active,
            "routes_changed": self._routes_changed and self.connected,
            "from_lock": self._from_lock and self._phase is Phase.CONNECTING,
            "retry_in": self._retry_in(),
            "exit": self._exit,
        }

    def _retry_in(self) -> int:
        """Seconds until the next automatic attempt. 0: there is none, -1: it waits for a network."""
        if self._phase is not Phase.LOCKED or not self._retry_at:
            return 0
        return -1 if self._no_network else max(1, round(self._retry_at - time.monotonic()))

    def _publish(self) -> None:
        self._events.publish("status", self.status())

    def _set(self, phase: Phase, detail: str = "") -> None:
        changed = phase is not self._phase
        self._phase, self._detail = phase, detail
        if phase is not Phase.CONNECTED:
            self._exit = {}
        if phase in (Phase.LOCKED, Phase.DISCONNECTED):
            resolver.offline = phase is Phase.LOCKED
        if changed:
            log.info("Status: %s%s", phase.value, f" - {detail}" if detail else "")
        self._publish()
        if changed:
            self.on_phase(phase)

    def _enter(self, ticket: int, step_id: str, detail: str = "") -> None:
        self._check(ticket)
        log.info("Step %s%s", step_id, f": {detail}" if detail else "")
        self.progress.enter(step_id, detail)

    # ------------------------------------------------------------------ jobs

    def _new_ticket(self) -> int:
        self._ticket += 1
        self._retry_at = 0.0
        return self._ticket

    def _check(self, ticket: int) -> None:
        if ticket != self._ticket or self._closed:
            raise Cancelled

    def _interruptible(self, ticket: int, function: Callable[..., _T], *args: Any) -> _T:
        """Run slow network work, but react to Cancel within a tenth of a second."""
        pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="interruptible")
        try:
            future = pool.submit(function, *args)
            while not wait([future], timeout=0.1).done:
                self._check(ticket)
            self._check(ticket)
            return future.result()
        finally:
            pool.shutdown(wait=False)

    def _spawn(self, name: str, job: Callable[..., None], *args: Any) -> None:
        def run() -> None:
            try:
                job(*args)
            except Cancelled:
                log.info("Job '%s' was replaced by a newer command", name)
            except Exception as exc:
                log.exception("Job '%s' failed", name)
                self._events.toast(str(exc) if isinstance(exc, UserError) else f"Unexpected error: {exc}", "error")

        threading.Thread(target=run, name=name, daemon=True).start()

    # ------------------------------------------------------------------ connect

    def connect(self, server_id: str = "", *, smart: bool = False) -> None:
        """Connect to one server, or let the app find the best one."""
        if not binaries.is_ready():
            raise UserError("The VPN core has to be installed first.", "core_missing")
        entry: Entry | None = None
        if smart:
            self._servers.usable("no_server")
        else:
            entry = self._servers.get(server_id) if server_id else self._servers.selected
            if entry is None:
                raise UserError("Choose or add a server first.", "no_server")
            self._servers.require_core(entry)  # fail now, not halfway, when something is missing
        request = "smart" if entry is None else str(entry["id"])
        if self._phase is Phase.CONNECTING and self._requested == request:
            return  # a second click must not start everything again
        conflicts.ensure_no_conflict()
        if entry is not None:
            self._servers.select(entry["id"])
            self._wanted = str(entry["id"])
        self._requested = request
        self._failures = 0
        self._from_lock = self._phase is Phase.LOCKED or (self._phase is Phase.CONNECTING and self._from_lock)
        ticket = self._new_ticket()
        self._set(Phase.CONNECTING, _STAYS_BLOCKED if self._from_lock else "")
        self.progress.begin("connect", skip=set() if smart else {"choose"})
        self._spawn("connect", self._connect_job, entry, ticket)

    def reconnect(self) -> None:
        """Back to the server of the last connection, or to the best one when that server is gone."""
        entry = self._servers.find(self._wanted)
        entry = entry or self._servers.selected
        self.connect(str(entry["id"]) if entry else "", smart=entry is None)

    def cancel(self) -> None:
        """Stop connecting. What was blocked before stays blocked."""
        if not (self._phase is Phase.CONNECTING and self._from_lock):
            if self._phase is Phase.CONNECTING:
                self.disconnect("session")
            return
        ticket = self._new_ticket()
        self._requested = ""
        self._engine.stop()  # the connecting job may be waiting for an answer of the core
        self._spawn("cancel", self._cancel_job, ticket)

    def _cancel_job(self, ticket: int) -> None:
        with self._operation:
            self._check(ticket)
            self._teardown()
            firewall.revoke_tunnel()
            self.progress.finish()
            self._set(Phase.LOCKED, "Stopped. The internet stays blocked.")
        self.on_change()

    def apply_routes(self) -> None:
        """Restart the core with new direct routes; the kill switch stays on."""
        if not self.connected or self._active is None:
            raise UserError("The rules will be used the next time you connect.", "not_connected")
        self.connect(self._active["id"])

    def routes_changed(self) -> None:
        if self.connected:
            self._routes_changed = True
            self._publish()

    # ------------------------------------------------------------------ rules without a restart

    def rules_changed(self) -> bool:
        """Direct websites, programs or exceptions were edited.

        Returns True when the running tunnel already uses them. Only connections that take
        the wrong way now are closed; everything else, and the VPN address, stays.
        """
        if not self.connected:
            return False
        if not self._live:
            self.routes_changed()
            return False
        if self._routing.write_live_rules():
            time.sleep(0.5)  # the core waits a moment for further changes before it reloads
            self._move_connections()
        return True

    def _move_connections(self) -> int:
        """Close connections whose route no longer fits the rules, so they are opened again correctly."""
        moved = 0
        try:
            connections = self._engine.connections().get("connections") or []
        except (OSError, ValueError) as exc:
            log.debug("Connections cannot be read: %s", exc)
            return 0
        cores = {os.path.normcase(str(path)) for path in (SINGBOX_EXE, XRAY_EXE)}
        for conn in connections:
            meta, chains = conn.get("metadata") or {}, conn.get("chains") or []
            address, app = str(meta.get("destinationIP") or ""), str(meta.get("processPath") or "")
            if SINK_TAG in chains or os.path.normcase(app) in cores or str(meta.get("destinationPort")) == "53":
                continue
            try:
                if address and ipaddress.ip_address(address).is_private:
                    continue
                wanted = self._routing.goes_direct(str(meta.get("host") or ""), address, app)
                if wanted != (DIRECT_TAG in chains):
                    self._engine.close_connection(str(conn.get("id")))
                    moved += 1
            except (OSError, ValueError) as exc:
                log.debug("Connection %s was not moved: %s", conn.get("id"), exc)
        log.info("Rules changed while connected, %s connections took a new way", moved)
        return moved

    def apply_direct_site(self, target: str, is_address: bool, job: Job) -> dict[str, Any]:
        """Use a new direct website now, and prove that it works."""
        job.enter("rule_core")
        if not self._live:
            self.routes_changed()
            job.result("warn", "This version of the core needs the tunnel to be reloaded once")
            job.finish()
            return {"live": False, "verified": False}
        self._routing.write_live_rules()
        time.sleep(0.5)
        job.enter("rule_move")
        job.note(f"{self._move_connections()} open connections")
        job.enter("rule_test")
        verified = None if is_address and "/" in target else self._leaves_directly(target)
        if verified:
            job.result("done", f"{target} is opened without the VPN")
        elif verified is None:
            job.result("done", "The range is active. It is used as soon as a program needs it.")
        else:
            job.result("warn", f"{target} did not answer the test. The rule is active anyway.")
        job.enter("rule_ip")
        address = self._exit.get("ip")
        job.result("done", f"Still {address}" if address else "The tunnel was not interrupted")
        job.finish()
        log.info("Direct site %s: live, verified=%s", target, verified)
        return {"live": True, "verified": verified is not False}

    def _leaves_directly(self, host: str) -> bool:
        """Open a connection like a browser does, and ask the core which way it went."""
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        # Only the route is of interest; nothing is sent or read.
        context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
        for port in (443, 443, 443, 80):
            try:
                with socket.create_connection((host, port), timeout=5) as raw:
                    local_port = str(raw.getsockname()[1])
                    if port == 80:
                        raw.sendall(f"HEAD / HTTP/1.1\r\nHost: {host}\r\n\r\n".encode())
                        time.sleep(0.4)
                        if self._route_of(local_port) == DIRECT_TAG:
                            return True
                        continue
                    with context.wrap_socket(raw, server_hostname=host):
                        if self._route_of(local_port) == DIRECT_TAG:
                            return True
            except (OSError, ValueError) as exc:
                log.debug("Route test of %s:%s: %s", host, port, exc)
            time.sleep(0.5)
        return False

    def _route_of(self, local_port: str) -> str:
        for conn in self._engine.connections().get("connections") or []:
            if str((conn.get("metadata") or {}).get("sourcePort")) == local_port:
                return DIRECT_TAG if DIRECT_TAG in (conn.get("chains") or []) else "vpn"
        return ""

    def _connect_job(self, entry: Entry | None, ticket: int) -> None:
        with self._operation:
            self._check(ticket)
            self._history.end("ok")  # another server was chosen while one was connected
            self._locked_before = self._journal.firewall_locked
            try:
                self.before_connecting()
                self._take_over_lock()
                with step(log, f"connect to '{entry.get('name') if entry else 'the best server'}'"):
                    if entry is None:
                        self._establish_best(ticket)
                    else:
                        self._establish(entry, ticket)
            except Cancelled:
                self._teardown()
                raise
            except (UserError, OSError, ValueError) as exc:
                log.error("Connecting failed: %s", exc)
                self._after_failure(str(exc), getattr(exc, "code", ""), entry)
            except Exception as exc:
                log.exception("Connecting failed unexpectedly")
                self._after_failure(f"Unexpected error: {exc}", entry=entry)
            finally:
                if ticket == self._ticket:
                    self._requested = ""

    def _take_over_lock(self) -> None:
        """A lock from the past must not stand in the way of this connection."""
        if not self._journal.firewall_locked:
            self._testable.clear()
        if self._journal.old_lock:
            log.info("Replacing a lock that was made with the Windows Firewall")
            firewall.lock(LockPlan(cores=_core_programs()))
            self._recovery.remove_old_lock()
        elif self._journal.firewall_locked and self._lock_plan is None:
            # It was set by an earlier run of the app, whose programs may have been others.
            self._lock_plan = self._plan(everything=True)
            firewall.lock(self._lock_plan)
        elif not self._journal.firewall_locked and wfp.is_locked():
            log.warning("Removing a Kill Switch that belongs to no session")
            firewall.unlock()

    def _ask_past_the_lock(self, names: list[str]) -> dict[str, list[str]]:
        """Find servers while everything is closed. Only this app gets out, only to DNS servers, only for this moment."""
        if not self._journal.firewall_locked:
            return {}
        own = [server for adapter in registry.read_state()["adapters"] if adapter["status"] == "Up" for server in self._own_dns(adapter)]
        self._journal.mark(filters=True)
        try:
            with firewall.lookup_allowed((*own, *dns.PUBLIC_SERVERS)):
                found = dns.find(names, own)
        except ConnectError as exc:
            log.warning("The servers cannot be looked up: %s", exc)
            return {}
        log.info("%s of %s servers were looked up while everything else stayed blocked", len(found), len(names))
        return found

    @staticmethod
    def _own_dns(adapter: dict[str, Any]) -> list[str]:
        """The DNS servers of the network, without the one inside the tunnel."""
        servers = system_state.split_dns(adapter.get("static_v4")) + system_state.split_dns(adapter.get("dhcp_v4"))
        return [server for server in servers if server != TUN_DNS and not server.startswith("127.")]

    def let_through(self, addresses: Iterable[str]) -> None:
        """This app wants to test these servers. While the Kill Switch is on, that needs a permission."""
        with self._testable_lock:
            fresh = set(addresses) - self._testable
            if fresh and self._journal.firewall_locked:
                firewall.allow_servers(sorted(self._testable | fresh))
                self._testable |= fresh

    def cores_changed(self) -> None:
        """A program of the VPN was just installed. An active lock has to let it through as well."""
        with self._operation:
            if self._lock_plan and self._journal.firewall_locked:
                self._lock_plan = replace(self._lock_plan, cores=_core_programs(), server_ips=tuple(sorted(self._testable)))
                firewall.lock(self._lock_plan, tunnel_is_up=self.connected)

    def _reachable_candidates(self, ticket: int) -> list[Candidate]:
        """Servers that answer now, best first. Works with an active kill switch too."""
        candidates = self._servers.candidates()
        if self._settings.values.guardian:
            candidates = self._chooser.only_strong(candidates)
            if not candidates:
                raise ConnectError("None of your servers is safe enough for Guardian.", "weak_server")
        self._interruptible(ticket, resolver.warm, [link.server for _, link in candidates], 4.0)
        if self._journal.firewall_locked:
            candidates = [(e, link) for e, link in candidates if resolver.known(link.server)]
            self.let_through(ip for _, link in candidates for ip in resolver.known(link.server))
        return self._interruptible(ticket, self._chooser.by_latency, candidates)

    def _establish_best(self, ticket: int) -> None:
        self._enter(ticket, "backup")
        self._recovery.open_session()
        self._enter(ticket, "choose", "Comparing your servers")
        if self._engine.running:
            self._interruptible(ticket, resolver.warm, [link.server for _, link in self._servers.candidates()], 4.0)
            self._teardown()
        resolver.offline = self._journal.firewall_locked
        reachable = self._reachable_candidates(ticket)
        if not reachable:
            raise ConnectError("None of your servers answers. Check your internet or update your subscription.", "no_server_works")
        best = self._interruptible(ticket, self._chooser.by_download, reachable, self._servers.measure_speed, self.progress.note)
        # When the quick test found nothing, a full attempt can still find a way past the filter.
        self._try_in_order(best or reachable, ticket, verified=bool(best))

    def _try_in_order(self, candidates: list[Candidate], ticket: int, *, verified: bool = False) -> None:
        """Connect to the first candidate that works."""
        error: Exception = ConnectError("No server passes traffic at the moment.", "no_server_works")
        for entry, _ in candidates[:MAX_ATTEMPTS]:
            try:
                self._establish(entry, ticket, verified=verified)
            except (UserError, OSError, ValueError) as exc:
                log.warning("'%s' does not work: %s", entry.get("name"), exc)
                self._history.failed(entry["id"], str(entry.get("name")), str(exc))
                self._teardown()
                error = exc
                if getattr(exc, "code", "") in ("firewall_failed", "capture_failed"):
                    break
                continue
            self._servers.select(entry["id"])
            return
        raise error

    def _establish(self, entry: Entry, ticket: int, *, verified: bool = False) -> None:
        """Bring the tunnel up. Raises on any failure; the caller cleans up.

        ``verified`` skips the server checks when the server has just passed them.
        """
        values = self._settings.values
        link = link_of(entry)
        name = str(entry.get("name") or f"{link.protocol} {link.server}")

        if not self._journal.active:
            self._enter(ticket, "backup")
        mtu = self._recovery.open_session()
        self._enter(ticket, "lookup", name)
        address = self._look_up(link, ticket)
        self._teardown()
        resolver.offline = self._journal.firewall_locked
        self._active = entry
        self._publish()

        if values.guardian and (weakness := weakness_of(link)):
            raise ConnectError(f"Guardian refuses this server. {weakness}", "weak_server")
        if not values.guardian:
            self._recovery.restore_browsers()  # left over from a Guardian connection

        version = binaries.core_version()
        is_local = address.startswith("127.")
        local_exe = probes.local_listener_exe(link.port) if is_local else None
        tactic = self._finder.preferred(entry, link, version)
        if not verified:
            tactic = self._check_server(entry, link, address, version, tactic, ticket, is_local=is_local)

        exit_info = self._check_exit(link, address, version, tactic, ticket) if values.guardian else {}

        self._apply_lock(ticket, (address, *resolver.known(link.server)), local_exe)
        if values.guardian:
            # Before the first byte passes the tunnel, so no website ever sees a contradiction.
            self.progress.note("Hiding your location before anything opens")
            self.protect_browsers()
            if exit_info.get("timezone"):
                self._check(ticket)
                self._apply_identity(identity.place_of(exit_info))

        self._enter(ticket, "core", tactic.label)
        if link.outbound["type"] == IKEV2:
            self._dial_ikev2(link, address, ticket)
        self._engine.start(*self._build_config(link, address, mtu, version, tactic, is_local, local_exe))
        if values.anti_geo:
            self._journal.mark(dns_pinned=True)
        self._enter(ticket, "adapter", TUN_NAME)
        firewall.attach_tunnel(
            self._engine.pid,
            filtered=self._lock_plan is not None,
            pin_dns=values.anti_geo,
            on_step=lambda text: self.progress.enter(_attach_step(text)),
        )
        self._enter(ticket, "verify")
        self._verify(ticket)
        self._check(ticket)
        self._connected(entry, link, name, tactic, ticket)

    def _dial_ikev2(self, link: ProxyLink, address: str, ticket: int) -> None:
        self._ikev2 = True
        login = link.outbound["username"], link.outbound["password"]
        try:
            self._interruptible(ticket, ikev2.dial, ikev2.ENTRY, link.server, address, *login)
        except ikev2.DialError as exc:
            raise ConnectError(str(exc), "unreachable") from exc

    def _apply_lock(self, ticket: int, server_ips: tuple[str, ...], local_exe: str | None) -> None:
        """Close everything the settings ask for. The journal knows about it before Windows does."""
        self._check(ticket)
        values = self._settings.values
        if not (values.killswitch or values.anti_geo or values.webrtc_guard):
            self._lock_plan = None
            if self._journal.firewall_locked:
                firewall.unlock()
                self._journal.mark(firewall_locked=False)
            return
        self._enter(ticket, "lock")
        self._journal.mark(filters=True, firewall_locked=values.killswitch or self._journal.firewall_locked)
        with self._testable_lock:  # a test of all servers may be running and must not lose its way
            self._testable |= set(server_ips)
            self._lock_plan = self._plan(everything=values.killswitch, local_exe=local_exe or "")
            firewall.lock(self._lock_plan)
        self._journal.mark(firewall_locked=values.killswitch)

    def _plan(self, *, everything: bool, local_exe: str = "") -> LockPlan:
        """The lock that fits the present settings."""
        values = self._settings.values
        return LockPlan(
            cores=_core_programs(),
            server_ips=tuple(sorted(self._testable)),
            local_proxy=local_exe,
            everything=everything,
            home_network=not values.strict_killswitch,
            close_names=values.anti_geo,
            close_stun=values.webrtc_guard,
        )

    def _connected(self, entry: Entry, link: ProxyLink, name: str, tactic: Tactic, ticket: int) -> None:
        resolver.offline = False
        self._wanted, self._failures, self._from_lock = str(entry["id"]), 0, False
        self._tactic = tactic
        self._active_label = name
        self._since = time.time()
        self._routes_changed = False
        self._routing.forget_connections()
        self._history.start(entry["id"], name)
        self._set(Phase.CONNECTED, link.summary)
        if self._settings.values.full_os_spoof:
            self.progress.enter("identity")
        else:
            self.progress.finish()
        self._servers.publish()
        self._spawn("telemetry", self._telemetry_loop, ticket)
        self._spawn("watchdog", self._watchdog_loop, ticket)
        self._spawn("exit-lookup", self._exit_job, ticket)
        if self._settings.values.adblock and self._blocker.needs_update():
            self._spawn("block-lists", self._update_block_lists)

    def _update_block_lists(self) -> None:
        had_lists = bool(self._blocker.files())
        if self._blocker.update() and not had_lists:
            self.routes_changed()  # the running tunnel has to be reloaded once to use them

    def _look_up(self, link: ProxyLink, ticket: int) -> str:
        values = self._settings.values
        resolver.offline = self._journal.firewall_locked and not self._engine.running
        try:
            address = self._interruptible(ticket, resolver.resolve, link.server)[0]
        except OSError as exc:
            if resolver.offline:
                raise ConnectError(
                    f"The address of {link.server} could not be found. Check your internet connection or choose another server.",
                    "locked_dns",
                ) from exc
            raise
        if values.auto_failover and values.killswitch and not self._journal.firewall_locked:
            # Once the firewall is locked these names cannot be looked up any more.
            self._interruptible(ticket, resolver.warm, [other.server for _, other in self._servers.candidates()], 3.0)
        return address

    def _check_server(
        self, entry: Entry, link: ProxyLink, address: str, version: tuple[int, int], tactic: Tactic, ticket: int, *, is_local: bool
    ) -> Tactic:
        """Make sure the server works *before* the firewall is locked."""
        self._enter(ticket, "ping", f"{link.server}:{link.port}")
        self.let_through([address, *resolver.known(link.server)])
        if link.protocol == "SOCKS5":
            username, password = link.outbound.get("username", ""), link.outbound.get("password", "")
            self._interruptible(ticket, probes.verify_socks5, address, link.port, username, password)
            return tactic
        if not link.uses_udp and not is_local:
            latency = self._interruptible(ticket, probes.server_latency, entry, 4.0)
            self._servers.update_fields(entry["id"], latency_ms=latency)
            if not latency:
                raise ConnectError("The server does not answer. It may be switched off or blocked by your provider.", "unreachable")
            self.progress.note(f"{latency} ms")
        self._enter(ticket, "tune")
        found = self._interruptible(ticket, self._finder.find, entry, link, address, version, self.progress.note)
        if found is None and link.outbound["type"] == IKEV2:
            raise ConnectError(ikev2.last_problem(), "unreachable")
        if found is None and link.outbound["type"] == TAILSCALE:
            raise ConnectError(
                f"The {link.protocol} server did not accept the connection. Check the auth key and the exit node. "
                "The server may also be switched off or blocked by your provider.",
                "unreachable",
            )
        if found is None and link.outbound["type"] in LOGIN_TYPES:
            raise ConnectError(
                f"The {link.protocol} server did not accept the connection. Check the user name and password. "
                "The server may also be switched off or blocked by your provider.",
                "unreachable",
            )
        if found is None and link.uses_udp:
            raise ConnectError("The server does not answer. It may be switched off, or your provider blocks UDP.", "unreachable")
        if found is None:
            raise ConnectError("The server answers but passes no traffic. It is probably filtered, expired or full.", "no_traffic")
        return found

    def exit_problem(self, info: dict[str, Any]) -> str:
        """Why Guardian does not accept this exit address, or an empty string."""
        country = str(info.get("country") or "")
        home = self._settings.values.home
        if str(info.get("country_code") or "").upper() in SANCTIONED_COUNTRY_CODES:
            return f"This server comes out in {country}, so websites would still see a restricted country."
        if home.confirmed and home.geo_id > 0 and identity.geo_id_of(str(info.get("country_code") or "")) == home.geo_id:
            return f"This server comes out in {country}, your own country."
        return ""

    def _check_exit(
        self, link: ProxyLink, address: str, version: tuple[int, int], tactic: Tactic, ticket: int
    ) -> dict[str, Any]:
        """Guardian looks at the exit before Windows uses the server."""
        self.progress.note("Checking in which country this server comes out")
        outbound = prepare_outbound(link.outbound, version=version, tactic=tactic, server_ip=address)
        info = self._interruptible(ticket, probes.exit_through, outbound) or self._interruptible(ticket, probes.exit_through, outbound)
        if not info:
            # An unknown exit could be the user's own country, so the strictest mode does not take the risk.
            raise ConnectError("Guardian could not find out in which country this server comes out.", "bad_exit")
        if problem := self.exit_problem(info):
            raise ConnectError(problem, "bad_exit")
        return info

    def protect_browsers(self) -> None:
        """Switch off location and direct WebRTC in browsers; the old values go to the journal first."""
        records = browsers.plan()
        if records:
            known = {(r["path"], r["name"]) for r in self._journal.browser_policies}
            fresh = [r for r in records if (r["path"], r["name"]) not in known]
            self._journal.mark(browser_policies=self._journal.browser_policies + fresh)
            browsers.apply()
            log.info("Guardian closed the location and WebRTC access of browsers")
            if browsers.firefox_waits_for_restart(records):
                self._events.toast("Restart Firefox once, so that it uses the protection of Guardian too.", "info")

    def _build_config(
        self,
        link: ProxyLink,
        address: str,
        mtu: int,
        version: tuple[int, int],
        tactic: Tactic,
        is_local: bool,
        local_exe: str | None,
    ) -> tuple[dict[str, Any], dict[str, Any] | None]:
        """The configuration of sing-box, and that of Xray when the server needs it."""
        port, secret = self._engine.new_api_credentials()
        outbound = prepare_outbound(link.outbound, version=version, tactic=tactic, server_ip=address)
        if self._ikev2:
            outbound["interface"] = ikev2.ENTRY
        self._logs_in_first = outbound["type"] in LOGIN_TYPES
        self._carrier = None
        if xray.needed_for(outbound):
            self._carrier = _Carrier(outbound, free_loopback_port(XRAY_PORT), secrets.token_hex(16))
            if adapter := uplink.find():
                self._carrier.adapter = adapter.name
            outbound = xray.front(self._carrier.port, self._carrier.password)
        mtu = mtu if self._settings.values.keepalive_mtu else 1400
        lists = self._blocker.files()
        self._live = version >= live_rules.MINIMUM_VERSION
        if self._live:
            self._routing.write_live_rules()
        log.info("Core %s.%s, MTU %s, tactic %s, block lists %s", *version, mtu, tactic.id, len(lists))
        config = build_tunnel_config(
            outbound,
            TunnelOptions(
                version=version,
                mtu=mtu,
                clash_port=port,
                clash_secret=secret,
                is_local_proxy=is_local,
                local_proxy_exe=local_exe,
                direct_apps=self._routing.direct_apps(),
                direct_domains=self._routing.direct_domains(),
                direct_cidrs=self._routing.direct_cidrs(),
                block_lists=lists,
                block_exceptions=list(self._settings.values.adblock_exceptions),
                sink_port=self._blocker.start() if lists else 0,
                core_exes=(str(SINGBOX_EXE), str(XRAY_EXE)),
                live=self._live,
            ),
        )
        return config, self._carrier.config() if self._carrier else None

    def _verify(self, ticket: int) -> None:
        """First the server itself, then the way Windows programs use the tunnel."""
        for attempt in (1, 2):
            if not self._engine.running:
                raise ConnectError(f"The VPN core stopped: {self._engine.last_messages() or 'no message'}", "core_exited")
            self._ping = self._interruptible(ticket, self._engine.delay, 6.0) or self._wait_for_login(ticket)
            if self._ping:
                self.progress.note(f"{self._ping} ms")
                break
            log.info("No answer through the server yet (attempt %s of 2)", attempt)
        for _ in range(2):
            if self._interruptible(ticket, probes.tunnel_alive, 5.0):
                return
        if self._ping:
            raise ConnectError("The server works, but Windows does not use the tunnel. Another network program may interfere.", "not_routed")
        hint = self._engine.last_messages()
        message = f"The server accepts no traffic. Try another server. Core: {hint}" if hint else "The server accepts no traffic. Try another server."
        raise ConnectError(message, "no_traffic")

    def _wait_for_login(self, ticket: int) -> int:
        """Some servers refuse every connection until the login is complete, which takes some seconds."""
        deadline = time.monotonic() + probes.LOGIN_PATIENCE
        ping = 0
        while self._logs_in_first and not ping and self._engine.running and time.monotonic() < deadline:
            self._interruptible(ticket, time.sleep, 0.3)
            ping = self._interruptible(ticket, self._engine.delay, 4.0)
        self._logs_in_first = False
        return ping

    def _stop_core(self) -> None:
        self._engine.stop()
        if self._ikev2:
            ikev2.hang_up()
            self._ikev2 = False

    def _teardown(self) -> None:
        self.capture.stop()
        self._stop_core()
        self._wait_for_adapter_removal()

    @staticmethod
    def _wait_for_adapter_removal() -> None:
        deadline = time.monotonic() + 4
        while TUN_NAME in psutil.net_if_stats() and time.monotonic() < deadline:
            time.sleep(0.15)

    def _after_failure(self, message: str, code: str = "", entry: Entry | None = None, *, retry: bool = True) -> None:
        self.progress.fail(message)
        if entry is not None:  # automatic attempts are recorded one by one where they fail
            self._history.failed(entry["id"], str(entry.get("name")), message)
        self._teardown()
        # When a new lock is refused, the one from before is still complete: Windows replaces it as a whole or not at all.
        still_locked = code != "firewall_failed" or (self._locked_before and wfp.is_locked())
        if self._journal.firewall_locked and still_locked:
            firewall.revoke_tunnel()
            self._retry_at = 0.0
            if retry and code not in _HOPELESS and self._settings.values.auto_reconnect:
                self._plan_retry()
            self._set(Phase.LOCKED, message)
        else:
            self._close_session()
            self._set(Phase.DISCONNECTED, message)
        self._servers.publish()
        self.on_change()

    # ------------------------------------------------------------------ again and again behind the lock

    def _plan_retry(self) -> None:
        pause = RETRY_PAUSES[min(self._failures, len(RETRY_PAUSES) - 1)]
        self._failures += 1
        self._retry_at, self._no_network = time.monotonic() + pause, False
        self._spawn("retry", self._retry_job, self._ticket)

    def _retry_job(self, ticket: int) -> None:
        """Wait, then try to come back. Every command of the user ends this."""
        while (left := self._retry_at - time.monotonic()) > 0 or uplink.find() is None:
            self._check(ticket)
            if not self._settings.values.auto_reconnect:
                self._retry_at = 0.0
                self._publish()
                return
            if left <= 0 and not self._no_network:
                self._no_network = True
                self._publish()
            time.sleep(0.2 if left > 0 else 1.0)
        with self._operation:
            self._check(ticket)
            ticket = self._new_ticket()
            self._locked_before = self._from_lock = True
            self._set(Phase.CONNECTING, _STAYS_BLOCKED)
            self.progress.begin("connect")
            wanted = self._servers.find(self._wanted)
            wanted = wanted or self._servers.selected
            try:
                conflicts.ensure_no_conflict()
                self._take_over_lock()
                if wanted is None or self._settings.values.auto_failover:
                    self._fail_over(wanted, ticket)
                else:
                    self._establish(wanted, ticket)
            except Cancelled:
                self._teardown()
                raise
            except (UserError, OSError, ValueError) as exc:
                log.warning("Still no connection: %s", exc)
                self._after_failure(str(exc), getattr(exc, "code", ""))

    def _close_session(self) -> None:
        """Undo the changes of a failed connection; skipped when nothing was changed yet."""
        if self._journal.active:
            if self._journal.has_changes:
                self.restore_now("session")
            else:
                self._journal.end()

    # ------------------------------------------------------------------ monitoring

    def _is_current(self, ticket: int) -> bool:
        return ticket == self._ticket and self.connected

    def _watchdog_loop(self, ticket: int) -> None:
        """Detect a dead core or server. The regular probe also keeps idle tunnels open."""
        interval = 10.0 if self._settings.values.keepalive_mtu else 25.0
        failures, next_probe = 0, time.monotonic() + interval
        while self._is_current(ticket):
            time.sleep(1.0)
            if self._carrier:
                self._follow_adapter(self._carrier, ticket)
            if not self._engine.running:
                self._handle_drop(f"The VPN core stopped. {self._engine.last_messages()}".strip(), ticket)
                return
            if time.monotonic() < next_probe:
                continue
            ping = self._engine.delay(5.0)
            if not self._is_current(ticket):
                return
            self._ping = ping
            self._history.sample(self._active["id"] if self._active else "", ping, *self._speed)
            if ping:
                failures = 0
            else:
                failures += 1
                log.warning("Tunnel check failed (%s in a row)", failures)
                if failures >= 3 or (failures == 2 and not probes.tunnel_alive(4.0)):
                    self._handle_drop("The server stopped answering.", ticket)
                    return
            next_probe = time.monotonic() + (interval if not failures else 1.0)

    def _follow_adapter(self, carrier: _Carrier, ticket: int) -> None:
        """Xray is tied to one network adapter. Start it again when Windows changes to another, e.g. cable instead of Wi-Fi."""
        adapter = uplink.find()
        if adapter is None or adapter.name == carrier.adapter or not self._operation.acquire(blocking=False):
            return
        try:
            if self._is_current(ticket):
                log.info("The internet now comes through '%s' instead of '%s'", adapter.name, carrier.adapter)
                carrier.adapter = adapter.name
                self._engine.start_xray(carrier.config())
        except (UserError, OSError, ValueError) as exc:
            log.warning("The connection to the server could not move to the new adapter: %s", exc)
        finally:
            self._operation.release()

    def _handle_drop(self, reason: str, ticket: int, *, allow_failover: bool = True, avoid_server: bool = False) -> None:
        with self._operation:
            if not self._is_current(ticket):
                return
            log.error("Connection lost: %s", reason)
            self._history.end("drop", reason)
            ticket = self._new_ticket()
            failed = self._active
            self._locked_before = self._from_lock = self._journal.firewall_locked
            self._set(Phase.CONNECTING, "Connection lost. Looking for a way back.")
            self.progress.begin("connect")
            self._teardown()
            if self._journal.firewall_locked:
                firewall.revoke_tunnel()
            if allow_failover and self._settings.values.auto_failover and failed is not None:
                try:
                    self._fail_over(failed, ticket, avoid=avoid_server)
                    return
                except (UserError, OSError, ValueError) as exc:
                    log.error("No other server works: %s", exc)
            self._check(ticket)
            self._after_failure(reason, retry=allow_failover)
        self._events.toast(reason, "error")

    def guard_cut(self, reason: str, ticket: int) -> None:
        """Guardian saw something it cannot repair: block everything, then use another server."""
        self._spawn("guardian-cut", lambda: self._handle_drop(reason, ticket, avoid_server=True))

    def guard_repair(self, kind: str, ticket: int) -> bool:
        """Repair one part of the protection. Returns False when another job is running or it failed."""
        if not self._operation.acquire(timeout=0.2):
            return False
        try:
            if not self._is_current(ticket):
                return False
            if kind == "firewall" and self._lock_plan:
                self._journal.mark(filters=True, firewall_locked=True)
                firewall.lock(replace(self._lock_plan, server_ips=tuple(sorted(self._testable))), tunnel_is_up=True)
            elif kind == "dns":
                self._journal.mark(dns_pinned=True)
                firewall.attach_tunnel(self._engine.pid, filtered=False, pin_dns=True, on_step=lambda _: None)
            elif kind == "identity" and self._place:
                place, self._place = self._place, None
                self._apply_identity(place)
                self._place = place  # still the goal, even if Windows refused it this time
            elif kind == "browsers":
                self.protect_browsers()
            else:
                return False
            return True
        except UserError as exc:
            log.error("Guardian could not repair '%s': %s", kind, exc)
            return False
        finally:
            self._operation.release()

    def _fail_over(self, failed: Entry | None, ticket: int, *, avoid: bool = False) -> None:
        """Retry the same server when it answers again, then the best other ones."""
        resolver.offline = self._journal.firewall_locked
        self._enter(ticket, "choose", "Looking for a working server")
        reachable = self._reachable_candidates(ticket)
        failed_id = failed["id"] if failed else ""
        if avoid:
            reachable = [item for item in reachable if item[0]["id"] != failed_id]
        else:
            reachable.sort(key=lambda item: item[0]["id"] != failed_id)
        self._try_in_order(reachable, ticket)
        self._events.toast(f"Reconnected through {self._active_label}", "success")

    def _telemetry_loop(self, ticket: int) -> None:
        last_down = last_up = 0
        last_time = time.perf_counter()
        warned, last_counter_save = False, 0.0
        while self._is_current(ticket):
            time.sleep(1.0)
            try:
                data = self._engine.connections()
            except (OSError, ValueError) as exc:
                log.debug("Traffic data is not available: %s", exc)
                continue
            if not self._is_current(ticket):
                return
            now = time.perf_counter()
            down, up = int(data.get("downloadTotal") or 0), int(data.get("uploadTotal") or 0)
            seconds = max(0.2, now - last_time)
            delta_down, delta_up = max(0, down - last_down), max(0, up - last_up)
            last_down, last_up, last_time = down, up, now
            if delta_down + delta_up:
                self._usage.add(delta_down + delta_up, self._active_label)

            self._speed = (delta_down / seconds, delta_up / seconds)
            self._connections = data.get("connections") or []
            self._remember_hosts()
            if self._routing.count_connections(self._connections) and now - last_counter_save > 4:
                last_counter_save = now
                self._settings.save()
                self._events.publish("route_counts", self._settings.values.custom_bypass_counts)

            self._events.publish(
                "telemetry",
                {
                    "down": delta_down / seconds,
                    "up": delta_up / seconds,
                    "session": down + up,
                    "ping": self._ping,
                    "seconds": int(time.time() - self._since),
                    "usage_used": self._usage.used,
                    "usage_percent": round(self._usage.percent, 1),
                    "usage_today": self._usage.today,
                    "connections": self.connection_rows(),
                },
            )

            percent = self._usage.percent
            if percent >= self._usage.alert_percent and not warned:
                warned = True
                used = format_bytes(self._usage.used)
                log.warning("Quota warning: %.1f%% (%s) used", percent, used)
                self._events.toast(f"You have used {used} of your {self._usage.limit_gb:g} GB limit", "warning")
            if percent >= 100 and self._usage.auto_disconnect:
                self._handle_drop("Your data limit is reached. The VPN was stopped.", ticket, allow_failover=False)
                return

    # ------------------------------------------------------------------ connections

    def connection_rows(self) -> list[dict[str, Any]]:
        rows = []
        for conn in self._connections[:MAX_CONNECTION_ROWS]:
            meta = conn.get("metadata") or {}
            process = meta.get("processPath") or meta.get("process") or ""
            rows.append(
                {
                    "id": conn.get("id"),
                    "app": Path(process).name if process else "System",
                    "host": meta.get("host") or meta.get("destinationIP") or "?",
                    "port": str(meta.get("destinationPort") or ""),
                    "network": str(meta.get("network") or "tcp").upper(),
                    "direct": "direct" in (conn.get("chains") or []),
                    "down": int(conn.get("download") or 0),
                    "up": int(conn.get("upload") or 0),
                }
            )
        return rows

    def _remember_hosts(self) -> None:
        if len(self._hosts) > 5000:
            self._hosts.clear()
        for conn in self._connections:
            meta = conn.get("metadata") or {}
            if meta.get("destinationIP") and meta.get("host"):
                self._hosts[meta["destinationIP"]] = meta["host"]

    def _host_of(self, address: str) -> str:
        return self._hosts.get(address, "")

    def close_connections(self) -> None:
        if not self.connected:
            raise UserError("There is no active connection.", "not_connected")
        self._engine.close_connections()
        log.info("All open connections were reset")

    def start_capture(self) -> None:
        self.capture.start(through_tunnel=self.connected)

    # ------------------------------------------------------------------ exit address and identity

    def refresh_exit(self) -> None:
        self._spawn("exit-lookup", self._exit_job, self._ticket)

    def _exit_job(self, ticket: int) -> None:
        if not self._exit_lookup.acquire(timeout=20):  # a lookup of the previous connection may still run
            if self._is_current(ticket):
                self.progress.finish()
            return
        try:
            self._events.publish("exit_checking")
            info = probes.exit_details()
            if ticket != self._ticket:
                return
            self._exit = info
            self._publish()
            if not info["ok"]:
                log.warning("The exit address could not be found: %s", info["error"])
            else:
                log.info("Exit address: %s (%s, %s, %s)", info["ip"], info["city"], info["country"], info["isp"])
                if self.connected and self._active:
                    self._servers.set_location(self._active["id"], info)
            if self._settings.values.full_os_spoof and self.connected and info.get("timezone"):
                with self._operation:
                    if self._is_current(ticket):
                        self._apply_identity(identity.place_of(info))
        finally:
            self._exit_lookup.release()
            if self._is_current(ticket):
                self.progress.finish()
        self.on_change()

    def _apply_identity(self, place: Place) -> list[str]:
        if place == self._place:
            return []
        self._journal.mark(identity_changed=True)
        applied, _ = identity.apply(place)
        if applied:
            self._place = place
        log.info("Identity protection: %s", ", ".join(applied) or "nothing applied")
        self._publish()
        return applied

    def harden(self) -> list[str]:
        """Apply the identity protection now, connected or not."""
        if not self.connected:
            conflicts.ensure_no_conflict()
        with self._operation:
            self._recovery.open_session()
            self._place = None
            return self._apply_identity(identity.place_of(self._exit if self.connected else {}))

    # ------------------------------------------------------------------ disconnect and restore

    def default_restore_target(self) -> str:
        policy = self._settings.values.restore_policy
        if policy != "ask":
            return policy
        return "home" if self._settings.values.home.confirmed else "session"

    def disconnect(self, target: str = "") -> None:
        """Stop the VPN and bring Windows back to ``target``."""
        target = target or self.default_restore_target()
        self._spawn("disconnect", self._disconnect_job, target, False, self._begin_disconnect())

    def _begin_disconnect(self) -> int:
        ticket = self._new_ticket()
        self._requested = ""
        was_connecting = self._phase is Phase.CONNECTING
        self._set(Phase.DISCONNECTING)
        self.progress.begin("disconnect")
        self.progress.enter("stop")
        if was_connecting:
            self._engine.stop()  # the connecting job may be waiting for an answer of the core
        return ticket

    def restore(self, target: str) -> None:
        """Restore on request, also when no session is open."""
        if not self._journal.active:
            conflicts.ensure_no_conflict()
        if self._phase is not Phase.LOCKED:  # opening the lock must work without any backup
            self._recovery.resolve_target(target)  # report a missing backup before stopping anything
        self._spawn("restore", self._disconnect_job, target, True, self._begin_disconnect())

    def _disconnect_job(self, target: str, force: bool, ticket: int) -> None:
        """Stop the tunnel and restore Windows.

        Once it runs it always finishes. When the user connects again in the meantime, the
        window already shows the new connection, so this job stays silent from then on.
        """

        def show(step_id: str, detail: str = "") -> None:
            if ticket == self._ticket:
                self.progress.enter(step_id, detail)

        with self._operation:
            self._check(ticket)  # a newer command came first and has taken over
            report = None
            try:
                show("stop", self._active_label)
                self.capture.stop()
                self._stop_core()
                self._history.end("ok")
                show("adapter_off", TUN_NAME)
                self._wait_for_adapter_removal()
                if self._journal.active and not self._journal.has_changes and not force:
                    self._journal.end()
                elif self._journal.active or force:
                    report = self.restore_now(target, lambda name: show(_restore_step(name)))
            finally:
                resolver.offline = False
                self._active = None
                self._connections = []
                self._ping, self._speed = 0, (0.0, 0.0)
                if ticket == self._ticket:
                    self._show_disconnected(bool(report and report["still_blocked"]))
                self._servers.publish()
        if report is not None:
            self._events.publish("restored", report)
        self.on_change()

    def _show_disconnected(self, locked: bool) -> None:
        if locked:
            self.progress.fail("Windows still blocks outgoing traffic.")
            self._set(Phase.LOCKED, "Windows still blocks outgoing traffic. Open Repair to fix it.")
        else:
            self.progress.finish()
            self._set(Phase.DISCONNECTED)

    def restore_now(self, target: str, on_step: Callable[[str], None] | None = None) -> dict[str, Any]:
        """Restore ``target``; when it is not usable, fall back until something works."""
        self._place = None
        for candidate in dict.fromkeys((target, "session", "first_run")):
            try:
                return self._recovery.restore(candidate, on_step=on_step)
            except UserError as exc:
                log.warning("Cannot restore '%s': %s", candidate, exc)
        log.error("No backup is usable. Applying the Windows defaults for firewall and DNS")
        errors = self._recovery.unlock({}, registry.read_state())
        errors += system_state.restore_dns({}) + self._recovery.restore_browsers()
        if not errors:
            self._journal.end()
        return {
            "label": "the Windows defaults",
            "complete": not errors,
            "still_blocked": wfp.is_locked(),
            "differences": [],
            "errors": errors,
        }

    def mark_unlocked(self) -> None:
        """The repair page removed the kill switch."""
        self._place = None
        resolver.offline = False
        if self._phase is Phase.LOCKED:
            self._set(Phase.DISCONNECTED)
        else:
            self._publish()

    # ------------------------------------------------------------------ closing the app

    def _restore_behind_the_lock(self) -> None:
        """Everything but the Kill Switch goes back."""
        try:
            self._recovery.restore(self.default_restore_target(), unlock=False)
        except UserError as exc:
            log.warning("Settings were not restored behind the Kill Switch: %s", exc)

    def shutdown(self, *, keep_locked: bool) -> None:
        """Called once while the app closes. Runs in the caller's thread."""
        self._begin_disconnect()
        self._closed = True
        with self._operation:
            self._teardown()
            self._history.end("ok")
            if self._journal.active:
                self._journal.mark(closing=True)
                if keep_locked and self._journal.firewall_locked:
                    firewall.revoke_tunnel()
                    self._restore_behind_the_lock()
                else:
                    self.restore_now(self.default_restore_target(), lambda name: self.progress.enter(_restore_step(name)))
        self._usage.save()
        self._settings.save()

    def leave_for_shutdown(self, *, keep_locked: bool) -> None:
        """Windows ends now and gives the app a few seconds. Runs in the caller's thread."""
        self._begin_disconnect()
        self._closed = True
        free = self._operation.acquire(timeout=3)  # another job stops as soon as it notices the new ticket
        try:
            self._engine.stop()
            self._history.end("ok")
            if self._journal.active:
                self._journal.mark(closing=True)
                self._recovery.restore_at_shutdown(
                    self.default_restore_target(), unlock=not (keep_locked and self._journal.firewall_locked)
                )
        finally:
            if free:
                self._operation.release()
        self._usage.save()
        self._settings.save()

    def finish_closing(self) -> None:
        """At the next start: check what was restored while Windows shut down, and do the rest."""
        if not self._journal.firewall_locked:
            self.disconnect()
        elif not self._journal.only_locked:
            self._spawn("finish-closing", self._finish_behind_the_lock, self._ticket)

    def _finish_behind_the_lock(self, ticket: int) -> None:
        with self._operation:
            self._check(ticket)
            self._restore_behind_the_lock()
