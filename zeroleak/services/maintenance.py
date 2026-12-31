"""Find out why the internet or the VPN does not work, and repair it.

A diagnosis only reads. It compares Windows with a reference chosen by the user (first-run
backup, any other backup, or the default location) and names the most likely cause.
"""

from __future__ import annotations

import email.utils
import logging
import socket
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass
from typing import Any

from ..constants import OTHER_RULE_PREFIX, TUN_NAME
from ..core import binaries
from ..errors import UserError
from ..events import EventHub
from ..network import probes
from ..system import conflicts, firewall, registry
from ..system import state as system_state
from ..system.backups import SessionJournal
from ..system.shell import powershell_json, powershell_steps, quote_list, run, system32
from ..system.state import State
from .connection import ConnectionManager, Phase
from .recovery import Recovery
from .servers import ServerStore

log = logging.getLogger(__name__)

OK, WARN, FAIL, INFO = "ok", "warn", "fail", "info"

_NETWORK_SCRIPT = r"""
$ErrorActionPreference = 'SilentlyContinue'
$skip = @@SKIP@@
$items = @(Get-NetAdapter -Physical | Where-Object { $skip -notcontains $_.Name } | ForEach-Object {
    $ip = @(Get-NetIPAddress -InterfaceIndex $_.ifIndex -AddressFamily IPv4 | ForEach-Object { [string]$_.IPAddress })
    $gw = @(Get-NetRoute -InterfaceIndex $_.ifIndex -DestinationPrefix '0.0.0.0/0' | ForEach-Object { [string]$_.NextHop })
    [pscustomobject]@{ name = [string]$_.Name; status = [string]$_.Status; ip = $ip; gateway = $gw }
})
ConvertTo-Json -Depth 4 -Compress -InputObject ([pscustomobject]@{ adapters = $items })
"""


@dataclass
class Check:
    id: str
    group: str
    title: str
    status: str
    detail: str
    advice: str = ""
    fix: str = ""  # id of the repair action that solves it


def _as_list(value: Any) -> list[str]:
    return [str(v) for v in value] if isinstance(value, list) else [str(value)] if value else []


def _tcp_reachable(address: str, port: int, timeout: float = 3.5) -> bool:
    try:
        socket.create_connection((address, port), timeout=timeout).close()
        return True
    except OSError:
        return False


def _resolves(name: str) -> bool:
    try:
        return bool(socket.gethostbyname(name))
    except OSError:
        return False


def _clock_error_seconds() -> int | None:
    """Difference to internet time, read from an HTTP header."""
    try:
        header = probes.http_date("http://www.gstatic.com/generate_204", 5.0)
        return int(abs(time.time() - email.utils.parsedate_to_datetime(header).timestamp())) if header else None
    except (OSError, ValueError):
        return None


class Maintenance:
    def __init__(
        self,
        connection: ConnectionManager,
        recovery: Recovery,
        servers: ServerStore,
        journal: SessionJournal,
        events: EventHub,
    ) -> None:
        self._connection = connection
        self._recovery = recovery
        self._servers = servers
        self._journal = journal
        self._events = events
        self._busy = threading.Lock()
        self.dns_is_chosen: Callable[[], bool] = lambda: False  # by the DNS changer

    # ------------------------------------------------------------------ diagnosis

    def diagnose(self, reference: str) -> dict[str, Any]:
        if not self._busy.acquire(blocking=False):
            raise UserError("A check is already running.", "busy")
        try:
            return self._diagnose(reference)
        finally:
            self._busy.release()

    def _diagnose(self, reference: str) -> dict[str, Any]:
        target, label = self._recovery.resolve_target(reference)
        log.info("Diagnosis started, reference: %s", label)
        self._events.publish("diagnosis_progress", "Reading your Windows settings")
        with ThreadPoolExecutor(max_workers=2, thread_name_prefix="diagnosis") as pool:
            state_job = pool.submit(system_state.capture)
            network_job = pool.submit(
                powershell_json,
                _NETWORK_SCRIPT.replace("@@SKIP@@", quote_list([TUN_NAME])),
                label="read adapters",
                timeout=40,
            )
            current, network = state_job.result(), network_job.result()

        self._events.publish("diagnosis_progress", "Testing your internet connection")
        checks = self._check_vpn(target, current)
        checks += self._check_network(network or {}, current)
        checks += self._check_settings(target, current)
        problems = [c for c in checks if c.status in (FAIL, WARN)]
        cause = next((c for c in checks if c.status == FAIL), problems[0] if problems else None)
        for check in checks:
            log.info("Diagnosis [%s] %s: %s", check.status, check.title, check.detail)
        return {
            "reference": label,
            "checks": [asdict(c) for c in checks],
            "problems": len(problems),
            "cause": {"title": cause.title, "detail": cause.detail, "advice": cause.advice} if cause else None,
            "fixes": sorted({c.fix for c in problems if c.fix}),
        }

    def _check_vpn(self, target: State, current: State) -> list[Check]:
        checks = []
        connected = self._connection.connected
        group = "VPN"

        conflict = conflicts.describe_conflict()
        if conflict:
            checks.append(
                Check("conflict", group, "Another VPN is active", FAIL, conflict, "Close the other app, then check again.")
            )

        if not binaries.is_ready():
            checks.append(
                Check("core", group, "VPN core", FAIL, "sing-box.exe or wintun.dll is missing.", "Install the core.", "core")
            )
        else:
            checks.append(Check("core", group, "VPN core", OK, "Installed"))

        blocked = system_state.is_outbound_blocked(current)
        if blocked and not connected and not conflict:
            checks.append(
                Check(
                    "firewall", group, "Firewall blocks the internet", FAIL,
                    "The Kill Switch is on, but no VPN is connected.",
                    "Unlock the firewall or connect again.", "firewall",
                )
            )  # fmt: skip
        elif current.get("own_rules"):
            checks.append(
                Check("firewall", group, "Leftover firewall rules", WARN, f"{current['own_rules']} VPN rules are still present.", "", "firewall")
            )
        elif system_state.policy_blocks_outbound(current) and not system_state.policy_blocks_outbound(target):
            checks.append(
                Check(
                    "firewall", group, "Windows Firewall", WARN, "It refuses programs that have no permission of their own.",
                    "A VPN app can leave this behind.", "firewall",
                )
            )  # fmt: skip
        else:
            checks.append(Check("firewall", group, "Firewall", OK, "Kill Switch active" if connected and blocked else "Normal"))

        if current.get("other_rules") and not conflict:
            checks.append(
                Check(
                    "other", group, "Leftover VPN rules", WARN,
                    f"{current['other_rules']} rules of another copy of ZeroLeak are still present.", "", "other",
                )
            )  # fmt: skip
        if self._journal.disabled_rules and not connected:
            checks.append(
                Check(
                    "paused_rules", group, "Paused firewall rules", WARN,
                    f"{len(self._journal.disabled_rules)} rules of other programs are still switched off.", "", "firewall",
                )
            )  # fmt: skip
        if not connected and self._connection.phase is not Phase.CONNECTING and conflicts.core_processes()[0]:
            checks.append(Check("orphan", group, "Leftover VPN process", WARN, "The core is running without a connection.", "", "orphan"))

        server = self._servers.selected
        if server is None:
            checks.append(Check("server", group, "Server", INFO, "No server is selected."))
        elif connected:
            alive = probes.tunnel_alive()
            checks.append(
                Check("server", group, "Tunnel", OK, f"{server.get('name')} is passing traffic.")
                if alive
                else Check("server", group, "Tunnel", FAIL, f"{server.get('name')} passes no traffic.", "Switch to another server.")
            )
        elif blocked and not probes.resolver.known(str(server.get("server") or "")):
            checks.append(Check("server", group, "Server", INFO, "Not tested while the firewall is locked."))
        else:
            checks.append(self._check_server(server, group))
        return checks

    def _check_server(self, server: dict[str, Any], group: str) -> Check:
        name = server.get("name")
        try:
            result = self._servers.test("ping", server["id"])
        except UserError as exc:
            return Check("server", group, "Server", WARN, f"{name} cannot be tested. {exc}")
        if result["ok"]:
            return Check("server", group, "Server", OK, f"{name} answers in {result['avg_ms']} ms.")
        return Check("server", group, "Server", WARN, f"{name} does not answer.", "Choose another server or update your subscription.")

    def _check_network(self, network: dict[str, Any], current: State) -> list[Check]:
        group = "Internet"
        adapters = [a for a in network.get("adapters") or [] if a.get("status") == "Up"]
        if not adapters:
            return [
                Check("adapter", group, "Network adapter", FAIL, "No Wi-Fi or Ethernet connection is active.", "Connect to Wi-Fi or plug in the network cable.")
            ]
        checks = [Check("adapter", group, "Network adapter", OK, ", ".join(a["name"] for a in adapters) + " connected")]

        addresses = [ip for a in adapters for ip in _as_list(a.get("ip")) if not ip.startswith("169.254.")]
        gateways = [gw for a in adapters for gw in _as_list(a.get("gateway")) if gw != "0.0.0.0"]
        if not addresses or not gateways:
            checks.append(
                Check(
                    "address", group, "Address from the router", FAIL, "Your router has not given this computer an address.",
                    "Request a new address. If that does not help, restart the router.", "renew",
                )
            )  # fmt: skip
        else:
            checks.append(Check("address", group, "Address from the router", OK, f"{addresses[0]}, router {gateways[0]}"))

        connected = self._connection.connected
        if system_state.is_outbound_blocked(current) and not connected:
            checks.append(Check("internet", group, "Internet access", INFO, "Not tested while the firewall is locked."))
            return checks

        with ThreadPoolExecutor(max_workers=5, thread_name_prefix="diagnosis-net") as pool:
            direct = [pool.submit(_tcp_reachable, ip, 443) for ip in ("1.1.1.1", "8.8.8.8", "9.9.9.9")]
            names = pool.submit(lambda: _resolves("www.microsoft.com") or _resolves("www.google.com"))
            clock = pool.submit(_clock_error_seconds)
            has_internet, has_dns, clock_error = any(j.result() for j in direct), names.result(), clock.result()

        if has_internet:
            checks.append(Check("internet", group, "Internet access", OK, "Reachable"))
        else:
            checks.append(
                Check("internet", group, "Internet access", FAIL, "No server on the internet can be reached.", "Restart the router or contact your provider.")
            )
        if has_dns:
            checks.append(Check("dns_lookup", group, "Website names (DNS)", OK, "Names are found"))
        else:
            advice = "Your internet works, but the DNS settings do not. Repair DNS." if has_internet else ""
            checks.append(Check("dns_lookup", group, "Website names (DNS)", FAIL, "Website names cannot be found.", advice, "dns"))

        if clock_error is None:
            checks.append(Check("clock", group, "Clock", INFO, "Could not be compared with internet time."))
        elif clock_error > 90:
            checks.append(
                Check(
                    "clock", group, "Clock", WARN if clock_error < 600 else FAIL, f"Your clock is off by {clock_error // 60} min {clock_error % 60} s.",
                    "A wrong clock breaks secure connections, including VMess servers.", "clock",
                )
            )  # fmt: skip
        else:
            checks.append(Check("clock", group, "Clock", OK, "Correct"))

        proxy = current.get("proxy_script") or (current.get("proxy_server") if current.get("proxy_enabled") else "")
        if proxy:
            checks.append(
                Check(
                    "proxy", group, "Windows proxy", WARN, f"Browsers are sent through {proxy}.",
                    "If you did not set this yourself, another VPN app left it behind.", "proxy",
                )
            )  # fmt: skip
        else:
            checks.append(Check("proxy", group, "Windows proxy", OK, "Off"))
        return checks

    def _check_settings(self, target: State, current: State) -> list[Check]:
        group = "Windows settings"
        differences = system_state.compare(target, current)
        by_key: dict[str, list[dict[str, str]]] = {}
        for item in differences:
            by_key.setdefault(item["key"], []).append(item)

        expected_now = self._connection.connected or self._connection.phase is Phase.CONNECTING
        titles = {
            "timezone": "Time zone",
            "region": "Home region",
            "culture": "Regional format",
            "location": "Location service",
            "dns": "DNS settings",
        }
        checks = []
        for key, title in titles.items():
            items = by_key.get(key)
            if not items:
                checks.append(Check(key, group, title, OK, "Matches the reference"))
                continue
            detail = "; ".join(
                (f"{i['label']}: " if key == "dns" else "") + f"{i['actual']}, should be {i['expected']}" for i in items
            )
            if key == "dns" and self.dns_is_chosen():
                checks.append(Check(key, group, title, INFO, detail, "Changed on purpose with the DNS changer."))
            elif expected_now:
                checks.append(Check(key, group, title, INFO, detail, "Changed on purpose while the VPN is on."))
            else:
                dead_dns = key == "dns" and any(system_state.has_tunnel_dns(a) for a in current.get("adapters") or [])
                advice = "The adapter still uses the DNS of the VPN that is now off." if dead_dns else ""
                checks.append(Check(key, group, title, FAIL if dead_dns else WARN, detail, advice, "dns" if key == "dns" else key))

        if int(current.get("nrpt_leftovers") or 0) > 0 or int(current.get("smart_name_policy", -1)) == 1:
            checks.append(Check("dns_policy", group, "DNS policy", WARN, "A DNS policy of a VPN is still there.", "", "dns_policy"))
        return checks

    # ------------------------------------------------------------------ repair

    def repair(self, fixes: list[str], reference: str) -> list[dict[str, Any]]:
        """Run the chosen repairs and report each result."""
        if self._connection.phase in (Phase.CONNECTED, Phase.CONNECTING, Phase.DISCONNECTING):
            raise UserError("Disconnect the VPN before repairing Windows settings.", "connected")
        if "dns" in fixes and self.dns_is_chosen():
            raise UserError("The DNS changer is in use. Restore your former DNS there first.", "dns_chosen")
        conflicts.ensure_no_conflict()
        if not self._busy.acquire(blocking=False):
            raise UserError("Another check or repair is running.", "busy")
        try:
            target, label = self._recovery.resolve_target(reference)
            actions: dict[str, tuple[str, Callable[[], list[str]]]] = {
                "orphan": ("Stop the leftover VPN process", self._fix_orphan),
                "firewall": ("Open the way to the internet", lambda: self._fix_firewall(target)),
                "other": ("Remove leftover VPN rules", lambda: firewall.remove_other_rules(OTHER_RULE_PREFIX)),
                "renew": ("Request a new address", self._fix_address),
                "dns": ("Repair DNS", lambda: system_state.restore_dns(target)),
                "dns_policy": ("Remove the leftover DNS policy", lambda: self._fix_dns_policy(target)),
                "proxy": ("Turn off the Windows proxy", self._fix_proxy),
                "clock": ("Synchronize the clock", self._fix_clock),
                "timezone": ("Restore the time zone", lambda: system_state.restore_identity(target, {"timezone"})),
                "region": ("Restore the home region", lambda: system_state.restore_identity(target, {"region"})),
                "culture": ("Restore the regional format", lambda: system_state.restore_identity(target, {"culture"})),
                "location": ("Restore the location service", lambda: system_state.restore_identity(target, {"location"})),
            }
            results = []
            log.info("Repair started: %s, reference: %s", fixes, label)
            for fix, (title, action) in actions.items():
                if fix not in fixes:
                    continue
                self._events.publish("diagnosis_progress", title)
                errors = action()
                results.append({"id": fix, "title": title, "ok": not errors, "error": "; ".join(errors)})
                log.info("Repair '%s': %s", title, "; ".join(errors) or "done")
            self._close_repaired_session(target)
            return results
        finally:
            self._busy.release()

    def _close_repaired_session(self, target: State) -> None:
        """An interrupted session is finished once Windows matches the reference again."""
        if not self._journal.active or self._journal.firewall_locked or self._journal.disabled_rules:
            return
        current = system_state.capture()
        if system_state.compare(target, current) or system_state.is_outbound_blocked(current):
            return
        if not self._recovery.restore_browsers():
            self._journal.end()
            self._connection.mark_unlocked()

    @staticmethod
    def _fix_orphan() -> list[str]:
        return [] if conflicts.stop_orphaned_core() else ["The process could not be stopped"]

    def _fix_firewall(self, target: State) -> list[str]:
        current = registry.read_state()
        errors = self._recovery.unlock(target, current)
        if system_state.policy_blocks_outbound(current) and not system_state.has_old_lock(current):
            errors += self._recovery.remove_old_lock(target)
        if not system_state.is_outbound_blocked(registry.read_state()):
            self._journal.mark(firewall_locked=False, filters=False)
            self._connection.mark_unlocked()
        return errors

    @staticmethod
    def _fix_address() -> list[str]:
        run([system32("ipconfig.exe"), "/release"], label="release address", timeout=40)
        result = run([system32("ipconfig.exe"), "/renew"], label="renew address", timeout=60)
        return [] if result.ok else ["The router did not answer"]

    @staticmethod
    def _fix_dns_policy(target: State) -> list[str]:
        errors = system_state.restore_identity(target, {"nrpt"})
        return errors + powershell_steps(
            "Step 'DNS policy' { Remove-ItemProperty -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient' "
            "-Name 'DisableSmartNameResolution' -Force -ErrorAction SilentlyContinue }",
            label="remove DNS policy",
        )

    @staticmethod
    def _fix_proxy() -> list[str]:
        return powershell_steps(
            "$key = 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings'\n"
            "Step 'Proxy' { Set-ItemProperty $key -Name ProxyEnable -Value 0; "
            "Remove-ItemProperty $key -Name AutoConfigURL -ErrorAction SilentlyContinue }",
            label="turn off proxy",
        )

    @staticmethod
    def _fix_clock() -> list[str]:
        return powershell_steps(
            "Step 'Clock' { Start-Service w32time -ErrorAction SilentlyContinue; w32tm.exe /resync /force | Out-Null; "
            "if ($LASTEXITCODE -ne 0) { throw 'Windows could not reach a time server' } }",
            label="synchronize clock",
        )

    # ------------------------------------------------------------------ single tools

    def tool(self, name: str) -> str:
        """Manual network tools."""
        if name == "flush_dns":
            result = run([system32("ipconfig.exe"), "/flushdns"], label="flush DNS")
            message = "DNS cache cleared"
        elif name == "renew":
            self._require_idle()
            errors = self._fix_address()
            if errors:
                raise UserError(errors[0], "tool_failed")
            return "New address received"
        elif name == "reset_stack":
            self._require_idle()
            run([system32("netsh.exe"), "winsock", "reset"], label="winsock reset")
            # "netsh int ip reset" reports an error code on a harmless registry key.
            run([system32("netsh.exe"), "int", "ip", "reset"], label="ip reset")
            return "Network reset. Restart your computer to finish."
        else:
            raise UserError("This tool does not exist.", "bad_tool")
        if not result.ok:
            raise UserError(result.err or result.out or "Windows reported an error.", "tool_failed")
        return message

    def _require_idle(self) -> None:
        if self._connection.phase is not Phase.DISCONNECTED:
            raise UserError("Disconnect the VPN first.", "connected")
        conflicts.ensure_no_conflict()
