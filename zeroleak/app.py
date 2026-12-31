"""Application start-up, composition of all services, and shutdown."""

from __future__ import annotations

import argparse
import json
import importlib
import logging
import os
import sys
import threading
import time
from collections import deque
from pathlib import Path
from typing import Any

from . import logs, paths
from .constants import APP_NAME, APP_VERSION
from .core import binaries
from .core.engine import remove_old_configs
from .errors import UserError
from .events import EventHub
from .network.probes import resolver
from .services.blocker import Blocker
from .services.connection import ConnectionManager, Phase
from .services.dns_changer import DnsChanger
from .services.guardian import Guardian
from .services.history import History
from .services.maintenance import Maintenance
from .services.modes import ModeBook
from .services.privacy import PrivacyScore
from .services.recovery import Recovery
from .services.routing import RoutingRules
from .services.selection import TacticFinder
from .services.servers import ServerStore
from .services.settings import SettingsStore
from .services.site_matrix import SiteMatrix
from .services.updates import Updates, install_waiting
from .services.usage import UsageTracker
from .system import conflicts, elevation, ikev2, switch, uplink
from .system import state as system_state
from .system.backups import BackupStore, SessionJournal
from .system.hotkey import Hotkey
from .system.power import PowerGuard
from .system.switch import Switch
from .texts import native

log = logging.getLogger(__name__)

STILL_RUNNING = 2  # exit code of --restore that the uninstaller knows
NETWORK_WAIT = 30.0  # seconds; right after Windows starts, the Wi-Fi is often not connected yet


class Application:
    """Owns every service. The UI reaches them through :class:`zeroleak.ui.api.Api`."""

    def __init__(self) -> None:
        self.events = EventHub()
        self.log_lines: deque[dict[str, Any]] = deque(maxlen=1500)
        logging.getLogger("zeroleak").addHandler(logs.CallbackHandler(self._on_log_line))

        self.settings = SettingsStore()
        self.usage = UsageTracker()
        self.finder = TacticFinder(self.settings)
        self.servers = ServerStore(self.settings, self.finder, self.events)
        self.routing = RoutingRules(self.settings)
        self.backups = BackupStore()
        self.journal = SessionJournal()
        self.recovery = Recovery(self.backups, self.journal, self.settings)
        self.history = History()
        self.blocker = Blocker(self.settings, self.events)
        self.connection = ConnectionManager(
            self.settings,
            self.servers,
            self.usage,
            self.routing,
            self.recovery,
            self.journal,
            self.history,
            self.blocker,
            self.finder,
            self.events,
        )
        self.modes = ModeBook(self.settings)
        self.guardian = Guardian(self.connection, self.settings, self.events)
        self.matrix = SiteMatrix(self.settings, self.servers, self.finder, self.events)
        self.privacy = PrivacyScore(self.connection, self.settings, self.routing, self.journal, self.events)
        self.maintenance = Maintenance(self.connection, self.recovery, self.servers, self.journal, self.events)
        self.dns = DnsChanger(self.settings, self.events)
        self.dns.vpn_is_off = lambda: self.connection.phase is Phase.DISCONNECTED
        self.connection.before_connecting = self.dns.make_way
        self.maintenance.dns_is_chosen = lambda: self.dns.active
        self.updates = Updates(self.settings, self.events)
        self.core_job = threading.Lock()
        self.site_job = threading.Lock()

        self.ready = False
        self.page_works = threading.Event()  # the page has loaded and talks to the app
        self.is_first_run = self.backups.baseline() is None
        self.power: PowerGuard | None = None
        self.hotkey = Hotkey(self.toggle_connection)
        self.tray: Any = None
        self.window: Any = None
        self._told_about_tray = False
        self._api: Any = None
        self._may_close = False
        self._closing = threading.Lock()
        self._ending = threading.Lock()
        self._ended = False

    def _on_log_line(self, line: dict[str, Any]) -> None:
        self.log_lines.append(line)
        self.events.publish("log", line)

    def native(self, text: str, **values: object) -> str:
        """A text for a message box, a menu or a file window of Windows."""
        return native(self.settings.values.language, text, **values)

    def publish_backups(self) -> None:
        self.events.publish("backups", self.backups.summaries())

    # ------------------------------------------------------------------ start

    def run(self, *, minimized: bool = False) -> None:
        from .ui.api import Api
        from .ui.tray import Tray
        from .ui.window import MainWindow

        self._api = Api(self)
        self.tray = Tray(
            text=self.native,
            phase=lambda: self.connection.phase.value,
            dns=lambda: self.dns.active_name,
            dns_mode=lambda: self.settings.values.app_mode == "dns",
            on_dns=self.toggle_dns,
            previous=self.updates.previous,
            on_open=self.show_window,
            on_connect=self._connect_from_tray,
            on_disconnect=self._stop_connection,
            on_previous=self._offer_previous,
            on_exit=self.request_exit,
        )
        self.tray.start()
        self.power = PowerGuard(self._on_windows_end, self.native)
        self.apply_background_settings()
        # Without a tray icon a hidden window could never be opened again.
        self.window = MainWindow(
            self._api,
            self._on_window_closing,
            self.page_works,
            theme=self.settings.values.theme,
            hidden=minimized and self.tray.running,
        )
        self.connection.on_change = self._on_connection_change
        self.connection.on_phase = self._on_phase
        self.dns.on_change = self.tray.refresh
        elevation.on_show_request(self.show_window)
        threading.Thread(target=self._prepare, args=(minimized,), name="startup", daemon=True).start()
        self.window.run()
        if not self._may_close:  # Windows took the window away
            self._on_windows_end()
        self.matrix.stop()
        self.tray.stop()

    def show_window(self) -> None:
        if self.window is not None:
            self.window.show()

    def apply_background_settings(self) -> None:
        """Sleep and shutdown, shortcut and tray, after a change of settings or connection."""
        values = self.settings.values
        awake = values.keep_awake == "always" or (values.keep_awake == "connected" and self.connection.connected)
        if self.power is not None:
            self.power.update(awake=awake, display=values.keep_display_on, block_shutdown=awake and values.block_shutdown)
        self.hotkey.set_enabled(values.hotkey)
        if self.tray is not None:
            self.tray.refresh()

    def _on_phase(self, phase: Phase) -> None:
        self.apply_background_settings()
        self.guardian.update()
        if phase is Phase.LOCKED and not self.connection.tries_again:
            self.tray.notify(self.native("Internet blocked by the Kill Switch"))
        elif phase is Phase.CONNECTED:
            self.updates.on_connected()

    def _connect_from_tray(self, smart: bool) -> bool:
        """Returns False when there is nothing to connect to."""
        try:
            if not self.ready:
                return False
            if self.connection.phase is Phase.LOCKED and not smart:
                self.connection.reconnect()
            else:
                self.connection.connect(smart=smart or self.servers.selected is None)
            return True
        except UserError as exc:
            self.tray.notify(str(exc))
            self.show_window()
            return False

    def toggle_connection(self) -> None:
        """Keyboard shortcut."""
        if self.settings.values.app_mode == "dns" and self.connection.phase is Phase.DISCONNECTED:
            self.toggle_dns()
        elif self.connection.phase in (Phase.CONNECTED, Phase.CONNECTING):
            self._stop_connection()
        elif self.connection.phase in (Phase.DISCONNECTED, Phase.LOCKED):
            self._connect_from_tray(False)

    def toggle_dns(self) -> None:
        """Use the DNS of the last time, or bring the former one back."""

        def job() -> None:
            try:
                if self.dns.active:
                    self.dns.restore()
                    self.tray.notify(self.native("Your former DNS is back"))
                elif self.ready:
                    name = self.dns.apply(self.settings.values.dns_choice)["name"]
                    self.tray.notify(self.native("Windows now uses {name}", name=name))
            except UserError as exc:
                self.tray.notify(self.native(str(exc)))
                self.show_window()

        threading.Thread(target=job, name="toggle-dns", daemon=True).start()

    def _stop_connection(self) -> None:
        """An attempt behind the Kill Switch only stops. Opening the internet is a decision of its own."""
        if self.connection.phase is Phase.CONNECTING:
            self.connection.cancel()
        else:
            self.connection.disconnect()

    def _on_connection_change(self) -> None:
        self.publish_backups()
        self.privacy.scan_async()

    def _prepare(self, minimized: bool) -> None:
        """Slow start-up work, done while the window is already visible."""
        change = self.updates.arrival
        try:
            remove_old_configs()
            ikev2.clean_up()
            if self.journal.active:
                if not self.journal.closing:
                    log.warning("The last session was not closed properly; Windows may still have VPN settings")
                conflicts.stop_orphaned_core()
            if self.dns.finish_leftovers():
                self.events.toast("Your former DNS was restored. ZeroLeak could not do that when it was closed last time.", "info")
            self._ensure_baseline()
        except UserError as exc:
            log.error("Start-up: %s", exc)
            self.events.toast(str(exc), "error")
        except Exception:
            log.exception("Start-up failed")
            self.events.toast("Start-up did not finish. Please export the logs.", "error")
        finally:
            self.ready = True
            self.events.publish("ready", {"core_ready": binaries.is_ready(), "conflict": conflicts.describe_conflict()})
            self.privacy.scan_async()
        self._resume(change)
        if minimized or self.page_works.wait(switch.OPEN):
            switch.report_success()
        self.updates.start()  # also without a page: a newer version may have one

    def _resume(self, change: Switch | None) -> None:
        """Connect by itself when that is wanted, or finish what was left of the last session."""
        values = self.settings.values
        if change and change.reconnect:
            resolver.remember(change.addresses)
            wanted = True
        else:
            # After a crash the user decides, because connecting could be what caused it.
            wanted = values.connect_on_start and values.app_mode == "vpn" and (not self.journal.active or self.journal.closing)
            if wanted and not change:
                self._wait_for_network()
        if self.connection.phase not in (Phase.DISCONNECTED, Phase.LOCKED):
            return  # the user was faster
        if not (wanted and self._connect_from_tray(False)) and self.journal.closing:
            self.connection.finish_closing()

    def _wait_for_network(self) -> None:
        deadline = time.monotonic() + NETWORK_WAIT
        while uplink.find() is None and time.monotonic() < deadline and not self._may_close:
            time.sleep(0.5)

    def _ensure_baseline(self) -> None:
        """Take the first-run backup before the app changes anything."""
        if self.journal.active:
            return
        system_state.read_transition_tunnels()
        backup, created = self.backups.ensure_baseline()
        if created:
            self.settings.suggest_home(backup["state"])
            self._api._publish_settings()
        self.publish_backups()

    # ------------------------------------------------------------------ close

    def _on_window_closing(self) -> bool:
        """The X of the window. Returning False keeps the window alive."""
        if self._may_close:
            return True
        hides = self.settings.values.close_action == "tray" and self.tray.running
        # The window thread waits for this answer, so everything else has to happen elsewhere.
        threading.Thread(target=self._hide_window if hides else self.request_exit, name="window-closing", daemon=True).start()
        return False

    def _hide_window(self) -> None:
        self.window.hide()
        if not self._told_about_tray:
            self._told_about_tray = True
            self.tray.notify_hidden()

    def request_exit(self) -> None:
        """Really end the app. While the VPN is on it asks first, unless the user has already decided."""
        action = self.settings.values.close_action
        if self.connection.phase is Phase.DISCONNECTED and not self.journal.active and not self.dns.active:
            self._may_close = True
            self.window.destroy()
        elif action in ("close", "locked"):
            self.close_by(action)
        elif self.connection.phase is Phase.DISCONNECTED and not self.journal.active and not self._api._is_page_alive():
            self.request_close(keep_locked=False)  # only the DNS has to go back, which is no question
        elif self._api._is_page_alive():
            self.show_window()
            self.events.publish("close_requested", {**self.connection.status(), "dns": self.dns.active})
        else:
            self._ask_natively()

    def _ask_natively(self) -> None:
        """Fallback for the case that the page does not respond."""
        question = (
            "The VPN has changed Windows settings.\n\n"
            "Yes: disconnect, restore your settings and exit\n"
            "No: exit, but keep the internet blocked if the Kill Switch is on\n"
            "Cancel: stay in the app"
        )
        answer = elevation.ask_yes_no_cancel(self.native(question))
        if answer is not None:
            self.request_close(keep_locked=not answer)

    def close_by(self, action: str) -> None:
        """What the user has chosen: "close", "locked" (the internet stays blocked) or "tray" (only the window)."""
        if action == "tray" and self.tray.running:
            self._hide_window()
            return
        locked = action == "locked" and self.journal.firewall_locked
        text = "The internet stays blocked, ZeroLeak closes by itself" if locked else "Restoring Windows, ZeroLeak closes by itself"
        self.events.toast(text, "info")
        self.request_close(keep_locked=locked)

    def request_close(self, *, keep_locked: bool) -> None:
        if not self._closing.acquire(blocking=False):
            return

        def job() -> None:
            try:
                self.connection.shutdown(keep_locked=keep_locked)
            except Exception:
                log.exception("Shutdown failed")
            try:
                self.dns.close()
            except Exception:
                log.exception("The former DNS was not restored")
            self._may_close = True
            self.window.destroy()

        threading.Thread(target=job, name="shutdown", daemon=True).start()

    def _on_windows_end(self) -> None:
        """Windows shuts down, or the window is gone for another reason. Returns when Windows is restored.

        Two threads come here, and the app ends as soon as the first of them goes on. So the second one waits.
        """
        with self._ending:
            if self._ended:
                return
            self._ended = True
            connection = self.connection
            connection.on_phase = lambda _: None  # the menu next to the clock may not answer any more
            connection.on_change = lambda: None
            # Also when the app was closed that way before, and nobody has connected since.
            locked = self.settings.values.close_action == "locked" or (connection.phase is Phase.LOCKED and self.journal.closing)
            try:
                connection.leave_for_shutdown(keep_locked=locked)
            except Exception:
                log.exception("Windows was not restored before the shutdown")
            try:
                self.dns.leave_for_shutdown()
            except Exception:
                log.exception("The former DNS was not restored before the shutdown")

    # ------------------------------------------------------------------ another version

    def change_version(self, version: str) -> None:
        """Another version takes the place of this one. The app closes and the other one opens by itself."""
        self.updates.prepare(version)
        self.updates.hand_over(
            Switch(
                before=APP_VERSION,
                after=version,
                program=sys.executable,
                reconnect=self.connection.phase in (Phase.CONNECTED, Phase.CONNECTING),
                addresses=resolver.remembered(),
            )
        )
        # The next version takes over the Kill Switch, so nothing leaves in between.
        self.request_close(keep_locked=True)

    def _offer_previous(self) -> None:
        """From the menu next to the clock, for the case that the window itself does not work."""

        def job() -> None:
            question = "Go back to version {version}? ZeroLeak closes and opens again by itself. Your servers and settings stay."
            version = self.updates.previous()
            if version and elevation.ask_yes_no(self.native(question, version=version)):
                try:
                    self.change_version(version)
                except (UserError, OSError) as exc:
                    log.exception("Going back to version %s failed", version)
                    elevation.show_error(self.native(str(exc)))

        threading.Thread(target=job, name="previous-version", daemon=True).start()

    # ------------------------------------------------------------------ support

    def export_logs(self) -> Path:
        """One zip on the desktop that can be sent for analysis."""
        desktop = Path(os.environ.get("USERPROFILE", str(Path.home()))) / "Desktop"
        folder = desktop if desktop.is_dir() else paths.LOG_DIR
        target = folder / time.strftime("ZeroLeak_logs_%Y%m%d_%H%M%S.zip")
        summary = {
            "version": APP_VERSION,
            "status": self.connection.status(),
            "conflict": conflicts.describe_conflict(),
            "core_ready": binaries.is_ready(),
            "privacy": self.privacy.last,
            "guardian": self.guardian.view(),
            "servers": len(self.servers.all()),
            "backups": self.backups.summaries(),
        }
        files = {"summary.json": summary, **{f"{name}_config.json": data for name, data in self.connection.core_configs.items()}}
        logs.export_bundle(target, {name: json.dumps(data, indent=2, ensure_ascii=False) for name, data in files.items()})
        log.info("Logs exported to %s", target)
        return target


def _emergency_restore() -> int:
    """``--restore``: bring the internet back without opening the window."""
    app = Application()
    if not app.journal.active and (conflict := conflicts.describe_conflict()):
        elevation.show_error(app.native(conflict))
        return 1
    conflicts.stop_orphaned_core()
    target = app.connection.default_restore_target() if app.journal.active else "first_run"
    report = app.connection.restore_now(target)
    app.dns.close()
    message = app.native("Windows was restored to {state}.", state=report["label"])
    if report["errors"] or report["still_blocked"]:
        problem = app.native("Some settings could not be restored:\n{errors}", errors="\n".join(report["errors"][:8]))
        elevation.show_error(f"{message}\n\n{problem}")
        return 1
    elevation.show_info(message)
    return 0


def _self_check() -> int:
    """``--self-check``: load every part of the app and end. Another version asks this before it installs this one."""
    from .ui import api, tray, window  # noqa: F401

    for name in ("pystray", "webview.platforms.winforms"):
        importlib.import_module(name)
    return 0 if (paths.WEB_DIR / "index.html").is_file() and window.runtime_installed() else 3


def _change_version(language: str) -> int:
    """``--switch``: the second process, which exchanges the program while the app is closed."""
    from .ui.tray import announcement

    plan = switch.load()
    if plan is None:
        return 1
    text = native(language, "ZeroLeak changes to version {version} and opens by itself in a moment.", version=plan.after)
    try:
        with announcement(text) as finished:
            return switch.run(finished)
    except Exception as exc:
        log.exception("The version could not be changed")
        problem = "The version could not be changed:\n{reason}\n\nIf ZeroLeak does not start any more, run CHANGE_VERSION.bat in this folder:\n{folder}"
        elevation.show_error(native(language, problem, reason=exc, folder=Path(plan.program).parent))
        return 1


def main() -> int:
    parser = argparse.ArgumentParser(prog=APP_NAME, description="System-wide V2Ray and SOCKS5 VPN for Windows")
    parser.add_argument("--minimized", action="store_true", help="start next to the clock without a window")
    parser.add_argument("--restore", action="store_true", help="undo all VPN changes to Windows and exit")
    parser.add_argument("--self-check", action="store_true", help="for ZeroLeak itself: test whether this version runs here")
    parser.add_argument("--switch", action="store_true", help="for ZeroLeak itself: install another version")
    options, _ = parser.parse_known_args()

    if options.self_check:
        return _self_check()
    if not elevation.is_admin():
        if elevation.relaunch_as_admin():
            return 0
        elevation.show_error("ZeroLeak needs administrator rights to protect all your traffic.")  # the settings cannot be read yet
        return 1
    language = SettingsStore().values.language
    if options.switch:
        logs.setup()
        return _change_version(language)
    if version := switch.in_progress():
        text = "ZeroLeak changes to version {version} and opens by itself in a moment."
        elevation.show_info(native(language, text, version=version))
        return 0
    if not elevation.acquire_single_instance():
        if options.restore:  # two instances must not change Windows at the same time
            elevation.show_error(native(language, "ZeroLeak is still open. Close it completely, then try again."))
            return STILL_RUNNING
        elevation.ask_running_instance_to_show()
        return 0

    paths.ensure_directories()
    if paths.IS_FROZEN:
        elevation.restrict_to_admins(paths.DATA_DIR)
    log_file = logs.setup()
    try:
        if options.restore:
            return _emergency_restore()

        from .ui.window import MISSING_RUNTIME_MESSAGE, runtime_installed

        if not runtime_installed():
            log.error("WebView2 runtime is missing")
            elevation.show_error(native(language, MISSING_RUNTIME_MESSAGE))
            return 1
        if not install_waiting(minimized=options.minimized):
            Application().run(minimized=options.minimized)
        return 0
    except Exception as exc:
        log.exception("Fatal error")
        text = "ZeroLeak could not start:\n\n{reason}\n\nDetails are in this file:\n{file}"
        elevation.show_error(native(language, text, reason=exc, file=log_file))
        return 1
    finally:
        log.info("Application closed")
        logging.shutdown()
