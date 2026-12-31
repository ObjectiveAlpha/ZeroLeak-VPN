"""Commands that the web UI can call.

JavaScript sees a single method, ``call(name, payload)``. Only functions registered with
``@command`` are reachable, and every call and failure is logged.
"""

from __future__ import annotations

import logging
import threading
import time
import webbrowser
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING, Any

from ..constants import ALLOWED_EXTERNAL_URLS, APP_NAME, APP_VERSION, SINGBOX_RELEASES_PAGE, XRAY_RELEASES_PAGE
from ..core import binaries, config_files
from ..core.config import prepare_outbound
from ..core.links import classify_input
from ..errors import UserError
from ..network import leaks, probes, sites
from ..paths import CORE_DIR, CRONET_DLL, LOG_DIR, SINGBOX_EXE, XRAY_EXE
from ..services.connection import Phase
from ..services.jobs import Job
from ..services.modes import GUARDIAN
from ..system import autostart, clipboard, conflicts, regions
from ..system.elevation import open_folder
from ..utils import format_kbps

if TYPE_CHECKING:
    from ..app import Application

log = logging.getLogger(__name__)
ui_log = logging.getLogger("zeroleak.webui")

Payload = dict[str, Any]
_COMMANDS: dict[str, Callable[..., Any]] = {}

# Called many times per second; logging them would hide everything else.
_QUIET = {"poll", "app.conflict", "capture.rows", "clipboard.read", "servers.preview"}


def command(name: str) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    def register(function: Callable[..., Any]) -> Callable[..., Any]:
        _COMMANDS[name] = function
        return function

    return register


class Api:
    """The object handed to pywebview. Private attributes are not exposed to JavaScript."""

    def __init__(self, app: Application) -> None:
        self._app = app
        self._last_poll = time.monotonic()

    def _is_page_alive(self) -> bool:
        """Whether the page is still polling, i.e. able to show a dialog."""
        return time.monotonic() - self._last_poll < 6

    def call(self, name: str, payload: Payload | None = None) -> dict[str, Any]:
        function = _COMMANDS.get(name)
        if function is None:
            return {"ok": False, "error": f"Unknown command {name}", "code": "unknown"}
        started = time.perf_counter()
        try:
            result = function(self, payload or {})
        except UserError as exc:
            log.warning("UI %s refused: %s", name, exc)
            return {"ok": False, "error": str(exc), "code": exc.code}
        except Exception as exc:
            log.exception("UI %s failed", name)
            return {"ok": False, "error": f"Unexpected error: {exc}. Details are in the log.", "code": "internal"}
        if name not in _QUIET:
            log.debug("UI %s done in %.2fs", name, time.perf_counter() - started)
        return {"ok": True, "data": result}

    # ------------------------------------------------------------------ general

    @command("bootstrap")
    def _bootstrap(self, _: Payload) -> dict[str, Any]:
        app = self._app
        cursor, toasts = app.events.attach()
        return {
            "cursor": cursor,
            "toasts": toasts,
            "app": {"name": APP_NAME, "version": APP_VERSION, "data_folder": app.settings.data_folder},
            "status": app.connection.status(),
            "servers": app.servers.public(),
            "settings": self._settings_view(),
            "steps": app.connection.progress.view(),
            "modes": app.modes.view(),
            "guardian": app.guardian.view(),
            "update": app.updates.view(),
            "matrix": app.matrix.view(),
            "blocked": app.blocker.view(),
            "sites": sites.catalog(app.settings.values.custom_sites),
            "tray": app.tray.running,
            "dns": app.dns.view(),
            "usage": app.usage.public(),
            "backups": app.backups.summaries(),
            "privacy": app.privacy.last,
            "capture": app.connection.capture.status(),
            "logs": list(app.log_lines),
            "core": self._core_status({}),
            "conflict": conflicts.describe_conflict(),
            "ready": app.ready,
            "first_run": app.is_first_run,
        }

    @command("poll")
    def _poll(self, data: Payload) -> dict[str, Any]:
        self._last_poll = time.monotonic()
        self._app.page_works.set()
        return self._app.events.poll(int(data.get("cursor") or 0), timeout=1.0)

    @command("ui.log")
    def _ui_log(self, data: Payload) -> None:
        ui_log.error("%s", str(data.get("message"))[:4000])

    @command("ui.theme")
    def _ui_theme(self, data: Payload) -> None:
        self._app.window.set_theme(dark=bool(data.get("dark")))

    @command("ui.open_url")
    def _open_url(self, data: Payload) -> None:
        if data.get("url") not in ALLOWED_EXTERNAL_URLS:
            raise UserError("This address cannot be opened.", "blocked")
        webbrowser.open(data["url"])

    @command("clipboard.read")
    def _clipboard_read(self, _: Payload) -> str:
        return clipboard.read_text()

    @command("clipboard.write")
    def _clipboard_write(self, data: Payload) -> None:
        clipboard.write_text(str(data.get("text") or ""))

    @command("app.conflict")
    def _conflict(self, _: Payload) -> str:
        return conflicts.describe_conflict()

    @command("app.exit")
    def _exit(self, _: Payload) -> None:
        self._app.request_exit()

    @command("app.close")
    def _close(self, data: Payload) -> None:
        """``action`` is a value of the setting ``close_action``; with ``always`` it is not asked again."""
        action = str(data.get("action") or "close")
        if data.get("always"):
            self._app.settings.update({"close_action": action})
            self._publish_settings()
        self._app.close_by(action)

    # ------------------------------------------------------------------ connection

    def _require_ready(self) -> None:
        """Nothing may change Windows before the first-run backup exists."""
        if not self._app.ready:
            raise UserError("ZeroLeak is still saving your Windows settings. Try again in a few seconds.", "starting")

    @command("connection.connect")
    def _connect(self, data: Payload) -> None:
        self._require_ready()
        self._app.connection.connect(str(data.get("id") or ""))

    @command("connection.smart")
    def _connect_smart(self, _: Payload) -> None:
        self._require_ready()
        self._app.connection.connect(smart=True)

    @command("connection.reconnect")
    def _reconnect(self, _: Payload) -> None:
        self._require_ready()
        self._app.connection.reconnect()

    @command("connection.cancel")
    def _cancel(self, _: Payload) -> None:
        self._app.connection.cancel()

    @command("connection.disconnect")
    def _disconnect(self, data: Payload) -> None:
        target = str(data.get("target") or "")
        if data.get("remember") and target in ("home", "session", "first_run"):
            self._app.settings.update({"restore_policy": target})
            self._publish_settings()
        self._app.connection.disconnect(target)

    @command("connection.apply_routes")
    def _apply_routes(self, _: Payload) -> None:
        self._app.connection.apply_routes()

    @command("connection.refresh_exit")
    def _refresh_exit(self, _: Payload) -> None:
        self._app.connection.refresh_exit()

    @command("connection.reset_all")
    def _reset_connections(self, _: Payload) -> None:
        self._app.connection.close_connections()

    # ------------------------------------------------------------------ the DNS changer

    @command("dns.apply")
    def _dns_apply(self, data: Payload) -> dict[str, Any]:
        self._require_ready()
        return self._app.dns.apply(str(data.get("id") or ""))

    @command("dns.restore")
    def _dns_restore(self, _: Payload) -> dict[str, Any]:
        return self._app.dns.restore()

    @command("dns.check")
    def _dns_check(self, _: Payload) -> dict[str, Any]:
        return self._app.dns.check()

    @command("dns.test")
    def _dns_test(self, _: Payload) -> int:
        return self._app.dns.test()

    @command("dns.add")
    def _dns_add(self, data: Payload) -> str:
        return self._app.dns.add(str(data.get("name") or ""), str(data.get("servers") or ""))

    @command("dns.delete")
    def _dns_delete(self, data: Payload) -> None:
        self._app.dns.delete(str(data.get("id") or ""))

    @command("dns.bring_back")
    def _dns_bring_back(self, _: Payload) -> None:
        self._app.dns.bring_back()

    # ------------------------------------------------------------------ tests

    def _measure(self, kind: str, server_id: str) -> dict[str, Any]:
        """Measure through the tunnel when connected, else against the chosen server."""
        connection, servers = self._app.connection, self._app.servers
        if connection.connected and (not server_id or server_id == connection.active_id):
            result = probes.tunnel_ping() if kind == "ping" else probes.tunnel_speed()
            servers.record_tunnel_result(kind, connection.active_id, result)
        else:
            entry = servers.get(server_id) if server_id else servers.selected
            if entry is None:
                raise UserError("Choose or add a server first.", "no_server")
            result = servers.test(kind, entry["id"])
        log.info("%s test: %s", kind.capitalize(), result)
        if not result["ok"]:
            raise UserError(f"Test failed: {result['error']}", "test_failed")
        return result

    @command("test.ping")
    def _test_ping(self, data: Payload) -> dict[str, Any]:
        return self._measure("ping", str(data.get("id") or ""))

    @command("test.speed")
    def _test_speed(self, data: Payload) -> dict[str, Any]:
        return self._measure("speed", str(data.get("id") or ""))

    @command("test.ping_steps")
    def _test_ping_steps(self, _: Payload) -> dict[str, Any]:
        """Ping of the present connection, or of the chosen server, with visible steps."""
        connection = self._app.connection
        job = Job(self._app.events, "ping", ("target", "measure", "average"))
        job.enter("target")
        entry = self._app.servers.selected
        name = connection.status()["active_label"] if connection.connected else str(entry.get("name")) if entry else ""
        job.result("done", name)
        job.enter("measure")
        if connection.connected:
            result = probes.tunnel_ping(job.note)
            self._app.servers.record_tunnel_result("ping", connection.active_id, result)
            if not result["ok"]:
                raise UserError(f"Test failed: {result['error']}", "test_failed")
        else:
            result = self._measure("ping", "")
        job.enter("average")
        job.result("done", f"{result['avg_ms']} ms")
        return result

    @command("test.speed_steps")
    def _test_speed_steps(self, _: Payload) -> dict[str, Any]:
        connection = self._app.connection
        job = Job(self._app.events, "speed", ("target", "download", "result"))
        job.enter("target")
        entry = self._app.servers.selected
        job.result("done", connection.status()["active_label"] if connection.connected else str(entry.get("name")) if entry else "")
        job.enter("download")
        result = self._measure("speed", "")
        job.result("done", f"{result['elapsed_ms']} ms")
        job.enter("result")
        if result["kbps"] > 0:
            job.result("done", format_kbps(result["kbps"]))
        else:
            job.result("warn", "The server passes traffic, but no test file could be loaded")
        return result

    @command("test.dns_leak")
    def _test_dns(self, _: Payload) -> dict[str, Any]:
        connection, exit_info = self._app.connection, self._app.connection.exit_info
        job = Job(self._app.events, "dns", leaks.DNS_STEPS)
        result = leaks.dns_leak_test(exit_info.get("country_code") or "", job, connected=connection.connected)
        return {**result, "exit_ip": exit_info.get("ip") or ""}

    @command("test.deep_leak")
    def _test_deep(self, _: Payload) -> dict[str, Any]:
        connection, exit_info = self._app.connection, self._app.connection.exit_info
        job = Job(self._app.events, "deep", leaks.DEEP_STEPS)
        result = leaks.deep_leak_test(
            exit_info.get("ip") or "", exit_info.get("country_code") or "", job, connected=connection.connected
        )
        return {**result, "exit_ip": exit_info.get("ip") or ""}

    # ------------------------------------------------------------------ servers

    @command("servers.preview")
    def _preview(self, data: Payload) -> dict[str, Any]:
        pasted = classify_input(str(data.get("text") or ""))
        return {"kind": pasted.kind, "message": pasted.message, "count": len(pasted.links), "needs_login": pasted.needs_login}

    @command("servers.save_text")
    def _save_text(self, data: Payload) -> dict[str, Any]:
        return self._app.servers.save_text(
            str(data.get("text") or ""),
            str(data.get("name") or "").strip(),
            str(data.get("id") or ""),
            bool(data.get("allow_invalid_certificate")),
            (str(data.get("username") or ""), str(data.get("password") or "")),
        )

    def _choose(self, files: str) -> str:
        """The path of the file that the user picks, or an empty text."""
        return self._app.window.choose_file(self._app.native(files), self._app.native("All files (*.*)"))

    @command("servers.open_file")
    def _open_config(self, _: Payload) -> dict[str, str]:
        """The text of a WireGuard or OpenVPN file for the form, together with the certificates next to it."""
        path = self._choose("Server files (*.conf;*.ovpn;*.txt)")
        return config_files.read(Path(path)) if path else {}

    @command("servers.save_typed")
    def _save_typed(self, data: Payload) -> dict[str, Any]:
        return self._app.servers.save_typed(data, str(data.get("id") or ""))

    @command("servers.edit_form")
    def _edit_form(self, data: Payload) -> dict[str, Any]:
        return self._app.servers.edit_form(str(data.get("id") or ""))

    @command("servers.refresh_subscription")
    def _refresh_subscription(self, data: Payload) -> dict[str, Any]:
        return self._app.servers.refresh_subscription("", bool(data.get("allow_invalid_certificate")))

    @command("servers.copy_links")
    def _copy_links(self, data: Payload) -> int:
        """Put links on the clipboard, all of them when no id is given. The page itself never sees them."""
        text, count = self._app.servers.for_clipboard([str(i) for i in data.get("ids") or []])
        if not text:
            raise UserError("There is no link to copy.", "no_servers")
        clipboard.write_text(text, private=True)
        return count

    @command("servers.select")
    def _select(self, data: Payload) -> None:
        self._app.servers.select(str(data.get("id") or ""))

    @command("servers.delete")
    def _delete(self, data: Payload) -> None:
        self._app.servers.delete([str(i) for i in data.get("ids") or []])

    @command("servers.locate")
    def _locate_servers(self, _: Payload) -> int:
        return self._app.servers.locate()

    @command("servers.clear")
    def _clear_servers(self, _: Payload) -> None:
        self._app.servers.clear()

    @command("servers.toggle_batch")
    def _toggle_batch(self, data: Payload) -> bool:
        kind = data.get("kind")
        if kind not in ("ping", "speed"):
            raise UserError("Unknown test.", "bad_test")
        return self._app.servers.toggle_batch(kind)

    # ------------------------------------------------------------------ direct routes

    def _routes_changed(self, change: str) -> str:
        self._publish_settings()
        if change:
            self._app.connection.rules_changed()
        return change

    @command("routes.add_target")
    def _add_target(self, data: Payload) -> dict[str, Any]:
        """Save a direct website. While connected it is used and tested at once, without a reconnect."""
        app, raw = self._app, str(data.get("target") or "")
        target, is_address = app.routing.normalize(raw)
        job = Job(app.events, "route", ("rule_save", "rule_core", "rule_move", "rule_test", "rule_ip"))
        job.enter("rule_save")
        change = app.routing.add_target(raw)
        self._publish_settings()
        answer: dict[str, Any] = {"change": change, "target": target, "is_address": is_address, "live": False, "verified": False}
        job.result("done", target if is_address else f"{target} and everything below it")
        if app.routing.paused or not app.connection.connected:
            job.finish()
            return answer
        return {**answer, **app.connection.apply_direct_site(target, is_address, job)}

    @command("routes.remove_target")
    def _remove_target(self, data: Payload) -> str:
        return self._routes_changed(self._app.routing.remove_target(str(data.get("target") or "")))

    @command("routes.clear_targets")
    def _clear_targets(self, _: Payload) -> str:
        return self._routes_changed(self._app.routing.clear_targets())

    @command("routes.reset_counts")
    def _reset_counts(self, _: Payload) -> None:
        self._app.routing.reset_counts()
        self._publish_settings()

    @command("routes.add_app")
    def _add_app(self, data: Payload) -> str:
        return self._routes_changed(self._app.routing.add_app(str(data.get("path") or "")))

    @command("routes.browse_app")
    def _browse_app(self, _: Payload) -> str:
        path = self._choose("Programs (*.exe)")
        return self._routes_changed(self._app.routing.add_app(path)) if path else ""

    @command("routes.running_apps")
    def _running_apps(self, _: Payload) -> list[dict[str, str]]:
        return self._app.routing.running_apps()

    @command("routes.remove_app")
    def _remove_app(self, data: Payload) -> str:
        return self._routes_changed(self._app.routing.remove_app(str(data.get("path") or "")))

    @command("routes.clear_apps")
    def _clear_apps(self, _: Payload) -> str:
        return self._routes_changed(self._app.routing.clear_apps())

    # ------------------------------------------------------------------ privacy

    @command("privacy.scan")
    def _scan(self, _: Payload) -> None:
        self._app.privacy.scan_async()

    @command("privacy.harden")
    def _harden(self, _: Payload) -> list[str]:
        self._require_ready()
        applied = self._app.connection.harden()
        self._app.publish_backups()
        self._app.privacy.scan_async()
        return applied

    # ------------------------------------------------------------------ ad blocking

    @command("block.update")
    def _block_update(self, _: Payload) -> int:
        installed = self._app.blocker.update()
        if not installed:
            raise UserError("The block lists could not be downloaded. Connect the VPN and try again.", "download_failed")
        self._app.connection.routes_changed()
        return installed

    @command("block.add_exception")
    def _block_add(self, data: Payload) -> None:
        self._app.routing.add_block_exception(str(data.get("site") or ""))
        self._routes_changed("changed")

    @command("block.remove_exception")
    def _block_remove(self, data: Payload) -> None:
        self._app.routing.remove_block_exception(str(data.get("site") or ""))
        self._routes_changed("changed")

    # ------------------------------------------------------------------ what opens

    @command("sites.test")
    def _sites_test(self, data: Payload) -> None:
        """``target`` is 'current' for the present connection, or a server id."""
        target, servers = str(data.get("target") or "current"), self._app.servers
        if target != "current":
            servers.require_core(servers.get(target))
        if not self._app.site_job.acquire(blocking=False):
            raise UserError("A check is already running.", "busy")
        threading.Thread(target=self._run_site_test, args=(target,), name="site-check", daemon=True).start()

    def _run_site_test(self, target: str) -> None:
        app, error = self._app, ""

        def on_result(result: dict[str, Any]) -> None:
            app.events.publish("site_result", {**result, "target": target})

        try:
            targets = sites.all_sites(app.settings.values.custom_sites)
            if target == "current":
                sites.check_all(targets, on_result)
            else:
                entry = app.servers.get(target)
                link = app.servers.require_core(entry)
                version = binaries.core_version()
                outbound = prepare_outbound(
                    link.outbound,
                    version=version,
                    tactic=app.finder.preferred(entry, link, version),
                    server_ip=probes.resolver.resolve(link.server)[0],
                )
                with probes.temporary_core(outbound) as port:
                    sites.check_all(targets, on_result, port)
        except Exception as exc:
            log.exception("Site check failed")
            error = str(exc)
        finally:
            app.site_job.release()
            app.events.publish("sites_done", {"target": target, "error": error})

    @command("sites.matrix_start")
    def _matrix_start(self, _: Payload) -> None:
        self._app.matrix.start()

    @command("sites.matrix_stop")
    def _matrix_stop(self, _: Payload) -> None:
        self._app.matrix.stop()

    def _sites_changed(self) -> None:
        settings = self._app.settings
        settings.save()
        self._app.events.publish("sites", sites.catalog(settings.values.custom_sites))

    @command("sites.add")
    def _site_add(self, data: Payload) -> str:
        site = sites.parse_custom(str(data.get("address") or ""), str(data.get("name") or ""))
        custom = self._app.settings.values.custom_sites
        if any(item.get("id") == site["id"] for item in custom):
            raise UserError("This website is already in the list.", "duplicate")
        if len(custom) >= sites.MAX_CUSTOM:
            raise UserError(f"You can add up to {sites.MAX_CUSTOM} websites.", "too_many")
        custom.append(site)
        self._sites_changed()
        log.info("Website added to the check: %s", site["host"])
        return site["name"]

    @command("sites.remove")
    def _site_remove(self, data: Payload) -> None:
        values = self._app.settings.values
        values.custom_sites = [item for item in values.custom_sites if item.get("id") != data.get("id")]
        self._sites_changed()

    # ------------------------------------------------------------------ quality

    @command("quality.report")
    def _quality_report(self, data: Payload) -> dict[str, Any]:
        hours = int(data.get("hours") or 24)
        return self._app.history.report(max(1, min(hours, 24 * 90)))

    @command("quality.clear")
    def _quality_clear(self, _: Payload) -> None:
        self._app.history.clear()

    # ------------------------------------------------------------------ packet capture

    @command("capture.start")
    def _capture_start(self, _: Payload) -> dict[str, Any]:
        self._app.connection.start_capture()
        return self._app.connection.capture.status()

    @command("capture.stop")
    def _capture_stop(self, _: Payload) -> dict[str, Any]:
        self._app.connection.capture.stop()
        return self._app.connection.capture.status()

    @command("capture.clear")
    def _capture_clear(self, _: Payload) -> None:
        self._app.connection.capture.clear()

    @command("capture.rows")
    def _capture_rows(self, data: Payload) -> dict[str, Any]:
        capture = self._app.connection.capture
        rows = capture.rows(str(data.get("search") or ""), bool(data.get("show_control")))
        return {**capture.status(), "rows": rows}

    @command("capture.detail")
    def _capture_detail(self, data: Payload) -> dict[str, Any]:
        return self._app.connection.capture.detail(int(data.get("id") or 0))

    # ------------------------------------------------------------------ usage

    @command("usage.configure")
    def _usage_configure(self, data: Payload) -> dict[str, Any]:
        try:
            limit, alert = float(data.get("limit_gb")), int(data.get("alert_percent"))
        except (TypeError, ValueError):
            raise UserError("Enter numbers for the limit and the warning level.", "bad_quota") from None
        self._app.usage.configure(limit, alert, bool(data.get("auto_disconnect")))
        return self._app.usage.public()

    @command("usage.reset")
    def _usage_reset(self, _: Payload) -> dict[str, Any]:
        self._app.usage.reset()
        return self._app.usage.public()

    @command("usage.get")
    def _usage_get(self, _: Payload) -> dict[str, Any]:
        return self._app.usage.public()

    # ------------------------------------------------------------------ backups and repair

    @command("backups.create")
    def _backup_create(self, data: Payload) -> None:
        self._app.backups.create("manual", str(data.get("label") or "").strip() or "Manual backup")
        self._app.publish_backups()

    @command("backups.delete")
    def _backup_delete(self, data: Payload) -> None:
        self._app.backups.delete(str(data.get("id") or ""))
        self._app.publish_backups()

    @command("backups.preview")
    def _backup_preview(self, data: Payload) -> dict[str, Any]:
        return self._app.recovery.preview(str(data.get("target") or "first_run"))

    @command("backups.restore")
    def _backup_restore(self, data: Payload) -> None:
        self._require_ready()
        self._app.connection.restore(str(data.get("target") or "first_run"))

    @command("repair.diagnose")
    def _diagnose(self, data: Payload) -> dict[str, Any]:
        return self._app.maintenance.diagnose(str(data.get("reference") or "first_run"))

    @command("repair.run")
    def _repair(self, data: Payload) -> list[dict[str, Any]]:
        self._require_ready()
        fixes = [str(f) for f in data.get("fixes") or []]
        return self._app.maintenance.repair(fixes, str(data.get("reference") or "first_run"))

    @command("repair.tool")
    def _tool(self, data: Payload) -> str:
        return self._app.maintenance.tool(str(data.get("name") or ""))

    # ------------------------------------------------------------------ settings

    def _settings_view(self) -> dict[str, Any]:
        settings = self._app.settings
        return {**settings.public(), "mode": self._app.modes.current()}

    def _publish_settings(self) -> None:
        self._app.events.publish("settings", self._settings_view())

    @command("settings.update")
    def _settings_update(self, data: Payload) -> None:
        app = self._app
        app.modes.check_guardian(data)
        if "start_with_windows" in data:
            autostart.set_enabled(bool(data["start_with_windows"]))
        app.settings.update(data)
        self._after_settings(set(data))

    def _after_settings(self, changed: set[str]) -> None:
        app = self._app
        self._publish_settings()
        app.apply_background_settings()
        if app.settings.values.adblock and "adblock" in changed and not app.blocker.files():
            threading.Thread(target=app.blocker.update, name="block-lists", daemon=True).start()
        if app.settings.values.auto_update and "auto_update" in changed:
            app.updates.look_again()
        if "guardian" in changed:
            app.guardian.update()
            if app.settings.values.guardian and app.connection.connected:
                app.connection.apply_routes()  # the strictest protection must not wait for the user
                return
        if changed & {"adblock", "killswitch", "anti_geo", "webrtc_guard", "strict_killswitch", "auto_tune", "guardian"}:
            app.connection.routes_changed()
        elif "smart_iran_bypass" in changed:
            app.connection.rules_changed()

    # ------------------------------------------------------------------ modes

    def _publish_modes(self) -> None:
        self._app.events.publish("modes", self._app.modes.view())
        self._publish_settings()

    @command("modes.use")
    def _mode_use(self, data: Payload) -> None:
        app, mode_id = self._app, str(data.get("id") or "")
        if mode_id == GUARDIAN and app.connection.phase is Phase.CONNECTING:
            raise UserError("Wait until the connection is ready, then choose Guardian.", "busy")
        self._after_settings(app.modes.apply(mode_id))

    @command("modes.save")
    def _mode_save(self, data: Payload) -> str:
        app = self._app
        mode_id = str(data.get("id") or "")
        in_use = bool(mode_id) and app.modes.current() == mode_id
        mode_id = app.modes.save(mode_id, str(data.get("label") or ""), str(data.get("text") or ""), data.get("values"))
        if in_use:
            self._after_settings(app.modes.apply(mode_id))
        self._publish_modes()
        return mode_id

    @command("modes.reset")
    def _mode_reset(self, data: Payload) -> None:
        """Back to the original switches: one mode, or all when no id is given."""
        app = self._app
        before = app.modes.current()
        app.modes.reset(str(data.get("id") or ""))
        if before != "custom" and app.modes.current() != before:
            self._after_settings(app.modes.apply(before))
        self._publish_modes()

    @command("modes.delete")
    def _mode_delete(self, data: Payload) -> None:
        self._app.modes.delete(str(data.get("id") or ""))
        self._publish_modes()

    @command("tactics.forget")
    def _tactics_forget(self, _: Payload) -> None:
        self._app.finder.forget()

    @command("settings.home")
    def _settings_home(self, data: Payload) -> None:
        self._app.settings.update_home(data)
        self._publish_settings()

    @command("settings.catalog")
    def _settings_catalog(self, _: Payload) -> dict[str, Any]:
        return regions.catalog()

    # ------------------------------------------------------------------ versions

    @command("update.check")
    def _update_check(self, _: Payload) -> str:
        """The newest version, or an empty text when it is in use already."""
        self._app.updates.check()
        return self._app.updates.view()["newest"]

    @command("update.prepare")
    def _update_prepare(self, data: Payload) -> None:
        """Download a version and test it, without installing it."""
        self._app.updates.prepare(str(data.get("version") or ""))

    @command("update.install")
    def _update_install(self, data: Payload) -> None:
        self._require_ready()
        self._app.change_version(str(data.get("version") or ""))

    @command("update.seen")
    def _update_seen(self, _: Payload) -> None:
        self._app.updates.seen()

    # ------------------------------------------------------------------ core

    @command("core.status")
    def _core_status(self, _: Payload) -> dict[str, Any]:
        return {
            "ready": binaries.is_ready(),
            "xray_ready": binaries.has_xray(),
            "cronet_ready": binaries.has_cronet(),
            "folder": str(CORE_DIR),
            "releases_url": SINGBOX_RELEASES_PAGE,
            "xray_url": XRAY_RELEASES_PAGE,
        }

    def _cores_changed(self) -> None:
        self._app.connection.cores_changed()
        self._app.servers.publish()

    @command("core.download")
    def _core_download(self, data: Payload) -> None:
        """``name`` is 'xray' for the second core and 'cronet' for the library of NaiveProxy."""
        if not self._app.core_job.acquire(blocking=False):
            raise UserError("The core is already being downloaded.", "busy")
        extra = {"xray": binaries.download_xray, "cronet": binaries.download_cronet}
        install = extra.get(str(data.get("name")), binaries.download_core)
        threading.Thread(target=self._download_core, args=(install,), name="core-download", daemon=True).start()

    def _download_core(self, install: Callable[[binaries.Progress], None]) -> None:
        events = self._app.events
        try:
            install(lambda text, ratio: events.publish("core_progress", {"text": text, "ratio": ratio}))
            self._cores_changed()
            events.publish("core_done", {"ok": True})
        except Exception as exc:
            log.exception("Core download failed")
            events.publish("core_done", {"ok": False, "error": str(exc)})
        finally:
            self._app.core_job.release()

    @command("core.browse")
    def _core_browse(self, data: Payload) -> bool:
        extra = {"xray": (XRAY_EXE, binaries.has_xray), "cronet": (CRONET_DLL, binaries.has_cronet)}
        target, is_there = extra.get(str(data.get("name")), (SINGBOX_EXE, binaries.is_ready))
        path = self._choose("VPN core (*.dll)" if target == CRONET_DLL else "VPN core (*.exe)")
        if path:
            binaries.import_core(Path(path), target)
            self._cores_changed()
        return is_there()

    @command("core.open_folder")
    def _core_folder(self, _: Payload) -> None:
        open_folder(CORE_DIR)

    # ------------------------------------------------------------------ logs

    @command("logs.clear")
    def _logs_clear(self, _: Payload) -> None:
        self._app.log_lines.clear()

    @command("logs.open_folder")
    def _logs_folder(self, _: Payload) -> None:
        open_folder(LOG_DIR)

    @command("logs.export")
    def _logs_export(self, _: Payload) -> str:
        return str(self._app.export_logs())
