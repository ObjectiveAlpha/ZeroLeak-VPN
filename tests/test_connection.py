"""The whole way of a connection against a computer in memory (see fake_windows.py)."""

import copy
import json
import threading
import time
import unittest
from unittest import mock

from tests.fake_windows import HOME, WIFI, FakeWindows, link, wait_for
from tests.test_vpn_files import OVPN, WG
from zeroleak import paths
from zeroleak.app import Application
from zeroleak.constants import TUN_DNS
from zeroleak.errors import UserError
from zeroleak.network import probes
from zeroleak.services.connection import Phase
from zeroleak.system import firewall, wfp, ikev2
from zeroleak.system import state as system_state
from zeroleak.system.state import machine_id
from zeroleak.system.uplink import Uplink

# The address must be public for Python too. Nothing is contacted there.
XHTTP = "vless://11111111-1111-4111-8111-000000000009@8.8.4.4:443?type=xhttp&security=tls&sni=example.com&path=%2Fx#XHTTP"


def earlier_session(**marks):
    """Files of an earlier run of the app, which ended while something was still changed."""
    backup = {"id": "pre_connect_20260101_000000_abcd", "kind": "pre_connect", "created_at": "2026-01-01 00:00:00", "state": HOME}
    paths.BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    (paths.BACKUP_DIR / f"{backup['id']}.json").write_text(json.dumps({**backup, "machine": machine_id()}), encoding="utf-8")
    paths.SESSION_FILE.write_text(json.dumps({"active": True, "backup_id": backup["id"], **marks}), encoding="utf-8")


class ConnectionCase(unittest.TestCase):
    state = HOME

    def setUp(self):
        self.windows = FakeWindows(self.state)
        self.windows.__enter__()
        self.addCleanup(self.windows.__exit__, None, None, None)
        self.prepare()
        self.app = Application()
        self.vpn = self.app.connection
        self.addCleanup(self._stop)
        self.app.settings.update({"language": "en"})
        self.app.servers.save_text(link(1), "")
        self.first = self.app.servers.selected["id"]
        self.app.servers.save_text(link(2), "")
        self.second = self.app.servers.selected["id"]
        self.app.servers.select(self.first)

    def prepare(self):
        """What is on the computer before the app starts."""

    def _stop(self):
        self.vpn._begin_disconnect()  # ends the background loops, also those of Guardian
        with self.vpn._operation:
            self.vpn._closed = True
            self.vpn._engine.stop()
        if self.app.history._db is not None:
            self.app.history._db.close()  # Windows does not delete an open file

    def wait(self, phase, timeout=8.0):
        wait_for(lambda: self.vpn.phase is phase and not self.vpn._operation.locked(), f"{phase} instead of {self.vpn.phase}", timeout)

    def connect(self, server_id=""):
        self.vpn.connect(server_id or self.first)
        self.wait(Phase.CONNECTED)
        wait_for(lambda: not self.vpn.progress.running, "the last step")

    def disconnect(self, target="session"):
        self.vpn.disconnect(target)
        self.wait(Phase.DISCONNECTED)

    def add(self, uri):
        """Save a server without choosing it. Returns its id."""
        self.app.servers.save_text(uri, "")
        added = self.app.servers.selected["id"]
        self.app.servers.select(self.first)
        return added

    def allowed(self, kind):
        """Everything of this kind that a filter lets through: programs, addresses."""
        permits = [f for f in self.windows.filters.values() if f.permit]
        return {str(c.value) for f in permits for c in f.conditions if c.field == kind}

    def assert_untouched(self):
        """Windows is as it was before the app was used."""
        self.assertEqual(self.windows.read(), {**self.state, "kill_switch": False})
        self.assertEqual(self.windows.filters, {})
        self.assertFalse(self.app.journal.active)


class NormalUseTest(ConnectionCase):
    def test_connect_and_disconnect(self):
        self.connect()
        self.assertTrue(self.windows.locked)
        self.assertTrue(self.windows.tunnel_allowed)
        self.assertEqual(self.windows.state["adapters"][0]["static_v4"], TUN_DNS)
        self.assertEqual(self.windows.state["timezone"], "Eastern Standard Time")
        self.assertTrue(self.vpn.status()["firewall_locked"])
        self.disconnect()
        self.assert_untouched()
        self.assertEqual(self.windows.mistakes, [])

    def test_the_lock_comes_before_the_tunnel(self):
        self.connect()
        history = self.windows.history
        self.assertLess(history.index("locked"), history.index("core started"))
        self.assertLess(history.index("core started"), history.index("tunnel allowed"))
        self.assertLess(history.index("tunnel allowed"), history.index("Pin DNS of Wi-Fi"))

    def test_changing_the_server_keeps_the_lock_and_the_first_backup(self):
        self.connect()
        backup = self.app.journal.backup_id
        self.connect(self.second)
        self.assertEqual(self.vpn.active_id, self.second)
        self.assertEqual(self.app.journal.backup_id, backup)
        self.assertNotIn("unlocked", self.windows.history)
        self.disconnect()
        self.assert_untouched()
        sessions = self.app.history.report(1)["sessions"]
        self.assertEqual([s["result"] for s in sessions], ["ok", "ok"])

    def test_without_kill_switch_nothing_is_locked(self):
        self.app.settings.update({"killswitch": False})
        self.connect()
        self.assertFalse(self.windows.locked)
        self.assertTrue(self.windows.filters)  # the ports for DNS and WebRTC are closed
        self.assertFalse(self.vpn.status()["firewall_locked"])
        self.disconnect()
        self.assert_untouched()
        self.assertEqual(self.windows.mistakes, [])

    def test_everything_off_sets_no_filter(self):
        self.app.settings.update({"killswitch": False, "anti_geo": False, "webrtc_guard": False, "full_os_spoof": False})
        self.connect()
        self.assertEqual(self.windows.filters, {})
        self.assertEqual(self.windows.state["adapters"][0]["static_v4"], "")
        self.disconnect()
        self.assert_untouched()

    def test_restore_to_the_default_location(self):
        self.app.settings.update_home({"timezone": "Turkey Standard Time", "geo_id": 235, "geo_name": "Türkiye", "culture": "tr-TR"})
        self.connect()
        self.disconnect("home")
        self.assertEqual(self.windows.state["timezone"], "Turkey Standard Time")
        self.assertEqual(self.windows.state["geo_id"], 235)
        self.assertEqual(self.windows.state["adapters"][0]["static_v4"], "")
        self.assertFalse(self.app.journal.active)


class FailureTest(ConnectionCase):
    def test_a_dead_server_changes_nothing(self):
        self.windows.dead_servers = {"203.0.113.1"}
        self.vpn.connect(self.first)
        self.wait(Phase.DISCONNECTED)
        self.assertIn("does not answer", self.vpn.status()["detail"])
        self.assert_untouched()
        self.assertNotIn("locked", self.windows.history)

    def test_refused_lock_leaves_nothing_behind(self):
        self.windows.filter_error = wfp.WfpError(5, "Add a filter")
        self.vpn.connect(self.first)
        wait_for(lambda: self.vpn.status()["detail"] != "", "the message")
        self.windows.filter_error = None
        self.assertIn("The Kill Switch could not be enabled", self.vpn.status()["detail"])
        self.assertIsNot(self.vpn.phase, Phase.CONNECTED)
        self.assertNotIn("core started", self.windows.history)
        self.vpn.restore("session")
        self.wait(Phase.DISCONNECTED)
        self.assert_untouched()

    def test_failure_after_locking_stays_locked(self):
        self.windows.cores[0].delay = lambda timeout=0: 0  # the server passed the test and is gone a moment later
        self.vpn.connect(self.first)
        self.wait(Phase.LOCKED)
        self.assertTrue(self.windows.locked)
        self.assertFalse(self.windows.tunnel_allowed)
        self.vpn.restore("session")
        self.wait(Phase.DISCONNECTED)
        self.assert_untouched()

    def test_failover_never_opens_the_lock(self):
        self.connect()
        self.windows.history.clear()
        self.windows.dead_servers = {"203.0.113.1"}
        self.windows.cores[0].stop()  # the core ends unexpectedly
        wait_for(lambda: self.vpn.active_id == self.second and self.vpn.connected, "the other server")
        self.assertNotIn("unlocked", self.windows.history)
        self.assertIn("tunnel revoked", self.windows.history)
        self.assertTrue(self.windows.tunnel_allowed)
        self.disconnect()
        self.assert_untouched()

    def test_drop_without_another_server(self):
        self.connect()
        self.windows.dead_servers = {"203.0.113.1", "203.0.113.2"}
        self.windows.cores[0].stop()
        self.wait(Phase.LOCKED)
        self.assertTrue(self.windows.locked)
        self.assertFalse(self.windows.tunnel_allowed)

    def test_incomplete_restore_is_offered_again(self):
        self.connect()
        self.windows.failing_steps = {"DNS of Wi-Fi"}
        self.disconnect()
        self.assertTrue(self.app.journal.active)
        self.assertFalse(self.app.journal.firewall_locked)
        self.assertEqual(self.windows.filters, {})
        self.windows.failing_steps = set()
        self.vpn.restore("session")
        self.wait(Phase.DISCONNECTED)
        self.assert_untouched()


class RaceTest(ConnectionCase):
    def test_connecting_again_while_disconnecting(self):
        self.connect()
        reached, go_on = self.windows.hold("DNS of Wi-Fi")
        self.vpn.disconnect("session")
        self.assertTrue(reached.wait(5))
        self.vpn.connect(self.second)
        self.assertIs(self.vpn.phase, Phase.CONNECTING)
        phases = []
        self.vpn.on_phase = phases.append
        go_on.set()
        self.wait(Phase.CONNECTED)
        self.assertEqual(phases, [Phase.CONNECTED])  # the old job must not show "disconnected" in between
        self.assertEqual(self.vpn.progress.view()["kind"], "connect")
        self.assertEqual(self.vpn.active_id, self.second)
        self.assertTrue(self.windows.locked)
        self.disconnect()
        self.assert_untouched()

    def test_an_old_disconnect_does_not_stop_a_new_connection(self):
        """Disconnect is pressed while another job runs, and right after it connect."""
        self.connect()
        with self.vpn._operation:
            self.vpn.disconnect("session")
            self.vpn.connect(self.second)
        self.wait(Phase.CONNECTED)
        wait_for(lambda: self.vpn.active_id == self.second, "the second server")
        self.assertTrue(self.windows.tunnel_up)
        self.assertNotIn("unlocked", self.windows.history)

    def test_cancel_while_connecting(self):
        reached, go_on = self.windows.hold("Adapter options")
        self.vpn.connect(self.first)
        self.assertTrue(reached.wait(5))
        self.vpn.disconnect("session")
        go_on.set()
        self.wait(Phase.DISCONNECTED)
        self.assert_untouched()

    def test_nothing_starts_after_closing(self):
        self.connect()
        self.vpn.shutdown(keep_locked=False)
        self.assert_untouched()
        self.vpn.connect(self.first)
        with self.vpn._operation:
            pass
        self.assertFalse(self.windows.tunnel_up)
        self.assertEqual(self.windows.filters, {})

    def test_close_and_keep_the_internet_blocked(self):
        self.connect()
        self.vpn.shutdown(keep_locked=True)
        self.assertTrue(self.windows.locked)
        self.assertFalse(self.windows.tunnel_allowed)
        self.assertEqual(self.windows.state["timezone"], "Iran Standard Time")
        self.assertTrue(self.app.journal.firewall_locked)


class ShutdownTest(ConnectionCase):
    """The computer is shut down while the VPN is on, and started again."""

    def shut_down(self, *, keep_locked=False):
        self.windows.shuts_down = True
        self.windows.history.clear()
        self.vpn.leave_for_shutdown(keep_locked=keep_locked)

    def start_again(self):
        self._stop()
        self.windows.start_again()
        self.app = Application()
        self.vpn = self.app.connection
        self.app.ready = True

    def assert_settings_are_back(self):
        state = self.windows.read()
        for key in ("adapters", "timezone", "auto_timezone_start", "geo_id", "culture", "formats", "location_start"):
            self.assertEqual(state[key], HOME[key], key)

    def test_everything_goes_back_at_once(self):
        self.connect()
        self.shut_down()
        self.assert_settings_are_back()
        self.assertFalse(self.windows.tunnel_up)
        self.assertEqual(self.windows.filters, {}, "without ZeroLeak the internet must work the next day")
        self.start_again()
        self.assertIs(self.vpn.phase, Phase.DISCONNECTED)
        self.assertTrue(self.app.journal.closing)
        self.app._resume(None)
        wait_for(lambda: not self.app.journal.active, "the last checks")
        self.wait(Phase.DISCONNECTED)
        self.assert_untouched()

    def test_one_refused_setting_does_not_stop_the_others(self):
        self.connect()
        self.windows.failing_steps = {"Time zone"}
        self.shut_down()
        self.assertEqual(self.windows.state["timezone"], "Eastern Standard Time")
        self.assertEqual(self.windows.state["geo_id"], 116)
        self.windows.failing_steps = set()
        self.start_again()
        self.app._resume(None)
        wait_for(lambda: not self.app.journal.active, "the time zone")
        self.wait(Phase.DISCONNECTED)
        self.assert_untouched()

    def test_in_the_middle_of_connecting(self):
        reached, go_on = self.windows.hold("Adapter options")
        self.addCleanup(go_on.set)
        self.vpn.connect(self.first)
        self.assertTrue(reached.wait(5))
        self.shut_down()
        self.assert_settings_are_back()
        self.assertEqual(self.windows.filters, {})

    def test_locked_until_the_next_start(self):
        self.connect()
        self.shut_down(keep_locked=True)
        self.assert_settings_are_back()
        self.assertTrue(self.windows.locked)
        self.assertFalse(self.windows.tunnel_allowed)
        self.start_again()
        self.assertIs(self.vpn.phase, Phase.LOCKED)
        self.app._resume(None)
        wait_for(lambda: self.app.journal.only_locked, "the last checks")
        self.assertIs(self.vpn.phase, Phase.LOCKED)
        self.connect()
        self.assertNotIn("unlocked", self.windows.history)
        self.disconnect()
        self.assert_untouched()

    def test_always_on(self):
        """Closed with "keep the internet blocked", and ZeroLeak connects at its start."""
        self.app.settings.update({"connect_on_start": True, "close_action": "locked"})
        self.connect()
        self.windows.shuts_down = True
        self.windows.history.clear()
        self.app._on_windows_end()
        self.start_again()
        self.app._resume(None)
        self.wait(Phase.CONNECTED)
        self.assertNotIn("unlocked", self.windows.history)
        self.assertFalse(self.app.journal.closing)
        self.disconnect()
        self.assert_untouched()

    def test_after_a_crash_the_user_decides(self):
        self.app.settings.update({"connect_on_start": True})
        self.connect()
        self.start_again()  # nothing was closed: the power was gone
        self.assertFalse(self.app.journal.closing)
        self.app._resume(None)
        self.assertIs(self.vpn.phase, Phase.LOCKED)

    def test_nobody_leaves_before_the_work_is_done(self):
        """Windows tells the app through two windows, and ends it when both have answered."""
        self.connect()
        self.windows.shuts_down = True
        locked = []
        work = self.vpn.leave_for_shutdown

        def slowly(**options):
            time.sleep(0.3)
            work(**options)

        def leave():
            self.app._on_windows_end()
            locked.append(self.windows.locked)

        with mock.patch.object(self.vpn, "leave_for_shutdown", side_effect=slowly) as called:
            threads = [threading.Thread(target=leave) for _ in range(2)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(10)
        self.assertEqual(locked, [False, False])
        self.assertEqual(called.call_count, 1)


class OldLockTest(ConnectionCase):
    """The Windows Firewall itself is locked from an earlier session."""

    state = {**copy.deepcopy(HOME), "own_rules": 7}

    def prepare(self):
        for profile in self.windows.state["firewall_profiles"]:
            profile["outbound"] = "Block"
        self.windows.state["adapters"][0]["static_v4"] = TUN_DNS
        self.windows.paused_rules = {"Browser-Rule"}
        earlier_session(firewall_locked=True, dns_pinned=True, disabled_rules=["Browser-Rule"])

    def assert_old_lock_is_gone(self):
        self.assertEqual(self.windows.state["own_rules"], 0)
        self.assertEqual({p["outbound"] for p in self.windows.state["firewall_profiles"]}, {"Allow"})
        self.assertEqual(self.windows.paused_rules, set())

    def test_start_shows_the_lock(self):
        self.assertIs(self.vpn.phase, Phase.LOCKED)
        self.assertTrue(self.app.journal.old_lock)

    def test_restore_removes_the_old_lock(self):
        self.vpn.restore("session")
        self.wait(Phase.DISCONNECTED)
        self.assert_old_lock_is_gone()
        self.assertEqual(self.windows.state["adapters"][0]["static_v4"], "")
        self.assertFalse(self.app.journal.active)

    def test_connecting_replaces_the_old_lock_without_a_gap(self):
        self.connect()
        self.assert_old_lock_is_gone()
        history = self.windows.history
        self.assertLess(history.index("locked"), history.index("Remove VPN rules"))
        self.assertFalse(self.app.journal.old_lock)
        self.disconnect()
        self.assertEqual(self.windows.read(), {**HOME, "kill_switch": False})
        self.assertFalse(self.app.journal.active)


class ForgottenLockTest(ConnectionCase):
    """The filters are there, but the data folder with the journal was deleted."""

    def prepare(self):
        self.windows.filters = {slot: wfp.Filter("Everything else", wfp.CONNECT_V4, False, 0) for slot in wfp.BLOCK_SLOTS}

    def test_restore_opens_it_without_any_backup(self):
        self.assertIs(self.vpn.phase, Phase.LOCKED)
        self.vpn.restore("session")
        self.wait(Phase.DISCONNECTED)
        self.assert_untouched()

    def test_connecting_works(self):
        self.connect()
        self.disconnect()
        self.assert_untouched()


class PlaceTest(ConnectionCase):
    DENMARK = {"ip": "198.51.100.8", "country": "Denmark", "country_code": "DK", "timezone": "Europe/Copenhagen"}

    def shown(self):
        return self.windows.state["timezone"], self.windows.state["geo_id"], self.windows.state["culture"]

    def test_windows_shows_the_country_of_the_exit(self):
        self.windows.exit.update(self.DENMARK)
        self.connect()
        self.assertEqual(self.shown(), ("Romance Standard Time", 61, "en-US"))
        self.windows.exit.update(country="United States", country_code="US", timezone="America/New_York")
        self.connect(self.second)
        self.assertEqual(self.shown(), ("Eastern Standard Time", 244, "en-US"))
        self.disconnect()
        self.assert_untouched()

    def test_unknown_exit_changes_nothing(self):
        self.windows.exit.update(country="", country_code="", timezone="")
        self.connect()
        self.assertEqual(self.shown(), ("Iran Standard Time", 116, "fa-IR"))

    def test_hiding_the_place_without_a_vpn(self):
        self.assertEqual(self.vpn.harden()[0], "home region United States")
        self.assertEqual(self.shown(), ("UTC", 244, "en-US"))

    def test_a_backup_made_meanwhile_is_not_clean(self):
        self.windows.exit.update(self.DENMARK)
        self.connect()
        reasons = system_state.find_taint(self.windows.read())
        self.assertIn("Region and location service look as if a VPN had changed them", reasons)
        self.assertEqual(system_state.find_taint(HOME), [])


class RestartedAppTest(ConnectionCase):
    """The app was closed with "keep the internet blocked", and starts again from another folder."""

    def prepare(self):
        self.windows.filters = firewall.build_filters(firewall.LockPlan(cores=("C:\\Old\\sing-box.exe",)))
        earlier_session(firewall_locked=True, filters=True)

    def test_the_lock_lets_the_present_core_through(self):
        self.assertIs(self.vpn.phase, Phase.LOCKED)
        allowed, works = [], probes.outbound_works
        with mock.patch.object(probes, "outbound_works", lambda *args: allowed.append(self.allowed("program")) or works(*args)):
            self.connect()
        self.assertIn(str(paths.SINGBOX_EXE), allowed[0], "the test of the server already needs this")
        self.assertIn(str(paths.SINGBOX_EXE), self.allowed("program"))
        self.assertNotIn("C:\\Old\\sing-box.exe", self.allowed("program"))
        self.assertNotIn("unlocked", self.windows.history)
        self.disconnect()
        self.assert_untouched()


class ServerTest(ConnectionCase):
    def test_other_servers_can_be_tested_while_everything_is_locked(self):
        other = self.add("vless://11111111-1111-4111-8111-000000000008@8.8.8.8:443?security=tls&type=tcp#Other")
        self.app.servers.test("ping", other)
        self.assertEqual(self.windows.filters, {}, "without a lock nothing has to be opened")
        self.connect()
        self.assertNotIn("8.8.8.8/32", self.allowed("remote_address"))
        self.app.servers.test("ping", other)
        self.assertIn("8.8.8.8/32", self.allowed("remote_address"))
        self.assertIn("203.0.113.1/32", self.allowed("remote_address"), "the server in use must not lose its permission")
        self.disconnect()
        self.assert_untouched()

    def test_udp_server_without_an_answer(self):
        quic = self.add("hy2://secret@203.0.113.9:443?sni=example.com#QUIC")
        self.connect(quic)
        self.disconnect()
        self.windows.dead_servers = {"203.0.113.9"}
        self.vpn.connect(quic)
        self.wait(Phase.DISCONNECTED)
        self.assertIn("your provider blocks UDP", self.vpn.status()["detail"])
        self.assert_untouched()


class VpnFileTest(ConnectionCase):
    def test_wireguard_and_openvpn(self):
        ovpn = OVPN.replace("nl.example.com", "8.8.8.8")
        for text, address in ((WG.replace("nl.example.com", "8.8.4.4"), "8.8.4.4"), (ovpn, "8.8.8.8")):
            self.connect(self.add(text))
            self.assertIn(f"{address}/32", self.allowed("remote_address"))
            self.assertEqual(self.vpn._engine.config["endpoints"][0]["tag"], "proxy-out")
            self.disconnect()
            self.assert_untouched()

    def test_openvpn_server_that_refuses_the_login(self):
        server = self.add(OVPN.replace("nl.example.com", "8.8.8.8"))
        self.windows.dead_servers = {"8.8.8.8"}
        self.vpn.connect(server)
        self.wait(Phase.DISCONNECTED)
        self.assertIn("Check the user name and password", self.vpn.status()["detail"])
        self.assert_untouched()


class XhttpTest(ConnectionCase):
    """A server that sing-box can only reach through the second core."""

    def prepare(self):
        paths.XRAY_EXE.touch()

    @property
    def core(self):
        return self.windows.cores[0]

    def adapter(self):
        return self.core.xray_config["outbounds"][0]["streamSettings"]["sockopt"]["interface"]

    def test_sing_box_uses_xray_on_this_computer(self):
        self.connect(self.add(XHTTP))
        server, entrance = self.core.config["outbounds"][0], self.core.xray_config["inbounds"][0]
        self.assertEqual((server["type"], server["server"], server["server_port"]), ("socks", "127.0.0.1", entrance["port"]))
        self.assertEqual(entrance["listen"], "127.0.0.1")
        self.assertEqual(entrance["settings"]["accounts"][0]["pass"], server["password"])
        self.assertGreater(len(server["password"]), 20)
        self.assertEqual(self.adapter(), "Wi-Fi")
        self.assertLessEqual({str(paths.SINGBOX_EXE), str(paths.XRAY_EXE)}, self.allowed("program"))
        self.assertLess(self.windows.history.index("locked"), self.windows.history.index("xray started"))
        self.connect(self.second)
        self.assertIsNone(self.core.xray_config, "an ordinary server does not need it")
        self.disconnect()
        self.assert_untouched()

    def test_from_wifi_to_cable(self):
        self.connect(self.add(XHTTP))
        self.windows.uplink = Uplink("Ethernet", "192.168.2.5")
        wait_for(lambda: self.adapter() == "Ethernet", "the new adapter")
        self.assertIs(self.vpn.phase, Phase.CONNECTED)
        self.assertEqual(self.windows.history.count("core started"), 1, "the tunnel must not be interrupted")
        self.windows.uplink = None  # offline for a moment
        time.sleep(1.2)
        self.assertEqual(self.adapter(), "Ethernet")


class Ikev2Test(ConnectionCase):
    """Windows makes the connection, and the core uses its adapter."""

    def test_connecting(self):
        server = self.add("ikev2://ali:hunter2@8.8.8.8#Home")
        self.connect(server)
        self.assertEqual(self.windows.dialed, {ikev2.ENTRY: ("8.8.8.8", "8.8.8.8", "ali", "hunter2")})
        self.assertLess(self.windows.history.index("locked"), self.windows.history.index("ikev2"))
        config = self.vpn._engine.config
        self.assertEqual(config["outbounds"][0]["bind_interface"], ikev2.ENTRY)
        self.assertIn("8.8.8.8/32", config["inbounds"][0]["route_exclude_address"])
        self.assertNotIn("hunter2", str(config))
        self.disconnect()
        self.assertEqual(self.windows.dialed, {})
        self.assert_untouched()

    def test_wrong_password(self):
        self.vpn.connect(self.add("ikev2://ali:wrong@8.8.8.8#Home"))
        self.wait(Phase.LOCKED)
        self.assertIn("refused the user name or password", self.vpn.status()["detail"])
        self.disconnect()
        self.assert_untouched()

    def test_the_server_in_use_is_not_logged_in_twice(self):
        server = self.add("ikev2://ali:hunter2@8.8.8.8#Home")
        self.connect(server)
        self.assertEqual({entry["id"] for entry, _ in self.app.servers.testable()}, {self.first, self.second})
        self.disconnect()
        self.assertIn(server, {entry["id"] for entry, _ in self.app.servers.testable()})


class MissingXrayTest(ConnectionCase):
    def test_the_message_comes_before_anything_changes(self):
        server = self.add(XHTTP)
        for attempt in (lambda: self.vpn.connect(server), lambda: self.app.servers.test("ping", server)):
            with self.assertRaises(UserError) as caught:
                attempt()
            self.assertEqual(caught.exception.code, "xray_missing")
        self.assertIs(self.vpn.phase, Phase.DISCONNECTED)
        self.assertEqual(self.windows.history, [])
        shown = {item["id"]: item["needs"] for item in self.app.servers.public()["items"]}
        self.assertEqual(shown, {server: "xray", self.first: "", self.second: ""})

    def test_the_automatic_choice_uses_the_others(self):
        self.add(XHTTP)
        self.vpn.connect(smart=True)
        self.wait(Phase.CONNECTED)
        self.assertIn(self.vpn.active_id, (self.first, self.second))

    def test_installing_it_while_locked(self):
        self.connect()
        self.assertNotIn(str(paths.XRAY_EXE), self.allowed("program"))
        paths.XRAY_EXE.touch()
        self.vpn.cores_changed()
        self.assertIn(str(paths.XRAY_EXE), self.allowed("program"))
        self.assertTrue(self.windows.tunnel_allowed)
        self.assertNotIn("unlocked", self.windows.history)


class StateTest(unittest.TestCase):
    def test_script_reader_understands_the_scripts(self):
        """The computer in memory must really apply what the app writes."""
        from zeroleak.system import identity, state

        with FakeWindows() as windows:
            paths.SESSION_FILE.write_text('{"active": true, "identity_changed": true}', encoding="utf-8")
            applied, errors = identity.apply(identity.Place("Eastern Standard Time"))
            self.assertEqual((len(applied), errors), (4, []))
            self.assertEqual(windows.state["location_start"], "Disabled")
            changed = windows.read()
            self.assertTrue(state.compare(HOME, changed))
            windows.run_script(state.identity_script(HOME))
            windows.state["adapters"][1]["static_v4"] = "8.8.8.8"
            windows.run_script(state.dns_script(HOME, windows.read()))
            self.assertEqual(state.lost_formats(HOME, windows.read()), {"sShortDate": "yyyy-MM-dd"}, "PowerShell cannot know it")
            self.assertEqual(windows.read(), {**HOME, "formats": windows.state["formats"], "kill_switch": False})
            self.assertEqual(windows.state["adapters"][0]["guid"], WIFI)


if __name__ == "__main__":
    unittest.main()
