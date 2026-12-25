"""The X of the window, the Exit menu and the start of the app, without a real window."""

import json
import unittest
from types import SimpleNamespace
from unittest import mock

from tests.fake_windows import wait_for
from tests.test_connection import ConnectionCase
from zeroleak import app as app_module
from zeroleak import paths
from zeroleak.services.connection import Phase
from zeroleak.services.settings import SettingsStore
from zeroleak.ui.api import Api


class FakeWindow:
    def __init__(self):
        self.calls = []
        self.dark = None

    def show(self):
        self.calls.append("show")

    def hide(self):
        self.calls.append("hide")

    def destroy(self):
        self.calls.append("destroy")

    def set_theme(self, *, dark):
        self.dark = dark


class CloseCase(ConnectionCase):
    def setUp(self):
        super().setUp()
        self.window = self.app.window = FakeWindow()
        self.told = []
        self.app.tray = SimpleNamespace(
            running=True, notify=self.told.append, notify_hidden=lambda: self.told.append("hidden"), refresh=lambda: None
        )
        self.app._api = Api(self.app)
        self.app.ready = True
        self.cursor, _ = self.app.events.attach()

    def press_x(self):
        self.assertFalse(self.app._on_window_closing(), "the window waits until Windows is restored")

    def wait_for_window(self, call):
        wait_for(lambda: call in self.window.calls, f"{call} instead of {self.window.calls}")

    def published(self, topic):
        return [e["data"] for e in self.app.events.poll(self.cursor, timeout=0.1)["events"] if e["topic"] == topic]

    def assert_closed(self):
        self.wait_for_window("destroy")
        self.assertTrue(self.app._on_window_closing(), "now the window may go")


class CloseTest(CloseCase):
    def test_without_a_vpn_it_closes_at_once(self):
        for action in ("ask", "close", "locked"):
            self.window.calls.clear()
            self.app._may_close = False
            self.app.settings.update({"close_action": action})
            self.press_x()
            self.assert_closed()
        self.assertEqual(self.published("close_requested"), [])

    def test_with_a_vpn_it_asks(self):
        self.connect()
        self.press_x()
        self.wait_for_window("show")
        wait_for(lambda: self.published("close_requested"), "the question")
        self.assertNotIn("destroy", self.window.calls)
        self.assertTrue(self.vpn.connected)

    def test_the_answer_closes_and_restores(self):
        self.connect()
        answer = self.app._api.call("app.close", {"action": "close"})
        self.assertTrue(answer["ok"])
        self.assert_closed()
        self.assert_untouched()
        self.assertEqual(self.app.settings.values.close_action, "ask")

    def test_the_answer_can_be_remembered(self):
        self.connect()
        self.app._api.call("app.close", {"action": "locked", "always": True})
        self.assert_closed()
        self.assertTrue(self.windows.locked)
        self.assertEqual(SettingsStore().values.close_action, "locked")

    def test_a_decision_is_not_asked_again(self):
        self.app.settings.update({"close_action": "close"})
        self.connect()
        self.press_x()
        self.assert_closed()
        self.assert_untouched()
        self.assertEqual(self.published("close_requested"), [])

    def test_locked_without_a_lock_restores_everything(self):
        self.app.settings.update({"close_action": "locked", "killswitch": False})
        self.connect()
        self.press_x()
        self.assert_closed()
        self.assert_untouched()

    def test_next_to_the_clock(self):
        self.app.settings.update({"close_action": "tray"})
        self.connect()
        for _ in range(2):
            self.window.calls.clear()
            self.press_x()
            self.wait_for_window("hide")
        self.assertEqual(self.told, ["hidden"], "once is enough")
        self.assertTrue(self.vpn.connected)
        self.app.request_exit()  # from the menu next to the clock
        self.assertTrue(self.published("close_requested"))

    def test_without_an_icon_the_window_is_never_hidden(self):
        self.app.settings.update({"close_action": "tray"})
        self.app.tray.running = False
        self.connect()
        self.press_x()
        self.wait_for_window("show")
        self.assertNotIn("hide", self.window.calls)

    def test_the_page_colours_the_title_bar(self):
        self.app._api.call("ui.theme", {"dark": True})
        self.assertIs(self.window.dark, True)


class OldSettingsTest(unittest.TestCase):
    def test_the_old_switch_does_not_hide_the_window_any_more(self):
        paths.SETTINGS_FILE.write_text(json.dumps({"close_to_tray": True, "language": "fa"}), encoding="utf-8")
        self.addCleanup(paths.SETTINGS_FILE.unlink)
        settings = SettingsStore()
        self.assertEqual((settings.values.close_action, settings.values.language), ("ask", "fa"))
        self.assertNotIn("close_to_tray", settings.public())


class PowerSettingsTest(CloseCase):
    def wishes(self):
        self.app.apply_background_settings()
        return self.app.power.update.call_args.kwargs

    def test_shutdown_follows_sleep(self):
        self.app.power = mock.Mock()
        self.assertEqual(self.wishes(), {"awake": False, "display": False, "block_shutdown": False})
        self.app.settings.update({"keep_awake": "connected"})
        self.assertFalse(self.wishes()["block_shutdown"], "the VPN is off")
        self.connect()
        self.assertEqual(self.wishes(), {"awake": True, "display": False, "block_shutdown": True})
        self.app.settings.update({"block_shutdown": False})
        self.assertEqual(self.wishes(), {"awake": True, "display": False, "block_shutdown": False})
        self.app.settings.update({"keep_awake": "always", "block_shutdown": True})
        self.disconnect()
        self.assertTrue(self.wishes()["block_shutdown"])


class StartTest(CloseCase):
    def setUp(self):
        super().setUp()
        self.app.settings.update({"connect_on_start": True})

    def test_it_waits_for_the_network(self):
        network, self.windows.uplink = self.windows.uplink, None
        with mock.patch.object(app_module.time, "sleep", lambda _: setattr(self.windows, "uplink", network)):
            self.app._resume(None)
        self.wait(Phase.CONNECTED)

    def test_without_a_server_it_only_says_so(self):
        self.app.servers.delete([self.first, self.second])
        self.app._resume(None)
        self.assertEqual(len(self.told), 1)
        self.assertIs(self.vpn.phase, Phase.DISCONNECTED)

    def test_the_user_can_be_faster(self):
        self.app.journal.begin("none")
        self.app.journal.mark(closing=True)

        def connect(_):
            self.vpn._set(Phase.CONNECTING)
            self.windows.uplink = mock.sentinel.network

        self.windows.uplink = None
        with mock.patch.object(app_module.time, "sleep", connect), mock.patch.object(self.vpn, "finish_closing") as finish:
            self.app._resume(None)
        finish.assert_not_called()
        self.vpn._set(Phase.DISCONNECTED)


if __name__ == "__main__":
    unittest.main()
