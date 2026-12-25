"""Guardian watches the computer in memory, repairs it and changes the server when that does not help."""

import unittest
from unittest import mock

from tests.fake_windows import wait_for
from tests.test_connection import ConnectionCase
from zeroleak.constants import TUN_DNS
from zeroleak.network import leaks, probes
from zeroleak.services import guardian


class GuardianTest(ConnectionCase):
    def setUp(self):
        super().setUp()
        replacements = [(guardian, "_CALM", 0.02), (guardian, "_ALERT", 0.02), (leaks, "webrtc_addresses", list)]
        for target, name, value in replacements:
            patcher = mock.patch.object(target, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.vpn.on_phase = lambda _: self.app.guardian.update()
        self.app.settings.update({"guardian": True})

    def checks(self):
        return {check["id"]: check["ok"] for check in self.app.guardian.view()["checks"]}

    def start(self):
        self.connect()
        wait_for(lambda: len(self.checks()) == 6 and all(self.checks().values()), "all checks are green")

    def test_location_is_hidden_before_the_tunnel_opens(self):
        self.start()
        history = self.windows.history
        self.assertLess(history.index("Time zone"), history.index("core started"))
        self.assertEqual(self.windows.mistakes, [])
        self.disconnect()
        self.assert_untouched()

    def test_repairs_what_others_change(self):
        self.start()
        self.windows.filters = {}
        wait_for(lambda: self.windows.locked and self.windows.tunnel_allowed, "the lock is back")
        self.windows.state["adapters"][0]["static_v4"] = "8.8.8.8"
        wait_for(lambda: self.windows.state["adapters"][0]["static_v4"] == TUN_DNS, "DNS is back")
        self.windows.state["timezone"] = "Iran Standard Time"
        wait_for(lambda: self.windows.state["timezone"] == "Eastern Standard Time", "the time zone is back")
        wait_for(lambda: all(self.checks().values()), "all checks are green again")
        wait_for(lambda: self.app.guardian.view()["repaired"] == 3, "three repairs are counted")
        self.assertEqual(self.windows.mistakes, [])

    def test_changes_the_server_when_the_lock_does_not_hold(self):
        self.start()
        with mock.patch.object(self.vpn, "guard_repair", return_value=False):
            self.windows.filters = {}
            wait_for(lambda: self.vpn.active_id == self.second, "another server")
        self.wait(self.vpn.phase.CONNECTED)
        self.assertTrue(self.windows.locked)

    def test_refuses_an_exit_in_a_restricted_country(self):
        self.windows.exit.update(country="Iran", country_code="IR", timezone="Asia/Tehran")
        self.vpn.connect(self.first)
        self.wait(self.vpn.phase.DISCONNECTED)
        self.assertIn("comes out in Iran", self.vpn.status()["detail"])
        self.assert_untouched()

    def test_refuses_an_exit_in_the_own_country(self):
        self.windows.exit.update(country="Turkey", country_code="TR", timezone="Europe/Istanbul")
        self.assertEqual(self.vpn.exit_problem(self.windows.exit), "")
        # The number decides. Windows, the lists on the internet and a translated page all spell the name differently.
        self.app.settings.update_home({"timezone": "Turkey Standard Time", "geo_id": 235, "geo_name": "ترکیه", "culture": "tr-TR"})
        self.assertIn("your own country", self.vpn.exit_problem(self.windows.exit))
        self.vpn.connect(self.first)
        self.wait(self.vpn.phase.DISCONNECTED)
        self.assertIn("your own country", self.vpn.status()["detail"])
        self.assert_untouched()

    def test_cuts_when_the_exit_moves_to_a_restricted_country(self):
        self.start()
        moved = {"ok": True, "latency_ms": 90, **self.windows.exit, "ip": "192.0.2.9", "country": "Iran", "country_code": "IR"}
        with mock.patch.object(probes, "exit_details", lambda *_: moved):
            self.app.guardian._check_address(self.vpn.ticket)
            wait_for(lambda: self.vpn.active_id == self.second, "another server")
        self.assertTrue(self.windows.locked)


if __name__ == "__main__":
    unittest.main()
