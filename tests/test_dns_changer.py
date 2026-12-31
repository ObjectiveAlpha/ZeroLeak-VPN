"""The second mode of the app: another DNS, and nothing else, against a computer in memory."""

import copy
import ipaddress
import json
import unittest
from unittest import mock

from tests.fake_windows import HOME, wait_for
from tests.test_connection import ConnectionCase
from zeroleak import paths
from zeroleak.app import Application
from zeroleak.constants import TUN_DNS
from zeroleak.dns_servers import PUBLIC_DNS
from zeroleak.errors import UserError
from zeroleak.services import dns_changer
from zeroleak.services.connection import Phase
from zeroleak.services.dns_changer import DnsChanger, parse_servers
from zeroleak.services.settings import SettingsStore
from zeroleak.system import name_servers

CLOUDFLARE = "1.1.1.1,1.0.0.1"


class DnsCase(ConnectionCase):
    def setUp(self):
        super().setUp()
        self.dns = self.app.dns
        self.app.ready = True
        self.addCleanup(lambda: setattr(self.dns, "_run", -1))  # ends the watching thread

    @property
    def wifi(self):
        return self.windows.state["adapters"][0]

    @property
    def cable(self):
        return self.windows.state["adapters"][1]

    def assert_refused(self, code, action, *args):
        with self.assertRaises(UserError) as caught:
            action(*args)
        self.assertEqual(caught.exception.code, code, caught.exception)
        return str(caught.exception)

    def assert_former(self):
        self.assertEqual(self.windows.read(), {**self.state, "kill_switch": False})
        self.assertFalse(paths.DNS_FILE.exists())
        self.assertFalse(self.dns.active)


class ChangeTest(DnsCase):
    def test_only_the_dns_changes(self):
        result = self.dns.apply("cloudflare")
        expected = copy.deepcopy(HOME)
        expected["adapters"][0]["static_v4"] = CLOUDFLARE
        self.assertEqual(self.windows.read(), {**expected, "kill_switch": False})
        self.assertEqual(self.windows.filters, {})
        self.assertEqual(result["adapters"], [{"name": "Wi-Fi", "servers": "1.1.1.1, 1.0.0.1"}])
        self.assertEqual((result["operator"], result["redirected"]), ("Operator of 1.1.1.1", False))
        self.assertEqual(self.dns.view()["active"]["name"], "Cloudflare")
        self.dns.restore()
        self.assert_former()

    def test_the_former_servers_are_saved_before_anything_changes(self):
        saved = []
        give = name_servers.give
        with mock.patch.object(name_servers, "give", lambda *args: saved.append(json.loads(paths.DNS_FILE.read_text("utf-8"))) or give(*args)):
            self.dns.apply("cloudflare")
        self.assertEqual(saved[0]["adapters"][0]["dhcp_v4"], "192.168.1.1")

    def test_from_one_to_another_and_back_to_the_first_state(self):
        self.wifi["static_v4"] = "9.9.9.9"
        self.dns.apply("cloudflare")
        self.dns.apply("google")
        self.assertEqual(self.wifi["static_v4"], "8.8.8.8,8.8.4.4")
        self.dns.restore()
        self.assertEqual(self.wifi["static_v4"], "9.9.9.9")
        self.assertFalse(paths.DNS_FILE.exists())

    def test_a_silent_server_changes_nothing(self):
        self.dns.apply("google")
        self.windows.silent_dns = {"1.1.1.1", "1.0.0.1"}
        self.windows.history.clear()
        self.assertIn("Nothing was changed", self.assert_refused("dns_silent", self.dns.apply, "cloudflare"))
        self.assertEqual(self.windows.history, [])
        self.assertEqual(self.dns.active_name, "Google", "the DNS from before stays in use")

    def test_the_second_address_is_enough(self):
        self.windows.silent_dns = {"1.0.0.1"}
        self.dns.apply("cloudflare")
        self.assertTrue(self.dns.active)

    def test_a_server_that_is_no_use_for_windows(self):
        self.windows.useless_dns = {"1.1.1.1"}
        self.assertIn("Your former DNS is back", self.assert_refused("dns_failed", self.dns.apply, "cloudflare"))
        self.assert_former()

    def test_windows_refuses(self):
        self.windows.failing_steps = {"DNS of Wi-Fi"}
        self.assertIn("Wi-Fi", self.assert_refused("dns_failed", self.dns.apply, "cloudflare"))
        self.assert_former()

    def test_a_result_that_cannot_be_checked_does_not_stay(self):
        answers = [name_servers.read_active(), UserError("unreadable", "dns_unreadable")]
        with mock.patch.object(name_servers, "read_active", side_effect=answers):
            self.assert_refused("dns_unreadable", self.dns.apply, "cloudflare")
        self.assert_former()

    def test_without_a_network(self):
        self.wifi["status"] = "Disconnected"
        self.assert_refused("no_network", self.dns.apply, "cloudflare")
        self.assertFalse(paths.DNS_FILE.exists())

    def test_ipv6(self):
        self.windows.router_v6 = "2001:db8::1"
        self.dns.apply("cloudflare")
        self.assertEqual(self.wifi["static_v6"], "2606:4700:4700::1111,2606:4700:4700::1001")
        result = self.dns.apply("opendns")
        self.assertEqual(self.wifi["static_v6"], "")
        self.assertEqual(result["others"], ["2001:db8::1"], "the router still answers over IPv6, and the user should know")
        self.dns.restore()
        self.assert_former()

    def test_somebody_answers_in_place_of_the_server(self):
        with mock.patch.object(dns_changer.leaks, "who_answers", return_value={"ip": "5.5.5.5", "info": "Iran - Provider"}):
            self.assertTrue(self.dns.apply("cloudflare")["redirected"])

    def test_check_again(self):
        self.assert_refused("not_active", self.dns.check)
        self.dns.apply("cloudflare")
        self.assertEqual(self.dns.check()["operator"], "Operator of 1.1.1.1")
        self.wifi["static_v4"] = "4.4.4.4"
        self.assertIn("Another program", self.assert_refused("dns_changed", self.dns.check))
        self.dns.restore()
        self.assertEqual(self.wifi["static_v4"], "4.4.4.4", "what somebody else has set is not ours")

    def test_a_cable_later(self):
        with mock.patch.object(dns_changer, "_LOOK_AGAIN", 0.05):
            self.dns.apply("cloudflare")
            self.cable["status"] = "Up"
            wait_for(lambda: self.cable["static_v4"] == CLOUDFLARE, "the new adapter")
            wait_for(lambda: len(self.dns.view()["adapters"]) == 2, "the page")
        self.dns.restore()
        self.assertEqual(self.cable["static_v4"], "9.9.9.9")
        self.assertFalse(paths.DNS_FILE.exists())

    def test_an_adapter_that_is_gone_gets_its_servers_back_later(self):
        self.dns.apply("cloudflare")
        gone = self.windows.state["adapters"].pop(0)
        self.dns.restore()
        self.assertFalse(self.dns.active)
        self.assertTrue(paths.DNS_FILE.exists())
        self.windows.state["adapters"].insert(0, gone)
        self.assertTrue(self.dns.finish_leftovers())
        self.assert_former()


class WithTheVpnTest(DnsCase):
    def test_not_while_the_vpn_is_on(self):
        self.connect()
        self.assert_refused("connected", self.dns.apply, "cloudflare")
        self.assertEqual(self.wifi["static_v4"], TUN_DNS)

    def test_connecting_restores_the_former_dns_first(self):
        self.dns.apply("cloudflare")
        self.connect()
        self.assertFalse(self.dns.active)
        self.assertFalse(paths.DNS_FILE.exists())
        self.disconnect()
        self.assert_untouched()
        self.assertEqual(self.windows.mistakes, [])

    def test_the_diagnosis_knows_the_chosen_dns(self):
        self.dns.apply("cloudflare")
        checks = {check.id: check for check in self.app.maintenance._check_settings(HOME, self.windows.read())}
        self.assertEqual(checks["dns"].status, "info")
        self.assert_refused("dns_chosen", self.app.maintenance.repair, ["dns"], "first_run")


class EndTest(DnsCase):
    def setUp(self):
        super().setUp()
        self.app.window, self.app.tray = mock.Mock(), mock.Mock()
        self.app._api = mock.Mock()
        self.dns.apply("cloudflare")

    def start_again(self):
        self._stop()
        self.windows.start_again()
        self.app = Application()
        self.vpn = self.app.connection
        self.app.settings.update({"connect_on_start": False})
        self.dns = self.app.dns

    def test_closing_the_app(self):
        self.app.settings.update({"close_action": "close"})
        self.app.request_exit()
        wait_for(lambda: self.app.window.destroy.called, "the end")
        self.assert_former()

    def test_the_x_asks_first(self):
        self.app._api._is_page_alive.return_value = True
        cursor, _ = self.app.events.attach()
        self.app.request_exit()
        event = next(e for e in self.app.events.poll(cursor, timeout=1)["events"] if e["topic"] == "close_requested")
        self.assertTrue(event["data"]["dns"])
        self.assertFalse(self.app.window.destroy.called)

    def test_a_page_that_does_not_answer(self):
        self.app._api._is_page_alive.return_value = False
        self.app.request_exit()
        wait_for(lambda: self.app.window.destroy.called, "the end")
        self.assert_former()

    def test_windows_shuts_down(self):
        self.windows.shuts_down = True
        self.app._on_windows_end()
        self.assertEqual(self.windows.read()["adapters"], HOME["adapters"])
        self.start_again()
        self.assertFalse(self.dns.finish_leftovers(), "everything was done, so there is nothing to report")
        self.assert_former()

    def test_after_a_crash(self):
        self.dns._run = -1
        self.start_again()
        self.assertFalse(self.dns.active)
        with mock.patch.object(self.app.updates, "start"):
            self.app._prepare(True)
        self.assert_former()
        self.assertIn("former DNS", str(self.app.events.attach()[1]))

    def test_emergency_restore(self):
        self.dns._run = -1
        from zeroleak import app

        other = Application.__new__(Application)
        other.__dict__.update(self.app.__dict__, dns=DnsChanger(self.app.settings, self.app.events))
        with mock.patch.object(app.elevation, "show_info"), mock.patch.object(app.elevation, "show_error"), mock.patch.object(app, "Application", return_value=other):
            app._emergency_restore()
        self.assertEqual(self.windows.read()["adapters"][0], HOME["adapters"][0])
        self.assertFalse(paths.DNS_FILE.exists())

    def test_nothing_changes_after_closing(self):
        self.dns.close()
        self.assert_refused("connected", self.dns.apply, "google")

    def test_shortcut(self):
        self.app.settings.update({"app_mode": "dns"})
        self.app.toggle_connection()
        wait_for(lambda: not self.dns.active and not self.dns._operation.locked(), "the former DNS")
        self.app.toggle_connection()
        wait_for(lambda: self.dns.active, "the DNS of the last time")
        self.assertIs(self.vpn.phase, Phase.DISCONNECTED)


class ListTest(DnsCase):
    def test_add_and_delete(self):
        key = self.dns.add("Home", "10.0.0.53, 1.1.1.1")
        self.assertEqual(self.dns.items()[0], {"id": key, "name": "Home", "group": "own", "servers": ["10.0.0.53", "1.1.1.1"]})
        self.assert_refused("duplicate", self.dns.add, "Again", "10.0.0.53 1.1.1.1")
        self.assertIn(key, [item["id"] for item in DnsChanger(SettingsStore(), self.app.events).items()], "it is still there after a restart")
        self.dns.apply(key)
        self.assertEqual(self.wifi["static_v4"], "10.0.0.53,1.1.1.1")
        self.assert_refused("in_use", self.dns.delete, key)
        self.dns.restore()
        self.dns.delete(key)
        self.assertEqual(len(self.dns.items()), len(PUBLIC_DNS))

    def test_deleting_an_entry_of_the_original_list(self):
        self.dns.add("Mine", "10.0.0.53")
        self.dns.delete("google")
        self.assertNotIn("google", [item["id"] for item in self.dns.items()])
        self.assertEqual(self.dns.view()["hidden"], 1)
        self.assert_refused("not_found", self.dns.apply, "google")
        self.dns.bring_back()
        self.assertEqual(len(self.dns.items()), len(PUBLIC_DNS) + 1)

    def test_what_can_be_entered(self):
        self.assertEqual(parse_servers(" 1.1.1.1،1.0.0.1\n2606:4700:4700:0::1111 "), ["1.1.1.1", "1.0.0.1", "2606:4700:4700::1111"])
        for text in ("", "one.one.one.one", "1.1.1", "0.0.0.0", "224.0.0.1", "2606:4700:4700::1111", "1.1.1.1 1.1.1.2 1.1.1.3 1.0.0.1 1.0.0.2"):
            self.assert_refused("bad_dns", parse_servers, text)

    def test_damaged_entries_are_ignored(self):
        self.app.settings.values.dns_custom = [{"id": "x"}, {"id": "y", "name": "Y", "servers": ["nonsense"]}, "text"]
        self.assertEqual(len(self.dns.items()), len(PUBLIC_DNS))

    def test_all_are_measured(self):
        self.windows.silent_dns = {"8.8.8.8", "8.8.4.4"}
        cursor, _ = self.app.events.attach()
        self.assertEqual(self.dns.test(), len(PUBLIC_DNS) - 1)
        results = {e["data"]["id"]: e["data"]["ms"] for e in self.app.events.poll(cursor, timeout=1)["events"] if e["topic"] == "dns_tested"}
        self.assertEqual((results["google"], results["cloudflare"], len(results)), (0, 20, len(PUBLIC_DNS)))


class OriginalListTest(unittest.TestCase):
    def test_every_entry_is_usable(self):
        self.assertEqual(len({item.id for item in PUBLIC_DNS}), len(PUBLIC_DNS))
        self.assertEqual(len({item.name for item in PUBLIC_DNS}), len(PUBLIC_DNS))
        self.assertEqual(len({item.servers for item in PUBLIC_DNS}), len(PUBLIC_DNS))
        for item in PUBLIC_DNS:
            self.assertEqual(parse_servers(" ".join(item.servers)), list(item.servers), item.name)
            self.assertTrue(all(ipaddress.ip_address(server).is_global for server in item.servers), item.name)


if __name__ == "__main__":
    unittest.main()
