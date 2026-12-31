"""The way back to the VPN while the Kill Switch blocks the internet: nobody but this app may get out."""

import struct
import sys
import time
import unittest
from unittest import mock

from tests.fake_windows import wait_for
from tests.test_connection import ConnectionCase, earlier_session
from tests.test_wfp import CORE, decide
from zeroleak.network import dns, probes
from zeroleak.services import connection
from zeroleak.services.connection import Phase
from zeroleak.system import firewall, wfp
from zeroleak.system.firewall import LockPlan
from zeroleak.system.wfp import CONNECT_V4

NAMED = "vless://11111111-1111-4111-8111-000000000005@nl.example.com:443?security=tls&type=tcp#Named"


class ReconnectCase(ConnectionCase):
    def setUp(self):
        super().setUp()
        self.windows.names = {"nl.example.com": "203.0.113.5"}
        self.named = self.add(NAMED)

    def only(self, server):
        for entry in list(self.app.servers.all()):
            if entry["id"] != server:
                self.app.servers.delete([entry["id"]])
        self.app.servers.select(server)

    def drop(self):
        """All servers are gone, and the core ends."""
        self.windows.dead_servers = {"203.0.113.1", "203.0.113.2", "203.0.113.5"}
        self.windows.cores[0].stop()
        self.wait(Phase.LOCKED)
        self.windows.history.clear()

    def assert_never_open(self):
        self.assertNotIn("unlocked", self.windows.history)
        self.assertEqual(set(self.windows.filters) & set(firewall._LOOKUP_SLOTS), set(), "the way to the DNS servers is closed again")


class ReconnectTest(ReconnectCase):
    def test_back_to_the_same_server(self):
        self.connect(self.second)
        self.drop()
        self.windows.dead_servers = set()
        self.vpn.reconnect()
        self.assertTrue(self.vpn.status()["from_lock"])
        self.wait(Phase.CONNECTED)
        self.assertEqual(self.vpn.active_id, self.second)
        self.assert_never_open()
        self.disconnect()
        self.assert_untouched()
        self.assertEqual(self.windows.mistakes, [])

    def test_a_server_with_a_new_address(self):
        """Many providers move a server by changing its name in the DNS. The remembered address is dead then."""
        self.only(self.named)
        self.connect(self.named)
        self.drop()
        self.windows.names = {"nl.example.com": "203.0.113.77"}
        probes.resolver._asked.clear()  # a minute later
        self.vpn.reconnect()
        self.wait(Phase.CONNECTED)
        self.assertIn("203.0.113.77/32", self.allowed("remote_address"))
        self.assert_never_open()

    def test_the_best_server_is_found_by_name(self):
        """The app starts behind the lock and knows no address at all."""
        self.only(self.named)
        self.connect(self.named)
        self.drop()
        self.windows.dead_servers = set()
        probes.resolver._cache.clear()
        self.vpn.connect(smart=True)
        self.wait(Phase.CONNECTED)
        self.assertIn("names asked", self.windows.history)
        self.assert_never_open()

    def test_without_an_answer_it_stays_locked(self):
        self.only(self.named)
        self.connect(self.named)
        self.drop()
        self.windows.names = {}
        probes.resolver._cache.clear()
        self.vpn.reconnect()
        self.wait(Phase.LOCKED)
        self.assertIn("could not be found", self.vpn.status()["detail"])
        self.assertTrue(self.windows.locked)
        self.assert_never_open()

    def test_cancel_keeps_everything_blocked(self):
        self.connect()
        self.drop()
        self.windows.dead_servers = set()
        reached, go_on = self.windows.hold("Adapter options")
        self.vpn.reconnect()
        self.assertTrue(reached.wait(5))
        self.vpn.cancel()
        go_on.set()
        self.wait(Phase.LOCKED)
        self.assertFalse(self.windows.tunnel_up)
        self.assertFalse(self.windows.tunnel_allowed)
        self.assertEqual(self.vpn.status()["retry_in"], 0, "the user wanted to stop")
        self.assert_never_open()
        self.vpn.restore("session")
        self.wait(Phase.DISCONNECTED)
        self.assert_untouched()

    def test_cancel_of_a_first_connection_restores_windows(self):
        reached, go_on = self.windows.hold("Adapter options")
        self.vpn.connect(self.first)
        self.assertTrue(reached.wait(5))
        self.assertFalse(self.vpn.status()["from_lock"])
        self.vpn.cancel()
        go_on.set()
        self.wait(Phase.DISCONNECTED)
        self.assert_untouched()

    def test_a_refused_filter_does_not_open_the_old_lock(self):
        self.connect()
        self.drop()
        self.windows.dead_servers = set()
        with mock.patch.object(firewall, "lock", side_effect=firewall.ConnectError("refused", "firewall_failed")):
            self.vpn.reconnect()
            wait_for(lambda: self.vpn.status()["detail"] == "refused", "the message")
            self.wait(Phase.LOCKED)
        self.assertTrue(self.windows.locked)
        self.assertEqual(self.vpn.status()["retry_in"], 0)
        self.assert_never_open()

    def test_tray_and_shortcut(self):
        self.connect(self.second)
        self.drop()
        self.app.servers.select(self.first)
        self.windows.dead_servers = set()
        self.app.ready = True
        self.app.toggle_connection()
        self.wait(Phase.CONNECTED)
        self.assertEqual(self.vpn.active_id, self.second)


class AfterRestartTest(ReconnectCase):
    def prepare(self):
        self.windows.filters = firewall.build_filters(firewall.LockPlan(cores=("C:\\Old\\sing-box.exe",)))
        earlier_session(firewall_locked=True, filters=True)

    def test_names_are_found_behind_the_lock_of_yesterday(self):
        self.assertIs(self.vpn.phase, Phase.LOCKED)
        self.only(self.named)
        self.vpn.reconnect()
        self.wait(Phase.CONNECTED)
        self.assertEqual(self.vpn.active_id, self.named)
        self.assert_never_open()
        self.assertEqual(self.windows.mistakes, [])


@mock.patch.object(connection, "RETRY_PAUSES", (0.3,))
class AutomaticTest(ReconnectCase):
    def test_it_comes_back_by_itself(self):
        self.connect()
        self.drop()
        self.assertGreater(self.vpn.status()["retry_in"], 0)
        wait_for(lambda: self.vpn._failures > 2, "some attempts")
        self.windows.dead_servers = {"203.0.113.1"}  # another server works again
        wait_for(lambda: self.vpn.connected, "the connection")
        self.assert_never_open()
        self.wait(Phase.CONNECTED)
        self.disconnect()
        self.assert_untouched()

    def test_it_waits_for_a_network(self):
        self.connect()
        self.windows.uplink = None
        self.drop()
        wait_for(lambda: self.vpn.status()["retry_in"] == -1, "the message")
        time.sleep(0.5)
        self.assertIs(self.vpn.phase, Phase.LOCKED, "without a network there is nothing to try")

    def test_switched_off(self):
        self.app.settings.update({"auto_reconnect": False})
        self.connect()
        self.drop()
        self.assertEqual(self.vpn.status()["retry_in"], 0)
        self.windows.dead_servers = set()
        time.sleep(0.7)
        self.assertIs(self.vpn.phase, Phase.LOCKED)

    def test_restoring_ends_it(self):
        self.connect()
        self.drop()
        self.vpn.restore("session")
        self.wait(Phase.DISCONNECTED)
        self.windows.dead_servers = set()
        time.sleep(0.7)
        self.assertIs(self.vpn.phase, Phase.DISCONNECTED)
        self.assert_untouched()

    def test_a_used_up_data_limit_is_no_reason_to_try_again(self):
        self.connect()
        self.vpn._handle_drop("Your data limit is reached. The VPN was stopped.", self.vpn.ticket, allow_failover=False)
        self.assertIs(self.vpn.phase, Phase.LOCKED)
        self.assertEqual(self.vpn.status()["retry_in"], 0)

    def test_the_tray_reports_it_once(self):
        self.app.tray = mock.Mock()
        self.app.window = mock.Mock()
        self.vpn.on_phase = self.app._on_phase
        self.connect()
        self.drop()
        wait_for(lambda: self.vpn._failures > 3, "some attempts")
        self.assertEqual(self.app.tray.notify.call_count, 1)


class FilterTest(unittest.TestCase):
    def test_only_this_app_and_only_dns(self):
        with mock.patch.object(firewall, "_own_exe", return_value=sys.executable):
            placed = firewall.build_filters(LockPlan(cores=(CORE,))) | firewall._lookup_filters(("1.1.1.1", "192.168.1.1", "2606:4700::1111"))
        ask = {"address": "1.1.1.1", "port": 53, "protocol": 17}
        self.assertEqual(decide(placed, CONNECT_V4, program=sys.executable, **ask), "allowed")
        self.assertEqual(decide(placed, CONNECT_V4, program=sys.executable, address="192.168.1.1", port=53, protocol=17), "allowed")
        self.assertEqual(decide(placed, CONNECT_V4, program=sys.executable, address="1.1.1.1", port=443), "allowed")
        self.assertEqual(decide(placed, CONNECT_V4, **ask), "refused", "a browser must not get out")
        self.assertEqual(decide(placed, CONNECT_V4, program=sys.executable, address="1.1.1.1", port=80), "refused")
        self.assertEqual(decide(placed, CONNECT_V4, program=sys.executable, address="198.51.100.1", port=443), "refused")

    def test_the_slots_are_free(self):
        plan = LockPlan(cores=(CORE, CORE + "2"), local_proxy=CORE, server_ips=("203.0.113.5",))
        self.assertFalse(set(firewall.build_filters(plan)) & set(firewall._LOOKUP_SLOTS))
        self.assertLessEqual(set(firewall._LOOKUP_SLOTS), set(wfp.SLOTS))


def reply(asked, *addresses, code=0, flags=0x8180, number=None):
    """A message of a DNS server, with the usual short form for the repeated name."""
    records = b"".join(b"\xc0\x0c" + struct.pack("!2HIH", 1, 1, 60, 4) + bytes(map(int, a.split("."))) for a in addresses)
    head = struct.pack("!H", number) if number is not None else asked[:2]
    return head + struct.pack("!5H", flags | code, 1, len(addresses), 0, 0) + asked[12:] + records


class MessageTest(unittest.TestCase):
    def test_question(self):
        asked = dns.question("nl.example.com")
        self.assertEqual(asked[2:], b"\x01\x00\0\1\0\0\0\0\0\0\x02nl\x07example\x03com\0\0\1\0\1")
        for name in ("a..b", "x" * 64 + ".com", ""):
            with self.assertRaises(ValueError):
                dns.question(name)

    def test_answers(self):
        asked = dns.question("example.com")
        self.assertEqual(dns.read_answer(reply(asked, "1.2.3.4", "5.6.7.8"), asked)[1].addresses, ("1.2.3.4", "5.6.7.8"))
        self.assertTrue(dns.read_answer(reply(asked, code=3), asked)[1].settled)
        self.assertFalse(dns.read_answer(reply(asked, code=5), asked)[1].settled, "a server that refuses is of no use")
        for damaged in (b"", reply(asked, "1.2.3.4")[:-2], reply(asked, number=(asked[0] << 8 | asked[1]) ^ 1), asked):
            with self.assertRaises(ValueError):
                dns.read_answer(damaged, asked)

    def ways(self, **answers):
        """How the internet answers, by the way of asking. Everything else fails."""

        def way(kind):
            def ask(server, message, timeout):
                answer = answers.get(kind)
                if answer is None:
                    raise OSError("closed")
                return reply(message, *answer)

            return ask

        for kind in ("https", "tls", "udp"):
            patch = mock.patch.object(dns, f"_over_{kind}", way(kind))
            patch.start()
            self.addCleanup(patch.stop)

    def test_encrypted_answers_come_first(self):
        self.ways(https=("203.0.113.5",), udp=("10.10.34.35",))
        self.assertEqual(dns.find(["a.example", "b.example"]), {"a.example": ["203.0.113.5"], "b.example": ["203.0.113.5"]})

    def test_plain_dns_is_the_last_resort(self):
        self.ways(udp=("203.0.113.6",))
        self.assertEqual(dns.find(["a.example"], ("192.168.1.1",)), {"a.example": ["203.0.113.6"]})

    def test_false_answers_of_a_filter_are_ignored(self):
        self.ways(udp=("10.10.34.35", "127.0.0.1"))
        self.assertEqual(dns.find(["a.example", "b.example"]), {})

    def test_no_internet(self):
        self.ways()
        self.assertEqual(dns.find(["a.example"]), {})
        self.assertEqual(dns.find([]), {})


if __name__ == "__main__":
    unittest.main()
