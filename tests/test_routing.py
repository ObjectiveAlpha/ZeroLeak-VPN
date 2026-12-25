import ipaddress
import unittest

from zeroleak.iran_ranges import IRAN_RANGES
from zeroleak.services.routing import RoutingRules
from zeroleak.services.settings import SettingsStore


class IranianNetworks(unittest.TestCase):
    def setUp(self):
        self.settings = SettingsStore()
        self.settings.values.smart_iran_bypass = True
        self.rules = RoutingRules(self.settings)

    def test_german_and_other_foreign_networks_use_the_vpn(self):
        # Around the VPN they would show the real address.
        for address in ("188.245.10.1", "91.98.10.1", "46.224.10.1", "172.80.10.1", "95.82.200.1", "8.8.8.8", "104.16.1.1"):
            self.assertFalse(self.rules.goes_direct("", address, ""), address)

    def test_iranian_networks_are_direct(self):
        self.assertTrue(self.rules.goes_direct("", "185.143.232.10", ""))
        self.assertTrue(self.rules.goes_direct("bank.ir", "104.16.1.1", ""))

    def test_nothing_is_direct_when_the_switch_is_off(self):
        self.settings.values.smart_iran_bypass = False
        self.assertFalse(self.rules.goes_direct("bank.ir", "185.143.232.10", ""))

    def test_list_is_valid_and_plausible(self):
        networks = [ipaddress.IPv4Network(text) for text in IRAN_RANGES]
        self.assertEqual(len(networks), len(set(networks)))
        self.assertTrue(8_000_000 < sum(network.num_addresses for network in networks) < 14_000_000)

    def test_edges_of_a_range(self):
        self.settings.values.smart_iran_bypass = False
        self.settings.values.custom_bypass_ips = ["198.51.100.0/30", "198.51.100.4", "203.0.113.0/24"]
        inside = [f"198.51.100.{n}" for n in range(5)] + ["203.0.113.0", "203.0.113.255"]
        outside = ["198.51.99.255", "198.51.100.5", "203.0.112.255", "203.0.114.0", "0.0.0.0", "255.255.255.255"]
        self.assertEqual([a for a in inside if not self.rules.goes_direct("", a, "")], [])
        self.assertEqual([a for a in outside if self.rules.goes_direct("", a, "")], [])


if __name__ == "__main__":
    unittest.main()
