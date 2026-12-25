import ipaddress
import unittest
from unittest import mock

from zeroleak.network import leaks

CLOUDFLARE = {"ip": "162.158.133.9", "info": "Denmark (AS13335 CloudFlare Inc)"}
CLOUDFLARE_WITHOUT_NAME = {"ip": "172.68.10.4", "info": "Unknown"}


class DnsVerdict(unittest.TestCase):
    def verdict(self, *resolvers, country="DE", connected=True):
        return leaks.judge_dns(list(resolvers), country, connected)[0]

    def test_only_the_dns_of_the_vpn_is_safe(self):
        self.assertEqual(self.verdict(CLOUDFLARE, CLOUDFLARE_WITHOUT_NAME), "safe")

    def test_every_other_dns_is_a_leak(self):
        for other in (
            {"ip": "74.125.18.1", "info": "United States (AS15169 Google LLC)"},
            {"ip": "195.175.39.39", "info": "Turkey (AS9121 Turk Telekom)"},
            {"ip": "2.188.21.1", "info": "Iran (AS58224 TCI)"},
        ):
            with self.subTest(other["info"]):
                self.assertEqual(self.verdict(CLOUDFLARE, other), "leak")

    def test_names_that_look_iranian_do_not_matter(self):
        # "MCI" is also an old name of Verizon; the old test raised a false alarm for it.
        status = leaks.judge_dns([{**CLOUDFLARE, "info": "MCI building, Cloudflare"}], "US", True)
        self.assertEqual(status[0], "safe")

    def test_no_promise_without_vpn_or_without_answer(self):
        self.assertEqual(self.verdict(CLOUDFLARE, connected=False), "unknown")
        self.assertEqual(self.verdict(), "unknown")

    def test_exit_in_a_restricted_country(self):
        self.assertEqual(self.verdict(CLOUDFLARE, country="IR"), "leak")


class Ipv6Verdict(unittest.TestCase):
    def result(self, own, seen):
        networks = [ipaddress.ip_network(text) for text in own]
        with mock.patch.object(leaks, "_own_ipv6_networks", return_value=networks), \
                mock.patch.object(leaks, "_seen_ipv6", return_value=seen):
            return leaks._ipv6_test()["verdict"]

    def test_own_address_seen_from_outside_is_a_leak(self):
        self.assertEqual(self.result(["2a01:5ec0:1:2::/64"], "2a01:5ec0:1:2:aaaa::7"), "leak")

    def test_address_of_the_vpn_server_is_fine(self):
        self.assertEqual(self.result(["2a01:5ec0:1:2::/64"], "2a02:6b8::2"), "safe")
        self.assertEqual(self.result([], ""), "safe")


class WebRtcVerdict(unittest.TestCase):
    def test_every_adapter_is_asked(self):
        asked = []

        def answer(host, port, source=""):
            asked.append(source)
            return {"": "203.0.113.5", "192.168.1.20": "198.51.100.9"}[source]

        with mock.patch.object(leaks, "_local_addresses", return_value=["192.168.1.20"]), \
                mock.patch.object(leaks, "_stun_address", side_effect=answer):
            result = leaks._webrtc_test("203.0.113.5")
        self.assertEqual(result["verdict"], "leak")
        self.assertIn("192.168.1.20", asked)


if __name__ == "__main__":
    unittest.main()
