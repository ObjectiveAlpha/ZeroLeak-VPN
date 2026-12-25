"""The lock is checked as a description here. Whether Windows obeys it is checked by tools/test_killswitch.py."""

import ctypes
import ipaddress
import sys
import unittest
import uuid
from unittest import mock

import tests  # noqa: F401  (redirects all data paths)
from zeroleak.system import firewall, wfp
from zeroleak.system.firewall import LockPlan
from zeroleak.system.wfp import ACCEPT_V4, CONNECT_V4, CONNECT_V6

CORE = r"C:\Program Files\ZeroLeakVPN\ZeroLeak_Core\sing-box.exe"
BROWSER = r"C:\Program Files\Browser\browser.exe"
LUID = 0x35008000000000


class LayoutTest(unittest.TestCase):
    """Numbers from the tests of WireGuard for Windows (tunnel/firewall/types_windows_64.go)."""

    def test_sizes(self):
        sizes = {
            wfp._ByteBlob: 16, wfp._Value: 16, wfp._DisplayData: 16, wfp._Filter: 200, wfp._Condition: 40, wfp._Session: 72,
            wfp._Sublayer: 72, wfp._Provider: 64, wfp._Action: 20, wfp._V4Mask: 8, wfp._V6Mask: 17,
        }  # fmt: skip
        for structure, size in sizes.items():
            self.assertEqual(ctypes.sizeof(structure), size, structure.__name__)

    def test_offsets(self):
        expected = {
            wfp._Filter: {
                "display": 16, "flags": 32, "provider": 40, "provider_data": 48, "layer": 64, "sublayer": 80, "weight": 96,
                "condition_count": 112, "conditions": 120, "action": 128, "context": 152, "reserved": 168, "filter_id": 176,
                "effective_weight": 184,
            },
            wfp._Condition: {"match": 16, "value": 24},
            wfp._Session: {"display": 16, "flags": 32, "wait_ms": 36, "process_id": 40, "sid": 48, "user": 56, "kernel_mode": 64},
            wfp._Sublayer: {"display": 16, "flags": 32, "provider": 40, "provider_data": 48, "weight": 64},
            wfp._Provider: {"display": 16, "flags": 32, "data": 40, "service": 56},
        }  # fmt: skip
        for structure, offsets in expected.items():
            for field, offset in offsets.items():
                self.assertEqual(getattr(structure, field).offset, offset, f"{structure.__name__}.{field}")

    def test_keys_are_fixed(self):
        """The emergency script deletes the filters by these keys, so they must never change."""
        keys = [wfp.filter_key(slot) for slot in wfp.SLOTS]
        self.assertEqual(keys[0], "5a65726f-4c65-616b-8e0a-56504e030000")
        self.assertEqual(keys[255], "5a65726f-4c65-616b-8e0a-56504e0300ff")
        self.assertEqual(len({uuid.UUID(key) for key in keys}), 256)


def decide(placed, layer, *, program=BROWSER, address="0.0.0.0", port=443, local_port=50000, protocol=6, luid=1, loopback=False):
    """What Windows does with a connection: the heaviest matching filter wins."""
    facts = {
        "program": program, "remote_address": ipaddress.ip_address(address), "remote_port": port, "local_port": local_port,
        "protocol": protocol, "interface": luid, "flags": 1 if loopback else 0,
    }  # fmt: skip

    def matches(item):
        fields = {}
        for condition in item.conditions:
            value, fact = condition.value, facts[condition.field]
            hit = fact in value if hasattr(value, "network_address") else fact == value
            fields[condition.field] = fields.get(condition.field, False) or hit
        return all(fields.values())

    hits = [item for item in placed.values() if item.layer == layer and matches(item)]
    if not hits:
        return "no opinion"
    top = max(item.weight for item in hits)
    answers = {item.permit for item in hits if item.weight == top}
    assert len(answers) == 1, "two filters of the same weight disagree"
    return "allowed" if answers.pop() else "refused"


class LockTest(unittest.TestCase):
    def setUp(self):
        self.enterContext(mock.patch.object(wfp, "interface_luid", return_value=LUID))
        self.enterContext(mock.patch.object(firewall, "_own_exe", return_value=sys.executable))

    def locked(self, tunnel=False, **changes):
        plan = LockPlan(cores=(CORE,), server_ips=("203.0.113.5", "127.0.0.1"), **changes)
        return firewall.build_filters(plan) | (firewall._tunnel_filters() if tunnel else {})

    def test_programs_cannot_leave_outside_the_tunnel(self):
        placed = self.locked(tunnel=True)
        self.assertEqual(decide(placed, CONNECT_V4, address="203.0.113.5"), "refused")
        self.assertEqual(decide(placed, CONNECT_V6, address="2606:4700:4700::1111"), "refused")
        self.assertEqual(decide(placed, ACCEPT_V4, address="203.0.113.5"), "refused")
        self.assertEqual(decide(placed, CONNECT_V4, address="203.0.113.5", luid=LUID), "allowed")
        self.assertEqual(decide(placed, CONNECT_V4, address="1.1.1.1", port=53, luid=LUID), "allowed")

    def test_the_core_always_gets_out(self):
        placed = self.locked()
        self.assertEqual(decide(placed, CONNECT_V4, program=CORE, address="203.0.113.5"), "allowed")
        self.assertEqual(decide(placed, CONNECT_V4, program=CORE, address="1.1.1.1", port=53, protocol=17), "allowed")
        outgoing = [f for f in placed.values() if f.name == "VPN core" and f.layer in (CONNECT_V4, CONNECT_V6)]
        self.assertTrue(outgoing and all(item.final for item in outgoing))
        self.assertFalse(any(item.final for item in placed.values() if item not in outgoing))

    def test_only_this_app_may_check_servers(self):
        placed = self.locked()
        self.assertEqual(decide(placed, CONNECT_V4, program=sys.executable, address="203.0.113.5"), "allowed")
        self.assertEqual(decide(placed, CONNECT_V4, program=sys.executable, address="198.51.100.1"), "refused")
        self.assertEqual(decide(placed, CONNECT_V4, address="203.0.113.5"), "refused")

    def test_home_network(self):
        placed = self.locked()
        for address, port in (("192.168.1.1", 80), ("10.0.0.7", 9100), ("239.255.255.250", 1900), ("224.0.0.251", 5353)):
            self.assertEqual(decide(placed, CONNECT_V4, address=address, port=port, protocol=17), "allowed", address)
        self.assertEqual(decide(placed, CONNECT_V6, address="fe80::1"), "allowed")
        # Names must not reach the router or the neighbors, even though the network is open.
        for port, protocol in ((53, 17), (53, 6), (853, 6), (137, 17), (5355, 17)):
            self.assertEqual(decide(placed, CONNECT_V4, address="192.168.1.1", port=port, protocol=protocol), "refused", port)

    def test_strict_lock_closes_the_home_network(self):
        placed = self.locked(home_network=False)
        self.assertEqual(decide(placed, CONNECT_V4, address="192.168.1.1", port=80), "refused")
        self.assertEqual(decide(placed, CONNECT_V6, address="fe80::1"), "refused")
        # The address of the computer still has to be renewed.
        dhcp = {"port": 67, "local_port": 68, "protocol": 17}
        self.assertEqual(decide(placed, CONNECT_V4, address="255.255.255.255", **dhcp), "allowed")
        self.assertEqual(decide(placed, CONNECT_V4, address="203.0.113.9", **dhcp), "refused")
        neighbor = {"local_port": 135, "port": 0, "protocol": 58}
        self.assertEqual(decide(placed, CONNECT_V6, address="fe80::1", **neighbor), "allowed")

    def test_loopback_works(self):
        placed = self.locked(home_network=False)
        self.assertEqual(decide(placed, CONNECT_V4, address="127.0.0.1", port=19190, loopback=True), "allowed")

    def test_local_proxy_program(self):
        placed = self.locked(local_proxy=BROWSER)
        self.assertEqual(decide(placed, CONNECT_V4, address="198.51.100.1"), "allowed")
        self.assertEqual(decide(placed, CONNECT_V4, address="198.51.100.1", port=53, protocol=17), "refused")

    def test_without_kill_switch_only_ports_are_closed(self):
        placed = self.locked(everything=False, tunnel=True)
        self.assertFalse(set(placed) & set(wfp.BLOCK_SLOTS))
        self.assertEqual(decide(placed, CONNECT_V4, address="203.0.113.5"), "no opinion")
        self.assertEqual(decide(placed, CONNECT_V4, address="203.0.113.5", port=3478, protocol=17), "refused")
        self.assertEqual(decide(placed, CONNECT_V4, address="203.0.113.5", port=3478, protocol=17, luid=LUID), "allowed")
        self.assertEqual(decide(placed, CONNECT_V4, address="8.8.8.8", port=53, protocol=17), "refused")

    def test_slots_do_not_overlap(self):
        plan = LockPlan(cores=(CORE, CORE + "2"), local_proxy=BROWSER, server_ips=tuple(f"198.51.{i // 250}.{i % 250 + 1}" for i in range(450)))
        placed = firewall.build_filters(plan)
        self.assertEqual({slot for slot, item in placed.items() if item.weight == 0}, set(wfp.BLOCK_SLOTS))
        fixed = [slot for slot in placed if slot not in firewall._SERVER_SLOTS]
        self.assertLess(max(fixed), firewall._TUNNEL_SLOTS.start)
        self.assertEqual(sum(slot in firewall._SERVER_SLOTS for slot in placed), 5 * 3)  # this app, and the login and data of IKEv2


@unittest.skipIf(ctypes.windll.shell32.IsUserAnAdmin(), "would change the filters of this computer")
class WithoutAdministratorTest(unittest.TestCase):
    """Windows reads every structure before it checks the rights, so a wrong layout would crash or be reported here."""

    def test_windows_understands_every_filter(self):
        plan = LockPlan(cores=(sys.executable,), server_ips=("203.0.113.5", "2001:db8::5"), local_proxy=sys.executable)
        with wfp.Engine(dynamic=True) as engine:
            self.assertEqual(engine.existing(wfp.BLOCK_SLOTS), set())
            for slot, item in firewall.build_filters(plan).items():
                with self.assertRaises(wfp.WfpError) as caught:
                    engine._add(slot, item, persistent=False)
                self.assertTrue(caught.exception.is_denied, f"{item.name}: {caught.exception}")

    def test_lock_reports_a_clear_error(self):
        with self.assertRaises(firewall.ConnectError) as caught:
            firewall.lock(LockPlan(cores=(sys.executable,)))
        self.assertEqual(caught.exception.code, "firewall_failed")
        self.assertFalse(wfp.is_locked())


if __name__ == "__main__":
    unittest.main()
