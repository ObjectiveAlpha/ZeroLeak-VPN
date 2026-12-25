"""The tests of servers: healthy ones must pass, dead and filtered ones must not."""

from __future__ import annotations

import time
import unittest
from contextlib import contextmanager
from pathlib import Path
from unittest import mock

import psutil

import tests  # noqa: F401  (redirects all paths to a temporary folder)
from tests.fake_servers import Proxy, closes, cut_after, file, refuses, silent, slow
from zeroleak import paths
from zeroleak.constants import TUN_NAME
from zeroleak.core.links import link_of, new_server_entry, parse_link
from zeroleak.network import download, probes
from zeroleak.system import uplink
from zeroleak.system.uplink import Uplink

FIRST, SECOND, THIRD = (host for host, _ in download._SOURCES)
REAL_CORE = Path(__file__).resolve().parent.parent / "ZeroLeak_Core" / "sing-box.exe"


def through(proxy: Proxy, timeout: float = 3.0) -> download.Opener:
    return lambda host: probes.socks5_connect(("127.0.0.1", proxy.port), "", "", (host, 80), timeout)


def entry_of(uri: str) -> dict:
    return new_server_entry(uri, parse_link(uri), "Manual")


class DownloadTest(unittest.TestCase):
    def setUp(self) -> None:
        patience = mock.patch.object(download, "_PATIENCE", 0.3)
        patience.start()
        self.addCleanup(patience.stop)

    def measure(self, first, second=None, third=None, *, timeout: float = 2.0, size: int = download.TEST_BYTES) -> dict:
        sites = {name: kind for name, kind in ((FIRST, first), (SECOND, second), (THIRD, third)) if kind}
        with Proxy(sites) as proxy:
            result = download.measure(through(proxy), size, timeout)
            self.asked = proxy.asked
        return result

    def test_healthy_server(self) -> None:
        result = self.measure(file(download.TEST_BYTES), file(download.TEST_BYTES))
        self.assertTrue(result["ok"])
        self.assertEqual(result["bytes"], download.TEST_BYTES)
        self.assertGreater(result["kbps"], 0)
        self.assertEqual(self.asked, [FIRST], "one source is enough")

    def test_first_source_refuses(self) -> None:
        for status in (403, 404, 429, 503):
            result = self.measure(refuses(status), file(download.TEST_BYTES))
            self.assertTrue(result["ok"] and result["kbps"] > 0, status)

    def test_server_behind_cloudflare_cannot_reach_cloudflare(self) -> None:
        started = time.monotonic()
        result = self.measure(closes, file(download.TEST_BYTES))
        self.assertTrue(result["ok"] and result["kbps"] > 0)
        self.assertLess(time.monotonic() - started, 1.0, "the next source must start at once")

    def test_all_sources_refuse(self) -> None:
        result = self.measure(refuses(429), refuses(403), refuses(404))
        self.assertTrue(result["ok"], "the answers came through the server")
        self.assertEqual(result["kbps"], download.UNKNOWN_SPEED)

    def test_dead_server(self) -> None:
        self.assertFalse(self.measure(silent, silent, silent, timeout=1.2)["ok"])
        self.assertEqual(self.asked, [FIRST, SECOND, THIRD])
        self.assertFalse(self.measure(closes, closes, closes)["ok"])
        self.assertFalse(self.measure(None)["ok"])

    def test_filter_that_cuts_after_some_bytes(self) -> None:
        self.assertFalse(self.measure(cut_after(4000), cut_after(4000), cut_after(4000))["ok"])
        self.assertFalse(self.measure(refuses(429), cut_after(4000), closes)["ok"], "a short error page proves nothing here")

    def test_silent_source_does_not_stop_the_test(self) -> None:
        result = self.measure(silent, file(download.TEST_BYTES))
        self.assertTrue(result["ok"])
        self.assertLess(result["elapsed_ms"], 300, "the time of the silent source must not count")

    def test_slow_download_has_no_competition(self) -> None:
        result = self.measure(slow(download.TEST_BYTES, 10_240, 0.08), file(download.TEST_BYTES), timeout=4.0)
        self.assertTrue(result["ok"])
        self.assertEqual(self.asked, [FIRST], "a second download would halve the measured speed")

    def test_enough_arrived_before_the_time_was_over(self) -> None:
        result = self.measure(slow(download.TEST_BYTES, 10_240, 0.3), timeout=1.2)
        self.assertTrue(result["ok"], "a slow server is still a working server")
        self.assertLess(result["bytes"], download.TEST_BYTES)


class ServerTest(unittest.TestCase):
    """Servers that need a core are tested through a proxy that stands in for it."""

    HYSTERIA = "hy2://secret@203.0.113.9:443?sni=example.com#QUIC"

    def through_core(self, proxy: Proxy):
        @contextmanager
        def core(outbound, on_start=None):
            self.outbound = outbound
            yield proxy.port

        return mock.patch.object(probes, "temporary_core", core)

    def test_socks5(self) -> None:
        with Proxy({"1.1.1.1": closes, FIRST: file(download.TEST_BYTES)}, login=("user", "pass")) as proxy:
            good = entry_of(f"socks5://user:pass@127.0.0.1:{proxy.port}#Good")
            wrong = entry_of(f"socks5://user:other@127.0.0.1:{proxy.port}#Wrong")
            self.assertGreater(probes.server_latency(good), 0)
            self.assertEqual(probes.server_latency(wrong), 0)
            tactic = probes.STANDARD
            self.assertTrue(probes.server_speed(good, version=(1, 14), tactic=tactic, timeout=3)["ok"])
            self.assertFalse(probes.server_speed(wrong, version=(1, 14), tactic=tactic, timeout=1)["ok"])

    def test_quic_servers_get_a_real_ping(self) -> None:
        with Proxy({"cp.cloudflare.com": refuses(204)}) as proxy, self.through_core(proxy):
            self.assertGreater(probes.server_latency(entry_of(self.HYSTERIA)), 0)
            self.assertEqual(self.outbound["type"], "hysteria2")
            self.assertEqual(self.outbound["server"], "203.0.113.9")
        with Proxy({}) as proxy, self.through_core(proxy):
            self.assertEqual(probes.server_latency(entry_of(self.HYSTERIA)), 0)

    def test_delay_with_a_server_that_cannot_reach_cloudflare(self) -> None:
        with Proxy({"cp.cloudflare.com": closes, "www.gstatic.com": refuses(204)}) as proxy:
            self.assertGreater(probes.proxy_delay(proxy.port), 0)
        with Proxy({"cp.cloudflare.com": silent, "www.gstatic.com": refuses(204)}) as proxy:
            started = time.monotonic()
            self.assertEqual(probes.proxy_delay(proxy.port, 0.6), 0)
            self.assertLess(time.monotonic() - started, 1.5, "a dead server must not cost the double time")

    def test_exit_from_the_second_service(self) -> None:
        answers = {"ip-api.com": (429, b""), "ipwho.is": (200, b'{"success":true,"ip":"198.51.100.7","country_code":"DK"}')}

        def http_via(port, host, path, timeout, *, secure=False):
            self.assertEqual(secure, host == "ipwho.is")
            return answers[host]

        with Proxy({}) as proxy, self.through_core(proxy), mock.patch.object(probes, "http_via", http_via):
            self.assertEqual(probes.exit_through({})["country_code"], "DK")

    def test_missing_core_is_no_crash(self) -> None:
        self.assertEqual(probes.outbound_works({"type": "vless"}), 0)
        self.assertEqual(probes.server_latency(entry_of(self.HYSTERIA)), 0)


@unittest.skipUnless(REAL_CORE.exists(), "sing-box.exe is not in ZeroLeak_Core")
class RealCoreTest(unittest.TestCase):
    """The real core between this app and a proxy on this computer. Nothing leaves the computer."""

    def test_traffic_passes_and_the_core_ends(self) -> None:
        started: list = []
        with Proxy({"cp.cloudflare.com": refuses(204), FIRST: file(download.TEST_BYTES)}) as proxy, mock.patch.object(probes, "SINGBOX_EXE", REAL_CORE):
            outbound = {"type": "socks", "tag": "proxy-out", "server": "127.0.0.1", "server_port": proxy.port, "version": "5"}
            with probes.temporary_core(outbound, started.append) as port:
                self.assertGreater(probes.proxy_delay(port), 0)
                self.assertGreater(download.measure(probes._through(port, 5.0))["kbps"], 0)
            self.assertGreater(probes.outbound_works(outbound), 0)
        self.assertIsNotNone(started[0].poll(), "the core must not stay behind")
        self.assertEqual(list(paths.DATA_DIR.glob("probe_*.json")), [], "its configuration contains the login of the server")


class WayAroundTheTunnelTest(unittest.TestCase):
    def source(self, address: str, *, tunnel: bool, adapter: Uplink | None):
        with (
            mock.patch.object(psutil, "net_if_stats", lambda: {TUN_NAME: object()} if tunnel else {}),
            mock.patch.object(uplink, "find", lambda: adapter),
        ):
            return probes._around_tunnel(address)

    def test_only_public_servers_while_connected(self) -> None:
        wifi = Uplink("Wi-Fi", "192.168.1.20")
        self.assertEqual(self.source("8.8.8.8", tunnel=True, adapter=wifi), ("192.168.1.20", 0))
        self.assertIsNone(self.source("8.8.8.8", tunnel=False, adapter=wifi))
        self.assertIsNone(self.source("127.0.0.1", tunnel=True, adapter=wifi))
        self.assertIsNone(self.source("192.168.1.5", tunnel=True, adapter=wifi))
        self.assertIsNone(self.source("8.8.8.8", tunnel=True, adapter=None))

    def test_udp_servers_are_recognised(self) -> None:
        self.assertTrue(link_of(entry_of(ServerTest.HYSTERIA)).uses_udp)
        self.assertFalse(link_of(entry_of("vless://11111111-1111-4111-8111-000000000001@203.0.113.1:443?security=tls")).uses_udp)


if __name__ == "__main__":
    unittest.main()
