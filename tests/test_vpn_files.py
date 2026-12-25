"""WireGuard and OpenVPN: from the file or link to the configuration of the core."""

from __future__ import annotations

import base64
import json
import subprocess
import unittest
from pathlib import Path
from unittest import mock

import tests
from tests.fake_windows import link
from zeroleak import logs, paths
from zeroleak.core import config_files, openvpn
from zeroleak.core.config import PROXY_TAG, TunnelOptions, build_probe_config, build_tunnel_config, prepare_outbound
from zeroleak.core.links import classify_input, parse_link
from zeroleak.core.strength import weakness_of
from zeroleak.core.tactics import ALL_TACTICS, STANDARD, suitable
from zeroleak.errors import UserError
from zeroleak.events import EventHub
from zeroleak.network import probes
from zeroleak.services.selection import TacticFinder
from zeroleak.services.servers import ServerStore
from zeroleak.services.settings import SettingsStore

REAL_CORE = Path(__file__).resolve().parent.parent / "ZeroLeak_Core" / "sing-box.exe"


def key(number: int) -> str:
    return base64.b64encode(bytes([number, 0xFB, 0xFF] + [number] * 29)).decode()  # contains "+" and "/"


WG = f"""[Interface]
# made by a panel, see https://panel.example.com
PrivateKey = {key(1)}
Address = 10.2.0.2/32
Address = fd00::2/128
DNS = 10.2.0.1

[Peer]
# NL-FREE#12
PublicKey = {key(2)}
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = nl.example.com:51820  # port
"""
PEM = "-----BEGIN {0}-----\nMIIB\n-----END {0}-----"
STATIC = "-----BEGIN OpenVPN Static key V1-----\n" + "\n".join(["0123456789abcdef" * 2] * 16) + "\n-----END OpenVPN Static key V1-----"
OVPN = f"""# https://provider.example.com/help
client
dev tun
proto udp
remote nl.example.com 1194
remote-cert-tls server
cipher AES-256-CBC
auth sha512
key-direction 1
<ca>
Certificate:
    Data: text before the certificate
{PEM.format("CERTIFICATE")}
</ca>
<tls-auth>
#
# 2048 bit OpenVPN static key
#
{STATIC}
</tls-auth>
"""
WITH_LOGIN = OVPN + "auth-user-pass\n"


def only(text: str):
    pasted = classify_input(text)
    assert len(pasted.links) == 1, pasted.message
    return pasted.links[0][1]


class WireGuardTest(unittest.TestCase):
    def test_file(self) -> None:
        for text in (WG, WG.replace("\n", "\r\n"), base64.b64encode(WG.encode()).decode()):
            server = only(text)
            self.assertEqual((server.protocol, server.server, server.port, server.remark), ("WireGuard", "nl.example.com", 51820, "NL-FREE#12"))
            self.assertEqual(server.outbound["address"], ["10.2.0.2/32", "fd00::2/128"])
            self.assertEqual((server.outbound["private_key"], server.outbound["peers"][0]["public_key"]), (key(1), key(2)))
            self.assertTrue(server.uses_udp)
            self.assertEqual(weakness_of(server), "")
            self.assertEqual(suitable(server.outbound, (1, 14)), [STANDARD])

    def test_links_of_other_apps(self) -> None:
        from urllib.parse import quote

        private, public = quote(key(1), safe=""), quote(key(2), safe="")
        for uri in (
            f"wireguard://{private}@[2001:db8::1]:2408?address=172.16.0.2%2F32&publickey={public}&reserved=1%2C2%2C3&mtu=1280#WARP",
            f"wireguard://{key(1)}@[2001:db8::1]:2408/?address=172.16.0.2&publicKey={key(2)}&reserved=AQID&mtu=1280#WARP",
            f"wg://[2001:db8::1]:2408?privateKey={key(1)}&publicKey={key(2)}&ip=172.16.0.2&reserved=1,2,3&mtu=1280#WARP",
        ):
            server = parse_link(uri)
            self.assertEqual((server.server, server.port, server.remark, server.detail), ("2001:db8::1", 2408, "WARP", "WARP"))
            self.assertEqual((server.outbound["private_key"], server.outbound["peers"][0]["public_key"]), (key(1), key(2)))
            self.assertEqual(server.outbound["peers"][0]["reserved"], [1, 2, 3])
            self.assertEqual((server.outbound["address"], server.outbound["mtu"]), (["172.16.0.2/32"], 1280))

    def test_several_peers_and_files(self) -> None:
        office = f"[Peer]\nPublicKey = {key(3)}\nAllowedIPs = 10.0.0.0/8\nEndpoint = office.example.com:1\n"
        two = WG.replace("[Peer]", office + "[Peer]")
        self.assertEqual(only(two).server, "nl.example.com")
        self.assertEqual(len(classify_input(WG + WG.replace("nl.", "de.")).links), 2)

    def test_files_that_cannot_work_say_why(self) -> None:
        cases = {
            WG.replace(key(1), "abc"): "private key",
            WG.replace("nl.example.com:51820", ""): "Endpoint",
            WG.replace("0.0.0.0/0, ::/0", "10.0.0.0/8"): "private network",
            WG.split("[Peer]")[0]: "[Peer]",
            WG.replace("DNS", "Jc = 4\nS1 = 20\nH1 = 55\nDNS"): "AmneziaWG",
            WG.replace("10.2.0.2/32", "fd00::3"): "IPv4",
        }
        for text, reason in cases.items():
            pasted = classify_input(text)
            self.assertEqual(pasted.kind, "invalid", reason)
            self.assertIn(reason, pasted.message)
        self.assertEqual(only(WG.replace("DNS", "Jc = 4\nH1 = 1\nDNS")).protocol, "WireGuard", "junk packets alone are harmless")


class OpenVpnTest(unittest.TestCase):
    def test_file(self) -> None:
        for text in (OVPN, OVPN.replace("\n", "\r\n")):
            server = only(text)
            self.assertEqual((server.protocol, server.server, server.port, server.detail), ("OpenVPN", "nl.example.com", 1194, "UDP"))
            tls = server.outbound["tls"]
            self.assertEqual(tls["certificate"], PEM.format("CERTIFICATE").splitlines())
            self.assertEqual((tls["control_wrap"]["type"], tls["control_wrap"]["direction"]), ("tls_auth", "client"))
            self.assertIn("AES-256-CBC", server.outbound["data_ciphers"])
            self.assertEqual(server.outbound["auth"], "SHA512")
            self.assertEqual(weakness_of(server), "")

    def test_login(self) -> None:
        self.assertTrue(classify_input(WITH_LOGIN).needs_login)
        filled = openvpn.with_login(WITH_LOGIN, "ali", ' p#"1 ')
        self.assertFalse(classify_input(filled).needs_login)
        self.assertEqual((only(filled).outbound["username"], only(filled).outbound["password"]), ("ali", ' p#"1 '))
        self.assertEqual(openvpn.split_login(openvpn.with_login(filled, "reza", "2"))[1:], ("reza", "2"))
        self.assertTrue(classify_input(openvpn.split_login(filled)[0]).needs_login)

    def test_ports_stay_together_and_servers_are_separate(self) -> None:
        many = OVPN.replace("remote nl.example.com 1194", "remote nl.example.com 1194\nremote nl.example.com 443 tcp\nremote de.example.com 80")
        servers = [server for _, server in classify_input(many).links]
        self.assertEqual([s.server for s in servers], ["nl.example.com", "de.example.com"])
        self.assertEqual([r["network"] for r in servers[0].outbound["servers"]], ["udp", "tcp"])
        pinned = prepare_outbound(servers[0].outbound, version=(1, 14), tactic=STANDARD, server_ip="8.8.8.8")
        self.assertEqual({r["server"] for r in pinned["servers"]}, {"8.8.8.8"})
        blocks = OVPN.replace("remote nl.example.com 1194", "<connection>\nremote a.example.com 443 tcp\n</connection>\n<connection>\nremote b.example.com 53\n</connection>")
        self.assertEqual([(s.server, s.uses_udp) for _, s in classify_input(blocks).links], [("a.example.com", False), ("b.example.com", True)])

    def test_files_that_cannot_work_say_why(self) -> None:
        for extra, reason in {
            "http-proxy 1.2.3.4 80": "HTTP proxy",
            "dev tap": "TAP",
            "cert client.crt\nkey client.key": "client.crt",
            f"<key>\n{PEM.format('PRIVATE KEY')}\n</key>": "one half",
            'static-challenge "Code" 1': "new code",
        }.items():
            pasted = classify_input(OVPN + extra + "\n")
            self.assertEqual(pasted.kind, "invalid", reason)
            self.assertIn(reason, pasted.message)
        self.assertIn("OpenVPN app", classify_input("openvpn://import-profile/https://a.example.com/x").message)

    def test_weak_servers(self) -> None:
        self.assertIn("recognize", weakness_of(only(OVPN.replace("remote-cert-tls server", ""))))
        self.assertIn("not safe", weakness_of(only(OVPN.replace("AES-256-CBC", "BF-CBC"))))

    def test_certificates_next_to_the_file(self) -> None:
        folder = paths.DATA_DIR / "files" / "inner"
        folder.mkdir(parents=True, exist_ok=True)
        self.addCleanup(tests.empty, paths.DATA_DIR)
        for name in ("ca.crt", "../outside.crt"):
            (folder / name).write_text(PEM.format("CERTIFICATE"), encoding="utf-8")
        head = "client\ndev tun\nremote 8.8.8.8 443\n"
        (folder / "home.ovpn").write_text(head + "ca ca.crt\n", encoding="utf-8-sig")
        chosen = config_files.read(folder / "home.ovpn")
        self.assertEqual((chosen["name"], only(chosen["text"]).server), ("home", "8.8.8.8"))
        for foreign in ("../outside.crt", (folder.parent / "outside.crt").as_posix()):
            (folder / "bad.ovpn").write_text(f"{head}ca {foreign}\n", encoding="utf-8")
            self.assertNotIn("BEGIN", config_files.read(folder / "bad.ovpn")["text"], "other folders are none of its business")


class CoreTest(unittest.TestCase):
    def configs(self):
        for text in (WG, openvpn.with_login(WITH_LOGIN, "a", "b")):
            outbound = prepare_outbound(only(text).outbound, version=(1, 14), tactic=ALL_TACTICS[2], server_ip="8.8.8.8")
            yield outbound, build_tunnel_config(outbound, TunnelOptions((1, 14), 1400, 19999, "x")), build_probe_config(outbound, 19998)

    def test_they_are_endpoints(self) -> None:
        for outbound, tunnel, probe in self.configs():
            self.assertNotIn("example.com", json.dumps(outbound))
            for config in (tunnel, probe):
                self.assertEqual([e["tag"] for e in config["endpoints"]], [PROXY_TAG])
                self.assertEqual(config["route"]["final"], PROXY_TAG)
                self.assertEqual(config["dns"]["servers"][0]["detour"], PROXY_TAG)
                self.assertNotIn(PROXY_TAG, [o["tag"] for o in config["outbounds"]])

    def test_an_old_core_is_named_as_the_reason(self) -> None:
        with self.assertRaisesRegex(ValueError, "too old"):
            prepare_outbound(only(OVPN).outbound, version=(1, 13), tactic=STANDARD)

    def test_waiting_for_the_login(self) -> None:
        proc = mock.Mock(**{"poll.return_value": None})
        with mock.patch.object(probes, "proxy_delay", side_effect=[0, 0, 80]) as delay:
            probes._wait_for_login(proc, 1)
        self.assertEqual(delay.call_count, 3)
        with mock.patch.object(probes, "proxy_delay", return_value=0), mock.patch.object(probes, "LOGIN_PATIENCE", 0.3):
            with self.assertRaises(OSError):
                probes._wait_for_login(proc, 1)

    @unittest.skipUnless(REAL_CORE.exists(), "needs the core")
    def test_the_real_core_accepts_wireguard(self) -> None:
        _, tunnel, _ = next(iter(self.configs()))
        result = subprocess.run([REAL_CORE, "check", "-c", "stdin"], input=json.dumps(tunnel).encode(), capture_output=True, timeout=20)
        self.assertEqual(result.returncode, 0, result.stderr)


class StoreTest(unittest.TestCase):
    def setUp(self) -> None:
        tests.empty(paths.DATA_DIR)
        settings = SettingsStore()
        self.store = ServerStore(settings, TacticFinder(settings), EventHub())

    def test_openvpn_with_login(self) -> None:
        with self.assertRaises(UserError):
            self.store.save_text(WITH_LOGIN, "Home")
        added = self.store.save_text(WITH_LOGIN, "Home", login=("ali", "secret1"))["first_id"]
        form = self.store.edit_form(added)
        self.assertEqual((form["username"], form["password"], form["name"]), ("ali", "secret1", "Home"))
        self.assertNotIn("secret1", form["text"])
        self.store.save_text(form["text"], "Home", added, login=("ali", "secret2"))
        self.assertEqual(self.store.require_core(self.store.get(added)).outbound["password"], "secret2")
        text, count = self.store.for_clipboard([added])
        self.assertEqual((count, only(text).outbound["password"]), (1, "secret2"))
        self.store.save_text(link(1), "")
        text, count = self.store.for_clipboard([])
        self.assertEqual((count, len(classify_input(text).links)), (2, 2))

    def test_logs_hide_keys(self) -> None:
        added = self.store.save_text(WG, "")["first_id"]
        uri = self.store.get(added)["uri"]
        outbounds = [only(WG).outbound, only(openvpn.with_login(WITH_LOGIN, "ali", "secret1")).outbound]
        for indent in (None, 2):
            hidden = logs.redact(uri + json.dumps(outbounds, indent=indent) + OVPN)
            for secret in (key(1), "secret1", "0123456789abcdef"):
                self.assertNotIn(secret, hidden)


if __name__ == "__main__":
    unittest.main()
