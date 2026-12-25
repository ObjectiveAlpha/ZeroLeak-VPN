"""XHTTP servers: from the link to the configuration of Xray."""

from __future__ import annotations

import base64
import json
import subprocess
import unittest
from pathlib import Path
from urllib.parse import quote

import tests  # noqa: F401  (redirects all paths to a temporary folder)
from zeroleak.core import xray
from zeroleak.core.config import PROXY_TAG, prepare_outbound
from zeroleak.core.links import classify_input, parse_link
from zeroleak.core.strength import weakness_of
from zeroleak.core.tactics import ALL_TACTICS, STANDARD, manual, suitable

USER = "11111111-1111-4111-8111-000000000001"
PUBLIC, OTHER = "8.8.4.4", "8.8.8.8"  # must be public for Python too, nothing is contacted there
KEY = "x" * 43
TLS = f"vless://{USER}@cdn.example.com:443?type=xhttp&security=tls&sni=site.example.com&host=site.example.com&path=%2Fabc&fp=chrome&alpn=h2&allowInsecure=1"
REALITY = f"vless://{USER}@{PUBLIC}:443?type=xhttp&security=reality&sni=www.example.org&pbk={KEY}&sid=ab12&spx=%2F&mode=stream-up&flow=xtls-rprx-vision"
ENCRYPTION = "mlkem768x25519plus.native.0rtt." + "A" * 43
REAL_XRAY = Path(__file__).resolve().parent.parent / "ZeroLeak_Core" / "xray.exe"


def config_of(uri: str, tactic=STANDARD, **options) -> dict:
    link = parse_link(uri)
    outbound = prepare_outbound(link.outbound, version=(1, 14), tactic=tactic, server_ip=PUBLIC)
    return xray.build_config(outbound, port=19290, **{"adapter": "Wi-Fi", "password": "secret", **options})


def stream_of(uri: str, tactic=STANDARD, **options) -> dict:
    return config_of(uri, tactic, **options)["outbounds"][0]["streamSettings"]


class LinkTest(unittest.TestCase):
    def test_tls_link(self) -> None:
        link = parse_link(TLS)
        self.assertTrue(xray.needed_for(link.outbound))
        self.assertEqual(link.detail, "XHTTP + TLS")
        self.assertNotIn("insecure", link.outbound["tls"], "Xray checks the certificate in any case")
        self.assertEqual(weakness_of(link), "")
        self.assertFalse(link.uses_udp)

    def test_other_transports_stay_with_sing_box(self) -> None:
        for kind in ("tcp", "ws", "grpc", "httpupgrade"):
            link = parse_link(f"vless://{USER}@{PUBLIC}:443?type={kind}&security=tls&encryption=none")
            self.assertFalse(xray.needed_for(link.outbound), kind)

    def test_links_that_can_never_work_say_why(self) -> None:
        cases = {
            f"vless://{USER}@{PUBLIC}:80?type=xhttp&security=none": "not encrypted",
            f"vless://{USER}@{PUBLIC}:443?type=xhttp&security=tls&extra=%7Bbroken": "damaged",
            f"vless://{USER}@{PUBLIC}:443?type=kcp": "not supported",
            f"vless://{USER}@{PUBLIC}:443?type=tcp&security=tls&encryption={ENCRYPTION}": "VLESS encryption",
            f"vless://{USER}@{PUBLIC}:443?type=xhttp&security=reality&sni=a.b": "public key",
        }
        for uri, reason in cases.items():
            with self.assertRaises(ValueError) as caught:
                parse_link(uri)
            self.assertIn(reason, str(caught.exception))

    def test_unencrypted_server_in_the_own_network(self) -> None:
        self.assertTrue(xray.needed_for(parse_link(f"vless://{USER}@192.168.1.5:8080?type=xhttp").outbound))

    def test_subscription_keeps_xhttp_servers(self) -> None:
        plain = f"vless://{USER}@{PUBLIC}:443?security=tls#A"
        self.assertEqual(len(classify_input("\n".join((plain, TLS, REALITY))).links), 3)

    def test_vision_flow_of_sing_box(self) -> None:
        link = parse_link(f"vless://{USER}@{PUBLIC}:443?security=tls&flow=xtls-rprx-vision-udp443")
        self.assertEqual(link.outbound["flow"], "xtls-rprx-vision")


class TacticTest(unittest.TestCase):
    def test_xhttp_bundles_by_itself(self) -> None:
        outbound = parse_link(TLS).outbound
        self.assertEqual([t.id for t in suitable(outbound, (1, 14))], ["standard", "record", "fragment", "disguise"])
        prepared = prepare_outbound(outbound, version=(1, 14), tactic=manual(False, True))
        self.assertNotIn("multiplex", prepared)

    def test_http3_has_nothing_to_split(self) -> None:
        link = parse_link(TLS.replace("alpn=h2", "alpn=h3"))
        self.assertTrue(link.uses_udp)
        self.assertEqual(suitable(link.outbound, (1, 14)), [STANDARD])
        self.assertFalse(parse_link(TLS.replace("alpn=h2", "alpn=h3%2Ch2")).uses_udp)


class ConfigTest(unittest.TestCase):
    def test_tls(self) -> None:
        config = config_of(TLS)
        server = config["outbounds"][0]
        self.assertEqual(server["settings"], {"address": PUBLIC, "port": 443, "id": USER, "encryption": "none"})
        stream = server["streamSettings"]
        self.assertEqual(stream["security"], "tls")
        self.assertEqual(stream["tlsSettings"], {"serverName": "site.example.com", "fingerprint": "chrome", "alpn": ["h2"]})
        self.assertEqual(stream["xhttpSettings"], {"path": "/abc", "host": "site.example.com", "mode": "auto"})
        self.assertEqual(stream["sockopt"], {"interface": "Wi-Fi"}, "the socket must not run into the tunnel")
        self.assertNotIn("finalmask", stream)

    def test_listens_only_here_and_with_a_password(self) -> None:
        inbound = config_of(TLS)["inbounds"][0]
        self.assertEqual((inbound["listen"], inbound["port"], inbound["protocol"]), ("127.0.0.1", 19290, "socks"))
        self.assertEqual(inbound["settings"]["accounts"], [{"user": "zeroleak", "pass": "secret"}])
        self.assertTrue(inbound["settings"]["udp"])
        front = xray.front(19290, "secret")
        self.assertEqual((front["tag"], front["server"], front["password"]), (PROXY_TAG, "127.0.0.1", "secret"))
        self.assertEqual(config_of(TLS, password="")["inbounds"][0]["settings"]["auth"], "noauth")

    def test_reality(self) -> None:
        stream = stream_of(REALITY)
        self.assertEqual(stream["security"], "reality")
        self.assertEqual(
            stream["realitySettings"],
            {"serverName": "www.example.org", "fingerprint": "chrome", "publicKey": KEY, "shortId": "ab12", "spiderX": "/"},
        )
        self.assertEqual(stream["xhttpSettings"]["mode"], "stream-up")
        self.assertNotIn("flow", config_of(REALITY)["outbounds"][0]["settings"], "Vision needs a direct TLS connection")

    def test_vless_encryption_keeps_the_flow(self) -> None:
        settings = config_of(REALITY + "&encryption=" + ENCRYPTION)["outbounds"][0]["settings"]
        self.assertEqual((settings["encryption"], settings["flow"]), (ENCRYPTION, "xtls-rprx-vision"))
        plain = parse_link(f"vless://{USER}@{PUBLIC}:80?type=xhttp&encryption={ENCRYPTION}")
        self.assertEqual(weakness_of(plain), "")

    def test_host_survives_the_pinned_address(self) -> None:
        self.assertEqual(stream_of(TLS.replace("&host=site.example.com", ""))["xhttpSettings"]["host"], "site.example.com")

    def test_vmess_and_trojan(self) -> None:
        data = {"add": "cdn.example.com", "port": "443", "id": USER, "net": "xhttp", "type": "packet-up", "tls": "tls", "path": "/v",
                "sni": "a.example.com", "scy": "none", "extra": {"xPaddingBytes": "100-1000"}}  # fmt: skip
        vmess = "vmess://" + base64.b64encode(json.dumps(data).encode()).decode()
        server = config_of(vmess)["outbounds"][0]
        self.assertEqual(server["protocol"], "vmess")
        self.assertEqual(server["settings"]["security"], "auto", "Xray refuses 'none'")
        self.assertEqual(server["streamSettings"]["xhttpSettings"]["mode"], "packet-up")
        self.assertEqual(server["streamSettings"]["xhttpSettings"]["extra"], {"xPaddingBytes": "100-1000"})
        trojan = config_of("trojan://pass@cdn.example.com:443?type=xhttp&sni=a.example.com")["outbounds"][0]
        self.assertEqual(trojan["settings"], {"address": PUBLIC, "port": 443, "password": "pass"})

    def test_tactics_are_translated(self) -> None:
        by_id = {tactic.id: tactic for tactic in ALL_TACTICS}
        records = stream_of(TLS, by_id["record"])["finalmask"]["tcp"][0]
        self.assertEqual((records["type"], records["settings"]["packets"], records["settings"]["delay"]), ("fragment", "tlshello", 0))
        self.assertEqual(stream_of(TLS, by_id["fragment"])["finalmask"]["tcp"][0]["settings"]["packets"], "1-1")
        self.assertEqual(stream_of(TLS, by_id["disguise"])["tlsSettings"]["fingerprint"], "firefox")

    def test_second_address_is_looked_up_before_the_tunnel_exists(self) -> None:
        way = {"address": "down.example.com", "port": 443, "network": "xhttp", "security": "tls",
               "tlsSettings": {"allowInsecure": True}, "xhttpSettings": {"path": "/abc"}}  # fmt: skip
        uri = TLS + "&extra=" + quote(json.dumps({"downloadSettings": way}))
        asked: list[str] = []
        stream = stream_of(uri, resolve=lambda host: asked.append(host) or OTHER)
        second = stream["xhttpSettings"]["extra"]["downloadSettings"]
        self.assertEqual(asked, ["down.example.com"])
        self.assertEqual(second["address"], OTHER)
        self.assertEqual(second["tlsSettings"], {"serverName": "down.example.com"})
        self.assertEqual(second["sockopt"], {"interface": "Wi-Fi"})
        self.assertEqual(parse_link(uri).outbound["transport"]["extra"]["downloadSettings"], way, "the link itself stays as it is")

    def test_local_server_is_not_tied_to_the_adapter(self) -> None:
        link = parse_link(f"vless://{USER}@127.0.0.1:8080?type=xhttp")
        config = xray.build_config(link.outbound, port=1, adapter="Wi-Fi")
        self.assertNotIn("sockopt", config["outbounds"][0]["streamSettings"])


@unittest.skipUnless(REAL_XRAY.exists(), "xray.exe is not in ZeroLeak_Core")
class RealXrayTest(unittest.TestCase):
    """Xray itself reads the configurations. Nothing is started and no connection is opened."""

    def test_accepts_every_variant(self) -> None:
        public_key = "SbVKOEMjK0sIlbwg4akyBg5mL5KZwwB-ed4eEE7YnRc"
        for uri in (TLS, TLS.replace("alpn=h2", "alpn=h3"), REALITY.replace(KEY, public_key)):
            for tactic in suitable(parse_link(uri).outbound, (1, 14)):
                command = [str(REAL_XRAY), "run", "-test", "-c", "stdin:"]
                result = subprocess.run(command, input=json.dumps(config_of(uri, tactic)), capture_output=True, text=True, timeout=30)
                self.assertEqual(result.returncode, 0, f"{tactic.id}: {result.stdout[-400:]}")


if __name__ == "__main__":
    unittest.main()
