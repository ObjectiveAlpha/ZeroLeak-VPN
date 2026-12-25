"""HTTP proxy, NaiveProxy, AnyTLS, ShadowTLS, Hysteria 1, SSH, Snell, OpenConnect, Tailscale and IKEv2."""

from __future__ import annotations

import base64
import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import mock

import tests
from zeroleak import logs, paths
from zeroleak.core import more_links
from zeroleak.core.config import TunnelOptions, build_probe_config, build_tunnel_config, prepare_outbound
from zeroleak.core.links import classify_input
from zeroleak.core.strength import weakness_of
from zeroleak.core.tactics import STANDARD
from zeroleak.errors import UserError
from zeroleak.events import EventHub
from zeroleak.services.selection import TacticFinder
from zeroleak.services.servers import ServerStore
from zeroleak.services.settings import SettingsStore
from zeroleak.system import ikev2

KEY = "-----BEGIN OPENSSH PRIVATE KEY-----\nab+c/d==\n-----END OPENSSH PRIVATE KEY-----"
FORMS = {
    "http-proxy": {"host": "a.example", "port": "8080", "username": "u@x", "password": "p:/?#", "tls": "1", "sni": "b.example"},
    "ikev2": {"host": "a.example", "username": "ali", "password": "p@ss word"},
    "openconnect": {"host": "a.example", "port": "8443", "username": "ali", "password": "x", "flavor": "gp", "group": "All staff"},
    "ssh": {"host": "2001:db8::1", "username": "root", "private_key": KEY, "host_key": "ssh-ed25519 AA+A/B="},
    "tailscale": {"password": "tskey-auth-abc", "exit_node": "100.64.0.7"},
    "anytls": {"host": "a.example", "password": "a:b"},
    "snell": {"host": "a.example", "port": "6160", "password": "hunter2psk", "version": "4", "obfs": "http"},
}


def outbound(uri: str) -> dict:
    found = classify_input(uri)
    assert len(found.links) == 1, found.message
    return found.links[0][1].outbound


class LinkTest(unittest.TestCase):
    def test_every_form_survives_editing(self) -> None:
        self.assertEqual(FORMS.keys(), more_links.FORMS.keys())
        for kind, form in FORMS.items():
            with self.subTest(kind):
                uri = more_links.build(kind, form)
                more_links.PARSERS[kind](uri)
                shown = more_links.form_of(uri)
                fields = {**shown, **shown["options"]}
                for name, value in form.items():
                    self.assertEqual(str(fields[name]), value, name)
                self.assertEqual(more_links.build(kind, fields), uri)

    def test_incomplete_forms(self) -> None:
        for kind, form in FORMS.items():
            for missing in {"http-proxy": ("host", "port"), "ssh": ("private_key",), "tailscale": ("password", "exit_node")}.get(kind, ("host", "password")):
                with self.subTest(f"{kind} without {missing}"), self.assertRaises(ValueError):
                    more_links.PARSERS[kind](more_links.build(kind, {**form, missing: ""}))

    def test_shadowtls(self) -> None:
        login = base64.urlsafe_b64encode(b"aes-128-gcm:secret").decode()
        options = base64.b64encode(json.dumps({"version": "3", "password": "tls", "host": "www.example.com"}).encode()).decode()
        for query in ("plugin=shadow-tls%3Bhost%3Dwww.example.com%3Bpassword%3Dtls%3Bv3", f"shadow-tls={options}"):
            found = outbound(f"ss://{login}@203.0.113.5:443?{query}#A")
            self.assertEqual((found["via"]["version"], found["via"]["password"]), (3, "tls"))
            parts = build_probe_config(prepare_outbound(found, version=(1, 14), tactic=STANDARD, server_ip="203.0.113.5"), 1080)["outbounds"]
            self.assertEqual((parts[0]["detour"], parts[1]["tag"], parts[1]["type"]), ("via", "via", "shadowtls"))

    def test_unprotected_kinds_are_named(self) -> None:
        for kind, form, weak in (("http-proxy", {"tls": ""}, True), ("http-proxy", {}, False), ("ssh", {"host_key": ""}, True), ("ssh", {}, False), ("anytls", {"insecure": "1"}, True)):
            uri = more_links.build(kind, {**FORMS[kind], **form})
            self.assertEqual(bool(weakness_of(more_links.PARSERS[kind](uri))), weak, uri)

    def test_logs_hide_the_logins(self) -> None:
        for kind, form in FORMS.items():
            uri = more_links.build(kind, form)
            text = logs.redact(uri + " " + json.dumps(more_links.PARSERS[kind](uri).outbound))
            for name in ("password", "private_key"):
                if len(secret := form.get(name, "")) > 2:
                    self.assertNotIn(secret.splitlines()[-2 if name == "private_key" else 0], text, kind)

    def test_the_core_learns_the_address_of_the_server(self) -> None:
        for kind in ("openconnect", "tailscale"):
            ready = prepare_outbound(outbound(more_links.build(kind, FORMS[kind])), version=(1, 14), tactic=STANDARD, server_ip="203.0.113.5")
            config = build_tunnel_config(ready, TunnelOptions(version=(1, 14), mtu=1420, clash_port=1, clash_secret="x"))
            names = config["dns"]["servers"][1]
            self.assertEqual((config["endpoints"][0]["domain_resolver"], list(names["predefined"].values())), (names["tag"], [["203.0.113.5"]]))
            self.assertEqual(config["route"]["default_domain_resolver"], config["dns"]["final"], "the core refuses the configuration without it")

    def test_old_core(self) -> None:
        with self.assertRaisesRegex(ValueError, "too old"):
            prepare_outbound(outbound(more_links.build("tailscale", FORMS["tailscale"])), version=(1, 12), tactic=STANDARD, server_ip=None)


class StoreTest(unittest.TestCase):
    def setUp(self) -> None:
        tests.empty(paths.DATA_DIR)
        tests.empty(paths.CORE_DIR)
        settings = SettingsStore()
        self.store = ServerStore(settings, TacticFinder(settings), EventHub())

    def test_typing_in_and_editing(self) -> None:
        added = self.store.save_typed({"kind": "ikev2", "name": "Work", **FORMS["ikev2"]})["first_id"]
        form = self.store.edit_form(added)
        self.assertEqual((form["kind"], form["name"], form["host"], form["password"]), ("ikev2", "Work", "a.example", "p@ss word"))
        self.store.save_typed({**form, "host": "b.example"}, added)
        self.assertEqual(self.store.get(added)["server"], "b.example")
        self.assertEqual(len(self.store.all()), 1)
        socks = self.store.save_typed({"kind": "socks", "host": "127.0.0.1", "port": ""})["first_id"]
        self.assertEqual(self.store.edit_form(socks)["port"], 1080)
        for wrong in ({"kind": "ikev2", "host": "a.example"}, {"kind": "nothing"}, {}):
            with self.assertRaises(UserError):
                self.store.save_typed(wrong)

    def test_naive_needs_its_library(self) -> None:
        added = self.store.save_text("naive+https://ali:secret@a.example#N", "")["first_id"]
        with self.assertRaises(UserError) as caught:
            self.store.require_core(self.store.get(added))
        self.assertEqual(caught.exception.code, "cronet_missing")
        self.assertEqual(self.store.public()["items"][0]["needs"], "cronet")
        paths.CRONET_DLL.touch()
        self.store.require_core(self.store.get(added))


class HostsFileTest(unittest.TestCase):
    def test_other_lines_stay(self) -> None:
        for old in (b"", b"127.0.0.1 localhost", b"# mine\r\n10.0.0.1 nas\r\n"):
            with TemporaryDirectory() as folder, mock.patch.object(ikev2, "_HOSTS", Path(folder) / "hosts"):
                ikev2._HOSTS.write_bytes(old)
                with ikev2._known_address("vpn.example.com", "203.0.113.5"):
                    self.assertIn(b"203.0.113.5 vpn.example.com ", ikev2._HOSTS.read_bytes())
                    self.assertTrue(ikev2._HOSTS.read_bytes().startswith(old))
                self.assertEqual(ikev2._HOSTS.read_bytes().rstrip(), old.rstrip())


if __name__ == "__main__":
    unittest.main()
