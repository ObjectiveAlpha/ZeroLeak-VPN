"""The encrypted server list, and how a readable list gets into it."""

from __future__ import annotations

import json
import unittest
import zipfile
from pathlib import Path
from unittest import mock

import tests
from tests.fake_windows import link
from zeroleak import logs, paths, protect
from zeroleak.core import engine
from zeroleak.events import EventHub
from zeroleak.services import servers
from zeroleak.services.selection import TacticFinder
from zeroleak.services.servers import ServerStore
from zeroleak.services.settings import SettingsStore
from zeroleak.storage import read_secret, write_json, write_secret

SUBSCRIPTION = "https://panel.example.com/sub/very-secret-token"


def entry(number: int, **changes) -> dict:
    return {"id": f"id{number}", "name": f"Server {number}", "uri": link(number), "server": f"203.0.113.{number}", "port": 443, **changes}


class StorageCase(unittest.TestCase):
    def setUp(self) -> None:
        tests.empty(paths.DATA_DIR)

    def open(self) -> ServerStore:
        self.settings, self.events = SettingsStore(), EventHub()
        return ServerStore(self.settings, TacticFinder(self.settings), self.events)

    def ids(self, store: ServerStore) -> list[str]:
        return [e["id"] for e in store.all()]


class ProtectTest(StorageCase):
    def test_only_the_encrypted_form_reaches_the_disk(self) -> None:
        write_secret(paths.SERVERS_FILE, {"password": "سری"})
        self.assertNotIn("password", paths.SERVERS_FILE.read_bytes().decode("latin-1"))
        self.assertEqual(read_secret(paths.SERVERS_FILE), {"password": "سری"})

    def test_foreign_data_is_set_aside(self) -> None:
        for damaged in (b"", b"{}", protect.encrypt(b"{}")[:-4] + b"abcd", protect.encrypt(b"no json")):
            paths.SERVERS_FILE.write_bytes(damaged)
            self.assertEqual(read_secret(paths.SERVERS_FILE, "nothing"), "nothing")
            self.assertFalse(paths.SERVERS_FILE.exists())
            self.assertTrue(paths.SERVERS_FILE.with_suffix(".dat.damaged").exists())


class ServerListTest(StorageCase):
    def test_servers_survive_a_restart(self) -> None:
        self.open().save_text("\n".join((link(1), link(2))), "")
        store = self.open()
        self.assertEqual(len(store.all()), 2)
        self.assertEqual([p.name for p in paths.DATA_DIR.iterdir()], ["servers.dat", "vpn_settings.json"])
        self.assertNotIn(b"vless", paths.SERVERS_FILE.read_bytes())

    def test_a_readable_list_is_encrypted(self) -> None:
        write_json(paths.PLAIN_SERVERS_FILE, [entry(1), entry(2), "damaged entry", {"name": "without id"}])
        write_json(paths.SETTINGS_FILE, {"sub_url": SUBSCRIPTION, "selected_server_id": "id2"})
        store = self.open()
        self.assertEqual(self.ids(store), ["id1", "id2"])
        self.assertEqual(store.selected["id"], "id2")
        self.assertTrue(store.public()["has_subscription"])
        self.assertFalse(paths.PLAIN_SERVERS_FILE.exists())
        self.assertNotIn("very-secret-token", paths.SETTINGS_FILE.read_text(encoding="utf-8"))
        self.assertEqual(self.ids(self.open()), ["id1", "id2"])
        with mock.patch.object(servers.subscription, "fetch", side_effect=OSError("stop here")) as fetch, self.assertRaises(OSError):
            self.open().refresh_subscription()
        self.assertEqual(fetch.call_args.args, (SUBSCRIPTION,))

    def test_both_lists_are_joined(self) -> None:
        """Nothing of either list may be lost."""
        write_secret(paths.SERVERS_FILE, {"servers": [entry(1, name="Old name"), entry(3)], "subscription": SUBSCRIPTION})
        write_json(paths.PLAIN_SERVERS_FILE, [entry(4), entry(1, name="New name"), entry(9, uri=link(3))])
        store = self.open()
        self.assertEqual(self.ids(store), ["id4", "id1", "id9"], "server 3 is there under its new id")
        self.assertEqual(store.get("id1")["name"], "New name")
        self.assertTrue(store.public()["has_subscription"])

    def test_the_readable_list_stays_until_the_copy_is_safe(self) -> None:
        write_json(paths.PLAIN_SERVERS_FILE, [entry(1)])
        with mock.patch.object(protect, "encrypt", side_effect=OSError("no key")), self.assertLogs("zeroleak", "ERROR"):
            self.assertEqual(self.ids(self.open()), ["id1"])
        self.assertTrue(paths.PLAIN_SERVERS_FILE.exists())
        with mock.patch.object(servers, "read_secret", return_value={"servers": []}), self.assertLogs("zeroleak", "ERROR"):
            self.open()
        self.assertTrue(paths.PLAIN_SERVERS_FILE.exists())

    def test_list_of_another_computer(self) -> None:
        paths.SERVERS_FILE.write_bytes(b"\x01\x02\x03")
        store = self.open()
        self.assertEqual(store.all(), [])
        self.assertIn("cannot be opened", self.events.attach()[1][0]["text"])

    def test_links_for_the_clipboard(self) -> None:
        note = entry(5, name="\U0001f4ca 5 GB left", server="127.0.0.1")
        write_secret(paths.SERVERS_FILE, {"servers": [entry(1), note, entry(2)], "subscription": ""})
        store = self.open()
        self.assertEqual(store.links([]).splitlines(), [link(1), link(2)])
        self.assertEqual(store.links(["id2"]), link(2))
        self.assertEqual(store.links(["gone"]), "")

    def test_the_page_gets_no_logins(self) -> None:
        write_secret(paths.SERVERS_FILE, {"servers": [entry(1)], "subscription": SUBSCRIPTION})
        text = json.dumps([self.open().public(), self.settings.public()])
        for secret in ("11111111-1111", "vless://", "very-secret-token"):
            self.assertNotIn(secret, text)


class HomeTest(StorageCase):
    def test_country_has_its_english_name(self) -> None:
        """A Persian page used to save the translated name, which no other part of the app knows."""
        write_json(paths.SETTINGS_FILE, {"home": {"confirmed": True, "timezone": "Iran Standard Time", "geo_id": 116, "geo_name": "ایران"}})
        self.assertEqual(SettingsStore().values.home.geo_name, "ایران")  # without the list of Windows nothing better is known
        write_json(paths.REGIONS_FILE, {"regions": [{"value": 94, "label": "Germany"}, {"value": 116, "label": "Iran"}], "formats": []})
        settings = SettingsStore()
        self.assertEqual(settings.values.home.geo_name, "Iran")
        settings.update_home({"timezone": "W. Europe Standard Time", "geo_id": 94, "geo_name": "آلمان"})
        self.assertEqual(settings.values.home.geo_name, "Germany")


class LeftoverTest(StorageCase):
    def test_configurations_of_older_versions_are_deleted(self) -> None:
        for name in ("singbox_config.json", "xray_config.json", "probe_12345678.json", "vpn_settings.json"):
            (paths.DATA_DIR / name).write_text("{}", encoding="utf-8")
        engine.remove_old_configs()
        self.assertEqual([p.name for p in paths.DATA_DIR.iterdir()], ["vpn_settings.json"])

    def test_log_export_hides_logins(self) -> None:
        target = Path(paths.DATA_DIR) / "export.zip"
        config = {"outbounds": [{"type": "vless", "uuid": "abc", "password": "p1", "tls": {"reality": {"public_key": "k1", "short_id": "s1"}}}]}
        xray = {"accounts": [{"user": "u2", "pass": "p2"}], "realitySettings": {"publicKey": "k2", "shortId": "s2"}, "id": "11111111-1111-4111-8111-000000000001"}
        paths.LOG_DIR.mkdir(parents=True, exist_ok=True)
        logs.export_bundle(target, {"a.json": json.dumps(config, indent=2), "b.json": json.dumps(xray)})
        with zipfile.ZipFile(target) as archive:
            text = archive.read("a.json").decode() + archive.read("b.json").decode()
        for secret in ("abc", "p1", "k1", "s1", "u2", "p2", "k2", "s2", "11111111"):
            self.assertNotIn(f'"{secret}', text)
        self.assertIn('"type": "vless"', text)


if __name__ == "__main__":
    unittest.main()
