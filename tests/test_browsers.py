"""Browser policies against a real but private registry key below HKEY_CURRENT_USER."""

import json
import os
import unittest
import winreg
from unittest import mock

from tests.fake_windows import FakeWindows
from zeroleak.app import Application
from zeroleak.system import browsers

_ROOT = rf"Software\ZeroLeakTests_{os.getpid()}"


def _delete_tree(path):
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, path, 0, winreg.KEY_ALL_ACCESS) as key:
        while winreg.QueryInfoKey(key)[0]:
            _delete_tree(rf"{path}\{winreg.EnumKey(key, 0)}")
    winreg.DeleteKey(winreg.HKEY_CURRENT_USER, path)


class RegistryCase(unittest.TestCase):
    installed = (r"Software\Google\Chrome", r"Software\Microsoft\Edge", r"Software\Mozilla\Firefox")

    def setUp(self):
        self.root = winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, _ROOT, 0, winreg.KEY_ALL_ACCESS)
        self.addCleanup(_delete_tree, _ROOT)
        self.addCleanup(self.root.Close)
        for name, value in (("_HKLM", self.root), ("_ROOTS", (self.root,))):
            patcher = mock.patch.object(browsers, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        for path in self.installed:
            winreg.CreateKeyEx(self.root, path).Close()

    def read(self, path, name):
        return browsers._current(path, name)

    def firefox(self):
        return json.loads("\n".join(self.read(browsers._FIREFOX, "Preferences")))


class PolicyTest(RegistryCase):
    def test_apply_and_restore_leave_no_trace(self):
        records = browsers.plan()
        self.assertEqual(len(records), 6)
        self.assertEqual(browsers.apply(), [])
        self.assertTrue(browsers.is_protected())
        self.assertEqual(self.read(browsers._CHROME, "WebRtcIPHandling"), "disable_non_proxied_udp")
        self.assertEqual(self.read(browsers._EDGE, "WebRtcLocalhostIpHandling"), "disable_non_proxied_udp")
        self.assertIsNone(self.read(browsers._EDGE, "WebRtcIPHandling"))
        self.assertEqual(self.read(browsers._CHROME, "DefaultGeolocationSetting"), 2)
        self.assertEqual(self.firefox()["media.peerconnection.ice.proxy_only"], {"Value": True, "Status": "locked"})
        self.assertEqual(browsers.restore(records), [])
        self.assertTrue(all(map(browsers.is_restored, records)))
        self.assertFalse(browsers._exists(r"SOFTWARE\Policies\Google"))
        self.assertFalse(browsers._exists(r"SOFTWARE\Policies\Mozilla"))

    def test_only_installed_browsers(self):
        self.assertFalse([r for r in browsers.plan() if "Brave" in r["path"]])

    def test_policies_of_a_company_come_back(self):
        company = {"browser.startup.homepage": {"Value": "https://intranet.example", "Status": "locked"}}
        browsers._write(browsers._CHROME, "WebRtcIPHandling", "default_public_interface_only")
        browsers._write(browsers._CHROME, "HomepageLocation", "https://intranet.example")
        browsers._write(browsers._FIREFOX, "Preferences", json.dumps(company, indent=2).split("\n"))
        records = browsers.plan()
        browsers.apply()
        self.assertEqual(set(self.firefox()), {"browser.startup.homepage", "media.peerconnection.ice.proxy_only"})
        browsers.restore(records)
        self.assertEqual(self.read(browsers._CHROME, "WebRtcIPHandling"), "default_public_interface_only")
        self.assertEqual(self.read(browsers._CHROME, "HomepageLocation"), "https://intranet.example")
        self.assertEqual(self.firefox(), company)

    def test_unreadable_firefox_preferences_stay_untouched(self):
        browsers._write(browsers._FIREFOX, "Preferences", ["{ broken"])
        self.assertFalse([r for r in browsers.plan() if r["name"] == "Preferences"])
        browsers.apply()
        self.assertEqual(self.read(browsers._FIREFOX, "Preferences"), ["{ broken"])

    def test_old_format_of_firefox_preferences_is_not_mixed(self):
        winreg.CreateKeyEx(self.root, browsers._FIREFOX + r"\Preferences").Close()
        self.assertFalse([r for r in browsers.plan() if r["name"] == "Preferences"])

    def test_wrong_edge_name_of_version_5_3_is_removed(self):
        browsers._write(browsers._EDGE, "WebRtcIPHandling", "disable_non_proxied_udp")
        self.assertEqual(browsers.restore([{"path": browsers._EDGE, "name": "WebRtcIPHandling", "previous": None}]), [])
        self.assertIsNone(self.read(browsers._EDGE, "WebRtcIPHandling"))

    def test_records_cannot_point_anywhere_else(self):
        browsers._write(r"SOFTWARE\Policies\Other", "Value", 1)
        browsers.restore([{"path": r"SOFTWARE\Policies\Other", "name": "Value", "previous": None}])
        self.assertEqual(self.read(r"SOFTWARE\Policies\Other", "Value"), 1)


class RecoveryTest(RegistryCase):
    """A value that Windows did not accept must stay in the journal, or it would be lost for ever."""

    def test_failed_values_are_kept_and_tried_again(self):
        with FakeWindows():
            mock.patch.object(browsers, "plan", self._real_plan).start()
            self.addCleanup(mock.patch.stopall)
            app = Application()
            self.addCleanup(lambda: app.history._db and app.history._db.close())
            app.recovery.open_session()
            app.connection.protect_browsers()
            self.assertEqual(len(app.journal.browser_policies), 6)

            real = winreg.DeleteValue

            def refuse_chrome(key, name):
                if name == "WebRtcIPHandling":
                    raise PermissionError(13, "refused")
                real(key, name)

            with mock.patch.object(winreg, "DeleteValue", refuse_chrome):
                self.assertEqual(len(app.recovery.restore_browsers()), 1)
            self.assertEqual([r["name"] for r in app.journal.browser_policies], ["WebRtcIPHandling"])
            report = app.recovery.restore("session")
            self.assertTrue(report["complete"])
            self.assertFalse(app.journal.active)
            self.assertIsNone(self.read(browsers._CHROME, "WebRtcIPHandling"))

    _real_plan = staticmethod(browsers.plan)


if __name__ == "__main__":
    unittest.main()
