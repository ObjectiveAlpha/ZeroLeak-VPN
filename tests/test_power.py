"""Sleep, shutdown and the title bar, with real functions of Windows on windows of this test.

Nothing is changed on the computer: settings are only read, and the messages about a shutdown are
sent to the invisible window of this test alone.
"""

import ctypes
import re
import sys
import unittest
import winreg
from ctypes import wintypes
from types import SimpleNamespace

from tests.fake_windows import wait_for
from zeroleak import paths
from zeroleak.system import direct, registry
from zeroleak.system.power import PowerGuard
from zeroleak.system.wfp import Guid
from zeroleak.ui import titlebar, tray

QUERY, END = 0x11, 0x16

user32 = ctypes.WinDLL("user32", use_last_error=True)
user32.SendMessageW.argtypes = (wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)
user32.SendMessageW.restype = ctypes.c_ssize_t
user32.ShutdownBlockReasonQuery.argtypes = (wintypes.HWND, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD))


class PowerGuardTest(unittest.TestCase):
    def setUp(self):
        self.ended = []
        self.guard = PowerGuard(lambda: self.ended.append(self.reason()), str.upper)
        self.assertTrue(self.guard.window)
        self.addCleanup(self.guard.update, awake=False)

    def send(self, message, first=0):
        return user32.SendMessageW(self.guard.window, message, first, 0)

    def reason(self):
        """What Windows would show on its page about the shutdown."""
        text, size = ctypes.create_unicode_buffer(256), wintypes.DWORD(256)
        return text.value if user32.ShutdownBlockReasonQuery(self.guard.window, text, ctypes.byref(size)) else ""

    def order(self):
        level, flags = wintypes.DWORD(), wintypes.DWORD()
        ctypes.windll.kernel32.GetProcessShutdownParameters(ctypes.byref(level), ctypes.byref(flags))
        return level.value

    def test_a_shutdown_is_refused_with_a_reason(self):
        self.guard.update(awake=True, block_shutdown=True)
        wait_for(self.reason, "the reason")
        self.assertIn("PREVENT THE SHUTDOWN", self.reason())
        self.assertEqual(self.send(QUERY), 0)
        self.assertGreater(self.order(), 0x280, "ask before other programs are closed")
        self.guard.update(awake=True)
        wait_for(lambda: not self.reason(), "the end of the reason")
        self.assertEqual(self.send(QUERY), 1)
        self.assertLess(self.order(), 0x280, "other programs are closed while the Kill Switch still works")

    def test_an_allowed_shutdown_waits_for_the_restore(self):
        self.assertEqual(self.send(QUERY), 1)
        self.send(END, 1)
        self.assertEqual(self.ended, ["ZEROLEAK IS RESTORING YOUR WINDOWS SETTINGS."], "with a text Windows waits longer")

    def test_a_cancelled_shutdown_changes_nothing(self):
        self.send(QUERY)
        self.send(END, 0)
        self.assertEqual((self.ended, self.reason()), ([], ""))

    def test_shut_down_anyway(self):
        """The user pressed the button on the page of Windows."""
        self.guard.update(awake=True, block_shutdown=True)
        wait_for(self.reason, "the reason")
        self.send(QUERY)
        self.send(END, 1)
        self.assertEqual(len(self.ended), 1)

    def test_a_mistake_in_the_restore_does_not_hang_windows(self):
        def fail():
            raise RuntimeError("test")

        guard = PowerGuard(fail, str)
        with self.assertLogs("zeroleak.system.power", "ERROR"):
            user32.SendMessageW(guard.window, END, 1, 0)


class TrayTest(unittest.TestCase):
    def test_the_icon_does_not_stop_a_shutdown(self):
        icon = SimpleNamespace(_message_handlers={})
        tray._allow_shutdown(icon)
        self.assertEqual(icon._message_handlers[QUERY](0, 0), 1)
        tray._allow_shutdown(object())  # another version of pystray


class DirectTest(unittest.TestCase):
    """The structures have to be exactly those of Windows. A wrong one would write nonsense."""

    def test_time_zone(self):
        present = direct._TimeZone()
        ctypes.WinDLL("kernel32").GetDynamicTimeZoneInformation(ctypes.byref(present))
        name = registry._time_zone().removesuffix("_dstoff")
        self.assertEqual(present.key, name)
        found = direct.find_time_zone(name)
        self.assertEqual((found.key, found.bias, found.standard_name), (present.key, present.bias, present.standard_name))
        self.assertEqual(direct.find_time_zone("Iran Standard Time").bias, -210)
        self.assertIsNone(direct.find_time_zone("No Such Time"))

    def test_dns(self):
        library = ctypes.WinDLL("iphlpapi")
        if not hasattr(library, "GetInterfaceDnsSettings"):
            self.skipTest("Windows 10 before 2004")
        library.GetInterfaceDnsSettings.argtypes = (Guid, ctypes.POINTER(direct._DnsSettings))
        path = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces"
        for guid in registry._subkeys(path):
            answer = direct._DnsSettings(version=1)
            if library.GetInterfaceDnsSettings(Guid.parse(guid), answer) == 0:
                fixed = registry.value(winreg.HKEY_LOCAL_MACHINE, rf"{path}\{guid}", "NameServer", "") or ""
                self.assertEqual(answer.name_server or "", fixed, guid)
                library.FreeInterfaceDnsSettings(ctypes.byref(answer))

    def test_formats(self):
        state = registry.read_state()
        self.assertEqual(state["formats"]["LocaleName"], state["culture"])
        self.assertIn("sShortDate", state["formats"])


class TitleBarTest(unittest.TestCase):
    def test_the_colours_are_those_of_the_page(self):
        css = (paths.WEB_DIR / "css" / "app.css").read_text(encoding="utf-8")
        for theme, look in (("dark", titlebar.DARK), ("light", titlebar.LIGHT)):
            block = re.search(rf'\[data-theme="{theme}"\] \{{(.*?)\}}', css, re.DOTALL).group(1)
            colors = dict(re.findall(r"--([a-z-]+): (#\w{6});", block))
            self.assertEqual((look.background, look.text, look.line), (colors["bg"], colors["text"], colors["line"]), theme)

    def test_windows_takes_them(self):
        if sys.getwindowsversion().build < 22000:
            self.skipTest("Windows 10 only knows light and dark")
        window = PowerGuard(lambda: None, str).window
        self.assertTrue(titlebar.paint(window, dark=True))
        self.assertTrue(titlebar.paint(window, dark=False))

    def test_byte_order(self):
        self.assertEqual(titlebar._windows_color("#0f1517"), 0x17150F)

    def test_theme_of_the_app(self):
        self.assertTrue(titlebar.is_dark("dark"))
        self.assertFalse(titlebar.is_dark("light"))
        self.assertIn(titlebar.is_dark("system"), (True, False))


if __name__ == "__main__":
    unittest.main()
