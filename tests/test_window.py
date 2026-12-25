"""The real window class and the messages with which Windows ends a program. Nothing appears on the screen."""

import ctypes
import socket
import threading
import unittest
from ctypes import wintypes
from unittest import mock
from wsgiref.simple_server import WSGIRequestHandler, WSGIServer

import tests  # noqa: F401  (redirects all paths to a temporary folder)

try:
    import clr

    clr.AddReference("System.Windows.Forms")
    from System.Windows.Forms import Form
    from zeroleak.ui import window as window_module
    from zeroleak.ui.window import MainWindow
except ImportError:  # the packages of requirements.txt are not installed
    Form = None

WM_QUERYENDSESSION, WM_ENDSESSION, WM_SYSCOMMAND = 0x11, 0x16, 0x112
SC_CLOSE = 0xF060  # the X of the window


@unittest.skipUnless(Form, "needs pywebview")
class ClosingTest(unittest.TestCase):
    def setUp(self):
        self.asked = 0
        window = MainWindow.__new__(MainWindow)  # without the web page
        window._on_closing = self.on_closing
        self.form = Form()
        self.form.FormClosing += window._on_form_closing
        self.handle = self.form.Handle.ToInt64()
        self.addCleanup(self.form.Dispose)

    def on_closing(self):
        self.asked += 1
        return False

    def send(self, message, first=0):
        send = ctypes.WinDLL("user32").SendMessageW
        send.argtypes, send.restype = (wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM), ctypes.c_ssize_t
        return send(self.handle, message, first, 0)

    def test_the_app_decides_about_the_x(self):
        self.send(WM_SYSCOMMAND, SC_CLOSE)
        self.assertEqual(self.asked, 1)
        self.assertFalse(self.form.IsDisposed)

    def test_the_window_never_stops_a_shutdown(self):
        self.assertEqual(self.send(WM_QUERYENDSESSION), 1)
        self.assertEqual(self.asked, 0)
        self.send(WM_ENDSESSION, 1)
        self.assertTrue(self.form.IsDisposed)

    def test_after_a_cancelled_shutdown_the_app_decides_again(self):
        self.send(WM_QUERYENDSESSION)
        self.send(WM_ENDSESSION, 0)
        self.send(WM_SYSCOMMAND, SC_CLOSE)
        self.assertEqual(self.asked, 1)
        self.assertFalse(self.form.IsDisposed)
        self.assertEqual(self.send(WM_QUERYENDSESSION), 1)


@unittest.skipUnless(Form, "needs pywebview")
class PageTest(unittest.TestCase):
    def setUp(self):
        self.window = MainWindow.__new__(MainWindow)  # without the web page
        self.window._window, self.window._page_works, self.window._reloads = mock.Mock(), threading.Event(), 0
        patch = mock.patch.object(window_module, "_PAGE_TIME", 0.01)
        patch.start()
        self.addCleanup(patch.stop)

    def test_a_busy_app_refuses_no_part_of_the_page(self):
        server = WSGIServer(("127.0.0.1", 0), WSGIRequestHandler)  # it answers nobody yet
        self.addCleanup(server.server_close)
        for _ in range(40):
            connection = socket.create_connection(server.server_address, timeout=5)
            self.addCleanup(connection.close)

    def test_an_empty_page_is_loaded_again_but_not_for_ever(self):
        for _ in range(6):
            self.window._check_page()
        self.assertEqual(self.window._window.run_js.call_args_list, [mock.call("location.reload()")] * 3)

    def test_a_page_that_works_is_left_alone(self):
        self.window._page_works.set()
        self.window._check_page()
        self.assertFalse(self.window._window.run_js.called)

    def test_the_page_gets_a_port_that_every_browser_opens(self):
        port = window_module._free_port()
        self.assertGreater(port, 10080)  # the highest port that Chromium blocks
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", port))
