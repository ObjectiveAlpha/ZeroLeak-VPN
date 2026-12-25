"""The native window that hosts the web UI (Microsoft Edge WebView2)."""

from __future__ import annotations

import ctypes
import logging
import mimetypes
import random
import socket
import threading
import winreg
from collections.abc import Callable
from ctypes import wintypes
from typing import Any
from wsgiref.simple_server import WSGIServer

import webview

from ..constants import APP_NAME, WEBVIEW2_URL
from ..errors import UserError
from ..paths import IS_FROZEN, WEB_DIR
from . import titlebar
from .api import Api
from .brand import ICON_FILE

log = logging.getLogger(__name__)

_SW_RESTORE = 9
_PAGE_TIME = 5.0  # seconds from "everything is loaded" to the first call of the page
_RELOADS = 3
_WEBVIEW2_CLIENT = r"Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}"
MISSING_RUNTIME_MESSAGE = (
    "ZeroLeak needs Microsoft Edge WebView2, which is not installed on this computer. It is free.\n\n"
    f"Install the Evergreen version from this page, then start ZeroLeak again:\n{WEBVIEW2_URL}"
)

# The page comes from a small web server that pywebview runs on this computer. WebView2 opens several
# connections at once. With the usual queue of 5, Windows refuses the next one while the app is busy,
# and a part of the page is missing.
WSGIServer.request_queue_size = 128


def runtime_installed() -> bool:
    """Windows 11 always has WebView2; some Windows 10 computers do not."""
    locations = (
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node" + "\\" + _WEBVIEW2_CLIENT),
        (winreg.HKEY_LOCAL_MACHINE, "SOFTWARE\\" + _WEBVIEW2_CLIENT),
        (winreg.HKEY_CURRENT_USER, "Software\\" + _WEBVIEW2_CLIENT),
    )
    for root, path in locations:
        try:
            with winreg.OpenKey(root, path) as key:
                version = str(winreg.QueryValueEx(key, "pv")[0])
        except OSError:
            continue
        if version and version != "0.0.0.0":
            log.info("WebView2 runtime %s", version)
            return True
    return False


def _use_own_taskbar_button() -> None:
    """From source, Windows would show the taskbar button with the icon of Python."""
    try:
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("ZeroLeak.VPN.Source")
    except (AttributeError, OSError):
        log.debug("The taskbar identity could not be set", exc_info=True)


def _set_window_icon(handle: int) -> None:
    """Give a window the app's icon in the title bar and in the taskbar."""
    user32 = ctypes.WinDLL("user32")
    user32.LoadImageW.argtypes = (wintypes.HINSTANCE, wintypes.LPCWSTR, wintypes.UINT, ctypes.c_int, ctypes.c_int, wintypes.UINT)
    user32.LoadImageW.restype = wintypes.HANDLE
    user32.SendMessageW.argtypes = (wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)
    user32.SendMessageW.restype = wintypes.LPARAM
    image_icon, load_from_file, set_icon = 1, 0x10, 0x80
    for kind, metric in ((0, 49), (1, 11)):  # small icon and large icon, with the width Windows uses for each
        size = user32.GetSystemMetrics(metric)
        if icon := user32.LoadImageW(None, str(ICON_FILE), image_icon, size, size, load_from_file):
            user32.SendMessageW(handle, set_icon, kind, icon)


def _free_port() -> int | None:
    """A port for the web server of the page. WebView2 does not open every port, but all of these."""
    for port in random.sample(range(20000, 65536), 50):
        with socket.socket() as probe:
            try:
                probe.bind(("127.0.0.1", port))
            except OSError:
                continue
        return port
    return None  # pywebview looks for one


class MainWindow:
    def __init__(
        self,
        api: Api,
        on_closing: Callable[[], bool],
        page_works: threading.Event,
        *,
        theme: str = "system",
        hidden: bool = False,
    ) -> None:
        """``on_closing`` answers the X of the window: False keeps it open. ``page_works`` is set by the page."""
        if not IS_FROZEN:
            _use_own_taskbar_button()
        self._on_closing = on_closing
        self._page_works = page_works
        self._reloads = 0
        self._dark = titlebar.is_dark(theme)
        self._window = webview.create_window(
            APP_NAME,
            url=str(WEB_DIR / "index.html"),
            js_api=api,
            width=1180,
            height=780,
            min_size=(940, 640),
            background_color=titlebar.look(dark=self._dark).background,
            text_select=True,
            hidden=hidden,
        )
        self._window.events.before_show += self._prepare
        self._window.events.loaded += self._check_page
        if not IS_FROZEN:  # the .exe already carries the icon
            self._window.events.shown += self._show_icon

    def run(self) -> None:
        """Show the window; returns after it was closed."""
        # Python asks the registry, where other programs change these. WebView2 ignores a style sheet of another type.
        mimetypes.add_type("text/css", ".css")
        mimetypes.add_type("text/javascript", ".js")
        webview.start(gui="edgechromium", debug=False, http_port=_free_port())

    @property
    def _handle(self) -> int:
        return self._window.native.Handle.ToInt64()

    def _prepare(self) -> None:
        """The window exists, but it is not on the screen yet."""
        self._window.native.FormClosing += self._on_form_closing
        self.set_theme(dark=self._dark)

    def _check_page(self) -> None:
        """Load the page again when it is there but does not start. pywebview gives this a thread of its own."""
        if self._page_works.wait(_PAGE_TIME * (self._reloads + 1)) or self._reloads == _RELOADS:
            return
        self._reloads += 1
        log.warning("The page did not start and is loaded again (%d of %d)", self._reloads, _RELOADS)
        self._window.run_js("location.reload()")

    def _on_form_closing(self, _: Any, event: Any) -> None:
        # While Windows shuts down it asks every window. PowerGuard has the answer for the whole app.
        if str(event.CloseReason) != "WindowsShutDown" and not self._on_closing():
            event.Cancel = True

    def _show_icon(self) -> None:
        try:
            _set_window_icon(self._handle)
        except Exception:
            log.debug("The window icon could not be set", exc_info=True)

    def set_theme(self, *, dark: bool) -> None:
        """Make the title bar fit the page."""
        self._dark = dark
        try:
            titlebar.paint(self._handle, dark=dark)
        except Exception:
            log.debug("The title bar keeps its colours", exc_info=True)

    def show(self) -> None:
        """Bring the window back from the tray or from being minimized. A maximized window stays that way."""
        self._window.show()
        handle, user32 = wintypes.HWND(self._handle), ctypes.WinDLL("user32")
        if user32.IsIconic(handle):
            user32.ShowWindow(handle, _SW_RESTORE)

    def hide(self) -> None:
        self._window.hide()

    def destroy(self) -> None:
        self._window.destroy()

    def choose_file(self, *file_types: str) -> str:
        """Native file picker; returns an empty string when cancelled."""
        try:
            result = self._window.create_file_dialog(webview.OPEN_DIALOG, allow_multiple=False, file_types=file_types)
        except (ValueError, OSError) as exc:
            raise UserError(f"The file window could not be opened: {exc}", "dialog") from exc
        return str(result[0]) if result else ""
