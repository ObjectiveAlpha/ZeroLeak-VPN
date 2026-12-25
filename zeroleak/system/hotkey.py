"""Global keyboard shortcut (Ctrl+Alt+V) to connect and disconnect."""

from __future__ import annotations

import ctypes
import logging
import threading
from collections.abc import Callable
from ctypes import wintypes

log = logging.getLogger(__name__)

# Own handles: other libraries set incompatible argument types on the shared ones.
_user32, _kernel32 = ctypes.WinDLL("user32"), ctypes.WinDLL("kernel32")

LABEL = "Ctrl+Alt+V"
_MODIFIERS = 0x0002 | 0x0001 | 0x4000  # Ctrl, Alt, no repeat while held
_KEY_V = 0x56
_WM_HOTKEY = 0x0312
_WM_QUIT = 0x0012


class Hotkey:
    def __init__(self, action: Callable[[], None]) -> None:
        self._action = action
        self._thread: threading.Thread | None = None
        self._thread_id = 0

    def set_enabled(self, enabled: bool) -> None:
        running = self._thread is not None and self._thread.is_alive()
        if enabled and not running:
            self._thread = threading.Thread(target=self._loop, name="hotkey", daemon=True)
            self._thread.start()
        elif not enabled and running:
            _user32.PostThreadMessageW(self._thread_id, _WM_QUIT, 0, 0)

    def _loop(self) -> None:
        user32 = _user32
        self._thread_id = _kernel32.GetCurrentThreadId()
        if not user32.RegisterHotKey(None, 1, _MODIFIERS, _KEY_V):
            log.warning("The shortcut %s is already used by another program", LABEL)
            return
        try:
            message = wintypes.MSG()
            while user32.GetMessageW(ctypes.byref(message), None, 0, 0) > 0:
                if message.message == _WM_HOTKEY:
                    log.info("Shortcut %s pressed", LABEL)
                    threading.Thread(target=self._action, name="hotkey-action", daemon=True).start()
        finally:
            user32.UnregisterHotKey(None, 1)
