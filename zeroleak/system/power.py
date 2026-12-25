"""Sleep and shutdown of the computer. Nothing in the Windows power plan is changed."""

from __future__ import annotations

import ctypes
import logging
import sys
import threading
from collections.abc import Callable
from ctypes import wintypes

from ..constants import APP_NAME

log = logging.getLogger(__name__)

_CONTINUOUS = 0x80000000
_SYSTEM_REQUIRED = 0x00000001
_DISPLAY_REQUIRED = 0x00000002

_QUERY_END_SESSION, _END_SESSION, _APPLY = 0x11, 0x16, 0x8001

# Windows closes one program after the other. When this app refuses, it wants to be asked before anything
# is closed. When it does not, the others keep the VPN and the Kill Switch until they are gone.
_ASK_FIRST, _ASK_LAST = 0x3FF, 0x100

# Windows shows these texts on its page about the shutdown.
_REFUSED = "You told ZeroLeak to prevent the shutdown (Settings, Sleep and shutdown)."
_RESTORING = "ZeroLeak is restoring your Windows settings."

_Procedure = ctypes.WINFUNCTYPE(ctypes.c_ssize_t, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)


class _WindowClass(ctypes.Structure):
    _fields_ = (
        ("style", wintypes.UINT), ("procedure", _Procedure), ("class_extra", ctypes.c_int), ("window_extra", ctypes.c_int),
        ("instance", wintypes.HINSTANCE), ("icon", wintypes.HICON), ("cursor", wintypes.HANDLE), ("background", wintypes.HBRUSH),
        ("menu", wintypes.LPCWSTR), ("name", wintypes.LPCWSTR),
    )  # fmt: skip


_user32 = ctypes.WinDLL("user32", use_last_error=True)
_kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
_shell32 = ctypes.WinDLL("shell32")
_kernel32.GetModuleHandleW.argtypes = (wintypes.LPCWSTR,)
_kernel32.GetModuleHandleW.restype = wintypes.HMODULE
_kernel32.SetThreadExecutionState.argtypes = (ctypes.c_uint,)
_kernel32.SetThreadExecutionState.restype = ctypes.c_uint
_kernel32.SetProcessShutdownParameters.argtypes = (wintypes.DWORD, wintypes.DWORD)
_shell32.ExtractIconW.argtypes = (wintypes.HINSTANCE, wintypes.LPCWSTR, wintypes.UINT)
_shell32.ExtractIconW.restype = wintypes.HICON
_user32.CreateWindowExW.argtypes = (
    wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
    wintypes.HWND, wintypes.HMENU, wintypes.HINSTANCE, wintypes.LPVOID,
)  # fmt: skip
_user32.CreateWindowExW.restype = wintypes.HWND
_user32.DefWindowProcW.argtypes = (wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)
_user32.DefWindowProcW.restype = ctypes.c_ssize_t
_user32.PostMessageW.argtypes = (wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)
_user32.GetMessageW.argtypes = (ctypes.POINTER(wintypes.MSG), wintypes.HWND, wintypes.UINT, wintypes.UINT)
_user32.ShutdownBlockReasonCreate.argtypes = (wintypes.HWND, wintypes.LPCWSTR)
_user32.ShutdownBlockReasonDestroy.argtypes = (wintypes.HWND,)


class PowerGuard:
    """Keeps the computer awake, prevents a shutdown, and tells the app when Windows ends anyway.

    Windows ties these requests to the thread that made them, so one thread with an invisible
    window owns them. They disappear by themselves when the app ends, even after a crash.
    """

    def __init__(self, on_shutdown: Callable[[], None], text: Callable[[str], str]) -> None:
        self._on_shutdown = on_shutdown  # Windows waits until it returns, but not longer than half a minute
        self._text = text
        self._flags = 0
        self._reason = ""
        self._procedure = _Procedure(self._on_message)  # Windows calls it, so it has to live as long as the window
        self._ready = threading.Event()
        self.window = 0
        threading.Thread(target=self._run, name="power", daemon=True).start()
        self._ready.wait(5)

    def update(self, *, awake: bool, display: bool = False, block_shutdown: bool = False) -> None:
        """Preventing a shutdown means that Windows shows a page, where the user can still go on."""
        flags = (_SYSTEM_REQUIRED | (_DISPLAY_REQUIRED if display else 0)) if awake else 0
        reason = self._text(_REFUSED) if block_shutdown else ""
        if (flags, reason) != (self._flags, self._reason):
            self._flags, self._reason = flags, reason
            _user32.PostMessageW(self.window, _APPLY, 0, 0)

    def _run(self) -> None:
        try:
            instance = _kernel32.GetModuleHandleW(None)
            description = _WindowClass(
                procedure=self._procedure, instance=instance, name=f"ZeroLeakPower{id(self):x}",
                icon=_shell32.ExtractIconW(instance, sys.executable, 0),
            )  # fmt: skip
            _user32.RegisterClassW(ctypes.byref(description))
            self.window = _user32.CreateWindowExW(0, description.name, APP_NAME, 0, 0, 0, 0, 0, None, None, instance, None)
            if not self.window:
                raise ctypes.WinError(ctypes.get_last_error())
        except OSError:
            log.exception("Sleep and shutdown cannot be prevented")
            return
        finally:
            self._ready.set()
        message = wintypes.MSG()
        while _user32.GetMessageW(ctypes.byref(message), None, 0, 0) > 0:
            _user32.DispatchMessageW(ctypes.byref(message))

    def _on_message(self, window: int, message: int, first: int, second: int) -> int:
        try:
            if message == _APPLY:
                self._apply()
                return 0
            if message == _QUERY_END_SESSION:
                log.info("Windows wants to shut down: %s", "refused, the user decides" if self._reason else "allowed")
                if self._reason:
                    return 0
                # With a text Windows waits half a minute after the next message, else only five seconds.
                _user32.ShutdownBlockReasonCreate(window, self._text(_RESTORING))
                return 1
            if message == _END_SESSION:
                if first:
                    log.info("Windows shuts down now")
                    self._on_shutdown()
                else:
                    log.info("The shutdown was cancelled")
                    self._apply()
                return 0
        except Exception:
            log.exception("Message %s was not handled", message)
        return _user32.DefWindowProcW(window, message, first, second)

    def _apply(self) -> None:
        if not _kernel32.SetThreadExecutionState(_CONTINUOUS | self._flags):
            log.warning("Windows did not accept the request about sleeping")
        _kernel32.SetProcessShutdownParameters(_ASK_FIRST if self._reason else _ASK_LAST, 0)
        _user32.ShutdownBlockReasonDestroy(self.window)
        if self._reason and not _user32.ShutdownBlockReasonCreate(self.window, self._reason[:255]):
            log.warning("Windows did not accept the request about shutting down")
        log.info(
            "Sleep: %s. Shutdown: %s",
            {0: "allowed", 1: "prevented"}.get(self._flags, "prevented, the screen stays on"),
            "prevented" if self._reason else "allowed",
        )
