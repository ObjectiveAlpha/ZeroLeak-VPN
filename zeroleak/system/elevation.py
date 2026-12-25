"""Administrator rights, signs between the processes of the app, and native message boxes."""

from __future__ import annotations

import ctypes
import os
import re
import subprocess
import sys
import threading
from collections.abc import Callable
from ctypes import wintypes
from pathlib import Path

from ..constants import APP_MUTEX, APP_NAME
from ..paths import IS_FROZEN
from .shell import run, system32

_MB_ICONERROR = 0x10
_MB_ICONQUESTION = 0x20
_MB_ICONINFO = 0x40
_MB_YESNOCANCEL = 0x3
_MB_YESNO = 0x4
_MB_TOPMOST = 0x40000
_MB_RIGHT_TO_LEFT = 0x100000 | 0x80000  # reading order and alignment
_ERROR_ALREADY_EXISTS = 183

_kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
_kernel32.CreateMutexW.argtypes = (ctypes.c_void_p, wintypes.BOOL, wintypes.LPCWSTR)
_kernel32.CreateMutexW.restype = wintypes.HANDLE
_kernel32.OpenMutexW.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.LPCWSTR)
_kernel32.OpenMutexW.restype = wintypes.HANDLE
_kernel32.CreateEventW.argtypes = (ctypes.c_void_p, wintypes.BOOL, wintypes.BOOL, wintypes.LPCWSTR)
_kernel32.CreateEventW.restype = wintypes.HANDLE
_kernel32.WaitForSingleObject.argtypes = (wintypes.HANDLE, wintypes.DWORD)
for _name in ("CloseHandle", "SetEvent"):
    getattr(_kernel32, _name).argtypes = (wintypes.HANDLE,)

_SYNCHRONIZE, _FOREVER = 0x100000, 0xFFFFFFFF
_held: list[int] = []


def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError):
        return False


def relaunch_as_admin() -> bool:
    """Start an elevated copy through UAC. Returns False when the user declined."""
    if IS_FROZEN:
        arguments = sys.argv[1:]
        folder = Path(sys.executable).resolve().parent
    else:
        script = Path(sys.argv[0]).resolve()
        arguments = [str(script), *sys.argv[1:]]
        folder = script.parent
    result = ctypes.windll.shell32.ShellExecuteW(
        None, "runas", sys.executable, subprocess.list2cmdline(arguments), str(folder), 1
    )
    return int(result) > 32


def hold(mutex: str) -> bool:
    """Take a system-wide mutex until this process ends. False: another process has it."""
    handle = _kernel32.CreateMutexW(None, False, mutex)
    if handle and ctypes.get_last_error() != _ERROR_ALREADY_EXISTS:
        _held.append(handle)
        return True
    if handle:
        _kernel32.CloseHandle(handle)
    return False


def is_held(mutex: str) -> bool:
    """Whether any process has this mutex now."""
    handle = _kernel32.OpenMutexW(_SYNCHRONIZE, False, mutex)
    if handle:
        _kernel32.CloseHandle(handle)
    return bool(handle)


class Signal:
    """A system-wide sign from one process to another. It is kept until somebody waits for it."""

    def __init__(self, name: str) -> None:
        self._handle = _kernel32.CreateEventW(None, False, False, name)

    def __del__(self) -> None:
        if self._handle:
            _kernel32.CloseHandle(self._handle)

    def give(self) -> None:
        if self._handle:
            _kernel32.SetEvent(self._handle)

    def wait(self, seconds: float | None = None) -> bool:
        milliseconds = _FOREVER if seconds is None else int(seconds * 1000)
        return bool(self._handle) and _kernel32.WaitForSingleObject(self._handle, milliseconds) == 0


def acquire_single_instance() -> bool:
    return hold(APP_MUTEX)


def ask_running_instance_to_show() -> None:
    """Second start: bring the window of the first one to the front."""
    Signal(APP_MUTEX + "_Show").give()


def on_show_request(action: Callable[[], None]) -> None:
    """Call ``action`` whenever the user starts the app a second time."""
    signal = Signal(APP_MUTEX + "_Show")

    def wait_loop() -> None:
        while signal.wait():
            action()

    threading.Thread(target=wait_loop, name="show-request", daemon=True).start()


def _message_box(message: str, kind: int) -> int:
    persian = re.search(r"[\u0600-\u06ff]", message.split("\n", 1)[0])
    flags = kind | _MB_TOPMOST | (_MB_RIGHT_TO_LEFT if persian else 0)
    return ctypes.windll.user32.MessageBoxW(None, message, APP_NAME, flags)


def show_error(message: str) -> None:
    _message_box(message, _MB_ICONERROR)


def show_info(message: str) -> None:
    _message_box(message, _MB_ICONINFO)


def ask_yes_no(message: str) -> bool:
    return _message_box(message, _MB_ICONQUESTION | _MB_YESNO) == 6


def ask_yes_no_cancel(message: str) -> bool | None:
    """True for Yes, False for No, None for Cancel."""
    return {6: True, 7: False}.get(_message_box(message, _MB_ICONQUESTION | _MB_YESNOCANCEL))


def restrict_to_admins(folder: Path) -> None:
    """Data written by an elevated process must not be editable by normal users."""
    administrators, system = "*S-1-5-32-544:(OI)(CI)F", "*S-1-5-18:(OI)(CI)F"
    run(
        [system32("icacls.exe"), str(folder), "/inheritance:r", "/grant:r", administrators, "/grant:r", system, "/Q"],
        label="restrict data folder",
    )


def open_folder(folder: Path) -> None:
    os.startfile(str(folder))
