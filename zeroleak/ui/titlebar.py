"""The title bar of the window in the colours of the page.

Windows 11 takes any colour. Windows 10 only knows a light and a dark title bar.
"""

from __future__ import annotations

import ctypes
import winreg
from ctypes import wintypes
from dataclasses import dataclass

from ..system import registry


@dataclass(frozen=True)
class Look:
    """Colours of a theme, the same as in web/css/app.css."""

    background: str
    text: str
    line: str


DARK = Look("#0f1517", "#e6eeee", "#28353a")
LIGHT = Look("#eef2f2", "#142023", "#d5dee0")

# Numbers of DwmSetWindowAttribute
_DARK_MODE, _DARK_MODE_BEFORE_2020, _BORDER, _CAPTION, _TEXT = 20, 19, 34, 35, 36
_ONLY_REDRAW_FRAME = 0x4037  # SetWindowPos: size, place, order and focus stay


def look(*, dark: bool) -> Look:
    return DARK if dark else LIGHT


def is_dark(theme: str) -> bool:
    """``theme`` is the setting of the app: system, dark or light."""
    if theme != "system":
        return theme == "dark"
    path = r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize"
    return registry.value(winreg.HKEY_CURRENT_USER, path, "AppsUseLightTheme", 1) == 0


def _windows_color(color: str) -> int:
    """Windows wants blue, green, red instead of #rrggbb."""
    return int.from_bytes(bytes.fromhex(color.lstrip("#")), "little")


def paint(handle: int, *, dark: bool) -> bool:
    """Returns whether Windows took the colours."""
    dwm, user32 = ctypes.WinDLL("dwmapi"), ctypes.WinDLL("user32")
    dwm.DwmSetWindowAttribute.argtypes = (wintypes.HWND, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD)
    user32.SetWindowPos.argtypes = (wintypes.HWND, wintypes.HWND, *(ctypes.c_int,) * 4, wintypes.UINT)

    def put(attribute: int, value: int) -> bool:
        number = ctypes.c_int(value)
        return dwm.DwmSetWindowAttribute(handle, attribute, ctypes.byref(number), ctypes.sizeof(number)) == 0

    if not put(_DARK_MODE, dark):
        put(_DARK_MODE_BEFORE_2020, dark)
    colors = look(dark=dark)
    taken = [put(attribute, _windows_color(color)) for attribute, color in (
        (_CAPTION, colors.background), (_TEXT, colors.text), (_BORDER, colors.line),
    )]  # fmt: skip
    user32.SetWindowPos(handle, None, 0, 0, 0, 0, _ONLY_REDRAW_FRAME)
    return all(taken)
