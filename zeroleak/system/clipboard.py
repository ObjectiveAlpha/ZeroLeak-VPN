"""Text clipboard access through the Win32 API."""

from __future__ import annotations

import ctypes
import time
from ctypes import wintypes

_CF_UNICODETEXT = 13
_GMEM_MOVEABLE = 0x0002
# Windows then keeps the text out of its clipboard history and does not send it to other devices.
_PRIVATE_FORMATS = ("CanIncludeInClipboardHistory", "CanUploadToCloudClipboard")

_user32 = ctypes.WinDLL("user32", use_last_error=True)
_kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
_user32.OpenClipboard.argtypes = [wintypes.HWND]
_user32.GetClipboardData.argtypes = [wintypes.UINT]
_user32.GetClipboardData.restype = wintypes.HANDLE
_user32.SetClipboardData.argtypes = [wintypes.UINT, wintypes.HANDLE]
_user32.SetClipboardData.restype = wintypes.HANDLE
_user32.RegisterClipboardFormatW.argtypes = [wintypes.LPCWSTR]
_user32.RegisterClipboardFormatW.restype = wintypes.UINT
_kernel32.GlobalAlloc.argtypes = [wintypes.UINT, ctypes.c_size_t]
_kernel32.GlobalAlloc.restype = wintypes.HGLOBAL
_kernel32.GlobalLock.argtypes = [wintypes.HGLOBAL]
_kernel32.GlobalLock.restype = wintypes.LPVOID
_kernel32.GlobalUnlock.argtypes = [wintypes.HGLOBAL]
_kernel32.GlobalFree.argtypes = [wintypes.HGLOBAL]


def _open() -> None:
    for _ in range(10):
        if _user32.OpenClipboard(None):
            return
        time.sleep(0.03)
    raise OSError("The clipboard is in use by another application")


def read_text() -> str:
    _open()
    try:
        handle = _user32.GetClipboardData(_CF_UNICODETEXT)
        pointer = _kernel32.GlobalLock(handle) if handle else None
        if not pointer:
            return ""
        try:
            return ctypes.wstring_at(pointer)
        finally:
            _kernel32.GlobalUnlock(handle)
    finally:
        _user32.CloseClipboard()


def _put(kind: int, data: ctypes.Array | ctypes.c_uint32) -> None:
    size = ctypes.sizeof(data)
    handle = _kernel32.GlobalAlloc(_GMEM_MOVEABLE, size)
    if not handle:
        raise MemoryError("GlobalAlloc failed")
    ctypes.memmove(_kernel32.GlobalLock(handle), ctypes.byref(data), size)
    _kernel32.GlobalUnlock(handle)
    if not _user32.SetClipboardData(kind, handle):
        _kernel32.GlobalFree(handle)
        raise OSError("Windows rejected the clipboard data")


def write_text(text: str, *, private: bool = False) -> None:
    """``private`` is for text that contains a login."""
    _open()
    try:
        _user32.EmptyClipboard()
        for name in _PRIVATE_FORMATS if private else ():
            _put(_user32.RegisterClipboardFormatW(name), ctypes.c_uint32(0))
        _put(_CF_UNICODETEXT, ctypes.create_unicode_buffer(text))
    finally:
        _user32.CloseClipboard()
