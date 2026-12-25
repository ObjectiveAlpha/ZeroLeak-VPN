"""Encryption with the key that Windows keeps for this computer (DPAPI)."""

from __future__ import annotations

import ctypes
from collections.abc import Callable
from ctypes import wintypes

_NO_DIALOG = 0x1
# The key belongs to the computer and not to one account: several administrators may use the app,
# and a new Windows password must not cost anybody their servers. The permissions of the data
# folder keep everybody else on this computer out.
_THIS_COMPUTER = 0x4


class _Blob(ctypes.Structure):
    _fields_ = (("size", wintypes.DWORD), ("data", ctypes.c_void_p))


_crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
_kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
_kernel32.LocalFree.argtypes = (ctypes.c_void_p,)
for _function in (_crypt32.CryptProtectData, _crypt32.CryptUnprotectData):
    _function.argtypes = (
        ctypes.POINTER(_Blob), ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
        wintypes.DWORD, ctypes.POINTER(_Blob),
    )  # fmt: skip
    _function.restype = wintypes.BOOL


def _transform(function: Callable[..., int], data: bytes) -> bytes:
    source = ctypes.create_string_buffer(data, len(data))
    given, result = _Blob(len(data), ctypes.addressof(source)), _Blob()
    if not function(ctypes.byref(given), None, None, None, None, _NO_DIALOG | _THIS_COMPUTER, ctypes.byref(result)):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        return ctypes.string_at(result.data, result.size)
    finally:
        _kernel32.LocalFree(result.data)


def encrypt(data: bytes) -> bytes:
    return _transform(_crypt32.CryptProtectData, data)


def decrypt(data: bytes) -> bytes:
    """Raises ``OSError`` for data of another computer, and for damaged data."""
    return _transform(_crypt32.CryptUnprotectData, data)
