"""IKEv2 through the VPN client of Windows.

Windows makes the connection, but gives it no traffic (split tunneling). The core sends its traffic
into the adapter of the connection. That way the Kill Switch, direct routes and ad blocking work as
with every other server.
"""

from __future__ import annotations

import ctypes
import logging
import os
import secrets
import socket
import struct
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from ctypes import wintypes
from pathlib import Path

from ..constants import IKEV2_NAMES
from .shell import powershell_steps, quote

log = logging.getLogger(__name__)

ENTRY, TEST_ENTRY = IKEV2_NAMES
PORTS = (500, 4500)

_HOSTS = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "drivers" / "etc" / "hosts"
_MARK = b"# ZeroLeak IKEv2"
_ROUTE_METRIC = 9000  # only the core uses this way; for all others the real adapter stays the better one
_EXISTS = 183

# Windows offers weak keys (1024 bits) unless it is told otherwise. Most servers know the first set.
_METHODS = (
    "-AuthenticationTransformConstants SHA256128 -CipherTransformConstants AES256 -EncryptionMethod AES256 "
    "-IntegrityCheckMethod SHA256 -DHGroup Group14 -PfsGroup None",
    "-AuthenticationTransformConstants GCMAES256 -CipherTransformConstants GCMAES256 -EncryptionMethod AES256 "
    "-IntegrityCheckMethod SHA384 -DHGroup ECP384 -PfsGroup None",
)
_NO_COMMON_METHOD = 13868
_MESSAGES = {
    691: "The IKEv2 server refused the user name or password.",
    718: "The IKEv2 server did not answer in time.",
    800: "The IKEv2 server did not answer. It may be switched off, or your provider blocks IKEv2.",
    809: "The IKEv2 server did not answer. It may be switched off, or your provider blocks IKEv2.",
    868: "The address of the IKEv2 server was not found.",
    13801: "Windows does not trust the certificate of the IKEv2 server. Install the certificate that your provider gives you.",
    13806: "Windows does not trust the certificate of the IKEv2 server. Install the certificate that your provider gives you.",
    13868: "The IKEv2 server only accepts encryption methods that are too weak or unknown to Windows.",
}


class DialError(OSError):
    """Windows could not connect. The text is for the user."""


class _DialParams(ctypes.Structure):  # RASDIALPARAMSW
    _pack_ = 4
    _fields_ = [
        ("size", wintypes.DWORD),
        ("entry", wintypes.WCHAR * 257),
        ("phone", wintypes.WCHAR * 129),
        ("callback", wintypes.WCHAR * 129),
        ("user", wintypes.WCHAR * 257),
        ("password", wintypes.WCHAR * 257),
        ("domain", wintypes.WCHAR * 16),
        ("sub_entry", wintypes.DWORD),
        ("callback_id", ctypes.c_size_t),
        ("interface", wintypes.DWORD),
    ]


_problem = ""  # why the last attempt failed
_open: dict[str, wintypes.HANDLE] = {}
_lock = threading.Lock()  # Windows makes one of these connections at a time
_test_lock = threading.Lock()


def _ras() -> ctypes.WinDLL:
    return ctypes.WinDLL("rasapi32")


def _message(code: int) -> str:
    if code in _MESSAGES:
        return _MESSAGES[code]
    text = ctypes.create_unicode_buffer(512)
    if _ras().RasGetErrorStringW(wintypes.UINT(code), text, wintypes.DWORD(len(text))):
        text.value = ctypes.FormatError(code)
    return f"Windows could not connect to the IKEv2 server: {text.value.strip()} ({code})"


# --------------------------------------------------------------------------- the entry in Windows


def _remove_entry(name: str) -> None:
    if _ras().RasValidateEntryNameW(None, name) == _EXISTS:
        _ras().RasDeleteEntryW(None, name)


def _create_entry(name: str, server: str, method: str) -> None:
    _remove_entry(name)
    errors = powershell_steps(
        "Step 'IKEv2 connection' { "
        f"Add-VpnConnection -Name {quote(name)} -ServerAddress {quote(server)} -TunnelType Ikev2 -AuthenticationMethod Eap "
        "-EncryptionLevel Maximum -SplitTunneling -Force -WarningAction SilentlyContinue }\n"
        f"Step 'IKEv2 encryption' {{ Set-VpnConnectionIPsecConfiguration -ConnectionName {quote(name)} {method} -Force }}",
        label="create IKEv2 connection",
    )
    if errors:
        raise DialError(f"Windows could not create the IKEv2 connection: {errors[0]}")


def _write_hosts(change: bytes = b"") -> None:
    """Drop our line from the hosts file and add another one."""
    old = _HOSTS.read_bytes()
    new = b"".join(line for line in old.splitlines(keepends=True) if _MARK not in line)
    if change:
        new += (b"" if not new or new.endswith(b"\n") else b"\r\n") + change
    if new != old:
        _HOSTS.write_bytes(new)


@contextmanager
def _known_address(server: str, address: str) -> Iterator[None]:
    """Windows has to know the server by its name, because the certificate contains the name.

    The provider may answer wrongly, and the Kill Switch closes the DNS of Windows. So the address
    that ZeroLeak found stands in the hosts file for the seconds of the login.
    """
    if server == address:
        yield
        return
    try:
        _write_hosts(f"{address} {server} ".encode("ascii") + _MARK + b"\r\n")
    except (OSError, UnicodeError) as exc:
        log.warning("The hosts file could not be changed: %s", exc)
    try:
        yield
    finally:
        try:
            _write_hosts()
        except OSError as exc:
            log.warning("The hosts file could not be cleaned: %s", exc)


# --------------------------------------------------------------------------- connecting


def _dial_once(name: str, user: str, password: str) -> int:
    params = _DialParams(size=ctypes.sizeof(_DialParams), entry=name, user=user, password=password)
    handle = wintypes.HANDLE()
    code = _ras().RasDialW(None, None, ctypes.byref(params), 0, None, ctypes.byref(handle))
    if code == 0:
        _open[name] = handle
    elif handle:
        _hang_up(handle)
    return code


def last_problem() -> str:
    return _problem or _MESSAGES[809]


def _hang_up(handle: wintypes.HANDLE) -> None:
    _ras().RasHangUpW(handle)
    status = ctypes.create_string_buffer(2048)
    deadline = time.monotonic() + 4
    while time.monotonic() < deadline:  # Windows needs a moment; another call too early would disturb it
        ctypes.memmove(status, struct.pack("<I", _STATUS_SIZE), 4)
        if _ras().RasGetConnectStatusW(handle, status):
            break
        time.sleep(0.1)


_STATUS_SIZE = 4 + 4 + 4 + 2 * 17 + 2 * 129 + 2 * 128 + 2  # RASCONNSTATUSW without the parts of newer versions


def dial(name: str, server: str, address: str, user: str, password: str) -> None:
    """Connect. Raises :class:`DialError` with a message for the user."""
    global _problem
    _problem = ""
    hang_up(name)
    with _lock:
        code = _NO_COMMON_METHOD
        try:
            with _known_address(server, address):
                for method in _METHODS:
                    _create_entry(name, server, method)
                    if (code := _dial_once(name, user, password)) != _NO_COMMON_METHOD:
                        break
            if code:
                log.info("IKEv2 failed with code %s", code)
                raise DialError(_message(code))
            errors = powershell_steps(
                f"Step 'IKEv2 route' {{ New-NetRoute -DestinationPrefix '0.0.0.0/0' -InterfaceAlias {quote(name)} "
                f"-RouteMetric {_ROUTE_METRIC} -PolicyStore ActiveStore | Out-Null }}",
                label="route into IKEv2",
            )
            if errors:
                raise DialError(f"Windows could not use the IKEv2 connection: {errors[0]}")
        except OSError as exc:
            _problem = str(exc)
            _close(name)
            raise
    log.info("IKEv2 is connected")


def _close(name: str) -> None:
    if handle := _open.pop(name, None):
        _hang_up(handle)
    _remove_entry(name)


def hang_up(name: str = ENTRY) -> None:
    """Disconnect and leave nothing behind in the settings of Windows."""
    with _lock:
        _close(name)


def clean_up() -> None:
    """After a crash: end the old connections and remove what they left."""
    for name in (ENTRY, TEST_ENTRY):
        if _ras().RasValidateEntryNameW(None, name) == _EXISTS:
            powershell_steps(f"Step 'Old IKEv2 connection' {{ rasdial.exe {quote(name)} /disconnect | Out-Null }}", label="end old IKEv2")
            hang_up(name)
    try:
        _write_hosts()
    except OSError as exc:
        log.warning("The hosts file could not be cleaned: %s", exc)


@contextmanager
def test_connection(server: str, address: str, user: str, password: str) -> Iterator[str]:
    """A connection for a test, next to the one in use. Yields the name of its adapter."""
    with _test_lock:
        dial(TEST_ENTRY, server, address, user, password)
        try:
            yield TEST_ENTRY
        finally:
            hang_up(TEST_ENTRY)


# --------------------------------------------------------------------------- the ping


def _payload(following: int, body: bytes) -> bytes:
    return struct.pack(">BBH", following, 0, len(body) + 4) + body


def _greeting() -> bytes:
    """The first message of IKEv2 (RFC 7296), offering AES-256, SHA-256 and the 2048 bit group."""
    transforms = (
        struct.pack(">BBHBBHHH", 3, 0, 12, 1, 0, 12, 0x800E, 256)
        + struct.pack(">BBHBBH", 3, 0, 8, 2, 0, 5)
        + struct.pack(">BBHBBH", 3, 0, 8, 3, 0, 12)
        + struct.pack(">BBHBBH", 0, 0, 8, 4, 0, 14)
    )
    proposal = struct.pack(">BBHBBBB", 0, 0, len(transforms) + 8, 1, 1, 0, 4) + transforms
    key = b"\x00" + secrets.token_bytes(255)
    body = _payload(34, proposal) + _payload(40, struct.pack(">HH", 14, 0) + key) + _payload(0, secrets.token_bytes(32))
    return secrets.token_bytes(8) + bytes(8) + struct.pack(">BBBBII", 33, 0x20, 34, 0x08, 0, len(body) + 28) + body


def ping(address: str, timeout: float, source: tuple[str, int] | None = None, port: int = PORTS[0]) -> int:
    """Milliseconds until the server answers the first message of a login. Raises ``OSError`` without an answer."""
    message = _greeting()
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        if source:
            sock.bind(source)
        sock.connect((address, port))
        started = time.perf_counter()
        for _ in range(2):  # a packet can get lost
            sock.settimeout(timeout / 2)
            sock.send(message)
            try:
                if sock.recv(4096)[:8] == message[:8]:
                    return max(1, round((time.perf_counter() - started) * 1000))
            except TimeoutError:
                started = time.perf_counter()
    raise OSError("The IKEv2 server did not answer")
