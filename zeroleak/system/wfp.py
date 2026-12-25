"""Filters in the Windows Filtering Platform (WFP), the engine below the Windows Firewall.

A block of this engine wins over every rule of the Windows Firewall. The Kill Switch can
therefore lock the computer without changing the firewall settings or the rules of other
programs, and all changes take effect at once in a single transaction.

Every filter has a fixed key: a common prefix and a *slot* from 0 to 255. The emergency
script deletes them by these keys, without knowing anything else about this module.

Structures and identifiers follow ``fwpmtypes.h`` and ``fwpmu.h``. The sizes were compared
with the ones WireGuard for Windows checks in its tests (see ``tests/test_wfp.py``).
"""

from __future__ import annotations

import contextlib
import ctypes
import ipaddress
import logging
import uuid
from collections.abc import Collection, Iterable, Iterator, Mapping
from ctypes import wintypes
from dataclasses import dataclass
from typing import Any

log = logging.getLogger(__name__)

SLOTS = range(256)
# While these four exist, everything that no other filter allows is refused.
BLOCK_SLOTS = range(4)

# "ZeroLeak" and "VPN" in ASCII; the last three bytes tell the objects apart.
_PREFIX = "5a65726f-4c65-616b-8e0a-56504e"
_TEST_PREFIX = "5a65726f-4c65-616b-8e0a-746573"
_DISPLAY_NAME = "ZeroLeak VPN"

CONNECT_V4, CONNECT_V6 = "connect4", "connect6"  # a program opens a connection
ACCEPT_V4, ACCEPT_V6 = "accept4", "accept6"  # a connection from outside arrives

_LAYERS = {
    CONNECT_V4: "c38d57d1-05a7-4c33-904f-7fbceee60e82",
    CONNECT_V6: "4a72393b-319f-44bc-84c3-ba54dcb3b6b4",
    ACCEPT_V4: "e1cd9fe7-f4b5-4273-96c0-592e487b8650",
    ACCEPT_V6: "a3b42c97-9f04-4672-b87e-cee9c483257f",
}
_FIELDS = {
    "program": "d78e1e87-8644-4ea5-9437-d809ecefc971",
    "interface": "4cd62a49-59c3-4969-b7f3-bda5d32890a4",
    "remote_address": "b235ae9a-1d64-49b8-a44c-5ff3d9095045",
    "local_address": "d9ee00de-c1ef-4617-bfe3-ffd8f5a08957",
    "remote_port": "c35a604d-d22b-4e1a-91b4-68f674ee674b",
    "local_port": "0c1ba1af-5765-453f-af22-a8f791ac775b",
    "protocol": "3971ef2b-623e-4f9a-8cb1-6e79b806b9a7",
    "flags": "632ce23b-5167-435c-86d7-e903684aa80c",
}

# FWP_DATA_TYPE
_UINT8, _UINT16, _UINT32, _UINT64 = 1, 2, 3, 4
_BYTE_BLOB = 12
_V4_MASK, _V6_MASK = 0x100, 0x101
# FWP_MATCH_TYPE
_EQUAL, _FLAGS_ALL_SET = 0, 6
# FWP_ACTION_TYPE
_BLOCK, _PERMIT = 0x1001, 0x1002

_FLAG_PERSISTENT = 0x1
_FLAG_FINAL = 0x8  # FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT
_SESSION_DYNAMIC = 0x1
_CONDITION_IS_LOOPBACK = 0x1
_RPC_C_AUTHN_WINNT = 10

_ACCESS_DENIED = 5
_NOT_FOUND = {0x80320003, 0x80320005, 0x80320007, 0x80320008}  # filter, provider, sublayer, object
_ALREADY_EXISTS = 0x80320009
_SERVICE_OFF = {1062, 1722, 1753, 0x800706BA, 0x800706D9}  # the Base Filtering Engine does not answer


class WfpError(OSError):
    """Windows refused an operation on its filtering engine."""

    def __init__(self, code: int, action: str) -> None:
        signed = code - 0x1_0000_0000 if code & 0x8000_0000 else code
        text = ctypes.FormatError(signed).strip() if hasattr(ctypes, "FormatError") else ""
        super().__init__(f"{action}: {text or 'unknown error'} (0x{code:08X})")
        self.code = code

    @property
    def service_is_off(self) -> bool:
        return self.code in _SERVICE_OFF

    @property
    def is_denied(self) -> bool:
        return self.code == _ACCESS_DENIED


# --------------------------------------------------------------------------- structures


class Guid(ctypes.Structure):
    _fields_ = [("data1", ctypes.c_uint32), ("data2", ctypes.c_uint16), ("data3", ctypes.c_uint16), ("data4", ctypes.c_ubyte * 8)]

    @classmethod
    def parse(cls, text: str) -> Guid:
        return cls.from_buffer_copy(uuid.UUID(text).bytes_le)


class _DisplayData(ctypes.Structure):
    _fields_ = [("name", ctypes.c_wchar_p), ("description", ctypes.c_wchar_p)]


class _ByteBlob(ctypes.Structure):
    _fields_ = [("size", ctypes.c_uint32), ("data", ctypes.c_void_p)]


class _Value(ctypes.Structure):
    """FWP_VALUE0: small numbers are stored in place, everything else as a pointer."""

    _fields_ = [("type", ctypes.c_uint32), ("value", ctypes.c_size_t)]


class _V4Mask(ctypes.Structure):
    _fields_ = [("address", ctypes.c_uint32), ("mask", ctypes.c_uint32)]


class _V6Mask(ctypes.Structure):
    _fields_ = [("address", ctypes.c_ubyte * 16), ("prefix", ctypes.c_uint8)]


class _Condition(ctypes.Structure):
    _fields_ = [("field", Guid), ("match", ctypes.c_uint32), ("value", _Value)]


class _Action(ctypes.Structure):
    _fields_ = [("type", ctypes.c_uint32), ("filter_type", Guid)]


class _Context(ctypes.Union):
    _fields_ = [("raw", ctypes.c_uint64), ("provider_context", Guid)]


class _Filter(ctypes.Structure):
    _fields_ = [
        ("key", Guid),
        ("display", _DisplayData),
        ("flags", ctypes.c_uint32),
        ("provider", ctypes.POINTER(Guid)),
        ("provider_data", _ByteBlob),
        ("layer", Guid),
        ("sublayer", Guid),
        ("weight", _Value),
        ("condition_count", ctypes.c_uint32),
        ("conditions", ctypes.POINTER(_Condition)),
        ("action", _Action),
        ("context", _Context),
        ("reserved", ctypes.c_void_p),
        ("filter_id", ctypes.c_uint64),
        ("effective_weight", _Value),
    ]


class _Session(ctypes.Structure):
    _fields_ = [
        ("key", Guid),
        ("display", _DisplayData),
        ("flags", ctypes.c_uint32),
        ("wait_ms", ctypes.c_uint32),
        ("process_id", ctypes.c_uint32),
        ("sid", ctypes.c_void_p),
        ("user", ctypes.c_wchar_p),
        ("kernel_mode", ctypes.c_int),
    ]


class _Provider(ctypes.Structure):
    _fields_ = [
        ("key", Guid),
        ("display", _DisplayData),
        ("flags", ctypes.c_uint32),
        ("data", _ByteBlob),
        ("service", ctypes.c_wchar_p),
    ]


class _Sublayer(ctypes.Structure):
    _fields_ = [
        ("key", Guid),
        ("display", _DisplayData),
        ("flags", ctypes.c_uint32),
        ("provider", ctypes.POINTER(Guid)),
        ("provider_data", _ByteBlob),
        ("weight", ctypes.c_uint16),
    ]


# --------------------------------------------------------------------------- description of a filter


@dataclass(frozen=True)
class Condition:
    """One test. Conditions on the same field are alternatives; different fields must all match."""

    field: str
    value: int | str | ipaddress.IPv4Network | ipaddress.IPv6Network


def program(path: str) -> Condition:
    return Condition("program", str(path))


def interface(luid: int) -> Condition:
    return Condition("interface", luid)


def remote(network: str) -> Condition:
    return Condition("remote_address", ipaddress.ip_network(network))


def local(network: str) -> Condition:
    return Condition("local_address", ipaddress.ip_network(network))


def remote_port(number: int) -> Condition:
    return Condition("remote_port", number)


def local_port(number: int) -> Condition:
    return Condition("local_port", number)


def protocol(number: int) -> Condition:
    return Condition("protocol", number)


def loopback() -> Condition:
    return Condition("flags", _CONDITION_IS_LOOPBACK)


@dataclass(frozen=True)
class Filter:
    """The matching filter with the highest weight (0 to 15) decides.

    ``final`` makes a permit binding for the Windows Firewall too. Every other permit only
    means that this app has no objection; the Windows Firewall still applies its own rules.
    """

    name: str
    layer: str
    permit: bool
    weight: int
    conditions: tuple[Condition, ...] = ()
    final: bool = False


# --------------------------------------------------------------------------- calls into Windows


def _library() -> Any:
    library = ctypes.WinDLL("fwpuclnt")
    handle, key = wintypes.HANDLE, ctypes.POINTER(Guid)
    signatures: dict[str, list[Any]] = {
        "FwpmEngineOpen0": [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_void_p, ctypes.POINTER(_Session), ctypes.POINTER(handle)],
        "FwpmEngineClose0": [handle],
        "FwpmTransactionBegin0": [handle, ctypes.c_uint32],
        "FwpmTransactionCommit0": [handle],
        "FwpmTransactionAbort0": [handle],
        "FwpmProviderAdd0": [handle, ctypes.POINTER(_Provider), ctypes.c_void_p],
        "FwpmSubLayerAdd0": [handle, ctypes.POINTER(_Sublayer), ctypes.c_void_p],
        "FwpmFilterAdd0": [handle, ctypes.POINTER(_Filter), ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint64)],
        "FwpmFilterGetByKey0": [handle, key, ctypes.POINTER(ctypes.c_void_p)],
        "FwpmFilterDeleteByKey0": [handle, key],
        "FwpmSubLayerDeleteByKey0": [handle, key],
        "FwpmProviderDeleteByKey0": [handle, key],
        "FwpmGetAppIdFromFileName0": [ctypes.c_wchar_p, ctypes.POINTER(ctypes.POINTER(_ByteBlob))],
    }
    for name, arguments in signatures.items():
        function = getattr(library, name)
        function.argtypes, function.restype = arguments, ctypes.c_uint32
    library.FwpmFreeMemory0.argtypes, library.FwpmFreeMemory0.restype = [ctypes.POINTER(ctypes.c_void_p)], None
    return library


def filter_key(slot: int, prefix: str = _PREFIX) -> str:
    return f"{prefix}0300{slot:02x}"


class Engine:
    """An open session with the filtering engine. Use it as a context manager.

    ``dynamic`` is for tests: such filters disappear when the session ends, and they have
    other keys, so a test can never remove or change the real lock of a running app.
    """

    def __init__(self, *, dynamic: bool = False) -> None:
        self._dynamic = dynamic
        self._prefix = _TEST_PREFIX if dynamic else _PREFIX
        self._provider, self._sublayer = self._prefix + "010000", self._prefix + "020000"
        self._api = _library()
        self._handle = wintypes.HANDLE()

    def __enter__(self) -> Engine:
        session = _Session()
        session.display.name = _DISPLAY_NAME
        session.flags = _SESSION_DYNAMIC if self._dynamic else 0
        session.wait_ms = 10_000
        code = self._api.FwpmEngineOpen0(None, _RPC_C_AUTHN_WINNT, None, ctypes.byref(session), ctypes.byref(self._handle))
        self._check(code, "Open the filtering engine")
        return self

    def __exit__(self, *_: object) -> None:
        self._api.FwpmEngineClose0(self._handle)

    @staticmethod
    def _check(code: int, action: str, ignore: Iterable[int] = ()) -> int:
        if code and code not in ignore:
            raise WfpError(code, action)
        return code

    # ------------------------------------------------------------------ reading

    def existing(self, slots: Iterable[int] = SLOTS) -> set[int]:
        """The slots that hold a filter at the moment."""
        found = set()
        for slot in slots:
            entry = ctypes.c_void_p()
            key = Guid.parse(filter_key(slot, self._prefix))
            code = self._api.FwpmFilterGetByKey0(self._handle, ctypes.byref(key), ctypes.byref(entry))
            if self._check(code, "Read a filter", _NOT_FOUND) == 0:
                found.add(slot)
                self._api.FwpmFreeMemory0(ctypes.byref(entry))
        return found

    # ------------------------------------------------------------------ writing

    @contextlib.contextmanager
    def _transaction(self) -> Iterator[None]:
        """All or nothing: other programs never see a half-built lock."""
        self._check(self._api.FwpmTransactionBegin0(self._handle, 0), "Begin a change")
        try:
            yield
            self._check(self._api.FwpmTransactionCommit0(self._handle), "Finish a change")
        except BaseException:
            self._api.FwpmTransactionAbort0(self._handle)
            raise

    def replace(self, slots: Collection[int], filters: Mapping[int, Filter], *, persistent: bool = False) -> None:
        """Remove what is in ``slots`` and put ``filters`` (slot: filter) there instead.

        Persistent filters survive a crash of the app and a restart of the computer.
        """
        if not set(filters) <= set(slots):
            raise ValueError("A filter lies outside its slots")
        old = self.existing(slots)
        with self._transaction():
            for slot in old:
                self._delete(slot)
            if filters:
                self._add_containers()
            for slot, item in filters.items():
                self._add(slot, item, persistent=persistent)

    def clear(self) -> None:
        """Remove every trace of this app from the engine."""
        old = self.existing()
        with self._transaction():
            for slot in old:
                self._delete(slot)
        # Not in the transaction above: nothing is blocked any more, whatever happens here.
        for function, key in (("FwpmSubLayerDeleteByKey0", self._sublayer), ("FwpmProviderDeleteByKey0", self._provider)):
            code = getattr(self._api, function)(self._handle, ctypes.byref(Guid.parse(key)))
            if code and code not in _NOT_FOUND:
                log.debug("%s: %s", function, WfpError(code, "Clean up"))

    def _delete(self, slot: int) -> None:
        key = Guid.parse(filter_key(slot, self._prefix))
        code = self._api.FwpmFilterDeleteByKey0(self._handle, ctypes.byref(key))
        self._check(code, "Remove a filter", _NOT_FOUND)

    def _add_containers(self) -> None:
        """The provider names the owner; the sublayer has the highest possible priority."""
        flags = 0 if self._dynamic else _FLAG_PERSISTENT
        provider = _Provider(key=Guid.parse(self._provider), flags=flags)
        provider.display.name = _DISPLAY_NAME
        self._check(self._api.FwpmProviderAdd0(self._handle, ctypes.byref(provider), None), "Add the provider", {_ALREADY_EXISTS})
        sublayer = _Sublayer(key=Guid.parse(self._sublayer), flags=flags, weight=0xFFFF)
        sublayer.display.name = _DISPLAY_NAME + " Kill Switch"
        sublayer.provider = ctypes.pointer(Guid.parse(self._provider))
        self._check(self._api.FwpmSubLayerAdd0(self._handle, ctypes.byref(sublayer), None), "Add the sublayer", {_ALREADY_EXISTS})

    def _add(self, slot: int, item: Filter, *, persistent: bool) -> None:
        keep: list[Any] = []  # memory that Windows reads during the call
        entry = _Filter(
            key=Guid.parse(filter_key(slot, self._prefix)),
            layer=Guid.parse(_LAYERS[item.layer]),
            sublayer=Guid.parse(self._sublayer),
        )
        entry.display.name = f"ZeroLeak: {item.name}"
        entry.flags = (_FLAG_PERSISTENT if persistent else 0) | (_FLAG_FINAL if item.final else 0)
        entry.provider = ctypes.pointer(Guid.parse(self._provider))
        entry.weight = _Value(_UINT8, item.weight)
        entry.action.type = _PERMIT if item.permit else _BLOCK
        if item.conditions:
            array = (_Condition * len(item.conditions))()
            for target, condition in zip(array, item.conditions, strict=True):
                target.field = Guid.parse(_FIELDS[condition.field])
                target.match = _FLAGS_ALL_SET if condition.field == "flags" else _EQUAL
                target.value = self._value(condition, keep)
            entry.condition_count, entry.conditions = len(array), array
        try:
            identifier = ctypes.c_uint64()
            code = self._api.FwpmFilterAdd0(self._handle, ctypes.byref(entry), None, ctypes.byref(identifier))
            self._check(code, f"Add the filter '{item.name}'")
        finally:
            for memory in keep:
                if isinstance(memory, ctypes.POINTER(_ByteBlob)):
                    self._api.FwpmFreeMemory0(ctypes.byref(ctypes.cast(memory, ctypes.c_void_p)))

    def _value(self, condition: Condition, keep: list[Any]) -> _Value:
        value = condition.value

        def by_pointer(kind: int, memory: Any) -> _Value:
            keep.append(memory)
            return _Value(kind, ctypes.addressof(memory))

        if condition.field == "program":
            blob = ctypes.POINTER(_ByteBlob)()
            self._check(self._api.FwpmGetAppIdFromFileName0(str(value), ctypes.byref(blob)), f"Find the program {value}")
            keep.append(blob)
            return _Value(_BYTE_BLOB, ctypes.addressof(blob.contents))
        if isinstance(value, ipaddress.IPv4Network):
            return by_pointer(_V4_MASK, _V4Mask(int(value.network_address), int(value.netmask)))
        if isinstance(value, ipaddress.IPv6Network):
            address = (ctypes.c_ubyte * 16).from_buffer_copy(value.network_address.packed)
            return by_pointer(_V6_MASK, _V6Mask(address, value.prefixlen))
        assert isinstance(value, int)
        if condition.field == "interface":
            return by_pointer(_UINT64, ctypes.c_uint64(value))
        kind = {"protocol": _UINT8, "flags": _UINT32}.get(condition.field, _UINT16)
        return _Value(kind, value)


# --------------------------------------------------------------------------- shortcuts


def is_locked() -> bool:
    """Whether the Kill Switch of this app refuses everything outside the tunnel right now."""
    try:
        with Engine() as engine:
            return engine.existing(BLOCK_SLOTS) == set(BLOCK_SLOTS)
    except OSError as exc:
        log.debug("The filtering engine cannot be read: %s", exc)
        return False


def interface_luid(alias: str) -> int:
    """The permanent number of a network adapter, 0 when it does not exist."""
    luid = ctypes.c_uint64()
    function = ctypes.WinDLL("iphlpapi").ConvertInterfaceAliasToLuid
    function.argtypes, function.restype = [ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_uint64)], ctypes.c_uint32
    return 0 if function(alias, ctypes.byref(luid)) else luid.value
