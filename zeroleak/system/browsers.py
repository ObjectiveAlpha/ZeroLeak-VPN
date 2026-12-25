"""Close the two side doors of browsers while Guardian is on: location and WebRTC.

A browser can find its position from the Wi-Fi networks around it, which no VPN can hide.
The official company policies of the browsers switch this off. Every previous value is
returned to the caller, which stores it in the session journal *before* the change.

Chrome, Edge and Brave notice a changed policy by themselves; Firefox reads it at its start.
"""

from __future__ import annotations

import json
import logging
import winreg
from collections.abc import Iterator
from typing import Any

import psutil

log = logging.getLogger(__name__)

_HKLM = winreg.HKEY_LOCAL_MACHINE
_ROOTS = (winreg.HKEY_CURRENT_USER, _HKLM)  # where a browser leaves its traces
_READ = winreg.KEY_READ | winreg.KEY_WOW64_64KEY
_WRITE = winreg.KEY_READ | winreg.KEY_WRITE | winreg.KEY_WOW64_64KEY

_POLICIES = r"SOFTWARE\Policies"
_CHROME = _POLICIES + r"\Google\Chrome"
_EDGE = _POLICIES + r"\Microsoft\Edge"
_BRAVE = _POLICIES + r"\BraveSoftware\Brave"
_FIREFOX = _POLICIES + r"\Mozilla\Firefox"

_NO_LOCATION = ("DefaultGeolocationSetting", 2)  # no website may ask for the location
_NO_DIRECT_UDP = "disable_non_proxied_udp"

# (keys that show the browser is installed, policy key, {name: value}). A number becomes a DWORD.
_BROWSERS: tuple[tuple[tuple[str, ...], str, dict[str, int | str]], ...] = (
    ((r"Software\Google\Chrome",), _CHROME, dict([_NO_LOCATION, ("WebRtcIPHandling", _NO_DIRECT_UDP)])),
    # Edge has its own name for the same policy and ignores the one of Chrome.
    ((r"Software\Microsoft\Edge",), _EDGE, dict([_NO_LOCATION, ("WebRtcLocalhostIpHandling", _NO_DIRECT_UDP)])),
    ((r"Software\BraveSoftware\Brave-Browser",), _BRAVE, dict([_NO_LOCATION, ("WebRtcIPHandling", _NO_DIRECT_UDP)])),
    ((r"Software\Mozilla\Firefox", r"Software\Mozilla\Mozilla Firefox"), _FIREFOX + r"\Permissions\Location", {"BlockNewRequests": 1}),
)
_FIREFOX_MARKERS = _BROWSERS[-1][0]

# Firefox takes other preferences as one JSON text, which may already hold entries of a company.
_PREFERENCES = "Preferences"
_FIREFOX_WEBRTC = "media.peerconnection.ice.proxy_only"

_RESTORABLE = {(policy, name) for _, policy, values in _BROWSERS for name in values} | {
    (_FIREFOX, _PREFERENCES),
    (_EDGE, "WebRtcIPHandling"),  # Edge does not know this name, so it must not stay behind
}

Record = dict[str, Any]
Value = int | str | list[str] | None


def _exists(path: str) -> bool:
    for root in _ROOTS:
        try:
            winreg.OpenKey(root, path, 0, _READ).Close()
            return True
        except OSError:
            continue
    return False


def _current(path: str, name: str) -> Value:
    try:
        with winreg.OpenKey(_HKLM, path, 0, _READ) as key:
            return winreg.QueryValueEx(key, name)[0]
    except OSError:
        return None


def _write(path: str, name: str, value: int | str | list[str]) -> None:
    kind = {int: winreg.REG_DWORD, str: winreg.REG_SZ}.get(type(value), winreg.REG_MULTI_SZ)
    with winreg.CreateKeyEx(_HKLM, path, 0, _WRITE) as key:
        winreg.SetValueEx(key, name, 0, kind, value)


def _firefox_preferences(present: Value) -> Value:
    """``present`` plus the rule that WebRTC may only use a proxy, i.e. no direct connection.

    Text that is not valid stays untouched: it belongs to somebody else.
    """
    text = "\n".join(present) if isinstance(present, list) else str(present or "")
    try:
        preferences = json.loads(text) if text.strip() else {}
        preferences[_FIREFOX_WEBRTC] = {"Value": True, "Status": "locked"}
    except (ValueError, TypeError):
        log.warning("The preferences policy of Firefox is not readable and is left alone")
        return present
    result = json.dumps(preferences, indent=2, ensure_ascii=False)
    return result if isinstance(present, str) else result.split("\n")


def _wanted() -> Iterator[tuple[str, str, Value, Value]]:
    """(key, name, present value, wanted value) of every installed browser."""
    for markers, policy, values in _BROWSERS:
        if any(map(_exists, markers)):
            for name, value in values.items():
                yield policy, name, _current(policy, name), value
    # With entries in the old format, Firefox does not look at the JSON text.
    if any(map(_exists, _FIREFOX_MARKERS)) and not _exists(rf"{_FIREFOX}\{_PREFERENCES}"):
        present = _current(_FIREFOX, _PREFERENCES)
        yield _FIREFOX, _PREFERENCES, present, _firefox_preferences(present)


def plan() -> list[Record]:
    """What :func:`apply` will change, with the present values. Read-only."""
    return [{"path": path, "name": name, "previous": present} for path, name, present, wanted in _wanted() if present != wanted]


def is_protected() -> bool:
    return not plan()


def apply() -> list[str]:
    """Set the policies. Returns problems."""
    errors = []
    for path, name, present, wanted in _wanted():
        if wanted is None or present == wanted:
            continue
        try:
            _write(path, name, wanted)
        except OSError as exc:
            log.warning("Browser policy %s cannot be set: %s", name, exc)
            errors.append(f"{name}: {exc}")
    return errors


def firefox_waits_for_restart(records: list[Record]) -> bool:
    """Whether a running Firefox does not know the change of ``records`` yet."""
    if not any(str(record.get("path")).startswith(_FIREFOX) for record in records):
        return False
    try:
        return any((process.info.get("name") or "").lower() == "firefox.exe" for process in psutil.process_iter(["name"]))
    except psutil.Error:
        return False


def is_restored(record: Record) -> bool:
    """Whether Windows shows the previous value of a record again. Unknown entries count as done."""
    path, name = str(record.get("path")), str(record.get("name"))
    return (path, name) not in _RESTORABLE or _current(path, name) == record.get("previous")


def restore(records: list[Record]) -> list[str]:
    """Undo :func:`apply` with the records of :func:`plan`."""
    errors = []
    for record in records:
        path, name, previous = str(record.get("path")), str(record.get("name")), record.get("previous")
        if is_restored(record):
            continue
        try:
            if previous is None:
                with winreg.OpenKey(_HKLM, path, 0, _WRITE) as key:
                    winreg.DeleteValue(key, name)
            else:
                _write(path, name, previous)
        except OSError as exc:
            log.warning("Browser policy %s cannot be restored: %s", name, exc)
            errors.append(f"{name}: {exc}")
            continue
        _remove_if_empty(path)
    return errors


def _remove_if_empty(path: str) -> None:
    """An empty policy key would still show 'managed by your organization' in some browsers."""
    while path.count("\\") > _POLICIES.count("\\"):
        try:
            with winreg.OpenKey(_HKLM, path, 0, _READ) as key:
                subkeys, values, _ = winreg.QueryInfoKey(key)
            if subkeys or values:
                return
            winreg.DeleteKeyEx(_HKLM, path, winreg.KEY_WOW64_64KEY, 0)
        except OSError as exc:
            log.debug("Policy key %s stays: %s", path, exc)
            return
        path = path.rpartition("\\")[0]
