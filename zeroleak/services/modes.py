"""Modes: one click sets all switches that fit an activity.

The built-in modes can be changed by the user and reset again, and the user can add own
modes. Only Guardian is fixed: its purpose is that nothing in it can be weaker than possible.
"""

from __future__ import annotations

import logging
import uuid
from typing import Any

from ..errors import UserError
from .settings import CHOICES, SettingsStore

log = logging.getLogger(__name__)

Values = dict[str, Any]

GUARDIAN = "guardian"

_BASE: Values = {
    "killswitch": True,
    "strict_killswitch": False,
    "anti_geo": True,
    "webrtc_guard": True,
    "full_os_spoof": True,
    "smart_iran_bypass": True,
    "adblock": False,
    "auto_failover": True,
    "auto_tune": True,
    "keepalive_mtu": True,
    "smart_goal": "balanced",
    "guardian": False,
}

DEFAULTS: dict[str, Values] = {
    # Everything at its strictest, plus the service that watches and repairs the protection.
    GUARDIAN: {**_BASE, "strict_killswitch": True, "smart_iran_bypass": False, "adblock": True, "guardian": True},
    "daily": _BASE,
    "gaming": {**_BASE, "smart_goal": "ping"},
    "streaming": {**_BASE, "smart_goal": "speed", "adblock": True},
    # Windows keeps its own region, so calendars stay correct.
    "work": {**_BASE, "full_os_spoof": False},
    # Local banks refuse foreign addresses, so they are opened directly with real settings.
    "banking": {**_BASE, "full_os_spoof": False, "adblock": True},
    "privacy": {**_BASE, "strict_killswitch": True, "smart_iran_bypass": False, "adblock": True},
}

EDITABLE = tuple(key for key in _BASE if key != "guardian")
MAX_CUSTOM_MODES = 20


def _clean(values: Any) -> Values:
    """Complete, valid switches from user input or from the settings file."""
    source = values if isinstance(values, dict) else {}
    result = dict(_BASE)
    for key in EDITABLE:
        value = source.get(key)
        valid = value in CHOICES[key] if key in CHOICES else isinstance(value, bool)
        if valid:
            result[key] = value
    return result


class ModeBook:
    def __init__(self, settings: SettingsStore) -> None:
        self._settings = settings

    def values(self, mode_id: str) -> Values:
        stored = self._settings.values
        if mode_id in DEFAULTS:
            override = stored.mode_overrides.get(mode_id) if mode_id != GUARDIAN else None
            return _clean(override) if override else dict(DEFAULTS[mode_id])
        custom = stored.custom_modes.get(mode_id)
        if not isinstance(custom, dict):
            raise UserError("This mode does not exist.", "bad_mode")
        return _clean(custom.get("values"))

    def _ids(self) -> list[str]:
        custom = self._settings.values.custom_modes
        return [*DEFAULTS, *(name for name, item in custom.items() if isinstance(item, dict))]

    def view(self) -> list[dict[str, Any]]:
        stored = self._settings.values
        result = []
        for mode_id in self._ids():
            custom = {} if mode_id in DEFAULTS else stored.custom_modes[mode_id]
            result.append(
                {
                    "id": mode_id,
                    "builtin": mode_id in DEFAULTS,
                    "locked": mode_id == GUARDIAN,
                    "changed": mode_id in DEFAULTS and self.values(mode_id) != DEFAULTS[mode_id],
                    "label": str(custom.get("label") or ""),
                    "text": str(custom.get("text") or ""),
                    "values": self.values(mode_id),
                }
            )
        return result

    def current(self) -> str:
        """The chosen mode while all its switches still match, or 'custom'."""
        stored = self._settings.values

        def matches(mode_id: str) -> bool:
            return all(getattr(stored, key) == value for key, value in self.values(mode_id).items())

        ids = self._ids()
        if stored.active_mode in ids:
            ids.insert(0, stored.active_mode)
        return next((mode_id for mode_id in ids if matches(mode_id)), "custom")

    def check_guardian(self, changes: Values) -> None:
        """While Guardian is on, no single switch may be made weaker."""
        fixed = DEFAULTS[GUARDIAN]
        if self._settings.values.guardian and any(key in fixed and fixed[key] != value for key, value in changes.items()):
            raise UserError("Guardian keeps this switch at its strictest. Choose another mode first.", "locked_mode")

    # ------------------------------------------------------------------ changes

    def apply(self, mode_id: str) -> set[str]:
        """Use a mode. Returns the names of the settings that are different now."""
        values = self.values(mode_id)
        stored = self._settings.values
        changed = {key for key, value in values.items() if getattr(stored, key) != value}
        stored.active_mode = mode_id
        self._settings.update(values)
        log.info("Mode '%s' chosen, changed: %s", mode_id, ", ".join(sorted(changed)) or "nothing")
        return changed

    def save(self, mode_id: str, label: str, text: str, values: Any) -> str:
        """Change a mode or, without an id, create a new one. Returns its id."""
        stored, clean = self._settings.values, _clean(values)
        if mode_id == GUARDIAN:
            raise UserError("Guardian always uses the strictest settings and cannot be changed.", "locked_mode")
        if mode_id in DEFAULTS:
            if clean == DEFAULTS[mode_id]:
                stored.mode_overrides.pop(mode_id, None)
            else:
                stored.mode_overrides[mode_id] = clean
        else:
            label = " ".join(label.split())[:30]
            if not label:
                raise UserError("Give your mode a name.", "no_name")
            if not mode_id:
                if len(stored.custom_modes) >= MAX_CUSTOM_MODES:
                    raise UserError(f"You can have up to {MAX_CUSTOM_MODES} modes of your own.", "too_many")
                mode_id = f"my_{uuid.uuid4().hex[:8]}"
            elif mode_id not in stored.custom_modes:
                raise UserError("This mode does not exist.", "bad_mode")
            stored.custom_modes[mode_id] = {"label": label, "text": " ".join(text.split())[:140], "values": clean}
        self._settings.save()
        log.info("Mode '%s' saved", mode_id)
        return mode_id

    def reset(self, mode_id: str = "") -> None:
        """Give one built-in mode, or all of them, the original switches back."""
        overrides = self._settings.values.mode_overrides
        if mode_id:
            overrides.pop(mode_id, None)
        else:
            overrides.clear()
        self._settings.save()
        log.info("Mode reset: %s", mode_id or "all")

    def delete(self, mode_id: str) -> None:
        if self._settings.values.custom_modes.pop(mode_id, None) is None:
            raise UserError("This mode does not exist.", "bad_mode")
        self._settings.save()
        log.info("Mode '%s' deleted", mode_id)
