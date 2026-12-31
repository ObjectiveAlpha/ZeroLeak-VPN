"""User settings."""

from __future__ import annotations

import ipaddress
import logging
import threading
from dataclasses import asdict, dataclass, field, fields
from typing import Any

from ..errors import UserError
from ..paths import DATA_DIR, SETTINGS_FILE
from ..storage import read_json, write_json
from ..system import regions
from ..texts import LANGUAGES
from ..utils import version_key

log = logging.getLogger(__name__)

RESTORE_POLICIES = ("ask", "home", "session", "first_run")
CHOICES = {
    "restore_policy": RESTORE_POLICIES,
    "theme": ("system", "dark", "light"),
    "language": LANGUAGES,
    "smart_goal": ("balanced", "ping", "speed"),
    "keep_awake": ("off", "connected", "always"),
    "close_action": ("ask", "close", "tray", "locked"),
    "app_mode": ("vpn", "dns"),
    "font": ("mix", "vazirmatn", "kalameh", "yekanbakh"),
}
DNS_MODES = ("keep", "auto", "custom")


@dataclass
class HomeProfile:
    """The user's default location: what Windows should look like without the VPN."""

    confirmed: bool = False
    timezone: str = ""
    geo_id: int = -1
    geo_name: str = ""
    culture: str = ""
    dns_mode: str = "keep"
    dns_servers: list[str] = field(default_factory=list)
    location_service: bool = True


@dataclass
class Settings:
    selected_server_id: str = ""
    sub_url: str = ""  # ServerStore moves it to the encrypted list
    auto_failover: bool = True
    auto_reconnect: bool = True  # while the Kill Switch keeps the internet closed after a drop
    tls_fragment: bool = True
    mux_enabled: bool = False
    smart_iran_bypass: bool = True
    custom_bypass_domains: list[str] = field(default_factory=list)
    custom_bypass_ips: list[str] = field(default_factory=list)
    custom_bypass_counts: dict[str, int] = field(default_factory=dict)
    killswitch: bool = True
    anti_geo: bool = True
    webrtc_guard: bool = True
    keepalive_mtu: bool = True
    full_os_spoof: bool = True
    split_safety_lock: bool = True
    split_direct_apps: list[str] = field(default_factory=list)
    strict_killswitch: bool = False
    restore_policy: str = "ask"
    theme: str = "system"
    language: str = LANGUAGES[0]
    tutorial_seen: bool = False  # the Learn page was opened, or the user does not want to be reminded
    auto_tune: bool = True
    smart_goal: str = "balanced"
    adblock: bool = False
    adblock_exceptions: list[str] = field(default_factory=list)
    keep_awake: str = "off"
    keep_display_on: bool = False
    block_shutdown: bool = True  # as long as keep_awake is in effect
    close_action: str = "ask"  # what the X of the window does; "locked": close and keep the internet blocked
    start_with_windows: bool = False
    connect_on_start: bool = False
    hotkey: bool = True
    font: str = "mix"
    guardian: bool = False
    auto_update: bool = True
    skipped_version: str = ""  # the user went back from it, or it does not run here; only newer ones come by themselves
    active_mode: str = "daily"
    custom_sites: list[dict[str, Any]] = field(default_factory=list)
    custom_modes: dict[str, Any] = field(default_factory=dict)
    mode_overrides: dict[str, Any] = field(default_factory=dict)
    app_mode: str = "vpn"  # the VPN, or only another DNS
    dns_choice: str = ""  # the DNS that was used last
    dns_custom: list[dict[str, Any]] = field(default_factory=list)
    dns_hidden: list[str] = field(default_factory=list)  # deleted entries of the original list
    home: HomeProfile = field(default_factory=HomeProfile)


_SIMPLE_KEYS = {
    "auto_failover", "auto_reconnect", "tls_fragment", "mux_enabled", "smart_iran_bypass", "killswitch", "anti_geo", "webrtc_guard",
    "keepalive_mtu", "full_os_spoof", "split_safety_lock", "strict_killswitch", "auto_tune", "adblock",
    "keep_display_on", "block_shutdown", "start_with_windows", "connect_on_start", "hotkey",
    "guardian", "tutorial_seen", "auto_update",
}  # fmt: skip

# Structured values; the services that use them check every entry themselves.
_STRUCTURED = {"custom_sites": list, "dns_custom": list, "custom_modes": dict, "mode_overrides": dict}


def _coerce(default: Any, value: Any) -> Any:
    """Accept a stored value only when it has the expected type."""
    if isinstance(default, bool):
        return value if isinstance(value, bool) else default
    if isinstance(default, int):
        return value if isinstance(value, int) and not isinstance(value, bool) else default
    if isinstance(default, list):
        return [item for item in value if isinstance(item, str)] if isinstance(value, list) else default
    if isinstance(default, dict):
        return {str(k): v for k, v in value.items() if isinstance(v, int)} if isinstance(value, dict) else default
    return value if isinstance(value, str) else default


def _load(instance: Any, data: dict[str, Any]) -> None:
    for item in fields(instance):
        if item.name in _STRUCTURED:
            if isinstance(data.get(item.name), _STRUCTURED[item.name]):
                setattr(instance, item.name, data[item.name])
        elif item.name in data and item.name != "home":
            setattr(instance, item.name, _coerce(getattr(instance, item.name), data[item.name]))


class SettingsStore:
    def __init__(self) -> None:
        self._lock = threading.RLock()
        self.values = Settings()
        data = read_json(SETTINGS_FILE, {})
        if isinstance(data, dict):
            _load(self.values, data)
            if isinstance(data.get("home"), dict):
                home = self.values.home
                _load(home, data["home"])
                home.geo_name = regions.name_of(home.geo_id) or home.geo_name  # it could be a translated name
        defaults = Settings()
        for key, allowed in CHOICES.items():
            if getattr(self.values, key) not in allowed:
                setattr(self.values, key, getattr(defaults, key))

    def save(self) -> None:
        with self._lock:
            write_json(SETTINGS_FILE, asdict(self.values))

    def public(self) -> dict[str, Any]:
        """Settings for the UI."""
        data = asdict(self.values)
        del data["sub_url"]
        return data

    def update(self, changes: dict[str, Any]) -> None:
        with self._lock:
            for key, value in changes.items():
                if key in _SIMPLE_KEYS and isinstance(value, bool):
                    setattr(self.values, key, value)
                elif key in CHOICES and value in CHOICES[key]:
                    setattr(self.values, key, value)
                else:
                    raise UserError(f"'{key}' is not a valid setting.", "bad_setting")
                log.info("Setting %s = %s", key, value)
            self.save()

    def update_home(self, data: dict[str, Any]) -> None:
        """Validate and store the user's default location."""
        servers = []
        for raw in data.get("dns_servers") or []:
            try:
                servers.append(str(ipaddress.ip_address(str(raw).strip())))
            except ValueError:
                raise UserError(f"'{raw}' is not a valid DNS server address.", "bad_dns") from None
        mode = data.get("dns_mode", "keep")
        if mode not in DNS_MODES:
            raise UserError("Choose how DNS should be set.", "bad_dns")
        if mode == "custom" and not servers:
            raise UserError("Enter at least one DNS server.", "bad_dns")
        if not data.get("timezone"):
            raise UserError("Choose your time zone.", "bad_home")
        geo_id = int(data.get("geo_id") or -1)
        with self._lock:
            self.values.home = HomeProfile(
                confirmed=True,
                timezone=str(data["timezone"]),
                geo_id=geo_id,
                geo_name=regions.name_of(geo_id) or str(data.get("geo_name") or ""),
                culture=str(data.get("culture") or ""),
                dns_mode=mode,
                dns_servers=servers,
                location_service=bool(data.get("location_service", True)),
            )
            self.save()
        log.info("Default location saved: %s", self.values.home)

    def suggest_home(self, state: dict[str, Any]) -> None:
        """Prefill the default location from the first-run backup until the user confirms it."""
        with self._lock:
            if self.values.home.confirmed:
                return
            self.values.home = HomeProfile(
                timezone=str(state.get("timezone") or ""),
                geo_id=int(state.get("geo_id") or -1),
                geo_name=str(state.get("geo_name") or ""),
                culture=str(state.get("culture") or ""),
            )
            self.save()

    def skip_version(self, version: str) -> None:
        """Do not install this version by itself, nor an older one."""
        with self._lock:
            if version_key(version) > version_key(self.values.skipped_version):
                self.values.skipped_version = version
                self.save()

    @property
    def data_folder(self) -> str:
        return str(DATA_DIR)
