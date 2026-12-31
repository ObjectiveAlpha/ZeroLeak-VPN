"""Where the application keeps its files.

* From source: everything stays inside the project folder.
* As an .exe: the core goes to Program Files (writable by administrators only, because
  it is executed elevated) and the data to ProgramData. The .exe stays a single file.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

from .constants import APP_DIR_NAME, CORE_EXE_NAME, CRONET_DLL_NAME, WINTUN_DLL_NAME, XRAY_EXE_NAME

IS_FROZEN = bool(getattr(sys, "frozen", False))
PACKAGE_DIR = Path(__file__).resolve().parent
BUNDLE_DIR = Path(getattr(sys, "_MEIPASS", PACKAGE_DIR.parent))
EXE_DIR = Path(sys.executable).resolve().parent if IS_FROZEN else PACKAGE_DIR.parent

if IS_FROZEN:
    DATA_DIR = Path(os.environ.get("ProgramData", r"C:\ProgramData")) / APP_DIR_NAME
    CORE_DIR = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / APP_DIR_NAME / "ZeroLeak_Core"
else:
    DATA_DIR = EXE_DIR / "ZeroLeak_Data"
    CORE_DIR = EXE_DIR / "ZeroLeak_Core"

VERSIONS_DIR = CORE_DIR.parent / "versions"  # programs of other versions, one folder for each

LOG_DIR = DATA_DIR / "logs"
BACKUP_DIR = DATA_DIR / "backups"

SINGBOX_EXE = CORE_DIR / CORE_EXE_NAME
WINTUN_DLL = CORE_DIR / WINTUN_DLL_NAME
CRONET_DLL = CORE_DIR / CRONET_DLL_NAME  # comes with the core; only needed for NaiveProxy servers
XRAY_EXE = CORE_DIR / XRAY_EXE_NAME  # only needed for XHTTP servers

SETTINGS_FILE = DATA_DIR / "vpn_settings.json"
SERVERS_FILE = DATA_DIR / "servers.dat"  # encrypted: links, passwords and the subscription address
PLAIN_SERVERS_FILE = DATA_DIR / "servers_list.json"  # a readable list, which is encrypted at the next start
USAGE_FILE = DATA_DIR / "usage_analytics.json"
SESSION_FILE = DATA_DIR / "session_journal.json"
DNS_FILE = DATA_DIR / "dns_change.json"  # the DNS that Windows had before the DNS changer
REGIONS_FILE = DATA_DIR / "regions_cache.json"
RELEASES_FILE = DATA_DIR / "releases.json"  # the last answer of GitHub
SWITCH_FILE = DATA_DIR / "version_switch.json"  # a change to another version that is not finished yet
HISTORY_FILE = DATA_DIR / "history.db"
TACTICS_FILE = DATA_DIR / "tactics.json"
BLOCKLIST_DIR = DATA_DIR / "blocklists"
RULES_DIR = DATA_DIR / "rules"
TAILSCALE_DIR = DATA_DIR / "tailscale"  # the identity of this computer in the Tailscale network of the user

WEB_DIR = (BUNDLE_DIR / "zeroleak" / "ui" / "web") if IS_FROZEN else (PACKAGE_DIR / "ui" / "web")


def ensure_directories() -> None:
    for folder in (DATA_DIR, LOG_DIR, BACKUP_DIR, CORE_DIR):
        folder.mkdir(parents=True, exist_ok=True)
