"""Rules that the running core picks up without a restart.

sing-box watches local rule-set files and reloads them as soon as they change, so direct
websites, programs and ad-blocking exceptions work immediately while the tunnel, and with
it the VPN address, stays as it is.
"""

from __future__ import annotations

import json
import logging
import threading
from pathlib import Path
from typing import Any

from ..paths import RULES_DIR

log = logging.getLogger(__name__)

SITES, APPS, EXCEPTIONS = "direct-sites", "direct-apps", "block-exceptions"
MINIMUM_VERSION = (1, 10)

# Entries that never match. A rule without any condition is not valid.
_NO_SITE = "nothing.invalid"
_NO_RANGE = "192.0.2.255/32"
_NO_APP = r"Z:\zeroleak\nothing.exe"

_lock = threading.Lock()


def path_of(name: str) -> Path:
    return RULES_DIR / f"{name}.json"


def _write(name: str, rules: list[dict[str, Any]]) -> bool:
    """Returns True when the file is different now. Written in place, because the core watches it."""
    content = json.dumps({"version": 1, "rules": rules}, indent=1, ensure_ascii=False)
    path = path_of(name)
    if path.exists() and path.read_text(encoding="utf-8") == content:
        return False
    RULES_DIR.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return True


def write(domains: list[str], cidrs: list[str], apps: list[str], exceptions: list[str]) -> bool:
    """Store all rules. Returns True when at least one file changed."""
    with _lock:
        changed = [
            _write(SITES, [{"domain_suffix": [_NO_SITE, *domains]}, {"ip_cidr": [_NO_RANGE, *cidrs]}]),
            _write(APPS, [{"process_path": [_NO_APP, *apps]}]),
            _write(EXCEPTIONS, [{"domain_suffix": [_NO_SITE, *exceptions]}]),
        ]
    if any(changed):
        log.info("Live rules: %s domains, %s ranges, %s programs, %s exceptions", len(domains), len(cidrs), len(apps), len(exceptions))
    return any(changed)


def rule_sets() -> list[dict[str, Any]]:
    """Entries for ``route.rule_set`` of the core configuration."""
    return [
        {"type": "local", "tag": name, "format": "source", "path": str(path_of(name))} for name in (SITES, APPS, EXCEPTIONS)
    ]
