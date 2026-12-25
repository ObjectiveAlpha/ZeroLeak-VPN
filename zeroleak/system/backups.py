"""Backups of the Windows settings, and the journal of what the app changed.

Three kinds of backup exist:

* ``first_run``   - taken the first time the app starts on a computer; never pruned.
* ``pre_connect`` - taken before every new VPN session.
* ``manual``      - taken by the user.
"""

from __future__ import annotations

import logging
import re
import threading
import time
import uuid
from pathlib import Path
from typing import Any

from ..constants import APP_VERSION
from ..errors import UserError
from ..paths import BACKUP_DIR, SESSION_FILE
from ..storage import read_json, write_json
from ..utils import now_text
from . import state as system_state
from .state import State

log = logging.getLogger(__name__)

KEEP_PRE_CONNECT = 30

Backup = dict[str, Any]

# Entries of the session journal that stand for a change of Windows
_CHANGES = (
    "firewall_locked", "filters", "dns_pinned", "identity_changed", "disabled_rules", "transition_changed", "browser_policies",
)  # fmt: skip
_LOCK = ("firewall_locked", "filters")


class BackupStore:
    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._machine = system_state.machine_id()

    # ------------------------------------------------------------------ reading

    def _files(self) -> list[Path]:
        return list(BACKUP_DIR.glob("*.json"))

    def all(self) -> list[Backup]:
        """Every backup of this and other computers, newest first."""
        backups = []
        with self._lock:
            for path in self._files():
                data = read_json(path)
                if isinstance(data, dict) and isinstance(data.get("state"), dict) and data.get("id") == path.stem:
                    backups.append(data)
        return sorted(backups, key=lambda item: item.get("created_at", ""), reverse=True)

    def summaries(self) -> list[dict[str, Any]]:
        """What the UI needs to list backups, without the raw state."""
        result = []
        for item in self.all():
            snapshot = item["state"]
            static_dns = sorted(
                {ip for adapter in snapshot.get("adapters") or [] for ip in system_state.split_dns(adapter.get("static_v4"))}
            )
            result.append(
                {
                    "id": item["id"],
                    "kind": item.get("kind", "manual"),
                    "label": item.get("label", ""),
                    "created_at": item.get("created_at", ""),
                    "taint": item.get("taint") or [],
                    "this_machine": item.get("machine") == self._machine,
                    "timezone": snapshot.get("timezone", ""),
                    "region": snapshot.get("geo_name", ""),
                    "culture": snapshot.get("culture", ""),
                    "dns": ", ".join(static_dns) or "Automatic",
                }
            )
        return result

    def get(self, backup_id: str, *, for_restore: bool = False) -> Backup:
        if not re.fullmatch(r"[a-z0-9_]+", backup_id or ""):
            raise UserError("That backup does not exist.", "not_found")
        data = read_json(BACKUP_DIR / f"{backup_id}.json")
        if not isinstance(data, dict) or not isinstance(data.get("state"), dict):
            raise UserError("That backup does not exist or is damaged.", "not_found")
        if for_restore and data.get("machine") != self._machine:
            raise UserError("That backup was made on another computer and cannot be restored here.", "other_machine")
        return data

    def latest(self, kind: str) -> Backup | None:
        """Newest backup of one kind that was made on this computer."""
        return next((b for b in self.all() if b.get("kind") == kind and b.get("machine") == self._machine), None)

    def baseline(self) -> Backup | None:
        """The first-run backup of this computer."""
        return self.latest("first_run")

    # ------------------------------------------------------------------ writing

    def create(self, kind: str, label: str = "", snapshot: State | None = None) -> Backup:
        snapshot = snapshot if snapshot is not None else system_state.capture()
        backup: Backup = {
            "id": f"{kind}_{time.strftime('%Y%m%d_%H%M%S')}_{uuid.uuid4().hex[:4]}",
            "kind": kind,
            "label": label[:80],
            "created_at": now_text(),
            "machine": self._machine,
            "app_version": APP_VERSION,
            "taint": system_state.find_taint(snapshot),
            "state": snapshot,
        }
        with self._lock:
            write_json(BACKUP_DIR / f"{backup['id']}.json", backup)
            if kind == "pre_connect":
                self._prune()
        log.info("Backup saved: %s%s", backup["id"], f" (not clean: {', '.join(backup['taint'])})" if backup["taint"] else "")
        return backup

    def ensure_baseline(self) -> tuple[Backup, bool]:
        """Return the first-run backup, creating it on first start.

        When the first start happened while a VPN was active, the backup does not describe
        the normal computer. It is replaced as soon as a clean state is seen.
        """
        existing = self.baseline()
        if existing is not None and not existing.get("taint"):
            return existing, False
        snapshot = system_state.capture()
        if existing is not None and system_state.find_taint(snapshot):
            return existing, False
        created = self.create("first_run", "First run", snapshot)
        if existing is not None:
            (BACKUP_DIR / f"{existing['id']}.json").unlink(missing_ok=True)
            log.info("The first-run backup was replaced by a clean one")
        return created, True

    def delete(self, backup_id: str) -> None:
        backup = self.get(backup_id)
        if backup.get("kind") == "first_run" and backup.get("machine") == self._machine:
            raise UserError("The first-run backup is your safety net and cannot be deleted.", "protected")
        (BACKUP_DIR / f"{backup['id']}.json").unlink(missing_ok=True)
        log.info("Backup deleted: %s", backup_id)

    def _prune(self) -> None:
        journal = read_json(SESSION_FILE, {}) or {}
        old = sorted((p for p in self._files() if p.stem.startswith("pre_connect_")), key=lambda p: p.stem, reverse=True)
        for path in old[KEEP_PRE_CONNECT:]:
            if path.stem != journal.get("backup_id"):
                path.unlink(missing_ok=True)


class SessionJournal:
    """Persistent record of an open session.

    It is written *before* each change, so after a crash or power loss the app knows that
    Windows still has VPN settings, and which backup shows the state before them.
    """

    def __init__(self) -> None:
        self._lock = threading.RLock()
        data = read_json(SESSION_FILE, {})
        self._data: dict[str, Any] = data if isinstance(data, dict) else {}

    @property
    def active(self) -> bool:
        return bool(self._data.get("active"))

    @property
    def backup_id(self) -> str:
        return str(self._data.get("backup_id") or "")

    @property
    def firewall_locked(self) -> bool:
        return self.active and bool(self._data.get("firewall_locked"))

    @property
    def old_lock(self) -> bool:
        """The session was locked through rules of the Windows Firewall."""
        return self.firewall_locked and self._data.get("lock") != "wfp"

    @property
    def closing(self) -> bool:
        """The app was closed or Windows was shut down on purpose while the session was open."""
        return self.active and bool(self._data.get("closing"))

    @property
    def has_changes(self) -> bool:
        """Whether Windows was changed since the backup was taken."""
        return any(self._data.get(key) for key in _CHANGES)

    @property
    def only_locked(self) -> bool:
        """The Kill Switch is all that is left of the session."""
        return self.firewall_locked and not any(self._data.get(key) for key in _CHANGES if key not in _LOCK)

    @property
    def transition_changed(self) -> bool:
        """The IPv6 transition tunnels were switched off."""
        return bool(self._data.get("transition_changed"))

    @property
    def disabled_rules(self) -> list[str]:
        """Firewall rules of other programs that were paused and are still off."""
        return list(self._data.get("disabled_rules") or [])

    @property
    def browser_policies(self) -> list[dict[str, Any]]:
        """Browser settings changed by Guardian, with their previous values."""
        return list(self._data.get("browser_policies") or [])

    def begin(self, backup_id: str) -> None:
        with self._lock:
            self._data = {"active": True, "backup_id": backup_id, "started_at": now_text(), "lock": "wfp"}
            self._save()

    def mark(self, **changes: Any) -> None:
        with self._lock:
            self._data.update(changes)
            self._save()

    def end(self) -> None:
        with self._lock:
            self._data = {"active": False, "ended_at": now_text()}
            self._save()

    def _save(self) -> None:
        write_json(SESSION_FILE, self._data)
        log.debug("Session journal: %s", {k: (len(v) if isinstance(v, list) else v) for k, v in self._data.items()})
