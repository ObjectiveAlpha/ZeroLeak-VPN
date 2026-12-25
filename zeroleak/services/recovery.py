"""Bring Windows back to a chosen state: a backup, or the user's default location."""

from __future__ import annotations

import logging
from collections.abc import Callable
from dataclasses import asdict
from typing import Any

from ..constants import DEFAULT_TUN_MTU
from ..errors import UserError
from ..logs import step
from ..system import browsers, direct, firewall, registry
from ..system import state as system_state
from ..system.backups import BackupStore, SessionJournal
from ..system.shell import powershell_steps
from ..system.state import State
from .settings import SettingsStore

log = logging.getLogger(__name__)

TARGET_LABELS = {
    "home": "your default location",
    "session": "the state before connecting",
    "first_run": "the first-run backup",
}


class Recovery:
    def __init__(self, backups: BackupStore, journal: SessionJournal, settings: SettingsStore) -> None:
        self._backups = backups
        self._journal = journal
        self._settings = settings

    # ------------------------------------------------------------------ sessions

    def open_session(self) -> int:
        """Back up Windows before the first change; returns the MTU for the tunnel.

        During a server switch, a failover or after a crash the session is still open. Then
        Windows already has VPN settings, so no new backup may be made from them.
        """
        if self._journal.active:
            log.info("Session is already open, keeping its original backup")
            self._journal.mark(closing=False)
            try:
                return system_state.optimal_mtu(self._backups.get(self._journal.backup_id)["state"])
            except UserError:
                return DEFAULT_TUN_MTU
        backup = self._backups.create("pre_connect", "Before connecting")
        if self._backups.baseline() is None:  # the start-up backup failed; nothing is changed yet
            self._backups.create("first_run", "First run", backup["state"])
        self._journal.begin(backup["id"])
        return system_state.optimal_mtu(backup["state"])

    # ------------------------------------------------------------------ targets

    def _any_clean_state(self) -> State:
        """Best known description of this computer without a VPN."""
        if self._journal.active:
            try:
                return self._backups.get(self._journal.backup_id, for_restore=True)["state"]
            except UserError:
                log.warning("The backup of the open session is missing")
        baseline = self._backups.baseline()
        return baseline["state"] if baseline else {}

    def resolve_target(self, target: str) -> tuple[State, str]:
        """(state, readable name) for 'home', 'session', 'first_run' or a backup id."""
        if target == "home":
            home = self._settings.values.home
            if not home.timezone:
                raise UserError("Set your default location in Settings first.", "no_home")
            return system_state.with_home_profile(self._any_clean_state(), asdict(home)), TARGET_LABELS[target]
        if target == "session":
            if self._journal.active:
                backup = self._backups.get(self._journal.backup_id, for_restore=True)
            else:
                backup = self._backups.latest("pre_connect") or self._backups.baseline()
            if not backup:
                raise UserError("There is no backup from before the last connection.", "not_found")
            return backup["state"], TARGET_LABELS[target]
        if target == "first_run":
            backup = self._backups.baseline()
            if not backup:
                raise UserError("There is no first-run backup on this computer.", "not_found")
            return backup["state"], TARGET_LABELS[target]
        backup = self._backups.get(target, for_restore=True)
        return backup["state"], f"the backup from {backup['created_at']}"

    def preview(self, target: str) -> dict[str, Any]:
        """What a restore would change, without changing anything."""
        state, label = self.resolve_target(target)
        return {"label": label, "differences": system_state.compare(state, system_state.capture())}

    # ------------------------------------------------------------------ restore

    def restore_browsers(self) -> list[str]:
        """Give browsers their own location and WebRTC settings back.

        Values that Windows did not accept stay in the journal, so they are tried again.
        """
        records = self._journal.browser_policies
        if not records:
            return []
        errors = browsers.restore(records)
        self._journal.mark(browser_policies=[record for record in records if not browsers.is_restored(record)])
        return errors

    def _restore_formats(self, state: State) -> list[str]:
        """The own way of the user to write dates and numbers, which PowerShell cannot bring back."""
        formats = system_state.lost_formats(state, registry.read_state())
        if not formats:
            return []
        try:
            direct.set_formats(formats)
        except OSError as exc:
            log.error("The formats for dates and numbers cannot be restored: %s", exc)
            return [f"Regional format: {exc}"]
        direct.announce_formats()
        log.info("Restored %s formats for dates and numbers", len(formats))
        return []

    def _resume_rules(self) -> list[str]:
        """Rules of other programs that a lock has paused. Only those that are really back leave the journal."""
        names = self._journal.disabled_rules
        for _ in range(2):
            if names:
                firewall.resume_rules(names)
                names = registry.paused_rules(names)
        self._journal.mark(disabled_rules=names)
        return [f"{len(names)} firewall rules of other programs are still switched off"] if names else []

    def remove_old_lock(self, state: State | None = None) -> list[str]:
        """Take away a lock that was made with rules of the Windows Firewall."""
        state = self._any_clean_state() if state is None else state
        errors = firewall.remove_old_lock(system_state.firewall_profiles(state))
        if not errors:
            self._journal.mark(lock="wfp")
        return errors + self._resume_rules()

    def unlock(self, state: State, current: State) -> list[str]:
        """Open the way to the internet again, whichever version closed it."""
        errors = firewall.unlock()
        if self._journal.old_lock or system_state.has_old_lock(current):
            errors += self.remove_old_lock(state)
        elif self._journal.disabled_rules:
            errors += self._resume_rules()
        return errors

    def restore(
        self, target: str, *, unlock: bool = True, on_step: Callable[[str], None] | None = None
    ) -> dict[str, Any]:
        """Apply a target and check the result.

        The journal is only closed when Windows really confirms the important settings, so
        an incomplete restore is offered again on the next start.
        """

        def enter(name: str) -> None:
            if on_step:
                on_step(name)

        state, label = self.resolve_target(target)
        log.info("Restoring Windows to %s (unlock firewall: %s)", label, unlock)
        before = system_state.capture()

        errors: list[str] = []
        if unlock:
            enter("Kill Switch")
            errors += self.unlock(state, before)
        script = system_state.dns_script(state, before)
        needed = system_state.needed_identity_steps(state, before, transition=self._journal.transition_changed)
        if needed:
            script += system_state.identity_script(state, needed)
        with step(log, "apply restore"):
            errors += powershell_steps(script, label="restore system", timeout=120, on_step=on_step)
        errors += self.restore_browsers()

        enter("Check")
        current = system_state.capture()
        differences = system_state.compare(state, current)
        retry = {item["key"] for item in differences} & {"timezone", "region", "culture", "location"}
        if retry:
            log.warning("Settings did not change on the first try, retrying: %s", sorted(retry))
            system_state.restore_identity(state, retry)
        if any(item["key"] == "dns" for item in differences):
            system_state.restore_dns(state)
        still_blocked = unlock and system_state.is_outbound_blocked(current)
        if still_blocked:
            log.error("The Kill Switch still blocks outgoing traffic after the restore")
            self.unlock(state, current)
        errors += self._restore_formats(state)
        if differences or still_blocked:
            current = system_state.capture()
            differences = system_state.compare(state, current)
            still_blocked = unlock and system_state.is_outbound_blocked(current)

        tunnel_dns_left = any(system_state.has_tunnel_dns(a) for a in current.get("adapters") or [])
        left_over = bool(self._journal.disabled_rules or self._journal.browser_policies)
        complete = not still_blocked and not tunnel_dns_left and not left_over
        if not unlock:
            self._journal.mark(dns_pinned=tunnel_dns_left, identity_changed=False, transition_changed=False)
        elif complete:
            self._journal.end()
        elif not still_blocked:
            self._journal.mark(firewall_locked=False, filters=False, dns_pinned=tunnel_dns_left)
        for item in differences:
            log.warning("Not restored: %s is '%s', expected '%s'", item["label"], item["actual"], item["expected"])
        log.info("Restore finished: complete=%s, differences=%s, errors=%s", complete, len(differences), len(errors))
        return {
            "label": label,
            "complete": complete,
            "still_blocked": still_blocked,
            "differences": differences,
            "errors": errors,
        }

    def restore_at_shutdown(self, target: str, *, unlock: bool) -> None:
        """Windows ends in a moment and starts no other program any more, so PowerShell is not available.

        The session stays open: at the next start of the app everything is checked again.
        """
        state: State = {}  # the defaults of Windows, when no backup is usable
        for candidate in dict.fromkeys((target, "session", "first_run")):
            try:
                state, label = self.resolve_target(candidate)
                log.info("Restoring Windows to %s before it shuts down (unlock firewall: %s)", label, unlock)
                break
            except UserError as exc:
                log.warning("Cannot restore '%s': %s", candidate, exc)
        if not unlock or self._journal.old_lock:  # such a lock can only be removed with PowerShell
            firewall.revoke_tunnel()
        elif not firewall.unlock():
            self._journal.mark(firewall_locked=False, filters=False)
        problems = direct.restore(state, registry.read_state()) + self.restore_browsers()
        log.info("Windows can shut down, %s problems", len(problems))
