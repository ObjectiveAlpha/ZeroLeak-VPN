"""New versions from GitHub, and the way back to earlier ones."""

from __future__ import annotations

import hashlib
import logging
import sys
import threading
import time
from pathlib import Path
from typing import Any

from ..constants import APP_VERSION, UPDATE_REPOSITORY
from ..core import releases
from ..core.releases import Release
from ..errors import UserError
from ..events import EventHub
from ..network.fetch import fetch
from ..paths import IS_FROZEN, RELEASES_FILE
from ..storage import read_json, write_json
from ..system import switch, versions
from ..system.backups import SessionJournal
from ..system.switch import Switch
from ..utils import now_text, version_key
from .settings import SettingsStore

log = logging.getLogger(__name__)

_CHECK_EVERY = 6 * 3600.0


def install_waiting(*, minimized: bool) -> bool:
    """Start-up: install a newer version that was downloaded earlier. True: this program has to end now."""
    settings, change = SettingsStore(), switch.arrival()
    if change and change.stage == "failed":
        settings.skip_version(change.after)
    if left := versions.left_by_script():
        settings.skip_version(left)
    if change or not IS_FROZEN or not settings.values.auto_update or SessionJournal().active:
        return False  # one thing at a time
    known = max(version_key(APP_VERSION), version_key(settings.values.skipped_version))
    version = next((v for v in versions.kept() if version_key(v) > known), "")
    if not version:
        return False
    program = Path(sys.executable)
    try:
        versions.keep(program, APP_VERSION)
        switch.begin(Switch(before=APP_VERSION, after=version, program=str(program), minimized=minimized))
        return True
    except (UserError, OSError) as exc:
        log.error("Version %s could not be installed: %s", version, exc)
        settings.skip_version(version)
        return False


class Updates:
    def __init__(self, settings: SettingsStore, events: EventHub) -> None:
        self._settings = settings
        self._events = events
        self._arrival = switch.arrival()
        self._download = threading.Lock()  # one at a time
        self._check_now = threading.Event()
        self._error = ""
        self._releases: list[Release] = []
        self._checked_at = ""
        stored = read_json(RELEASES_FILE, {})
        try:
            self._releases, self._checked_at = releases.parse(stored["answer"]), str(stored["checked_at"])
        except (KeyError, TypeError, ValueError, AttributeError):
            log.debug("No list of versions from an earlier check")

    @property
    def arrival(self) -> Switch | None:
        """The change of the version that led to this start, until the page has shown it."""
        return self._arrival

    # ------------------------------------------------------------------ view

    def _newest(self) -> str:
        """The newest published version, if it is newer than this one."""
        newest = self._releases[0].version if self._releases else ""
        return newest if version_key(newest) > version_key(APP_VERSION) else ""

    def view(self) -> dict[str, Any]:
        """Everything the page shows, with all versions that can be installed."""
        here = versions.kept()
        published = {release.version: release for release in self._releases}
        items = [
            {
                "version": version,
                "date": release.date if release else "",
                "notes": release.notes if release else [],
                "size": release.package.size if release else 0,
                "here": version in here,
            }
            for version in sorted({APP_VERSION, *published, *here}, key=version_key, reverse=True)
            for release in [published.get(version)]
        ]
        newest, skipped = self._newest(), self._settings.values.skipped_version
        return {
            "version": APP_VERSION,
            "versions": items,
            "newest": newest,
            "ready": newest in here,
            "wanted": bool(newest) and version_key(newest) > version_key(skipped),
            "checked_at": self._checked_at,
            "error": self._error,
            "source": bool(UPDATE_REPOSITORY),
            "installable": IS_FROZEN,
            "arrival": {"stage": self._arrival.stage, "before": self._arrival.before, "after": self._arrival.after, "error": self._arrival.error}
            if self._arrival
            else None,
        }

    def previous(self) -> str:
        """The version that "one step back" leads to, or an empty text."""
        older = [v for v in versions.kept() if version_key(v) < version_key(APP_VERSION)]
        return older[0] if older and IS_FROZEN else ""

    def publish(self) -> None:
        self._events.publish("update", self.view())

    def seen(self) -> None:
        """The page has told the user about the change."""
        self._arrival = None
        switch.forget()

    # ------------------------------------------------------------------ looking for new versions

    def start(self) -> None:
        if UPDATE_REPOSITORY:
            threading.Thread(target=self._loop, name="updates", daemon=True).start()

    def _loop(self) -> None:
        while True:
            try:
                self.check()
                self._load_newest()
            except UserError as exc:
                log.warning("Updates: %s", exc)
            except Exception:
                log.exception("The check for updates failed")
            self._check_now.wait(_CHECK_EVERY)
            self._check_now.clear()

    def look_again(self) -> None:
        self._check_now.set()

    def on_connected(self) -> None:
        """GitHub may only be reachable through the VPN, so a failed check is repeated."""
        if self._error or not self._checked_at:
            self.look_again()

    def check(self) -> None:
        """Ask GitHub now."""
        try:
            answer = releases.load()
            self._releases, self._checked_at, self._error = releases.parse(answer), now_text(), ""
            write_json(RELEASES_FILE, {"checked_at": self._checked_at, "answer": answer})
        except UserError as exc:
            self._error = str(exc)
            raise
        finally:
            self.publish()

    def _load_newest(self) -> None:
        """Download a new version in the background. It is installed at the next start."""
        newest, values = self._newest(), self._settings.values
        if not (IS_FROZEN and newest and values.auto_update) or version_key(newest) <= version_key(values.skipped_version):
            return
        try:
            self.prepare(newest)
        except UserError as exc:
            if exc.code == "broken":
                self._settings.skip_version(newest)  # the next version gets its chance
            raise

    # ------------------------------------------------------------------ installing

    def prepare(self, version: str) -> None:
        """Bring a version to this computer and make sure that it can run here."""
        if not IS_FROZEN:
            raise UserError("ZeroLeak runs from its source code here. Update it with: git pull", "from_source")
        with self._download:
            if versions.program_of(version):
                return
            release = next((r for r in self._releases if r.version == version), None)
            if release is None:
                raise UserError(f"Version {version} is not available any more.", "not_found")
            package = release.package
            log.info("Downloading version %s from %s", version, package.url)
            data = fetch(package.url, self._progress(version, package.size))
            if hashlib.sha256(data).hexdigest() != package.sha256:
                raise UserError("The download does not match the checksum on GitHub, so nothing was installed.", "checksum")
            self._events.publish("update_progress", {"version": version, "stage": "check", "ratio": 1.0})
            versions.unpack(data, version, lambda program: switch.starts_here(program, version))
            versions.prune({APP_VERSION, version})
        self.publish()

    def _progress(self, version: str, size: int) -> Any:
        shown = 0.0

        def on_progress(done: int, total: int) -> None:
            nonlocal shown
            if time.monotonic() - shown > 0.25:
                shown = time.monotonic()
                ratio = min(1.0, done / (total or size or done or 1))
                self._events.publish("update_progress", {"version": version, "stage": "download", "ratio": ratio, "done": done, "total": total or size})

        return on_progress

    def hand_over(self, plan: Switch) -> None:
        """Let the second process install a version as soon as the app has closed."""
        versions.keep(Path(plan.program), plan.before)
        switch.begin(plan)
        if version_key(plan.after) < version_key(plan.before):
            self._settings.skip_version(plan.before)  # it must not come back by itself
