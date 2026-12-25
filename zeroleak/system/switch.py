"""Change to another version of the app.

A program cannot replace itself while it runs. So the app closes, and a second process exchanges
the program, starts it and watches whether its window comes up. If that fails, the version from
before comes back. The second process is the older one of the two versions, because that one is
known to work on this computer.
"""

from __future__ import annotations

import ctypes
import logging
import os
import shutil
import subprocess
import sys
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass, field, fields
from pathlib import Path

import psutil

from ..constants import APP_MUTEX, APP_VERSION, SWITCH_MUTEX
from ..errors import UserError
from ..paths import DATA_DIR, SERVERS_FILE, SETTINGS_FILE, SWITCH_FILE, TACTICS_FILE, USAGE_FILE
from ..storage import read_secret, write_secret
from ..utils import version_key
from . import versions
from .elevation import Signal, hold, is_held

log = logging.getLogger(__name__)

# Seconds that the parts of a change may take
TAKE_OVER, CLOSE, EXCHANGE, OPEN = 40, 240, 60, 120

_WORKS = APP_MUTEX + "_Works"
_SAVED_FILES = (SETTINGS_FILE, SERVERS_FILE, USAGE_FILE, TACTICS_FILE)
_SAVED_DIR = DATA_DIR / "before_switch"


@dataclass
class Switch:
    before: str
    after: str
    program: str  # the installed file, which gets another content
    stage: str = "switching"  # then "started", or "failed" when the version from before is back
    error: str = ""
    minimized: bool = False
    reconnect: bool = False
    addresses: dict[str, list[str]] = field(default_factory=dict)  # of servers, which a locked computer cannot look up


# --------------------------------------------------------------------------- the plan


def load() -> Switch | None:
    data = read_secret(SWITCH_FILE, {})
    try:
        # Another version may have written it, with entries that are unknown here.
        return Switch(**{item.name: data[item.name] for item in fields(Switch) if item.name in data})
    except TypeError:
        return None


def save(plan: Switch) -> None:
    write_secret(SWITCH_FILE, asdict(plan))


def forget() -> None:
    SWITCH_FILE.unlink(missing_ok=True)


def cancel(reason: str) -> None:
    """The first process takes its request back. The second one then only starts the program again."""
    if plan := load():
        plan.stage, plan.error = "failed", reason
        save(plan)


def in_progress() -> str:
    """The version that is being installed right now. Until that is done, the app must not be started."""
    plan = load() if is_held(SWITCH_MUTEX) else None
    return plan.after if plan and plan.stage == "switching" else ""


def arrival() -> Switch | None:
    """The change that led to this start of the app, or that failed. Everything else is forgotten."""
    plan = load()
    if plan and plan.stage == "switching" and plan.before == APP_VERSION:
        plan.stage, plan.error = "failed", "The change was interrupted."
        save(plan)
    if plan and APP_VERSION == {"started": plan.after, "failed": plan.before}.get(plan.stage):
        return plan
    forget()
    return None


# --------------------------------------------------------------------------- programs


def start_program(program: Path, *arguments: str) -> subprocess.Popen[bytes]:
    """Start a version of the app as if the user had done it."""
    # What the packed program tells its own second half must not reach another copy of it.
    environment = {k: v for k, v in os.environ.items() if not k.startswith(("_PYI_", "_MEIPASS"))}
    environment["PYINSTALLER_RESET_ENVIRONMENT"] = "1"
    set_library_folder = ctypes.windll.kernel32.SetDllDirectoryW
    set_library_folder(None)
    log.info("Starting %s %s", program, " ".join(arguments))
    try:
        return subprocess.Popen([str(program), *arguments], cwd=program.parent, env=environment, close_fds=True)
    finally:
        set_library_folder(getattr(sys, "_MEIPASS", None))  # this program still needs its own


def end_program(process: subprocess.Popen[bytes]) -> None:
    """End a program that was started here, with everything it started itself."""
    try:
        family = psutil.Process(process.pid).children(recursive=True)
    except psutil.Error:
        family = []
    process.kill()
    for member in family:
        try:
            member.kill()
        except psutil.Error as exc:
            log.warning("Process %s could not be ended: %s", member.pid, exc)
    psutil.wait_procs(family, timeout=10)


def starts_here(program: Path, version: str, timeout: float = 90) -> bool:
    """Whether a version can run on this computer at all. It loads all its parts and ends again."""
    try:
        process = start_program(program, "--self-check")
    except OSError as exc:  # an antivirus program stands in the way, for example
        log.warning("Version %s cannot be started: %s", version, exc)
        return False
    try:
        code = process.wait(timeout)
    except subprocess.TimeoutExpired:
        end_program(process)
        code = -1
    log.info("Self-check of version %s: code %s", version, code)
    return code == 0


def report_success() -> None:
    """Tell the process that watches this start that everything works."""
    Signal(_WORKS).give()


# --------------------------------------------------------------------------- the first process


def begin(plan: Switch) -> None:
    """Start the second process. It waits until this program has ended."""
    program = versions.program_of(min(plan.before, plan.after, key=version_key))
    if program is None:
        raise UserError("The files of this version are not on this computer.", "not_found")
    save(plan)
    process = start_program(program, "--switch")
    deadline = time.monotonic() + TAKE_OVER
    while not is_held(SWITCH_MUTEX):
        if process.poll() is not None or time.monotonic() > deadline:
            end_program(process)
            forget()
            raise UserError("The program that installs the version did not start. Nothing was changed.", "switch_failed")
        time.sleep(0.1)
    log.info("Version %s takes the place of %s as soon as this program has ended", plan.after, plan.before)


# --------------------------------------------------------------------------- the second process


def _until(condition: Callable[[], bool], seconds: float) -> bool:
    deadline = time.monotonic() + seconds
    while not condition():
        if time.monotonic() > deadline:
            return False
        time.sleep(0.2)
    return True


def _copy_data(source: Path, target: Path) -> None:
    for file in _SAVED_FILES:
        if (source / file.name).exists():
            shutil.copy2(source / file.name, target / file.name)


def _exchange(version: str, program: Path) -> None:
    """Give the installed program the content of another version."""
    source = versions.program_of(version)
    if source is None:
        raise OSError(f"version {version} is not on this computer")
    fresh = program.with_name(program.name + ".new")
    try:
        shutil.copyfile(source, fresh)

        def replace() -> bool:
            try:
                os.replace(fresh, program)
            except PermissionError:  # the last part of the old program has not ended yet
                return False
            return True

        if not _until(replace, EXCHANGE):
            raise OSError(f"{program.name} is still in use")
    finally:
        fresh.unlink(missing_ok=True)


def _refresh_helpers(version: str, folder: Path) -> None:
    """Bring the uninstaller and the rescue files next to the program up to date."""
    if not (folder / "Uninstall.bat").exists():
        return  # the program lies somewhere on its own
    for file in versions.folder_of(version).iterdir():
        if file.suffix.lower() != ".exe" and file.name != "Install.bat":
            try:
                shutil.copyfile(file, folder / file.name)
            except OSError as exc:
                log.warning("%s was not updated: %s", file.name, exc)


def _watch(process: subprocess.Popen[bytes], works: Signal) -> str:
    """Wait until the new version works. Returns what went wrong, or an empty text."""
    deadline = time.monotonic() + OPEN
    while time.monotonic() < deadline:
        if works.wait(0.3):
            return ""
        if (code := process.poll()) is not None:
            return f"It stopped with code {code}." if code else ""  # without an error the user has closed it
    return "Its window did not open."


def run(on_exchanged: Callable[[], None] = lambda: None) -> int:
    """The work of the second process. ``on_exchanged`` is called when the program is about to start."""
    plan = load()
    if plan is None or not hold(SWITCH_MUTEX):
        return 1
    program, works = Path(plan.program), Signal(_WORKS)
    arguments = ["--minimized"] if plan.minimized else []
    problem = ""
    if not _until(lambda: not is_held(APP_MUTEX), CLOSE):
        problem = "ZeroLeak did not close."
    elif (present := load()) is None or present.stage != "switching":
        log.info("The app has taken its request back")
        on_exchanged()
        start_program(program, *arguments)
        return 0
    else:
        shutil.rmtree(_SAVED_DIR, ignore_errors=True)
        _SAVED_DIR.mkdir(parents=True)
        _copy_data(DATA_DIR, _SAVED_DIR)
        try:
            _exchange(plan.after, program)
        except OSError as exc:
            problem = f"The program could not be replaced: {exc}."
    if not problem:
        if version_key(plan.after) > version_key(plan.before):
            _refresh_helpers(plan.after, program.parent)
        plan.stage = "started"
        save(plan)
        on_exchanged()
        works.wait(0)  # a sign from before does not count
        process = start_program(program, *arguments)
        if not (problem := _watch(process, works)):
            log.info("Version %s runs", plan.after)
            return 0
        log.error("Version %s does not work: %s", plan.after, problem)
        end_program(process)
        try:
            _exchange(plan.before, program)
        except OSError as exc:
            log.error("Version %s could not be put back: %s", plan.before, exc)
            program = versions.program_of(plan.before) or program  # it runs from there as well
        _copy_data(_SAVED_DIR, DATA_DIR)  # the other version may have changed them
    plan.stage, plan.error = "failed", problem
    save(plan)
    on_exchanged()
    start_program(program, *arguments)
    return 1
