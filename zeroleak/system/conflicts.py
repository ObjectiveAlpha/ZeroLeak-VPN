"""Detect another VPN core or another copy of ZeroLeak that is currently active."""

from __future__ import annotations

import logging
import os
from pathlib import Path

import psutil

from ..constants import CORE_EXE_NAME, OTHER_TUN_NAME, XRAY_EXE_NAME
from ..errors import UserError
from ..paths import SINGBOX_EXE, XRAY_EXE

log = logging.getLogger(__name__)


def _same_file(left: str, right: Path) -> bool:
    return os.path.normcase(os.path.abspath(left)) == os.path.normcase(os.path.abspath(right))


def core_processes() -> tuple[list[psutil.Process], list[psutil.Process]]:
    """Running cores, split into (started from our folder, everybody else's).

    An Xray of another program is no conflict: it only offers a proxy, which this app can even use.
    """
    own: list[psutil.Process] = []
    foreign: list[psutil.Process] = []
    for proc in psutil.process_iter(["name", "exe"]):
        name, exe = (proc.info["name"] or "").lower(), proc.info["exe"] or ""
        if name == CORE_EXE_NAME:
            (own if exe and _same_file(exe, SINGBOX_EXE) else foreign).append(proc)
        elif name == XRAY_EXE_NAME and exe and _same_file(exe, XRAY_EXE):
            own.append(proc)
    return own, foreign


def describe_conflict() -> str:
    """Why touching the network now would disturb another VPN, or an empty string."""
    adapter = psutil.net_if_stats().get(OTHER_TUN_NAME)
    if adapter is not None and adapter.isup:
        return "Another copy of ZeroLeak is connected. Disconnect and close it first."
    if core_processes()[1]:
        return "Another VPN app is running its own sing-box core. Disconnect and close it first."
    return ""


def ensure_no_conflict() -> None:
    reason = describe_conflict()
    if reason:
        log.warning("Blocked by conflict: %s", reason)
        raise UserError(reason, "conflict")


def stop_orphaned_core() -> bool:
    """Stop a core left behind by a crash of this app. Never touches other programs."""
    stopped = False
    for proc in core_processes()[0]:
        try:
            log.warning("Stopping orphaned core process %s", proc.pid)
            proc.terminate()
            try:
                proc.wait(5)
            except psutil.TimeoutExpired:
                proc.kill()
            stopped = True
        except psutil.Error as exc:
            log.error("Could not stop orphaned core %s: %s", proc.pid, exc)
    return stopped
