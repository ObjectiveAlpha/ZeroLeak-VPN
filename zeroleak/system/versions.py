"""Programs of other versions on this computer, so the user can go back without a download.

Every version has a folder of its own below Program Files. Only administrators can write there,
which matters because these programs run with administrator rights.
"""

from __future__ import annotations

import ctypes
import logging
import re
import shutil
import zipfile
from collections.abc import Callable
from ctypes import wintypes
from io import BytesIO
from pathlib import Path

from ..errors import UserError
from ..paths import VERSIONS_DIR
from ..utils import version_key

log = logging.getLogger(__name__)

KEEP_OTHERS = 2  # besides the version in use and the one that comes next
_LEFT = VERSIONS_DIR / "left.txt"  # written by change_version.ps1, which the user starts without the app
_UNTESTED = "untested"  # a file next to a new program, until that has shown that it runs on this computer


class _FixedFileInfo(ctypes.Structure):
    """The start of VS_FIXEDFILEINFO."""

    _fields_ = (("signature", wintypes.DWORD), ("layout", wintypes.DWORD), ("high", wintypes.DWORD), ("low", wintypes.DWORD))


_api = ctypes.WinDLL("version", use_last_error=True)
_api.GetFileVersionInfoSizeW.argtypes = (wintypes.LPCWSTR, ctypes.c_void_p)
_api.GetFileVersionInfoW.argtypes = (wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p)
_api.VerQueryValueW.argtypes = (ctypes.c_void_p, wintypes.LPCWSTR, ctypes.c_void_p, ctypes.c_void_p)


def version_of(program: Path) -> str:
    """The version in the properties of a program, or an empty text when it has none."""
    size = _api.GetFileVersionInfoSizeW(str(program), None)
    data = ctypes.create_string_buffer(size)
    info, length = ctypes.POINTER(_FixedFileInfo)(), wintypes.UINT()
    if not size or not _api.GetFileVersionInfoW(str(program), 0, size, data):
        return ""
    if not _api.VerQueryValueW(data, "\\", ctypes.byref(info), ctypes.byref(length)):
        return ""
    return f"{info.contents.high >> 16}.{info.contents.high & 0xFFFF}.{info.contents.low >> 16}"


def folder_of(version: str) -> Path:
    return VERSIONS_DIR / version


def program_of(version: str) -> Path | None:
    """The program of a version, if it is on this computer. The file itself has to say the same version."""
    folder = folder_of(version)
    programs = list(folder.glob("*.exe"))
    usable = len(programs) == 1 and version_of(programs[0]) == version and not (folder / _UNTESTED).exists()
    return programs[0] if usable else None


def kept() -> list[str]:
    """Versions that are on this computer, newest first."""
    names = [folder.name for folder in VERSIONS_DIR.iterdir()] if VERSIONS_DIR.is_dir() else []
    return sorted((name for name in names if program_of(name)), key=version_key, reverse=True)


def _store(version: str, files: dict[str, bytes]) -> None:
    """Write the files of a version. Its folder appears only when everything is complete."""
    partial = VERSIONS_DIR / f"{version}.partial"
    shutil.rmtree(partial, ignore_errors=True)
    partial.mkdir(parents=True)
    try:
        for name, data in files.items():
            (partial / name).write_bytes(data)
        if [version_of(program) for program in partial.glob("*.exe")] != [version]:
            raise UserError(f"The files do not contain version {version}, so nothing was installed.", "wrong_version")
        shutil.rmtree(folder_of(version), ignore_errors=True)
        partial.rename(folder_of(version))
    finally:
        shutil.rmtree(partial, ignore_errors=True)
    log.info("Version %s is on this computer now", version)


def unpack(archive: bytes, version: str, runs: Callable[[Path], bool]) -> None:
    """Keep the files of a downloaded package. ``runs`` tries whether its program works on this computer."""
    try:
        with zipfile.ZipFile(BytesIO(archive)) as package:
            names = {name.rsplit("/", 1)[-1]: name for name in package.namelist()}
            # Only the name counts, so no file can end up outside of the folder.
            files = {name: package.read(path) for name, path in names.items() if re.fullmatch(r"\w[\w.-]*", name)}
    except zipfile.BadZipFile as exc:
        raise UserError("The downloaded package is damaged.", "download_failed") from exc
    _store(version, {**files, _UNTESTED: b""})
    program = next(folder_of(version).glob("*.exe"), None)  # an antivirus program may already have taken it away
    if program is None or not runs(program):
        remove(version)
        raise UserError(f"Version {version} does not run on this computer, so nothing was changed.", "broken")
    (folder_of(version) / _UNTESTED).unlink()


def keep(program: Path, version: str) -> None:
    """Keep a copy of the present program before another version takes its place."""
    if not program_of(version):
        _store(version, {program.name: program.read_bytes()})


def remove(version: str) -> None:
    shutil.rmtree(folder_of(version), ignore_errors=True)


def left_by_script() -> str:
    """The version that the user has left with a .bat file since the last start."""
    try:
        version = _LEFT.read_text(encoding="utf-8").strip()
        _LEFT.unlink()
    except OSError:
        return ""
    return version if re.fullmatch(r"\d+\.\d+\.\d+", version) else ""


def prune(needed: set[str]) -> None:
    """Free the space of old versions. Those in ``needed`` stay, and the newest of the others."""
    interrupted = [mark.parent.name for mark in VERSIONS_DIR.glob(f"*/{_UNTESTED}")]
    for version in [*interrupted, *[v for v in kept() if v not in needed][KEEP_OTHERS:]]:
        log.info("Version %s is deleted from this computer", version)
        remove(version)
