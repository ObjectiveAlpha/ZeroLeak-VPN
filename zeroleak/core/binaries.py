"""Install and verify the sing-box core, the WinTun driver library and the second core, Xray.

These files run with administrator rights, so downloads always require a valid TLS
certificate. Checksums or signatures are verified on top of that.
"""

from __future__ import annotations

import hashlib
import logging
import os
import platform
import re
import shutil
import zipfile
from collections.abc import Callable
from io import BytesIO
from pathlib import Path

from ..constants import (
    SINGBOX_PACKAGES,
    SINGBOX_VERSION,
    WINTUN_DLL_NAME,
    WINTUN_URL,
    XRAY_PACKAGES,
    XRAY_VERSION,
)
from ..errors import UserError
from ..network.fetch import fetch
from ..paths import CORE_DIR, CRONET_DLL, SINGBOX_EXE, WINTUN_DLL, XRAY_EXE
from ..system.shell import powershell, quote, run

log = logging.getLogger(__name__)

Progress = Callable[[str, float], None]


def is_ready() -> bool:
    return SINGBOX_EXE.exists() and WINTUN_DLL.exists()


def has_xray() -> bool:
    """The second core, which only XHTTP servers need."""
    return XRAY_EXE.exists()


def has_cronet() -> bool:
    """The network library of Chrome, through which the core reaches NaiveProxy servers."""
    return CRONET_DLL.exists()


def _version_text() -> str:
    match = re.search(r"sing-box version (\S+)", run([str(SINGBOX_EXE), "version"], label="sing-box version", timeout=10).out)
    return match.group(1) if match else ""


def core_version() -> tuple[int, int]:
    """(major, minor) of the installed core; decides which configuration syntax it needs."""
    match = re.match(r"(\d+)\.(\d+)", _version_text())
    if match:
        return int(match.group(1)), int(match.group(2))
    log.warning("Could not read the core version, assuming that of version %s", SINGBOX_VERSION)
    major, minor, _ = SINGBOX_VERSION.split(".")
    return int(major), int(minor)


def _replace_file(target: Path, data: bytes) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    temp = target.with_suffix(target.suffix + ".new")
    try:
        temp.write_bytes(data)
        os.replace(temp, target)
    finally:
        temp.unlink(missing_ok=True)


# --------------------------------------------------------------------------- download


def _install_package(repository: str, version: str, packages: dict[str, tuple[str, str]], targets: tuple[Path, ...], progress: Progress) -> None:
    """Download a release from GitHub, compare it with its checksum and take some files out of it."""
    name, digest = packages["arm64" if platform.machine().lower() in ("arm64", "aarch64") else "amd64"]
    url = f"https://github.com/{repository}/releases/download/v{version}/{name}"
    log.info("Downloading %s", url)

    def on_progress(done: int, total: int) -> None:
        megabytes = done / 1048576
        ratio = done / total if total else 0.5
        progress(f"Downloading {name} ({megabytes:.1f} MB)", 0.05 + 0.8 * min(1.0, ratio))

    data = fetch(url, on_progress)
    if hashlib.sha256(data).hexdigest() != digest:
        raise UserError("The downloaded core does not match its published checksum.", "checksum")
    progress("Installing the core", 0.88)
    with zipfile.ZipFile(BytesIO(data)) as archive:
        members = {member.rsplit("/", 1)[-1].lower(): member for member in archive.namelist()}
        try:
            for target in targets:
                _replace_file(target, archive.read(members[target.name]))
        except PermissionError as exc:
            raise UserError("The VPN core is in use. Disconnect first, then install it again.", "core_in_use") from exc


def download_xray(progress: Progress) -> None:
    """Install the second core."""
    _install_package("XTLS/Xray-core", XRAY_VERSION, XRAY_PACKAGES, (XRAY_EXE,), progress)
    progress("Core is ready", 1.0)


def download_cronet(progress: Progress) -> None:
    """Install the library for NaiveProxy. It is part of the package of the core."""
    _install_package("SagerNet/sing-box", SINGBOX_VERSION, SINGBOX_PACKAGES, (CRONET_DLL,), progress)
    progress("Core is ready", 1.0)


def download_core(progress: Progress) -> None:
    """Install the core and WinTun from their official sources, or replace another version of the core."""
    if not SINGBOX_EXE.exists() or _version_text() != SINGBOX_VERSION:
        _install_package("SagerNet/sing-box", SINGBOX_VERSION, SINGBOX_PACKAGES, (SINGBOX_EXE, CRONET_DLL), progress)
    if not WINTUN_DLL.exists():
        progress("Installing the network driver", 0.93)
        install_wintun()
    progress("Core is ready", 1.0)


def install_wintun() -> None:
    """Download WinTun and accept it only with a valid WireGuard code signature."""
    folder = {"amd64": "amd64", "x86_64": "amd64", "arm64": "arm64", "aarch64": "arm64", "x86": "x86"}.get(
        platform.machine().lower(), "amd64"
    )
    with zipfile.ZipFile(BytesIO(fetch(WINTUN_URL))) as archive:
        data = archive.read(f"wintun/bin/{folder}/{WINTUN_DLL_NAME}")
    candidate = CORE_DIR / "wintun_check.dll"
    try:
        candidate.write_bytes(data)
        result = powershell(
            f"$s = Get-AuthenticodeSignature -LiteralPath {quote(str(candidate))}; "
            "Write-Output \"$($s.Status)|$($s.SignerCertificate.Subject)\"",
            label="verify wintun signature",
        )
        if not result.out.startswith("Valid|") or "WireGuard" not in result.out:
            raise UserError("The downloaded network driver has no valid WireGuard signature.", "signature")
        os.replace(candidate, WINTUN_DLL)
        log.info("WinTun installed")
    finally:
        candidate.unlink(missing_ok=True)


def import_core(source: Path, target: Path = SINGBOX_EXE) -> None:
    """Use a sing-box.exe or xray.exe that the user downloaded."""
    if source.name.lower() != target.name or not source.is_file():
        raise UserError(f"Choose the file named {target.name}.", "wrong_file")
    if source.resolve() != target.resolve():
        shutil.copy2(source, target)
    log.info("Core copied from %s", source)
