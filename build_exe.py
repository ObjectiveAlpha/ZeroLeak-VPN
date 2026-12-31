"""Build the application as a folder and as a zip that is ready to send.

    python build_exe.py
    python build_exe.py --name MyVPN --icon my.ico --dest D:\\release

The VPN core is not part of it: the app downloads it at its first start. This script never starts the app.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

from tools import third_party
from zeroleak import __version__
from zeroleak.constants import UPDATE_REPOSITORY
from zeroleak.ui.brand import ICON_FILE

ROOT = Path(__file__).resolve().parent
WORK_DIR = ROOT / "build"
SPEC_FILE = ROOT / "tools" / "zeroleak.spec"
# For the case that the app itself does not start
HELPERS = (
    ROOT / "EMERGENCY_RESTORE.bat", ROOT / "tools" / "emergency_restore.ps1",
    ROOT / "tools" / "CHANGE_VERSION.bat", ROOT / "tools" / "change_version.ps1",
)  # fmt: skip

INSTALL_BAT = r"""@echo off
title @NAME@ - Install
if not exist "%~dp0@NAME@.exe" goto not_extracted
set "SELF=%~f0"
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell -NoProfile -Command "Start-Process -FilePath $env:SELF -Verb RunAs"
    exit /b
)
set "INSTALL_DIR=%ProgramFiles%\@NAME@"
if not exist "%INSTALL_DIR%" mkdir "%INSTALL_DIR%"
if not exist "%INSTALL_DIR%\@NAME@.exe" goto copy_files
echo Keeping the version from before, so you can go back to it...
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0change_version.ps1" -Program "%INSTALL_DIR%\@NAME@.exe" -ReplacedBy "%~dp0@NAME@.exe"
if %errorlevel% neq 0 echo That was not possible. The installation continues without it.
:copy_files
copy /Y "%~dp0@NAME@.exe" "%INSTALL_DIR%\@NAME@.exe" >nul || goto failed
for %%F in (Uninstall.bat LICENSE.txt THIRD_PARTY_LICENSES.txt @HELPERS@) do copy /Y "%~dp0%%F" "%INSTALL_DIR%\%%F" >nul
powershell -NoProfile -ExecutionPolicy Bypass -Command "$w = New-Object -ComObject WScript.Shell; function link($place, $name, $file) { $s = $w.CreateShortcut([Environment]::GetFolderPath($place) + '\' + $name + '.lnk'); $s.TargetPath = $env:INSTALL_DIR + '\' + $file; $s.WorkingDirectory = $env:INSTALL_DIR; $s.IconLocation = $env:INSTALL_DIR + '\@NAME@.exe,0'; $s.Save() }; link CommonDesktopDirectory '@NAME@' '@NAME@.exe'; link CommonPrograms '@NAME@' '@NAME@.exe'; link CommonPrograms '@NAME@ - Change version' 'CHANGE_VERSION.bat'; link CommonPrograms '@NAME@ - Emergency restore' 'EMERGENCY_RESTORE.bat'"
echo @NAME@ is installed. Start it from your desktop.
pause
exit /b
:not_extracted
echo @NAME@.exe is not next to this file. Extract the whole zip first, then run Install.bat again.
pause
exit /b
:failed
echo The installation failed. Close @NAME@ and try again.
pause
"""

UNINSTALL_BAT = r"""@echo off
title @NAME@ - Uninstall
set "SELF=%~f0"
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell -NoProfile -Command "Start-Process -FilePath $env:SELF -Verb RunAs"
    exit /b
)
set "INSTALL_DIR=%ProgramFiles%\@NAME@"
:restore
echo Restoring your Windows settings...
if not exist "%INSTALL_DIR%\@NAME@.exe" goto rescue
start "" /wait "%INSTALL_DIR%\@NAME@.exe" --restore
if %errorlevel% equ 0 goto remove
if %errorlevel% equ 2 (
    echo @NAME@ is still open. Close it completely, then press a key.
    pause
    goto restore
)
:rescue
echo The app could not restore everything. The rescue script does the most important part.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0emergency_restore.ps1"
echo Press a key to remove @NAME@ now, or close this window to keep it.
pause
:remove
schtasks /Delete /TN "ZeroLeakVPN" /F >nul 2>&1
powershell -NoProfile -Command "foreach ($d in 'CommonDesktopDirectory','CommonPrograms') { foreach ($n in '@NAME@','@NAME@ - Change version','@NAME@ - Emergency restore') { Remove-Item -LiteralPath ([Environment]::GetFolderPath($d) + '\' + $n + '.lnk') -ErrorAction SilentlyContinue } }"
for %%D in (ZeroLeak_Core versions) do rmdir /S /Q "%ProgramFiles%\ZeroLeakVPN\%%D" 2>nul
echo Servers, settings and backups stay in %ProgramData%\ZeroLeakVPN. Delete that folder if you do not need them.
pause
cd /d "%TEMP%"
rmdir /S /Q "%INSTALL_DIR%"
"""

READ_ME = """@NAME@ @VERSION@

1. Extract the whole zip file.
2. Double-click @NAME@.exe and choose Yes.
   To install the app with an icon on your desktop, run Install.bat instead.
3. If Windows shows a blue warning, click More info and then Run anyway.
4. Read the tutorial and add your own server link.

The app starts in English. You can choose Russian or Persian in the first window or in Settings.

At its first start the app downloads the VPN core from its official page (GitHub), so it needs internet access.
If the download does not work, press "Open core folder" in the window that installs the core. Copy sing-box.exe and
wintun.dll there from a computer on which the app works, and open the app again.

ZeroLeak needs 64-bit Windows 10 or 11. Close other VPN apps first.
If the internet stays blocked, open the app and press "Reconnect", or "Restore my internet" to go online without the VPN.
If the app does not open, run EMERGENCY_RESTORE.bat.

@UPDATES@To go back to an earlier version, open "Updates and versions" in Settings. If the app does not open, run CHANGE_VERSION.bat.

ZeroLeak VPN is free software under the GNU General Public License, version 3. It comes without any warranty. See LICENSE.txt.
@SOURCE@"""
# Only when the app knows where new versions are published.
UPDATE_NOTE = "The app downloads later versions from GitHub and installs them itself.\n"


def build(name: str, icon: Path, uac: bool) -> Path:
    """Run PyInstaller. Returns the program."""
    options = {"root": str(ROOT), "name": name, "version": __version__, "icon": str(icon), "uac": uac}
    command = [
        sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean",
        f"--distpath={WORK_DIR / 'dist'}", f"--workpath={WORK_DIR / 'work'}", str(SPEC_FILE),
    ]  # fmt: skip
    if subprocess.run(command, cwd=ROOT, env={**os.environ, "ZEROLEAK_BUILD": json.dumps(options)}).returncode != 0:
        sys.exit("PyInstaller reported an error. Its messages are above.")
    return WORK_DIR / "dist" / f"{name}.exe"


def package(exe: Path, name: str, destination: Path) -> tuple[Path, Path]:
    """Create the folder and the zip. Returns (folder, zip)."""
    folder = destination / name
    folder.mkdir(parents=True, exist_ok=True)

    def fill(text: str) -> str:
        helpers = " ".join(source.name for source in HELPERS)
        updates = UPDATE_NOTE if UPDATE_REPOSITORY else ""
        source = f"Source code: https://github.com/{UPDATE_REPOSITORY}\n" if UPDATE_REPOSITORY else ""
        values = {"NAME": name, "VERSION": __version__, "HELPERS": helpers, "UPDATES": updates, "SOURCE": source}
        for key, value in values.items():
            text = text.replace(f"@{key}@", value)
        return text

    files = [folder / f"{name}.exe", folder / "Install.bat", folder / "Uninstall.bat", folder / "READ_ME.txt"]
    shutil.copy2(exe, files[0])
    files[1].write_text(fill(INSTALL_BAT), encoding="ascii", newline="\r\n")
    files[2].write_text(fill(UNINSTALL_BAT), encoding="ascii", newline="\r\n")
    files[3].write_text(fill(READ_ME), encoding="utf-8-sig", newline="\r\n")
    files += [folder / "LICENSE.txt", folder / "THIRD_PARTY_LICENSES.txt"]
    files[4].write_text((ROOT / "LICENSE").read_text(encoding="utf-8"), encoding="utf-8", newline="\r\n")
    files[5].write_text(third_party.collect(), encoding="utf-8", newline="\r\n")
    for source in HELPERS:
        files.append(folder / source.name)
        files[-1].write_text(source.read_text(encoding="ascii"), encoding="ascii", newline="\r\n")

    # Only these files, never the whole folder: servers or settings must not get into a zip for other people.
    archive_path = destination / f"{name}_{__version__}.zip"
    with zipfile.ZipFile(archive_path, "w", zipfile.ZIP_DEFLATED) as archive:
        for file in files:
            archive.write(file, f"{folder.name}/{file.name}")
    return folder, archive_path


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--name", default="ZeroLeakVPN", help="file name of the app")
    parser.add_argument("--icon", type=Path, default=ICON_FILE, help="your own .ico file")
    parser.add_argument("--no-uac", action="store_true", help="ask for administrator rights at run time instead")
    parser.add_argument("--no-open", action="store_true", help="do not open the output folder at the end")
    parser.add_argument("--dest", type=Path, default=ROOT / "release", help="output folder")
    options = parser.parse_args()

    if not re.fullmatch(r"[A-Za-z0-9_-]{1,40}", options.name):
        parser.error("--name may only contain letters, digits, - and _")
    if not options.icon.is_file():
        parser.error(f"icon not found: {options.icon}")

    shutil.rmtree(WORK_DIR, ignore_errors=True)
    WORK_DIR.mkdir()
    if not UPDATE_REPOSITORY:
        print("UPDATE_REPOSITORY in zeroleak/constants.py is empty, so this build cannot find new versions.")
    destination = options.dest.resolve()
    exe = build(options.name, options.icon.resolve(), uac=not options.no_uac)
    try:
        folder, archive = package(exe, options.name, destination)
    except PermissionError as exc:
        sys.exit(f"{exc.filename} is in use. Close the app that was started from there and build again.")
    shutil.rmtree(WORK_DIR, ignore_errors=True)

    print(f"\nReady to send: {archive}  ({archive.stat().st_size / 1048576:.0f} MB)\nFolder:        {folder}")
    if not options.no_open:
        os.startfile(destination)


if __name__ == "__main__":
    main()
