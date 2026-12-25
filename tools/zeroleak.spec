# PyInstaller recipe, started by build_exe.py, which passes its choices in ZEROLEAK_BUILD.

import json
import os

from PyInstaller.utils.win32.versioninfo import (
    FixedFileInfo, StringFileInfo, StringStruct, StringTable, VarFileInfo, VarStruct, VSVersionInfo,
)

build = json.loads(os.environ["ZEROLEAK_BUILD"])
root, name, version = build["root"], build["name"], build["version"]

numbers = tuple(int(part) for part in version.split("."))
numbers = (numbers + (0, 0, 0, 0))[:4]
details = {
    "Comments": "self-check",  # tools/change_version.ps1 looks for it
    "CompanyName": "ZeroLeak",
    "FileDescription": "ZeroLeak VPN",
    "FileVersion": version,
    "InternalName": name,
    "OriginalFilename": f"{name}.exe",
    "ProductName": "ZeroLeak VPN",
    "ProductVersion": version,
}
version_info = VSVersionInfo(
    ffi=FixedFileInfo(filevers=numbers, prodvers=numbers),
    kids=[
        StringFileInfo([StringTable("040904B0", [StringStruct(key, value) for key, value in details.items()])]),
        VarFileInfo([VarStruct("Translation", [1033, 1200])]),
    ],
)

analysis = Analysis(
    [os.path.join(root, "main.py")],
    pathex=[root],
    datas=[(os.path.join(root, "zeroleak", "ui", "web"), "zeroleak/ui/web")],
    hiddenimports=["webview.platforms.edgechromium", "webview.platforms.winforms", "pystray._win32"],
    excludes=["tkinter"],
)
library = PYZ(analysis.pure)

EXE(
    library,
    analysis.scripts,
    analysis.binaries,
    analysis.datas,
    name=name,
    icon=build["icon"],
    version=version_info,
    uac_admin=build["uac"],
    console=False,
    upx=False,
)
