"""The licenses of everything that PyInstaller puts into the program. build_exe.py adds them to the package.

Most packages bring their license along. The folder tools/licenses holds those of the others.
"""

from __future__ import annotations

import re
import sys
from importlib import metadata
from pathlib import Path

PACKAGES = (
    "pywebview", "pystray", "Pillow", "psutil", "pythonnet", "clr_loader", "cffi", "pycparser", "bottle",
    "typing_extensions", "six", "packaging", "setuptools", "pyinstaller",
)  # fmt: skip
_OTHERS = Path(__file__).resolve().parent / "licenses"
_LICENSE = re.compile(r"(?:LICEN[SC]E|COPYING)[\w.]*")


def _of(package: str) -> str:
    texts: dict[str, None] = {}  # every text once, in order
    for file in metadata.files(package) or []:
        if _LICENSE.fullmatch(file.name):
            texts[Path(file.locate()).read_text(encoding="utf-8", errors="replace").strip()] = None
    if not texts:
        raise FileNotFoundError(f"{package} has no license file. Add it to {_OTHERS}.")
    return "\n\n".join(texts)


def collect() -> str:
    parts = {f"{name} {metadata.version(name)}": _of(name) for name in PACKAGES}
    parts |= {file.stem: file.read_text(encoding="utf-8").strip() for file in sorted(_OTHERS.glob("*.txt"))}
    parts[f"Python {sys.version.split()[0]}"] = (Path(sys.base_prefix) / "LICENSE.txt").read_text(encoding="utf-8").strip()
    line = "=" * 78
    start = "ZeroLeak VPN contains the following software of other people. LICENSE.txt is the license of ZeroLeak VPN itself.\n"
    return start + "".join(f"\n{line}\n{name}\n{line}\n\n{text}\n" for name, text in parts.items())
