"""Steps of .github/workflows/release.yml, which publishes a version when its tag is pushed.

    python -m tools.release check v1.0.0    stop when the tag does not fit the program
    python -m tools.release cores           download the VPN cores for the tests
    python -m tools.release notes FILE      write the part of CHANGELOG.md about this version to a file
"""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path

from zeroleak import __version__
from zeroleak.constants import UPDATE_REPOSITORY
from zeroleak.core import binaries
from zeroleak.core.releases import parse_notes

CHANGELOG = Path(__file__).resolve().parent.parent / "CHANGELOG.md"


def notes() -> str:
    """The text below the heading of this version."""
    match = re.search(rf"^## {re.escape(__version__)}\n(.*?)(?=^## |\Z)", CHANGELOG.read_text(encoding="utf-8"), re.M | re.S)
    text = match.group(1).strip() if match else ""
    if not parse_notes(text):
        sys.exit(f"CHANGELOG.md needs a part '## {__version__}' that says what is new.")
    return text + "\n"


def check(tag: str) -> None:
    if tag != f"v{__version__}":
        sys.exit(f"The tag is {tag}, but zeroleak/__init__.py says {__version__}.")
    here = os.environ.get("GITHUB_REPOSITORY", UPDATE_REPOSITORY)
    if not UPDATE_REPOSITORY or here.lower() != UPDATE_REPOSITORY.lower():
        sys.exit(f"The app looks for new versions in '{UPDATE_REPOSITORY}', but this is '{here}'. Change UPDATE_REPOSITORY in zeroleak/constants.py.")
    notes()


def cores() -> None:
    for download in (binaries.download_core, binaries.download_xray):
        download(lambda text, ratio: print(f"{ratio:4.0%}  {text}") if ratio in (0.88, 0.93, 1.0) else None)


def main() -> None:
    match sys.argv[1:]:
        case ["check", tag]:
            check(tag)
        case ["cores"]:
            cores()
        case ["notes", file]:
            Path(file).write_text(notes(), encoding="utf-8", newline="\n")
        case _:
            sys.exit(__doc__)


if __name__ == "__main__":
    main()
