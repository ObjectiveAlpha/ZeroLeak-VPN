"""Tests. Run them with ``python -m unittest discover -s tests -t .``

They never touch the servers, settings or backups of the person who runs them: every data
file is redirected to a temporary folder before any other module of the app is imported.
"""

import atexit
import shutil
import tempfile
import time
from pathlib import Path

from zeroleak import paths

FOLDER = Path(tempfile.mkdtemp(prefix="zeroleak_tests_"))
atexit.register(shutil.rmtree, FOLDER, ignore_errors=True)

for _real in (paths.DATA_DIR, paths.CORE_DIR, paths.VERSIONS_DIR):
    for _name, _value in list(vars(paths).items()):
        if isinstance(_value, Path) and (_value == _real or _real in _value.parents):
            setattr(paths, _name, FOLDER / _real.name / _value.relative_to(_real))
for _created in (paths.DATA_DIR, paths.CORE_DIR):
    _created.mkdir(parents=True)


def empty(folder: Path) -> None:
    """Delete everything in one of the folders above, and refuse any other folder."""
    if FOLDER not in folder.parents:
        raise RuntimeError(f"{folder} does not belong to the tests")
    deadline = time.monotonic() + 10
    while True:
        try:
            if folder.exists():
                shutil.rmtree(folder)
            return folder.mkdir(parents=True)
        except OSError:  # Windows frees the file of a program a moment after the program has ended
            if time.monotonic() > deadline:
                raise
            time.sleep(0.05)
