"""Crash-safe storage of JSON, readable or encrypted."""

from __future__ import annotations

import json
import logging
import os
import threading
import time
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import Any, TypeVar

from . import protect

_T = TypeVar("_T")

log = logging.getLogger(__name__)
_write_lock = threading.Lock()


def _patiently(action: Callable[[], _T]) -> _T:
    """Virus scanners and other processes of the app may hold a file for a moment."""
    for _ in range(20):
        try:
            return action()
        except PermissionError:
            time.sleep(0.05)
    return action()


def _read(path: Path, parse: Callable[[bytes], Any], default: Any) -> Any:
    if not path.exists():
        return default
    try:
        return parse(_patiently(path.read_bytes))
    except (OSError, ValueError) as exc:
        log.error("Cannot read %s: %s", path.name, exc)
        try:
            os.replace(path, path.with_suffix(path.suffix + ".damaged"))
        except OSError:
            log.debug("Could not set the damaged file aside", exc_info=True)
        return default


def _write(path: Path, payload: bytes) -> None:
    """Write through a temporary file so a crash never leaves half a file behind."""
    temp = path.with_name(f"{path.name}.{uuid.uuid4().hex[:6]}.tmp")
    with _write_lock:
        path.parent.mkdir(parents=True, exist_ok=True)
        try:
            with open(temp, "wb") as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
            _patiently(lambda: os.replace(temp, path))
        finally:
            if temp.exists():
                temp.unlink(missing_ok=True)


def read_json(path: Path, default: Any = None) -> Any:
    """Return the parsed file, or ``default`` when it is missing or damaged."""
    return _read(path, lambda raw: json.loads(raw.decode("utf-8-sig")), default)


def write_json(path: Path, data: Any) -> None:
    _write(path, json.dumps(data, indent=2, ensure_ascii=False).encode("utf-8"))


def read_secret(path: Path, default: Any = None) -> Any:
    """Like :func:`read_json`, for a file that only this computer can read."""
    return _read(path, lambda raw: json.loads(protect.decrypt(raw)), default)


def write_secret(path: Path, data: Any) -> None:
    _write(path, protect.encrypt(json.dumps(data, ensure_ascii=False).encode("utf-8")))
