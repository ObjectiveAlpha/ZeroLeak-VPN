"""Small formatting helpers."""

from __future__ import annotations

import time


def format_bytes(value: float) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(value) < 1024.0:
            return f"{value:.1f} {unit}"
        value /= 1024.0
    return f"{value:.1f} PB"


def format_kbps(kbps: float) -> str:
    return f"{kbps / 1024.0:.2f} MB/s" if kbps >= 1024.0 else f"{kbps:.1f} KB/s"


def version_key(version: str) -> tuple[int, ...]:
    """For comparing: 1.10.0 is newer than 1.9.2. An empty text is older than every version."""
    return tuple(int(part) for part in version.split(".") if part.isdigit())


def now_text() -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S")
