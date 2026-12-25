"""Small test downloads: does a server pass traffic, and how fast?

The files belong to three independent providers. One of them can be blocked or refuse too many
requests, and servers behind Cloudflare cannot reach Cloudflare's own test at all. A single
source would therefore call healthy servers broken.
"""

from __future__ import annotations

import logging
import queue
import socket
import threading
import time
from collections.abc import Callable
from contextlib import AbstractContextManager
from typing import Any

log = logging.getLogger(__name__)

TEST_BYTES = 102_400
UNKNOWN_SPEED = -1.0

_MIN_VALID_BYTES = 10_240
_PATIENCE = 2.5  # seconds a source may stay silent before the next one starts as well
_LAST_REPORT = 0.3  # seconds that running downloads get after the deadline to report what arrived
_SOURCES = (
    ("speed.cloudflare.com", "/__down?bytes={size}"),
    ("cachefly.cachefly.net", "/1mb.test"),
    ("speedtest.tele2.net", "/1MB.zip"),
)

Opener = Callable[[str], AbstractContextManager[socket.socket]]  # opens port 80 of a host


def _status_of(head: bytes) -> int:
    parts = head.split(None, 2)
    if len(parts) < 2 or not parts[0].startswith(b"HTTP/") or not parts[1].isdigit():
        raise OSError("The answer is not HTTP")
    return int(parts[1])


def _fetch(
    open_to: Opener, host: str, path: str, size: int, deadline: float, on_answer: Callable[[], None]
) -> tuple[int, int, float]:
    """Read up to ``size`` bytes of a file. Returns (HTTP status, bytes that arrived, seconds)."""
    started = time.monotonic()
    received, body_start, status = bytearray(), -1, 0
    with open_to(host) as sock:
        sock.sendall(
            f"GET {path.format(size=size)} HTTP/1.1\r\nHost: {host}\r\nRange: bytes=0-{size - 1}\r\n"
            "User-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n".encode()
        )
        while (left := deadline - time.monotonic()) > 0:
            sock.settimeout(left)
            try:
                chunk = sock.recv(16_384)
            except TimeoutError:
                break
            if not chunk:
                break
            received += chunk
            if body_start < 0 and (end := received.find(b"\r\n\r\n")) >= 0:
                body_start, status = end + 4, _status_of(bytes(received[:end]))
                on_answer()
            if body_start >= 0 and (status not in (200, 206) or len(received) - body_start >= size):
                break
    if body_start < 0:
        raise OSError("No answer")
    return status, len(received) - body_start, max(0.01, time.monotonic() - started)


def measure(open_to: Opener, size: int = TEST_BYTES, timeout: float = 12.0) -> dict[str, Any]:
    """Download ``size`` bytes from the first source that delivers them.

    The next source starts when one fails or stays silent. An error page also came through the
    server, so it proves that traffic passes; only the speed is unknown then.
    """
    started = time.monotonic()
    deadline = started + timeout
    events: queue.SimpleQueue[tuple[int, str, Any]] = queue.SimpleQueue()

    def attempt(number: int) -> None:
        host, path = _SOURCES[number]
        try:
            answer = _fetch(open_to, host, path, size, deadline, lambda: events.put((number, "answers", None)))
            events.put((number, "done", answer))
        except OSError as exc:
            events.put((number, "failed", str(exc) or type(exc).__name__))

    next_source, next_start = 0, started
    running: set[int] = set()
    delivering: set[int] = set()
    refused, cut, error = 0.0, False, "No answer"
    while (now := time.monotonic()) < deadline + _LAST_REPORT:
        may_start = next_source < len(_SOURCES) and not delivering and now < deadline
        if not running and not may_start:
            break
        if may_start and now >= next_start:
            running.add(next_source)
            threading.Thread(target=attempt, args=(next_source,), name="test-download", daemon=True).start()
            next_source, next_start = next_source + 1, now + _PATIENCE
            continue
        try:
            wait_until = min(next_start, deadline) if may_start else deadline + _LAST_REPORT
            number, event, detail = events.get(timeout=wait_until - now)
        except queue.Empty:
            continue
        if event == "answers":
            delivering.add(number)
            continue
        running.discard(number)
        delivering.discard(number)
        next_start = 0.0  # do not wait any longer for the next one
        if event == "failed":
            error = detail
            continue
        status, arrived, seconds = detail
        if status not in (200, 206):
            refused = refused or seconds
        elif arrived >= min(size, _MIN_VALID_BYTES):
            return {"ok": True, "bytes": arrived, "elapsed_ms": int(seconds * 1000), "kbps": round(arrived / 1024 / seconds, 1)}
        else:
            cut, error = True, f"Only {arrived} bytes arrived"
        log.debug("Test download from %s: HTTP %s, %s bytes", _SOURCES[number][0], status, arrived)
    if refused and not cut:
        return {"ok": True, "bytes": 0, "elapsed_ms": int(refused * 1000), "kbps": UNKNOWN_SPEED}
    return {"ok": False, "error": error}
