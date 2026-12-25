"""Download of a file over verified TLS."""

from __future__ import annotations

import logging
import urllib.request
import uuid
from collections.abc import Callable
from io import BytesIO

from ..errors import UserError
from ..paths import DATA_DIR
from ..system.shell import run, system32

log = logging.getLogger(__name__)

USER_AGENT = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"}


def fetch(url: str, on_progress: Callable[[int, int], None] | None = None, timeout: float = 45) -> bytes:
    """The content of ``url``. Falls back to curl.exe, which uses the certificates of Windows.

    ``on_progress`` gets the bytes so far and the total (0 when unknown). It may raise an exception to stop.
    """
    request = urllib.request.Request(url, headers=USER_AGENT)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            total = int(response.headers.get("Content-Length") or 0)
            buffer = BytesIO()
            while chunk := response.read(65536):
                buffer.write(chunk)
                if on_progress:
                    on_progress(buffer.tell(), total)
            if total and buffer.tell() < total:
                raise OSError(f"only {buffer.tell()} of {total} bytes arrived")
            return buffer.getvalue()
    except OSError as exc:
        log.warning("Direct download failed (%s), retrying with curl.exe", exc)

    target = DATA_DIR / f"download_{uuid.uuid4().hex[:8]}.tmp"
    try:
        result = run(
            [
                system32("curl.exe"), "-sSL", "--fail", "--proto", "=https", "--connect-timeout", str(int(timeout)),
                "-o", str(target), url,
            ],  # fmt: skip
            label="curl download",
            timeout=7 * timeout,
        )
        if not result.ok or not target.exists():
            raise UserError(f"The download failed: {result.err or 'no response'}", "download_failed")
        return target.read_bytes()
    finally:
        target.unlink(missing_ok=True)
