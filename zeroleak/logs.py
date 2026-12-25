"""Logging for the test phase: every step, command and error goes to a session file.

Each launch writes its own ``logs/session_*.log``. Links, passwords, UUIDs and
subscription tokens are masked before anything reaches the disk, so a log can be shared.
"""

from __future__ import annotations

import faulthandler
import logging
import logging.handlers
import platform
import re
import sys
import threading
import time
import zipfile
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path

from .constants import APP_NAME, APP_VERSION
from .paths import BACKUP_DIR, LOG_DIR, SESSION_FILE, SETTINGS_FILE

KEEP_SESSIONS = 20
MAX_BYTES = 15 * 1024 * 1024

_REDACTIONS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\b(vless|vmess|trojan|ss|hy2|hysteria2|tuic|socks5?|wireguard|wg|openvpn|http-proxy|naive\+https|naive\+quic|anytls|hysteria|hy|ssh|snell|openconnect|tailscale|ikev2)://[^\s\"'<>]+", re.I), r"\1://<hidden>"),
    (re.compile(r"-----BEGIN [^-]+-----.*?-----END [^-]+-----", re.S), "<hidden key>"),
    (
        re.compile(r"([\"'](?:private_key|pre_shared_key|static_key|client_key|client_certificate|key)[\"']\s*:\s*)(?:\[[^\]]*\]|\"[^\"]*\")", re.I),
        r'\1"<hidden>"',
    ),
    (re.compile(r"(https?://[^/\s\"'<>?]+)[/?][^\s\"'<>]*(?:sub|token|key|user|uuid)[^\s\"'<>]*", re.I), r"\1/<hidden>"),
    (re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I), "<uuid>"),
    (
        re.compile(
            r"([\"'](?:password|pass|uuid|auth_key|auth_str|psk|obfs|passphrase|private_key_passphrase|public_?key|short_?id|username|user|secret|socks_pass|socks_user|uri|sub_url|source)[\"']\s*:\s*)"
            r"(?:\"(?:[^\"\\]|\\.)*\"|'(?:[^'\\]|\\.)*')",
            re.I,
        ),
        r'\1"<hidden>"',
    ),
)

_session_file: Path | None = None
_fault_stream = None


def redact(text: str) -> str:
    for pattern, replacement in _REDACTIONS:
        text = pattern.sub(replacement, text)
    return text


class _RedactingFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        return redact(super().format(record))


class CallbackHandler(logging.Handler):
    """Forwards formatted records to the UI log view."""

    def __init__(self, callback: Callable[[dict], None]) -> None:
        super().__init__(logging.INFO)
        self._callback = callback

    def emit(self, record: logging.LogRecord) -> None:
        try:
            self._callback(
                {
                    "time": time.strftime("%H:%M:%S", time.localtime(record.created)),
                    "level": record.levelname.lower(),
                    "source": record.name.rsplit(".", 1)[-1],
                    "text": redact(record.getMessage()),
                }
            )
        except Exception:  # a logging handler must never raise
            self.handleError(record)


def setup() -> Path:
    """Configure the root logger and crash hooks; returns this session's log file."""
    global _session_file, _fault_stream
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    for old in sorted(LOG_DIR.glob("session_*.log*"))[: -KEEP_SESSIONS * 2 or None]:
        old.unlink(missing_ok=True)

    _session_file = LOG_DIR / time.strftime("session_%Y%m%d_%H%M%S.log")
    handler = logging.handlers.RotatingFileHandler(
        _session_file, maxBytes=MAX_BYTES, backupCount=3, encoding="utf-8"
    )
    handler.setFormatter(
        _RedactingFormatter("%(asctime)s.%(msecs)03d %(levelname)-7s [%(threadName)s] %(name)s: %(message)s", "%Y-%m-%d %H:%M:%S")
    )
    root = logging.getLogger()
    root.setLevel(logging.INFO)
    logging.getLogger("zeroleak").setLevel(logging.DEBUG)
    root.addHandler(handler)
    if sys.stderr is not None:
        console = logging.StreamHandler()
        console.setLevel(logging.INFO)
        console.setFormatter(_RedactingFormatter("%(asctime)s %(levelname)s %(message)s", "%H:%M:%S"))
        root.addHandler(console)

    _install_crash_hooks()
    _fault_stream = open(LOG_DIR / "native_crash.log", "a", encoding="utf-8")
    faulthandler.enable(_fault_stream)

    log = logging.getLogger("zeroleak")
    log.info("===== %s %s started =====", APP_NAME, APP_VERSION)
    log.info("Windows %s (%s) | Python %s | frozen=%s", platform.version(), platform.machine(), platform.python_version(), bool(getattr(sys, "frozen", False)))
    return _session_file


def _install_crash_hooks() -> None:
    log = logging.getLogger("zeroleak.crash")

    def on_exception(exc_type, exc, tb) -> None:
        log.critical("Unhandled exception", exc_info=(exc_type, exc, tb))

    def on_thread_exception(args: threading.ExceptHookArgs) -> None:
        if args.exc_type is SystemExit:
            return
        name = args.thread.name if args.thread else "?"
        log.critical("Unhandled exception in thread %s", name, exc_info=(args.exc_type, args.exc_value, args.exc_traceback))

    sys.excepthook = on_exception
    threading.excepthook = on_thread_exception


@contextmanager
def step(log: logging.Logger, name: str) -> Iterator[None]:
    """Log the start, result and duration of one step of a longer operation."""
    started = time.perf_counter()
    log.debug("STEP start: %s", name)
    try:
        yield
    except BaseException as exc:
        log.debug("STEP failed: %s after %.2fs (%s: %s)", name, time.perf_counter() - started, type(exc).__name__, exc)
        raise
    log.debug("STEP done: %s in %.2fs", name, time.perf_counter() - started)


def export_bundle(destination: Path, extra: dict[str, str] | None = None) -> Path:
    """Zip the logs plus masked settings and backups into one file to send. ``extra``: more files, name to text."""
    for handler in logging.getLogger().handlers:
        handler.flush()
    with zipfile.ZipFile(destination, "w", zipfile.ZIP_DEFLATED) as archive:
        for item in sorted(LOG_DIR.glob("*.log*"), key=lambda p: p.stat().st_mtime, reverse=True)[:10]:
            archive.writestr(f"logs/{item.name}", item.read_text(encoding="utf-8", errors="replace"))
        for item in (SETTINGS_FILE, SESSION_FILE, *sorted(BACKUP_DIR.glob("*.json"))[-15:]):
            if item.exists():
                folder = "backups/" if item.parent == BACKUP_DIR else ""
                archive.writestr(folder + item.name, redact(item.read_text(encoding="utf-8", errors="replace")))
        for name, text in (extra or {}).items():
            archive.writestr(name, redact(text))
    return destination


def current_file() -> Path | None:
    return _session_file
