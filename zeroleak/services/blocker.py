"""Block ads, trackers, malware and phishing for every program.

The core compares each connection with block lists and sends matches to a small local
server. That server only reads the name of the wanted site, counts it and hangs up.
"""

from __future__ import annotations

import logging
import socket
import socketserver
import threading
import time
from collections import Counter, deque
from pathlib import Path
from typing import Any

from ..core.engine import free_loopback_port
from ..events import EventHub
from ..network import probes
from ..network.packets import tls_server_name
from ..paths import BLOCKLIST_DIR
from .settings import SettingsStore

log = logging.getLogger(__name__)

_UPDATE_AFTER = 7 * 86400
_SINK_PORT = 19290
_LISTS = {
    "ads": "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ads-all.srs",
    "malware": "https://raw.githubusercontent.com/Chocolate4U/Iran-sing-box-rules/rule-set/geosite-malware.srs",
    "phishing": "https://raw.githubusercontent.com/Chocolate4U/Iran-sing-box-rules/rule-set/geosite-phishing.srs",
}
_SRS_MAGIC = b"SRS"


def _host_from(payload: bytes) -> str:
    if name := tls_server_name(payload):
        return name
    for line in payload.split(b"\r\n")[1:20]:
        if line.lower().startswith(b"host:"):
            return line[5:].decode("ascii", errors="ignore").strip()
    return ""


class _Handler(socketserver.BaseRequestHandler):
    """Just enough SOCKS5 to learn which site was wanted."""

    def handle(self) -> None:
        sock: socket.socket = self.request
        sock.settimeout(3)
        try:
            sock.recv(262)
            sock.sendall(b"\x05\x00")
            sock.recv(262)
            sock.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")
            host = _host_from(sock.recv(4096))
        except OSError:
            host = ""
        self.server.blocker.count(host)  # type: ignore[attr-defined]


class _Server(socketserver.ThreadingTCPServer):
    daemon_threads = True
    request_queue_size = 128

    def __init__(self, port: int, blocker: Blocker) -> None:
        self.blocker = blocker
        super().__init__(("127.0.0.1", port), _Handler)


class Blocker:
    def __init__(self, settings: SettingsStore, events: EventHub) -> None:
        self._settings = settings
        self._events = events
        self._lock = threading.Lock()
        self._updating = threading.Lock()
        self._server: _Server | None = None
        self._session = 0
        self._sites: Counter[str] = Counter()
        self._recent: deque[dict[str, str]] = deque(maxlen=60)
        self._last_publish = 0.0

    # ------------------------------------------------------------------ for the tunnel

    def files(self) -> list[Path]:
        """Installed lists; empty when blocking is off."""
        if not self._settings.values.adblock:
            return []
        return [path for name in _LISTS if (path := BLOCKLIST_DIR / f"{name}.srs").exists()]

    def start(self) -> int:
        """Start the local server and return its port, 0 when it is not possible."""
        with self._lock:
            self._session = 0
            self._sites.clear()
            self._recent.clear()
            if self._server is None:
                try:
                    self._server = _Server(free_loopback_port(_SINK_PORT), self)
                except OSError as exc:
                    log.warning("Blocking is not available: %s", exc)
                    return 0
                threading.Thread(target=self._server.serve_forever, name="block-server", daemon=True).start()
            return self._server.server_address[1]

    def count(self, host: str) -> None:
        with self._lock:
            self._session += 1
            if host:
                self._sites[host] += 1
                self._recent.appendleft({"time": time.strftime("%H:%M:%S"), "host": host})
            now = time.monotonic()
            if now - self._last_publish < 1.0:
                return
            self._last_publish = now
        self._events.publish("blocked", self.view())

    # ------------------------------------------------------------------ lists

    def view(self) -> dict[str, Any]:
        ages = [path.stat().st_mtime for name in _LISTS if (path := BLOCKLIST_DIR / f"{name}.srs").exists()]
        with self._lock:
            return {
                "count": self._session,
                "top": [{"host": host, "count": count} for host, count in self._sites.most_common(12)],
                "recent": list(self._recent)[:20],
                "lists": len(ages),
                "updated": time.strftime("%Y-%m-%d", time.localtime(min(ages))) if ages else "",
            }

    def needs_update(self) -> bool:
        paths = [BLOCKLIST_DIR / f"{name}.srs" for name in _LISTS]
        return any(not path.exists() or time.time() - path.stat().st_mtime > _UPDATE_AFTER for path in paths)

    def update(self) -> int:
        """Download the lists. Returns how many are installed now."""
        if not self._updating.acquire(blocking=False):
            return len(self.files())
        try:
            BLOCKLIST_DIR.mkdir(parents=True, exist_ok=True)
            for name, url in _LISTS.items():
                try:
                    _, data = probes.http_get(url, 20.0, 20_000_000)
                except OSError as exc:
                    log.warning("Block list '%s' could not be downloaded: %s", name, exc)
                    continue
                if not data.startswith(_SRS_MAGIC):
                    log.warning("Block list '%s' has an unexpected format", name)
                    continue
                temp = BLOCKLIST_DIR / f"{name}.new"
                temp.write_bytes(data)
                temp.replace(BLOCKLIST_DIR / f"{name}.srs")
                log.info("Block list '%s' updated (%s KB)", name, len(data) // 1024)
        finally:
            self._updating.release()
        self._events.publish("blocked", self.view())
        return self.view()["lists"]
