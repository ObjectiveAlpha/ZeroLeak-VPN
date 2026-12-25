"""Connection history: sessions, drops and quality samples, stored in SQLite.

The same data feeds the Quality page and the automatic server choice.
"""

from __future__ import annotations

import logging
import sqlite3
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

from ..paths import HISTORY_FILE

log = logging.getLogger(__name__)

KEEP_DAYS = 90
_SCHEMA = """
CREATE TABLE IF NOT EXISTS sessions (
    id INTEGER PRIMARY KEY, server TEXT NOT NULL, name TEXT NOT NULL, started INTEGER NOT NULL,
    ended INTEGER, result TEXT NOT NULL DEFAULT 'open', reason TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS samples (
    time INTEGER NOT NULL, server TEXT NOT NULL, ping INTEGER NOT NULL, down INTEGER NOT NULL, up INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS samples_time ON samples (time);
CREATE INDEX IF NOT EXISTS sessions_started ON sessions (started);
"""


class History:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._db: sqlite3.Connection | None = None
        self._session = 0
        try:
            self._db = sqlite3.connect(HISTORY_FILE, check_same_thread=False)
            self._db.executescript(_SCHEMA)
            limit = int(time.time()) - KEEP_DAYS * 86400
            self._db.execute("DELETE FROM samples WHERE time < ?", (limit,))
            self._db.execute("DELETE FROM sessions WHERE started < ?", (limit,))
            # A session that is still open belongs to a crash or a power loss.
            self._db.execute(
                "UPDATE sessions SET result = 'drop', reason = 'The app was closed unexpectedly', "
                "ended = COALESCE((SELECT MAX(time) FROM samples WHERE time >= sessions.started), started) WHERE result = 'open'"
            )
            self._db.commit()
        except sqlite3.Error:
            log.exception("History is not available")
            self._db = None

    @contextmanager
    def _write(self) -> Iterator[sqlite3.Connection | None]:
        """History must never disturb the connection, so failures are only logged."""
        with self._lock:
            if self._db is None:
                yield None
                return
            try:
                yield self._db
                self._db.commit()
            except sqlite3.Error:
                log.exception("History could not be written")

    # ------------------------------------------------------------------ recording

    def start(self, server_id: str, name: str) -> None:
        with self._write() as db:
            if db:
                cursor = db.execute(
                    "INSERT INTO sessions (server, name, started) VALUES (?, ?, ?)", (server_id, name, int(time.time()))
                )
                self._session = cursor.lastrowid or 0

    def end(self, result: str, reason: str = "") -> None:
        """``result`` is 'ok' when the user ended the session, 'drop' when it broke."""
        with self._write() as db:
            if db and self._session:
                db.execute(
                    "UPDATE sessions SET ended = ?, result = ?, reason = ? WHERE id = ?",
                    (int(time.time()), result, reason[:200], self._session),
                )
                self._session = 0

    def failed(self, server_id: str, name: str, reason: str) -> None:
        now = int(time.time())
        with self._write() as db:
            if db:
                db.execute(
                    "INSERT INTO sessions (server, name, started, ended, result, reason) VALUES (?, ?, ?, ?, 'failed', ?)",
                    (server_id, name, now, now, reason[:200]),
                )

    def sample(self, server_id: str, ping: int, down: float, up: float) -> None:
        with self._write() as db:
            if db:
                db.execute("INSERT INTO samples VALUES (?, ?, ?, ?, ?)", (int(time.time()), server_id, ping, int(down), int(up)))

    def clear(self) -> None:
        with self._write() as db:
            if db:
                db.execute("DELETE FROM samples")
                db.execute("DELETE FROM sessions WHERE result != 'open'")

    # ------------------------------------------------------------------ reading

    def _rows(self, query: str, parameters: tuple[Any, ...]) -> list[tuple[Any, ...]]:
        with self._lock:
            if self._db is None:
                return []
            try:
                return self._db.execute(query, parameters).fetchall()
            except sqlite3.Error:
                log.exception("History could not be read")
                return []

    def reliability(self) -> dict[str, float]:
        """0..1 per server from the last 14 days; servers without history are missing."""
        rows = self._rows(
            "SELECT server, SUM(result = 'ok' OR result = 'open'), SUM(result != 'ok' AND result != 'open') "
            "FROM sessions WHERE started > ? GROUP BY server",
            (int(time.time()) - 14 * 86400,),
        )
        return {server: (good + 1) / (good + bad + 2) for server, good, bad in rows}

    def report(self, hours: int) -> dict[str, Any]:
        """Data for the Quality page: a ping line, drops, and one row per server."""
        now = int(time.time())
        since = now - hours * 3600
        bucket = max(60, hours * 3600 // 180)
        points = self._rows(
            "SELECT time / ? * ?, CAST(AVG(NULLIF(ping, 0)) AS INTEGER), MAX(down), SUM(ping = 0) "
            "FROM samples WHERE time >= ? GROUP BY time / ? ORDER BY 1",
            (bucket, bucket, since, bucket),
        )
        sessions = self._rows(
            "SELECT server, name, started, COALESCE(ended, ?), result, reason FROM sessions WHERE started >= ? ORDER BY started DESC",
            (now, since),
        )
        pings = dict(self._rows("SELECT server, CAST(AVG(NULLIF(ping, 0)) AS INTEGER) FROM samples WHERE time >= ? GROUP BY server", (since,)))
        servers: dict[str, dict[str, Any]] = {}
        for server, name, started, ended, result, _ in sessions:
            row = servers.setdefault(server, {"name": name, "seconds": 0, "ok": 0, "drops": 0, "failed": 0, "ping": pings.get(server) or 0})
            row["seconds"] += max(0, ended - started)
            row["drops"] += result == "drop"
            row["failed"] += result == "failed"
            row["ok"] += result in ("ok", "open")
        return {
            "since": since,
            "until": now,
            "bucket": bucket,
            "points": [{"time": t, "ping": ping or 0, "down": down, "lost": lost} for t, ping, down, lost in points],
            "drops": [{"time": e, "name": n, "reason": reason} for _, n, _, e, result, reason in sessions if result == "drop"],
            "servers": sorted(servers.values(), key=lambda r: r["seconds"], reverse=True),
            "sessions": [
                {"name": n, "started": s, "seconds": max(0, e - s), "result": result, "reason": reason}
                for _, n, s, e, result, reason in sessions[:60]
            ],
        }
