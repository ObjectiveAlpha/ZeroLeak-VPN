"""Data usage counters and the traffic quota."""

from __future__ import annotations

import logging
import threading
import time
from typing import Any

from ..errors import UserError
from ..paths import USAGE_FILE
from ..storage import read_json, write_json

log = logging.getLogger(__name__)

_SAVE_INTERVAL = 5.0
_GIGABYTE = 1024**3


class UsageTracker:
    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._last_save = 0.0
        data = read_json(USAGE_FILE, {})
        data = data if isinstance(data, dict) else {}
        self.day = time.strftime("%Y-%m-%d")
        self.today = int(data.get("today_bytes") or 0) if data.get("today_date") == self.day else 0
        self.used = int(data.get("quota_used_bytes") or 0)
        self.lifetime = int(data.get("total_lifetime_bytes") or 0)
        self.limit_gb = max(0.1, float(data.get("quota_limit_gb") or 50.0))
        self.alert_percent = int(data.get("alert_percent") or 80)
        self.auto_disconnect = bool(data.get("auto_disconnect_on_limit", False))
        servers = data.get("per_server_bytes")
        self.per_server: dict[str, int] = {str(k): int(v) for k, v in servers.items()} if isinstance(servers, dict) else {}

    @property
    def percent(self) -> float:
        return self.used / (self.limit_gb * _GIGABYTE) * 100

    def add(self, amount: int, server: str) -> None:
        with self._lock:
            today = time.strftime("%Y-%m-%d")
            if today != self.day:
                self.day, self.today = today, 0
            self.today += amount
            self.used += amount
            self.lifetime += amount
            self.per_server[server] = self.per_server.get(server, 0) + amount
            if time.monotonic() - self._last_save >= _SAVE_INTERVAL:
                self.save()

    def configure(self, limit_gb: float, alert_percent: int, auto_disconnect: bool) -> None:
        if not 0.1 <= limit_gb <= 1_000_000:
            raise UserError("Enter a limit of at least 0.1 GB.", "bad_quota")
        if not 1 <= alert_percent <= 100:
            raise UserError("The warning level must be between 1 and 100 percent.", "bad_quota")
        with self._lock:
            self.limit_gb, self.alert_percent, self.auto_disconnect = limit_gb, alert_percent, auto_disconnect
            self.save()
        log.info("Quota: %.1f GB, warning at %s%%, auto-disconnect %s", limit_gb, alert_percent, auto_disconnect)

    def reset(self) -> None:
        with self._lock:
            self.used = self.today = 0
            self.per_server.clear()
            self.save()
        log.info("Usage counters reset")

    def save(self) -> None:
        with self._lock:
            self._last_save = time.monotonic()
            write_json(
                USAGE_FILE,
                {
                    "today_date": self.day,
                    "today_bytes": self.today,
                    "quota_used_bytes": self.used,
                    "total_lifetime_bytes": self.lifetime,
                    "quota_limit_gb": self.limit_gb,
                    "alert_percent": self.alert_percent,
                    "auto_disconnect_on_limit": self.auto_disconnect,
                    "per_server_bytes": self.per_server,
                },
            )

    def public(self) -> dict[str, Any]:
        with self._lock:
            ranking = sorted(self.per_server.items(), key=lambda item: item[1], reverse=True)
            return {
                "used": self.used,
                "today": self.today,
                "lifetime": self.lifetime,
                "limit_gb": self.limit_gb,
                "alert_percent": self.alert_percent,
                "auto_disconnect": self.auto_disconnect,
                "percent": round(self.percent, 1),
                "servers": [{"name": name, "bytes": amount} for name, amount in ranking],
            }
