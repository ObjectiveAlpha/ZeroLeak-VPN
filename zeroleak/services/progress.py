"""Live list of the steps while connecting and disconnecting."""

from __future__ import annotations

import logging
import threading
import time
from typing import Any

from ..events import EventHub

log = logging.getLogger(__name__)

CONNECT_STEPS = ("backup", "choose", "lookup", "ping", "tune", "lock", "core", "adapter", "dns", "verify", "identity")
DISCONNECT_STEPS = ("stop", "adapter_off", "firewall", "dns_back", "identity_back", "check")


class Progress:
    """Publishes the whole list on every change; the UI only has to draw it."""

    def __init__(self, events: EventHub) -> None:
        self._events = events
        self._lock = threading.Lock()
        self._kind = ""
        self._steps: list[dict[str, Any]] = []
        self._running = False
        self._entered = 0.0

    @property
    def running(self) -> bool:
        return self._running

    def view(self) -> dict[str, Any]:
        with self._lock:
            return {"kind": self._kind, "running": self._running, "steps": [dict(s) for s in self._steps]}

    def begin(self, kind: str, *, skip: set[str] | None = None) -> None:
        ids = CONNECT_STEPS if kind == "connect" else DISCONNECT_STEPS
        with self._lock:
            self._kind, self._running = kind, True
            self._steps = [
                {"id": step_id, "status": "pending", "detail": "", "ms": 0} for step_id in ids if step_id not in (skip or ())
            ]
        self._publish()

    def _find(self, step_id: str) -> dict[str, Any] | None:
        return next((s for s in self._steps if s["id"] == step_id), None)

    def _close_active(self, status: str) -> None:
        for step in self._steps:
            if step["status"] == "active":
                step["status"] = status
                step["ms"] = int((time.perf_counter() - self._entered) * 1000)

    def enter(self, step_id: str, detail: str = "") -> None:
        """Start a step; the one that was running before is done."""
        with self._lock:
            step = self._find(step_id)
            if step is None or not self._running:
                return
            if step["status"] != "active":
                self._close_active("done")
                step["status"] = "active"
                for later in self._steps[self._steps.index(step) + 1 :]:  # e.g. the next server is tried
                    later.update(status="pending", detail="", ms=0)
                self._entered = time.perf_counter()
            step["detail"] = detail
        self._publish()

    def note(self, detail: str) -> None:
        """Extra information about the running step, e.g. the measured ping."""
        with self._lock:
            for step in self._steps:
                if step["status"] == "active":
                    step["detail"] = detail
        self._publish()

    def finish(self) -> None:
        with self._lock:
            if not self._running:
                return
            self._close_active("done")
            for step in self._steps:
                if step["status"] == "pending":
                    step["status"] = "skipped"
            self._running = False
            summary = ", ".join(f"{s['id']} {s['ms'] / 1000:.1f}s" for s in self._steps if s["status"] == "done")
        log.info("Steps of %s: %s", self._kind, summary)
        self._publish()

    def fail(self, detail: str) -> None:
        with self._lock:
            if not self._running:
                return
            for step in self._steps:
                if step["status"] == "active":
                    step["detail"] = detail
            self._close_active("failed")
            self._running = False
        self._publish()

    def _publish(self) -> None:
        self._events.publish("steps", self.view())
