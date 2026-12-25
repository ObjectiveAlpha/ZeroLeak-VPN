"""Live steps of a test or change, shown in a window while it runs."""

from __future__ import annotations

import threading
import time
from typing import Any

from ..events import EventHub


class Job:
    """Publishes the whole list on every change, so the UI only has to draw it.

    A step is ``pending``, ``active``, ``done``, ``warn``, ``failed`` or ``skipped``.
    """

    def __init__(self, events: EventHub, kind: str, steps: tuple[str, ...]) -> None:
        self._events = events
        self._kind = kind
        self._lock = threading.Lock()
        self._steps = [{"id": step, "status": "pending", "detail": "", "ms": 0} for step in steps]
        self._entered = 0.0
        self._publish()

    def _close(self, status: str, detail: str | None = None) -> None:
        for step in self._steps:
            if step["status"] == "active":
                step["status"] = status
                step["ms"] = int((time.perf_counter() - self._entered) * 1000)
                if detail is not None:
                    step["detail"] = detail

    def enter(self, step_id: str, detail: str = "") -> None:
        """Start a step; the running one is done."""
        with self._lock:
            self._close("done")
            for step in self._steps:
                if step["id"] == step_id:
                    step.update(status="active", detail=detail)
            self._entered = time.perf_counter()
        self._publish()

    def note(self, detail: str) -> None:
        with self._lock:
            for step in self._steps:
                if step["status"] == "active":
                    step["detail"] = detail
        self._publish()

    def result(self, status: str, detail: str) -> None:
        """End the running step with 'done', 'warn' or 'failed'."""
        with self._lock:
            self._close(status, detail)
        self._publish()

    def finish(self) -> None:
        with self._lock:
            self._close("done")
            for step in self._steps:
                if step["status"] == "pending":
                    step["status"] = "skipped"
        self._publish()

    def _publish(self) -> None:
        with self._lock:
            data: dict[str, Any] = {"kind": self._kind, "steps": [dict(step) for step in self._steps]}
        self._events.publish("job", data)
