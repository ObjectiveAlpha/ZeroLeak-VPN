"""In-process event hub that the UI reads through long polling."""

from __future__ import annotations

import threading
from collections import OrderedDict
from typing import Any

# These events carry the whole present state, so a newer one makes the older one useless. With only
# the newest in the queue, a page that stops reading cannot fill the memory with lists of connections.
_SNAPSHOTS = {
    "status", "steps", "telemetry", "servers", "settings", "modes", "guardian", "matrix", "blocked", "sites",
    "route_counts", "backups", "privacy", "update",
}  # fmt: skip


class EventHub:
    def __init__(self, capacity: int = 3000) -> None:
        self._capacity = capacity
        self._events: OrderedDict[int, tuple[str, Any]] = OrderedDict()
        self._newest: dict[str, int] = {}  # number of the last event of each snapshot topic
        self._given_up = 0  # number of the last event that was dropped because the queue was full
        self._next_id = 1
        self._changed = threading.Condition()
        self._early_toasts: list[dict[str, str]] | None = []  # None as soon as a page is listening

    def publish(self, topic: str, data: Any = None) -> None:
        with self._changed:
            if topic in _SNAPSHOTS:
                self._events.pop(self._newest.get(topic, 0), None)
                self._newest[topic] = self._next_id
            self._events[self._next_id] = topic, data
            self._next_id += 1
            if len(self._events) > self._capacity:
                self._given_up, _ = self._events.popitem(last=False)
            self._changed.notify_all()

    def toast(self, text: str, kind: str = "info") -> None:
        with self._changed:
            if self._early_toasts is not None:
                self._early_toasts.append({"text": text, "kind": kind})
            else:
                self.publish("toast", {"text": text, "kind": kind})

    def attach(self) -> tuple[int, list[dict[str, str]]]:
        """A page starts to listen: where it has to begin, and the messages from before it was there."""
        with self._changed:
            toasts, self._early_toasts = self._early_toasts or [], None
            return self._next_id - 1, toasts

    def poll(self, cursor: int, timeout: float) -> dict[str, Any]:
        """Return events newer than ``cursor``, waiting up to ``timeout`` for the first one.

        ``lost`` tells the UI that events were dropped and it has to reload everything.
        """
        with self._changed:
            if self._next_id - 1 <= cursor:
                self._changed.wait(timeout)
            fresh = []
            for number in reversed(self._events):
                if number <= cursor:
                    break
                topic, data = self._events[number]
                fresh.append({"topic": topic, "data": data})
            return {"cursor": self._next_id - 1, "lost": 0 < cursor < self._given_up, "events": fresh[::-1]}
