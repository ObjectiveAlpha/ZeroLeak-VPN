"""The queue between the app and the page."""

from __future__ import annotations

import threading
import time
import unittest

from zeroleak.events import EventHub


def topics(answer: dict) -> list[tuple]:
    return [(event["topic"], event["data"]) for event in answer["events"]]


class EventHubTest(unittest.TestCase):
    def test_events_arrive_once_and_in_order(self) -> None:
        hub = EventHub()
        hub.publish("log", 1)
        hub.publish("job", 2)
        first = hub.poll(0, 0)
        self.assertEqual(topics(first), [("log", 1), ("job", 2)])
        hub.publish("log", 3)
        self.assertEqual(topics(hub.poll(first["cursor"], 0)), [("log", 3)])
        self.assertEqual(topics(hub.poll(first["cursor"] + 1, 0)), [])

    def test_only_the_newest_state_waits(self) -> None:
        """A page that sleeps for an hour must not cost the memory of 3600 lists of connections."""
        hub = EventHub()
        for number in range(3600):
            hub.publish("telemetry", number)
        hub.publish("log", "x")
        hub.publish("telemetry", "last")
        answer = hub.poll(0, 0)
        self.assertEqual(topics(answer), [("log", "x"), ("telemetry", "last")])
        self.assertFalse(hub.poll(1, 0)["lost"], "replaced events are not missing")

    def test_steps_of_different_jobs_are_all_kept(self) -> None:
        hub = EventHub()
        hub.publish("job", {"kind": "ping"})
        hub.publish("job", {"kind": "speed"})
        self.assertEqual(len(hub.poll(0, 0)["events"]), 2)

    def test_a_full_queue_is_reported(self) -> None:
        hub = EventHub(capacity=10)
        for number in range(25):
            hub.publish("log", number)
        answer = hub.poll(5, 0)
        self.assertTrue(answer["lost"])
        self.assertEqual(len(answer["events"]), 10)
        self.assertFalse(hub.poll(15, 0)["lost"], "event 16 is the oldest that is still there")
        self.assertTrue(hub.poll(14, 0)["lost"])
        self.assertFalse(hub.poll(0, 0)["lost"], "a page that has just started has missed nothing")

    def test_messages_from_before_the_page_was_there(self) -> None:
        hub = EventHub()
        hub.toast("early", "error")
        cursor, toasts = hub.attach()
        self.assertEqual(toasts, [{"text": "early", "kind": "error"}])
        hub.toast("later")
        self.assertEqual(topics(hub.poll(cursor, 0)), [("toast", {"text": "later", "kind": "info"})])
        self.assertEqual(hub.attach()[1], [], "a page that loads again does not show them twice")

    def test_waiting_ends_with_the_first_event(self) -> None:
        hub = EventHub()
        threading.Timer(0.05, hub.publish, ("status", "now")).start()
        started = time.monotonic()
        self.assertEqual(topics(hub.poll(0, 5)), [("status", "now")])
        self.assertLess(time.monotonic() - started, 2)


if __name__ == "__main__":
    unittest.main()
