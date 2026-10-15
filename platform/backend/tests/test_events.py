"""
EventBus tests (backend/events.py) - task B0.3 (SSE event stream;
planning/dashboard-implementation-task-breakdown.md). Pure in-process
pub/sub, no Flask/HTTP here - that's test_app.py's job (the real
GET /api/events/stream round trip); this file covers the bus's own
publish/subscribe/unsubscribe contract in isolation, including a real
concurrency smoke test (matching OpenSearchActionStore's own connection-
reuse tests' rigor for anything with a lock).
"""

import queue
import threading

from backend.events import EventBus


def test_subscribe_returns_a_queue_that_receives_published_events():
    bus = EventBus()
    q = bus.subscribe()

    bus.publish({"type": "action_created", "action_id": "a1"})

    assert q.get(timeout=1) == {"type": "action_created", "action_id": "a1"}


def test_publish_with_no_subscribers_does_not_raise():
    bus = EventBus()
    bus.publish({"type": "action_created", "action_id": "a1"})  # must not raise


def test_multiple_subscribers_each_get_their_own_copy_of_every_event():
    bus = EventBus()
    q1 = bus.subscribe()
    q2 = bus.subscribe()

    bus.publish({"type": "action_created", "action_id": "a1"})

    assert q1.get(timeout=1) == {"type": "action_created", "action_id": "a1"}
    assert q2.get(timeout=1) == {"type": "action_created", "action_id": "a1"}


def test_unsubscribe_stops_further_events_reaching_that_queue():
    bus = EventBus()
    q = bus.subscribe()
    bus.unsubscribe(q)

    bus.publish({"type": "action_created", "action_id": "a1"})

    assert q.empty()


def test_unsubscribe_an_unknown_queue_does_not_raise():
    bus = EventBus()
    bus.unsubscribe(queue.Queue())  # never subscribed - must not raise


def test_events_arrive_in_publish_order_for_one_subscriber():
    bus = EventBus()
    q = bus.subscribe()

    bus.publish({"type": "action_created", "action_id": "a1"})
    bus.publish({"type": "action_updated", "action_id": "a1"})
    bus.publish({"type": "action_updated", "action_id": "a2"})

    assert [q.get(timeout=1) for _ in range(3)] == [
        {"type": "action_created", "action_id": "a1"},
        {"type": "action_updated", "action_id": "a1"},
        {"type": "action_updated", "action_id": "a2"},
    ]


def test_concurrent_publishes_from_multiple_threads_lose_nothing():
    """Threading smoke test - matches OpenSearchActionStore's own
    connection-reuse tests' rigor for anything guarded by a lock: proves
    the lock actually does its job under real concurrent access, not
    just "doesn't crash" when called from a single thread."""
    bus = EventBus()
    q = bus.subscribe()

    n_threads = 10
    events_per_thread = 20

    def publish_many(thread_id: int) -> None:
        for i in range(events_per_thread):
            bus.publish({"type": "action_updated", "action_id": f"t{thread_id}-{i}"})

    threads = [threading.Thread(target=publish_many, args=(i,)) for i in range(n_threads)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    received = []
    while True:
        try:
            received.append(q.get(timeout=0.2))
        except queue.Empty:
            break

    assert len(received) == n_threads * events_per_thread
    # Every expected action_id shows up exactly once - no event lost or
    # duplicated across the concurrent publishers.
    expected_ids = {f"t{i}-{j}" for i in range(n_threads) for j in range(events_per_thread)}
    received_ids = {e["action_id"] for e in received}
    assert received_ids == expected_ids
    assert len(received) == len(received_ids)
