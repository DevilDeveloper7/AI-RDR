"""
EventBus - in-process pub/sub for the dashboard's SSE live feed (task
B0.3; planning/dashboard-implementation-task-breakdown.md's "Realtime
approach" section). `ARM` (backend/arm.py) publishes a tiny
`{"type": "action_created"|"action_updated", "action_id": ...}` event
whenever an action record is created or changes state; `GET
/api/events/stream` (backend/app.py) subscribes and forwards every
published event to its own connected client as an SSE frame. The
payload is deliberately minimal - just enough to invalidate a cache
entry. The dashboard always refetches the real record via
`/api/actions`/`/api/detections`; this bus never carries a full record.

**Real, disclosed scale limit, not an oversight**: this is purely
in-process - not persisted, not shared across multiple worker
processes. Same "don't over-engineer past the real scale" judgment
call this codebase already makes elsewhere (`TokenBucket`'s own
single-process token bucket, `SSHHostController`'s one-connection-per-
host cache) - a real pub/sub broker (Redis, etc.) would be genuine
over-engineering for a project running Flask's own single-process dev
server. Two concrete consequences, accepted deliberately:
  - A client that disconnects and reconnects may miss events published
    during the gap. Acceptable: the dashboard always reconciles via a
    normal REST GET on receiving ANY event (or on first load) - SSE is
    only ever a "something changed, go refetch" nudge, never the
    source of truth itself.
  - If this process is ever run with more than one worker (gunicorn
    -w N, etc.), each worker has its own, independent `EventBus` - a
    client connected to worker A never sees an action created by a
    request that happened to land on worker B. Not a concern today -
    backend/app.py's own module docstring already confirms this
    project runs Flask's single-process dev server, not gunicorn (the
    backend-wide latency audit explicitly benchmarked and decided
    AGAINST adopting gunicorn at this project's real traffic level).
"""

from __future__ import annotations

import queue
import threading
from typing import Any, Dict, List


class EventBus:
    """Thread-safe in-process pub/sub. `subscribe()` registers a new
    `queue.Queue` that receives every subsequently published event;
    `unsubscribe()` removes it - callers MUST call this when a client
    disconnects (e.g. in a `finally`), or this bus leaks one queue per
    connection forever. `publish()` broadcasts to every currently-
    subscribed queue - a queue registered after `publish()` returns
    never sees that event (no replay/backlog, see module docstring)."""

    def __init__(self) -> None:
        self._subscribers: List["queue.Queue[Dict[str, Any]]"] = []
        self._lock = threading.Lock()

    def subscribe(self) -> "queue.Queue[Dict[str, Any]]":
        q: "queue.Queue[Dict[str, Any]]" = queue.Queue()
        with self._lock:
            self._subscribers.append(q)
        return q

    def unsubscribe(self, q: "queue.Queue[Dict[str, Any]]") -> None:
        with self._lock:
            if q in self._subscribers:
                self._subscribers.remove(q)

    def publish(self, event: Dict[str, Any]) -> None:
        # Snapshot the subscriber list under the lock, then push to each
        # queue OUTSIDE the lock - queue.Queue.put() is itself already
        # thread-safe, and holding this bus's own lock across N separate
        # queue pushes would serialize every publisher behind the
        # slowest/most-backed-up subscriber for no real benefit.
        with self._lock:
            subscribers = list(self._subscribers)
        for q in subscribers:
            q.put(event)
