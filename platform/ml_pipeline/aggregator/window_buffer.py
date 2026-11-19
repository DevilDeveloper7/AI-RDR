"""
Accumulating per-entity window buffer for the aggregator.

Deliberately NOT `backend.live_ingest.LiveWindowBuffer` with the Redis push
bolted on. That buffer's own "Window lifecycle" rule - once a new event's
timestamp is `window_sec` (30s) or more past the buffer's window_start, the
OLD buffer is simply dropped and a new one starts from that event alone -
is the likely structural cause behind this project's own inconsistent
escalation findings (2026-11-16 detonation testing, see
docs/security/airdr-track-b-sample-testing-2026-11-16.md in
ansible-devops-staff): any sample whose activity spans more than
`window_sec` gets silently chopped into disjoint slices, and only whichever
slice is anomalous *entirely on its own* can ever cross the escalation
threshold - the other slices' last-scored state, right before they got
dropped, is the only trace that span ever leaves.

This buffer instead ACCUMULATES every event for an entity - never drops
anything - until a real closing condition fires, then hands the WHOLE
accumulated list to one scoring job. `ml_scoring.score_events()` (called
inside `process_batch()`, in the worker) already buckets a list it's given
into `WINDOW_SEC`-sized sub-windows internally via `build_feature_windows()`,
and `process_batch()`'s own docstring already confirms a list spanning
fewer than `WINDOW_SEC` scores fine as one partial window - so feeding it
the FULL accumulated session in one call, instead of this buffer pre-
emptively truncating to one slice and discarding everything before it, is
the actual fix. Whether a long session should ARM-trigger on an earlier
sub-window or only once enough of it has accumulated is now
`process_batch()`'s own existing per-sub-window Risk Fusion loop to decide,
not something this buffer should pre-judge by discarding data.

Closing conditions (first to fire wins - an OR, not an AND):
  - idle_seconds since the entity's last event >= idle_close_seconds
    (the entity went quiet - finalize what accumulated so far).
  - event count >= max_events (memory/payload-size ceiling).
  - window age (now - first event's timestamp) >= max_window_seconds
    (safety valve so a never-idle, long-running entity still flushes
    periodically instead of growing forever).

Every ingest() call that doesn't close the window ALSO emits a debounced
"re-score what's accumulated so far" job - same incremental-visibility goal
`LiveWindowBuffer`'s own debounce already served (real-time partial
detection, not "wait for the whole session to end") - just handed to the
scoring-jobs stream instead of calling process_batch() in-process.
"""

from __future__ import annotations

import re
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime
from typing import Callable, Dict, List, Optional, Tuple

from backend.irdp.event_source import RawEvent

DEFAULT_IDLE_CLOSE_SECONDS = 20.0
DEFAULT_MAX_EVENTS = 500
DEFAULT_MAX_WINDOW_SECONDS = 600.0
DEFAULT_DEBOUNCE_SECONDS = 1.0

EntityKey = Tuple[str, Optional[int]]


def _parse_ts(ts: str) -> datetime:
    """Deliberate duplicate of `backend/live_ingest.py`'s own private
    `_parse_ts` (itself a deliberate duplicate of `backend/ml_scoring.py`'s
    - see that module's docstring for why duplicating this 3-line function
    per module is this codebase's established convention over a private
    cross-module import)."""
    ts = ts.replace("Z", "+00:00")
    ts = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", ts)
    return datetime.fromisoformat(ts)


@dataclass
class _EntityAccumulator:
    window_start: datetime
    events: List[RawEvent] = field(default_factory=list)
    last_event_monotonic: float = 0.0
    last_scored_monotonic: Optional[float] = None


class AccumulatingWindowBuffer:
    """Thread-safe, in-memory per-(host_id, process_id) accumulator - see
    module docstring for the closing/debounce rules. One instance lives for
    the lifetime of the aggregator process, same long-lived-per-process
    convention `backend.live_ingest.LiveWindowBuffer` already uses.

    One `threading.Lock` guards the whole `_entities` dict, same
    simplest-correct choice `LiveWindowBuffer` already makes (see its own
    docstring) - held only long enough to mutate the dict and take an
    immutable snapshot, never across a caller's Redis XADD."""

    def __init__(
        self,
        *,
        idle_close_seconds: float = DEFAULT_IDLE_CLOSE_SECONDS,
        max_events: int = DEFAULT_MAX_EVENTS,
        max_window_seconds: float = DEFAULT_MAX_WINDOW_SECONDS,
        debounce_seconds: float = DEFAULT_DEBOUNCE_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.idle_close_seconds = idle_close_seconds
        self.max_events = max_events
        self.max_window_seconds = max_window_seconds
        self.debounce_seconds = debounce_seconds
        # Injectable, defaulting to the real time.monotonic - same
        # real-hang-avoidance reasoning as LiveWindowBuffer's own `_clock`
        # (see its docstring): a test must never monkeypatch the shared
        # stdlib `time` module directly.
        self._clock = clock
        self._entities: Dict[EntityKey, _EntityAccumulator] = {}
        self._lock = threading.Lock()

    def ingest(self, raw: RawEvent) -> Tuple[Optional[List[RawEvent]], str]:
        """Buffers `raw`. Returns `(snapshot, reason)`:
          - `(None, "buffered")` - appended, debounced; no job to emit.
          - `(events, "debounce")` - a debounced re-score job for the
            still-open, still-growing window.
          - `(events, "idle_close" | "max_events_close" | "max_age_close")`
            - a closing job; this entity's accumulator is removed
            immediately after, so the NEXT event for it starts a brand-new
            window, same as a never-seen-before entity."""
        ts = _parse_ts(raw.timestamp)
        key: EntityKey = (raw.host_id, raw.process_id)
        now = self._clock()

        with self._lock:
            acc = self._entities.get(key)
            if acc is None:
                acc = _EntityAccumulator(window_start=ts, last_event_monotonic=now)
                self._entities[key] = acc
                idle_seconds = 0.0
            else:
                idle_seconds = now - acc.last_event_monotonic

            acc.events.append(raw)
            acc.last_event_monotonic = now
            window_age = (ts - acc.window_start).total_seconds()

            reason: Optional[str] = None
            if idle_seconds >= self.idle_close_seconds:
                reason = "idle_close"
            elif len(acc.events) >= self.max_events:
                reason = "max_events_close"
            elif window_age >= self.max_window_seconds:
                reason = "max_age_close"

            if reason is not None:
                snapshot = list(acc.events)
                del self._entities[key]
                return snapshot, reason

            if acc.last_scored_monotonic is not None and (now - acc.last_scored_monotonic) < self.debounce_seconds:
                return None, "buffered"

            acc.last_scored_monotonic = now
            return list(acc.events), "debounce"

    def flush_idle(self) -> List[Tuple[List[RawEvent], str]]:
        """Closes every entity whose idle time already exceeds
        `idle_close_seconds`, even though no NEW event triggered it -
        `ingest()` alone only checks an entity's idle time on that SAME
        entity's own next event, so a session that goes quiet would
        otherwise sit buffered forever. Call this periodically (the
        aggregator's own background sweep, see app.py) so a quiet session
        still gets finalized promptly."""
        now = self._clock()
        closed: List[Tuple[List[RawEvent], str]] = []
        with self._lock:
            stale_keys = [
                key
                for key, acc in self._entities.items()
                if (now - acc.last_event_monotonic) >= self.idle_close_seconds
            ]
            for key in stale_keys:
                acc = self._entities.pop(key)
                closed.append((list(acc.events), "idle_close"))
        return closed
