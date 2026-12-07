"""
Event-driven ML ingest (task ml-event-driven-ingest; planning/
ml-event-driven-architecture-spec.md, "Option A" - decided 2026-10-15).

Closes the latency gap between the two detection paths: honey-file access
has a real Wazuh active-response hook pushing straight to ARM (~1s,
`arm-trigger.py`), while the ML-detection path has always been bound to
IRDP's poll interval (`irdp-poll.timer`). This module is the receiving end
of a NEW, sibling active-response push for the exact same rule IDs
(100100/100103 - confirmed the only two rules carrying the auditd data the
ML path's windowing needs, see the spec's "surprising finding"): it turns
one posted Wazuh alert into a `RawEvent` and incrementally re-scores that
entity's current time window as events arrive, instead of waiting for the
next poll tick to discover them.

**Deliberately thin** - every real step (normalize, write archival docs,
score against the real v4 model, Risk Fusion, ARM trigger) is
`backend/irdp/pipeline.py`'s own `process_batch()`, called unmodified on
whatever this module's buffer currently holds. This module owns exactly two
things `process_batch()` doesn't: turning a Wazuh active-response envelope
into a `RawEvent` (reusing `RealWazuhEventSource._hit_to_raw_event()`
directly - zero new alert-parsing code, see the spec), and deciding WHEN to
call `process_batch()` on a growing, per-entity buffer (window lifecycle +
debounce, below).

IRDP's poll keeps running unchanged alongside this - this is a best-effort,
no-retry push path (an alert posted while this process is down is simply
lost), the poll remains the durable reconciliation safety net (spec point
3). This module never touches `CheckpointStore` at all for that reason -
there is no watermark to advance on a push.

Window lifecycle (why a buffer can't just grow forever)
---------------------------------------------------------------------------
`ml_scoring.build_windowing_frame()` computes each event's `t_seconds`
relative to its OWN (host_id, process_id) group's EARLIEST timestamp in
whatever list is passed to it - it does not know or care whether that list
came from one poll batch or an ever-growing live buffer. If this module
simply appended every new event to one buffer per entity forever, each
debounce tick's `process_batch()` call would re-score every window that
already closed (not just the current, still-open one) over and over,
re-writing duplicate `ai-rdr-ml-detections-*` documents and risking a
repeat ARM trigger for an incident already actioned minutes ago.

So each entity's buffer represents AT MOST one window's worth of real time
(`ml_scoring.WINDOW_SEC`, 30s by default - matching every offline loader's
default and IRDP's own `CORRELATION_WINDOW_SECONDS`): once a new event's
timestamp is `WINDOW_SEC` or more past the buffer's current window start,
the old buffer is dropped (its last debounce-tick score already covered it
- a push-based, best-effort path accepts that final sub-second staleness,
see the spec's "best-effort" framing) and a fresh window starts from that
new event alone. Re-scoring the SAME still-open window repeatedly as it
fills is the whole point of this module (true incremental scoring, not
"poll sooner") - it is the closed-window case this guards against.

Debounce
---------------------------------------------------------------------------
A fast burst (confirmed real: 180 events in ~12s during the 2026-10-15
mass-encryption rehearsal) must not call `process_batch()` once per event -
that would flood OpenSearch with near-duplicate detections and hammer the
v4 model. `DEBOUNCE_SECONDS` caps real scoring to once per entity per that
interval; every event in between still gets buffered (so the NEXT scoring
call sees it), just doesn't trigger one on its own. A brand-new window
(first event after creation OR after a rollover) always scores immediately
- debounce only throttles repeat scoring of an already-open window.
"""

from __future__ import annotations

import re
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

from .host_controller import HostController
from .irdp.event_source import RawEvent, RealWazuhEventSource
from .irdp.pipeline import process_batch
from .irdp.writer import EventWriter
from .m2_client import M2Client
from .ml_scoring import WINDOW_SEC
from .pathpredict import IncidentTrackerStore, PathPredictWriter
from .risk_fusion import ThreatIntelClient, TriggerSender

DEBOUNCE_SECONDS = 1.0
"""Disclosed judgment call (see module docstring, and the spec's own "no
real precedent to follow" note) - not tuned against real traffic beyond the
2026-10-15 rehearsal's own 180-events/~12s burst, which this comfortably
absorbs without flooding OpenSearch."""


def _parse_ts(ts: str) -> datetime:
    """Mirrors `backend/ml_scoring.py`'s own private `_parse_ts` (itself a
    deliberate duplicate of `backend/irdp/normalize.py`'s - see that
    module's docstring for why duplicating this 3-line function is cheaper
    and less coupling-prone than a third private cross-module import)."""
    ts = ts.replace("Z", "+00:00")
    ts = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", ts)
    return datetime.fromisoformat(ts)


def raw_alert_to_raw_event(alert: Dict[str, Any]) -> Optional[RawEvent]:
    """Adapts one Wazuh active-response envelope's `parameters.alert` field
    into a `RawEvent`, by reusing `RealWazuhEventSource._hit_to_raw_event()`
    exactly as IRDP's own poll path already does - confirmed against the
    real `arm-trigger.py` script (ansible-devops-staff's
    setup_airdr_arm_active_response.yml): the active-response envelope's
    `alert` carries `agent`/`rule`/`data.audit`/`timestamp`/`id` fields at
    the TOP level, not wrapped in OpenSearch's own `_source`/`_id` hit
    envelope the way a `_search` response is - so this function's only job
    is that one-line adapter wrap, not any new field-parsing logic.

    Returns `None` (never raises) for an alert missing a usable timestamp -
    `_hit_to_raw_event()` always supplies a non-None `host_id` (falls back
    to the literal `"unknown-host"`), but `timestamp` can come back `None`
    for a genuinely malformed alert, and every downstream step here
    (window-bucketing, `ml_scoring._parse_ts`) requires a real one. Matches
    this codebase's "never raise past its own try/except" convention for
    anything parsing untrusted external input (see `arm-trigger.py`'s own
    stdin-parsing guard) - the caller (the Flask route) turns a `None`
    here into a 400, not a 500.
    """
    hit = {"_source": alert, "_id": alert.get("id")}
    raw = RealWazuhEventSource._hit_to_raw_event(hit)
    if not raw.timestamp:
        return None
    return raw


@dataclass
class _EntityWindow:
    window_start: datetime
    events: List[RawEvent] = field(default_factory=list)
    last_scored_monotonic: Optional[float] = None


class LiveWindowBuffer:
    """Thread-safe, in-memory per-(host_id, process_id) window buffer - see
    module docstring for the window-lifecycle/debounce rules this
    implements. One instance lives for the lifetime of the Flask process
    (constructed once in `backend/app.py`, matching the long-lived
    `OpenSearchEventWriter`/`ARM` instances already wired there), never
    persisted - a process restart losing in-flight (not yet re-polled)
    windows is an accepted best-effort-path tradeoff (module docstring,
    point 3 of the spec).

    A single `threading.Lock` guards the whole `_windows` dict rather than
    one lock per entity - simplest-correct choice (module docstring's own
    "judgment call" discipline): the real concurrency this guards against
    (confirmed real: 180 events/~12s during the mass-encryption rehearsal,
    almost entirely the SAME entity) doesn't need fine-grained per-entity
    locking to perform acceptably, and a single lock can never deadlock or
    leak a stale per-entity lock. The lock is held only long enough to
    mutate the dict/buffer and take an immutable snapshot (a shallow list
    copy) to return - never across the caller's actual `process_batch()`
    call, which can be slow (model inference, an OpenSearch bulk write, an
    ARM trigger) and must not serialize unrelated entities' ingestion behind
    it.
    """

    def __init__(
        self,
        *,
        window_sec: int = WINDOW_SEC,
        debounce_seconds: float = DEBOUNCE_SECONDS,
        clock: Any = time.monotonic,
    ) -> None:
        self.window_sec = window_sec
        self.debounce_seconds = debounce_seconds
        # Injectable, defaulting to the real `time.monotonic` - deliberately
        # NOT something a test should ever reach by monkeypatching the
        # shared stdlib `time` module instead (real bug hit writing this
        # module's own tests, 2026-10-15: globally patching `time.monotonic`
        # process-wide also silently defeats joblib's internal worker-pool
        # timeout/health-check logic, which the real RF/XGBoost ensemble's
        # `predict_proba` call relies on - a hung worker pool then blocks
        # forever instead of timing out, since every elapsed-time check
        # against the frozen monkeypatched clock reads as zero). Passing a
        # fake clock callable here instead keeps the real stdlib clock
        # untouched for every other piece of code in the same process.
        self._clock = clock
        self._windows: Dict[Tuple[str, Optional[int]], _EntityWindow] = {}
        self._lock = threading.Lock()

    def ingest(self, raw: RawEvent) -> Optional[List[RawEvent]]:
        """Buffers `raw` and returns an immutable snapshot of its entity's
        current window to score now, or `None` if this event was only
        buffered (debounced - a scoring call for this entity already ran
        within the last `debounce_seconds`)."""
        ts = _parse_ts(raw.timestamp)
        key = (raw.host_id, raw.process_id)

        with self._lock:
            window = self._windows.get(key)
            if window is None or (ts - window.window_start).total_seconds() >= self.window_sec:
                # Brand-new entity, or this window has closed (module
                # docstring's "Window lifecycle" section) - start fresh
                # rather than appending to a stale buffer that would make
                # process_batch() re-score already-closed, already-actioned
                # windows forever.
                window = _EntityWindow(window_start=ts, events=[raw])
                self._windows[key] = window
            else:
                window.events.append(raw)

            now = self._clock()
            if window.last_scored_monotonic is not None and (now - window.last_scored_monotonic) < self.debounce_seconds:
                return None

            window.last_scored_monotonic = now
            return list(window.events)


def ingest_raw_alert(
    alert: Dict[str, Any],
    buffer: LiveWindowBuffer,
    writer: EventWriter,
    *,
    trigger_sender: Optional[TriggerSender] = None,
    threat_intel_client: Optional[ThreatIntelClient] = None,
    pathpredict_writer: Optional[PathPredictWriter] = None,
    incident_tracker_store: Optional[IncidentTrackerStore] = None,
    host_controller: Optional[HostController] = None,
    m2_client: Optional[M2Client] = None,
) -> Dict[str, Any]:
    """The full receive-one-alert path the new Flask endpoint calls:
    adapt -> buffer -> (if not debounced) `process_batch()` on the current
    window snapshot. Returns a small status dict, mirroring
    `process_batch()`'s own summary-dict convention:

      {"status": "rejected", "reason": ...}  - malformed alert, no usable
                                                 timestamp (see
                                                 `raw_alert_to_raw_event`).
      {"status": "buffered", "host_id": ..., "process_id": ...,
       "window_size": N}                      - appended, debounced; no
                                                 scoring ran this call.
      {"status": "scored", "host_id": ..., "process_id": ...,
       "window_size": N, **process_batch()'s own summary fields}
                                                - a scoring pass ran.

    `threat_intel_client` is passed straight through to `process_batch()`,
    which already defaults it to `NullThreatIntelClient` whenever
    `trigger_sender` is provided but no client is - same convention
    `run_once()` already uses; nothing extra to do here.

    `pathpredict_writer`/`incident_tracker_store`/`host_controller`/
    `m2_client` (task "PathPredict/M2 on the fast path", 2026-10-15) are
    ALSO passed straight through to `process_batch()` unchanged - this
    closes a real, disclosed asymmetry: until this task, the event-driven
    push path only ever ran ML scoring + Risk Fusion + the ARM trigger,
    while PathPredict's "Encryption Frontier" forecast and M2's secondary
    opinion only ran via IRDP's own (now safety-net) poll, up to ~10s
    behind. Complete no-op when omitted, same all-or-nothing convention
    `process_batch()`'s own docstring already establishes for the
    PathPredict trio (m2_client is independent of all three)."""
    raw = raw_alert_to_raw_event(alert)
    if raw is None:
        return {"status": "rejected", "reason": "alert has no usable timestamp"}

    snapshot = buffer.ingest(raw)
    if snapshot is None:
        return {
            "status": "buffered",
            "host_id": raw.host_id,
            "process_id": raw.process_id,
        }

    result = process_batch(
        snapshot,
        writer,
        trigger_sender=trigger_sender,
        threat_intel_client=threat_intel_client,
        pathpredict_writer=pathpredict_writer,
        incident_tracker_store=incident_tracker_store,
        host_controller=host_controller,
        m2_client=m2_client,
    )
    result["status"] = "scored"
    result["host_id"] = raw.host_id
    result["process_id"] = raw.process_id
    result["window_size"] = len(snapshot)
    return result
