"""
Aggregator service for the event-driven ML scoring redesign.

Three ingest routes:

- `POST /api/ingest/raw-alert` - the EXACT same wire contract
  `backend/app.py`'s own route already used (one Wazuh active-response
  envelope's `alert` field; same `raw_alert_to_raw_event()` adapter,
  imported rather than reimplemented). Repointed to here from
  ansible-devops-staff's setup_airdr_ml_ingest_active_response.yml
  (Phase 3, done live 2026-11-18 after standalone validation).
- `POST /api/ingest/raw-event` - a RawEvent's own JSON shape directly
  (`dataclasses.asdict()`), one event per call. Kept for any caller that
  only ever has one event in hand at a time; run_irdp.py no longer uses
  this (see raw-events-batch below).
- `POST /api/ingest/raw-events-batch` - run_irdp.py's real poll path
  (Phase 4, 2026-11-18): a live-fire detonation test found IRDP's poll
  loop could not keep its own checkpoint anywhere near real time
  (observed ~20-25 minute sustained lag, never closing) once the broad,
  syscall-class audit watch installed for detonation testing was
  generating sustained ambient noise - root-caused to run_irdp.py's
  OLD per-event forward loop (one blocking `requests.post()` per raw
  event, no session reuse, no batching), which capped its own real
  throughput at roughly the LAN round-trip cost of one HTTP call times
  however many events a single poll returned (confirmed live: ~100-240
  events forwarded per ~5s poll tick, checkpoint advancing by almost
  exactly that same ~5s each time - the forward loop was consuming the
  entire poll interval). This route lets one poll's whole batch go over
  ONE HTTP call; the aggregator then loops server-side (in-process
  Python + Redis calls only, no per-event network round trip) instead.

All three routes feed the SAME `AccumulatingWindowBuffer`/`scoring-jobs`
pipeline - one entity's window can legitimately accumulate events from
both the fast push path and the slower poll path interleaved, exactly
as intended (poll remains the durable reconciliation safety net for
anything the push path missed).

Importing `backend.live_ingest.raw_alert_to_raw_event` here transitively
pulls in the full ML dependency chain anyway (`backend.irdp`'s own
`__init__.py` eagerly imports `.pipeline`, which imports `ml_scoring`/
`risk_fusion` - confirmed by reading it, not assumed) even though this
process never calls `score_events()`/`process_batch()` itself. Duplicating
the adapter here to dodge that import would risk silent drift from the
real one, so this process still gets the heavier Docker image; "the
lightweight half of the split" below is about where the CPU-bound work
RUNS (only ever in worker.py), not about what's importable in this
process.
"""

from __future__ import annotations

import json
import logging
import os
import threading
import time
from dataclasses import asdict, fields as dataclass_fields
from typing import Any, Dict

import redis
from flask import Flask, jsonify, request

from backend.irdp.event_source import RawEvent
from backend.live_ingest import raw_alert_to_raw_event

from .window_buffer import AccumulatingWindowBuffer

_RAW_EVENT_FIELD_NAMES = {f.name for f in dataclass_fields(RawEvent)}

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("ml_pipeline.aggregator")

SCORING_JOBS_STREAM = "scoring-jobs"
IDLE_SWEEP_INTERVAL_SECONDS = 5.0


def _env_float(name: str, default: float) -> float:
    raw = os.environ.get(name)
    return float(raw) if raw else default


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    return int(raw) if raw else default


def create_app(
    redis_client: "redis.Redis" = None,
    buffer: AccumulatingWindowBuffer = None,
    start_sweep_thread: bool = True,
) -> Flask:
    app = Flask(__name__)

    r = redis_client if redis_client is not None else redis.from_url(
        os.environ.get("REDIS_URL", "redis://redis:6379/0")
    )
    buf = buffer or AccumulatingWindowBuffer(
        idle_close_seconds=_env_float("AGG_IDLE_CLOSE_SECONDS", 20.0),
        max_events=_env_int("AGG_MAX_EVENTS", 500),
        max_window_seconds=_env_float("AGG_MAX_WINDOW_SECONDS", 600.0),
        debounce_seconds=_env_float("AGG_DEBOUNCE_SECONDS", 1.0),
    )

    def _emit(events, reason: str) -> None:
        job = {
            "host_id": events[0].host_id,
            "process_id": events[0].process_id,
            "reason": reason,
            "events": [asdict(e) for e in events],
        }
        r.xadd(SCORING_JOBS_STREAM, {"job": json.dumps(job)})

    def _sweep_idle_forever() -> None:
        # Background daemon thread - see AccumulatingWindowBuffer.flush_
        # idle()'s own docstring for why this exists: without it, a
        # session that goes quiet right at idle_close_seconds would sit
        # buffered indefinitely, since ingest() only re-checks idle time
        # on that SAME entity's next event.
        while True:
            time.sleep(IDLE_SWEEP_INTERVAL_SECONDS)
            try:
                for events, reason in buf.flush_idle():
                    _emit(events, reason)
            except Exception:  # noqa: BLE001 - a sweep failure must never kill this thread
                logger.exception("idle sweep failed")

    if start_sweep_thread:
        threading.Thread(target=_sweep_idle_forever, daemon=True).start()

    @app.get("/healthz")
    def healthz() -> Any:
        try:
            r.ping()
        except Exception:
            return jsonify({"status": "degraded", "reason": "redis unreachable"}), 503
        return jsonify({"status": "ok"})

    def _ingest_and_respond(raw) -> Any:
        snapshot, reason = buf.ingest(raw)
        if snapshot is None:
            return jsonify({"status": "buffered", "host_id": raw.host_id, "process_id": raw.process_id})

        _emit(snapshot, reason)
        return jsonify(
            {
                "status": "queued",
                "host_id": raw.host_id,
                "process_id": raw.process_id,
                "window_size": len(snapshot),
                "reason": reason,
            }
        )

    @app.post("/api/ingest/raw-alert")
    def ingest_raw_alert_route() -> Any:
        # Wazuh active-response envelope shape (one Wazuh alert) - see
        # module docstring. The real caller: setup_airdr_ml_ingest_
        # active_response.yml's own script on airdr-siem.
        alert: Dict[str, Any] = request.get_json(force=True, silent=True) or {}
        raw = raw_alert_to_raw_event(alert)
        if raw is None:
            return jsonify({"status": "rejected", "reason": "alert has no usable timestamp"}), 400
        return _ingest_and_respond(raw)

    @app.post("/api/ingest/raw-event")
    def ingest_raw_event_route() -> Any:
        # RawEvent's own JSON shape directly (dataclasses.asdict()), NOT
        # a Wazuh envelope - Phase 3's second repoint target: run_irdp.py
        # already has real RawEvents from its own `source.poll()` (see
        # backend.irdp.event_source.RealWazuhEventSource), so forwarding
        # through raw_alert_to_raw_event()'s Wazuh-envelope adapter would
        # be lossy/wrong - this route skips that adapter entirely and
        # builds the RawEvent straight from the request body, same
        # forward-compatible field-filtering idiom ml_pipeline/worker/
        # worker.py's own _job_to_events() already uses.
        body: Dict[str, Any] = request.get_json(force=True, silent=True) or {}
        if not body.get("timestamp") or not body.get("host_id"):
            return jsonify({"status": "rejected", "reason": "event missing timestamp/host_id"}), 400
        raw = RawEvent(**{k: v for k, v in body.items() if k in _RAW_EVENT_FIELD_NAMES})
        return _ingest_and_respond(raw)

    @app.post("/api/ingest/raw-events-batch")
    def ingest_raw_events_batch_route() -> Any:
        # run_irdp.py's real poll path (see module docstring for why this
        # exists). One HTTP call for the whole batch; everything below is
        # in-process - no per-event network round trip.
        body: Dict[str, Any] = request.get_json(force=True, silent=True) or {}
        events = body.get("events")
        if not isinstance(events, list) or not events:
            return jsonify({"status": "rejected", "reason": "events must be a non-empty list"}), 400

        accepted = 0
        rejected = 0
        queued = 0
        for item in events:
            if not isinstance(item, dict) or not item.get("timestamp") or not item.get("host_id"):
                rejected += 1
                continue
            raw = RawEvent(**{k: v for k, v in item.items() if k in _RAW_EVENT_FIELD_NAMES})
            snapshot, reason = buf.ingest(raw)
            accepted += 1
            if snapshot is not None:
                _emit(snapshot, reason)
                queued += 1

        return jsonify({"status": "ok", "total": len(events), "accepted": accepted, "rejected": rejected, "queued": queued})

    return app


if __name__ == "__main__":
    app = create_app()
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", "8100")))
