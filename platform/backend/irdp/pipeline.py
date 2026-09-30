"""
run_once() - the single-pass orchestration: poll the event source since the
last checkpoint, normalize, write via the EventWriter, advance the
checkpoint. This is what a real deployment would call on a timer/loop -
building that timer/loop is explicitly out of this phase's scope
(irdp-pipeline-spec.md: "a simple polling consumer... latency isn't
critical here since the honey-file path already bypasses this pipeline for
the time-sensitive case").
"""

from __future__ import annotations

from collections import defaultdict
from typing import Any, Dict, List

from .checkpoint import CheckpointStore
from .event_source import RawEvent, WazuhEventSource
from .normalize import (
    compute_ml_event_mask,
    correlation_id_for,
    is_fs_relevant,
    to_fs_event_doc,
    to_normalized_event_doc,
    to_raw_wazuh_log_doc,
)
from .writer import EventWriter

DEFAULT_CHECKPOINT_KEY = "irdp"


def run_once(
    source: WazuhEventSource,
    checkpoint_store: CheckpointStore,
    writer: EventWriter,
    *,
    checkpoint_key: str = DEFAULT_CHECKPOINT_KEY,
) -> Dict[str, Any]:
    """One poll-normalize-write-advance pass.

    Steps, matching irdp-pipeline-spec.md's "Implementation" list:
      1. poll() new RawEvents since the stored checkpoint.
      2. For each: write its own raw shape -
         ai-rdr-raw-wazuh-logs-* for kind="wazuh_alert", and
         ai-rdr-fs-events-* for kind="fs_event" OR any wazuh_alert that is
         fs-relevant (honey-file rule match) - see normalize.is_fs_relevant.
      3. Group events into correlation_id buckets (host_id + time window)
         and compute one ML-facing bitmask per bucket (Correction 2), then
         write one ai-rdr-normalized-events-* document per RawEvent, all
         documents in the same bucket sharing both correlation_id and the
         bucket's aggregate event_mask.
      4. Score this batch's RawEvents against the real v3 model
         (backend/ml_scoring.py, task 4.2) and write one
         ai-rdr-ml-detections-* document per (host, process, window) -
         `score_events()` does its own (sample_id, process_id, window_index)
         grouping internally (via the real `build_feature_windows()`), so
         this step is a single call over the whole batch, not something
         this function groups itself. A batch spanning fewer than
         `ml_scoring.WINDOW_SEC` (30s) of real activity for a given entity
         still gets scored - `build_feature_windows` forms one window from
         however many events actually landed in it, same as any offline
         source's last, possibly-partial window.
      5. Advance the checkpoint to the max timestamp seen in this batch -
         see checkpoint.py's docstring for the same-timestamp tiebreak
         limitation this simple watermark accepts.

    Returns a small summary dict, useful for tests and for whatever caller
    eventually wraps this in a timer/loop.
    """
    # Lazy import - breaks a real circular import (backend.ml_scoring
    # imports RawEvent from backend.irdp.event_source; backend/irdp/
    # __init__.py eagerly imports this module; a module-level import here
    # would make any import of backend.irdp fail with "partially
    # initialized module" whenever backend.ml_scoring hasn't finished
    # loading yet - hit and fixed live during Phase B packaging, 2026-09-30,
    # not caught by the test suite because pytest's own collection order
    # happened to dodge it).
    from ..ml_scoring import score_events

    since = checkpoint_store.get(checkpoint_key)
    raw_events: List[RawEvent] = source.poll(since)

    if not raw_events:
        return {
            "raw_events_processed": 0,
            "raw_wazuh_logs_written": 0,
            "fs_events_written": 0,
            "normalized_events_written": 0,
            "ml_detections_written": 0,
            "checkpoint": since,
        }

    groups: Dict[str, List[RawEvent]] = defaultdict(list)
    for raw in raw_events:
        groups[correlation_id_for(raw)].append(raw)
    masks = {cid: compute_ml_event_mask(events) for cid, events in groups.items()}

    raw_wazuh_logs_written = 0
    fs_events_written = 0
    normalized_events_written = 0

    for raw in raw_events:
        if raw.kind == "wazuh_alert":
            writer.write_raw_wazuh_log(to_raw_wazuh_log_doc(raw))
            raw_wazuh_logs_written += 1
        elif raw.kind != "fs_event":
            raise ValueError(f"unknown RawEvent.kind {raw.kind!r} (expected 'wazuh_alert' or 'fs_event')")

        if is_fs_relevant(raw):
            writer.write_fs_event(to_fs_event_doc(raw))
            fs_events_written += 1

        cid = correlation_id_for(raw)
        writer.write_normalized_event(
            to_normalized_event_doc(raw, correlation_id=cid, ml_event_mask=masks[cid])
        )
        normalized_events_written += 1

    ml_detections_written = 0
    for detection in score_events(raw_events):
        writer.write_ml_detection(detection)
        ml_detections_written += 1

    new_checkpoint = max(raw.timestamp for raw in raw_events)
    if since is not None:
        new_checkpoint = max(new_checkpoint, since)
    checkpoint_store.set(checkpoint_key, new_checkpoint)

    return {
        "raw_events_processed": len(raw_events),
        "raw_wazuh_logs_written": raw_wazuh_logs_written,
        "fs_events_written": fs_events_written,
        "normalized_events_written": normalized_events_written,
        "ml_detections_written": ml_detections_written,
        "checkpoint": new_checkpoint,
    }
