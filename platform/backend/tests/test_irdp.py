"""
IRDP unit tests (task 4.1, Phase A - planning/irdp-pipeline-spec.md). Uses
FakeEventSource + FakeEventWriter exclusively - no live Wazuh/OpenSearch
credentials or network access.

Covers:
  - a honey-file-triggered event produces a critical-severity normalized doc
    with honey_file_triggered: true
  - an ordinary event produces low severity
  - the raw-wazuh-log and fs-event records from the same incident share a
    correlation_id
  - the ML-facing event_mask on the normalized doc is computed via
    pipeline/features/event_categories.py's real bitmask (Correction 2),
    verified against calling that module directly for the same input
  - the checkpoint prevents reprocessing on a second run_once() with no new
    events
  - feeding a batch of new events since the checkpoint processes only those
"""

from __future__ import annotations

import polars as pl
import pytest

from backend.irdp.checkpoint import InMemoryCheckpointStore
from backend.irdp.event_source import RawEvent
from backend.irdp.pipeline import run_once
from backend.tests.fakes import FakeEventSource, FakeEventWriter
from pipeline.features.event_categories import canonical_bit_expr

# A honey-file rule-100100-shaped alert, matching task-breakdown.md S2.2's
# real, deployed detection path (audit key airdr_honeyfile_access, a read of
# a decoy file under /srv/finance).
HONEY_EVENT = RawEvent(
    kind="wazuh_alert",
    timestamp="2026-09-29T00:00:00Z",
    host_id="airdr-target",
    honey_file_triggered=True,
    agent_id="001",
    host_name="airdr-target",
    rule_id="100100",
    mitre_technique="T1486",
    process_name="python3",
    src_ip=None,
    dest_ip=None,
    raw_message="File /srv/finance/Q4_Budget.xlsx read by python3 (audit key airdr_honeyfile_access)",
    event_id=None,
    file_path="/srv/finance/Q4_Budget.xlsx",
    process_id=4321,
    user_id="1000",
    auditd_syscall="read",
)

# An ordinary, non-honey-file Wazuh alert (a plain SSH auth failure) on the
# same host, close in time to HONEY_EVENT - should stay low severity and
# still land in the same correlation bucket.
ORDINARY_EVENT = RawEvent(
    kind="wazuh_alert",
    timestamp="2026-09-29T00:00:05Z",
    host_id="airdr-target",
    honey_file_triggered=False,
    agent_id="001",
    host_name="airdr-target",
    rule_id="5710",
    mitre_technique=None,
    process_name="sshd",
    src_ip="10.0.0.5",
    dest_ip=None,
    raw_message="sshd: authentication failed for invalid user",
)

# A raw auditd/fs event (not itself a Wazuh rule match) - the write half of
# the same real file touch HONEY_EVENT's read came from, one second later,
# same host - should share HONEY_EVENT's correlation_id.
FS_EVENT = RawEvent(
    kind="fs_event",
    timestamp="2026-09-29T00:00:01Z",
    host_id="airdr-target",
    honey_file_triggered=False,
    event_id="audit-9981",
    file_path="/srv/finance/Q4_Budget.xlsx",
    process_id=4321,
    user_id="1000",
    auditd_syscall="write",
)


@pytest.fixture
def writer() -> FakeEventWriter:
    return FakeEventWriter()


@pytest.fixture
def checkpoint_store() -> InMemoryCheckpointStore:
    return InMemoryCheckpointStore()


def test_honey_file_event_is_critical_with_flag_set(writer, checkpoint_store):
    source = FakeEventSource([HONEY_EVENT])
    run_once(source, checkpoint_store, writer)

    norm = [d for d in writer.normalized_events if d["event_type"] == "file_access"]
    assert len(norm) == 1
    assert norm[0]["severity"] == "critical"
    assert norm[0]["host_id"] == "airdr-target"
    assert norm[0]["honey_file_triggered"] is True

    # honey_file_triggered is also the SDD-defined field on the fs-events
    # doc itself - check it landed there too, flagged true.
    fs_docs = [d for d in writer.fs_events if d["file_path"] == "/srv/finance/Q4_Budget.xlsx"]
    assert any(d["honey_file_triggered"] is True for d in fs_docs)


def test_ordinary_event_is_low_severity(writer, checkpoint_store):
    source = FakeEventSource([ORDINARY_EVENT])
    run_once(source, checkpoint_store, writer)

    assert len(writer.normalized_events) == 1
    doc = writer.normalized_events[0]
    assert doc["severity"] == "low"
    assert doc["honey_file_triggered"] is False
    assert doc["event_type"] != "file_access"
    # An ordinary alert must never produce an fs-events record.
    assert writer.fs_events == []


def test_raw_wazuh_log_and_fs_event_share_correlation_id(writer, checkpoint_store):
    source = FakeEventSource([HONEY_EVENT, FS_EVENT])
    run_once(source, checkpoint_store, writer)

    assert len(writer.raw_wazuh_logs) == 1  # only HONEY_EVENT is kind="wazuh_alert"
    assert len(writer.fs_events) == 2  # HONEY_EVENT (fs-relevant) + FS_EVENT

    norm_by_event_id = {d["event_id"]: d for d in writer.normalized_events}
    correlation_ids = {d["correlation_id"] for d in norm_by_event_id.values()}
    assert len(correlation_ids) == 1, "same host, within the 30s window -> one correlation_id"


def test_ml_event_mask_matches_event_categories_directly(writer, checkpoint_store):
    """The core Correction-2 check: the normalized doc's event_mask must be
    the real bitmask from pipeline/features/event_categories.py, not a raw
    per-event label, and must equal what calling that module directly on
    the same underlying event_type set produces."""
    source = FakeEventSource([HONEY_EVENT, FS_EVENT])
    run_once(source, checkpoint_store, writer)

    masks = {d["event_mask"] for d in writer.normalized_events}
    assert len(masks) == 1  # both events are in the same correlation bucket
    actual_mask = masks.pop()

    # Independently compute the expected mask the same way
    # normalize.compute_ml_event_mask does, but using event_categories.py's
    # function directly, with no import of backend.irdp.normalize's helpers.
    df = pl.DataFrame({"event_type": ["file_access", "file_modify"]})  # read + write
    df = df.with_columns(canonical_bit_expr("event_type").alias("_bit"))
    expected_mask = 0
    for bit in df["_bit"].unique().to_list():
        expected_mask |= int(bit)

    assert actual_mask == expected_mask
    assert actual_mask != 0
    # event_mask must be an int (a bitmask), never the fs-events string
    # label - the exact conflation Correction 2 warns against.
    assert isinstance(actual_mask, int)
    fs_event_masks = {d["event_mask"] for d in writer.fs_events}
    assert fs_event_masks == {"IN_ACCESS", "IN_MODIFY"}  # the per-event STRING labels, unchanged


def test_second_run_once_with_no_new_events_reprocesses_nothing(writer, checkpoint_store):
    source = FakeEventSource([HONEY_EVENT, ORDINARY_EVENT, FS_EVENT])

    first = run_once(source, checkpoint_store, writer)
    assert first["raw_events_processed"] == 3
    written_after_first = len(writer.normalized_events)

    second = run_once(source, checkpoint_store, writer)
    assert second["raw_events_processed"] == 0
    assert len(writer.normalized_events) == written_after_first  # nothing new written


def test_only_new_events_since_checkpoint_are_processed(writer, checkpoint_store):
    source = FakeEventSource([HONEY_EVENT])
    run_once(source, checkpoint_store, writer)
    assert len(writer.normalized_events) == 1

    later_event = RawEvent(
        kind="wazuh_alert",
        timestamp="2026-09-29T00:10:00Z",
        host_id="airdr-target",
        honey_file_triggered=False,
        agent_id="001",
        host_name="airdr-target",
        rule_id="5710",
        process_name="sshd",
        src_ip="10.0.0.6",
    )
    source.add_events([later_event])

    result = run_once(source, checkpoint_store, writer)
    assert result["raw_events_processed"] == 1  # only later_event, not HONEY_EVENT again
    assert len(writer.normalized_events) == 2


def test_run_once_writes_real_ml_detections(writer, checkpoint_store):
    """run_once() must score this batch's RawEvents against the real v3
    model (backend/ml_scoring.py, task 4.2) and write real
    ai-rdr-ml-detections-* documents - not skip this step or write a
    placeholder. HONEY_EVENT/FS_EVENT share process_id=4321 on host
    "airdr-target" (one windowing group); ORDINARY_EVENT has no process_id
    set at all, so it forms its own separate (host, None) group per
    windowing.py's documented null-grouping semantics - 2 groups, 2
    detections, not 1."""
    source = FakeEventSource([HONEY_EVENT, ORDINARY_EVENT, FS_EVENT])

    result = run_once(source, checkpoint_store, writer)

    assert result["ml_detections_written"] == 2
    assert len(writer.ml_detections) == 2

    by_process_id = {d["process_id"]: d for d in writer.ml_detections}
    assert set(by_process_id) == {4321, None}

    honeyfile_detection = by_process_id[4321]
    assert honeyfile_detection["host_id"] == "airdr-target"
    assert honeyfile_detection["model_version"] == "v3"
    assert 0.0 <= honeyfile_detection["anomaly_score"] <= 1.0
    assert honeyfile_detection["predicted_label"] in {"ransomware", "benign"}


def test_parse_ts_handles_real_colonless_utc_offset():
    """Regression test for a real bug: real Wazuh alert timestamps carry a
    colonless UTC offset (e.g. "...610+0000"), which datetime.fromisoformat()
    only accepts from Python 3.11 onward. This repo's dev venv runs 3.14
    (lenient) - the real deployment target (airdr-detect) runs 3.10, where
    every real event crashed this function until fixed live 2026-09-30."""
    from backend.irdp.normalize import _parse_ts

    parsed = _parse_ts("2026-09-29T11:25:39.610+0000")
    assert parsed.year == 2026
    assert parsed.utcoffset().total_seconds() == 0
    # already-colon'd and "Z" forms must keep working too
    assert _parse_ts("2026-09-29T11:25:39+00:00").hour == 11
    assert _parse_ts("2026-09-29T11:25:39Z").hour == 11
