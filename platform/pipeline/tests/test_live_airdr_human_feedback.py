"""Tests for pipeline/features/live_airdr_human_feedback.py (task
"human-feedback training loop", 2026-10-15). Exercises `build_feature_rows()`
against `backend.arm.InMemoryActionStore` directly - the pure-transform
function this module's own docstring calls out as testable without any real
OpenSearch - plus `load()`'s stats/empty-frame wrapping around it.

The one thing every test here must get right, repeatedly, is the exact
distinction the task was built around: approve -> ransomware; deny +
denial_reason="false_positive" -> benign; every other denial_reason, any
pending/unset human_decision, and any honey-file-sourced (no ml_detection)
record must all be silently excluded, never guessed into a label.
"""

import polars as pl

from backend.arm import (
    DENIAL_REASON_FALSE_POSITIVE,
    DENIAL_REASON_OTHER,
    DENIAL_REASON_WRONG_PLAYBOOK,
    InMemoryActionStore,
)
from pipeline.features.live_airdr_human_feedback import (
    LABEL_TYPE,
    SOURCE_DATASET,
    build_feature_rows,
    load,
)

_ML_DETECTION = {
    "host_id": "airdr-target",
    "process_id": 42,
    "window_index": 3,
    "feature_window_seconds": 30,
    "n_events": 12,
    "file_mod_rate": 4.5,
    "write_read_ratio": 2.0,
    "rename_rate": 0.1,
    "unique_extensions_touched": 3,
    "event_mask": 7,
    "entropy_score": 6.2,
    "encryption_rate": 0.8,
}


def _action(action_id, *, human_decision=None, denial_reason=None, trigger=None):
    record = {
        "action_id": action_id,
        "playbook_id": "PB-01",
        "entity": "airdr-target:42",
        "host": "airdr-target",
        "trigger": trigger if trigger is not None else {"ml_detection": dict(_ML_DETECTION)},
        "status": "executed",
    }
    if human_decision is not None:
        record["human_decision"] = human_decision
    if denial_reason is not None:
        record["denial_reason"] = denial_reason
    return record


def _store(*records):
    store = InMemoryActionStore()
    for r in records:
        store.put(r)
    return store


# ---------------------------------------------------------------------------
# The core inclusion/exclusion distinction
# ---------------------------------------------------------------------------


def test_approved_action_becomes_a_ransomware_row():
    store = _store(_action("a1", human_decision="approved"))
    rows = build_feature_rows(store)
    assert len(rows) == 1
    assert rows[0]["label"] == "ransomware"
    assert rows[0]["source_dataset"] == SOURCE_DATASET
    assert rows[0]["label_type"] == LABEL_TYPE
    assert rows[0]["label_confidence"] == 1.0
    assert rows[0]["training_eligible"] is True


def test_denied_false_positive_becomes_a_benign_row():
    store = _store(
        _action("a1", human_decision="denied", denial_reason=DENIAL_REASON_FALSE_POSITIVE)
    )
    rows = build_feature_rows(store)
    assert len(rows) == 1
    assert rows[0]["label"] == "benign"


def test_denied_wrong_playbook_is_excluded():
    """The exact distinction the task was built around: a wrong-playbook
    denial means the detection was correct, the human just disagreed with
    the chosen response - must never become a (mislabeled) negative
    example."""
    store = _store(
        _action("a1", human_decision="denied", denial_reason=DENIAL_REASON_WRONG_PLAYBOOK)
    )
    assert build_feature_rows(store) == []


def test_denied_other_is_excluded():
    store = _store(_action("a1", human_decision="denied", denial_reason=DENIAL_REASON_OTHER))
    assert build_feature_rows(store) == []


def test_denied_arbitrary_free_text_reason_is_excluded():
    store = _store(
        _action("a1", human_decision="denied", denial_reason="analyst note: investigating further")
    )
    assert build_feature_rows(store) == []


def test_auto_executed_pb02_with_no_human_decision_is_excluded():
    store = _store(_action("a1"))  # no human_decision at all
    assert build_feature_rows(store) == []


def test_still_pending_action_is_excluded():
    record = _action("a1")
    record["status"] = "pending_approval"
    store = _store(record)
    assert build_feature_rows(store) == []


def test_honey_file_sourced_approval_with_no_ml_detection_is_excluded():
    """Honey-file triggers never go through Risk Fusion, so trigger has no
    ml_detection key at all - there is no feature vector to export even
    though the human decision itself is perfectly valid."""
    store = _store(
        _action("a1", human_decision="approved", trigger={"host": "airdr-target", "entity": "x"})
    )
    assert build_feature_rows(store) == []


# ---------------------------------------------------------------------------
# Row shape
# ---------------------------------------------------------------------------


def test_row_pulls_every_feature_column_from_ml_detection():
    store = _store(_action("a1", human_decision="approved"))
    row = build_feature_rows(store)[0]
    assert row["sample_id"] == "airdr-target"
    assert row["process_id"] == 42
    assert row["window_index"] == 3
    assert row["window_sec"] == 30
    for key in [
        "n_events",
        "file_mod_rate",
        "write_read_ratio",
        "rename_rate",
        "unique_extensions_touched",
        "event_mask",
        "entropy_score",
        "encryption_rate",
    ]:
        assert row[key] == _ML_DETECTION[key]
    assert row["family"] is None


def test_mixed_batch_only_eligible_records_produce_rows():
    store = _store(
        _action("a1", human_decision="approved"),
        _action("a2", human_decision="denied", denial_reason=DENIAL_REASON_FALSE_POSITIVE),
        _action("a3", human_decision="denied", denial_reason=DENIAL_REASON_WRONG_PLAYBOOK),
        _action("a4"),  # auto-executed PB-02
    )
    rows = build_feature_rows(store)
    labels_by_id = {r["sample_id"]: r["label"] for r in rows}
    assert len(rows) == 2
    assert {r["label"] for r in rows} == {"ransomware", "benign"}


# ---------------------------------------------------------------------------
# load() wrapping - stats + empty-frame handling
# ---------------------------------------------------------------------------


def test_load_on_empty_store_returns_empty_df_and_zero_stats():
    windows, stats = load(InMemoryActionStore())
    assert isinstance(windows, pl.DataFrame)
    assert windows.is_empty()
    assert stats == {
        "action_records_scanned": 0,
        "rows_exported": 0,
        "rows_label_ransomware": 0,
        "rows_label_benign": 0,
    }


def test_load_reports_accurate_stats_for_a_mixed_batch():
    store = _store(
        _action("a1", human_decision="approved"),
        _action("a2", human_decision="denied", denial_reason=DENIAL_REASON_FALSE_POSITIVE),
        _action("a3", human_decision="denied", denial_reason=DENIAL_REASON_WRONG_PLAYBOOK),
    )
    windows, stats = load(store)
    assert stats["action_records_scanned"] == 3
    assert stats["rows_exported"] == 2
    assert stats["rows_label_ransomware"] == 1
    assert stats["rows_label_benign"] == 1
    assert len(windows) == 2
    assert set(windows.columns) >= {
        "sample_id",
        "process_id",
        "window_index",
        "window_sec",
        "n_events",
        "file_mod_rate",
        "write_read_ratio",
        "rename_rate",
        "unique_extensions_touched",
        "event_mask",
        "entropy_score",
        "encryption_rate",
        "source_dataset",
        "label",
        "label_type",
        "label_confidence",
        "family",
        "training_eligible",
    }
