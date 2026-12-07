"""Tests for pipeline/features/track_b_detonation_cycle.py. Exercises
`build_feature_rows()` against plain tmp_path JSON fixtures shaped exactly
like run_detonation_cycle.yml's own capture script output - no real
OpenSearch, no real Ansible run - plus `load()`'s directory-scan/empty-
frame wrapping around it.
"""

import json

import polars as pl

from pipeline.features.track_b_detonation_cycle import (
    LABEL_BENIGN,
    LABEL_RANSOMWARE,
    LABEL_TYPE_BENIGN,
    LABEL_TYPE_RANSOMWARE,
    SOURCE_DATASET,
    build_feature_rows,
    load,
)

_TIMESTAMP = "2026-10-29T06:40:00+00:00"

_DETECTION = {
    "host_id": "airdr-target",
    "process_id": 42,
    "window_index": 0,
    "feature_window_seconds": 30,
    "n_events": 12,
    "file_mod_rate": 4.5,
    "write_read_ratio": 2.0,
    "rename_rate": 0.1,
    "unique_extensions_touched": 3,
    "event_mask": 7,
    "entropy_score": 6.2,
    "encryption_rate": 0.8,
    "anomaly_score": 0.91,
    "predicted_label": "ransomware",
    "@timestamp": _TIMESTAMP,
}


def _threat_intel_action(detection):
    """An action ARM triggered off threat_intel matching this exact
    detection - the only kind of action that should flip a row to
    label=ransomware."""
    return {
        "action_id": "a1",
        "playbook_id": "PB-01",
        "trigger": {
            "signals": ["threat_intel", "host_burst"],
            "indicator": "4dc06ecee904b9165fa699b026045c1b6408cc7061df3d2a7bc2b7b4f0879f4d",
            "ml_detection": {
                "host_id": detection["host_id"],
                "process_id": detection["process_id"],
                "@timestamp": detection["@timestamp"],
            },
        },
    }


def _ml_anomaly_only_action(detection):
    """An action triggered by the model's own ml_anomaly/host_burst flags,
    with no threat_intel signal - must NOT be trusted as ground truth
    (that would be circular: it's the model's own, possibly wrong, opinion
    about itself)."""
    return {
        "action_id": "a2",
        "playbook_id": "PB-FAST-CONTAIN",
        "trigger": {
            "signals": ["ml_anomaly", "host_burst"],
            "ml_detection": {
                "host_id": detection["host_id"],
                "process_id": detection["process_id"],
                "@timestamp": detection["@timestamp"],
            },
        },
    }


def _write_cycle_file(tmp_path, run_id, *, detections=None, actions=None, cases=None):
    path = tmp_path / f"track_b_dataset_{run_id}.json"
    path.write_text(
        json.dumps(
            {
                "run_id": run_id,
                "cycle_start_iso": "2026-10-29T06:39:50+00:00",
                "actions": actions or [],
                "detections": detections if detections is not None else [],
                "cases": cases or [],
                "counts": {
                    "actions": len(actions or []),
                    "detections": len(detections or []),
                    "cases": len(cases or []),
                },
            }
        )
    )
    return path


# ---------------------------------------------------------------------------
# build_feature_rows
# ---------------------------------------------------------------------------


def test_a_detection_with_no_threat_intel_action_is_labeled_benign(tmp_path):
    """The core fix: a detection with NO threat_intel-signaled action
    behind it is real host background noise, not ransomware - this used
    to be hardcoded to "ransomware" unconditionally, which is the bug this
    module was rewritten to fix."""
    f = _write_cycle_file(tmp_path, "test1", detections=[dict(_DETECTION)])
    rows = build_feature_rows([f])
    assert len(rows) == 1
    assert rows[0]["label"] == LABEL_BENIGN
    assert rows[0]["label_type"] == LABEL_TYPE_BENIGN
    assert rows[0]["source_dataset"] == SOURCE_DATASET
    assert rows[0]["label_confidence"] == 1.0
    assert rows[0]["training_eligible"] is True


def test_a_detection_matched_by_a_threat_intel_action_is_labeled_ransomware(tmp_path):
    detection = dict(_DETECTION)
    f = _write_cycle_file(
        tmp_path,
        "test1",
        detections=[detection],
        actions=[_threat_intel_action(detection)],
    )
    rows = build_feature_rows([f])
    assert len(rows) == 1
    assert rows[0]["label"] == LABEL_RANSOMWARE
    assert rows[0]["label_type"] == LABEL_TYPE_RANSOMWARE
    assert rows[0]["label_confidence"] == 1.0


def test_an_ml_anomaly_only_action_does_not_make_a_detection_ransomware(tmp_path):
    """ml_anomaly/host_burst are the model's own flags, not ground truth -
    trusting them here would be circular (this source exists to help fix
    the model's own miscalibration, not inherit it)."""
    detection = dict(_DETECTION)
    f = _write_cycle_file(
        tmp_path,
        "test1",
        detections=[detection],
        actions=[_ml_anomaly_only_action(detection)],
    )
    rows = build_feature_rows([f])
    assert len(rows) == 1
    assert rows[0]["label"] == LABEL_BENIGN


def test_a_threat_intel_action_only_confirms_the_matching_detection_not_others(tmp_path):
    """A mix of real malicious and real benign windows in the same file -
    only the one the threat_intel action actually matched (by host_id +
    process_id + @timestamp) gets relabeled; every other detection in the
    same file stays benign."""
    malicious = dict(_DETECTION, process_id=3836, n_events=197)
    other_1 = dict(_DETECTION, process_id=4908, n_events=11)
    other_2 = dict(_DETECTION, process_id=3804, n_events=1)
    f = _write_cycle_file(
        tmp_path,
        "test1",
        detections=[malicious, other_1, other_2],
        actions=[_threat_intel_action(malicious)],
    )
    rows = {r["process_id"]: r for r in build_feature_rows([f])}
    assert rows[3836]["label"] == LABEL_RANSOMWARE
    assert rows[4908]["label"] == LABEL_BENIGN
    assert rows[3804]["label"] == LABEL_BENIGN


def test_a_threat_intel_action_with_no_ml_detection_sub_object_matches_nothing(tmp_path):
    """An action can carry a threat_intel signal with no ml_detection sub-
    object at all (e.g. a honeyfile touch with no corroborating PID) - it
    must not crash, and must not falsely confirm anything."""
    detection = dict(_DETECTION)
    action = {
        "action_id": "a1",
        "playbook_id": "PB-04",
        "trigger": {"signals": ["threat_intel"], "indicator": "somehash"},
    }
    f = _write_cycle_file(tmp_path, "test1", detections=[detection], actions=[action])
    rows = build_feature_rows([f])
    assert len(rows) == 1
    assert rows[0]["label"] == LABEL_BENIGN


def test_a_cycle_with_no_detections_produces_no_rows(tmp_path):
    f = _write_cycle_file(tmp_path, "test1", detections=[])
    assert build_feature_rows([f]) == []


def test_actions_and_cases_never_produce_rows_on_their_own(tmp_path):
    """actions/cases carry no per-window numeric feature vector at all -
    only detections do."""
    f = _write_cycle_file(
        tmp_path,
        "test1",
        detections=[],
        actions=[{"action_id": "a1", "playbook_id": "PB-02"}],
        cases=[{"case_id": "c1"}],
    )
    assert build_feature_rows([f]) == []


def test_row_pulls_every_feature_column_from_the_detection(tmp_path):
    f = _write_cycle_file(tmp_path, "test1", detections=[dict(_DETECTION)])
    row = build_feature_rows([f])[0]
    assert row["sample_id"] == "airdr-target"
    assert row["process_id"] == 42
    assert row["window_index"] == 0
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
        assert row[key] == _DETECTION[key]
    assert row["family"] is None


def test_multiple_cycle_files_and_multiple_detections_all_become_rows(tmp_path):
    f1 = _write_cycle_file(tmp_path, "test1", detections=[dict(_DETECTION), dict(_DETECTION)])
    f2 = _write_cycle_file(tmp_path, "test2", detections=[dict(_DETECTION)])
    rows = build_feature_rows([f1, f2])
    assert len(rows) == 3
    # No threat_intel action in either file -> every row stays benign.
    assert all(r["label"] == "benign" for r in rows)


def test_a_threat_intel_match_in_one_file_does_not_leak_into_another_file(tmp_path):
    """The malicious-key set is built per-file - a detection with the same
    host_id/process_id/timestamp coincidentally appearing in a different
    run's file must not be confirmed by another file's action."""
    detection = dict(_DETECTION)
    f1 = _write_cycle_file(
        tmp_path, "test1", detections=[detection], actions=[_threat_intel_action(detection)]
    )
    f2 = _write_cycle_file(tmp_path, "test2", detections=[dict(detection)])
    rows = build_feature_rows([f1, f2])
    assert rows[0]["label"] == LABEL_RANSOMWARE
    assert rows[1]["label"] == LABEL_BENIGN


# ---------------------------------------------------------------------------
# load() - directory scan + empty-frame handling
# ---------------------------------------------------------------------------


def test_load_on_a_directory_with_no_cycle_files_returns_empty_df_and_zero_stats(tmp_path):
    windows, stats = load(tmp_path)
    assert isinstance(windows, pl.DataFrame)
    assert windows.is_empty()
    assert stats == {"cycle_files_scanned": 0, "rows_exported": 0}


def test_load_on_a_missing_directory_is_tolerant_not_an_error(tmp_path):
    missing_dir = tmp_path / "does-not-exist"
    windows, stats = load(missing_dir)
    assert windows.is_empty()
    assert stats["cycle_files_scanned"] == 0


def test_load_scans_only_track_b_dataset_files_and_reports_accurate_stats(tmp_path):
    _write_cycle_file(tmp_path, "test1", detections=[dict(_DETECTION)])
    _write_cycle_file(tmp_path, "test2", detections=[dict(_DETECTION), dict(_DETECTION)])
    (tmp_path / "unrelated.json").write_text("{}")

    windows, stats = load(tmp_path)
    assert stats["cycle_files_scanned"] == 2
    assert stats["rows_exported"] == 3
    assert len(windows) == 3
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
