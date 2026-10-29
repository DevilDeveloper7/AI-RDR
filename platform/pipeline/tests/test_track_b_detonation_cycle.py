"""Tests for pipeline/features/track_b_detonation_cycle.py. Exercises
`build_feature_rows()` against plain tmp_path JSON fixtures shaped exactly
like run_detonation_cycle.yml's own capture script output - no real
OpenSearch, no real Ansible run - plus `load()`'s directory-scan/empty-
frame wrapping around it.
"""

import json

import polars as pl

from pipeline.features.track_b_detonation_cycle import (
    LABEL,
    LABEL_TYPE,
    SOURCE_DATASET,
    build_feature_rows,
    load,
)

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
    "@timestamp": "2026-10-29T06:40:00+00:00",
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


def test_a_cycle_with_one_detection_becomes_one_ransomware_row(tmp_path):
    f = _write_cycle_file(tmp_path, "test1", detections=[dict(_DETECTION)])
    rows = build_feature_rows([f])
    assert len(rows) == 1
    assert rows[0]["label"] == LABEL
    assert rows[0]["source_dataset"] == SOURCE_DATASET
    assert rows[0]["label_type"] == LABEL_TYPE
    assert rows[0]["label_confidence"] == 1.0
    assert rows[0]["training_eligible"] is True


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
    assert all(r["label"] == "ransomware" for r in rows)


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
