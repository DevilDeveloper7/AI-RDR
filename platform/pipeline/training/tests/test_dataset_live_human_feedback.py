"""Tests for the live_airdr_human_feedback wiring added to
pipeline/training/dataset.py's load_all() (task "human-feedback training
loop", 2026-10-15). Deliberately narrow in scope - only the NEW code path
this task added, not a backfill of load_all()'s existing (pre-existing,
untested) logic for the other 5 sources - per this task's own stated
scope decision.

The one thing this wiring has to get right that no other source needed:
the parquet genuinely does not exist for a long time after this ships
(zero human decisions yet), and load_all() must treat that as "zero rows,
skip this source", never a crash. Exercised here by monkeypatching
LIVE_HUMAN_FEEDBACK_SOURCE_PATH to point at a tmp_path location the test
controls, rather than touching the real (also real-data-backed) data/
features/ directory load_all()'s other 5 sources depend on.
"""

import pandas as pd
import pytest

from pipeline.training import dataset


@pytest.fixture
def _missing_live_feedback_path(tmp_path, monkeypatch):
    path = tmp_path / "live_airdr_human_feedback_features.parquet"
    monkeypatch.setattr(dataset, "LIVE_HUMAN_FEEDBACK_SOURCE_PATH", path)
    return path


@pytest.fixture
def _present_live_feedback_path(tmp_path, monkeypatch):
    path = tmp_path / "live_airdr_human_feedback_features.parquet"
    df = pd.DataFrame(
        [
            {
                "sample_id": "airdr-target",
                "process_id": 42,
                "window_index": 3,
                "window_sec": 30,
                "n_events": 12,
                "file_mod_rate": 4.5,
                "write_read_ratio": 2.0,
                "rename_rate": 0.1,
                "unique_extensions_touched": 3,
                "event_mask": 7,
                "entropy_score": 6.2,
                "encryption_rate": 0.8,
                "source_dataset": "live_airdr_human_feedback",
                "label": "ransomware",
                "label_type": "human_verified_live",
                "label_confidence": 1.0,
                "family": None,
                "training_eligible": True,
            }
        ]
    )
    df.to_parquet(path)
    monkeypatch.setattr(dataset, "LIVE_HUMAN_FEEDBACK_SOURCE_PATH", path)
    return path


def test_load_all_treats_a_missing_live_feedback_parquet_as_zero_rows_not_a_crash(
    _missing_live_feedback_path,
):
    train_dfs, _validation_df, _lidds_exploit_df, metadata = dataset.load_all()

    assert dataset.LIVE_HUMAN_FEEDBACK_SOURCE_NAME not in train_dfs
    assert metadata["sources"][dataset.LIVE_HUMAN_FEEDBACK_SOURCE_NAME]["rows"] == 0


def test_load_all_loads_a_present_live_feedback_parquet_into_train_dfs(
    _present_live_feedback_path,
):
    train_dfs, _validation_df, _lidds_exploit_df, metadata = dataset.load_all()

    assert dataset.LIVE_HUMAN_FEEDBACK_SOURCE_NAME in train_dfs
    live_df = train_dfs[dataset.LIVE_HUMAN_FEEDBACK_SOURCE_NAME]
    assert len(live_df) == 1
    assert live_df.iloc[0]["label"] == "ransomware"
    assert metadata["sources"][dataset.LIVE_HUMAN_FEEDBACK_SOURCE_NAME]["rows"] == 1
    assert "sha256_16" in metadata["sources"][dataset.LIVE_HUMAN_FEEDBACK_SOURCE_NAME]
