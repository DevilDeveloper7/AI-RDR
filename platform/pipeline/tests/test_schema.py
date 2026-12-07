"""
Model input schema tests (SDD Appendix A.3, UT-ML-02: "Pass valid and invalid
feature vectors to the preprocessing pipeline... Valid vectors are accepted;
missing or malformed required fields are rejected with logged validation
errors.").

`pipeline/features/schema.py`'s `validate_features` is the shared Pandera
schema every Tier-1 feature-loader module (elfen/lifecycle/en2025/
linux_apt_2024/fleet_siem_homelab/live_airdr_human_feedback) and
`pipeline/training/dataset.py`'s offline parquet re-validation call into -
real, load-bearing validation, but (until this task) only ever exercised
indirectly through those callers' own tests, never with a deliberately
malformed vector of its own. Also covers the real logging gap found and
fixed alongside these tests: `validate_features` previously raised
`SchemaErrors` on a rejection with no logging at all, despite the SDD's own
literal wording requiring "logged validation errors" - not satisfied before
this task, not assumed to already work.

**Real, disclosed correction to `planning/testing-validation-report.md`'s own
earlier claim**: that report stated `validate_features` is "called by...
`backend/ml_scoring.py`'s `score_windows()`" - checked directly, it is not;
`score_windows()` calls `pipeline.training.dataset.to_feature_matrix()`,
which does not validate at all. The live ML-scoring path currently has no
schema validation on its input. Not fixed here (a live-path behavior change
needs its own sign-off, not a side effect of writing this task's tests) -
flagged in the planning doc instead.
"""

from __future__ import annotations

import logging

import pandas as pd
import pandera.pandas as pa
import pytest

from pipeline.features.schema import validate_features


def _valid_row(**overrides):
    row = {
        "sample_id": "s1",
        "process_id": 42,
        "window_index": 0,
        "window_sec": 30,
        "n_events": 5,
        "file_mod_rate": 1.0,
        "write_read_ratio": 0.5,
        "rename_rate": 0.0,
        "unique_extensions_touched": 1,
        "event_mask": 1,
        "entropy_score": 3.5,
        "encryption_rate": 0.1,
        "new_extension_rate": 0.0,
        "distinct_paths_touched": 1,
        "source_dataset": "test",
        "label": "benign",
        "label_type": "benign_baseline",
        "label_confidence": 1.0,
        "family": None,
        "training_eligible": True,
    }
    row.update(overrides)
    return row


def _df(*rows):
    return pd.DataFrame(list(rows))


# ---------------------------------------------------------------------------
# Valid vectors are accepted (the SDD's own first half of UT-ML-02)
# ---------------------------------------------------------------------------


def test_valid_vector_is_accepted():
    df = _df(_valid_row())
    validated = validate_features(df)
    assert len(validated) == 1


def test_valid_vector_with_null_entropy_and_encryption_rate_is_accepted():
    """entropy_score/encryption_rate are nullable throughout - a source with
    no real byte content to compute entropy from must pass None through
    honestly, per pipeline/features/schema.py's own module docstring, not a
    rejection."""
    df = _df(_valid_row(entropy_score=None, encryption_rate=None))
    validated = validate_features(df)
    assert validated["entropy_score"].isna().all()


def test_valid_vector_with_dataset_specific_bonus_column_is_accepted():
    """strict=False - a loader-specific bonus column (e.g. Lifecycle's
    crypto_op_rate) must not be rejected."""
    df = _df(_valid_row(crypto_op_rate=0.3))
    validated = validate_features(df)
    assert "crypto_op_rate" in validated.columns


# ---------------------------------------------------------------------------
# Invalid vectors are rejected (the SDD's own second half of UT-ML-02)
# ---------------------------------------------------------------------------


def test_missing_required_column_is_rejected():
    df = _df(_valid_row())
    df = df.drop(columns=["file_mod_rate"])
    with pytest.raises(pa.errors.SchemaErrors):
        validate_features(df)


def test_negative_file_mod_rate_is_rejected():
    df = _df(_valid_row(file_mod_rate=-1.0))
    with pytest.raises(pa.errors.SchemaErrors):
        validate_features(df)


def test_entropy_score_out_of_range_is_rejected():
    """entropy_score must be in [0, 8] bits/byte - Shannon entropy over a
    byte alphabet can never exceed 8."""
    df = _df(_valid_row(entropy_score=9.0))
    with pytest.raises(pa.errors.SchemaErrors):
        validate_features(df)


def test_encryption_rate_out_of_range_is_rejected():
    df = _df(_valid_row(encryption_rate=1.5))
    with pytest.raises(pa.errors.SchemaErrors):
        validate_features(df)


def test_unknown_label_is_rejected():
    df = _df(_valid_row(label="not_a_real_label"))
    with pytest.raises(pa.errors.SchemaErrors):
        validate_features(df)


def test_unknown_label_type_is_rejected():
    df = _df(_valid_row(label_type="not_a_real_label_type"))
    with pytest.raises(pa.errors.SchemaErrors):
        validate_features(df)


def test_null_sample_id_is_rejected():
    df = _df(_valid_row(sample_id=None))
    with pytest.raises(pa.errors.SchemaErrors):
        validate_features(df)


# ---------------------------------------------------------------------------
# Rejections are actually logged - the SDD's own literal "logged validation
# errors" wording, not satisfied before this task.
# ---------------------------------------------------------------------------


def test_rejection_logs_the_real_failing_column_and_value(caplog):
    df = _df(_valid_row(file_mod_rate=-1.0))
    with caplog.at_level(logging.ERROR, logger="pipeline.features.schema"):
        with pytest.raises(pa.errors.SchemaErrors):
            validate_features(df)

    assert len(caplog.records) == 1
    message = caplog.records[0].getMessage()
    assert "file_mod_rate" in message
    assert "-1.0" in message


def test_acceptance_does_not_log_anything(caplog):
    df = _df(_valid_row())
    with caplog.at_level(logging.ERROR, logger="pipeline.features.schema"):
        validate_features(df)

    assert len(caplog.records) == 0
