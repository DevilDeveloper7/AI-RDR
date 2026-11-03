"""Shared Pandera schema for the windowed feature vectors task 3.2 produces (SDD Table
5.1a), analogous in style/rigor to pipeline/schema.py's Tier-1 raw-event schema.

One row per (sample_id, process_id, window_index) — the entity/window granularity task
3.3's RF/XGBoost ensemble trains on. `entropy_score`/`encryption_rate` are nullable
Float64 throughout: per planning/feature-engineering-progress.md's explicit warning, a
null here is the honest answer wherever a source has no real byte content to compute
entropy from (see pipeline/features/entropy.py and each dataset module's docstring for
which sources that is) — never a fabricated plausible-looking number.
"""

from __future__ import annotations

import logging

import pandera.pandas as pa
from pandera.pandas import Column, DataFrameSchema, Check

from pipeline.schema import VALID_LABEL_TYPES

log = logging.getLogger(__name__)

VALID_LABELS = {"ransomware", "benign", "apt", "other"}

# The model's own real numeric inputs (SDD Table 5.1a) - shared between
# feature_vector_schema (offline training data, below) and
# live_feature_vector_schema (backend/ml_scoring.py's score_windows(), task
# "wire score_windows() to validate its input too"). Factored out once
# rather than duplicated, so a future change to one of these checks can't
# silently drift out of sync between the two schemas.
_FEATURE_VALUE_COLUMNS = {
    "n_events": Column("Int64", nullable=False, coerce=True),
    "file_mod_rate": Column(float, Check.ge(0.0), nullable=False, coerce=True),
    "write_read_ratio": Column(float, Check.ge(0.0), nullable=False, coerce=True),
    "rename_rate": Column(float, Check.ge(0.0), nullable=False, coerce=True),
    "unique_extensions_touched": Column("Int64", Check.ge(0), nullable=False, coerce=True),
    "event_mask": Column("Int64", Check.ge(0), nullable=False, coerce=True),
    "entropy_score": Column(float, Check.in_range(0.0, 8.0), nullable=True, coerce=True),
    "encryption_rate": Column(float, Check.in_range(0.0, 1.0), nullable=True, coerce=True),
    # Added 2026-11-01 (planning/model-methodology-review-progress.md) - the
    # live-feasible original 6 features above were found NOT to separate a real
    # legitimate high-volume single-extension write burst from a ransomware-shaped
    # one. Nullable, unlike the original 6: computed fresh by
    # pipeline/features/windowing.py for every source going forward, but this
    # machine lacks the raw/normalized Tier-1 data to regenerate elfen/lifecycle/
    # en2025/lid_ds/linux_apt_2024's own feature parquets right now, so
    # dataset.load_source() backfills them as null for those sources rather than
    # fabricating a value - same honest-null treatment as entropy_score/
    # encryption_rate already get for sources with no byte content.
    "new_extension_rate": Column(float, Check.in_range(0.0, 1.0), nullable=True, coerce=True),
    "distinct_paths_touched": Column("Int64", Check.ge(0), nullable=True, coerce=True),
}

feature_vector_schema = DataFrameSchema(
    {
        "sample_id": Column(str, nullable=False),
        "process_id": Column("Int64", nullable=True, coerce=True),
        "window_index": Column("Int64", nullable=False, coerce=True),
        "window_sec": Column("Int64", nullable=False, coerce=True),
        **_FEATURE_VALUE_COLUMNS,
        # --- provenance (majority/first value from the window's constituent rows) ---
        "source_dataset": Column(str, nullable=False),
        "label": Column(str, Check.isin(VALID_LABELS), nullable=False),
        "label_type": Column(str, Check.isin(VALID_LABEL_TYPES), nullable=False),
        "label_confidence": Column(float, Check.in_range(0.0, 1.0), nullable=False, coerce=True),
        "family": Column(str, nullable=True),
        "training_eligible": Column(bool, nullable=False, coerce=True),
    },
    strict=False,  # allow dataset-specific bonus columns (e.g. Lifecycle's crypto_op_rate
    # proxy — see pipeline/features/lifecycle.py) rather than dropping them silently
    coerce=True,
)

# Deliberately NOT the same schema as feature_vector_schema, reused with a
# subset of columns - a real live window (backend/ml_scoring.py's own
# build_live_windows()) sets label/label_type/label_confidence to None BY
# DESIGN (there is no ground-truth label for a window being scored in real
# time - that's exactly what the model exists to predict), but
# feature_vector_schema requires all three non-nullable. Validating a live
# window against the full training-time schema would reject every single
# real window, unconditionally, confirmed directly by reading
# build_live_windows()'s own field-setting code before writing this - not
# assumed. This schema instead validates only what actually matters for a
# window about to be fed to the model: its own identity (sample_id/
# process_id/window_index) and the real numeric feature values themselves.
live_feature_vector_schema = DataFrameSchema(
    {
        "sample_id": Column(str, nullable=False),
        "process_id": Column("Int64", nullable=True, coerce=True),
        "window_index": Column("Int64", nullable=False, coerce=True),
        **_FEATURE_VALUE_COLUMNS,
    },
    strict=False,
    coerce=True,
)


def _validate(schema: DataFrameSchema, df, *, log_prefix: str):
    """Shared validate-then-log-then-raise body for both schemas below (task
    UT-ML-02, SDD Appendix A.3: "missing or malformed required fields are
    rejected with logged validation errors" - previously just called
    `.validate(df, lazy=True)` with no logging at all, so a rejection raised
    `SchemaErrors` but never actually logged anything, despite the SDD's own
    literal wording requiring it). Logs the real pandera failure cases
    (column, check, failure value, and the real row index - needed by
    `validate_live_features`'s own callers to drop just the offending rows,
    not the whole batch) at ERROR before re-raising - callers' existing
    raise-on-invalid-input behavior is unchanged, only the logging is new.
    """
    try:
        return schema.validate(df, lazy=True)
    except pa.errors.SchemaErrors as exc:
        log.error(
            "%s rejected %d row(s): %s",
            log_prefix,
            len(exc.failure_cases),
            exc.failure_cases[["index", "column", "check", "failure_case"]].to_dict(orient="records"),
        )
        raise


def validate_features(df):
    """Validate an offline, training-time windowed feature-vector pandas
    DataFrame (full provenance columns - source_dataset/label/label_type/
    label_confidence/training_eligible required); returns the validated df.
    """
    return _validate(feature_vector_schema, df, log_prefix="Feature-vector validation")


def validate_live_features(df):
    """Validate a LIVE windowed feature-vector pandas DataFrame
    (`backend/ml_scoring.py`'s `score_windows()` input) against just the
    model's own real numeric feature constraints - see
    `live_feature_vector_schema`'s own module-level comment for why this is
    a deliberately different, narrower schema than `validate_features`'s,
    not the same one reused. Returns the validated df.
    """
    return _validate(live_feature_vector_schema, df, log_prefix="Live feature-vector validation")
