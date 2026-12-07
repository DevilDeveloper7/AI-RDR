"""Feature module for AI-RDR's own live human-feedback loop (task
"human-feedback training loop", 2026-10-15;
planning/human-feedback-training-loop-spec.md).

**A deliberate, disclosed deviation from every other Tier-1 feature
module's own convention**: elfen.py/en2025.py/lid_ds.py/lifecycle.py/
linux_apt_2024.py/fleet_siem_homelab.py all read a static, pre-built
`IN_PATH` parquet - there is no such file here, because the source of
truth is ARM's own live `ActionStore` (OpenSearch index
`ai-rdr-arm-action-state` by default), not an offline research dataset.
`load()` below therefore takes an `ActionStore` instance as a real
parameter rather than reading a hardcoded path - `main()` is the one
place that constructs a real `OpenSearchActionStore` from environment
variables (the SAME `AIRDR_OPENSEARCH_*` credential ARM itself already
uses to read/write this index - no new credential provisioned).

**What this actually captures, and the real distinction it exists to
make** (per the task's own framing - two mechanisms, only one kind of
feedback is trustworthy):

  - ARM has two response mechanisms: PB-02 auto-executes with no human
    involved at all, while PB-01/PB-03/PB-04 always gate on an explicit
    human `approve()`/`deny()` (backend/arm.py's own hard-coded approval-
    gate invariant). Only records where a human actually decided
    something are eligible here at all - `record["human_decision"]` is
    the one field that distinguishes this (set explicitly inside
    `approve()`/`deny()`, never set on PB-02's auto-execute path - see
    those methods' own comments).
  - A human APPROVING a gated action is treated as "the detection was
    real" - `label="ransomware"`.
  - A human DENYING a gated action is only ever treated as "the
    detection was wrong" (`label="benign"`) when `denial_reason` is the
    EXACT literal `"false_positive"` (backend/arm.py's own
    `DENIAL_REASON_FALSE_POSITIVE` constant). Every other denial_reason -
    `"wrong_playbook"` ("the detection was real, I just disagree with
    THIS response"), `"other"` (the honest default when no reason was
    given), or any analyst's own free-text note - is explicitly EXCLUDED
    from this export. This is the real distinction the task asked for:
    denying a playbook you disagree with must never be silently
    mislabeled as "the ML detection misfired," or this export would
    quietly poison the training set with false negatives for detections
    that were actually correct.
  - Honey-file-sourced triggers (`arm-trigger.py`'s own flat payload, no
    Risk Fusion, no ML feature vector) are excluded too - there is no
    feature vector to export for them at all (`trigger.ml_detection` is
    simply absent). Only ML-anomaly-sourced triggers (event-driven push
    OR IRDP's poll, both of which attach the full feature vector via
    `backend/irdp/pipeline.py`'s own trigger-loop wiring) produce rows
    here.

**Volume, honestly**: this will start at zero rows and grow slowly - it
depends entirely on how many real critical/high-tier (or honey-file,
though those are excluded per above) detections this live, deployed
system actually produces and how many a human actually resolves one way
or the other. This is infrastructure to start accumulating a genuinely
novel kind of labeled example (live production telemetry, human-verified,
not another sandboxed research sample) over months of real deployment -
not something that changes the model's next training run by itself.
`load_all()` in pipeline/training/dataset.py treats a missing/empty
export here as zero additional rows, never a hard failure, for exactly
this reason (see that module's own comment on this source).

Output: data/features/live_airdr_human_feedback_features.parquet,
training_eligible=true throughout (both labels here are genuinely
human-verified, not validation-only)."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Tuple

import polars as pl

from backend.arm import (
    DENIAL_REASON_FALSE_POSITIVE,
    ActionStore,
)
from pipeline.features.schema import validate_features

OUT_PATH = Path(__file__).resolve().parents[2] / "data" / "features" / "live_airdr_human_feedback_features.parquet"

SOURCE_DATASET = "live_airdr_human_feedback"
LABEL_TYPE = "human_verified_live"

# The exact Tier-1 feature-vector columns every other module's own `load()`
# produces (pipeline/features/schema.py's feature_vector_schema) that this
# module reads straight off `trigger["ml_detection"]` - see
# backend/ml_scoring.py's score_windows() for where each of these is
# actually computed; this module re-derives none of them, it only
# denormalizes what's already there.
_ML_DETECTION_FEATURE_KEYS = [
    "n_events",
    "file_mod_rate",
    "write_read_ratio",
    "rename_rate",
    "unique_extensions_touched",
    "event_mask",
    "entropy_score",
    "encryption_rate",
    # v5 (2026-11-01, planning/model-methodology-review-progress.md) - both real
    # (never null) coming from score_windows(), since build_live_windows() computes
    # them fresh from the same raw events every other feature here comes from.
    "new_extension_rate",
    "distinct_paths_touched",
]


def _label_for(record: Dict[str, Any]) -> str | None:
    """Returns "ransomware"/"benign" for an eligible record, or None for
    anything that must be excluded (see module docstring for the exact
    reasoning) - never guesses, never defaults to a label when the record
    itself doesn't clearly warrant one."""
    decision = record.get("human_decision")
    if decision == "approved":
        return "ransomware"
    if decision == "denied" and record.get("denial_reason") == DENIAL_REASON_FALSE_POSITIVE:
        return "benign"
    return None  # auto-executed (no human_decision), still pending, or a
    # denial for a reason other than a confirmed false positive.


def build_feature_rows(action_store: ActionStore) -> List[Dict[str, Any]]:
    """Pure transform: every eligible `ActionStore` record -> one Tier-1
    feature-vector row (caller-contract shape `pipeline.features.schema.
    validate_features` checks). No network/file I/O of its own - takes
    `action_store` as a real parameter so this is directly testable
    against `backend.tests.fakes`' `InMemoryActionStore`-style fakes, same
    testability convention every `_parse_row()` in this package already
    has."""
    rows: List[Dict[str, Any]] = []
    for record in action_store.all():
        label = _label_for(record)
        if label is None:
            continue

        trigger = record.get("trigger") or {}
        ml_detection = trigger.get("ml_detection")
        if not ml_detection:
            continue  # honey-file-sourced - no feature vector to export

        row: Dict[str, Any] = {
            "sample_id": ml_detection.get("host_id") or record.get("host"),
            "process_id": ml_detection.get("process_id"),
            "window_index": ml_detection.get("window_index"),
            "window_sec": ml_detection.get("feature_window_seconds"),
            "source_dataset": SOURCE_DATASET,
            "label": label,
            "label_type": LABEL_TYPE,
            "label_confidence": 1.0,  # human-verified - the maximum this project's
            # vocabulary has, not a guessed intermediate value.
            "family": None,  # no malware-family signal available from a live
            # human decision alone.
            "training_eligible": True,
        }
        for key in _ML_DETECTION_FEATURE_KEYS:
            row[key] = ml_detection.get(key)
        rows.append(row)
    return rows


def load(action_store: ActionStore) -> Tuple[pl.DataFrame, Dict[str, Any]]:
    """Matches every other Tier-1 module's `load() -> (windows_df, stats)`
    convention, with `action_store` standing in for the static `IN_PATH`
    every other module reads instead (see module docstring)."""
    rows = build_feature_rows(action_store)
    n_actions_total = len(action_store.all())
    windows = pl.DataFrame(rows) if rows else pl.DataFrame(schema=_EMPTY_SCHEMA)
    stats = {
        "action_records_scanned": n_actions_total,
        "rows_exported": len(rows),
        "rows_label_ransomware": sum(1 for r in rows if r["label"] == "ransomware"),
        "rows_label_benign": sum(1 for r in rows if r["label"] == "benign"),
    }
    return windows, stats


_EMPTY_SCHEMA = {
    "sample_id": pl.Utf8,
    "process_id": pl.Int64,
    "window_index": pl.Int64,
    "window_sec": pl.Int64,
    "n_events": pl.Int64,
    "file_mod_rate": pl.Float64,
    "write_read_ratio": pl.Float64,
    "rename_rate": pl.Float64,
    "unique_extensions_touched": pl.Int64,
    "event_mask": pl.Int64,
    "entropy_score": pl.Float64,
    "encryption_rate": pl.Float64,
    "new_extension_rate": pl.Float64,
    "distinct_paths_touched": pl.Int64,
    "source_dataset": pl.Utf8,
    "label": pl.Utf8,
    "label_type": pl.Utf8,
    "label_confidence": pl.Float64,
    "family": pl.Utf8,
    "training_eligible": pl.Boolean,
}


def _default_action_store() -> ActionStore:
    """Reuses ARM's own AIRDR_OPENSEARCH_* credential - this reads the
    exact same ai-rdr-arm-action-state index ARM itself already writes,
    so a second, narrower-scoped credential would carry zero
    least-privilege benefit over sharing this one (same reasoning
    backend/app.py's own _default_event_writer() already gives for
    reusing IRDP_OPENSEARCH_* instead of provisioning a new one)."""
    import os

    from backend.arm import OpenSearchActionStore

    host = os.environ.get("AIRDR_OPENSEARCH_HOST")
    username = os.environ.get("AIRDR_OPENSEARCH_USER")
    password = os.environ.get("AIRDR_OPENSEARCH_PASSWORD")
    if not (host and username and password):
        raise RuntimeError(
            "AIRDR_OPENSEARCH_HOST/USER/PASSWORD must be set to export live "
            "human-feedback data - this module has no offline/local fallback, "
            "unlike every other Tier-1 module's static IN_PATH."
        )
    return OpenSearchActionStore(
        host=host,
        username=username,
        password=password,
        port=int(os.environ.get("AIRDR_OPENSEARCH_PORT", "9200")),
    )


def main() -> None:
    action_store = _default_action_store()
    windows, stats = load(action_store)

    print(f"[live-airdr-human-feedback-features] {stats}")
    if windows.is_empty():
        print(
            "[live-airdr-human-feedback-features] 0 rows exported - nothing to "
            "validate/write yet (expected while this feature is new; see module "
            "docstring's 'Volume, honestly' section)."
        )
        return

    validated = validate_features(windows.to_pandas())
    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    validated.to_parquet(OUT_PATH, index=False)
    print(f"[live-airdr-human-feedback-features] wrote {len(validated)} rows to {OUT_PATH}")


if __name__ == "__main__":
    main()
