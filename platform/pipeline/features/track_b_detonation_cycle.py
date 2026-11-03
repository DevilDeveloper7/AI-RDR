"""Feature module for Track B (the live detonation-cycle harness -
ansible-devops-staff's playbooks/linux/run_detonation_cycle.yml).

**Source of truth, and why it's a directory of per-run JSON files, not a
live OpenSearch query (unlike live_airdr_human_feedback.py's own
`ActionStore` parameter)**: each cycle's own "Observe and capture" play
already does the hard part - it queries ActionStore/DetectionStore/
CaseStore filtered to exactly that run's own time window (from the
real `detonation_start_iso` fact recorded right before the payload ran)
and writes the result to `track_b_dataset_<run_id>.json`, fetched back
to the Ansible control node's `~/track_b_datasets/`. Re-deriving that
same time-window filter here, against the live stores, long after the
fact, would be strictly worse: it has no reliable way to tell "this
detection came from Track B run X" from "this detection was an ordinary
production alert that happened to land in the same window" - no field
in the real stored record distinguishes the two (confirmed by reading
backend/detections.py's `DetectionStore` and backend/arm.py's
`ActionStore` directly - neither stamps a run_id or any Track-B-specific
tag). The already-correctly-filtered JSON files are the real artifact;
this module just reads them, the same "static IN_PATH" convention every
offline Tier-1 module (ELFEN/Lifecycle/EN2025) already uses, except the
"file" here is a directory of per-run captures rather than one parquet.
Ops step (not automated here, matching how every other static source's
files get into `data/raw/` in the first place): copy/sync
`~/track_b_datasets/track_b_dataset_*.json` from the Ansible control
node into `IN_DIR` before running this module.

**What actually produces a row**: each JSON file's own `detections` list
- real `ai-rdr-ml-detections-*` records (`backend/ml_scoring.py`'s
`score_windows()` output, read back via `DetectionStore.list()`), the
only one of the file's three lists (`actions`/`detections`/`cases`) that
carries the real Tier-1 8-feature vector at all. `actions` (ARM playbook
execution results) and `cases` (AICM campaign-linking records) have no
per-window numeric features to export.

**Label, and the one disclosed simplifying assumption here**: every row
is `label="ransomware"` - this is the controlled experiment's own known
ground truth (the safe/real payload WAS actually run against this
host during this window), not a human's best guess or the model's own
prediction, exactly as trustworthy as a sandboxed research sample's own
label. `label_type="synthetic_simulation"` is hardcoded for every file
right now because no Track B cycle run so far has ever used
`payload_mode=real` (confirmed: `run_detonation_cycle.yml`'s own
docstring states real-sample detonation has never been exercised, and
the capture script does not currently record which payload_mode a given
run used at all). The first real-sample run will need this module (and
that capture script) revisited together - this is a disclosed, narrow
assumption, not a guess hidden in code.

**Volume, honestly**: this will export 0 rows for every cycle run so far
(confirmed live, 2026-10-29, `run_id=test1`/`test2`: both reported
`{"actions":0,"detections":0,"cases":0}`) because the safe payload
currently targets `/srv/.airdr-mock-scratch`, a path `auditd` does not
watch at all - no raw events reach IRDP, so no window is ever built or
scored. `load_all()` in pipeline/training/dataset.py treats a missing/
empty export here as zero additional rows, never a hard failure, for
exactly this reason (see that module's own comment on this source).

Output: data/features/track_b_detonation_cycle_features.parquet,
training_eligible=true throughout (same reasoning as
live_airdr_human_feedback.py's own: a real, known-ground-truth
detonation is not validation-only data)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Tuple

import polars as pl

from pipeline.features.schema import validate_features

IN_DIR = Path(__file__).resolve().parents[2] / "data" / "raw" / "track_b_detonation_cycle"
OUT_PATH = Path(__file__).resolve().parents[2] / "data" / "features" / "track_b_detonation_cycle_features.parquet"

SOURCE_DATASET = "track_b_detonation_cycle"
LABEL = "ransomware"
LABEL_TYPE = "synthetic_simulation"

# The exact Tier-1 feature-vector columns every other module's own load()
# produces (pipeline/features/schema.py's feature_vector_schema) - read
# straight off each detection dict, which is score_windows()'s own
# output verbatim (backend/detections.py's DetectionStore stores it
# unmodified, plus a stamped @timestamp) - this module re-derives none
# of them.
_ML_DETECTION_FEATURE_KEYS = [
    "n_events",
    "file_mod_rate",
    "write_read_ratio",
    "rename_rate",
    "unique_extensions_touched",
    "event_mask",
    "entropy_score",
    "encryption_rate",
    # v5 (2026-11-01, planning/model-methodology-review-progress.md) - `.get(key)`
    # already returns None for older capture files predating this change.
    "new_extension_rate",
    "distinct_paths_touched",
]


def build_feature_rows(cycle_files: List[Path]) -> List[Dict[str, Any]]:
    """Pure transform: every detection in every given cycle-capture JSON
    file -> one Tier-1 feature-vector row. No network/file I/O beyond
    reading the files it's handed - takes `cycle_files` as a real
    parameter so this is directly testable against plain tmp_path
    fixtures, same testability convention every other module in this
    package already has."""
    rows: List[Dict[str, Any]] = []
    for path in cycle_files:
        data = json.loads(path.read_text())
        for detection in data.get("detections") or []:
            row: Dict[str, Any] = {
                "sample_id": detection.get("host_id"),
                "process_id": detection.get("process_id"),
                "window_index": detection.get("window_index"),
                "window_sec": detection.get("feature_window_seconds"),
                "source_dataset": SOURCE_DATASET,
                "label": LABEL,
                "label_type": LABEL_TYPE,
                "label_confidence": 1.0,
                "family": None,
                "training_eligible": True,
            }
            for key in _ML_DETECTION_FEATURE_KEYS:
                row[key] = detection.get(key)
            rows.append(row)
    return rows


def load(in_dir: Path = IN_DIR) -> Tuple[pl.DataFrame, Dict[str, Any]]:
    """Matches every other Tier-1 module's `load() -> (windows_df, stats)`
    convention. Missing `in_dir` (this export's own ops-sync step never
    having run yet) is treated as zero cycle files, never an error -
    same tolerant-if-absent contract pipeline/training/dataset.py's own
    `load_all()` already relies on for live_airdr_human_feedback's
    parquet."""
    cycle_files = sorted(in_dir.glob("track_b_dataset_*.json")) if in_dir.exists() else []
    rows = build_feature_rows(cycle_files)
    windows = pl.DataFrame(rows) if rows else pl.DataFrame(schema=_EMPTY_SCHEMA)
    stats = {
        "cycle_files_scanned": len(cycle_files),
        "rows_exported": len(rows),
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


def main() -> None:
    windows, stats = load()
    print(f"[track-b-detonation-cycle-features] {stats}")
    if windows.is_empty():
        print(
            "[track-b-detonation-cycle-features] 0 rows exported - expected while "
            "the safe payload still targets an unwatched scratch path and/or no "
            "cycle-capture JSON files have been synced into data/raw/ yet; see "
            "this module's own docstring."
        )
        return

    validated = validate_features(windows.to_pandas())
    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    validated.to_parquet(OUT_PATH, index=False)
    print(f"[track-b-detonation-cycle-features] wrote {len(validated)} rows to {OUT_PATH}")


if __name__ == "__main__":
    main()
