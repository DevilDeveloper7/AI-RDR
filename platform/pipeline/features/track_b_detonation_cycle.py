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

**Label (fixed 2026-11-29 - see git history for the prior, now-wrong,
"every row is ransomware" version)**: the previous blanket
`label="ransomware"` assumed every run was the safe payload against an
unwatched scratch path, so every captured detection was definitionally
the controlled sample itself. That stopped being true the moment real
`payload_mode=real` LockBit runs started (2026-11-29) - most detections
in a real run are ordinary host noise (sshd, containerd-shim, etc.)
scored *alongside* the real payload, not instances of it. Labeling
all of them "ransomware" would silently poison the training set with
hundreds of mislabeled real-benign windows per run.

The fix: `threat_intel` is the one signal in this pipeline that's an
external fact (a hash/IP/domain match against a known-bad indicator
database), not the model's own prediction about itself - so it's the
only trustworthy ground-truth source available here. A detection is
labeled `"ransomware"` only if some action in the same file's `actions`
list was triggered with `"threat_intel"` in `trigger.signals`, joined
back to the detection via `(host_id, process_id, "@timestamp")` pulled
from that action's own `trigger.ml_detection` (the same record, stored
twice - `detection_id` is NOT a reliable join key: confirmed absent or
null in several of today's real capture files). `ml_anomaly`/
`host_burst` are deliberately excluded as ground truth: trusting the
model's own flag here would be circular (that's the exact miscalibration
this source exists to help fix), and `host_burst` has repeatedly
cross-attributed to unrelated short-lived processes today that were not
the real payload. Everything else in the same file is labeled
`"benign"` - real host background noise captured during a live run,
not a guess.

`label_type` now reflects this split using the existing taxonomy
(`pipeline/schema.py`'s `VALID_LABEL_TYPES`, not new values): ransomware
rows get `"real_execution"` (a researcher-run, deliberately-executed
known sample - exactly what Track B's real payload runs are), benign
rows get `"benign_baseline"` - replacing the old blanket
`"synthetic_simulation"`, which was never accurate even for the
safe-payload runs (this is a live VM detonation, not a synthetic
sample).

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
LABEL_RANSOMWARE = "ransomware"
LABEL_BENIGN = "benign"
LABEL_TYPE_RANSOMWARE = "real_execution"
LABEL_TYPE_BENIGN = "benign_baseline"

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


def _threat_intel_confirmed_keys(actions: List[Dict[str, Any]]) -> set:
    """Returns the `(host_id, process_id, "@timestamp")` keys of every
    detection ARM actually treated as malicious because `threat_intel`
    matched a known-bad indicator against it - the one externally-sourced
    signal in this pipeline, as opposed to `ml_anomaly`/`host_burst`, which
    are the model's own (possibly wrong) opinion about itself. See this
    module's own docstring for why this is the only signal trusted as
    ground truth here, and why the join key is this timestamp tuple rather
    than `detection_id` (absent/null in several of today's real capture
    files)."""
    keys = set()
    for action in actions:
        trigger = action.get("trigger") or {}
        if "threat_intel" not in (trigger.get("signals") or []):
            continue
        ml = trigger.get("ml_detection") or {}
        host_id = ml.get("host_id")
        process_id = ml.get("process_id")
        ts = ml.get("@timestamp")
        if host_id is None or process_id is None or ts is None:
            continue
        keys.add((host_id, process_id, ts))
    return keys


def build_feature_rows(cycle_files: List[Path]) -> List[Dict[str, Any]]:
    """Pure transform: every detection in every given cycle-capture JSON
    file -> one Tier-1 feature-vector row, labeled per-row (see module
    docstring) rather than blanket-labeled. No network/file I/O beyond
    reading the files it's handed - takes `cycle_files` as a real
    parameter so this is directly testable against plain tmp_path
    fixtures, same testability convention every other module in this
    package already has."""
    rows: List[Dict[str, Any]] = []
    for path in cycle_files:
        data = json.loads(path.read_text())
        confirmed_malicious = _threat_intel_confirmed_keys(data.get("actions") or [])
        for detection in data.get("detections") or []:
            join_key = (
                detection.get("host_id"),
                detection.get("process_id"),
                detection.get("@timestamp"),
            )
            is_malicious = join_key in confirmed_malicious
            row: Dict[str, Any] = {
                "sample_id": detection.get("host_id"),
                "process_id": detection.get("process_id"),
                "window_index": detection.get("window_index"),
                "window_sec": detection.get("feature_window_seconds"),
                "source_dataset": SOURCE_DATASET,
                "label": LABEL_RANSOMWARE if is_malicious else LABEL_BENIGN,
                "label_type": LABEL_TYPE_RANSOMWARE if is_malicious else LABEL_TYPE_BENIGN,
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
