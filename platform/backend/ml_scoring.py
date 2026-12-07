"""
Live ML scoring adapter (task 4.2; planning/live-ml-inference-spec.md) — the
adapter that turns a batch of IRDP's live `RawEvent`s into the exact
windowing-contract shape every offline Tier-1 loader already produces
(pipeline/features/windowing.py's own "Caller contract" docstring), runs the
real 30-second `build_feature_windows()` aggregation, and scores the result
with the real trained v4 ensemble already on disk (models/registry/v4/) —
producing one ai-rdr-ml-detections-*-shaped dict per (host, process, window).

Phase A only, per this task's scope: takes a `list[RawEvent]` IRDP has
already fetched as input; never polls Wazuh/OpenSearch itself (no live infra
available or needed here) and never writes anywhere (returns plain dicts —
an eventual `ai-rdr-ml-detections-*` writer is later work, the same
deferral backend/irdp/writer.py's `OpenSearchEventWriter` stub already
documents for its own 3 indices).

One flat module, not a sub-package (contrast IRDP's event_source.py /
normalize.py / checkpoint.py / writer.py / pipeline.py split - see
backend/irdp/__init__.py's own "Layout" note for why IT split): IRDP split
because it had 5 genuinely separate concerns, each wanting its own
ABC+fake+real triple (a live event *source*, a checkpoint *store*, a
normalization *ruleset*, a *writer*, an *orchestrator*). This task has one
concern - adapt RawEvents into the windowing contract, then score - with no
ABC and no live-vs-fake split to make (the "live" dependency here,
models/registry/v4/, is a static file loaded read-only, not a network
resource needing a fake/real pair), so one file matches the actual shape of
the problem instead of manufacturing structure it doesn't need.
"""

from __future__ import annotations

import logging
import os
from datetime import datetime
from functools import lru_cache
from pathlib import Path, PurePosixPath
from typing import Any, Dict, List, Optional, Sequence, Tuple

import re

import joblib
import pandas as pd
import pandera.pandas as pa
import polars as pl

from backend.irdp.event_source import RawEvent
from backend.irdp.normalize import _infer_tier1_event_type
from pipeline.features.event_categories import FILE_ACCESS, FILE_DELETE, FILE_MODIFY
from pipeline.features.schema import validate_live_features
from pipeline.features.windowing import build_feature_windows
from pipeline.training.dataset import FEATURE_COLUMNS, to_feature_matrix
from pipeline.training.model import DEFAULT_THRESHOLD, ensemble_proba

log = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Registry / windowing constants
# ---------------------------------------------------------------------------

MODEL_VERSION = "v5"
"""Matches models/registry/v5/metadata.json's own "version" field. In this
project's convention the registry directory name IS the version string - not
a separately tracked value that could drift from it.

v4 -> v5 (2026-11-01, planning/model-methodology-review-progress.md): adds
fleet_siem_file_activity to the training pool and 2 new features
(new_extension_rate/distinct_paths_touched, pipeline/training/dataset.FEATURE_COLUMNS
8 -> 10) needed to do that safely - see that doc for the full real-data investigation
and the real, measured numbers behind this change."""

REGISTRY_DIR = Path(__file__).resolve().parent.parent / "models" / "registry" / MODEL_VERSION

WINDOW_SEC = 30
"""Matches every offline Tier-1 loader's default (pipeline/features/
windowing.py) and IRDP's own CORRELATION_WINDOW_SECONDS (backend/irdp/
normalize.py) - this project's one shared definition of "the same incident's
time window," reused here rather than re-picked."""

SOURCE_DATASET = "live_airdr"
"""`source_dataset` tag for live-scored windows - distinguishes them from
every offline Tier-1 parquet's own name (elfen/lifecycle/en2025/...) in any
downstream table that might ever pool rows from both."""


def _parse_ts(ts: str) -> datetime:
    r"""Mirrors backend/irdp/normalize.py's own private `_parse_ts`
    exactly (deliberately duplicated rather than imported - this module's
    instructions explicitly authorize importing `_infer_tier1_event_type`
    from that module, not every private symbol in it; this function is
    small enough that duplicating it is cheaper and less coupling-prone
    than a second private cross-module import).

    Real bug found and fixed live on `airdr-detect` (2026-09-30, Python
    3.10) - found independently duplicated in both copies: real Wazuh
    timestamps carry a colonless UTC offset (`...+0000`), which
    `datetime.fromisoformat()` only accepts from Python 3.11 onward. This
    repo's own dev venv runs 3.14 (lenient), which is exactly why neither
    copy's tests caught this - the real deployment target is 3.10. Fixed
    identically in both files: insert the missing colon before parsing.

    Second real bug, found live 2026-11-18 (airdr-ml, Faust pipeline):
    real Falco timestamps carry nanosecond-precision fractional seconds
    (9 digits, e.g. `.972354375`) - `datetime.fromisoformat()` on Python
    3.10 only accepts exactly 0, 3, or 6 fractional digits, so every real
    Falco-sourced window crashed `score_window()` with "Invalid isoformat
    string", taking the whole faust-app container down and restarting it
    (confirmed live: every synthetic test this session used simple
    millisecond timestamps, which is why this never surfaced until real
    ambient Falco traffic flowed through for the first time). Truncate to
    microsecond precision before parsing - this pipeline's own windowing
    only needs millisecond-scale resolution, so the precision lost here
    is not meaningful.

    Third real bug, found live 2026-12-02 ("check the stack is actually
    live" investigation): the fix above only ever matched 7+ digit
    fractions (`\d{6}\d+` requires at least one digit AFTER the 6 it
    captures) - it silently passed through any OTHER non-standard digit
    count untouched. A real Falco timestamp with a 5-digit fraction
    (`.53581`, confirmed live: `'2026-12-02T21:19:24.53581+00:00'`) still
    crashed `datetime.fromisoformat()` on Python 3.10 the exact same way,
    taking the faust-app container down again (RestartCount=2 on the live
    container at the time this was found) - Python 3.10 accepts only
    exactly 0, 3, or 6 fractional digits, and 1/2/4/5 digits were never
    covered by the first fix. Replaced with a pad-or-truncate to exactly
    6 digits (microseconds) for ANY fractional digit count, 1 or more -
    strictly more general than (and replaces) the truncate-only regex
    above, so no fractional-digit count can reach this function unhandled
    again."""
    ts = ts.replace("Z", "+00:00")
    ts = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", ts)
    ts = re.sub(r"\.(\d+)", lambda m: "." + (m.group(1) + "000000")[:6], ts)
    return datetime.fromisoformat(ts)


def _extension_of(file_path: Optional[str]) -> Optional[str]:
    """Lower-cased extension incl. leading '.', or None - matches
    windowing.py's caller-contract wording for `extension` exactly.
    `PurePosixPath`, not `Path`: auditd-reported paths are always POSIX
    (this pipeline's real target is Linux - see planning/pathpredict-spec.md
    §7's own note that the production host is Ubuntu Server), so parsing
    them with the host OS's path flavor would be wrong on a non-POSIX dev
    machine."""
    if not file_path:
        return None
    suffix = PurePosixPath(file_path).suffix
    return suffix.lower() or None


_WINDOWING_SCHEMA = {
    "sample_id": pl.Utf8,
    "process_id": pl.Int64,
    "t_seconds": pl.Float64,
    "event_type": pl.Utf8,
    "extension": pl.Utf8,
    "file_path": pl.Utf8,
    "is_write": pl.Boolean,
    "is_read": pl.Boolean,
    "is_rename": pl.Boolean,
    "entropy_bits": pl.Float64,
    "label": pl.Utf8,
    "label_type": pl.Utf8,
    "label_confidence": pl.Float64,
    "family": pl.Utf8,
}
"""Exactly pipeline/features/windowing.py's "Caller contract" column list and
dtypes (see that module's docstring) - the schema every offline Tier-1
loader also produces before calling `build_feature_windows`."""


# ---------------------------------------------------------------------------
# Step 1: RawEvents -> windowing.py's caller-contract DataFrame
# ---------------------------------------------------------------------------


def build_windowing_frame(events: Sequence[RawEvent]) -> pl.DataFrame:
    """Builds the exact DataFrame shape `build_feature_windows()` requires,
    directly from live IRDP `RawEvent`s - no live infra, `events` is a plain
    already-fetched list (possibly spanning several hosts/processes at once;
    each entity's own windows come out independent of every other entity's,
    same as a mixed offline parquet already does).

    Column-by-column mapping (each a judgment call this adapter owns, same
    disclosure discipline as backend/irdp/normalize.py's Corrections 1/2):

      sample_id    = raw.host_id (this pipeline's "sample" is one live host -
                     the same role ELFEN's per-sample-hash sample_id plays
                     offline: the entity that owns a process).
      process_id   = raw.process_id, unchanged (already numeric or None; a
                     None group is still a valid, distinct group per
                     windowing.py's own contract note).
      t_seconds    = raw.timestamp parsed, then made relative to this row's
                     OWN (sample_id, process_id) group's earliest parsed
                     timestamp - matching windowing.py's documented design
                     rationale (per-entity relative time, never a fabricated
                     shared absolute clock) directly in this adapter, rather
                     than passing raw absolute epoch seconds and relying on
                     `build_feature_windows`'s internal `_t_min` subtraction
                     to redo the same job a second time.
      event_type   = `_infer_tier1_event_type(raw)` - IRDP's own already-
                     established mapping (backend/irdp/normalize.py),
                     imported and reused, never redone here.
      extension    = `_extension_of(raw.file_path)`.
      file_path    = raw.file_path, unchanged - added 2026-11-01
                     (planning/model-methodology-review-progress.md) once
                     `distinct_paths_touched` made this a required
                     windowing.py input, not just `extension` derived from
                     it.
      is_write/is_read/is_rename = directly from `raw.auditd_syscall`
                     ("write"/"read"/"rename" respectively) - already
                     resolved by event_source.py, no further classification
                     needed.
      entropy_bits = None for every row: live IRDP has no byte-level entropy
                     capture yet (auditd/Wazuh report file metadata, not file
                     contents) - an all-null column, exactly matching
                     windowing.py's documented convention for sources with no
                     byte content at all (e.g. Lifecycle's 100%-null case),
                     never a fabricated placeholder value.
      label/label_type/label_confidence/family = None: confirmed by reading
                     `build_feature_windows`'s body (pipeline/features/
                     windowing.py) that these are only ever read via
                     `.first()` / `.mode().first()` in the group_by
                     aggregation - never used in any feature-VALUE
                     computation (file_mod_rate, write_read_ratio, etc. never
                     reference them). They're training-only provenance
                     columns `build_feature_windows` needs present, and live
                     inference has no ground truth to put there.
    """
    if not events:
        return pl.DataFrame(schema=_WINDOWING_SCHEMA)

    parsed = [_parse_ts(e.timestamp) for e in events]
    group_min: Dict[Tuple[str, Optional[int]], datetime] = {}
    for e, ts in zip(events, parsed):
        key = (e.host_id, e.process_id)
        if key not in group_min or ts < group_min[key]:
            group_min[key] = ts

    rows = []
    for e, ts in zip(events, parsed):
        key = (e.host_id, e.process_id)
        t_seconds = (ts - group_min[key]).total_seconds()
        syscall = e.auditd_syscall
        rows.append(
            {
                "sample_id": e.host_id,
                "process_id": e.process_id,
                "t_seconds": t_seconds,
                "event_type": _infer_tier1_event_type(e),
                "extension": _extension_of(e.file_path),
                "file_path": e.file_path,
                "is_write": syscall == "write",
                "is_read": syscall == "read",
                "is_rename": syscall == "rename",
                "entropy_bits": None,
                "label": None,
                "label_type": None,
                "label_confidence": None,
                "family": None,
            }
        )

    return pl.DataFrame(rows, schema=_WINDOWING_SCHEMA)


_IDENTITY_SCHEMA = {
    "sample_id": pl.Utf8,
    "process_id": pl.Int64,
    "window_index": pl.Int64,
    "process_name": pl.Utf8,
    "user_id": pl.Utf8,
    "window_start_at": pl.Utf8,
}


def _first_identity_by_window(events: Sequence[RawEvent], *, window_sec: int) -> pl.DataFrame:
    """Live-path-only companion to `build_windowing_frame`/
    `build_feature_windows`: recomputes the SAME (sample_id, process_id,
    window_index) bucketing `pipeline.features.windowing.
    build_feature_windows` uses (`window_index = floor(t_seconds /
    window_sec)`, `t_seconds` relative to each (host_id, process_id)
    group's own earliest event - see `build_windowing_frame`'s own
    docstring for why relative, not absolute) so a real, human-readable
    `process_name`/`user_id`/`window_start_at` can be attached to each
    window WITHOUT touching windowing.py itself (shared by every offline
    Tier-1 training source - these columns are for live dashboard
    attribution only, never for model training, so they stay entirely out
    of that shared path and out of the Tier-1 feature_vector_schema).

    Real dashboard gap, found live 2026-10-29: ResponsePage.tsx's "Process"
    field was showing the bare host_id (risk_fusion.py's own `entity`
    fallback, used when `process_id` is None) because this module never
    carried `RawEvent.process_name`/`.user_id` (both real fields - `exe`/
    `auid` off the underlying auditd record, see event_source.py's
    `RawEvent` docstring) past this windowing step at all - confirmed by
    reading `RealWazuhEventSource`'s own field mapping, not assumed.

    `window_start_at` (real gap found 2026-11-07, user-reported: the Alerts
    dashboard's Timestamp column shows `ActionRecord.created_at` - when ARM
    processed the trigger - not when the underlying file activity actually
    happened; for the ML path those can differ by up to IRDP's own poll
    interval). This is deliberately NOT "process start time": auditd's
    SYSCALL record carries no process-start-time field at all (that would
    need a `/proc/<pid>/stat` read at capture time, which this pipeline
    never does and which no event_source.py field claims to provide) - a
    field with that name would be fabricated. What genuinely exists is the
    real auditd/Wazuh event timestamp (`RawEvent.timestamp`) of the
    EARLIEST raw event in this window - the moment this window's activity
    was first actually observed on the target, which is the honest, closest
    available proxy. `RawEvent.timestamp` is already a zero-padded ISO-8601
    UTC string (see its own docstring), so plain string min() sorts
    correctly without re-parsing.

    Returns one row per (sample_id, process_id, window_index) with the
    FIRST non-null `process_name`/`user_id` and the MINIMUM `timestamp`
    seen among that window's own raw events - same "first observed value"
    provenance convention `build_feature_windows` already uses for
    `label`/`label_type`."""
    if not events:
        return pl.DataFrame(schema=_IDENTITY_SCHEMA)

    parsed = [_parse_ts(e.timestamp) for e in events]
    group_min: Dict[Tuple[str, Optional[int]], datetime] = {}
    for e, ts in zip(events, parsed):
        key = (e.host_id, e.process_id)
        if key not in group_min or ts < group_min[key]:
            group_min[key] = ts

    rows = []
    for e, ts in zip(events, parsed):
        key = (e.host_id, e.process_id)
        t_seconds = (ts - group_min[key]).total_seconds()
        rows.append(
            {
                "sample_id": e.host_id,
                "process_id": e.process_id,
                "window_index": int(t_seconds // window_sec),
                "process_name": e.process_name,
                "user_id": e.user_id,
                "window_start_at": e.timestamp,
            }
        )

    df = pl.DataFrame(rows, schema=_IDENTITY_SCHEMA)
    return df.group_by(["sample_id", "process_id", "window_index"]).agg(
        [
            pl.col("process_name").drop_nulls().first().alias("process_name"),
            pl.col("user_id").drop_nulls().first().alias("user_id"),
            pl.col("window_start_at").drop_nulls().min().alias("window_start_at"),
        ]
    )


# ---------------------------------------------------------------------------
# Step 2: windowing.py's build_feature_windows(), reused directly
# ---------------------------------------------------------------------------


def build_live_windows(events: Sequence[RawEvent], *, window_sec: int = WINDOW_SEC) -> pl.DataFrame:
    """`build_windowing_frame` -> `pipeline.features.windowing.
    build_feature_windows` (imported, not reimplemented) with
    `source_dataset=SOURCE_DATASET`, `training_eligible=False` - matching how
    validation-only offline sources (e.g. Linux-APT-2024, see pipeline/
    training/dataset.py) are marked: live-scored windows must never be
    pooled into a future retrain by accident.

    Left-joins on `process_name`/`user_id` (see `_first_identity_by_window`)
    for live dashboard attribution - bonus columns, not part of the Tier-1
    feature-vector contract; `score_windows()` only ever reads them if
    present, so scoring an offline Tier-1 parquet (which never has them)
    is unaffected."""
    frame = build_windowing_frame(events)
    windows = build_feature_windows(
        frame,
        window_sec=window_sec,
        source_dataset=SOURCE_DATASET,
        training_eligible=False,
    )
    identity = _first_identity_by_window(events, window_sec=window_sec)
    return windows.join(identity, on=["sample_id", "process_id", "window_index"], how="left")


# ---------------------------------------------------------------------------
# Step 3: load the real v4 model + score
# ---------------------------------------------------------------------------


# Added after a real live crash (2026-12-02, "check the stack is actually
# live" investigation): score_windows() used to call _load_models()/
# ensemble_proba() unconditionally, with no try/except. A real model
# failure (or, before this flag existed, no way to deliberately take ML
# offline for a comparison test) propagated straight up through
# score_window() in ml_pipeline/faust_app/app.py uncaught, crashing the
# WHOLE Faust worker's window-cleanup service - confirmed live, a
# different root cause (an unrelated _parse_ts isoformat edge case) but
# the exact same unguarded-model-call shape. backend/risk_fusion.py's own
# fuse() already documents that `ml_detection["anomaly_score"]` may be
# "absent or None to represent 'no ML signal available for this entity'"
# (the corroboration table's 3rd row) - Risk Fusion was already built to
# degrade gracefully; ml_scoring.py just never had a path that produced
# that shape instead of crashing. Same env-var-flag convention as
# backend/arm.py's own _fast_freeze_enabled(): read fresh on every call
# (not cached at import time) so a test can monkeypatch os.environ without
# reimporting this module - a real operator still needs a normal service
# restart (the Faust worker's own EnvironmentFile=) to change this live.
def _ml_disabled() -> bool:
    return os.environ.get("AIRDR_ML_DISABLED", "0") == "1"


@lru_cache(maxsize=1)
def _load_models(registry_dir: str = str(REGISTRY_DIR)) -> Tuple[Any, Any]:
    """Loads the real rf_model.joblib/xgb_model.joblib from the v4 registry,
    read-only (task scope: never retrain/re-evaluate/touch anything under
    models/ or pipeline/training/ - this only ever calls `joblib.load`).
    Cached (one process, one registry dir): rf_model.joblib alone is ~13MB,
    and it's immutable for the lifetime of this process, so re-reading it
    from disk on every scored batch would be pure waste, not a real safety
    margin."""
    d = Path(registry_dir)
    rf = joblib.load(d / "rf_model.joblib")
    xgb = joblib.load(d / "xgb_model.joblib")
    return rf, xgb


def confidence_level_for(anomaly_score: float, *, threshold: float = DEFAULT_THRESHOLD) -> str:
    """confidence_level banding - a judgment call, NOT SDD-given. Confirmed
    directly (planning/irdp-pipeline-spec.md's SDD Data Dictionary
    cross-check): `confidence_level` is typed only as a bare `keyword`
    everywhere in the SDD's §5.2 dictionary - no value vocabulary is defined
    for it anywhere. This reuses the vocabulary the SDD/task-breakdown.md DO
    establish elsewhere in this same dictionary for the sibling `severity`
    field - low/medium/high/critical - rather than inventing a new one, and
    bands by DISTANCE from the decision threshold rather than the raw score
    directly: a score far from the threshold in EITHER direction (confidently
    benign or confidently ransomware) should read as high-confidence, not
    just a numerically high raw score.

    Bands (symmetric around `threshold`; tunable - same disclosed-guess
    caveat as PathPredict's DEFAULT_DECAY or IRDP's 2-tier severity rule, no
    real live-incident data exists yet to fit these precisely):
        distance >= 0.30 -> "critical"
        distance >= 0.20 -> "high"
        distance >= 0.10 -> "medium"
        else             -> "low"
    """
    distance = abs(anomaly_score - threshold)
    if distance >= 0.30:
        return "critical"
    if distance >= 0.20:
        return "high"
    if distance >= 0.10:
        return "medium"
    return "low"


def predicted_label_for(anomaly_score: float, *, threshold: float = DEFAULT_THRESHOLD) -> str:
    """"ransomware" | "benign" - matches the trained model's OWN training
    label vocabulary exactly (pipeline/training/dataset.py's `to_label`:
    1="ransomware", 0="benign"; pipeline/training/model.py's own docstring
    calls the positive class "ransomware" throughout). The SDD leaves
    `predicted_label` completely undefined (planning/irdp-pipeline-spec.md's
    cross-check: it's the one field in this entire index with no type OR
    vocabulary given anywhere in the SDD), so this reuses the model's own
    real label ontology rather than inventing a third pair of strings
    ("malicious"/"benign") that appear nowhere else in this project."""
    return "ransomware" if anomaly_score >= threshold else "benign"


_FILE_BEHAVIOR_MASK = FILE_ACCESS | FILE_MODIFY | FILE_DELETE


def _has_file_behavior_signal(row: Dict[str, Any]) -> bool:
    """True iff this window carries at least one real file-behavior signal:
    any of `event_mask`'s FILE_ACCESS/FILE_MODIFY/FILE_DELETE bits, a
    nonzero `file_mod_rate`, a nonzero `rename_rate`, or at least one
    unique extension touched.

    Added after a real production false positive (action_id
    9fdda1f7f651b482, 2026-10-29): a window with event_mask=6144
    (AUTH(1<<11) + ANOMALY_OTHER(1<<12) only - see
    pipeline/features/event_categories.py - zero FILE_* bits), n_events=3,
    and every other feature at 0/null scored anomaly_score=0.756 (>=
    DEFAULT_THRESHOLD=0.65) from the real v4 ensemble and auto-triggered
    PB-02 - almost certainly routine SSH-login telemetry (Semaphore's own
    orchestration traffic against the monitored host), not ransomware.
    This is a KNOWN, already-documented model behavior, not a surprise
    found just now: `test_busy_vs_quiet_real_model_behavior` in
    test_ml_scoring.py already measured a "quiet" (no-file-touch,
    ANOMALY_OTHER-only) window scoring 0.65-0.75 against this exact model -
    above threshold - and documented it as a real tree-ensemble artifact
    of the narrow live feature sub-space, not a bug in this adapter. The
    model itself is NOT retrained or touched here (out of scope, and
    riskier than a disclosed, narrow sanity gate); this only prevents a
    "ransomware" verdict with zero real file-behavior evidence from
    reaching ARM's auto-execute path."""
    event_mask = row.get("event_mask") or 0
    if event_mask & _FILE_BEHAVIOR_MASK:
        return True
    if (row.get("file_mod_rate") or 0) > 0:
        return True
    if (row.get("rename_rate") or 0) > 0:
        return True
    if (row.get("unique_extensions_touched") or 0) > 0:
        return True
    return False


def score_windows(windows: pl.DataFrame, *, threshold: float = DEFAULT_THRESHOLD) -> List[Dict[str, Any]]:
    """Scores an already-built windowed-feature DataFrame (e.g.
    `build_live_windows`'s output - or any offline Tier-1 parquet, this
    function doesn't care where the rows came from as long as they carry the
    SDD Table 5.1a feature columns plus sample_id/process_id/window_index)
    against the real v4 ensemble, returning one
    ai-rdr-ml-detections-*-shaped dict per row.

    Feature extraction reuses `pipeline.training.dataset.to_feature_matrix`
    (the exact Float64/NaN-preserving cast the model was actually trained
    against) rather than a local reimplementation - a live window's
    `entropy_score`/`encryption_rate` will usually be null (no byte-level
    entropy capture live yet, see `build_windowing_frame`), and
    `to_feature_matrix`'s NaN-preserving behavior is exactly what RF/
    XGBoost's native missing-value handling expects, matching how every
    already-null-heavy offline source (Lifecycle: 100% null, ELFEN: 84.7%
    null) is already scored.

    Post-model sanity gate (see `_has_file_behavior_signal`'s own
    docstring for the real incident this fixes): when the raw model says
    "ransomware" for a window with NO real file-behavior signal at all,
    this overrides `predicted_label` to "benign" and caps `anomaly_score`
    just under `threshold` (so `fuse()`'s own `ml_above_threshold` check
    correctly falls through to "low" - fuse()'s own corroboration table is
    never touched) - the real, uncapped model output is preserved under
    `raw_model_anomaly_score` so nothing is silently lost for audit/
    dataset-capture purposes, and `label_override_reason` is set so this
    is visible, not silent. Both extra keys are omitted entirely (never
    present-as-None) on every row that wasn't overridden, matching this
    module's own `m2`-omission convention in backend/irdp/pipeline.py.

    ML-disabled / model-unavailable fallback (`_ml_disabled()`'s own
    comment has the full incident): when `AIRDR_ML_DISABLED=1`, or when
    `_load_models()`/`ensemble_proba()` itself raises, this still returns
    one row per window - never an empty list, and never a crash - with
    `anomaly_score: None`, `predicted_label: "unknown"`,
    `confidence_level: "unavailable"`, and `ml_unavailable_reason` set
    (`"disabled_by_flag"` or `"model_error: <str(exc)>"`). Every other
    field (host_id/process_id/window_index/the raw feature columns) is
    identical either way, since none of them depend on the model at all.
    This is deliberately the exact shape `backend/risk_fusion.py`'s
    `fuse()` already documents as its own 3rd corroboration-table row -
    rule-based signals (threat-intel/honeyfile/burst) still flow through
    `fuse()` normally on this path, they just can never reach the
    `ml_above_threshold`-gated tiers on their own (same corroboration
    requirement that already applies when a real model scores a window
    low).
    """
    if windows.is_empty():
        return []

    cols = FEATURE_COLUMNS + ["sample_id", "process_id", "window_index"]
    pdf = windows.select(cols).to_pandas()
    has_identity_cols = {"process_name", "user_id", "window_start_at"}.issubset(windows.columns)
    identity_pdf = (
        windows.select(["process_name", "user_id", "window_start_at"]).to_pandas() if has_identity_cols else None
    )

    # Task UT-ML-02 / "wire score_windows() to validate its input too" - the
    # real model input-schema validation this live path was missing
    # entirely (see pipeline/features/schema.py's live_feature_vector_schema
    # for why the full, offline-training `feature_vector_schema` cannot be
    # reused here unchanged). A validation failure must never crash this
    # whole poll cycle over one malformed window (AVAIL-1.x degraded-mode
    # convention, same as every other integration in this live pipeline) -
    # the real offending row(s) are already logged in full detail inside
    # validate_live_features() itself; here, just drop them and keep
    # scoring every other, valid window in this same batch.
    try:
        pdf = validate_live_features(pdf)
    except pa.errors.SchemaErrors as exc:
        bad_indices = sorted(set(int(i) for i in exc.failure_cases["index"].dropna()))
        log.error(
            "score_windows() dropping %d malformed window(s) out of %d (row indices %s) - see the preceding validation-error log line for the real field/value detail",
            len(bad_indices),
            len(pdf),
            bad_indices,
        )
        pdf = pdf.drop(index=bad_indices).reset_index(drop=True)
        if identity_pdf is not None:
            identity_pdf = identity_pdf.drop(index=bad_indices).reset_index(drop=True)
        if pdf.empty:
            return []

    X = to_feature_matrix(pdf)

    scores: Optional[Sequence[float]] = None
    ml_unavailable_reason: Optional[str] = None
    if _ml_disabled():
        ml_unavailable_reason = "disabled_by_flag"
    else:
        try:
            rf, xgb = _load_models()
            scores = ensemble_proba(rf, xgb, X)
        except Exception as exc:  # noqa: BLE001 - deliberately broad, see _ml_disabled()'s own comment: ANY model failure must degrade, not crash the whole Faust worker
            log.error(
                "score_windows() ML model unavailable (%s) - falling back to rule-based-only scoring for this batch (%d window(s))",
                exc,
                len(pdf),
            )
            ml_unavailable_reason = f"model_error: {exc}"

    results: List[Dict[str, Any]] = []
    for i in range(len(pdf)):
        if scores is not None:
            anomaly_score: Optional[float] = float(scores[i])
            predicted_label = predicted_label_for(anomaly_score, threshold=threshold)
            confidence_level = confidence_level_for(anomaly_score, threshold=threshold)
        else:
            anomaly_score = None
            predicted_label = "unknown"
            confidence_level = "unavailable"
        encryption_rate = pdf.iloc[i]["encryption_rate"]
        file_mod_rate = pdf.iloc[i]["file_mod_rate"]
        process_id = pdf.iloc[i]["process_id"]

        def _nullable_float(col: str) -> Optional[float]:
            v = pdf.iloc[i][col]
            return None if pd.isna(v) else float(v)

        results.append(
            {
                "model_version": MODEL_VERSION,
                "feature_window_seconds": WINDOW_SEC,
                "encryption_rate": None if pd.isna(encryption_rate) else float(encryption_rate),
                "anomaly_score": anomaly_score,
                "predicted_label": predicted_label,
                "confidence_level": confidence_level,
                # Denormalized entity/window identifiers - not in the SDD's
                # abbreviated primary-fields list for this index either (see
                # module docstring), added for the same reason backend/irdp/
                # normalize.py's to_normalized_event_doc adds @timestamp/
                # event_mask beyond ITS abbreviated list: a per-entity
                # detection with no entity/window identifier attached is
                # useless to any downstream consumer (ARM, Risk Fusion).
                "host_id": pdf.iloc[i]["sample_id"],
                "process_id": None if pd.isna(process_id) else int(process_id),
                "window_index": int(pdf.iloc[i]["window_index"]),
                # file_mod_rate (files/minute - pipeline/features/windowing.py's
                # `_n_filemod / minutes`) - already computed in `windows` as a
                # model input feature, but previously dropped before this
                # ai-rdr-ml-detections-*-shaped dict was returned. Same
                # denormalization rationale as host_id/process_id/window_index
                # just above: PathPredict (backend/pathpredict.py's
                # eta_seconds()/build_prediction()) is now exactly the kind of
                # downstream consumer that needs this entity's own windowed
                # rate directly, not re-derived.
                "file_mod_rate": None if pd.isna(file_mod_rate) else float(file_mod_rate),
                # The REMAINING FEATURE_COLUMNS (task "human-feedback
                # training loop", 2026-10-15) - previously computed as
                # model inputs but dropped before this dict was returned,
                # same as file_mod_rate used to be. Needed so a later
                # human approve/deny decision on the ARM trigger this
                # detection produces can be exported as a COMPLETE
                # training row (pipeline/features/live_airdr_human_
                # feedback.py), not a partial one missing half of
                # pipeline.training.dataset.FEATURE_COLUMNS.
                "n_events": int(pdf.iloc[i]["n_events"]),
                "write_read_ratio": _nullable_float("write_read_ratio"),
                "rename_rate": _nullable_float("rename_rate"),
                "unique_extensions_touched": int(pdf.iloc[i]["unique_extensions_touched"]),
                "event_mask": int(pdf.iloc[i]["event_mask"]),
                "entropy_score": _nullable_float("entropy_score"),
                # v5 (2026-11-01, planning/model-methodology-review-progress.md) -
                # same "complete FEATURE_COLUMNS, not half of it" reasoning as the
                # block above. Both real (never null) for this live path -
                # build_live_windows() computes them fresh from the same raw events
                # every other feature here comes from, unlike the 5 offline sources
                # that need dataset.py's imputed backfill.
                "new_extension_rate": _nullable_float("new_extension_rate"),
                "distinct_paths_touched": int(pdf.iloc[i]["distinct_paths_touched"]),
            }
        )
        row_result = results[-1]
        if ml_unavailable_reason is not None:
            row_result["ml_unavailable_reason"] = ml_unavailable_reason

        # Live dashboard attribution only (see build_live_windows()'s own
        # docstring) - omitted entirely, not present-as-None, when this
        # window's identity couldn't be resolved (e.g. every raw event in
        # it had a null process_name/user_id) or when scoring an offline
        # Tier-1 parquet that never carries these columns at all.
        if identity_pdf is not None:
            identity_row = identity_pdf.iloc[i]
            if not pd.isna(identity_row["process_name"]):
                row_result["process_name"] = identity_row["process_name"]
            if not pd.isna(identity_row["user_id"]):
                row_result["user_id"] = identity_row["user_id"]
            # window_start_at (real gap found 2026-11-07, user-reported) -
            # the real auditd/Wazuh timestamp of this window's EARLIEST
            # observed event, honest proxy for "when this activity actually
            # started" since auditd carries no true process-start-time
            # field (see _first_identity_by_window's own docstring).
            # Omitted, not present-as-None, under the same conditions as
            # process_name/user_id above.
            if not pd.isna(identity_row["window_start_at"]):
                row_result["window_start_at"] = identity_row["window_start_at"]

        # Post-model sanity gate - see score_windows()'s own docstring and
        # _has_file_behavior_signal()'s docstring for the real incident
        # this fixes. Only ever narrows a "ransomware" verdict to "benign";
        # never touches a window the model already called "benign".
        if row_result["predicted_label"] == "ransomware" and not _has_file_behavior_signal(row_result):
            row_result["raw_model_anomaly_score"] = row_result["anomaly_score"]
            row_result["anomaly_score"] = threshold - 1e-6
            row_result["predicted_label"] = "benign"
            row_result["label_override_reason"] = "no_file_behavior_signal"
    return results


def score_events(
    events: Sequence[RawEvent],
    *,
    window_sec: int = WINDOW_SEC,
    threshold: float = DEFAULT_THRESHOLD,
) -> List[Dict[str, Any]]:
    """The full adapter, end to end: RawEvents -> windowing-contract frame ->
    real `build_feature_windows()` -> real v4 model score -> one
    ai-rdr-ml-detections-*-shaped dict per (host, process, window). This is
    the one function a later live-wiring phase should call; every other
    function in this module is exposed so each stage can be tested (and
    reused) independently."""
    windows = build_live_windows(events, window_sec=window_sec)
    return score_windows(windows, threshold=threshold)
