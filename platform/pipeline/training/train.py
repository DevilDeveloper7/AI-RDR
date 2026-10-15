"""Task 3.3 entry point (extended by the LID-DS integration task, then by the
class-imbalance-fix task, then by the fleet-siem-benign-data Phase 4 task):
`python -m pipeline.training.train`.

Loads the 3 original training-eligible windowed feature parquets plus the LID-DS
2019/2021 benign rows plus fleet_siem_homelab's benign rows, holds out a per-source test
split, trains the SDD §6.2.5 RF/XGBoost ensemble with class-imbalance-aware weighting,
evaluates overall and per-source, runs the trained ensemble against **two independent**
validation-only sources as pure false-positive checks — Linux-APT-2024 (Wazuh-alert-driven
APT/generic-intrusion telemetry) and the LID-DS exploit recordings (real CVE exploits
against real services) — reported **separately, never averaged**, per
planning/lid-ds-integration-progress.md's explicit instruction (they are different
attack categories and a combined number would hide which one the model struggles with).

Class-imbalance fix (planning/class-imbalance-fix-progress.md — read before touching
this module): the LID-DS integration retrain (v2) flipped the pooled training set's
class ratio from 85.9% ransomware-majority (v1) to 16.5% ransomware-minority (v2)
because LID-DS's 79,198 real benign training windows outnumber the original 3 sources'
23,544 rows nearly 3.4x. Both `model.py` class-imbalance mechanisms
(`compute_scale_pos_weight`, RF's `class_weight="balanced"`) reacted uncapped to that
flip and made Linux-APT-2024's FPR *worse* (98.38% -> 100.00%), not better. The fix
bounds LID-DS's benign share of the pooled training pool via `dataset.subsample_lidds_benign`
*before* either weighting mechanism ever sees the row counts, rather than patching either
mechanism individually. v3 swept `CANDIDATE_LIDDS_BENIGN_SHARES` and picked
`CHOSEN_LIDDS_BENIGN_SHARE=0.01` (see `models/SUMMARY.md`'s "Class-Imbalance Fix Retrain
(v3)" section for the full table and justification) — that choice is **not re-litigated
here**, it's applied as a fixed first step before fleet_siem_homelab ever enters the pool.

fleet-siem-benign-data Phase 4 (planning/fleet-siem-benign-data-progress.md — read before
touching this module): extends the exact same upstream-subsampling methodology to
`fleet_siem_homelab`, the new Tier-1 benign source added in Phase 3 (1,435,285 real,
pure-PROCESS_SPAWN windows — ~14.5x LID-DS's own raw 79,198 benign rows, and large enough
that its raw/unbounded share of the pool would be even more extreme than LID-DS's v2
regression). `run_one()` now applies `subsample_lidds_benign` at the already-fixed 1% share
*first*, then `subsample_fleet_siem_benign` at whatever share this run is sweeping, so
fleet_siem_homelab's share is always computed against the LID-DS-fixed pool, never the raw
one.

**A real live-detection regression was found and is now a permanent, tracked part of this
sweep** (not caught by any of the 6 offline metrics above): a first attempt picked 5%
fleet_siem_homelab share purely from those 6 offline metrics, which looked like a clean win
(Linux-APT-2024 FPR 91.23% -> 18.33%, EN2025/Lifecycle barely moved) - but
`backend/tests/test_ml_scoring.py::test_busy_vs_quiet_real_model_behavior` caught that the
*same* 5%-share model had collapsed its ability to tell a real ransomware-shaped write burst
apart from quiet activity specifically in the narrow feature sub-space live auditd telemetry
can ever produce (no byte-level entropy, `event_mask` limited to simple single-bit FILE_
ACCESS/MODIFY/DELETE/ANOMALY_OTHER combinations - unlike the offline Tier-1 sources, several
of which DO carry real entropy data). `fleet_siem_homelab` is 100% null-entropy + a single
simple `event_mask` bit (PROCESS_SPAWN) + benign; at high enough share the ensemble
overgeneralizes "null-entropy + simple single-bit event_mask -> benign" onto *every* simple
single-bit pattern, including real write bursts - exactly the live-production shape this
model actually has to score. None of the 6 offline metrics (all evaluated against sources
that mostly DO carry entropy) can see this regression at all.

`evaluate_live_telemetry_sensitivity()` below builds the same small set of synthetic,
no-entropy/single-event_mask-bit feature vectors `test_busy_vs_quiet_real_model_behavior`
uses (a "busy" write burst, a "quiet" no-file-touch case, and a 12-shape write-burst grid
varying `n_events`/`file_mod_rate`), scores them against the candidate ensemble directly, and
reports `live_busy_score`/`live_quiet_score`/`live_gap`/`live_burst_mean`/`live_burst_min` -
now tracked alongside the 6 offline metrics for every sweep candidate, specifically so a
future retrain can't win on offline metrics while blindly regressing exactly the feature
subspace production actually scores.

This module runs a sweep over candidate fleet_siem_homelab target shares
(`CANDIDATE_FLEET_SIEM_BENIGN_SHARES`, the same share values v3's own sweep used, for direct
comparability), prints every tracked metric per candidate (the 6 offline ones plus the 5
live-telemetry-sensitivity ones), then does one final full run at
`CHOSEN_FLEET_SIEM_BENIGN_SHARE` (picked after inspecting the sweep, with the live-sensitivity
numbers as a hard constraint, not an afterthought - see `models/registry/v4/metadata.json`
for the full table and justification) that actually saves to the registry as a new version.

Every number this prints is also what the saved metadata is written from — nothing is
estimated separately from what this script actually measured.
"""

from __future__ import annotations

import json

import numpy as np
import pandas as pd

from pipeline.training import dataset, model
from pipeline.training.registry import ModelRegistry

WINDOW_SEC = 30  # matches pipeline/features/windowing.py's default, used by all 4 sources

# v3's already-chosen, fixed LID-DS benign share (see models/SUMMARY.md's
# "Class-Imbalance Fix Retrain (v3)" section for the full sweep/justification) — applied
# as a constant first step in every run_one() call below, never re-swept here.
CHOSEN_LIDDS_BENIGN_SHARE = 0.01

# Candidate target shares of the (LID-DS-fixed) pooled training set that fleet_siem_homelab
# benign rows are subsampled down to, from its raw/unbounded ~98.4% (1,435,285 rows against
# a ~23,782-row LID-DS-fixed pool). v3's own CANDIDATE_LIDDS_BENIGN_SHARES values (0.01-0.50)
# are kept for comparability, plus a finer low-end grid (0.001-0.015) added after the
# live-telemetry-sensitivity cliff (see CHOSEN_FLEET_SIEM_BENIGN_SHARE's comment below) was
# found to sit between 1.0% and 1.5% - too narrow a gap for the original 9-candidate grid to
# have ever located on its own.
CANDIDATE_FLEET_SIEM_BENIGN_SHARES = [
    0.001, 0.002, 0.005, 0.01, 0.012, 0.015, 0.02, 0.05, 0.10, 0.15, 0.20, 0.25, 0.40, 0.50,
]

# Picked after running the 9-candidate offline sweep, then (once the live-telemetry-
# sensitivity regression above was found) a FINE-GRAINED sweep from 0.1% to 5% tracking
# the 5 live-sensitivity metrics alongside the 6 offline ones, then a 5-random-state
# robustness check at the chosen share (random_state in {1, 7, 42, 123, 999} — same
# project-standard check v3 ran for its own chosen share):
#
#   share   APT FPR   EN2025 FPR   LC recall   live busy score   live gap   live burst_min
#   0.5%    47.9%     5.59%        89.5%       0.953             0.231      0.949
#   1.0%    36.6%     5.74%        89.4%       0.940             0.317      0.934
#   1.5%    45.7%     5.89%        89.7%       0.814             0.075      0.809   <- cliff starts
#   2.0%    32.3%     5.59%        89.7%       0.789             0.115      0.773
#   5.0%    18.3%     6.65%        90.1%       0.629            -0.001      0.570   <- collapsed
#
# There is a hard cliff between 1.0% and 1.5% share: below it, the ensemble still scores a
# real write burst in the 0.90-0.96 range (matching v3's own 0.94-0.98, comfortably above
# DEFAULT_THRESHOLD=0.65) regardless of exact n_events/file_mod_rate; at or above it, that
# same write-burst shape starts scoring as low as 0.57-0.68 - a live false negative v3 never
# had. 5% share (this task's FIRST, offline-metrics-only pick, now rejected) sits well past
# that cliff: its headline 18.33% Linux-APT-2024 FPR looked like the best offline result in
# this project's history, but it bought that number by making the live detector
# meaningfully LESS sensitive to real ransomware-shaped activity - an unacceptable trade,
# not a disclosed-and-accepted one like LID-DS's own excess-benign FPR cost in v3.
#
# 1.0% is the highest share that stays clearly on the safe side of the cliff (burst_min
# 0.905-0.940 across all 5 random_states, every seed comfortably above threshold) while
# still delivering a large, robust Linux-APT-2024 FPR improvement (33.2-48.1% across 5
# seeds - every seed beats v1's 98.38%/v3's 91.23% baseline by a wide margin, just not by
# as much as 5%'s now-rejected number) with EN2025 FPR (5.59-5.89%) and Lifecycle recall
# (88.8-90.1%) both staying within v1/v3's own historical range. This is the
# "fix Linux-APT-2024 without regressing anything else that matters" result the project
# wants, where "anything else that matters" now explicitly includes live detection
# sensitivity, not just the 6 offline metrics that were the only thing checked originally —
# see models/registry/v4/metadata.json for the full sweep/seed numbers.
CHOSEN_FLEET_SIEM_BENIGN_SHARE = 0.01

# The live-detection-regression canary (see module docstring): synthetic feature vectors in
# the narrow sub-space live auditd telemetry can ever produce (no byte-level entropy,
# event_mask limited to single simple FILE_ACCESS(1)/FILE_MODIFY(2)/FILE_DELETE(4)/
# ANOMALY_OTHER(4096) bits) - exactly mirroring
# backend/tests/test_ml_scoring.py::test_busy_vs_quiet_real_model_behavior's own two
# vectors, plus a 12-shape write-burst grid (varying n_events/file_mod_rate, same
# event_mask=2/unique_extensions_touched=1 shape) added here so this check isn't just a
# 2-point fluke. Built directly as feature-vector dicts (not via backend.ml_scoring's
# RawEvent plumbing) - pipeline/training must not import from backend/, the wrong
# direction for this project's dependency graph.
_LIVE_QUIET_ROW = dict(
    n_events=2, file_mod_rate=0, write_read_ratio=0, rename_rate=0,
    unique_extensions_touched=0, event_mask=4096, entropy_score=np.nan, encryption_rate=np.nan,
)
_LIVE_BUSY_ROW = dict(
    n_events=6, file_mod_rate=12, write_read_ratio=6, rename_rate=0,
    unique_extensions_touched=1, event_mask=2, entropy_score=np.nan, encryption_rate=np.nan,
)
_LIVE_BURST_ROWS = [
    dict(
        n_events=n_events, file_mod_rate=fmr, write_read_ratio=fmr, rename_rate=0,
        unique_extensions_touched=1, event_mask=2, entropy_score=np.nan, encryption_rate=np.nan,
    )
    for n_events in (6, 20, 60, 150)
    for fmr in (6, 20, 60)
]


def evaluate_live_telemetry_sensitivity(rf, xgb) -> dict:
    """Scores the live-detection-regression canary rows above against a trained candidate
    ensemble. Returns live_busy_score/live_quiet_score/live_gap (the exact pair + gap
    `test_busy_vs_quiet_real_model_behavior` asserts on, so a sweep candidate's printed
    numbers here predict that test's pass/fail before it's ever run) plus
    live_burst_mean/live_burst_min across the broader 12-shape grid, so a single lucky (or
    unlucky) pair can't hide how systematic the effect is."""
    rows = [_LIVE_BUSY_ROW, _LIVE_QUIET_ROW, *_LIVE_BURST_ROWS]
    df = pd.DataFrame(rows)[dataset.FEATURE_COLUMNS]
    X = df.astype("Float64").to_numpy(dtype="float64", na_value=np.nan)
    scores = model.ensemble_proba(rf, xgb, X)
    busy_score, quiet_score = float(scores[0]), float(scores[1])
    burst_scores = scores[2:]
    return {
        "live_busy_score": busy_score,
        "live_quiet_score": quiet_score,
        "live_gap": busy_score - quiet_score,
        "live_burst_mean": float(burst_scores.mean()),
        "live_burst_min": float(burst_scores.min()),
    }


def run_one(
    label: str,
    train_sources: dict[str, pd.DataFrame],
    validation_df: pd.DataFrame,
    lidds_exploit_validation_df: pd.DataFrame,
    target_fleet_siem_benign_share: float,
    lidds_benign_share: float = CHOSEN_LIDDS_BENIGN_SHARE,
) -> dict:
    """Subsamples LID-DS benign rows to the already-fixed `lidds_benign_share` (v3's
    chosen 1%, not re-swept here), then subsamples fleet_siem_homelab benign rows to
    `target_fleet_siem_benign_share` of that LID-DS-fixed pool, trains one fresh RF+XGB
    ensemble on the result, and evaluates it against every metric the class-imbalance-fix
    /fleet-siem-benign-data trackers require. Returns a dict carrying both the printable
    numbers and everything `main()` needs to save the chosen candidate to the registry,
    so the sweep and the final saved run share one code path end to end.

    `fleet_siem_homelab` must be held out of `train_sources` before calling
    `subsample_lidds_benign` — that function's `non_lidds_total` sums every source in
    whatever dict it's given, and `dataset.load_all()` always includes
    fleet_siem_homelab's full, raw 1,435,285-row frame. Feeding that in directly would
    inflate `non_lidds_total` by ~61x and silently keep ~14,700 LID-DS rows instead of
    v3's intended 238 (1% of the *original* 3-source pool) — re-breaking v3's own fix
    exactly the way v2 broke it, just via a different source. fleet_siem_homelab is
    reintroduced immediately after, for `subsample_fleet_siem_benign` to bound against
    the now-correctly-LID-DS-fixed pool, matching that function's own docstring."""
    fleet_siem_raw_df = train_sources.get(dataset.FLEET_SIEM_SOURCE_NAME)
    non_fleet_sources = {
        name: df for name, df in train_sources.items() if name != dataset.FLEET_SIEM_SOURCE_NAME
    }
    lidds_fixed_sources, lidds_excess_benign_df = dataset.subsample_lidds_benign(
        non_fleet_sources, lidds_benign_share
    )
    if fleet_siem_raw_df is not None:
        lidds_fixed_sources[dataset.FLEET_SIEM_SOURCE_NAME] = fleet_siem_raw_df
    lidds_kept_counts = {
        name: len(lidds_fixed_sources[name])
        for name in dataset.LIDDS_SOURCES
        if name in lidds_fixed_sources
    }
    lidds_excess_counts = {
        name: len(train_sources[name]) - lidds_kept_counts.get(name, 0)
        for name in dataset.LIDDS_SOURCES
        if name in train_sources
    }

    subsampled_sources, fleet_siem_excess_benign_df = dataset.subsample_fleet_siem_benign(
        lidds_fixed_sources, target_fleet_siem_benign_share
    )
    fleet_siem_kept = len(subsampled_sources.get(dataset.FLEET_SIEM_SOURCE_NAME, []))
    fleet_siem_excess = len(fleet_siem_excess_benign_df)

    train_splits, test_splits = dataset.build_splits(subsampled_sources)

    pooled_train = pd.concat(train_splits.values(), ignore_index=True)
    pooled_test = pd.concat(test_splits.values(), ignore_index=True)

    X_train = dataset.to_feature_matrix(pooled_train)
    y_train = dataset.to_label(pooled_train).to_numpy()
    X_test = dataset.to_feature_matrix(pooled_test)
    y_test = dataset.to_label(pooled_test).to_numpy()

    lidds_rows_total = sum(lidds_kept_counts.values())
    pool_rows_total = len(pooled_train) + len(pooled_test)
    lidds_achieved_share = lidds_rows_total / pool_rows_total if pool_rows_total else 0.0
    fleet_siem_achieved_share = fleet_siem_kept / pool_rows_total if pool_rows_total else 0.0

    print(
        f"[train] [{label}] LID-DS benign target share={lidds_benign_share:.0%} "
        f"achieved={lidds_achieved_share:.1%} (kept {lidds_kept_counts}, excluded as "
        f"excess {lidds_excess_counts})"
    )
    print(
        f"[train] [{label}] fleet_siem_homelab benign target "
        f"share={target_fleet_siem_benign_share:.0%} achieved={fleet_siem_achieved_share:.1%} "
        f"(kept {fleet_siem_kept}, excluded as excess {fleet_siem_excess})"
    )
    print(
        f"[train] [{label}] pooled training set: {len(y_train)} rows, "
        f"{int(y_train.sum())} ransomware / {int((y_train == 0).sum())} benign "
        f"({y_train.mean():.1%} positive)"
    )

    scale_pos_weight = model.compute_scale_pos_weight(y_train)
    print(f"[train] [{label}] scale_pos_weight (n_benign/n_ransomware on pooled train) = {scale_pos_weight:.4f}")

    rf = model.train_rf(X_train, y_train)
    xgb = model.train_xgb(X_train, y_train, scale_pos_weight)

    # --- live-telemetry-sensitivity canary (see module docstring - caught a real
    # regression the 6 offline metrics below can't see at all) ---
    live_sensitivity = evaluate_live_telemetry_sensitivity(rf, xgb)
    print(
        f"[train] [{label}] live-telemetry sensitivity: busy={live_sensitivity['live_busy_score']:.4f} "
        f"quiet={live_sensitivity['live_quiet_score']:.4f} gap={live_sensitivity['live_gap']:.4f} "
        f"burst_mean={live_sensitivity['live_burst_mean']:.4f} burst_min={live_sensitivity['live_burst_min']:.4f}"
    )

    # --- overall pooled test evaluation ---
    overall_score = model.ensemble_proba(rf, xgb, X_test)
    overall_eval = model.evaluate(y_test, overall_score)
    print(f"[train] [{label}] overall pooled test evaluation: {overall_eval}")

    # --- per-source test evaluation ---
    per_source_eval = {}
    for name, te_df in test_splits.items():
        X_te = dataset.to_feature_matrix(te_df)
        y_te = dataset.to_label(te_df).to_numpy()
        score = model.ensemble_proba(rf, xgb, X_te)
        per_source_eval[name] = model.evaluate(y_te, score)
        print(f"[train] [{label}] {name} test evaluation: {per_source_eval[name]}")

    # --- Linux-APT-2024 validation: never trained on, ground truth is always "apt" (not
    # ransomware, not benign) so any predicted-ransomware row is a false positive by
    # definition, not a scored classification against a real negative label ---
    X_val = dataset.to_feature_matrix(validation_df)
    val_score = model.ensemble_proba(rf, xgb, X_val)
    val_pred_ransomware = (val_score >= model.DEFAULT_THRESHOLD).astype(int)
    apt_fpr = float(val_pred_ransomware.mean())
    print(
        f"[train] [{label}] Linux-APT-2024 validation ({len(validation_df)} windows, "
        f"never trained on): {int(val_pred_ransomware.sum())} flagged as ransomware "
        f"-> false-positive rate = {apt_fpr:.4f}"
    )

    # --- LID-DS exploit validation: a SECOND, INDEPENDENT false-positive check, never
    # averaged with Linux-APT-2024's (see module docstring / dataset.py's). ---
    lidds_exploit_fpr = None
    if len(lidds_exploit_validation_df):
        X_lidds = dataset.to_feature_matrix(lidds_exploit_validation_df)
        lidds_score = model.ensemble_proba(rf, xgb, X_lidds)
        lidds_pred_ransomware = (lidds_score >= model.DEFAULT_THRESHOLD).astype(int)
        lidds_exploit_fpr = float(lidds_pred_ransomware.mean())
        print(
            f"[train] [{label}] LID-DS exploit validation ({len(lidds_exploit_validation_df)} "
            f"windows, never trained on): {int(lidds_pred_ransomware.sum())} flagged as "
            f"ransomware -> false-positive rate = {lidds_exploit_fpr:.4f}"
        )
    else:
        print(f"[train] [{label}] LID-DS exploit validation: 0 windows available, skipped")

    # --- LID-DS excess-benign evaluation: the rows subsample_lidds_benign() excluded
    # from training so LID-DS's share stays bounded. Real, unmodified, label=benign rows
    # that never entered training or the per-source test split — reported here, per the
    # tracker's explicit instruction, rather than silently discarded. ---
    lidds_excess_benign_fpr = None
    lidds_excess_benign_n = len(lidds_excess_benign_df)
    if lidds_excess_benign_n:
        X_excess = dataset.to_feature_matrix(lidds_excess_benign_df)
        y_excess = dataset.to_label(lidds_excess_benign_df).to_numpy()
        excess_score = model.ensemble_proba(rf, xgb, X_excess)
        excess_eval = model.evaluate(y_excess, excess_score)
        lidds_excess_benign_fpr = excess_eval["false_positive_rate"]
        print(
            f"[train] [{label}] LID-DS excess-benign evaluation ({lidds_excess_benign_n} "
            f"windows, excluded from training by subsampling, never trained on): "
            f"false-positive rate = {lidds_excess_benign_fpr:.4f}"
        )
    else:
        print(f"[train] [{label}] LID-DS excess-benign evaluation: 0 windows excluded, skipped")

    # --- fleet-siem-homelab excess-benign evaluation: the rows subsample_fleet_siem_benign()
    # excluded from training so fleet_siem_homelab's share stays bounded. Real, unmodified,
    # label=benign rows that never entered training or the per-source test split — reported
    # here, mirroring LID-DS's own excess-benign slice, rather than silently discarded. ---
    fleet_siem_excess_benign_fpr = None
    fleet_siem_excess_benign_n = len(fleet_siem_excess_benign_df)
    if fleet_siem_excess_benign_n:
        X_fleet_excess = dataset.to_feature_matrix(fleet_siem_excess_benign_df)
        y_fleet_excess = dataset.to_label(fleet_siem_excess_benign_df).to_numpy()
        fleet_excess_score = model.ensemble_proba(rf, xgb, X_fleet_excess)
        fleet_excess_eval = model.evaluate(y_fleet_excess, fleet_excess_score)
        fleet_siem_excess_benign_fpr = fleet_excess_eval["false_positive_rate"]
        print(
            f"[train] [{label}] fleet-siem-homelab excess-benign evaluation "
            f"({fleet_siem_excess_benign_n} windows, excluded from training by subsampling, "
            f"never trained on): false-positive rate = {fleet_siem_excess_benign_fpr:.4f}"
        )
    else:
        print(
            f"[train] [{label}] fleet-siem-homelab excess-benign evaluation: 0 windows "
            "excluded, skipped"
        )

    # --- feature importance ---
    rf_importance = model.feature_importance(rf, dataset.FEATURE_COLUMNS)
    xgb_importance = model.xgb_feature_importance(xgb, dataset.FEATURE_COLUMNS)

    return {
        "label": label,
        "lidds_benign_share": lidds_benign_share,
        "lidds_achieved_benign_share": lidds_achieved_share,
        "lidds_kept_counts": lidds_kept_counts,
        "lidds_excess_counts": lidds_excess_counts,
        "target_fleet_siem_benign_share": target_fleet_siem_benign_share,
        "fleet_siem_achieved_benign_share": fleet_siem_achieved_share,
        "fleet_siem_kept": fleet_siem_kept,
        "fleet_siem_excess": fleet_siem_excess,
        **live_sensitivity,
        "rf": rf,
        "xgb": xgb,
        "scale_pos_weight": scale_pos_weight,
        "train_splits": train_splits,
        "test_splits": test_splits,
        "overall_eval": overall_eval,
        "per_source_eval": per_source_eval,
        "apt_fpr": apt_fpr,
        "apt_n": len(validation_df),
        "lidds_exploit_fpr": lidds_exploit_fpr,
        "lidds_exploit_n": len(lidds_exploit_validation_df),
        "lidds_excess_benign_fpr": lidds_excess_benign_fpr,
        "lidds_excess_benign_n": lidds_excess_benign_n,
        "fleet_siem_excess_benign_fpr": fleet_siem_excess_benign_fpr,
        "fleet_siem_excess_benign_n": fleet_siem_excess_benign_n,
        "rf_importance": rf_importance,
        "xgb_importance": xgb_importance,
    }


def _fmt(x) -> str:
    return f"{x:.4f}" if isinstance(x, float) else "N/A"


def print_sweep_summary(results: list[dict]) -> None:
    print("[train] === fleet-siem-benign-data Phase 4 sweep summary (LID-DS fixed at 1%) ===")
    print(
        f"{'target':>8} {'achieved':>9} {'APT FPR':>9} {'EN2025 FPR':>11} "
        f"{'Lifecycle recall':>17} {'LIDDS exploit FPR':>18} {'LIDDS excess FPR':>17} "
        f"{'fleet excess FPR':>17} {'live busy':>10} {'live gap':>9} {'live burst_min':>15}"
    )
    for r in results:
        print(
            f"{r['target_fleet_siem_benign_share']:>8.0%} {r['fleet_siem_achieved_benign_share']:>9.1%} "
            f"{_fmt(r['apt_fpr']):>9} {_fmt(r['per_source_eval']['en2025']['false_positive_rate']):>11} "
            f"{_fmt(r['per_source_eval']['lifecycle']['recall']):>17} "
            f"{_fmt(r['lidds_exploit_fpr']):>18} {_fmt(r['lidds_excess_benign_fpr']):>17} "
            f"{_fmt(r['fleet_siem_excess_benign_fpr']):>17} {_fmt(r['live_busy_score']):>10} "
            f"{_fmt(r['live_gap']):>9} {_fmt(r['live_burst_min']):>15}"
        )


def main() -> None:
    model.assert_native_missing_support()

    train_sources, validation_df, lidds_exploit_validation_df, dataset_metadata = dataset.load_all()

    print(
        f"[train] === fleet-siem-benign-data Phase 4 sweep: "
        f"{len(CANDIDATE_FLEET_SIEM_BENIGN_SHARES)} candidates, LID-DS fixed at "
        f"{CHOSEN_LIDDS_BENIGN_SHARE:.0%} ==="
    )
    sweep_results = []
    for share in CANDIDATE_FLEET_SIEM_BENIGN_SHARES:
        result = run_one(
            f"sweep fleet target={share:.0%}", train_sources, validation_df, lidds_exploit_validation_df, share
        )
        sweep_results.append(result)
    print_sweep_summary(sweep_results)

    print(
        f"[train] === final full run at chosen fleet_siem_homelab ratio "
        f"{CHOSEN_FLEET_SIEM_BENIGN_SHARE:.0%} (LID-DS fixed at {CHOSEN_LIDDS_BENIGN_SHARE:.0%}) "
        "-- this one is saved to the registry ==="
    )
    final = run_one(
        "final (saved)",
        train_sources,
        validation_df,
        lidds_exploit_validation_df,
        CHOSEN_FLEET_SIEM_BENIGN_SHARE,
    )

    # --- registry ---
    registry = ModelRegistry()
    ensemble_config = {
        "rf_weight": model.RF_WEIGHT,
        "xgb_weight": model.XGB_WEIGHT,
        "default_threshold": model.DEFAULT_THRESHOLD,
        "feature_columns": dataset.FEATURE_COLUMNS,
    }
    hyperparameters = {
        "rf_params": model.RF_PARAMS,
        "xgb_params": {**model.XGB_BASE_PARAMS, "scale_pos_weight": final["scale_pos_weight"]},
    }
    window_params = {"window_sec": WINDOW_SEC, "window_group_cols": ["sample_id", "process_id"]}

    dataset_metadata["split"] = {
        "test_size": dataset.TEST_SIZE,
        "random_state": dataset.RANDOM_STATE,
        "per_source_train_test_counts": {
            name: {"train": len(final["train_splits"][name]), "test": len(final["test_splits"][name])}
            for name in final["train_splits"]
        },
    }
    dataset_metadata["class_imbalance_fix"] = {
        "tracker": "planning/class-imbalance-fix-progress.md",
        "method": "subsample_lidds_benign: bound LID-DS-2019/2021 benign rows' share of "
        "the pooled training pool via random (fixed random_state), proportional-across-"
        "sources subsampling, upstream of both compute_scale_pos_weight and RF's "
        "class_weight=balanced; excluded rows kept as a reported evaluation slice, not "
        "discarded. Fixed at v3's already-chosen share for this (v4) run, not re-swept "
        "— see models/registry/v3/metadata.json for that sweep.",
        "chosen_share": CHOSEN_LIDDS_BENIGN_SHARE,
        "achieved_share": final["lidds_achieved_benign_share"],
        "lidds_kept_counts": final["lidds_kept_counts"],
        "lidds_excess_counts": final["lidds_excess_counts"],
    }
    dataset_metadata["fleet_siem_benign_fix"] = {
        "tracker": "planning/fleet-siem-benign-data-progress.md",
        "method": "subsample_fleet_siem_benign: bound fleet_siem_homelab benign rows' "
        "share of the LID-DS-fixed pooled training pool via random (fixed random_state) "
        "subsampling, upstream of both compute_scale_pos_weight and RF's "
        "class_weight=balanced, applied after subsample_lidds_benign; excluded rows kept "
        "as a reported evaluation slice, not discarded",
        "candidate_shares_swept": CANDIDATE_FLEET_SIEM_BENIGN_SHARES,
        "chosen_share": CHOSEN_FLEET_SIEM_BENIGN_SHARE,
        "achieved_share": final["fleet_siem_achieved_benign_share"],
        "fleet_siem_kept": final["fleet_siem_kept"],
        "fleet_siem_excess": final["fleet_siem_excess"],
        "sweep_summary": [
            {
                "target_fleet_siem_benign_share": r["target_fleet_siem_benign_share"],
                "achieved_fleet_siem_benign_share": r["fleet_siem_achieved_benign_share"],
                "apt_fpr": r["apt_fpr"],
                "en2025_benign_fpr": r["per_source_eval"]["en2025"]["false_positive_rate"],
                "lifecycle_recall": r["per_source_eval"]["lifecycle"]["recall"],
                "lidds_exploit_fpr": r["lidds_exploit_fpr"],
                "lidds_excess_benign_fpr": r["lidds_excess_benign_fpr"],
                "fleet_siem_excess_benign_fpr": r["fleet_siem_excess_benign_fpr"],
                "live_busy_score": r["live_busy_score"],
                "live_quiet_score": r["live_quiet_score"],
                "live_gap": r["live_gap"],
                "live_burst_mean": r["live_burst_mean"],
                "live_burst_min": r["live_burst_min"],
            }
            for r in sweep_results
        ],
        "live_telemetry_sensitivity_note": "evaluate_live_telemetry_sensitivity() scores "
        "synthetic no-entropy/single-event_mask-bit feature vectors - the narrow subspace "
        "live auditd telemetry can ever produce - mirroring "
        "backend/tests/test_ml_scoring.py::test_busy_vs_quiet_real_model_behavior. Found a "
        "real regression at high fleet_siem_homelab share (a hard cliff between 1.0% and "
        "1.5% share: live_burst_min drops from ~0.93 to ~0.81) that none of the 6 offline "
        "metrics above can see - see this module's CHOSEN_FLEET_SIEM_BENIGN_SHARE comment "
        "for the full writeup.",
    }
    dataset_metadata["evaluation"] = {
        "overall_pooled_test": final["overall_eval"],
        "per_source_test": final["per_source_eval"],
        "linux_apt_2024_validation_fpr": final["apt_fpr"],
        "linux_apt_2024_validation_n": final["apt_n"],
        "lidds_exploit_validation_fpr": final["lidds_exploit_fpr"],
        "lidds_exploit_validation_n": final["lidds_exploit_n"],
        "lidds_excess_benign_validation_fpr": final["lidds_excess_benign_fpr"],
        "lidds_excess_benign_validation_n": final["lidds_excess_benign_n"],
        "fleet_siem_excess_benign_validation_fpr": final["fleet_siem_excess_benign_fpr"],
        "fleet_siem_excess_benign_validation_n": final["fleet_siem_excess_benign_n"],
        "live_telemetry_sensitivity": {
            "live_busy_score": final["live_busy_score"],
            "live_quiet_score": final["live_quiet_score"],
            "live_gap": final["live_gap"],
            "live_burst_mean": final["live_burst_mean"],
            "live_burst_min": final["live_burst_min"],
        },
        "rf_feature_importance": final["rf_importance"],
        "xgb_feature_importance": final["xgb_importance"],
    }

    version = registry.save(
        rf_model=final["rf"],
        xgb_model=final["xgb"],
        ensemble_config=ensemble_config,
        dataset_metadata=dataset_metadata,
        window_params=window_params,
        hyperparameters=hyperparameters,
    )
    print(f"[train] saved model registry version {version} under {registry.root / version}")
    print(f"[train] full run metadata:\n{json.dumps(dataset_metadata, indent=2, default=str)}")


if __name__ == "__main__":
    main()
