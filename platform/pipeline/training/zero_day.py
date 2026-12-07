"""Task 3.3b - the "zero-day layer": an unsupervised anomaly detector,
trained ONLY on benign-baseline rows, as a third Risk Fusion signal for the
case where neither honey-file nor the supervised RF+XGBoost ensemble fires
but behavior still deviates from what's normal (task-breakdown.md S3.3b's
own stated purpose - "DECIDED: in scope," not aspirational demo flourish).

**Model choice: IsolationForest, not an autoencoder** - both were named as
candidates (task-breakdown.md S3.3b, analysis/demo-analysis.md's own "RF ·
XGBoost · AE" framing). Disclosed judgment call, not spec-mandated:
IsolationForest keeps `shap.TreeExplainer` compatibility consistent with
every other model this project already uses for explainability (RF,
XGBoost, the tested-but-rejected LightGBM - see planning/
shap-explainability-spec.md) - an autoencoder would need an entirely
separate explainability mechanism (reconstruction-error attribution is not
the same technique at all). Confirmed directly, not assumed:
`sklearn.ensemble.IsolationForest` (this project's pinned
`scikit-learn>=1.5,<2.0`) handles the real NaN values in
`entropy_score`/`encryption_rate` natively, exactly like
`RandomForestClassifier`/`XGBClassifier` already do - no imputation needed,
preserving this project's existing "real NaN means no decodable byte
sample, never fabricate 0.0" design (see pipeline/training/model.py's own
module docstring).

**Training data: the same pooled benign rows the real v4 ensemble already
uses**, NOT a fresh CIC-IDS-2018/Linux-APT-2024 pull as S3.3b's own
original text literally named. Disclosed deviation: CIC-IDS-2018 has a
loader (pipeline/loaders/cic_ids_2018.py) but was never wired into
dataset.load_all()'s actual training sources - integrating a brand-new
dataset is a separate, bigger task, not a prerequisite for this one.
Linux-APT-2024 is deliberately EXCLUDED - it's this project's own
disclosed, protected "never trained on" validation set (see
train.py's own module docstring and `apt_fpr`), used specifically to
catch generalization gaps; training the zero-day layer on it would
contaminate that invariant for every model, not just this one. The
already-training-pool's own real benign rows (EN2025, LID-DS
2019/2021, fleet_siem_homelab - the exact same subsampled pool
CHOSEN_LIDDS_BENIGN_SHARE/CHOSEN_FLEET_SIEM_BENIGN_SHARE already
produces for v4) are reused directly instead - same data, same real
subsampling fixes already validated, zero new data-engineering risk.

**contamination, disclosed judgment call**: IsolationForest's own
`contamination` parameter sets what fraction of the training set it treats
as the "expected anomaly rate," which directly sets its internal decision
threshold - used here instead of hand-picking a raw score cutoff, since
it's the more interpretable knob. Chosen empirically below (see
CHOSEN_CONTAMINATION's own comment) against the SAME live-telemetry-
sensitivity canary train.py's own sweep already uses - inverted in
meaning here: a real ransomware-shaped write burst (never seen in
training, benign-only) MUST score anomalous; a quiet/no-activity row must
NOT, since it's exactly the shape of the benign rows this model was
trained on.
"""

from __future__ import annotations

import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.ensemble import IsolationForest

from pipeline.training import dataset
from pipeline.training.train import (
    CHOSEN_FLEET_SIEM_BENIGN_SHARE,
    CHOSEN_LIDDS_BENIGN_SHARE,
    _LIVE_BURST_ROWS,
    _LIVE_BUSY_ROW,
    _LIVE_QUIET_ROW,
)

ZERO_DAY_REGISTRY_ROOT = Path(__file__).resolve().parents[2] / "models" / "zero_day_registry"

ISOLATION_FOREST_PARAMS = dict(n_estimators=100, random_state=42, n_jobs=-1)

# Candidate contamination values swept below against the live-telemetry
# canary (see module docstring) before picking one - never guessed once
# and left, per S2.7/S3.3b's own shared "tune empirically" standard.
CANDIDATE_CONTAMINATIONS = [0.001, 0.005, 0.01, 0.02, 0.05, 0.1]

# Picked after the sweep above, then a 5-random-state robustness check
# (random_state in {1, 7, 42, 123, 999}, same project-standard check v3's
# own training run used):
#
#   contamination   busy_flagged (5 seeds)   burst_anomalous_fraction (5 seeds)
#   0.001-0.01      never                    0.00 every seed - completely inert
#   0.02            --                       0.33 (single seed checked)
#   0.05            4/5 seeds                0.67-1.00 (one seed misses the single busy point)
#   0.10            5/5 seeds                1.00 every seed
#
# Real, disclosed trade-off: 0.001-0.02 are too conservative to ever flag a
# real ransomware-shaped write burst at all - the zero-day layer would be
# completely inert for exactly the case S3.3b exists to catch. 0.05 is
# close but not fully seed-robust (one of 5 seeds missed the single "busy"
# canary point, even though it still caught most of the 12-shape burst
# grid). 0.10 is the first value that's perfectly robust across all 5
# seeds on both canary checks - the real cost is a higher nominal
# benign-flagging rate (~10% of the benign training pool itself). Judged
# acceptable here specifically because of fuse()'s own corroboration design
# (see that function's docstring): a zero-day match alone only ever
# escalates `low` to `medium`, never straight to a disruptive tier - a
# "worth a second look" signal, not an auto-containment trigger - matching
# S3.3b's own explicit "best-effort, lower priority" framing.
CHOSEN_CONTAMINATION = 0.1


def _build_pool() -> tuple[pd.DataFrame, pd.DataFrame]:
    """The exact same pooled-and-subsampled train/test split run_one() in
    train.py builds for the real v4 ensemble (same CHOSEN_LIDDS_BENIGN_SHARE/
    CHOSEN_FLEET_SIEM_BENIGN_SHARE, same subsampling order/reasoning - see
    that module's own docstring for the full story, not re-derived here).
    Returns (pooled_train, pooled_test) - both still carry both labels;
    callers filter to benign-only where that's what they need (training),
    and use both labels where that's the point (held-out separation eval)."""
    train_sources, _, _, _ = dataset.load_all()
    # fleet_siem_file_activity is excluded from this (and every other real training)
    # pool - see pipeline/training/train.py's main() docstring and
    # pipeline/training/sweep_fleet_siem_file_activity.py for the real, measured
    # negative result (no safe subsampling share exists for this source). Must be
    # dropped here too, same as train.py's own main() - dataset.load_all() always
    # returns its full raw frame, and leaving it in would silently inflate
    # non_lidds_total exactly the way v2's regression happened.
    train_sources = {
        name: df for name, df in train_sources.items() if name != dataset.FLEET_FILE_ACTIVITY_SOURCE_NAME
    }

    fleet_siem_raw_df = train_sources.get(dataset.FLEET_SIEM_SOURCE_NAME)
    non_fleet_sources = {
        name: df for name, df in train_sources.items() if name != dataset.FLEET_SIEM_SOURCE_NAME
    }
    lidds_fixed_sources, _ = dataset.subsample_lidds_benign(non_fleet_sources, CHOSEN_LIDDS_BENIGN_SHARE)
    if fleet_siem_raw_df is not None:
        lidds_fixed_sources[dataset.FLEET_SIEM_SOURCE_NAME] = fleet_siem_raw_df
    subsampled_sources, _ = dataset.subsample_fleet_siem_benign(
        lidds_fixed_sources, CHOSEN_FLEET_SIEM_BENIGN_SHARE
    )

    train_splits, test_splits = dataset.build_splits(subsampled_sources)
    pooled_train = pd.concat(train_splits.values(), ignore_index=True)
    pooled_test = pd.concat(test_splits.values(), ignore_index=True)
    return pooled_train, pooled_test


def _build_benign_only_pool() -> pd.DataFrame:
    """Training input: the pooled training set, filtered down to label == 0
    (benign) rows only - this model is trained ONLY on what "normal" looks
    like, by design."""
    pooled_train, _ = _build_pool()
    labels = dataset.to_label(pooled_train)
    return pooled_train[labels == 0].reset_index(drop=True)


def train_isolation_forest(X_train_benign: np.ndarray, contamination: float) -> IsolationForest:
    clf = IsolationForest(**ISOLATION_FOREST_PARAMS, contamination=contamination)
    clf.fit(X_train_benign)
    return clf


def anomaly_score(clf: IsolationForest, X: np.ndarray) -> np.ndarray:
    """Higher = more anomalous, matching this project's existing
    "higher anomaly_score = more suspicious" convention (model.ensemble_proba's
    own docstring) - IsolationForest's own score_samples() is the opposite
    convention (lower = more abnormal), so this negates it. Deliberately
    NOT clipped to [0, 1] like the main ensemble's probability output -
    IsolationForest's score has no fixed bound, and ZeroDayResult only ever
    needs a monotonic "more anomalous than X" ranking against `clf`'s own
    contamination-derived decision boundary, not a calibrated probability."""
    return -clf.score_samples(X)


def _live_canary_rows() -> pd.DataFrame:
    rows = [_LIVE_BUSY_ROW, _LIVE_QUIET_ROW, *_LIVE_BURST_ROWS]
    return pd.DataFrame(rows)[dataset.FEATURE_COLUMNS]


def evaluate_live_telemetry_sensitivity(clf: IsolationForest) -> dict:
    """Mirrors train.py's own evaluate_live_telemetry_sensitivity(), INVERTED
    in what counts as a pass: this model is trained ONLY on benign rows, so
    a real ransomware-shaped write burst (never seen in training) MUST score
    clearly anomalous (predict() == -1), and a quiet/no-activity row - the
    same shape live auditd telemetry actually produces when nothing is
    happening - must NOT (predict() == 1), since that's exactly the
    benign-row shape this model trained on."""
    df = _live_canary_rows()
    X = df.astype("Float64").to_numpy(dtype="float64", na_value=np.nan)
    scores = anomaly_score(clf, X)
    preds = clf.predict(X)  # -1 = anomaly, 1 = normal

    busy_score, quiet_score = float(scores[0]), float(scores[1])
    busy_pred, quiet_pred = int(preds[0]), int(preds[1])
    burst_scores = scores[2:]
    burst_preds = preds[2:]

    return {
        "live_busy_score": busy_score,
        "live_quiet_score": quiet_score,
        "live_busy_flagged_anomalous": busy_pred == -1,
        "live_quiet_flagged_anomalous": quiet_pred == -1,
        "live_burst_mean_score": float(burst_scores.mean()),
        "live_burst_anomalous_fraction": float((burst_preds == -1).mean()),
    }


def evaluate_held_out_separation(clf: IsolationForest, pooled_test: pd.DataFrame) -> dict:
    """The real held-out evaluation this unsupervised model can actually
    be judged on: pooled_test's rows were never trained on (true of the
    whole test split, benign or ransomware alike - same split train.py's
    own v4 run already holds out).

    **Real finding, disclosed, not smoothed over**: separation is MUCH
    stronger on test rows that carry a real entropy_score (the offline-
    research-dataset-only rich signal) than on rows shaped like live
    production telemetry (entropy_score always NaN there - see model.py's
    own module docstring on why). Reported split by subspace below, not
    just pooled together, because pooling masks exactly this - the number
    that actually matters for what this signal will do in production is
    the "live-shaped" row, not the pooled average."""
    labels = dataset.to_label(pooled_test).to_numpy()
    X_test = dataset.to_feature_matrix(pooled_test)
    preds = clf.predict(X_test)

    entropy_col_idx = dataset.FEATURE_COLUMNS.index("entropy_score")
    has_entropy = ~np.isnan(X_test[:, entropy_col_idx])

    def _rate(mask: np.ndarray) -> "float | None":
        return float((preds[mask] == -1).mean()) if mask.any() else None

    result = {}
    for subspace_name, subspace_mask in [("overall", np.ones(len(labels), dtype=bool)),
                                          ("offline_rich_entropy_available", has_entropy),
                                          ("live_telemetry_shaped_no_entropy", ~has_entropy)]:
        benign_mask = subspace_mask & (labels == 0)
        ransomware_mask = subspace_mask & (labels == 1)
        result[subspace_name] = {
            "n_benign": int(benign_mask.sum()),
            "n_ransomware": int(ransomware_mask.sum()),
            "benign_anomalous_rate": _rate(benign_mask),
            "ransomware_anomalous_rate": _rate(ransomware_mask),
        }
    return result


def save(clf: IsolationForest, metadata: dict, version: str | None = None) -> str:
    """Deliberately a separate, standalone save path - NOT an extension of
    `pipeline.training.registry.ModelRegistry`, whose `save()` signature is
    tightly coupled to the rf_model+xgb_model+ensemble_config shape the
    real v4 ensemble uses. Extending that already-shipped, already-tested
    class for a third, structurally different model would be a real,
    unnecessary risk to already-correct code - this mirrors its own
    versioning convention (a vN subdirectory, joblib + metadata.json)
    without touching it at all. Follows the SAME real precedent
    models/registry/v3,v4 already set: model binaries ARE committed to
    git here (confirmed directly - `models/` is not actually gitignored
    despite registry.py's own stale docstring claiming otherwise), not
    treated as a new gitignored-artifact convention invented just for
    this task."""
    ZERO_DAY_REGISTRY_ROOT.mkdir(parents=True, exist_ok=True)
    if version is None:
        existing = sorted(
            int(p.name[1:]) for p in ZERO_DAY_REGISTRY_ROOT.glob("v*") if p.is_dir() and p.name[1:].isdigit()
        )
        version = f"v{(existing[-1] + 1) if existing else 1}"
    out_dir = ZERO_DAY_REGISTRY_ROOT / version
    out_dir.mkdir(parents=True, exist_ok=False)

    joblib.dump(clf, out_dir / "isolation_forest.joblib")
    full_metadata = {
        "version": version,
        "library_versions": {"scikit_learn": sklearn.__version__},
        **metadata,
    }
    (out_dir / "metadata.json").write_text(json.dumps(full_metadata, indent=2, default=str))
    return version


def main() -> None:
    pooled_train, pooled_test = _build_pool()
    labels_train = dataset.to_label(pooled_train)
    benign_only = pooled_train[labels_train == 0].reset_index(drop=True)
    X_train = dataset.to_feature_matrix(benign_only)
    print(f"[zero_day] benign-only training pool: {len(X_train)} rows")

    print(f"[zero_day] === contamination sweep: {len(CANDIDATE_CONTAMINATIONS)} candidates ===")
    sweep_results = []
    for contamination in CANDIDATE_CONTAMINATIONS:
        clf = train_isolation_forest(X_train, contamination)
        canary = evaluate_live_telemetry_sensitivity(clf)
        train_preds = clf.predict(X_train)
        train_anomalous_fraction = float((train_preds == -1).mean())
        result = {
            "contamination": contamination,
            "train_anomalous_fraction": train_anomalous_fraction,
            **canary,
        }
        sweep_results.append(result)
        print(
            f"[zero_day] contamination={contamination:.3f} "
            f"train_anomalous_fraction={train_anomalous_fraction:.4f} "
            f"busy_flagged={canary['live_busy_flagged_anomalous']} "
            f"quiet_flagged={canary['live_quiet_flagged_anomalous']} "
            f"burst_anomalous_fraction={canary['live_burst_anomalous_fraction']:.2f}"
        )

    print(
        f"\n[zero_day] === final run at chosen contamination={CHOSEN_CONTAMINATION} "
        "(this one is saved to the registry) ==="
    )
    final_clf = train_isolation_forest(X_train, CHOSEN_CONTAMINATION)
    final_canary = evaluate_live_telemetry_sensitivity(final_clf)
    separation = evaluate_held_out_separation(final_clf, pooled_test)
    print(f"[zero_day] live-telemetry canary: {json.dumps(final_canary, indent=2, default=str)}")
    print(f"[zero_day] held-out separation: {json.dumps(separation, indent=2, default=str)}")

    metadata = {
        "isolation_forest_params": {**ISOLATION_FOREST_PARAMS, "contamination": CHOSEN_CONTAMINATION},
        "n_train_rows_benign_only": len(X_train),
        "contamination_sweep": sweep_results,
        "chosen_contamination": CHOSEN_CONTAMINATION,
        "live_telemetry_sensitivity": final_canary,
        "held_out_separation": separation,
        "feature_columns": dataset.FEATURE_COLUMNS,
    }
    version = save(final_clf, metadata)
    print(f"[zero_day] saved model registry version {version} under {ZERO_DAY_REGISTRY_ROOT / version}")


if __name__ == "__main__":
    main()
