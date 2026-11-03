"""Task 3.6 (`planning/task-breakdown.md` / `planning/alternative-ml-models-research.md`)
— experimental LightGBM benchmark, run in direct response to the reviewing commission's
remark that other, less-popular-than-RF/XGBoost ML engines exist and should be
investigated. Real literature evidence (Clarkson University's CAMEL lab, 2024) found
LightGBM beating XGBoost on the accuracy/speed/memory tradeoff for ransomware detection
specifically — this module tests that claim against THIS project's own real data, not a
generic benchmark.

**This is an experiment, deliberately isolated from the real training path**: it never
calls `pipeline.training.registry.ModelRegistry.save()` and never touches `models/
registry/v4` or any other saved version. It reuses `dataset.load_all()` and the *exact
same* fixed subsampling shares `train.py`'s v4 run used
(`CHOSEN_LIDDS_BENIGN_SHARE=0.01`, `CHOSEN_FLEET_SIEM_BENIGN_SHARE=0.01`, both from
`pipeline/training/train.py`, not re-derived here) so this run's RF+XGBoost numbers are
directly comparable to — and a live re-check of — `models/registry/v4/metadata.json`'s
already-saved numbers, not just assumed to match because the code looks the same.

**Why re-train RF+XGBoost here too, not just LightGBM**: comparing a freshly-trained
LightGBM against a metadata.json snapshot trained at a different time, possibly with
drifted library versions, would be an apples-to-oranges comparison. Training all three
models (RF, XGBoost, LightGBM) in the same process, on the identical split, in the same
run, is the only way to isolate "is LightGBM actually better" from "did something else
drift since v4 was trained."

**Hyperparameter mapping, disclosed as a judgment call, not an identical setup**:
XGBoost's `max_depth=6` (depth-wise tree growth) has no exact LightGBM equivalent —
LightGBM grows leaf-wise. Capped `num_leaves` at 63 (`2**max_depth - 1`) as a
reasonable, comparable complexity budget rather than leaving LightGBM's own default
(31) or letting it grow unbounded; this is a real choice worth revisiting if LightGBM's
numbers look suspicious in either direction. Every other hyperparameter
(`n_estimators=200`, `learning_rate=0.05`, `random_state=42`) is copied directly from
`model.XGB_BASE_PARAMS` for comparability. Class imbalance handled via LightGBM's own
`scale_pos_weight`, computed identically to XGBoost's (`model.compute_scale_pos_weight`,
reused directly — not reimplemented).

Run: `python -m pipeline.training.experiments.lightgbm_benchmark`. Prints a full
side-by-side report (overall pooled test, per-source test, both independent validation
FPRs, and the live-telemetry-sensitivity canary — see `train.py`'s own module docstring
for why that canary exists and what it caught once before) for three model combinations:
RF+XGB (the real v4 ensemble, re-trained fresh here), RF+LightGBM (LightGBM as a
drop-in XGBoost replacement in the same 0.45/0.55-weighted ensemble), and LightGBM alone
(no ensemble, for a clean single-model comparison).

`lightgbm` is NOT added to `backend/requirements.txt` — it is an experimental-only
dependency for this benchmark, not a production dependency, until/unless this
experiment's results justify promoting it (see this module's own report for that
decision).
"""

from __future__ import annotations

import json

import numpy as np
import pandas as pd
from lightgbm import LGBMClassifier

from pipeline.training import dataset, model
from pipeline.training.train import (
    CHOSEN_FLEET_SIEM_BENIGN_SHARE,
    CHOSEN_LIDDS_BENIGN_SHARE,
    _LIVE_BURST_ROWS,
    _LIVE_BUSY_ROW,
    _LIVE_QUIET_ROW,
)

LGBM_NUM_LEAVES = 2**model.XGB_BASE_PARAMS["max_depth"] - 1  # see module docstring


def train_lgbm(X_train: np.ndarray, y_train: np.ndarray, scale_pos_weight: float) -> LGBMClassifier:
    lgbm = LGBMClassifier(
        n_estimators=model.XGB_BASE_PARAMS["n_estimators"],
        learning_rate=model.XGB_BASE_PARAMS["learning_rate"],
        num_leaves=LGBM_NUM_LEAVES,
        random_state=model.XGB_BASE_PARAMS["random_state"],
        n_jobs=model.XGB_BASE_PARAMS["n_jobs"],
        scale_pos_weight=scale_pos_weight,
        verbose=-1,
    )
    lgbm.fit(X_train, y_train)
    return lgbm


def _lgbm_proba(lgbm: LGBMClassifier, X: np.ndarray) -> np.ndarray:
    return lgbm.predict_proba(X)[:, 1]


def _rf_lgbm_ensemble_proba(rf, lgbm: LGBMClassifier, X: np.ndarray) -> np.ndarray:
    """Same 0.45/0.55 weighting as model.ensemble_proba, with LightGBM standing in for
    XGBoost — the direct drop-in-replacement comparison this experiment is testing."""
    p_rf = rf.predict_proba(X)[:, 1]
    p_lgbm = _lgbm_proba(lgbm, X)
    return model.RF_WEIGHT * p_rf + model.XGB_WEIGHT * p_lgbm


def _score_live_canary(score_fn) -> dict:
    """Mirrors train.py's evaluate_live_telemetry_sensitivity, generalized to any
    score_fn(X) -> np.ndarray so it works for all three model combinations here, not
    just the hardcoded (rf, xgb) pair train.py's own version takes."""
    rows = [_LIVE_BUSY_ROW, _LIVE_QUIET_ROW, *_LIVE_BURST_ROWS]
    df = pd.DataFrame(rows)[dataset.FEATURE_COLUMNS]
    X = df.astype("Float64").to_numpy(dtype="float64", na_value=np.nan)
    scores = score_fn(X)
    busy_score, quiet_score = float(scores[0]), float(scores[1])
    burst_scores = scores[2:]
    return {
        "live_busy_score": busy_score,
        "live_quiet_score": quiet_score,
        "live_gap": busy_score - quiet_score,
        "live_burst_mean": float(burst_scores.mean()),
        "live_burst_min": float(burst_scores.min()),
    }


def _report(label: str, y_test: np.ndarray, score: np.ndarray, per_source_test: dict, live_canary: dict) -> dict:
    overall_eval = model.evaluate(y_test, score)
    print(f"[lightgbm_benchmark] === {label} ===")
    print(f"[lightgbm_benchmark] [{label}] overall pooled test: {overall_eval}")
    per_source_eval = {}
    for name, (X_te, y_te) in per_source_test.items():
        s = model.evaluate(y_te, score_fn_cache[label](X_te))
        per_source_eval[name] = s
        print(f"[lightgbm_benchmark] [{label}] {name} test: {s}")
    print(
        f"[lightgbm_benchmark] [{label}] live-telemetry sensitivity: "
        f"busy={live_canary['live_busy_score']:.4f} quiet={live_canary['live_quiet_score']:.4f} "
        f"gap={live_canary['live_gap']:.4f} burst_mean={live_canary['live_burst_mean']:.4f} "
        f"burst_min={live_canary['live_burst_min']:.4f}"
    )
    return {"overall": overall_eval, "per_source": per_source_eval, "live_canary": live_canary}


# populated in main() — label -> score_fn(X) -> np.ndarray, used by _report's per-source loop
score_fn_cache: dict = {}


def main() -> None:
    model.assert_native_missing_support()

    train_sources, validation_df, lidds_exploit_validation_df, _ = dataset.load_all()
    # fleet_siem_file_activity is excluded from every real training pool - see
    # pipeline/training/train.py's main() docstring and
    # pipeline/training/sweep_fleet_siem_file_activity.py for the measured negative
    # result. Dropped here too so this benchmark stays comparable to v4's actual saved
    # numbers, and so it doesn't silently inflate non_lidds_total the way v2's
    # regression happened.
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

    X_train = dataset.to_feature_matrix(pooled_train)
    y_train = dataset.to_label(pooled_train).to_numpy()
    X_test = dataset.to_feature_matrix(pooled_test)
    y_test = dataset.to_label(pooled_test).to_numpy()

    per_source_test = {
        name: (dataset.to_feature_matrix(te_df), dataset.to_label(te_df).to_numpy())
        for name, te_df in test_splits.items()
    }

    scale_pos_weight = model.compute_scale_pos_weight(y_train)
    print(
        f"[lightgbm_benchmark] pooled training set: {len(y_train)} rows, "
        f"{int(y_train.sum())} ransomware / {int((y_train == 0).sum())} benign, "
        f"scale_pos_weight={scale_pos_weight:.4f} (identical split/shares to v4's saved run)"
    )

    rf = model.train_rf(X_train, y_train)
    xgb = model.train_xgb(X_train, y_train, scale_pos_weight)
    lgbm = train_lgbm(X_train, y_train, scale_pos_weight)

    X_val = dataset.to_feature_matrix(validation_df)
    X_lidds_exploit = (
        dataset.to_feature_matrix(lidds_exploit_validation_df) if len(lidds_exploit_validation_df) else None
    )

    combos = {
        "RF+XGB (v4 ensemble, re-trained fresh here)": lambda X: model.ensemble_proba(rf, xgb, X),
        "RF+LightGBM (drop-in XGBoost replacement)": lambda X: _rf_lgbm_ensemble_proba(rf, lgbm, X),
        "LightGBM alone (no ensemble)": lambda X: _lgbm_proba(lgbm, X),
    }

    results = {}
    for label, score_fn in combos.items():
        score_fn_cache[label] = score_fn
        test_score = score_fn(X_test)
        live_canary = _score_live_canary(score_fn)
        results[label] = _report(label, y_test, test_score, per_source_test, live_canary)

        val_score = score_fn(X_val)
        val_fpr = float((val_score >= model.DEFAULT_THRESHOLD).mean())
        print(
            f"[lightgbm_benchmark] [{label}] Linux-APT-2024 validation ({len(validation_df)} windows): "
            f"FPR = {val_fpr:.4f}"
        )
        results[label]["linux_apt_2024_validation_fpr"] = val_fpr

        if X_lidds_exploit is not None:
            lidds_score = score_fn(X_lidds_exploit)
            lidds_fpr = float((lidds_score >= model.DEFAULT_THRESHOLD).mean())
            print(
                f"[lightgbm_benchmark] [{label}] LID-DS exploit validation "
                f"({len(lidds_exploit_validation_df)} windows): FPR = {lidds_fpr:.4f}"
            )
            results[label]["lidds_exploit_validation_fpr"] = lidds_fpr

    print("\n[lightgbm_benchmark] === side-by-side summary ===")
    print(
        f"{'combo':<42} {'overall F1':>10} {'overall FPR':>11} {'APT FPR':>9} "
        f"{'LIDDS-exploit FPR':>18} {'live burst_min':>15}"
    )
    for label, r in results.items():
        overall_fpr = r["overall"]["false_positive_rate"]
        print(
            f"{label:<42} {r['overall']['f1']:>10.4f} "
            f"{overall_fpr if overall_fpr is None else f'{overall_fpr:.4f}':>11} "
            f"{r['linux_apt_2024_validation_fpr']:>9.4f} "
            f"{r.get('lidds_exploit_validation_fpr', float('nan')):>18.4f} "
            f"{r['live_canary']['live_burst_min']:>15.4f}"
        )

    print(
        "\n[lightgbm_benchmark] Compare against models/registry/v4/metadata.json's saved "
        "RF+XGB numbers (overall F1=0.8689, overall FPR=0.0620, APT FPR=0.3662, "
        "LID-DS-exploit FPR=0.0874, live burst_min=0.9341) to confirm this run's own "
        "RF+XGB re-train matches the saved v4 baseline before trusting the LightGBM "
        "comparison numbers above it."
    )


if __name__ == "__main__":
    main()
