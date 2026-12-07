#!/usr/bin/env python3
"""
Builds models/registry/v5/shap_background.joblib - the real background
sample backend/shap_explain.py's TreeExplainers use for probability-space
(interventional) SHAP attribution (task B1.5,
planning/shap-explainability-spec.md).

A SHAP background dataset must be real, representative data - never
synthesized - so this pools a small, fixed random sample from this
project's own offline training feature parquets (data/features/*.parquet,
gitignored - not shipped to production, which is exactly why this
script's OUTPUT is committed instead of the raw data itself).

14 rows per source x however many *_features.parquet files exist under
data/features/ (8 as of v5 - the original 7 plus fleet_siem_file_activity,
2026-11-01), kept under SHAP's own `max_samples=100` default
(TreeExplainer silently re-subsamples past that, logging a warning on
every explainer construction otherwise) while still drawing from every
real source, not just the largest one (fleet_siem_homelab alone has
1.4M rows - an unweighted global sample would be dominated by it).

Usage (one-time / re-run only if the registry's model version changes) -
run from the repo root with it on PYTHONPATH, same as every other script
here that imports pipeline/backend directly:
    PYTHONPATH=. python scripts/build_shap_background.py
"""

from __future__ import annotations

from pathlib import Path

import joblib
import pandas as pd

from pipeline.training.dataset import FEATURE_COLUMNS, _backfill_new_feature_columns, to_feature_matrix

REPO_ROOT = Path(__file__).resolve().parent.parent
FEATURES_DIR = REPO_ROOT / "data" / "features"
OUT_PATH = REPO_ROOT / "models" / "registry" / "v5" / "shap_background.joblib"
PER_SOURCE = 14
RANDOM_STATE = 42


def main() -> None:
    files = sorted(FEATURES_DIR.glob("*_features.parquet"))
    if not files:
        raise SystemExit(f"No feature parquets found under {FEATURES_DIR}")

    frames = []
    for path in files:
        df = pd.read_parquet(path)
        df = _backfill_new_feature_columns(df)
        n = min(PER_SOURCE, len(df))
        frames.append(df[FEATURE_COLUMNS].sample(n=n, random_state=RANDOM_STATE))
        print(f"{path.name}: sampled {n} of {len(df)}")

    pooled = pd.concat(frames, ignore_index=True)
    background = to_feature_matrix(pooled)
    print(f"Background shape: {background.shape}")

    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(background, OUT_PATH)
    print(f"Wrote {OUT_PATH} ({OUT_PATH.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
