"""Score the real attempt-7 LockBit Falco capture through v5's OWN
feature pipeline and trained ensemble - both before and after the
linux_ransomware_2025 + elfen_benign_2026 pairing - directly answering
whether that retrain changes real LockBit detection, not just the
generic validation-set metrics compare_elfen_benign_pairing.py checks.
Never calls registry.save() - this is scoring/comparison only.
"""
import json
from pathlib import Path

import polars as pl

from pipeline.features.schema import validate_features
from pipeline.features.windowing import build_feature_windows
from pipeline.training import dataset, model, train

RAW_EVENTS_PATH = Path("/home/user/ai-rdr-pavel-m2-eval/real_lockbit_v5_raw_events.parquet")
DATA_DIR = Path(__file__).resolve().parents[2] / "data" / "features"
RANSOMWARE_PATH = DATA_DIR / "linux_ransomware_2025_features.parquet"
BENIGN_PATH = DATA_DIR / "elfen_benign_2026_features.parquet"
RANSOMWARE_MOVED = DATA_DIR / "linux_ransomware_2025_features.parquet.movedaside"
BENIGN_MOVED = DATA_DIR / "elfen_benign_2026_features.parquet.movedaside"


def build_real_lockbit_features() -> pl.DataFrame:
    df = pl.read_parquet(RAW_EVENTS_PATH)
    windows = build_feature_windows(
        df, window_sec=30, source_dataset="real_lockbit_attempt7", training_eligible=False
    )
    validated = validate_features(windows.to_pandas())
    return validated


def train_ensemble():
    model.assert_native_missing_support()
    train_sources, validation_df, lidds_exploit_validation_df, _ = dataset.load_all()
    hard_negative_df = train.load_fleet_file_activity_hard_negative_benign()
    result = train.run_one(
        "score-real-lockbit",
        train_sources,
        validation_df,
        lidds_exploit_validation_df,
        target_fleet_file_activity_benign_share=train.CHOSEN_FLEET_FILE_ACTIVITY_BENIGN_SHARE,
        hard_negative_df=hard_negative_df,
    )
    return result["rf"], result["xgb"]


def score(label: str, real_features) -> None:
    rf, xgb = train_ensemble()
    X = dataset.to_feature_matrix(real_features)
    probs = model.ensemble_proba(rf, xgb, X)
    print(f"\n=== {label} ===")
    for i, (row, p) in enumerate(zip(real_features.to_dict("records"), probs)):
        alert = p >= model.DEFAULT_THRESHOLD
        print(
            f"window {i}: n_events={row['n_events']:.0f} file_mod_rate={row['file_mod_rate']:.4f} "
            f"write_read_ratio={row['write_read_ratio']:.4f} rename_rate={row['rename_rate']:.4f} "
            f"unique_ext={row['unique_extensions_touched']:.0f} entropy_score={row.get('entropy_score')} "
            f"p(ransomware)={p:.4f} threshold={model.DEFAULT_THRESHOLD} "
            f"{'ALERT' if alert else 'benign'}"
        )


if __name__ == "__main__":
    real_features = build_real_lockbit_features()
    print(f"[real-lockbit] {len(real_features)} real windows built from the attempt-7 capture")
    print(real_features[["sample_id", "n_events", "file_mod_rate", "write_read_ratio",
                          "rename_rate", "unique_extensions_touched", "entropy_score"]].to_string())

    print("\n=== Scoring through v5 WITH the pairing (current state) ===")
    score("AFTER (with linux_ransomware_2025 + elfen_benign_2026)", real_features)

    print("\n=== Moving the two new source files aside for 'before' ===")
    RANSOMWARE_PATH.rename(RANSOMWARE_MOVED)
    BENIGN_PATH.rename(BENIGN_MOVED)
    try:
        score("BEFORE (without the pairing)", real_features)
    finally:
        RANSOMWARE_MOVED.rename(RANSOMWARE_PATH)
        BENIGN_MOVED.rename(BENIGN_PATH)
        print("\n=== Restored both source files ===")
