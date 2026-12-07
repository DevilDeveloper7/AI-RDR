"""One-off before/after comparison for the linux_ransomware_2025 +
elfen_benign_2026 paired source addition (research spike, 2026-11-30).
Calls train.py's own run_one() directly - the real training+eval
machinery, same code path main() uses - but does NOT call
registry.save(), so this never persists a new model version. That
decision is explicitly the user's to make, not made here.

"before" = the two new source files temporarily moved aside so
dataset.load_all() falls back to its own "not present" branch; "after" =
restored. Same process, same chosen subsample shares, so the only
difference between the two runs is whether these two sources are in the
pool.
"""
import json
from pathlib import Path

from pipeline.training import dataset, model, train

DATA_DIR = Path(__file__).resolve().parents[2] / "data" / "features"
RANSOMWARE_PATH = DATA_DIR / "linux_ransomware_2025_features.parquet"
BENIGN_PATH = DATA_DIR / "elfen_benign_2026_features.parquet"
RANSOMWARE_MOVED = DATA_DIR / "linux_ransomware_2025_features.parquet.movedaside"
BENIGN_MOVED = DATA_DIR / "elfen_benign_2026_features.parquet.movedaside"


def run(label: str) -> dict:
    model.assert_native_missing_support()
    train_sources, validation_df, lidds_exploit_validation_df, _ = dataset.load_all()
    hard_negative_df = train.load_fleet_file_activity_hard_negative_benign()
    result = train.run_one(
        label,
        train_sources,
        validation_df,
        lidds_exploit_validation_df,
        target_fleet_file_activity_benign_share=train.CHOSEN_FLEET_FILE_ACTIVITY_BENIGN_SHARE,
        hard_negative_df=hard_negative_df,
    )
    return result


def summarize(label: str, r: dict) -> None:
    pse = r["per_source_eval"]
    print(f"\n=== {label} ===")
    print(f"apt_fpr={r['apt_fpr']:.4f}  hard_negative_fpr={r['hard_negative_fpr']:.4f}  "
          f"lidds_exploit_fpr={r['lidds_exploit_fpr']:.4f}")
    print(f"live_busy={r['live_busy_score']:.4f}  live_quiet={r['live_quiet_score']:.4f}  "
          f"live_gap={r['live_gap']:.4f}")
    def _fmt(v):
        return "n/a" if v is None else f"{v:.4f}"

    for name in sorted(pse.keys()):
        s = pse[name]
        print(f"  {name:28s} recall={_fmt(s.get('recall'))}  "
              f"fpr={_fmt(s.get('false_positive_rate'))}  "
              f"n={s.get('n', '?')} n_pos={s.get('n_positive', '?')} n_neg={s.get('n_negative', '?')}")


if __name__ == "__main__":
    print("=== Running WITH linux_ransomware_2025 + elfen_benign_2026 (current state) ===")
    after = run("after (with pairing)")
    summarize("AFTER (with pairing)", after)

    print("\n=== Moving the two new source files aside for a clean 'before' comparison ===")
    RANSOMWARE_PATH.rename(RANSOMWARE_MOVED)
    BENIGN_PATH.rename(BENIGN_MOVED)
    try:
        before = run("before (without pairing)")
        summarize("BEFORE (without pairing)", before)
    finally:
        RANSOMWARE_MOVED.rename(RANSOMWARE_PATH)
        BENIGN_MOVED.rename(BENIGN_PATH)
        print("\n=== Restored both source files ===")

    with open("/tmp/elfen_benign_pairing_comparison.json", "w") as f:
        json.dump({"before": before, "after": after}, f, default=str, indent=2)
    print("\nWrote /tmp/elfen_benign_pairing_comparison.json")
