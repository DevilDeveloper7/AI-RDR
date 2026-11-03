"""fleet-siem-benign-data Phase 4 retrain attempt for `fleet_siem_file_activity`
(planning/fleet-siem-benign-data-progress.md) — isolated, same pattern as
`experiments/lightgbm_benchmark.py`: reuses `dataset.load_all()` and
`train.run_one()`/`train.CHOSEN_LIDDS_BENIGN_SHARE`/`train.CHOSEN_FLEET_SIEM_BENIGN_SHARE`
directly, but **never calls `ModelRegistry.save()`**. `pipeline/training/train.py`'s own
`main()` deliberately excludes `fleet_siem_file_activity` from its real, registry-saving
production path and points here for why — read this module's result before touching
either file.

**Real, measured NEGATIVE result — this source is NOT used for live-model training.**

The exact same escalating-subsample methodology that worked for `fleet_siem_homelab`
(LID-DS fixed at 1%, then sweep the new source, picking the highest share that stays
clearly on the safe side of any live-telemetry-sensitivity cliff) was applied here, one
step further out (LID-DS fixed at 1%, fleet_siem_homelab ALSO now fixed at 1%, sweep
`fleet_siem_file_activity`). Unlike fleet_siem_homelab's clean 1.0–1.5% cliff with a
comfortable safe zone below it, this source has **no usable safe operating point**:

    share    kept rows   live_busy   live_gap   live_burst_min   APT FPR
    0.01%    2           0.906       +0.213     0.892            48.2%  (worse than v4's 36.6%)
    0.03%    7           0.598       -0.027     0.525            28.7%
    0.05%    12          0.315       -0.316     0.286            25.7%
    0.10%    24          0.721       +0.138     0.619            ~30%   (non-monotonic, still fragile)
    1.0%     243         0.014       -0.648     0.009            24.6%
    5.0%     1,222       0.005       -0.702     0.001            33.5%

(Full 14-candidate broad sweep + the fine low-end diagnostic both reproduced below via
`main()` — these are the real printed numbers from running it, not hand-picked.)

Going from 2 kept rows to 7 is enough to flip the live-telemetry-sensitivity canary from
healthy (`live_gap` positive) to broken (negative) — and the regression only deepens
from there, never recovering even at high shares. The *only* tested point that stays
safe (2 rows) doesn't help Linux-APT-2024 FPR either — it gets WORSE (36.6% → 48.2%),
most plausibly just sampling noise from such a tiny subsample, not a real signal.

**Why this is worse than fleet_siem_homelab's own cliff, not just "another one"**:
fleet_siem_homelab is 100% `PROCESS_SPAWN`-only (`event_mask=8`) — structurally
orthogonal to the live write-burst canary's shape (`event_mask=2`, i.e. `FILE_MODIFY`),
so it could only hurt indirectly, via general class-imbalance pressure, which only
mattered once its share got large (hence the 1.0–1.5% cliff). `fleet_siem_file_activity`
instead carries REAL `FILE_MODIFY` + nonzero `write_read_ratio` rows (see
`pipeline/features/fleet_siem_file_activity.py`'s own docstring — this source genuinely
captures real file I/O, unlike the process-spawn sibling) — i.e. real benign examples
sitting DIRECTLY in the same feature subspace as the live write-burst detection canary.
Even a handful of them teaches the ensemble "this shape is benign" strongly enough to
override the signal from every other source, because apparently nothing else in the
pool reliably occupies that same specific subspace with a benign label. This is a
structural mismatch between this source's real content and what the live detector needs
to stay sensitive to, not a dosage problem a smaller share can fix.

**A first attempt got this wrong before this script existed**: `train.py`'s sweep
auto-saved a "final" run at 1% share to the model registry as `v5`. That artifact was
found to score a real ransomware-shaped write burst (`live_busy_score`) at 1.4%
probability — a live false-negative regression no offline metric would have caught —
and was deleted. `v4` remains the production model; `train.py`'s own production path
now hard-excludes `fleet_siem_file_activity` and documents why in its own docstring.

**Not attempted here, left for a future task if this source is revisited**: stratified
subsampling that specifically avoids the colliding `FILE_MODIFY`/`write_read_ratio`
subspace, or feature-level mitigation, or using this source for offline validation only
(like Linux-APT-2024) rather than as a training-pool contributor. See
diploma/planning/fleet-siem-benign-data-progress.md's Phase 4 section for the project's
own "what done looks like" — an honest negative result, reported with the same rigor as
a positive one, is itself a valid outcome here.

Usage: `python -m pipeline.training.sweep_fleet_siem_file_activity`
"""

from __future__ import annotations

from pipeline.training import dataset, model, train

# Broad grid (same shape as fleet_siem_homelab's own v4 sweep) plus a fine low-end grid
# — added after the FIRST broad-grid run showed the regression was already present at
# its smallest candidate (0.1%), the same "the first grid wasn't fine enough" situation
# v4's own fleet_siem_homelab sweep hit near its cliff.
CANDIDATE_SHARES_BROAD = [
    0.001, 0.002, 0.005, 0.01, 0.012, 0.015, 0.02, 0.05, 0.10, 0.15, 0.20, 0.25, 0.40, 0.50,
]
CANDIDATE_SHARES_FINE_LOW_END = [0.00001, 0.00005, 0.0001, 0.0003, 0.0005, 0.0007]


def _fmt(x) -> str:
    return f"{x:.4f}" if isinstance(x, float) else "N/A"


def main() -> None:
    model.assert_native_missing_support()

    train_sources, validation_df, lidds_exploit_validation_df, _ = dataset.load_all()
    # Built from the FULL fleet_siem_file_activity parquet, independent of whatever
    # this sweep subsamples into the training pool - a real held-out stress test, not
    # just the 2-point synthetic canary. Note this set and the training pool DO draw
    # from the same source file here (unlike main()'s production path, which excludes
    # fleet_siem_file_activity from training entirely) - a candidate share could, in
    # principle, include some of these exact rows in training at high shares. Harmless
    # for what this check is used for (comparing candidates relative to each other and
    # to the v4 baseline), but worth knowing before over-interpreting a share where
    # hard_negative_fpr looks suspiciously good.
    hard_negative_df = train.load_fleet_file_activity_hard_negative_benign()

    print(
        "[sweep-ffa] === fleet_siem_file_activity sweep (LID-DS fixed at "
        f"{train.CHOSEN_LIDDS_BENIGN_SHARE:.0%}, fleet_siem_homelab fixed at "
        f"{train.CHOSEN_FLEET_SIEM_BENIGN_SHARE:.0%}) — NEVER saves to the registry ==="
    )
    print(f"[sweep-ffa] REAL hard-negative set: {len(hard_negative_df)} windows")

    all_shares = sorted(set(CANDIDATE_SHARES_FINE_LOW_END + CANDIDATE_SHARES_BROAD))
    results = []
    for share in all_shares:
        r = train.run_one(
            f"sweep ffa target={share:.4%}",
            train_sources,
            validation_df,
            lidds_exploit_validation_df,
            target_fleet_file_activity_benign_share=share,
            hard_negative_df=hard_negative_df,
        )
        results.append(r)

    print("\n[sweep-ffa] === summary ===")
    print(
        f"{'target':>9} {'kept':>7} {'achieved':>9} {'APT FPR':>9} {'EN2025 FPR':>11} "
        f"{'Lifecycle recall':>17} {'hard-neg FPR':>13} {'live busy':>10} {'live gap':>9} "
        f"{'live burst_min':>15}"
    )
    for r in results:
        print(
            f"{r['target_fleet_file_activity_benign_share']:>9.4%} "
            f"{r['fleet_file_activity_kept']:>7} "
            f"{r['fleet_file_activity_achieved_benign_share']:>9.2%} "
            f"{_fmt(r['apt_fpr']):>9} "
            f"{_fmt(r['per_source_eval']['en2025']['false_positive_rate']):>11} "
            f"{_fmt(r['per_source_eval']['lifecycle']['recall']):>17} "
            f"{_fmt(r['hard_negative_fpr']):>13} "
            f"{_fmt(r['live_busy_score']):>10} {_fmt(r['live_gap']):>9} "
            f"{_fmt(r['live_burst_min']):>15}"
        )

    baseline_live_gap = 0.3172890025838979  # v4's own saved value, models/registry/v4/metadata.json
    any_safe_and_helpful = any(
        r["live_gap"] > 0.20
        and r["hard_negative_fpr"] is not None
        and r["hard_negative_fpr"] < 0.10
        and r["apt_fpr"] is not None
        and r["apt_fpr"] < 0.3662
        for r in results
    )
    print(
        f"\n[sweep-ffa] v4 baseline (source excluded) live_gap={baseline_live_gap:.4f}, "
        "APT FPR=0.3662 (models/registry/v4/metadata.json)"
    )
    if any_safe_and_helpful:
        print(
            "[sweep-ffa] UNEXPECTED: found a candidate that is live-sensitivity-safe "
            "(live_gap > 0.20), scores well on the REAL hard-negative set "
            "(hard_negative_fpr < 10%), AND improves APT FPR vs v4 - re-check this "
            "result before trusting this module's own docstring, which currently "
            "documents a negative finding across the exact candidates above."
        )
    else:
        print(
            "[sweep-ffa] CONFIRMED NEGATIVE RESULT: no candidate share is both "
            "live-sensitivity-safe and an improvement over v4's APT FPR. "
            "fleet_siem_file_activity is not used for live-model training — see this "
            "module's own docstring for the full writeup. v4 remains the production "
            "model; nothing here is saved to the registry."
        )


if __name__ == "__main__":
    main()
