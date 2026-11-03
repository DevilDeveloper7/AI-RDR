"""Feature module for the fleet-siem homelab benign FILE-ACTIVITY source (Tier 1) —
the sibling of fleet_siem_homelab.py (process-spawn), capturing real file
read/write/rename/delete syscalls instead of execve. See
pipeline/loaders/fleet_siem_file_activity.py's module docstring for the full backstory
and the per-syscall event_type/is_write/is_read/is_rename judgment calls.

Source: data/normalized/fleet_siem_file_activity_raw_events.parquet, `label="benign"`/
`label_type="benign_baseline"`, `training_eligible=True` — real, continuous homelab
server activity (4 VMs, 2026-10-29 through 2026-11-01), not a staged workload.

Two things disclosed up front, neither a bug:

- `is_write`/`is_read`/`is_rename` are **not** fabricated here — unlike the
  process-spawn sibling, this source genuinely captures file I/O, so these three
  booleans were already computed for real in the loader (from the actual syscall and,
  for `open`/`openat`, the real `O_ACCMODE` flag bits) and are read straight through
  here, not reset to a constant. They carry real nulls for the ~0.8% of rows
  (`openat2`) where the access mode genuinely isn't recoverable from an audit record —
  `.sum()` in `build_feature_windows` skips nulls, i.e. "unknown, not counted either
  way", which is the honest behavior, not a fabricated guess.
- `entropy_bits` is null throughout, same reasoning as every other Wazuh-alert-level
  source in this project (linux_apt_2024, fleet_siem_homelab): audit records carry
  file *metadata*, never byte content, so there is nothing to derive entropy from.
- `extension` is computed from `file_path` (the resolved target file's path) — unlike
  the process-spawn sibling, this is a real file path the overwhelming majority of the
  time (not a process binary used as a stand-in), though it inherits the loader's own
  disclosed rename-row imprecision (Wazuh's decoder keeps whichever `PATH` item it
  parsed last, not necessarily the true renamed file).

`process_id` is real and non-null here, so windowing groups by actual
`(sample_id, process_id)` pairs, same as the process-spawn sibling.

Output: data/features/fleet_siem_file_activity_features.parquet.
"""

from __future__ import annotations

from pathlib import Path

import polars as pl

from pipeline.features.schema import validate_features
from pipeline.features.windowing import build_feature_windows

IN_PATH = (
    Path(__file__).resolve().parents[2]
    / "data"
    / "normalized"
    / "fleet_siem_file_activity_raw_events.parquet"
)
OUT_PATH = (
    Path(__file__).resolve().parents[2]
    / "data"
    / "features"
    / "fleet_siem_file_activity_features.parquet"
)

SOURCE_DATASET = "fleet_siem_file_activity"
WINDOW_SEC = 30

# The export's own timestamp shape: ISO-8601 with a numeric UTC offset
# ("...896+0000"), not a literal "Z" — unlike fleet_siem_homelab's source, which
# already carried real "Z"-suffixed timestamps straight from Wazuh's @timestamp.
_TS_FORMAT = "%Y-%m-%dT%H:%M:%S%.f%z"


def load() -> tuple[pl.DataFrame, dict]:
    df = pl.read_parquet(IN_PATH)
    n_in = df.height

    df = df.with_columns(
        [
            pl.col("file_path")
            .str.to_lowercase()
            .str.extract(r"(\.[a-z0-9]+)$", 1)
            .alias("extension"),
            pl.lit(None, dtype=pl.Float64).alias("entropy_bits"),
            (
                pl.col("timestamp")
                .str.to_datetime(format=_TS_FORMAT, time_unit="ms", strict=False)
                .dt.epoch(time_unit="ms")
                / 1000.0
            ).alias("t_seconds"),
        ]
    )

    n_null_ts = int(df["t_seconds"].is_null().sum())
    if n_null_ts:
        df = df.filter(pl.col("t_seconds").is_not_null())

    windows = build_feature_windows(
        df, window_sec=WINDOW_SEC, source_dataset=SOURCE_DATASET, training_eligible=True
    )
    stats = {
        "rows_in": n_in,
        "rows_dropped_unparseable_timestamp": n_null_ts,
        "windows_out": windows.height,
        "distinct_host_day_samples": df["sample_id"].n_unique(),
        "distinct_process_ids": df["process_id"].n_unique(),
    }
    return windows, stats


def main() -> None:
    windows, stats = load()
    validated = validate_features(windows.to_pandas())
    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    validated.to_parquet(OUT_PATH, index=False)

    print(f"[fleet_siem_file_activity-features] {stats}")
    print(f"[fleet_siem_file_activity-features] windows written: {len(validated)}")
    # Confirm the FILE_ACCESS/FILE_MODIFY/FILE_DELETE bits actually show up broadly,
    # not just PROCESS_SPAWN (the sibling module's own equivalent sanity check).
    file_access_bit = 1 << 0
    file_modify_bit = 1 << 1
    file_delete_bit = 1 << 2
    mask = validated["event_mask"].astype("int64")
    for name, bit in (
        ("FILE_ACCESS", file_access_bit),
        ("FILE_MODIFY", file_modify_bit),
        ("FILE_DELETE", file_delete_bit),
    ):
        has_bit = (mask & bit) != 0
        print(
            f"[fleet_siem_file_activity-features] windows with {name} bit set: "
            f"{int(has_bit.sum())}/{len(validated)} ({100.0 * has_bit.mean():.1f}%)"
        )
    print(f"[fleet_siem_file_activity-features] mean write_read_ratio: {validated['write_read_ratio'].mean():.3f}")
    print(f"[fleet_siem_file_activity-features] mean rename_rate: {validated['rename_rate'].mean():.4f}")
    print(f"[fleet_siem_file_activity-features] entropy_score non-null windows: {validated['entropy_score'].notna().sum()} (expected 0)")
    print(f"[fleet_siem_file_activity-features] wrote {OUT_PATH}")


if __name__ == "__main__":
    main()
