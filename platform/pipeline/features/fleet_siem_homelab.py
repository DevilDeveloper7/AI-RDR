"""Feature module for the fleet-siem homelab benign process-spawn source (Tier 1) —
closes the task 3.x gap noted while first scoping this effort: no prior training
source captured broad `PROCESS_SPAWN`-category telemetry the same way linux_apt_2024
does (via Wazuh alerts, not raw syscall traces) — see
planning/fleet-siem-benign-data-progress.md Phase 3 for the full backstory.

Source: data/normalized/fleet_siem_homelab_raw_events.parquet (1,654,831 rows, all
`event_type="process_spawn"`, `label="benign"`/`label_type="benign_baseline"` — real,
continuous homelab server activity, not a staged workload). `training_eligible=True`
throughout, unlike linux_apt_2024 (validation-only) — this is genuine benign baseline
data, exactly what the SDD's own imbalance-fix methodology needs more of.

Three things disclosed up front, none a bug in this module:

- `is_write`/`is_read`/`is_rename` are all `False` for every row. This source captures
  exactly one thing — a process was spawned (`execve`) — never a file read/write/
  rename syscall; `event_type="process_spawn"` already carries that signal into
  `event_mask` via `event_categories.canonical_bit_expr` without needing any of these
  three booleans to be true. Setting them True would be fabricating file-I/O activity
  this source never actually observed.
- `entropy_bits` is null throughout — this source has no byte content at all (it's
  process-spawn metadata: pid/exe path/parent pid), matching linux_apt_2024's own
  documented "nothing to derive entropy from" position exactly, for the same reason.
- `extension` is still computed from `file_path` (the spawned process's resolved
  executable path, e.g. `/usr/bin/curl`) for schema consistency with every other
  module, even though it's expected to be null for the overwhelming majority of rows
  (binaries in `/usr/bin`/`/bin` etc. have no extension) — not treated as a gap, just
  an accurate reflection of what this source's file_path actually is.

`process_id` is real and non-null here (unlike linux_apt_2024, which has none at all),
so windowing groups by actual `(sample_id, process_id)` pairs rather than one giant
per-sample_id=per-host-day group.

Output: data/features/fleet_siem_homelab_features.parquet.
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
    / "fleet_siem_homelab_raw_events.parquet"
)
OUT_PATH = (
    Path(__file__).resolve().parents[2]
    / "data"
    / "features"
    / "fleet_siem_homelab_features.parquet"
)

SOURCE_DATASET = "fleet_siem_homelab"
WINDOW_SEC = 30


def load() -> tuple[pl.DataFrame, dict]:
    df = pl.read_parquet(IN_PATH)
    n_in = df.height

    df = df.with_columns(
        [
            pl.lit(False).alias("is_write"),
            pl.lit(False).alias("is_read"),
            pl.lit(False).alias("is_rename"),
            pl.lit(None, dtype=pl.Float64).alias("entropy_bits"),
            pl.col("file_path")
            .str.to_lowercase()
            .str.extract(r"(\.[a-z0-9]+)$", 1)
            .alias("extension"),
            (
                pl.col("timestamp")
                .str.to_datetime(format="%Y-%m-%dT%H:%M:%S%.fZ", time_unit="ms", strict=False)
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

    print(f"[fleet_siem_homelab-features] {stats}")
    print(f"[fleet_siem_homelab-features] windows written: {len(validated)}")
    # The actual point of this whole effort: confirm event_mask now carries the
    # PROCESS_SPAWN bit broadly, not assumed - see event_categories.py's own bit value.
    process_spawn_bit = 1 << 3
    has_process_spawn = (validated["event_mask"].astype("int64") & process_spawn_bit) != 0
    print(
        f"[fleet_siem_homelab-features] windows with PROCESS_SPAWN bit set: "
        f"{int(has_process_spawn.sum())}/{len(validated)} "
        f"({100.0 * has_process_spawn.mean():.1f}%)"
    )
    print(f"[fleet_siem_homelab-features] entropy_score non-null windows: {validated['entropy_score'].notna().sum()}")
    print(f"[fleet_siem_homelab-features] wrote {OUT_PATH}")


if __name__ == "__main__":
    main()
