"""Feature module for the Zenodo 19617322 "Linux Ransomware Analysis Reports"
source (research spike, 2026-11-29/30): 16 real modern Linux ransomware
families (2021-2025) run through ELFEN, same report schema as `elfen.py`'s
own source. Added to fix a real gap v5 had: the elfen/lifecycle/en2025
sources' own ransomware-positive rows all have `distinct_paths_touched`
imputed `= unique_extensions_touched` for lack of real raw data, so the
model had never seen a ransomware example where path-diversity and
extension-diversity genuinely diverge (real ransomware: hundreds of
distinct files, one consistent ransom extension). This source's raw data
is genuine, not imputed, for that column.

Source: data/normalized/linux_ransomware_2025_raw_events.parquet - built by
~/Downloads/elfen_linux_ransomware_preprocessing.py's normalize_reports()
against the extracted Zenodo archive (not re-run here; that script's own
docstring has the full reasoning and is the source of truth for the
normalize step. This module only does the raw-events -> windowed-features
step, mirroring elfen.py's own load()/main() shape so this source loads
the same way every other Tier-1 source does).

32 real samples across all 16 families -> 182 training windows.

Found when this was first combined with v5 (ad hoc, before this module
existed): real LockBit recall (held out, never trained on) improved
9.1% -> 45.5% - but this source alone has no benign counterpart, which
roughly quadrupled false-positive rate on other validation sets. That's
exactly why elfen_benign_2026.py exists as a paired source - this module
should never be evaluated or deployed without it in the same training run.

Output: data/features/linux_ransomware_2025_features.parquet,
training_eligible=true throughout (every row here is a real, confirmed
ransomware execution).
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import polars as pl

from pipeline.features.entropy import entropy_from_repr
from pipeline.features.schema import validate_features
from pipeline.features.windowing import build_feature_windows

IN_PATH = (
    Path(__file__).resolve().parents[2]
    / "data"
    / "normalized"
    / "linux_ransomware_2025_raw_events.parquet"
)
OUT_PATH = (
    Path(__file__).resolve().parents[2]
    / "data"
    / "features"
    / "linux_ransomware_2025_features.parquet"
)

SOURCE_DATASET = "linux_ransomware_2025"
WINDOW_SEC = 30

_BUFFER_RE = re.compile(r"buffer:\s*b'(.*)'\s*\nsize:", re.S)


def _parse_row(raw_fields: str) -> dict:
    d = json.loads(raw_fields)
    func = d.get("func")
    is_write = func == "write"
    entropy_bits = None
    if is_write:
        m = _BUFFER_RE.search(d.get("args") or "")
        if m:
            try:
                entropy_bits = entropy_from_repr(m.group(1))
            except Exception:
                entropy_bits = None
    return {
        "is_write": is_write,
        "is_read": func == "read",
        "is_rename": func in ("rename", "renameat", "renameat2"),
        "entropy_bits": entropy_bits,
    }


def _event_type(raw_fields: str) -> str:
    func = json.loads(raw_fields).get("func", "")
    if func in ("open", "openat", "read", "readlink", "fcntl"):
        return "file_access"
    if func in ("write", "rename", "renameat", "renameat2"):
        return "file_modify"
    if func in ("unlink", "unlinkat", "rmdir"):
        return "file_delete"
    return "other"


def load() -> tuple[pl.DataFrame, dict]:
    df = pl.read_parquet(IN_PATH)
    n_in = df.height

    parsed = pl.DataFrame([_parse_row(rf) for rf in df["raw_fields"].to_list()])
    df = pl.concat([df, parsed], how="horizontal")

    n_write = int(df["is_write"].sum())
    n_write_with_entropy = int(df["entropy_bits"].is_not_null().sum())

    df = df.with_columns(
        [
            # Already a float seconds-of-day value from the preprocessing
            # script's own _ts_to_seconds() - unlike elfen.py's source,
            # which stores an ISO8601 string and needs str.to_datetime().
            pl.col("timestamp_seconds").alias("t_seconds"),
            pl.col("file_path")
            .str.to_lowercase()
            .str.extract(r"(\.[a-z0-9]+)$", 1)
            .alias("extension"),
        ]
    )
    n_null_ts = int(df["t_seconds"].is_null().sum())
    if n_null_ts:
        df = df.filter(pl.col("t_seconds").is_not_null())

    df = df.with_columns(
        pl.col("raw_fields").map_elements(_event_type, return_dtype=pl.Utf8).alias("event_type")
    )

    windows = build_feature_windows(
        df, window_sec=WINDOW_SEC, source_dataset=SOURCE_DATASET, training_eligible=True
    )
    stats = {
        "rows_in": n_in,
        "rows_dropped_unparseable_timestamp": n_null_ts,
        "windows_out": windows.height,
        "write_events": n_write,
        "write_events_with_entropy": n_write_with_entropy,
    }
    return windows, stats


def main() -> None:
    windows, stats = load()
    validated = validate_features(windows.to_pandas())
    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    validated.to_parquet(OUT_PATH, index=False)

    print(f"[linux-ransomware-2025-features] {stats}")
    print(f"[linux-ransomware-2025-features] windows written: {len(validated)}")
    print(f"[linux-ransomware-2025-features] wrote {OUT_PATH}")


if __name__ == "__main__":
    main()
