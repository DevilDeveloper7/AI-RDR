"""Feature module for the ELFEN benign-counterpart source (research spike,
2026-11-30): real, genuinely benign Linux ELF binaries run through our own
ELFEN sandbox - built specifically to pair with linux_ransomware_2025.py,
which has no benign counterpart of its own and roughly quadrupled
false-positive rate on other validation sets when combined with v5 alone.

20 real sandbox runs submitted via ELFEN's own API (one statically-linked
binary, `benign_fileops`, exercising varied real file I/O - list/find/cat/
copy/archive/compress/rename/delete/script/checksum - since ELFEN's guest
is a minimal Buildroot image that can't run dynamically-linked host
binaries like /bin/ls). 19 of the 20 produced real fileops data (one
`checksum /etc/hostname` run produced zero file events - excluded, not a
fabricated negative).

Real quirk this source needed, not present in any other ELFEN-derived
source: ELFEN renames every submission to a random string before
execution (anti-evasion for real malware samples), so all 20 runs here
share the SAME sha256 (one binary, 20 different `execution_arguments`
behaviors) - elfen_linux_ransomware_preprocessing.py's own
normalize_reports() derives sample identity from sha256, which would
collapse all 20 real, distinct runs into one fake "sample". This
module's raw_events parquet instead derives sample_id from each
submission's own UUID (see
~/ai-rdr-pavel-m2-eval/normalize_elfen_benign.py, the one-off script that
built data/normalized/elfen_benign_2026_raw_events.parquet - not re-run
here, same division of labor as linux_ransomware_2025.py).

19 real samples -> 38 training windows. Small relative to the other
Tier-1 sources - a first real benign counterpart to validate the pairing
works, not a claim of statistical sufficiency on its own.

Output: data/features/elfen_benign_2026_features.parquet,
training_eligible=true throughout (every row here is a real, confirmed
benign execution - no ransomware-positive rows in this source).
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
    / "elfen_benign_2026_raw_events.parquet"
)
OUT_PATH = (
    Path(__file__).resolve().parents[2]
    / "data"
    / "features"
    / "elfen_benign_2026_features.parquet"
)

SOURCE_DATASET = "elfen_benign_2026"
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

    print(f"[elfen-benign-2026-features] {stats}")
    print(f"[elfen-benign-2026-features] windows written: {len(validated)}")
    print(f"[elfen-benign-2026-features] wrote {OUT_PATH}")


if __name__ == "__main__":
    main()
