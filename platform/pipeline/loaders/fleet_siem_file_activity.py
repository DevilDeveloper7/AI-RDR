"""Loader for the fleet-siem homelab benign FILE-ACTIVITY data (Tier 1 — raw-event).

Source: data/raw/fleet_siem_file_activity/alerts.jsonl.gz — real Wazuh alerts bulk-
exported from the `fleet-siem` manager's OpenSearch indexer (10.20.0.65), rule
100303 ("AI-RDR fleet file-activity: ...") and rule 100305 ("... renamed within ...").
Produced by a broad auditd watch on `open,openat,openat2,creat,rename,renameat,
renameat2,unlink,unlinkat` (`playbooks/ubuntu/setup_fleet_file_activity_monitoring.yml`
in `ansible-devops-staff`) deployed on the same 4 real homelab VMs as the sibling
`fleet_siem_homelab` (process-spawn) source: `ops-agent`, `agent`, `mcp-servers`,
`gitlab`. Collection ran 2026-10-29 through 2026-11-01 (~63h, 2 full calendar days),
then was deliberately stopped — see `diploma/planning/fleet-siem-benign-data-progress.md`
for the process-spawn sibling's own backstory; this source closes a DIFFERENT, narrower
gap (real read/write-shaped FILE_ACCESS/FILE_MODIFY/FILE_DELETE telemetry, broader than
any one path, unlike the honeyfile-scoped `setup_airdr_target.yml` auditd rules).

Unlike the process-spawn sibling, this source captures real file I/O, so `is_write`/
`is_read`/`is_rename`/`event_type` are genuine per-row signal here, not disclosed
constants — computed once, here in the loader (where the raw `full_log` text is still
available), and persisted as extra Tier-1 columns (`strict=False` on `tier1_raw_event_schema`
explicitly allows this). The features module then just reads them back rather than
re-deriving anything.

Per-source judgment calls (disclosed, not spec-given):

- `event_type` / `is_write` / `is_read` / `is_rename`, from the raw auditd `syscall`
  number (the rule only ever fires for exactly 9 syscalls, confirmed against the live
  export — anything else is a genuine anomaly, logged, not silently dropped):
    - `creat` (85): always write-shaped (`O_WRONLY|O_CREAT|O_TRUNC` by definition) →
      `file_modify`, write=True, read=False, rename=False.
    - `rename`/`renameat`/`renameat2` (82/264/316): → `file_modify`, write=True,
      rename=True, read=False.
    - `unlink`/`unlinkat` (87/263): → `file_delete`, write=True, rename=False,
      read=False (a deletion is a write-shaped filesystem mutation, not a read).
    - `open`/`openat` (2/257): genuinely ambiguous from the syscall alone — decoded
      from the real `O_ACCMODE` bits in the audit record's raw `flags` argument
      (`a1` for `open`, `a2` for `openat`, both captured verbatim in `full_log`).
      `O_WRONLY`/`O_RDWR` → `file_modify`+write; `O_RDONLY` → `file_access`+read.
      Verified against real samples before relying on this (e.g. a WRONLY cgroup
      write by a container-init process, an RDWR temp-file open by `alloy` ahead of
      an atomic rename) — this is exactly the "distinguishable later from the
      syscall's flags" design the setup playbook's own comment anticipated, so
      `write_read_ratio` means something here instead of being always-1.0.
    - `openat2` (437, ~0.8% of rows): flags live in a `struct open_how` passed by
      pointer, not inline in the raw syscall args — genuinely not recoverable from
      an audit record alone. `is_write`/`is_read` are left `None` (null) for these
      rows rather than guessed; `event_type` defaults to `file_access` since SOME
      bucket is required (schema: non-nullable) and `open*` is access-shaped by
      default when direction is unknown.
- `file_path` = `data.audit.file.name` when present (null on failed opens where the
  kernel never resolved a path item, e.g. `exit=-2`/ENOENT). **Known limitation**: for
  multi-PATH-record events (renames in particular, `items` > 1 in the raw audit
  record), Wazuh's own `auditd` decoder only retains whichever `type=PATH` item it
  parsed *last* into this field — not necessarily the semantically "real" renamed
  path (confirmed directly: a sample rename's `file.name` was `/tmp/` — a PARENT
  directory entry, not the actual old/new file). Disclosed here, not silently
  trusted as ground truth; `extension`/`unique_extensions_touched` inherit this same
  imprecision for rename rows specifically.
- `host_id` = `agent.name` verbatim — unlike the process-spawn sibling, no
  `edge-agent`/`agent` alias collision exists in this collection window (checked: this
  source's 4 agent names are stable throughout — `ops-agent`, `agent`,
  `mcp-servers`, `gitlab`).
- `process_id` = `data.audit.pid`, coerced from its raw string form to int (null on
  parse failure, never a crash).
- `timestamp` = the export's own `timestamp` field verbatim — real ISO-8601 with a
  numeric `+0000` offset (not `Z`), already absolute UTC, no epoch-or-fallback
  conversion needed.
- `sample_id` = `f"{host_id}_{date}"` (one sample per host per UTC calendar day),
  same reasoning as the process-spawn sibling: this is continuous fleet activity,
  not discrete per-execution runs.
- `raw_fields`: JSON-serialized `agent`, `rule`, `data_audit` — mirrors the sibling's
  shape. Deliberately does **not** also carry `full_log` (would roughly 10x the
  on-disk size of a 27M-row parquet for marginal benefit) — the flag decode that
  needs `full_log` happens once, here, at load time; its *result* is what's
  persisted.

Output: data/normalized/fleet_siem_file_activity_raw_events.parquet
"""

from __future__ import annotations

import gzip
import json
import re
from collections import Counter
from collections.abc import Iterator
from pathlib import Path

import pandas as pd

from pipeline.schema import validate_tier1

DATA_DIR = Path(__file__).resolve().parents[2] / "data" / "raw" / "fleet_siem_file_activity"
OUT_PATH = (
    Path(__file__).resolve().parents[2]
    / "data"
    / "normalized"
    / "fleet_siem_file_activity_raw_events.parquet"
)

RAW_ALERTS_PATH = DATA_DIR / "alerts.jsonl.gz"

SOURCE_DATASET = "fleet_siem_file_activity"

# The exact 9 syscalls the fleet-wide auditd rule watches
# (setup_fleet_file_activity_monitoring.yml) — anything else showing up here would
# be a real anomaly in the export, not expected.
_WRITE_MODIFY = {"85"}  # creat
_RENAME = {"82", "264", "316"}  # rename, renameat, renameat2
_DELETE = {"87", "263"}  # unlink, unlinkat
_OPEN_FLAGS_ARG = {"2": "a1", "257": "a2"}  # open -> a1, openat -> a2
_OPEN_AMBIGUOUS = {"437"}  # openat2 - flags not recoverable from raw args

_KNOWN_SYSCALLS = _WRITE_MODIFY | _RENAME | _DELETE | set(_OPEN_FLAGS_ARG) | _OPEN_AMBIGUOUS

_FLAG_RE_CACHE: dict[str, re.Pattern] = {}


def _flag_value(full_log: str, arg_name: str) -> int | None:
    pattern = _FLAG_RE_CACHE.setdefault(arg_name, re.compile(rf"\b{arg_name}=([0-9a-fA-F]+)\b"))
    m = pattern.search(full_log)
    if not m:
        return None
    try:
        return int(m.group(1), 16)
    except ValueError:
        return None


def _classify(syscall: str | None, full_log: str) -> tuple[str, bool | None, bool | None, bool | None]:
    """Returns (event_type, is_write, is_read, is_rename) for one row."""
    if syscall in _WRITE_MODIFY:
        return "file_modify", True, False, False
    if syscall in _RENAME:
        return "file_modify", True, False, True
    if syscall in _DELETE:
        return "file_delete", True, False, False
    if syscall in _OPEN_FLAGS_ARG:
        flags = _flag_value(full_log, _OPEN_FLAGS_ARG[syscall])
        if flags is None:
            return "file_access", None, None, False
        accmode = flags & 0x3
        is_write = accmode in (1, 2)
        is_read = accmode in (0, 2)
        return ("file_modify" if is_write else "file_access"), is_write, is_read, False
    # openat2, or a genuinely unexpected syscall - honest null rather than a guess.
    return "file_access", None, None, False


def _parse_pid(raw_pid) -> int | None:
    if raw_pid is None:
        return None
    try:
        return int(str(raw_pid).strip())
    except (ValueError, TypeError):
        return None


def _row_to_raw_fields(record: dict) -> str:
    payload = {
        "agent": record.get("agent"),
        "rule": record.get("rule"),
        "data_audit": (record.get("data") or {}).get("audit"),
    }
    return json.dumps(payload, default=str)


def _open_any(path: Path):
    if str(path).endswith(".gz"):
        return gzip.open(path, "rt", encoding="utf-8")
    return open(path, "r", encoding="utf-8")


def _iter_records(path: Path):
    """Stream-parse the alerts JSONL(.gz) file line by line, tolerating occasional
    malformed/truncated lines rather than crashing the entire load."""
    with _open_any(path) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                yield json.loads(line)
            except json.JSONDecodeError:
                continue


def _record_to_row(rec: dict, unknown_syscalls: Counter) -> dict:
    agent = rec.get("agent") or {}
    host_id = agent.get("name")
    if isinstance(host_id, str):
        host_id = host_id.strip() or None

    audit = (rec.get("data") or {}).get("audit") or {}
    process_id = _parse_pid(audit.get("pid"))
    file_obj = audit.get("file") or {}
    file_path = file_obj.get("name")
    if isinstance(file_path, str) and not file_path.strip():
        file_path = None

    syscall = audit.get("syscall")
    if syscall is not None and syscall not in _KNOWN_SYSCALLS:
        unknown_syscalls[syscall] += 1
    event_type, is_write, is_read, is_rename = _classify(syscall, rec.get("full_log") or "")

    timestamp = rec.get("timestamp")
    if isinstance(timestamp, str) and not timestamp.strip():
        timestamp = None

    date_str = "unknown-date"
    if isinstance(timestamp, str) and timestamp:
        date_str = timestamp[:10]  # ISO-8601 -> "YYYY-MM-DD"

    sample_id = f"{host_id or 'unknown-host'}_{date_str}"

    return {
        "sample_id": sample_id,
        "source_dataset": SOURCE_DATASET,
        "label": "benign",
        "label_type": "benign_baseline",
        "label_confidence": 1.0,
        "family": None,
        "timestamp": timestamp,
        "host_id": host_id,
        "process_id": process_id,
        "event_type": event_type,
        "file_path": file_path,
        "is_write": is_write,
        "is_read": is_read,
        "is_rename": is_rename,
        "raw_fields": _row_to_raw_fields(rec),
    }


def _rows_to_df(records: list[dict]) -> pd.DataFrame:
    out = pd.DataFrame.from_records(records)
    # Nullable boolean dtype (not plain object) so downstream polars conversion treats
    # these as real booleans-with-nulls rather than ambiguous Python objects.
    for col in ("is_write", "is_read", "is_rename"):
        out[col] = out[col].astype("boolean")
    return out


def load(raw_path: Path | None = None) -> tuple[pd.DataFrame, int, Counter]:
    """Single-shot load — materializes the whole input as one DataFrame.

    Fine for the small fixtures pipeline/tests/test_fleet_siem_file_activity.py uses,
    and for the process-spawn sibling's real ~1.9GB/1.65M-row input. **Not** used for
    this source's own real ~27.5M-row export — a real OOM (exit 137) was hit trying
    that, confirmed by direct peak-RSS measurement on a 5M-row slice (~32GB
    extrapolated for the full file, right at this host's 54GB RAM + 14GB swap
    ceiling even before pandas' own columnar copy). `main()` below uses
    `iter_chunks()` instead for the real run, to bound peak memory regardless of
    input size - disclosed here since this is a real, measured finding, not a
    hypothetical worry.
    """
    path = raw_path if raw_path is not None else RAW_ALERTS_PATH

    records = []
    n_rows = 0
    unknown_syscalls: Counter = Counter()
    for rec in _iter_records(path):
        n_rows += 1
        records.append(_record_to_row(rec, unknown_syscalls))

    return _rows_to_df(records), n_rows, unknown_syscalls


DEFAULT_CHUNK_ROWS = 2_000_000


def iter_chunks(
    raw_path: Path | None = None, chunk_rows: int = DEFAULT_CHUNK_ROWS
) -> Iterator[tuple[pd.DataFrame, int, Counter]]:
    """Streaming equivalent of `load()`, yielding one (df, n_rows, unknown_syscalls)
    tuple per `chunk_rows`-sized slice of the input, so peak memory stays bounded to
    roughly one chunk's worth regardless of total input size. See `load()`'s
    docstring for why this exists — the real 27.5M-row export OOM'd on the
    single-shot path."""
    path = raw_path if raw_path is not None else RAW_ALERTS_PATH

    records: list[dict] = []
    n_rows = 0
    unknown_syscalls: Counter = Counter()
    for rec in _iter_records(path):
        n_rows += 1
        records.append(_record_to_row(rec, unknown_syscalls))
        if len(records) >= chunk_rows:
            yield _rows_to_df(records), n_rows, unknown_syscalls
            records = []
            n_rows = 0
            unknown_syscalls = Counter()
    if records:
        yield _rows_to_df(records), n_rows, unknown_syscalls


def _rule_level_counts(df: pd.DataFrame) -> Counter:
    """Recover the rule.level distribution from raw_fields for the contamination check
    (same discipline as the process-spawn sibling loader)."""
    counts: Counter = Counter()
    for raw in df["raw_fields"]:
        try:
            payload = json.loads(raw)
        except json.JSONDecodeError:
            counts["<unparseable raw_fields>"] += 1
            continue
        level = (payload.get("rule") or {}).get("level")
        counts[level] += 1
    return counts


# Fixed explicit output schema for the chunked parquet writer in main() - every
# chunk is cast against this same schema (rather than inferring from the first
# chunk's data) so an all-null column in some chunk (e.g. `family`, always None for
# this source) can never produce a pyarrow dtype mismatch against a later chunk.
_OUTPUT_SCHEMA = None


def _output_schema():
    global _OUTPUT_SCHEMA
    if _OUTPUT_SCHEMA is None:
        import pyarrow as pa

        _OUTPUT_SCHEMA = pa.schema(
            [
                ("sample_id", pa.string()),
                ("source_dataset", pa.string()),
                ("label", pa.string()),
                ("label_type", pa.string()),
                ("label_confidence", pa.float64()),
                ("family", pa.string()),
                ("timestamp", pa.string()),
                ("host_id", pa.string()),
                ("process_id", pa.int64()),
                ("event_type", pa.string()),
                ("file_path", pa.string()),
                ("is_write", pa.bool_()),
                ("is_read", pa.bool_()),
                ("is_rename", pa.bool_()),
                ("raw_fields", pa.string()),
            ]
        )
    return _OUTPUT_SCHEMA


def main() -> None:
    """Streams the real export through `iter_chunks()` and an incremental pyarrow
    `ParquetWriter`, validating and discarding each chunk as it's written — see
    `load()`'s docstring for why (the single-shot path OOM'd on this source's real
    ~27.5M-row scale)."""
    import pyarrow as pa
    import pyarrow.parquet as pq

    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    schema = _output_schema()

    total_rows = 0
    total_written = 0
    unknown_syscalls: Counter = Counter()
    level_counts: Counter = Counter()
    event_type_counts: Counter = Counter()
    host_id_counts: Counter = Counter()
    null_write = null_read = null_rename = 0

    writer: pq.ParquetWriter | None = None
    try:
        for chunk_df, chunk_rows, chunk_unknown in iter_chunks():
            total_rows += chunk_rows
            unknown_syscalls.update(chunk_unknown)
            level_counts.update(_rule_level_counts(chunk_df))

            validated = validate_tier1(chunk_df)
            total_written += len(validated)
            event_type_counts.update(validated["event_type"].value_counts().to_dict())
            host_id_counts.update(validated["host_id"].value_counts().to_dict())
            null_write += int(validated["is_write"].isna().sum())
            null_read += int(validated["is_read"].isna().sum())
            null_rename += int(validated["is_rename"].isna().sum())

            table = pa.Table.from_pandas(validated[[f.name for f in schema]], schema=schema, preserve_index=False)
            if writer is None:
                writer = pq.ParquetWriter(OUT_PATH, schema)
            writer.write_table(table)
            print(f"[fleet_siem_file_activity] ...wrote chunk: {total_written} rows so far", flush=True)
    finally:
        if writer is not None:
            writer.close()

    non_level_3 = {lvl: cnt for lvl, cnt in level_counts.items() if lvl != 3}

    print(f"[fleet_siem_file_activity] source rows read: {total_rows}")
    print(f"[fleet_siem_file_activity] rows written: {total_written}")
    print(f"[fleet_siem_file_activity] event_type distribution:\n{dict(event_type_counts)}")
    print(
        "[fleet_siem_file_activity] is_write/is_read/is_rename null counts "
        f"(openat2 + undecodable opens): write={null_write} read={null_read} rename={null_rename}"
    )
    print(f"[fleet_siem_file_activity] rule.level distribution:\n{dict(sorted(level_counts.items(), key=str))}")
    if non_level_3:
        print(
            "[fleet_siem_file_activity] *** CONTAMINATION WARNING: non-level-3 "
            f"rule.level values present: {non_level_3} — investigate before treating "
            "this data as clean benign_baseline. ***"
        )
    else:
        print("[fleet_siem_file_activity] contamination check: 100% rule.level == 3, as expected.")
    if unknown_syscalls:
        print(
            "[fleet_siem_file_activity] *** unexpected syscall values outside the "
            f"monitored 9: {dict(unknown_syscalls)} — investigate the auditd rule scope. ***"
        )
    else:
        print("[fleet_siem_file_activity] syscall scope check: 100% within the expected 9 monitored syscalls.")
    print(f"[fleet_siem_file_activity] per-host_id row counts:\n{dict(host_id_counts)}")
    print(f"[fleet_siem_file_activity] distinct host_id count: {len(host_id_counts)}")
    print(f"[fleet_siem_file_activity] wrote {OUT_PATH}")


if __name__ == "__main__":
    main()
