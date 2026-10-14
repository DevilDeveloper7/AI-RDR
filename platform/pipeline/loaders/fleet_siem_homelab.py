"""Loader for the fleet-siem homelab benign process-spawn data (Tier 1 — raw-event).

Source: data/raw/fleet_siem_homelab/alerts.jsonl — real Wazuh alerts pulled from the
`fleet-siem` manager (10.20.0.65), rule 100301 ("Process spawned: ..."), produced by
a broad auditd execve-monitoring rule (`playbooks/ubuntu/setup_process_monitoring.yml`
in `ansible-devops-staff`) deployed on 3 real homelab hosts starting 2026-09-28. See
`planning/fleet-siem-benign-data-progress.md` (in the `diploma` repo) for the full
backstory: this exists to close a documented gap in training data — benign
`PROCESS_SPAWN`-category telemetry captured through the same mechanism (Wazuh alerts,
not raw syscall traces) as `linux_apt_2024`, which is ~76% `PROCESS_SPAWN`-involving by
window. `full_log` was deliberately stripped during extraction and is not expected here.

Per-source judgment calls (disclosed, not spec-given):

- `label` / `label_type` / `label_confidence` / `family`: every row is
  `label="benign"`, `label_type="benign_baseline"`, `label_confidence=1.0`,
  `family=None`. This is real, continuous, non-attack homelab server activity — not a
  staged benign workload (contrast EN2025) — which is exactly the case
  `benign_baseline` exists for in the schema's own vocabulary.
- `event_type`: always `"process_spawn"`. Every alert here is rule 100301 from the
  `auditd` decoder, which is the exact string `linux_apt_2024.py`'s own `_event_type()`
  already maps `auditd` to — reused verbatim rather than inventing a new category.
- `host_id` = `agent.name`, **with an explicit `agent`/`edge-agent` normalization**: one
  of the 3 monitored hosts was renamed from `edge-agent` to `agent` partway through the
  collection window (confirmed against `ansible-devops-staff`'s own inventory history —
  both names refer to the same physical host, 10.20.0.61). Both raw values are
  normalized to the canonical `"edge-agent"` (chosen over `"agent"` because it's the name
  used in `planning/fleet-siem-benign-data-progress.md`'s own Phase 0/1/2 narrative and
  because `"agent"` alone is confusingly generic next to the `agent.*` JSON field it
  otherwise shares a name with). Without this, one real host would silently appear as
  two different hosts to every downstream consumer (run-level splitting, per-host
  analysis).
- `process_id` = `data.audit.pid`, coerced from its raw string form to int; a
  missing/unparseable pid does not crash the load, it just yields a null `process_id`
  for that row.
- `file_path` = `data.audit.exe` — the resolved executable path of the spawned
  process, i.e. the most direct answer to "what file does this process-spawn event
  concern." `data.audit.file.name` is a defensible alternative (and is preserved
  verbatim inside `raw_fields`) but `exe` is the resolved binary identity that the
  attacker-vs-benign distinction actually cares about.
- `timestamp` = `@timestamp` verbatim — already real ISO-8601 from Wazuh, no
  epoch-or-fallback conversion needed here (unlike `linux_apt_2024.py`'s source data).
- `sample_id` = `f"{host_id}_{date}"` (one sample per host per UTC calendar day, date
  derived from `@timestamp`). This source has no natural per-execution "run" boundary —
  it's continuous fleet activity, not discrete executions like every other loader's
  source data (one file/run = one sample) — so the host+day grain is used instead as
  the natural unit for later run-level train/val/test splitting.
- `raw_fields`: JSON-serialized `agent`, `rule`, `data.audit`, `decoder` — mirrors
  `linux_apt_2024.py`'s `_row_to_raw_fields` shape (a dict of the useful real fields,
  dumped with `json.dumps(..., default=str)`).

Output: data/normalized/fleet_siem_homelab_raw_events.parquet
"""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

import pandas as pd

from pipeline.schema import validate_tier1

DATA_DIR = Path(__file__).resolve().parents[2] / "data" / "raw" / "fleet_siem_homelab"
OUT_PATH = (
    Path(__file__).resolve().parents[2]
    / "data"
    / "normalized"
    / "fleet_siem_homelab_raw_events.parquet"
)

RAW_ALERTS_PATH = DATA_DIR / "alerts.jsonl"

SOURCE_DATASET = "fleet_siem_homelab"

# The host-rename normalization described in the module docstring: `edge-agent` was
# renamed to `agent` partway through the collection window, but both names refer to
# the exact same physical host (10.20.0.61). Canonicalize to "edge-agent".
_HOST_ALIASES = {
    "agent": "edge-agent",
}


def _canonical_host_id(agent_name: str | None) -> str | None:
    if agent_name is None:
        return None
    name = agent_name.strip()
    if not name:
        return None
    return _HOST_ALIASES.get(name, name)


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
        "decoder": record.get("decoder"),
    }
    return json.dumps(payload, default=str)


def _iter_records(path: Path):
    """Stream-parse the alerts JSONL file line by line.

    Avoids materializing the whole 1.65M-line file as a list of dicts before building
    a DataFrame is not what this skips — it still builds a full list of record dicts
    in memory (matches this codebase's existing simplicity preference) — what it does
    avoid is `pd.read_json`'s heavier whole-file parse, and it tolerates occasional
    malformed/truncated lines (e.g. a live-tail cutting a line mid-write) by skipping
    them rather than crashing the entire load.
    """
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                yield json.loads(line)
            except json.JSONDecodeError:
                continue


def load(raw_path: Path | None = None) -> tuple[pd.DataFrame, int]:
    path = raw_path if raw_path is not None else RAW_ALERTS_PATH

    records = []
    n_rows = 0
    for rec in _iter_records(path):
        n_rows += 1

        agent = rec.get("agent") or {}
        host_id = _canonical_host_id(agent.get("name"))

        audit = (rec.get("data") or {}).get("audit") or {}
        process_id = _parse_pid(audit.get("pid"))
        file_path = audit.get("exe")
        if isinstance(file_path, str) and not file_path.strip():
            file_path = None

        timestamp = rec.get("@timestamp")
        if isinstance(timestamp, str) and not timestamp.strip():
            timestamp = None

        date_str = "unknown-date"
        if isinstance(timestamp, str) and timestamp:
            date_str = timestamp[:10]  # ISO-8601 -> "YYYY-MM-DD"

        sample_id = f"{host_id or 'unknown-host'}_{date_str}"

        records.append(
            {
                "sample_id": sample_id,
                "source_dataset": SOURCE_DATASET,
                "label": "benign",
                "label_type": "benign_baseline",
                "label_confidence": 1.0,
                "family": None,
                "timestamp": timestamp,
                "host_id": host_id,
                "process_id": process_id,
                "event_type": "process_spawn",
                "file_path": file_path,
                "raw_fields": _row_to_raw_fields(rec),
            }
        )

    out = pd.DataFrame.from_records(records)
    return out, n_rows


def _rule_level_counts(df: pd.DataFrame) -> Counter:
    """Recover the rule.level distribution from raw_fields for the contamination check.

    rule.level isn't a Tier-1 schema column (it's source-specific metadata), so it
    isn't carried as its own column on the loaded dataframe — it's read back out of
    the raw_fields JSON instead, which already carries the full `rule` dict verbatim.
    """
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


def main() -> None:
    df, n_rows = load()

    # Contamination check (planning/fleet-siem-benign-data-progress.md's explicit
    # Phase 3 requirement): the whole point of this source is "ordinary" level-3
    # process-spawn alerts. Anything else is a real finding to surface loudly, not
    # filter out quietly.
    level_counts = _rule_level_counts(df)
    non_level_3 = {lvl: cnt for lvl, cnt in level_counts.items() if lvl != 3}

    validated = validate_tier1(df)
    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    validated.to_parquet(OUT_PATH, index=False)

    print(f"[fleet_siem_homelab] source rows read: {n_rows}")
    print(f"[fleet_siem_homelab] rows written: {len(validated)}")
    print(f"[fleet_siem_homelab] event_type distribution:\n{validated['event_type'].value_counts()}")
    print(f"[fleet_siem_homelab] rule.level distribution:\n{dict(sorted(level_counts.items(), key=str))}")
    if non_level_3:
        print(
            "[fleet_siem_homelab] *** CONTAMINATION WARNING: non-level-3 rule.level "
            f"values present: {non_level_3} — this source was expected to be 100% "
            "level 3 'ordinary' alerts; investigate before treating this data as clean "
            "benign_baseline. ***"
        )
    else:
        print("[fleet_siem_homelab] contamination check: 100% rule.level == 3, as expected.")
    print(f"[fleet_siem_homelab] per-host_id row counts (post agent/edge-agent merge):\n{validated['host_id'].value_counts()}")
    print(f"[fleet_siem_homelab] distinct host_id count: {validated['host_id'].nunique()}")
    print(f"[fleet_siem_homelab] wrote {OUT_PATH}")


if __name__ == "__main__":
    main()
