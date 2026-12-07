"""Golden replay: real LockBit detonations through the real live scoring path.

Fixtures are the exact Falco events (from Kafka `falco-events`) that the
payload PID produced in two live detonations on airdr-target, 2026-12-03,
with the fast local watcher ARMED (cgroup+bpf freeze ~0.8 s after exec):

  run5.jsonl - pid 7747, 88 events (1 exec, 27 write-open, 60 rename)
  run6.jsonl - pid 4951, 52 events (1 exec, 22 write-open, 29 rename)

These are exactly the windows the live ML scored BENIGN (0.494 / 0.473)
because the rename rule was unmapped (rename_rate 0). The test drives the
same functions Faust does - FalcoEvent -> _falco_event_to_raw_event ->
score_events (build_live_windows + v5) - so any regression in the
Falco->Faust->ML contract (unmapped rule, wrong path field, feature change,
model swap) shows up here, on every MR, without a VM.

Add a new fixture after any detonation whose behaviour you want to lock in;
benign captures go in BENIGN_FIXTURES with the opposite assertion.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Dict, List

import pytest

from backend.ml_scoring import DEFAULT_THRESHOLD, score_events
from ml_pipeline.faust_app import app as faust_app
from ml_pipeline.faust_app.records import FalcoEvent

FIXTURES = Path(__file__).parent / "fixtures" / "detonations"

# name -> (payload pid, minimum renames Falco saw for it)
RANSOMWARE_FIXTURES: Dict[str, tuple] = {
    "run5": (7747, 60),
    "run6": (4951, 29),
}
BENIGN_FIXTURES: Dict[str, int] = {}  # name -> pid; add tar/rsync/logrotate captures here


def _load(name: str) -> List[FalcoEvent]:
    events = []
    for line in (FIXTURES / f"{name}.jsonl").read_text().splitlines():
        d = json.loads(line)
        events.append(
            FalcoEvent(
                output=d["output"], priority=d["priority"], rule=d["rule"], time=d["time"],
                hostname=d["hostname"], output_fields=d["output_fields"],
            )
        )
    return events


def _score_pid(name: str, pid: int) -> Dict:
    raw = [faust_app._falco_event_to_raw_event(e) for e in _load(name)]
    rows = [r for r in score_events(raw) if r.get("process_id") == pid]
    assert len(rows) == 1, f"{name}: expected one window for pid {pid}, got {len(rows)}"
    return rows[0]


@pytest.mark.parametrize("name", sorted(RANSOMWARE_FIXTURES))
def test_frozen_lockbit_payload_is_scored_ransomware(name: str) -> None:
    pid, renames = RANSOMWARE_FIXTURES[name]
    row = _score_pid(name, pid)
    assert row["rename_rate"] > 0, f"{name}: renames invisible to the ML (rule mapping regressed)"
    assert row["new_extension_rate"] > 0, f"{name}: new extension invisible (rename path field regressed)"
    assert row["anomaly_score"] >= DEFAULT_THRESHOLD, (
        f"{name}: v5 scored the frozen LockBit payload {row['anomaly_score']:.3f} "
        f"(< {DEFAULT_THRESHOLD}) - full row: {row}"
    )
    assert row["predicted_label"] == "ransomware"


@pytest.mark.parametrize("name", sorted(RANSOMWARE_FIXTURES))
def test_fixture_still_has_the_expected_rename_volume(name: str) -> None:
    pid, renames = RANSOMWARE_FIXTURES[name]
    n = sum(1 for e in _load(name) if e.rule == faust_app.RULE_RENAME)
    assert n == renames


@pytest.mark.parametrize("name", sorted(BENIGN_FIXTURES))
def test_benign_burst_stays_below_threshold(name: str) -> None:
    row = _score_pid(name, BENIGN_FIXTURES[name])
    assert row["anomaly_score"] < DEFAULT_THRESHOLD
