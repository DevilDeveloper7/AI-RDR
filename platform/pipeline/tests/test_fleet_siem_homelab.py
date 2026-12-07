"""Tests for pipeline/loaders/fleet_siem_homelab.py.

Uses a small in-memory/temp-file JSONL fixture (no live infra, no copy of the real
1.9GB alerts.jsonl) — pipeline/tests/ has no prior convention of its own, so this
mirrors backend/tests/'s plain pytest style.
"""

import json

import pytest

from pipeline.loaders import fleet_siem_homelab as mod
from pipeline.schema import validate_tier1


def _alert(
    agent_name: str,
    *,
    pid="12345",
    exe="/usr/bin/true",
    level=3,
    timestamp="2026-10-05T08:00:00.000Z",
    rule_id="100301",
    include_pid=True,
    include_exe=True,
):
    audit = {"key": "process_spawn"}
    if include_pid:
        audit["pid"] = pid
    if include_exe:
        audit["exe"] = exe
    return {
        "agent": {"ip": "10.20.0.61", "name": agent_name, "id": "002"},
        "manager": {"name": "wazuh.manager"},
        "data": {"audit": audit},
        "rule": {
            "id": rule_id,
            "level": level,
            "description": f"Process spawned: {exe}",
            "groups": ["process_monitoring", "process_spawn", "audit_execve"],
            "mitre": {
                "technique": ["Command and Scripting Interpreter"],
                "id": ["T1059"],
                "tactic": ["Execution"],
            },
            "firedtimes": 1,
            "mail": False,
        },
        "decoder": {"parent": "auditd", "name": "auditd"},
        "@timestamp": timestamp,
    }


def _write_jsonl(path, records, extra_raw_lines=None):
    with open(path, "w", encoding="utf-8") as f:
        for rec in records:
            f.write(json.dumps(rec) + "\n")
        for raw_line in extra_raw_lines or []:
            f.write(raw_line + "\n")
    return path


def test_agent_pi_agent_merge(tmp_path):
    path = _write_jsonl(
        tmp_path / "alerts.jsonl",
        [_alert("edge-agent"), _alert("agent")],
    )
    df, n_rows = mod.load(path)
    assert n_rows == 2
    assert df["host_id"].nunique() == 1
    assert set(df["host_id"].unique()) == {"edge-agent"}


def test_output_validates_against_tier1_schema(tmp_path):
    path = _write_jsonl(
        tmp_path / "alerts.jsonl",
        [_alert("ops-agent"), _alert("mcp-servers"), _alert("edge-agent")],
    )
    df, _ = mod.load(path)
    validated = validate_tier1(df)
    assert len(validated) == 3


def test_fixed_label_fields(tmp_path):
    path = _write_jsonl(tmp_path / "alerts.jsonl", [_alert("ops-agent")])
    df, _ = mod.load(path)
    row = df.iloc[0]
    assert row["event_type"] == "process_spawn"
    assert row["label"] == "benign"
    assert row["label_type"] == "benign_baseline"
    assert row["label_confidence"] == 1.0
    assert row["family"] is None
    assert row["source_dataset"] == "fleet_siem_homelab"


def test_event_type_always_process_spawn(tmp_path):
    path = _write_jsonl(
        tmp_path / "alerts.jsonl",
        [_alert("ops-agent"), _alert("edge-agent"), _alert("mcp-servers")],
    )
    df, _ = mod.load(path)
    assert (df["event_type"] == "process_spawn").all()


def test_missing_or_malformed_pid_does_not_crash(tmp_path):
    path = _write_jsonl(
        tmp_path / "alerts.jsonl",
        [
            _alert("ops-agent", pid="not-a-number"),
            _alert("ops-agent", include_pid=False),
            _alert("ops-agent", pid="999"),
        ],
    )
    df, n_rows = mod.load(path)
    assert n_rows == 3
    assert len(df) == 3
    # malformed/missing pid -> null process_id, not a crash
    assert df["process_id"].isna().sum() == 2
    validated = validate_tier1(df)
    assert len(validated) == 3


def test_malformed_json_line_is_skipped_not_fatal(tmp_path):
    path = _write_jsonl(
        tmp_path / "alerts.jsonl",
        [_alert("ops-agent")],
        extra_raw_lines=["this is not valid json {{{"],
    )
    df, n_rows = mod.load(path)
    assert n_rows == 1
    assert len(df) == 1


def test_sample_id_is_host_and_date(tmp_path):
    path = _write_jsonl(
        tmp_path / "alerts.jsonl",
        [
            _alert("ops-agent", timestamp="2026-10-05T08:00:00.000Z"),
            _alert("ops-agent", timestamp="2026-10-05T23:59:59.000Z"),
            _alert("ops-agent", timestamp="2026-10-06T00:00:01.000Z"),
        ],
    )
    df, _ = mod.load(path)
    assert sorted(df["sample_id"].unique()) == [
        "ops-agent_2026-10-05",
        "ops-agent_2026-10-06",
    ]


def test_file_path_uses_exe(tmp_path):
    path = _write_jsonl(
        tmp_path / "alerts.jsonl",
        [_alert("ops-agent", exe="/usr/bin/curl")],
    )
    df, _ = mod.load(path)
    assert df.iloc[0]["file_path"] == "/usr/bin/curl"


def test_rule_level_counts_helper_detects_non_level_3(tmp_path):
    path = _write_jsonl(
        tmp_path / "alerts.jsonl",
        [_alert("ops-agent", level=3), _alert("ops-agent", level=7)],
    )
    df, _ = mod.load(path)
    counts = mod._rule_level_counts(df)
    assert counts[3] == 1
    assert counts[7] == 1
