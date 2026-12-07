"""Tests for pipeline/loaders/fleet_siem_file_activity.py.

Mirrors test_fleet_siem_homelab.py's style (small in-memory/temp-file JSONL fixtures,
no copy of the real 1.8GB export). Focuses extra attention on the syscall-based
event_type/is_write/is_read/is_rename classification, since that's real per-row logic
(not a disclosed constant like the process-spawn sibling) and the part most likely to
silently drift wrong.
"""

import json

import pandas as pd

from pipeline.loaders import fleet_siem_file_activity as mod
from pipeline.schema import validate_tier1


def _alert(
    agent_name,
    *,
    syscall,
    pid="12345",
    file_name=None,
    full_log_extra="",
    level=3,
    timestamp="2026-10-29T23:59:54.896+0000",
    rule_id="100303",
):
    audit = {"key": "fleet_file_activity", "syscall": syscall, "pid": pid, "command": "test", "exe": "/usr/bin/test"}
    if file_name is not None:
        audit["file"] = {"inode": "1", "mode": "0100644", "name": file_name}
    full_log = (
        f"type=SYSCALL msg=audit(1793318394.237:1): arch=c000003e syscall={syscall} "
        f"success=yes exit=0 {full_log_extra} items=1"
    )
    return {
        "agent": {"ip": "10.20.0.61", "name": agent_name, "id": "021"},
        "data": {"audit": audit},
        "rule": {"id": rule_id, "level": level, "description": "AI-RDR fleet file-activity"},
        "full_log": full_log,
        "timestamp": timestamp,
    }


def _write_jsonl(path, records, extra_raw_lines=None):
    with open(path, "w", encoding="utf-8") as f:
        for rec in records:
            f.write(json.dumps(rec) + "\n")
        for raw_line in extra_raw_lines or []:
            f.write(raw_line + "\n")
    return path


def test_creat_is_write_modify(tmp_path):
    path = _write_jsonl(tmp_path / "a.jsonl", [_alert("agent", syscall="85", file_name="/tmp/x")])
    df, n_rows, unknown = mod.load(path)
    row = df.iloc[0]
    assert row["event_type"] == "file_modify"
    assert bool(row["is_write"]) is True
    assert bool(row["is_read"]) is False
    assert bool(row["is_rename"]) is False
    assert not unknown


def test_rename_variants_are_write_and_rename(tmp_path):
    path = _write_jsonl(
        tmp_path / "a.jsonl",
        [_alert("agent", syscall=sc) for sc in ("82", "264", "316")],
    )
    df, _, _ = mod.load(path)
    assert (df["event_type"] == "file_modify").all()
    assert (df["is_write"] == True).all()  # noqa: E712
    assert (df["is_rename"] == True).all()  # noqa: E712
    assert (df["is_read"] == False).all()  # noqa: E712


def test_unlink_variants_are_delete(tmp_path):
    path = _write_jsonl(
        tmp_path / "a.jsonl",
        [_alert("agent", syscall=sc, rule_id="100303") for sc in ("87", "263")],
    )
    df, _, _ = mod.load(path)
    assert (df["event_type"] == "file_delete").all()
    assert (df["is_write"] == True).all()  # noqa: E712
    assert (df["is_rename"] == False).all()  # noqa: E712


def test_open_rdonly_flag_decodes_to_file_access_read(tmp_path):
    # open(path, flags, mode): flags is a1. O_RDONLY = 0.
    path = _write_jsonl(
        tmp_path / "a.jsonl",
        [_alert("agent", syscall="2", full_log_extra="a0=1 a1=0 a2=0 a3=0")],
    )
    df, _, _ = mod.load(path)
    row = df.iloc[0]
    assert row["event_type"] == "file_access"
    assert bool(row["is_read"]) is True
    assert bool(row["is_write"]) is False


def test_open_wronly_flag_decodes_to_file_modify_write(tmp_path):
    # O_WRONLY = 1.
    path = _write_jsonl(
        tmp_path / "a.jsonl",
        [_alert("agent", syscall="2", full_log_extra="a0=1 a1=1 a2=0 a3=0")],
    )
    df, _, _ = mod.load(path)
    row = df.iloc[0]
    assert row["event_type"] == "file_modify"
    assert bool(row["is_write"]) is True
    assert bool(row["is_read"]) is False


def test_openat_rdwr_flag_decodes_to_write_and_read(tmp_path):
    # openat(dfd, path, flags, mode): flags is a2. O_RDWR = 2.
    path = _write_jsonl(
        tmp_path / "a.jsonl",
        [_alert("agent", syscall="257", full_log_extra="a0=ff a1=1 a2=2 a3=0")],
    )
    df, _, _ = mod.load(path)
    row = df.iloc[0]
    assert row["event_type"] == "file_modify"
    assert bool(row["is_write"]) is True
    assert bool(row["is_read"]) is True


def test_openat2_flags_undecodable_leaves_nulls(tmp_path):
    path = _write_jsonl(tmp_path / "a.jsonl", [_alert("agent", syscall="437")])
    df, _, _ = mod.load(path)
    row = df.iloc[0]
    assert row["event_type"] == "file_access"
    assert row["is_write"] is pd.NA
    assert row["is_read"] is pd.NA
    assert bool(row["is_rename"]) is False


def test_unexpected_syscall_is_counted_not_silently_dropped(tmp_path):
    path = _write_jsonl(tmp_path / "a.jsonl", [_alert("agent", syscall="999")])
    df, n_rows, unknown = mod.load(path)
    assert n_rows == 1
    assert len(df) == 1
    assert unknown["999"] == 1


def test_file_path_from_file_name_null_when_absent(tmp_path):
    path = _write_jsonl(
        tmp_path / "a.jsonl",
        [
            _alert("agent", syscall="257", file_name="/etc/ld.so.cache"),
            _alert("agent", syscall="257", file_name=None),
        ],
    )
    df, _, _ = mod.load(path)
    assert df.iloc[0]["file_path"] == "/etc/ld.so.cache"
    assert pd.isna(df.iloc[1]["file_path"])


def test_sample_id_is_host_and_date(tmp_path):
    path = _write_jsonl(
        tmp_path / "a.jsonl",
        [
            _alert("gitlab", syscall="257", timestamp="2026-10-30T08:00:00.000+0000"),
            _alert("gitlab", syscall="257", timestamp="2026-10-31T00:00:01.000+0000"),
        ],
    )
    df, _, _ = mod.load(path)
    assert sorted(df["sample_id"].unique()) == ["gitlab_2026-10-30", "gitlab_2026-10-31"]


def test_missing_or_malformed_pid_does_not_crash(tmp_path):
    path = _write_jsonl(
        tmp_path / "a.jsonl",
        [_alert("agent", syscall="257", pid="not-a-number"), _alert("agent", syscall="257", pid="999")],
    )
    df, n_rows, _ = mod.load(path)
    assert n_rows == 2
    assert df["process_id"].isna().sum() == 1


def test_malformed_json_line_is_skipped_not_fatal(tmp_path):
    path = _write_jsonl(
        tmp_path / "a.jsonl",
        [_alert("agent", syscall="257")],
        extra_raw_lines=["not valid json {{{"],
    )
    df, n_rows, _ = mod.load(path)
    assert n_rows == 1
    assert len(df) == 1


def test_output_validates_against_tier1_schema(tmp_path):
    path = _write_jsonl(
        tmp_path / "a.jsonl",
        [_alert("ops-agent", syscall="257"), _alert("mcp-servers", syscall="85")],
    )
    df, _, _ = mod.load(path)
    validated = validate_tier1(df)
    assert len(validated) == 2


def test_fixed_label_fields(tmp_path):
    path = _write_jsonl(tmp_path / "a.jsonl", [_alert("ops-agent", syscall="257")])
    df, _, _ = mod.load(path)
    row = df.iloc[0]
    assert row["label"] == "benign"
    assert row["label_type"] == "benign_baseline"
    assert row["label_confidence"] == 1.0
    assert row["family"] is None
    assert row["source_dataset"] == "fleet_siem_file_activity"


def test_rule_level_counts_helper_detects_non_level_3(tmp_path):
    path = _write_jsonl(
        tmp_path / "a.jsonl",
        [_alert("agent", syscall="257", level=3), _alert("agent", syscall="257", level=7)],
    )
    df, _, _ = mod.load(path)
    counts = mod._rule_level_counts(df)
    assert counts[3] == 1
    assert counts[7] == 1


def test_gz_input_reads_the_same_as_plain(tmp_path):
    import gzip

    records = [_alert("agent", syscall="257"), _alert("gitlab", syscall="85")]
    gz_path = tmp_path / "a.jsonl.gz"
    with gzip.open(gz_path, "wt", encoding="utf-8") as f:
        for rec in records:
            f.write(json.dumps(rec) + "\n")
    df, n_rows, _ = mod.load(gz_path)
    assert n_rows == 2
    assert len(df) == 2
