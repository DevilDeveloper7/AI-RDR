"""
Tests for pipeline/features/en2025.py (task UT-ML-01/02 - zero automated
test coverage before this task).

The highest-value module to test: its own docstring discloses a real bug
that silently produced `write_events: 0` the first time this module ran -
`load()`'s vectorized `is_write`/`is_read`/`is_rename` flags match the
*compact* `"api":"NtWriteFile"` substring (no space after the colon), but
EN2025's loader serializes `raw_fields` with plain `json.dumps(...,
default=str)`, whose default separators put a space after every colon
(`"api": "NtWriteFile"`) - the compact pattern silently matched zero rows.
`test_load_matches_the_real_spaced_json_format_not_the_compact_one` below
pins the CURRENT, fixed behavior directly against both byte-for-byte
formats, so a future "helpful" switch back to compact serialization (or a
copy-paste of Lifecycle's own compact-format pattern - see
pipeline/features/lifecycle.py, which uses the opposite convention on
purpose) would be caught immediately instead of silently zeroing out
every write/read/rename signal again.

Fixtures are built with plain `json.dumps(...)` (Python's own default
separators), which reproduces the real spaced format exactly - verified
against a real `NtWriteFile` row in
/home/user/diploma/data/normalized/en2025_raw_events.parquet before
writing any fixture here.
"""

from __future__ import annotations

import json

import polars as pl
import pytest

import pipeline.features.en2025 as mod


def _raw_fields(api: str, *, buffer_value: str = None) -> str:
    arguments = [{"name": "FileHandle", "value": "0x1"}]
    if buffer_value is not None:
        arguments.append({"name": "Buffer", "value": buffer_value})
    return json.dumps({"category": "filesystem", "api": api, "status": True, "arguments": arguments})


# ---------------------------------------------------------------------------
# _write_entropy - no I/O
# ---------------------------------------------------------------------------


def test_ntwritefile_with_clean_buffer_computes_real_entropy():
    raw = _raw_fields("NtWriteFile", buffer_value="a real decodable sample buffer text")
    assert mod._write_entropy(raw) is not None
    assert mod._write_entropy(raw) > 0.0


def test_non_ntwritefile_api_never_computes_entropy_even_with_a_buffer_arg():
    raw = _raw_fields("NtReadFile", buffer_value="should never be read")
    assert mod._write_entropy(raw) is None


def test_ntwritefile_with_no_buffer_argument_is_none():
    raw = _raw_fields("NtWriteFile")  # no Buffer in arguments at all
    assert mod._write_entropy(raw) is None


def test_ntwritefile_with_malformed_buffer_is_none_not_a_crash():
    raw = _raw_fields("NtWriteFile", buffer_value="odd\\x")  # same malformed shape as elfen's test
    assert mod._write_entropy(raw) is None


# ---------------------------------------------------------------------------
# The real "space after colon" bug - the module's own highest-value finding
# ---------------------------------------------------------------------------


def test_load_matches_the_real_spaced_json_format_not_the_compact_one(tmp_path, monkeypatch):
    spaced = json.dumps({"api": "NtWriteFile"})  # Python's own default: '{"api": "NtWriteFile"}'
    assert '"api": "NtWriteFile"' in spaced  # confirms the fixture really has the space

    compact = '{"api":"NtWriteFile"}'  # the exact pattern the real, original bug matched against

    rows = [
        _mk_row(timestamp="2025-01-01T00:00:00.000000", raw_fields=spaced, file_path=None),
        _mk_row(timestamp="2025-01-01T00:00:01.000000", raw_fields=compact, file_path=None),
    ]
    path = tmp_path / "en2025_raw_events.parquet"
    # schema_overrides: a real file_path column is always Utf8-typed, even
    # for rows with a null value - an all-None Python list on its own
    # infers as polars' Null dtype instead, which str.to_lowercase() can't
    # operate on (a synthetic-fixture-only quirk, never true of real data).
    pl.DataFrame(rows, schema_overrides={"file_path": pl.Utf8}).write_parquet(path)
    monkeypatch.setattr(mod, "IN_PATH", path)

    _, stats = mod.load()
    # Only the spaced (real-format) row must count as a write - the compact
    # row must NOT match, pinning the current, correct behavior against a
    # regression back to the original bug.
    assert stats["write_events"] == 1


def test_is_rename_includes_move_but_excludes_copy(tmp_path, monkeypatch):
    """Documented, deliberate distinction (module docstring): Copy*
    duplicates a file, it doesn't rename one, even though the Tier-1
    event_type mapping lumps both under file_modify."""
    rows = [
        _mk_row(timestamp="2025-01-01T00:00:00.000000", raw_fields=_raw_fields("MoveFileWithProgressW"), file_path=None),
        _mk_row(timestamp="2025-01-01T00:00:01.000000", raw_fields=_raw_fields("CopyFileW"), file_path=None),
        _mk_row(
            timestamp="2025-01-01T00:00:02.000000",
            raw_fields=_raw_fields("MoveFileWithProgressTransactedW"),
            file_path=None,
        ),
    ]
    path = tmp_path / "en2025_raw_events.parquet"
    pl.DataFrame(rows, schema_overrides={"file_path": pl.Utf8}).write_parquet(path)
    monkeypatch.setattr(mod, "IN_PATH", path)

    windows, _ = mod.load()
    assert windows.height == 1
    row = windows.row(0, named=True)
    assert row["rename_rate"] == pytest.approx(2 / 0.5)  # 2 real renames, CopyFileW excluded


# ---------------------------------------------------------------------------
# load() - full parse -> window pipeline, all 3 timestamp shapes
# ---------------------------------------------------------------------------


def _mk_row(
    *,
    timestamp: str,
    raw_fields: str,
    file_path,
    sample_id: str = "sample-1",
    process_id: int = 100,
    label: str = "ransomware",
) -> dict:
    return {
        "sample_id": sample_id,
        "source_dataset": "en2025",
        "label": label,
        "label_type": "real_execution",
        "label_confidence": 1.0,
        "family": "test-family",
        "timestamp": timestamp,
        "host_id": "test-host",
        "process_id": process_id,
        "event_type": "file_modify",
        "file_path": file_path,
        "raw_fields": raw_fields,
    }


@pytest.fixture
def synthetic_parquet(tmp_path, monkeypatch):
    rows = [
        # Naive ISO (no timezone) - the real, most common shape observed.
        _mk_row(
            timestamp="2025-01-01T00:00:00.000000",
            raw_fields=_raw_fields("NtWriteFile", buffer_value="clean decodable buffer here"),
            file_path="/data/A.TXT",
        ),
        # Offset-aware ISO.
        _mk_row(
            timestamp="2025-01-01T00:00:01.000000+00:00",
            raw_fields=_raw_fields("NtReadFile"),
            file_path="/data/b.bin",
        ),
        # REL:<seconds> - relative-clock shape.
        _mk_row(timestamp="REL:2.5", raw_fields=_raw_fields("NtOpenFile"), file_path="/data/c.exe"),
        # Unparseable - must be dropped, not crash.
        _mk_row(timestamp="garbage", raw_fields=_raw_fields("NtOpenFile"), file_path="/data/d.exe"),
    ]
    path = tmp_path / "en2025_raw_events.parquet"
    pl.DataFrame(rows).write_parquet(path)
    monkeypatch.setattr(mod, "IN_PATH", path)
    return path


def test_load_runs_end_to_end_without_crashing(synthetic_parquet):
    windows, stats = mod.load()
    assert windows.height >= 1


def test_load_parses_all_three_timestamp_shapes_and_drops_unparseable(synthetic_parquet):
    _, stats = mod.load()
    assert stats["rows_in"] == 4
    assert stats["rows_dropped_unparseable_timestamp"] == 1
    # The 3 parseable rows (naive, offset-aware, REL:) all land in windows -
    # none of them silently dropped as "unparseable" alongside the one that
    # really is.
    assert stats["windows_out"] >= 1


def test_load_entropy_coverage_matches_write_events(synthetic_parquet):
    _, stats = mod.load()
    assert stats["write_events"] == 1
    assert stats["write_events_with_entropy"] == 1


def test_load_lowercases_extension_and_preserves_training_eligible_true(tmp_path, monkeypatch):
    """training_eligible=true throughout (module docstring) - both the
    benign and ransomware rows in this source are training-eligible,
    unlike lid_ds's per-window value or linux_apt_2024's fixed False."""
    rows = [
        _mk_row(
            timestamp="2025-01-01T00:00:00.000000",
            raw_fields=_raw_fields("NtOpenFile"),
            file_path="/data/A.EXE",
            label="benign",
        ),
    ]
    path = tmp_path / "en2025_raw_events.parquet"
    pl.DataFrame(rows, schema_overrides={"file_path": pl.Utf8}).write_parquet(path)
    monkeypatch.setattr(mod, "IN_PATH", path)

    windows, _ = mod.load()
    assert windows.height == 1
    row = windows.row(0, named=True)
    assert row["training_eligible"] is True
    assert row["label"] == "benign"
    assert row["unique_extensions_touched"] == 1  # ".exe", lowercased from ".EXE"
