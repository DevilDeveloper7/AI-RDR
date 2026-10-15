"""
Tests for pipeline/features/elfen.py (task UT-ML-01/02 - this module had zero
automated test coverage before this task; see
planning/testing-validation-report.md's own disclosed gap).

Covers `_parse_row()` (the real per-event classification/entropy logic) directly
against synthetic rows shaped exactly like real ELFEN `raw_fields` JSON
(verified against /home/user/diploma/data/normalized/
elfen_raw_events.parquet's actual schema and a real `write` event's `args`
string before writing any fixture here), plus a full `load()` round-trip
against a tiny synthetic parquet (monkeypatched IN_PATH) proving the whole
parse -> window pipeline runs end to end without crashing and produces the
right numbers - this end-to-end call is also the regression test for a real
bug found writing this file: `pl.concat([...], how="horizontal_extend")`
raised `ValueError` (invalid `how=` value) in the installed polars 1.33.1
the instant `load()` was first actually run - fixed to `how="horizontal"`
(see elfen.py's own comment).
"""

from __future__ import annotations

import json

import polars as pl
import pytest

import pipeline.features.elfen as mod


def _args(buffer_body: str, size: int = 41) -> str:
    """Matches the real ELFEN `fileops` `write` event's `args` string shape
    exactly (confirmed against a real row: 'fd: 3\\nbuffer: b\\'...\\'\\nsize: 41')."""
    return f"fd: 3\nbuffer: b'{buffer_body}'\nsize: {size}"


def _raw_fields(func: str, *, args: str = "") -> str:
    return json.dumps(
        {"category": "fileops", "func": func, "procname": "test", "args": args, "ret": "", "task_status": "Complete"}
    )


# ---------------------------------------------------------------------------
# _parse_row - the real classification/entropy logic, no I/O
# ---------------------------------------------------------------------------


def test_write_with_clean_decodable_buffer_computes_real_entropy():
    raw = _raw_fields("write", args=_args("hello world, this is sample buffer text"))
    result = mod._parse_row(raw)
    assert result["is_write"] is True
    assert result["is_read"] is False
    assert result["is_rename"] is False
    assert result["entropy_bits"] is not None
    assert result["entropy_bits"] > 0.0


def test_write_with_malformed_buffer_leaves_entropy_none_not_a_crash_or_guess():
    """The real, documented 46/314 case (elfen.py's own module docstring): a
    stray backslash ast.literal_eval can't round-trip must leave entropy_bits
    None, never a fabricated/guessed value, and never raise."""
    raw = _raw_fields("write", args=_args("odd\\x"))
    result = mod._parse_row(raw)
    assert result["is_write"] is True
    assert result["entropy_bits"] is None


def test_read_is_strict_not_open():
    """Documented, deliberate distinction (module docstring): an open() call
    is path resolution, not a data read - only func=="read" counts."""
    read_result = mod._parse_row(_raw_fields("read"))
    open_result = mod._parse_row(_raw_fields("open"))
    assert read_result["is_read"] is True
    assert open_result["is_read"] is False
    assert open_result["is_write"] is False
    assert open_result["is_rename"] is False


def test_rename_event_classified_correctly_and_never_computes_entropy():
    result = mod._parse_row(_raw_fields("rename"))
    assert result["is_rename"] is True
    assert result["is_write"] is False
    assert result["entropy_bits"] is None  # entropy only ever computed for is_write


def test_non_write_event_with_args_text_never_computes_entropy():
    """entropy_bits must stay None for a non-write event even if its own args
    string happens to contain buffer-shaped text - entropy is scoped to
    func=="write" only, by design (module docstring's own `if is_write:` gate)."""
    raw = _raw_fields("readlink", args=_args("should never be read"))
    result = mod._parse_row(raw)
    assert result["is_write"] is False
    assert result["entropy_bits"] is None


# ---------------------------------------------------------------------------
# load() - full parse -> window pipeline against a tiny synthetic parquet
# ---------------------------------------------------------------------------


def _row(
    *,
    sample_id: str = "sample-1",
    process_id: int = 100,
    timestamp: str,
    event_type: str,
    file_path,
    raw_fields: str,
    label: str = "ransomware",
) -> dict:
    return {
        "sample_id": sample_id,
        "source_dataset": "linux_ransomware_elfen",
        "label": label,
        "label_type": "real_execution",
        "label_confidence": 1.0,
        "family": "test-family",
        "timestamp": timestamp,
        "host_id": "test-host",
        "process_id": process_id,
        "event_type": event_type,
        "file_path": file_path,
        "raw_fields": raw_fields,
    }


@pytest.fixture
def synthetic_parquet(tmp_path, monkeypatch):
    rows = [
        _row(
            timestamp="2025-01-03T11:16:09.000000+00:00",
            event_type="file_modify",
            file_path="/srv/data/A.TXT",  # uppercase - proves extension lowercasing
            raw_fields=_raw_fields("write", args=_args("a real decodable sample buffer")),
        ),
        _row(
            timestamp="2025-01-03T11:16:10.500000+00:00",
            event_type="file_modify",
            file_path="/srv/data/b.bin",
            raw_fields=_raw_fields("write", args=_args("odd\\x")),  # malformed - entropy None
        ),
        _row(
            timestamp="2025-01-03T11:16:11.000000+00:00",
            event_type="file_access",
            file_path="/srv/data/c.txt",
            raw_fields=_raw_fields("read"),
        ),
        _row(
            timestamp="2025-01-03T11:16:12.000000+00:00",
            event_type="file_access",
            file_path="/etc/ld.so.cache",
            raw_fields=_raw_fields("open"),
        ),
        _row(
            timestamp="2025-01-03T11:16:13.000000+00:00",
            event_type="file_modify",
            file_path=None,
            raw_fields=_raw_fields("rename"),
        ),
        _row(
            # Unparseable timestamp - must be counted and dropped, not crash.
            timestamp="not-a-real-timestamp",
            event_type="file_access",
            file_path="/srv/data/d.txt",
            raw_fields=_raw_fields("read"),
        ),
    ]
    path = tmp_path / "elfen_raw_events.parquet"
    pl.DataFrame(rows).write_parquet(path)
    monkeypatch.setattr(mod, "IN_PATH", path)
    return path


def test_load_runs_end_to_end_without_crashing(synthetic_parquet):
    """Regression test for the real how="horizontal_extend" bug (see module
    docstring) - this call used to raise ValueError unconditionally."""
    windows, stats = mod.load()
    assert windows.height >= 1


def test_load_drops_unparseable_timestamps_and_reports_it(synthetic_parquet):
    windows, stats = mod.load()
    assert stats["rows_in"] == 6
    assert stats["rows_dropped_unparseable_timestamp"] == 1


def test_load_counts_write_events_and_entropy_coverage_correctly(synthetic_parquet):
    _, stats = mod.load()
    assert stats["write_events"] == 2  # one clean, one malformed
    assert stats["write_events_with_entropy"] == 1  # only the clean one decoded


def test_load_produces_one_window_with_correct_aggregate_features(synthetic_parquet):
    windows, _ = mod.load()
    # All 5 valid rows share (sample_id, process_id) and land within the same
    # 30s window (timestamps span ~4s from the group's own earliest event).
    assert windows.height == 1
    row = windows.row(0, named=True)
    assert row["sample_id"] == "sample-1"
    assert row["process_id"] == 100
    assert row["window_index"] == 0
    assert row["n_events"] == 5
    # file_mod_rate counts file_modify/file_delete event_types - 3 of the 5
    # valid rows are "file_modify" (both writes + the rename).
    assert row["file_mod_rate"] == pytest.approx(3 / 0.5)
    assert row["rename_rate"] == pytest.approx(1 / 0.5)
    # Exactly one window-level entropy_score, averaged over only the
    # decodable write's entropy_bits (the malformed one contributes nothing).
    assert row["entropy_score"] is not None
    assert row["training_eligible"] is True
    assert row["source_dataset"] == "linux_ransomware_elfen"


def test_load_lowercases_and_extracts_extension(synthetic_parquet):
    windows, _ = mod.load()
    # unique_extensions_touched counts distinct non-null extensions in the
    # window: .txt (A.TXT + c.txt, same after lowercasing), .bin, and .cache
    # (the extension regex anchors on the end of the string, so
    # "ld.so.cache" extracts ".cache", not a missing/null extension) - 3
    # distinct extensions total across the 4 file_path-bearing rows.
    row = windows.row(0, named=True)
    assert row["unique_extensions_touched"] == 3
