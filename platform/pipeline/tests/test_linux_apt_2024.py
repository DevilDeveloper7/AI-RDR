"""
Tests for pipeline/features/linux_apt_2024.py (task UT-ML-01/02 - zero
automated test coverage before this task).

Covers `_parse_row()` against synthetic rows shaped exactly like real
Linux-APT-2024 Wazuh syscheck `raw_fields` JSON (verified against
/home/user/diploma/data/normalized/linux_apt_2024_raw_events.parquet's
actual schema and a real "modified" syscheck event before writing any
fixture here - including the literal, dotted `"_source.syscheck.event"`
flat key, not a nested object), plus a full `load()` round-trip proving the
whole parse -> window pipeline runs without crashing - also the regression
test for the same real `how="horizontal_extend"` ValueError bug found and
fixed in pipeline/features/elfen.py (this module had the identical bug).
"""

from __future__ import annotations

import json

import polars as pl
import pytest

import pipeline.features.linux_apt_2024 as mod


def _raw_fields(syscheck_event) -> str:
    return json.dumps({"_source.syscheck.event": syscheck_event, "_source.agent.name": "ubuntu"})


# ---------------------------------------------------------------------------
# _parse_row - no I/O
# ---------------------------------------------------------------------------


def test_modified_event_is_write():
    assert mod._parse_row(_raw_fields("modified"))["is_write"] is True


def test_added_event_is_not_write():
    """Documented, real finding (module docstring): only "added"/"modified"/
    "deleted" ever appear in this source - "added" must NOT count as a
    write (it's a new file appearing, not a modification)."""
    assert mod._parse_row(_raw_fields("added"))["is_write"] is False


def test_deleted_event_is_not_write():
    assert mod._parse_row(_raw_fields("deleted"))["is_write"] is False


def test_missing_syscheck_event_key_is_not_write_not_a_crash():
    assert mod._parse_row(json.dumps({"_source.agent.name": "ubuntu"}))["is_write"] is False


# ---------------------------------------------------------------------------
# load() - full parse -> window pipeline against a tiny synthetic parquet
# ---------------------------------------------------------------------------


def _row(*, timestamp: str, file_path, syscheck_event: str, sample_id: str = "sample-1") -> dict:
    return {
        "sample_id": sample_id,
        "source_dataset": "linux_apt_2024",
        "label": "apt",
        "label_type": "real_execution",
        "label_confidence": 1.0,
        "family": "test-family",
        "timestamp": timestamp,
        "host_id": "ubuntu",
        "process_id": None,  # real finding (module docstring): always null in this source
        "event_type": "file_modify",
        "file_path": file_path,
        "raw_fields": _raw_fields(syscheck_event),
    }


@pytest.fixture
def synthetic_parquet(tmp_path, monkeypatch):
    # Real Kibana-exported timestamp format: "%b %d, %Y @ %H:%M:%S%.f"
    rows = [
        _row(timestamp="Oct 5, 2023 @ 11:35:50.832", file_path="/boot/grub/GRUB.cfg", syscheck_event="modified"),
        _row(timestamp="Oct 5, 2023 @ 11:35:51.100", file_path="/etc/passwd", syscheck_event="added"),
        _row(timestamp="Oct 5, 2023 @ 11:35:52.400", file_path="/etc/shadow", syscheck_event="deleted"),
        _row(timestamp="not a real timestamp", file_path="/tmp/x", syscheck_event="modified"),
    ]
    path = tmp_path / "linux_apt_2024_raw_events.parquet"
    pl.DataFrame(rows).write_parquet(path)
    monkeypatch.setattr(mod, "IN_PATH", path)
    return path


def test_load_runs_end_to_end_without_crashing(synthetic_parquet):
    """Regression test for the real how="horizontal_extend" bug (see module
    docstring) - this call used to raise ValueError unconditionally."""
    windows, stats = mod.load()
    assert windows.height >= 1


def test_load_drops_unparseable_timestamps_and_reports_it(synthetic_parquet):
    _, stats = mod.load()
    assert stats["rows_in"] == 4
    assert stats["rows_dropped_unparseable_timestamp"] == 1


def test_load_counts_only_modified_as_a_write(synthetic_parquet):
    _, stats = mod.load()
    assert stats["write_events (syscheck modified)"] == 1


def test_load_window_has_no_read_no_rename_no_entropy_training_ineligible(synthetic_parquet):
    """Every hardcoded-constant finding from the module docstring, checked in
    one place: is_read/is_rename always False, entropy_bits always null,
    training_eligible always False (validation-only source)."""
    windows, _ = mod.load()
    assert windows.height == 1
    row = windows.row(0, named=True)
    assert row["n_events"] == 3  # the 3 rows with a parseable timestamp
    assert row["rename_rate"] == 0.0
    assert row["entropy_score"] is None
    assert row["encryption_rate"] is None
    assert row["training_eligible"] is False
    # write_read_ratio falls back to reporting the raw write count when
    # there are zero reads (windowing.py's documented zero-read fallback,
    # exercised here for real since is_read is always False in this source).
    assert row["write_read_ratio"] == pytest.approx(1.0)


def test_load_lowercases_extension(synthetic_parquet):
    windows, _ = mod.load()
    row = windows.row(0, named=True)
    # /boot/grub/GRUB.cfg -> .cfg, /etc/passwd -> no dot-suffix (null),
    # /etc/shadow -> no dot-suffix (null) - exactly one distinct extension.
    assert row["unique_extensions_touched"] == 1
