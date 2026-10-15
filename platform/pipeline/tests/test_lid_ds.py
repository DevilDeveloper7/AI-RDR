"""
Tests for pipeline/features/lid_ds.py (task UT-ML-01/02 - zero automated
test coverage before this task).

Covers `_entropy_from_sysdig_data()` directly, then `load_2019()`/
`load_2021()` end to end against tiny synthetic parquets (monkeypatched
`IN_2019`/`IN_2021`) shaped exactly like real sysdig-derived rows (verified
against /home/user/diploma/data/normalized/lid_ds_2019_raw_events.
parquet and lid_ds_2021_raw_events.parquet's actual schema/raw_fields
shapes before writing any fixture here).

Exercising the real `load_2019()`/`load_2021()` call path (not a hand-
rolled re-implementation of `_SYSCALL_RE`) is also the regression test for
the module's own documented real bug: polars' `str.extract()` needs a
plain string pattern, not a compiled `re.Pattern` object - every test
below that calls `load_2019()`/`load_2021()` would raise `TypeError`
immediately if that fix (`_SYSCALL_RE.pattern`, not `_SYSCALL_RE`) ever
regressed.
"""

from __future__ import annotations

import json

import polars as pl
import pytest

import pipeline.features.lid_ds as mod


def _raw_fields(syscall: str, *, data=None) -> str:
    d = {"syscall": syscall, "cpu": 1, "tid": 100, "proc_name": "apache2"}
    if data is not None:
        d["data"] = data
    return json.dumps(d)


# ---------------------------------------------------------------------------
# _entropy_from_sysdig_data - no I/O
# ---------------------------------------------------------------------------


def test_entropy_computed_from_real_sysdig_data_field():
    raw = _raw_fields("write", data="hBNsDp0sUZIoLJNTcIlKKyyyzRTqMQWzNHmUGbi2")
    entropy = mod._entropy_from_sysdig_data(raw)
    assert entropy is not None
    assert entropy > 0.0


def test_entropy_is_none_when_no_data_key_present():
    raw = _raw_fields("open")  # no data= content at all
    assert mod._entropy_from_sysdig_data(raw) is None


def test_entropy_is_none_for_empty_data_string():
    raw = _raw_fields("write", data="")
    assert mod._entropy_from_sysdig_data(raw) is None


def test_entropy_never_exceeds_the_documented_lossy_ceiling():
    """Real, empirically-measured finding (module docstring): sysdig's dot-
    substitution for non-printable bytes caps measured entropy well under
    8 bits/byte - a string over printable-ASCII-plus-dot has a strictly
    smaller effective alphabet than true random bytes. Sanity bound, not
    re-deriving the exact dataset numbers (5.777 bits/byte max observed)."""
    # All 95 printable ASCII chars plus the "." substitute, repeated once
    # each - close to the richest alphabet this lossy encoding can produce.
    printable = "".join(chr(c) for c in range(32, 127))
    entropy = mod._entropy_from_sysdig_data(_raw_fields("write", data=printable))
    assert entropy is not None
    assert entropy < 7.2  # nowhere near the SDD's high-entropy threshold


# ---------------------------------------------------------------------------
# load_2019()/load_2021() - full pipeline, both real timestamp formats,
# and the real str.extract(compiled-pattern) TypeError regression
# ---------------------------------------------------------------------------


def _row(
    *,
    timestamp: str,
    raw_fields: str,
    label: str,
    file_path=None,
    sample_id: str = "sample-1",
    process_id: int = 100,
) -> dict:
    return {
        "sample_id": sample_id,
        "source_dataset": "lidds",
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


def _write_parquet(tmp_path, name, rows):
    path = tmp_path / name
    pl.DataFrame(rows, schema_overrides={"file_path": pl.Utf8}).write_parquet(path)
    return path


def test_load_2019_rel_timestamp_and_syscall_extraction_without_crashing(tmp_path, monkeypatch):
    rows = [
        _row(timestamp="REL:100.5", raw_fields=_raw_fields("write", data="somecapturedbytes"), label="benign"),
        _row(timestamp="REL:101.0", raw_fields=_raw_fields("read", data="moredata"), label="benign"),
    ]
    monkeypatch.setattr(mod, "IN_2019", _write_parquet(tmp_path, "lid_ds_2019_raw_events.parquet", rows))

    windows, stats = mod.load_2019()
    assert stats["rows_in"] == 2
    assert stats["write_events"] == 1
    assert stats["read_events"] == 1
    assert windows.height == 1


def test_load_2021_absolute_iso_timestamp_without_crashing(tmp_path, monkeypatch):
    rows = [
        _row(
            timestamp="2021-09-07T11:23:58.839481+00:00",
            raw_fields=_raw_fields("read", data="hBNsDp0sUZIoLJNTcIlKKyyyzRTqMQWzNHmUGbi2"),
            label="other",
        ),
    ]
    monkeypatch.setattr(mod, "IN_2021", _write_parquet(tmp_path, "lid_ds_2021_raw_events.parquet", rows))

    windows, stats = mod.load_2021()
    assert stats["rows_in"] == 1
    assert windows.height == 1


def test_network_syscalls_count_as_writes_and_reads_too():
    """Real, documented finding (module docstring): is_write/is_read
    include network send/recv syscalls, not just filesystem write/read -
    send/sendto/sendmsg are writes, recv/recvfrom/recvmsg are reads."""
    rows = [
        _row(timestamp="REL:0.0", raw_fields=_raw_fields("sendto"), label="benign"),
        _row(timestamp="REL:1.0", raw_fields=_raw_fields("recvfrom"), label="benign"),
        _row(timestamp="REL:2.0", raw_fields=_raw_fields("pwrite64"), label="benign"),
        _row(timestamp="REL:3.0", raw_fields=_raw_fields("renameat2"), label="benign"),
    ]
    import tempfile
    from pathlib import Path

    with tempfile.TemporaryDirectory() as d:
        path = Path(d) / "x.parquet"
        pl.DataFrame(rows, schema_overrides={"file_path": pl.Utf8}).write_parquet(path)
        windows, stats = mod._load_common(path, "test-source", lambda col: col.str.strip_prefix("REL:").cast(pl.Float64, strict=False))

    assert stats["write_events"] == 2  # sendto + pwrite64
    assert stats["read_events"] == 1  # recvfrom
    assert stats["rename_events"] == 1  # renameat2


def test_training_eligible_is_per_window_from_label_not_a_fixed_constant(tmp_path, monkeypatch):
    """Unique to this module among the 5: training_eligible is computed
    PER WINDOW from that window's own label (benign=True, other=False),
    not a single fixed value for the whole source like elfen/en2025/
    lifecycle (always True) or linux_apt_2024 (always False)."""
    rows = [
        _row(timestamp="REL:0.0", raw_fields=_raw_fields("write"), label="benign", sample_id="benign-run"),
        _row(timestamp="REL:0.0", raw_fields=_raw_fields("write"), label="other", sample_id="exploit-run"),
    ]
    monkeypatch.setattr(mod, "IN_2019", _write_parquet(tmp_path, "lid_ds_2019_raw_events.parquet", rows))

    windows, _ = mod.load_2019()
    assert windows.height == 2
    by_sample = {row["sample_id"]: row["training_eligible"] for row in windows.rows(named=True)}
    assert by_sample["benign-run"] is True
    assert by_sample["exploit-run"] is False


def test_unparseable_timestamp_dropped_not_crashed(tmp_path, monkeypatch):
    rows = [
        _row(timestamp="REL:0.0", raw_fields=_raw_fields("write"), label="benign"),
        _row(timestamp="not-a-real-rel-timestamp-at-all", raw_fields=_raw_fields("write"), label="benign"),
    ]
    monkeypatch.setattr(mod, "IN_2019", _write_parquet(tmp_path, "lid_ds_2019_raw_events.parquet", rows))

    _, stats = mod.load_2019()
    assert stats["rows_in"] == 2
    assert stats["rows_dropped_unparseable_timestamp"] == 1
