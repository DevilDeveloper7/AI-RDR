"""
Tests for pipeline/features/lifecycle.py (task UT-ML-01/02 - zero
automated test coverage before this task).

Everything here is vectorized inline in `load()` (no separately-testable
pure function, unlike elfen/en2025/linux_apt_2024) - so these tests build
tiny synthetic parquets (monkeypatched IN_PATH) shaped exactly like real
ftrace/net rows (verified against /home/user/diploma/data/normalized/
lifecycle_raw_events.parquet's actual `raw_fields`/`timestamp` shapes
before writing any fixture here) and check `load()`'s real output.

Two things this file specifically pins, both documented in the module's
own docstring:
  - `raw_fields` here is COMPACT JSON (`"event":"sys_enter_write"`, no
    space after the colon) - the opposite convention from en2025.py (which
    needs a space - see test_en2025.py's own regression test for why that
    distinction is real, not incidental, and matters for anyone ever
    copy-pasting a pattern between these two modules).
  - the tshark net-capture timestamp fix regex (`_NET_TS_FIX_RE`), which
    strips a 9-digit-nanosecond + timezone-abbreviation suffix down to
    6-digit microseconds so polars can parse it at all.
"""

from __future__ import annotations

import polars as pl
import pytest

import pipeline.features.lifecycle as mod


def _ftrace_raw_fields(event: str, *, crypto_algo=None) -> str:
    # Compact, no-space JSON - matches polars' struct.json_encode() exactly
    # (confirmed against a real row).
    algo = f'"{crypto_algo}"' if crypto_algo else "null"
    return f'{{"stage":"exec","sub_stage":"asymm","run_name":"asymm_0","cpu":"032","event":"{event}","details":"fd: 0x4","crypto_algo":{algo},"key_bits":null}}'


def _row(
    *,
    timestamp: str,
    raw_fields: str,
    sample_id: str = "ftrace/exec/asymm_0",
    process_id: int = 100,
) -> dict:
    return {
        "sample_id": sample_id,
        "source_dataset": "ransomware_lifecycle",
        "label": "ransomware",
        "label_type": "real_execution",
        "label_confidence": 1.0,
        "family": "test-family",
        "timestamp": timestamp,
        "host_id": "test-host",
        "process_id": process_id,
        "event_type": "file_modify",
        "file_path": None,
        "raw_fields": raw_fields,
    }


def _write_parquet(tmp_path, rows):
    path = tmp_path / "lifecycle_raw_events.parquet"
    pl.DataFrame(rows, schema_overrides={"file_path": pl.Utf8}).write_parquet(path)
    return path


# ---------------------------------------------------------------------------
# Compact-JSON write/read/rename/crypto classification, via REL: timestamps
# ---------------------------------------------------------------------------


def test_compact_json_write_read_rename_classification(tmp_path, monkeypatch):
    rows = [
        _row(timestamp="REL:0.0", raw_fields=_ftrace_raw_fields("sys_enter_write")),
        _row(timestamp="REL:1.0", raw_fields=_ftrace_raw_fields("sys_enter_pread64")),
        _row(timestamp="REL:2.0", raw_fields=_ftrace_raw_fields("sys_enter_renameat2")),
        _row(timestamp="REL:3.0", raw_fields=_ftrace_raw_fields("sys_enter_open")),  # none of the 3
    ]
    monkeypatch.setattr(mod, "IN_PATH", _write_parquet(tmp_path, rows))

    windows, stats = mod.load()
    assert stats["write_events"] == 1
    assert stats["read_events"] == 1
    assert stats["rename_events"] == 1
    assert windows.height == 1
    row = windows.row(0, named=True)
    assert row["n_events"] == 4


def test_additional_write_variants_all_classified(tmp_path, monkeypatch):
    """The real, documented write-event set is wider than plain write() -
    fsync/fdatasync/truncate/ftruncate/pwrite64 all count too."""
    variants = [
        "sys_enter_write",
        "sys_enter_pwrite64",
        "sys_enter_fsync",
        "sys_enter_fdatasync",
        "sys_enter_ftruncate",
        "sys_enter_truncate",
    ]
    rows = [_row(timestamp=f"REL:{i}.0", raw_fields=_ftrace_raw_fields(v)) for i, v in enumerate(variants)]
    monkeypatch.setattr(mod, "IN_PATH", _write_parquet(tmp_path, rows))

    _, stats = mod.load()
    assert stats["write_events"] == len(variants)


def test_spaced_json_does_not_match_the_compact_pattern(tmp_path, monkeypatch):
    """Cross-check against test_en2025.py's own regression test: this
    module's pattern is deliberately compact-only - a spaced variant
    (en2025's own real format) must NOT match here, pinning the
    intentional difference between the two modules rather than letting
    them silently converge."""
    rows = [_row(timestamp="REL:0.0", raw_fields='{"event": "sys_enter_write"}')]
    monkeypatch.setattr(mod, "IN_PATH", _write_parquet(tmp_path, rows))

    _, stats = mod.load()
    assert stats["write_events"] == 0


# ---------------------------------------------------------------------------
# crypto_op_rate - the extra, explicitly-not-equivalent-to-entropy column
# ---------------------------------------------------------------------------


def test_crypto_op_rate_is_fraction_of_window_events_tagged_with_crypto_algo(tmp_path, monkeypatch):
    rows = [
        _row(timestamp="REL:0.0", raw_fields=_ftrace_raw_fields("sys_enter_write", crypto_algo="asymmetric")),
        _row(timestamp="REL:1.0", raw_fields=_ftrace_raw_fields("sys_enter_write", crypto_algo="aes")),
        _row(timestamp="REL:2.0", raw_fields=_ftrace_raw_fields("sys_enter_open")),  # no crypto_algo
        _row(timestamp="REL:3.0", raw_fields=_ftrace_raw_fields("sys_enter_open")),
        _row(timestamp="REL:4.0", raw_fields=_ftrace_raw_fields("sys_enter_open")),
    ]
    monkeypatch.setattr(mod, "IN_PATH", _write_parquet(tmp_path, rows))

    windows, _ = mod.load()
    assert windows.height == 1
    assert windows.row(0, named=True)["crypto_op_rate"] == pytest.approx(2 / 5)


# ---------------------------------------------------------------------------
# entropy_score / extension - documented, honest nulls throughout
# ---------------------------------------------------------------------------


def test_entropy_and_extension_are_always_null_this_source_has_neither(tmp_path, monkeypatch):
    rows = [_row(timestamp="REL:0.0", raw_fields=_ftrace_raw_fields("sys_enter_write", crypto_algo="aes"))]
    monkeypatch.setattr(mod, "IN_PATH", _write_parquet(tmp_path, rows))

    windows, _ = mod.load()
    row = windows.row(0, named=True)
    assert row["entropy_score"] is None
    assert row["encryption_rate"] is None
    assert row["unique_extensions_touched"] == 0  # real 0, not a null - see module docstring
    assert row["training_eligible"] is True


# ---------------------------------------------------------------------------
# Timestamps - REL: (ftrace) vs. the tshark nanosecond+timezone fix (net)
# ---------------------------------------------------------------------------


def test_net_capture_timestamp_nanosecond_timezone_fix(tmp_path, monkeypatch):
    """Real tshark output shape (verified directly against a real net row):
    9-digit nanoseconds + a timezone abbreviation that polars' strptime
    can't parse directly - _NET_TS_FIX_RE must strip it to 6-digit
    microseconds first."""
    rows = [
        _row(
            timestamp="Aug 12 2025 00:53:05.473184790 CDT",
            raw_fields='{"frame.time":"Aug 12 2025 00:53:05.473184790 CDT","_ws.col.Protocol":"ARP"}',
            sample_id="net/exec/asymm_0",
        )
    ]
    monkeypatch.setattr(mod, "IN_PATH", _write_parquet(tmp_path, rows))

    windows, stats = mod.load()
    assert stats["rows_dropped_unparseable_timestamp"] == 0
    assert windows.height == 1


def test_unparseable_net_timestamp_is_dropped_not_crashed(tmp_path, monkeypatch):
    rows = [
        _row(timestamp="REL:0.0", raw_fields=_ftrace_raw_fields("sys_enter_write")),
        _row(
            timestamp="not a real timestamp at all",
            raw_fields='{"frame.time":"garbage"}',
            sample_id="net/exec/asymm_0",
        ),
    ]
    monkeypatch.setattr(mod, "IN_PATH", _write_parquet(tmp_path, rows))

    _, stats = mod.load()
    assert stats["rows_in"] == 2
    assert stats["rows_dropped_unparseable_timestamp"] == 1
