"""
windowing.py direct tests (task UT-ML-02's broader "shared feature
utilities" gap: `build_feature_windows` was previously only exercised
indirectly, through each of the 4+ Tier-1 loader modules' own end-to-end
tests - never directly, against its own documented per-row caller contract,
in isolation from any one dataset's real parsing quirks).
"""

from __future__ import annotations

import polars as pl
import pytest

from pipeline.features.entropy import HIGH_ENTROPY_THRESHOLD
from pipeline.features.event_categories import FILE_MODIFY, PROCESS_SPAWN
from pipeline.features.windowing import build_feature_windows


def _row(
    sample_id="s1",
    process_id=1,
    t_seconds=0.0,
    event_type="file_modify",
    extension=".txt",
    file_path=None,
    is_write=True,
    is_read=False,
    is_rename=False,
    entropy_bits=None,
    label="benign",
    label_type="benign_baseline",
    label_confidence=1.0,
    family=None,
):
    # file_path defaults to a synthetic path matching `extension` (when set) so
    # existing fixtures that never pass file_path explicitly still get a sensible,
    # non-null distinct_paths_touched signal rather than all-null paths - a test
    # fixture with a real extension but no real file is less realistic, not more.
    if file_path is None and extension is not None:
        file_path = f"/test/file{extension}"
    return {
        "sample_id": sample_id,
        "process_id": process_id,
        "t_seconds": t_seconds,
        "event_type": event_type,
        "extension": extension,
        "file_path": file_path,
        "is_write": is_write,
        "is_read": is_read,
        "is_rename": is_rename,
        "entropy_bits": entropy_bits,
        "label": label,
        "label_type": label_type,
        "label_confidence": label_confidence,
        "family": family,
    }


def _build(rows, window_sec=30):
    df = pl.DataFrame(rows)
    return build_feature_windows(df, window_sec=window_sec, source_dataset="test", training_eligible=True)


def test_events_within_one_window_group_together_by_relative_time():
    """t_seconds=0,5,10 are all within the same 30s window relative to the
    entity's own first event - not windowed against any absolute clock."""
    rows = [_row(t_seconds=t) for t in (0.0, 5.0, 10.0)]
    out = _build(rows, window_sec=30)
    assert len(out) == 1
    assert out["window_index"][0] == 0
    assert out["n_events"][0] == 3


def test_windowing_is_relative_to_each_entitys_own_first_event_not_absolute_time():
    """An entity whose events start at t_seconds=1000 still gets window_index
    0 for its own first window - windowing is per-entity-relative, exactly
    as the module's own docstring states, not an absolute-clock bug."""
    rows = [_row(t_seconds=1000.0), _row(t_seconds=1005.0)]
    out = _build(rows, window_sec=30)
    assert out["window_index"][0] == 0


def test_an_event_past_the_window_boundary_starts_a_new_window():
    rows = [_row(t_seconds=0.0), _row(t_seconds=35.0)]
    out = _build(rows, window_sec=30)
    assert sorted(out["window_index"].to_list()) == [0, 1]


def test_different_entities_window_independently_even_with_overlapping_timestamps():
    """sample_id/process_id define the grouping entity - two different
    entities sharing the same raw t_seconds values must never be windowed
    together."""
    rows = [
        _row(sample_id="s1", process_id=1, t_seconds=0.0),
        _row(sample_id="s2", process_id=1, t_seconds=0.0),
    ]
    out = _build(rows, window_sec=30)
    assert len(out) == 2
    assert set(out["sample_id"].to_list()) == {"s1", "s2"}


def test_file_mod_rate_counts_only_file_modify_and_file_delete():
    """file_access/process_spawn must not count toward file_mod_rate - only
    file_modify/file_delete do, per build_feature_windows' own _is_filemod
    expression."""
    rows = [
        _row(t_seconds=0.0, event_type="file_modify"),
        _row(t_seconds=1.0, event_type="file_delete"),
        _row(t_seconds=2.0, event_type="file_access"),
        _row(t_seconds=3.0, event_type="process_spawn"),
    ]
    out = _build(rows, window_sec=30)
    # 2 file-mod-counted events over a 30s (0.5 minute) window
    assert out["file_mod_rate"][0] == pytest.approx(2 / 0.5)


def test_write_read_ratio_floors_reads_at_one_when_zero_reads_observed():
    """Documented fallback (windowing.py's own comment): a source with zero
    captured reads reports the ratio as exactly its write count, not a
    division-by-zero null/inf."""
    rows = [_row(t_seconds=float(i), is_write=True, is_read=False) for i in range(3)]
    out = _build(rows, window_sec=30)
    assert out["write_read_ratio"][0] == pytest.approx(3.0)


def test_write_read_ratio_uses_the_real_read_count_when_nonzero():
    rows = (
        [_row(t_seconds=float(i), is_write=True, is_read=False) for i in range(4)]
        + [_row(t_seconds=float(i), is_write=False, is_read=True) for i in range(2)]
    )
    out = _build(rows, window_sec=30)
    assert out["write_read_ratio"][0] == pytest.approx(4 / 2)


def test_event_mask_sums_the_distinct_bits_present_in_the_window():
    rows = [
        _row(t_seconds=0.0, event_type="file_modify"),
        _row(t_seconds=1.0, event_type="process_spawn"),
    ]
    out = _build(rows, window_sec=30)
    assert out["event_mask"][0] == FILE_MODIFY | PROCESS_SPAWN


def test_unique_extensions_touched_counts_distinct_non_null_extensions():
    rows = [
        _row(t_seconds=0.0, extension=".txt"),
        _row(t_seconds=1.0, extension=".txt"),
        _row(t_seconds=2.0, extension=".pdf"),
        _row(t_seconds=3.0, extension=None),
    ]
    out = _build(rows, window_sec=30)
    assert out["unique_extensions_touched"][0] == 2


def test_entropy_score_is_the_mean_of_real_observed_entropy_only():
    rows = [
        _row(t_seconds=0.0, entropy_bits=2.0),
        _row(t_seconds=1.0, entropy_bits=4.0),
        _row(t_seconds=2.0, entropy_bits=None),  # no real byte content - must not pull the mean down
    ]
    out = _build(rows, window_sec=30)
    assert out["entropy_score"][0] == pytest.approx(3.0)


def test_encryption_rate_is_the_fraction_above_the_high_entropy_threshold():
    rows = [
        _row(t_seconds=0.0, entropy_bits=HIGH_ENTROPY_THRESHOLD + 0.1),  # above
        _row(t_seconds=1.0, entropy_bits=HIGH_ENTROPY_THRESHOLD + 0.2),  # above
        _row(t_seconds=2.0, entropy_bits=HIGH_ENTROPY_THRESHOLD - 0.1),  # below
        _row(t_seconds=3.0, entropy_bits=None),
    ]
    out = _build(rows, window_sec=30)
    assert out["encryption_rate"][0] == pytest.approx(2 / 3)


def test_entropy_score_and_encryption_rate_are_null_when_no_real_entropy_observed():
    """A window with zero real byte content anywhere must report null, not
    a fabricated 0 - per schema.py's own module docstring and
    windowing.py's `pl.when(... > 0)` guard."""
    rows = [_row(t_seconds=0.0, entropy_bits=None), _row(t_seconds=1.0, entropy_bits=None)]
    out = _build(rows, window_sec=30)
    assert out["entropy_score"][0] is None
    assert out["encryption_rate"][0] is None


def test_distinct_paths_touched_counts_distinct_non_null_file_paths():
    rows = [
        _row(t_seconds=0.0, extension=".txt", file_path="/a/report.txt"),
        _row(t_seconds=1.0, extension=".txt", file_path="/a/report.txt"),  # same file again
        _row(t_seconds=2.0, extension=".txt", file_path="/a/other.txt"),  # distinct file
        _row(t_seconds=3.0, extension=None, file_path=None),
    ]
    out = _build(rows, window_sec=30)
    assert out["distinct_paths_touched"][0] == 2


def test_new_extension_rate_is_1_for_an_entitys_first_window():
    """An entity's very first window is trivially all-novel - nothing has been seen
    before it, which is the correct/expected reading, not a bug."""
    rows = [
        _row(t_seconds=0.0, extension=".txt", file_path="/a/one.txt"),
        _row(t_seconds=1.0, extension=".pdf", file_path="/a/two.pdf"),
    ]
    out = _build(rows, window_sec=30)
    assert out["new_extension_rate"][0] == pytest.approx(1.0)


def test_new_extension_rate_drops_once_an_extension_recurs_for_the_same_entity():
    """Same entity, two windows: window 0 touches .txt (novel); window 1 touches .txt
    again (not novel) and .pdf (novel) - window 1's new_extension_rate should be 0.5,
    not 1.0, since .txt was already established by window 0."""
    rows = [
        _row(t_seconds=0.0, extension=".txt", file_path="/a/one.txt"),
        _row(t_seconds=31.0, extension=".txt", file_path="/a/one.txt"),
        _row(t_seconds=32.0, extension=".pdf", file_path="/a/two.pdf"),
    ]
    out = _build(rows, window_sec=30)
    by_window = {row["window_index"]: row for row in out.sort("window_index").to_dicts()}
    assert by_window[0]["new_extension_rate"] == pytest.approx(1.0)
    assert by_window[1]["new_extension_rate"] == pytest.approx(0.5)


def test_new_extension_rate_and_distinct_paths_are_0_when_no_extension_events():
    rows = [_row(t_seconds=0.0, extension=None, file_path=None, event_type="other")]
    out = _build(rows, window_sec=30)
    assert out["new_extension_rate"][0] == pytest.approx(0.0)
    assert out["distinct_paths_touched"][0] == 0


def test_novelty_tracking_is_per_entity_not_global():
    """Two different (sample_id, process_id) entities each touching .txt for the first
    time must both score new_extension_rate=1.0 - novelty is per-entity, not a shared
    global baseline across unrelated processes."""
    rows = [
        _row(sample_id="s1", process_id=1, t_seconds=0.0, extension=".txt", file_path="/a/one.txt"),
        _row(sample_id="s2", process_id=2, t_seconds=0.0, extension=".txt", file_path="/b/one.txt"),
    ]
    out = _build(rows, window_sec=30)
    assert (out["new_extension_rate"] == 1.0).all()
