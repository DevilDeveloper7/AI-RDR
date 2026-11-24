"""
Tests for ml_pipeline/faust_app/faust_window_close_patch.py - the runtime
fix for a real, confirmed bug in the installed faust-streaming's
Collection._del_old_keys() (last_closed_window tracked as one Table-wide
scalar instead of per partition, silently suppressing on_window_close for
a quieter partition whenever a busier partition's window closes first in
the same cleanup tick - see that module's own docstring for the full
mechanism and how this was found live, 2026-11-24).

These tests drive the REAL, patched Collection._del_old_keys() directly
(not a reimplementation of it) against a minimal fake Table double, so
they exercise the actual monkeypatched coroutine, not a model of it.
"""

from __future__ import annotations

import asyncio
from typing import Any, Dict, List, Tuple

import pytest

from ml_pipeline.faust_app import faust_window_close_patch


class _FakeWindow:
    """Every timestamp handed to it is already past its window - this is
    the one branch _del_old_keys() needs to enter its while-loop."""

    def stale(self, timestamp: float, latest_timestamp: float) -> bool:
        return True


class _FakeTable:
    """Duck-types just the attributes/methods Collection._del_old_keys()
    actually touches, with real heap-ordered per-partition timestamp
    queues and a real data dict - everything _del_old_keys() itself reads
    or mutates, nothing it doesn't."""

    def __init__(self) -> None:
        from heapq import heapify

        self.window = _FakeWindow()
        self._partition_timestamps: Dict[int, List[float]] = {}
        self._partition_timestamp_keys: Dict[Tuple[int, float], List[Tuple[Any, Tuple[float, float]]]] = {}
        self.data: Dict[Tuple[Any, Tuple[float, float]], Any] = {}
        self.closed: List[Tuple[Any, Tuple[float, float]]] = []
        # Satisfies the real Collection._window_ranges()'s own
        # `window.ranges(timestamp)` call - empty on purpose: this test
        # cares about whether on_window_close fires per partition, not
        # about the separate list-aggregation-across-hopping-windows path
        # (unused by this pipeline's own tumbling-only windows).
        self.window.ranges = lambda timestamp: iter(())  # type: ignore[attr-defined]
        self._heapify = heapify

    def add_window(self, partition: int, key: Any, start: float, end: float, value: Any) -> None:
        self._partition_timestamps.setdefault(partition, [])
        self._partition_timestamps[partition].append(start)
        self._heapify(self._partition_timestamps[partition])
        window_key = (key, (start, end))
        self._partition_timestamp_keys.setdefault((partition, start), []).append(window_key)
        self.data[window_key] = value

    def _window_ranges(self, timestamp: float):
        return self.window.ranges(timestamp)

    async def on_window_close(self, key: Any, value: Any) -> None:
        self.closed.append(key)


@pytest.fixture(autouse=True, scope="module")
def _patched() -> None:
    faust_window_close_patch.apply_patch()


def test_patch_applies_against_the_real_installed_collection() -> None:
    from faust.tables.base import Collection

    assert getattr(Collection, "_airdr_last_closed_window_patch_applied", False) is True


def test_quieter_partitions_earlier_window_still_closes_after_a_busier_partition(
) -> None:
    """The exact live mechanism found 2026-11-24: partition 0 (busy) has a
    LATER window start than partition 1 (quiet). Both expire in the same
    cleanup tick. Dict iteration order processes partition 0 first here
    (insertion order, CPython dicts) - before this patch, partition 0's
    own close would have pushed the shared last_closed_window scalar past
    partition 1's earlier start, silently skipping partition 1's
    on_window_close. After the patch, each partition tracks its own
    watermark, so partition 1 closes too."""
    table = _FakeTable()
    table.add_window(partition=0, key="busy-entity", start=100.0, end=130.0, value=["busy"])
    table.add_window(partition=1, key="quiet-entity", start=10.0, end=40.0, value=["quiet"])

    from faust.tables.base import Collection

    asyncio.run(Collection._del_old_keys(table))  # type: ignore[arg-type]

    assert ("busy-entity", (100.0, 130.0)) in table.closed
    assert ("quiet-entity", (10.0, 40.0)) in table.closed, (
        "quiet partition's window was silently dropped - this is exactly "
        "the bug this patch fixes"
    )


def test_second_apply_is_a_noop_and_does_not_double_wrap() -> None:
    from faust.tables.base import Collection

    before = Collection._del_old_keys
    applied_again = faust_window_close_patch.apply_patch()
    assert applied_again is False
    assert Collection._del_old_keys is before
