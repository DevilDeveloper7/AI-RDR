"""
Runtime monkeypatch for a real, confirmed bug in the installed
faust-streaming's `Collection._del_old_keys()` (faust/tables/base.py) -
`self.last_closed_window` is a single scalar shared across the WHOLE Table,
not tracked per partition, even though the surrounding loop
(`for partition, timestamps in self._partition_timestamps.items()`) is
already iterating per partition.

Found live, 2026-11-24 ("why are honeyfile touches not producing a stored
Detection" investigation): the `entity-windows` Table is sharded across 8
partitions by `(hostname, pid)`. Within one `_del_old_keys()` cleanup tick,
whichever partition's `keys_to_remove` is processed FIRST can bump the
shared `self.last_closed_window` scalar forward via its own
`max(key[1][0] for key in keys_to_remove)` - and a DIFFERENT, quieter
partition processed moments later in the SAME tick, whose own legitimately-
expired window has an earlier start-time, then fails
`key_to_remove[1][0] > self.last_closed_window` and `on_window_close()` -
and therefore `score_window()`, and therefore the Detection - silently
never fires for it. `self.data.pop(key_to_remove, None)` has already run
unconditionally just above, so the window's data is gone either way; only
the callback is skipped. No error, no log line, no consumer lag - this is
exactly why a plain unrelated short-lived process ID showed the identical
symptom in testing, not something specific to the honeyfile code path.

Confirmed NOT fixed anywhere upstream before patching this: PyPI's latest
(0.15.4) and the project's current (as of 2026-11-24) unreleased
`master` branch on GitHub both still have this exact scalar. This
project's own `ml_pipeline/faust_app/requirements.txt` already pins to a
specific upstream commit (587a44de..., branch `faust-latent-bug-
fixes`) as a stopgap for a SEPARATE, earlier-fixed bug in this same
function (a key-lookup type mismatch, see that file's own long comment) -
that commit's own `_del_old_keys()` already carries this second,
independent bug, confirmed by reading its source directly. A normal
follow-up fix would be another commit on that same upstream branch, but
this environment has no push access to github.com/faust-streaming/faust
(no GitHub credentials configured) - so the fix lives here instead, as a
runtime patch applied before the Faust app starts, rather than waiting on
an upstream PR this session cannot actually open.

This patch changes ONLY the per-partition-vs-scalar behavior. Every other
line is copied verbatim from the installed `_del_old_keys()` (including
its own still-present "XXX bug: this lookup can never hit" era logic,
already fixed in the pinned 587a44de commit - not re-litigated here) so a
future faust-streaming upgrade's real changes are easy to diff against
this file.
"""

from __future__ import annotations

import logging
import time
from heapq import heappop
from typing import Any, Dict, List, cast

logger = logging.getLogger(__name__)

_PATCHED_ATTR = "_airdr_last_closed_window_patch_applied"


def apply_patch() -> bool:
    """Monkeypatches `faust.tables.base.Collection._del_old_keys` to track
    `last_closed_window` per partition instead of as one scalar. Returns
    True if the patch was applied, False if it was skipped (already
    applied, or the installed method no longer looks like the version this
    patch was written against - fails safe by leaving the original method
    in place rather than guessing at a mismatched upstream rewrite)."""
    from faust.tables import base as _faust_tables_base

    Collection = _faust_tables_base.Collection

    if getattr(Collection, _PATCHED_ATTR, False):
        return False  # already applied (e.g. a module re-import)

    import inspect

    original_source = inspect.getsource(Collection._del_old_keys)
    if "self.last_closed_window" not in original_source:
        # The installed library no longer has the scalar this patch exists
        # to fix - either it's already been fixed upstream, or it changed
        # shape enough that blindly replacing the method would be guessing.
        # Fail safe: leave the (now presumably correct, or at least
        # differently-shaped) original method alone and disclose this
        # loudly rather than silently doing nothing useful.
        logger.warning(
            "faust_window_close_patch: Collection._del_old_keys no longer "
            "references self.last_closed_window - skipping this patch "
            "(either already fixed upstream, or the method changed shape "
            "enough that this patch needs to be re-written against the "
            "new version, not blindly reapplied)."
        )
        return False

    async def _patched_del_old_keys(self) -> None:
        window = cast(Any, self.window)
        assert window

        # The one real change from the installed version: per-partition
        # tracking instead of `self.last_closed_window` as a shared
        # scalar. Lazily initialized here (not in Collection.__init__,
        # which this patch never touches) so this stays a pure method
        # replacement - the original `self.last_closed_window = 0.0`
        # attribute from __init__ is left in place, untouched and unused.
        last_closed = getattr(self, "_airdr_last_closed_window_by_partition", None)
        if last_closed is None:
            last_closed = {}
            self._airdr_last_closed_window_by_partition = last_closed

        for partition, timestamps in self._partition_timestamps.items():
            while timestamps and window.stale(timestamps[0], time.time()):
                timestamp = heappop(timestamps)
                triggered_windows = [
                    self._partition_timestamp_keys.get((partition, window_range[1]))
                    for window_range in self._window_ranges(timestamp)
                ]
                keys_to_remove = self._partition_timestamp_keys.pop(
                    (partition, timestamp), None
                )
                window_data: Dict[Any, List[Any]] = {}
                if keys_to_remove:
                    for windows in triggered_windows:
                        if windows:
                            for processed_window in windows:
                                window_value = self.data.get(processed_window)
                                if isinstance(window_value, list):
                                    window_data.setdefault(
                                        processed_window[0], []
                                    ).extend(window_value)

                    partition_watermark = last_closed.get(partition, 0.0)
                    for key_to_remove in keys_to_remove:
                        value = self.data.pop(key_to_remove, None)
                        if key_to_remove[1][0] > partition_watermark:
                            await self.on_window_close(
                                key_to_remove,
                                (
                                    window_data[key_to_remove[0]]
                                    if key_to_remove[0] in window_data
                                    else value
                                ),
                            )
                    last_closed[partition] = max(
                        partition_watermark,
                        max(key[1][0] for key in keys_to_remove),
                    )

    Collection._del_old_keys = _patched_del_old_keys
    setattr(Collection, _PATCHED_ATTR, True)
    logger.info(
        "faust_window_close_patch: applied - Collection._del_old_keys now "
        "tracks last_closed_window per partition instead of as one "
        "Table-wide scalar (see this module's own docstring)."
    )
    return True
