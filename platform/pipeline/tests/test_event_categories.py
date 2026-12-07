"""
event_categories.py direct tests (task UT-ML-02's broader "shared feature
utilities" gap, task-breakdown.md's own gap list: `canonical_bit_expr` was
previously only exercised indirectly via test_irdp.py's
`test_ml_event_mask_matches_event_categories_directly` and the loader tests'
own end-to-end windowing output - never tested against its own full bit
mapping or fallback rule directly).
"""

from __future__ import annotations

import polars as pl

from pipeline.features.event_categories import (
    ANOMALY_OTHER,
    FILE_MODIFY,
    NETWORK,
    PROCESS_OTHER,
    PROCESS_SPAWN,
    canonical_bit_expr,
)


def _bits_for(event_types: list[str]) -> list[int]:
    df = pl.DataFrame({"event_type": event_types})
    return df.select(canonical_bit_expr("event_type").alias("bit"))["bit"].to_list()


def test_known_event_types_map_to_their_documented_bits():
    assert _bits_for(["file_modify", "process_spawn", "network_connection"]) == [
        FILE_MODIFY,
        PROCESS_SPAWN,
        NETWORK,
    ]


def test_several_distinct_process_event_types_all_collapse_to_process_other():
    """process_terminate/process_manipulation/process_config/process_info
    are deliberately distinct Tier-1 event types that all map to the same
    PROCESS_OTHER bit - not a oversight, the bitmask has no room for a
    finer split than the model was trained on."""
    assert _bits_for(
        ["process_terminate", "process_manipulation", "process_config", "process_info"]
    ) == [PROCESS_OTHER] * 4


def test_unrecognized_event_type_falls_back_to_anomaly_other():
    assert _bits_for(["something_never_defined"]) == [ANOMALY_OTHER]


def test_wazuh_prefixed_event_type_falls_back_to_anomaly_other_regardless_of_suffix():
    """Any `wazuh:*`-prefixed value (Linux-APT-2024's ~7 generic decoder
    names) falls back to ANOMALY_OTHER - even one that happens to collide
    with a real Tier-1 name after the prefix, since the whole point is that
    none of these ~7 are behaviorally distinct enough to deserve their own
    bit."""
    assert _bits_for(["wazuh:file_modify", "wazuh:anything_at_all"]) == [
        ANOMALY_OTHER,
        ANOMALY_OTHER,
    ]
