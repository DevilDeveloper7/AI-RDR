"""
Zero-day anomaly signal tests (task 3.3b; task-breakdown.md's own
"DECIDED: in scope" S3.3b section). Covers the ZeroDaySource/ZeroDayResult
ABC contract, NullZeroDaySource's safe no-op default, FakeZeroDaySource's
recording behavior, fuse()'s own escalation rule (zero-day CAN promote a
`low` base tier on its own, unlike network - see fuse()'s own docstring),
backward compatibility when omitted, and SklearnZeroDaySource against the
REAL trained model (pipeline/training/zero_day.py's own v1 registry) - not
mocked, the real joblib artifact, same real-model-loading discipline
backend/tests/test_ml_scoring.py already uses for the main v4 ensemble.
"""

from pipeline.training.model import DEFAULT_THRESHOLD

from backend.risk_fusion import (
    NetworkSignalResult,
    NullZeroDaySource,
    SklearnZeroDaySource,
    ThreatIntelResult,
    ZeroDayResult,
    fuse,
)
from backend.tests.fakes import FakeZeroDaySource


def _ml(anomaly_score=None, host_id="airdr-target", process_id=42):
    detection = {"host_id": host_id, "process_id": process_id}
    if anomaly_score is not None:
        detection["anomaly_score"] = anomaly_score
    return detection


NO_TI_MATCH = ThreatIntelResult(matched=False, source="fake")
TI_MATCH = ThreatIntelResult(matched=True, indicator="1.2.3.4", source="fake")

NO_ZD_MATCH = ZeroDayResult(matched=False, source="fake")
ZD_MATCH = ZeroDayResult(matched=True, score=0.62, source="fake")


# ---------------------------------------------------------------------------
# ABC contract
# ---------------------------------------------------------------------------


def test_null_source_always_returns_unmatched():
    source = NullZeroDaySource()
    result = source.check({"host_id": "airdr-target"})
    assert result.matched is False
    assert result.score is None


def test_fake_source_records_calls_and_returns_seeded_result():
    detection = _ml(anomaly_score=0.1)
    fake = FakeZeroDaySource(result=ZD_MATCH)
    result = fake.check(detection)
    assert result is ZD_MATCH
    assert fake.calls == [detection]


def test_fake_source_defaults_to_unmatched():
    fake = FakeZeroDaySource()
    result = fake.check(_ml())
    assert result.matched is False


# ---------------------------------------------------------------------------
# fuse()'s own escalation rule - the real reason this signal exists: unlike
# network, it CAN promote a `low` base tier on its own.
# ---------------------------------------------------------------------------


def test_zero_day_alone_promotes_low_to_medium():
    """The whole point of task 3.3b: neither honey-file, ML, nor
    threat-intel fired (base tier would be `low`), but the zero-day layer
    flags a real anomaly - must escalate to `medium`, not stay inert."""
    fused = fuse(_ml(anomaly_score=0.10), NO_TI_MATCH, zero_day_result=ZD_MATCH)
    assert fused["risk_tier"] == "medium"
    assert "zero_day_anomaly" in fused["arm_signals"]


def test_zero_day_corroborates_medium_to_high():
    fused = fuse(_ml(anomaly_score=0.90), NO_TI_MATCH, zero_day_result=ZD_MATCH)
    assert fused["risk_tier"] == "high"


def test_zero_day_corroborates_high_to_critical():
    fused = fuse(_ml(anomaly_score=0.10), TI_MATCH, zero_day_result=ZD_MATCH)
    assert fused["risk_tier"] == "critical"


def test_zero_day_at_already_critical_stays_critical():
    fused = fuse(_ml(anomaly_score=0.90), TI_MATCH, zero_day_result=ZD_MATCH)
    assert fused["risk_tier"] == "critical"


def test_zero_day_result_none_vs_unmatched_both_behave_as_no_zero_day_signal():
    without_param = fuse(_ml(anomaly_score=0.10), NO_TI_MATCH)
    with_explicit_none = fuse(_ml(anomaly_score=0.10), NO_TI_MATCH, zero_day_result=None)
    with_unmatched = fuse(_ml(anomaly_score=0.10), NO_TI_MATCH, zero_day_result=NO_ZD_MATCH)
    assert without_param["risk_tier"] == with_explicit_none["risk_tier"] == "low"
    assert with_unmatched["risk_tier"] == "low"
    # dashboard_signals differs (NO_ZD_MATCH still appends the 5th slot,
    # just showing "no anomaly observed") - risk_tier/arm_signals are what
    # matter for this guarantee, checked explicitly rather than asserting
    # full dict equality across all three.
    assert "zero_day_anomaly" not in with_unmatched["arm_signals"]


def test_zero_day_and_network_can_both_corroborate_the_same_base():
    """Real, deliberate interaction, disclosed in fuse()'s own docstring:
    network is evaluated FIRST (its own already-shipped rule, unchanged),
    zero-day SECOND, against whatever tier results after network's own
    adjustment. Two independent weak signals both agreeing with an
    ml-medium base can reach `critical` - three total signals agreeing,
    not an excessive escalation."""
    network_match = NetworkSignalResult(matched=True, indicator="203.0.113.7", source="fake")
    fused = fuse(_ml(anomaly_score=0.90), NO_TI_MATCH, network_signal_result=network_match, zero_day_result=ZD_MATCH)
    assert fused["risk_tier"] == "critical"


# ---------------------------------------------------------------------------
# Backward compatibility - the strict guarantee fuse()'s docstring makes
# ---------------------------------------------------------------------------


def test_omitting_zero_day_result_is_byte_for_byte_identical_to_pre_3_3b():
    without_param = fuse(_ml(anomaly_score=0.10), NO_TI_MATCH, honey_file_triggered=False)
    with_explicit_none = fuse(
        _ml(anomaly_score=0.10), NO_TI_MATCH, honey_file_triggered=False, zero_day_result=None
    )
    assert without_param == with_explicit_none
    assert len(without_param["dashboard_signals"]) == 3
    assert without_param["fusion_line"] == "ML anomaly score of 0.10; no threat-intel match -> risk_tier: low."


def test_fifth_dashboard_slot_appears_only_when_zero_day_param_passed():
    fused = fuse(_ml(anomaly_score=0.10), NO_TI_MATCH, zero_day_result=NO_ZD_MATCH)
    assert len(fused["dashboard_signals"]) == 4
    assert fused["dashboard_signals"][3]["label"] == "Zero-Day"
    assert fused["dashboard_signals"][3]["v"] == 0.0


def test_fifth_dashboard_slot_reflects_a_real_match():
    fused = fuse(_ml(anomaly_score=0.10), NO_TI_MATCH, zero_day_result=ZD_MATCH)
    zero_day_slot = fused["dashboard_signals"][3]
    assert zero_day_slot["v"] == 1.0
    assert "0.62" in zero_day_slot["note"]


def test_fusion_line_includes_zero_day_clause_only_when_param_passed():
    without = fuse(_ml(anomaly_score=0.10), NO_TI_MATCH)["fusion_line"]
    with_param = fuse(_ml(anomaly_score=0.10), NO_TI_MATCH, zero_day_result=ZD_MATCH)["fusion_line"]
    assert "zero-day" not in without.lower()
    assert "0.62" in with_param


def test_fusion_line_with_both_network_and_zero_day_includes_both_clauses():
    network_match = NetworkSignalResult(matched=True, indicator="203.0.113.7", source="fake")
    line = fuse(
        _ml(anomaly_score=0.10),
        NO_TI_MATCH,
        network_signal_result=network_match,
        zero_day_result=ZD_MATCH,
    )["fusion_line"]
    assert "203.0.113.7" in line
    assert "0.62" in line


def test_arm_payload_indicator_field_stays_threat_intel_only_not_overloaded_by_zero_day():
    fused = fuse(_ml(anomaly_score=0.10), NO_TI_MATCH, zero_day_result=ZD_MATCH)
    assert fused["indicator"] is None


# ---------------------------------------------------------------------------
# SklearnZeroDaySource - against the REAL trained model (pipeline/training/
# zero_day.py's own v1 registry), not mocked. Mirrors how
# backend/tests/test_ml_scoring.py already tests the main v4 ensemble
# against the real joblib artifact, not a fake.
# ---------------------------------------------------------------------------


def _feature_vector(**overrides):
    base = dict(
        n_events=0,
        file_mod_rate=0,
        write_read_ratio=0,
        rename_rate=0,
        unique_extensions_touched=0,
        event_mask=0,
        entropy_score=None,
        encryption_rate=None,
        # v5 (2026-11-01, planning/model-methodology-review-progress.md)
        new_extension_rate=0,
        distinct_paths_touched=0,
    )
    base.update(overrides)
    return base


def test_sklearn_zero_day_source_loads_the_real_model_and_does_not_flag_quiet_activity():
    source = SklearnZeroDaySource()
    # Same "quiet" shape test_ml_scoring.py's own live-telemetry canary
    # uses for the main ensemble - no file activity, matches the benign
    # training data's own shape.
    detection = _feature_vector(n_events=2, event_mask=4096)
    result = source.check(detection)
    assert result.matched is False


def test_sklearn_zero_day_source_flags_a_real_ransomware_shaped_write_burst():
    source = SklearnZeroDaySource()
    # Same "busy" shape test_ml_scoring.py's own live-telemetry canary uses
    # - a real write-burst pattern, never seen in training (benign-only).
    # new_extension_rate/distinct_paths_touched (v5) set to match
    # train._LIVE_BUSY_ROW's own shape - many distinct files, a never-seen extension.
    detection = _feature_vector(
        n_events=6, file_mod_rate=12, write_read_ratio=6, unique_extensions_touched=1, event_mask=2,
        new_extension_rate=1.0, distinct_paths_touched=6,
    )
    result = source.check(detection)
    assert result.matched is True
    assert result.score is not None


def test_sklearn_zero_day_source_degrades_cleanly_when_model_file_missing():
    source = SklearnZeroDaySource(model_dir="/nonexistent/path")
    result = source.check(_feature_vector())
    assert result.matched is False
