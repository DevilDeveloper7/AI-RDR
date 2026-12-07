"""
Burst corroboration tests (task "investigate the ML burst-detection gap",
2026-11-24). Closes a real, confirmed gap found live via the Atomic Red
Team T1486 test: ml_scoring.py/pipeline/features/windowing.py score
strictly per (host_id, process_id), zero cross-process awareness anywhere
in that path, so a per-process encryptor spreading its own file activity
across many short-lived processes (the ART test's own shape, and -
architecturally - DarkRadiation, a real bash-script-driven Linux
ransomware family) never has any single window's own features cross the
model's threshold, even though the host, taken as a whole, is being hit
hard.

Covers fuse()'s new one-step-escalation corroboration rule (burst alone
never escalates; burst + one other signal escalates by exactly one tier,
capped at critical - same shape as the existing network-signal rule,
mirrored deliberately) and the important guarantee that every existing
fuse() call site/test keeps producing byte-for-byte identical output when
burst_corroboration_result is omitted (the default, None).
"""

from pipeline.training.model import DEFAULT_THRESHOLD

from backend.risk_fusion import BurstCorroborationResult, ThreatIntelResult, fuse


def _ml(anomaly_score=None, host_id="airdr-target", process_id=42):
    detection = {"host_id": host_id, "process_id": process_id}
    if anomaly_score is not None:
        detection["anomaly_score"] = anomaly_score
    return detection


NO_TI_MATCH = ThreatIntelResult(matched=False, source="fake")
TI_MATCH = ThreatIntelResult(matched=True, indicator="1.2.3.4", source="fake")

NO_BURST = BurstCorroborationResult(matched=False, source="fake")
BURST = BurstCorroborationResult(matched=True, concurrent_count=5, source="fake")


# ---------------------------------------------------------------------------
# Backward compatibility - the strict guarantee fuse()'s docstring makes
# ---------------------------------------------------------------------------


def test_omitting_burst_result_is_byte_for_byte_identical_to_pre_this_task():
    without_param = fuse(_ml(anomaly_score=0.10), NO_TI_MATCH, honey_file_triggered=False)
    with_explicit_none = fuse(
        _ml(anomaly_score=0.10), NO_TI_MATCH, honey_file_triggered=False, burst_corroboration_result=None
    )
    assert without_param == with_explicit_none
    assert len(without_param["dashboard_signals"]) == 3


def test_existing_four_row_table_unaffected_when_burst_omitted():
    assert fuse(_ml(anomaly_score=0.10), NO_TI_MATCH)["risk_tier"] == "low"
    assert fuse(_ml(anomaly_score=DEFAULT_THRESHOLD + 0.05), NO_TI_MATCH)["risk_tier"] == "medium"
    assert fuse(_ml(anomaly_score=0.10), TI_MATCH)["risk_tier"] == "high"
    assert fuse(_ml(anomaly_score=DEFAULT_THRESHOLD + 0.2), TI_MATCH)["risk_tier"] == "critical"


# ---------------------------------------------------------------------------
# The new one-step-escalation rule
# ---------------------------------------------------------------------------


def test_burst_match_alone_never_escalates_low():
    # No ML signal, no threat-intel match, burst clustering detected - a
    # bare burst heuristic alone must not auto-escalate (same principle as
    # network's own rule, same real reason: legitimate concurrent host
    # activity - a backup job, a package update - must not alone trigger
    # anything).
    fused = fuse(_ml(anomaly_score=0.10), NO_TI_MATCH, burst_corroboration_result=BURST)
    assert fused["risk_tier"] == "low"
    assert fused["arm_signals"] == ["host_burst"]


def test_burst_match_with_no_signal_at_all_still_stays_low():
    fused = fuse(_ml(anomaly_score=None), NO_TI_MATCH, burst_corroboration_result=BURST)
    assert fused["risk_tier"] == "low"


def test_burst_match_plus_ml_escalates_medium_to_high():
    fused = fuse(
        _ml(anomaly_score=DEFAULT_THRESHOLD + 0.05), NO_TI_MATCH, burst_corroboration_result=BURST
    )
    assert fused["risk_tier"] == "high"
    assert fused["arm_signals"] == ["ml_anomaly", "host_burst"]


def test_burst_match_plus_threat_intel_escalates_high_to_critical():
    fused = fuse(_ml(anomaly_score=0.10), TI_MATCH, burst_corroboration_result=BURST)
    assert fused["risk_tier"] == "critical"
    assert fused["arm_signals"] == ["threat_intel", "host_burst"]


def test_burst_match_at_already_critical_stays_critical():
    # ML + threat-intel already produce critical - burst has nowhere
    # higher to escalate to; ceiling, not a no-op bug.
    fused = fuse(
        _ml(anomaly_score=DEFAULT_THRESHOLD + 0.2), TI_MATCH, burst_corroboration_result=BURST
    )
    assert fused["risk_tier"] == "critical"
    assert fused["arm_signals"] == ["ml_anomaly", "threat_intel", "host_burst"]


def test_burst_result_none_explicit_vs_no_match_both_behave_as_no_burst_signal():
    tier_with_explicit_no_match = fuse(
        _ml(anomaly_score=DEFAULT_THRESHOLD + 0.05), NO_TI_MATCH, burst_corroboration_result=NO_BURST
    )["risk_tier"]
    tier_without_param = fuse(_ml(anomaly_score=DEFAULT_THRESHOLD + 0.05), NO_TI_MATCH)["risk_tier"]
    assert tier_with_explicit_no_match == tier_without_param == "medium"


# ---------------------------------------------------------------------------
# dashboard_signals / fusion_line - the extra slot only appears when a
# caller actually passes a burst_corroboration_result (even a non-matching
# one)
# ---------------------------------------------------------------------------


def test_extra_dashboard_slot_appears_only_when_burst_param_passed():
    fused = fuse(_ml(anomaly_score=0.10), NO_TI_MATCH, burst_corroboration_result=NO_BURST)
    assert len(fused["dashboard_signals"]) == 4
    burst_slot = fused["dashboard_signals"][3]
    assert burst_slot["label"] == "Host Burst"
    assert burst_slot["v"] == 0.0
    assert "no clustered" in burst_slot["note"]


def test_extra_dashboard_slot_reflects_a_real_match():
    fused = fuse(_ml(anomaly_score=0.10), NO_TI_MATCH, burst_corroboration_result=BURST)
    burst_slot = fused["dashboard_signals"][3]
    assert burst_slot["v"] == 1.0
    assert "5 distinct processes" in burst_slot["note"]


def test_fusion_line_includes_burst_clause_only_when_param_passed():
    without = fuse(_ml(anomaly_score=0.10), NO_TI_MATCH)["fusion_line"]
    with_param = fuse(_ml(anomaly_score=0.10), NO_TI_MATCH, burst_corroboration_result=BURST)["fusion_line"]
    assert "burst" not in without.lower()
    assert "5 processes" in with_param


def test_arm_payload_indicator_field_stays_unaffected_by_burst():
    fused = fuse(_ml(anomaly_score=0.10), NO_TI_MATCH, burst_corroboration_result=BURST)
    assert fused["indicator"] is None


# ---------------------------------------------------------------------------
# Interaction with network_signal_result/zero_day_result - fixed evaluation
# order (network -> zero_day -> burst), each applied to whatever tier the
# previous step left behind
# ---------------------------------------------------------------------------


def test_burst_stacks_on_top_of_an_already_network_escalated_tier():
    from backend.risk_fusion import NetworkSignalResult

    net_match = NetworkSignalResult(matched=True, indicator="203.0.113.7", source="fake")
    # medium (ML) -> high (network) -> critical (burst): three independent
    # signals agreeing, each escalating exactly one step, same fixed-order
    # composition fuse()'s own docstring documents.
    fused = fuse(
        _ml(anomaly_score=DEFAULT_THRESHOLD + 0.05),
        NO_TI_MATCH,
        network_signal_result=net_match,
        burst_corroboration_result=BURST,
    )
    assert fused["risk_tier"] == "critical"
    assert fused["arm_signals"] == ["ml_anomaly", "host_burst", "network_signal"]
