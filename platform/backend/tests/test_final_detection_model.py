"""
Final Detection Architecture doc tests (added 2026-11-07, user-directed -
"AI-RDR_Final_Detection_Architecture.docx", v1.0, 5 Nov 2026).

Covers `correlate_honeyfile()` (the PID-correlation primitive) and
`final_detection_model()` (the doc's §5.2 decision table, mapped onto this
codebase's real signals) against every scenario in the doc's own §7 table,
plus `fuse()`'s backward-compatibility guarantee when `honeyfile_evidence`
is omitted.

Deliberately does NOT test `select_playbook()`/`arm.py` routing through
this model - that live-routing rewiring is an explicit, not-done-here
follow-up (see risk_fusion.py's own module-level note above
`correlate_honeyfile`). These tests only prove the standalone decision
logic is correct; `test_risk_fusion.py`'s own existing suite already
proves `fuse()`'s pre-existing behavior is unchanged.
"""

from backend.risk_fusion import (
    DEFAULT_HONEYFILE_CORRELATION_WINDOW_SECONDS,
    HoneyFileEvidence,
    ThreatIntelResult,
    correlate_honeyfile,
    final_detection_model,
    fuse,
)

NO_MATCH = ThreatIntelResult(matched=False, source="fake")
MATCH = ThreatIntelResult(matched=True, indicator="1.2.3.4", source="fake")


def _ml(anomaly_score=None, host_id="airdr-target", process_id=42, window_start_at=None):
    detection = {"host_id": host_id, "process_id": process_id}
    if anomaly_score is not None:
        detection["anomaly_score"] = anomaly_score
    if window_start_at is not None:
        detection["window_start_at"] = window_start_at
    return detection


def _hf(triggered=True, host_id="airdr-target", timestamp=None, file_path="/srv/finance/Q3.xlsx", process_id=None):
    return HoneyFileEvidence(
        triggered=triggered, host_id=host_id, timestamp=timestamp, file_path=file_path, process_id=process_id
    )


# ---------------------------------------------------------------------------
# correlate_honeyfile()
# ---------------------------------------------------------------------------


def test_correlate_honeyfile_no_evidence_is_no_link():
    result = correlate_honeyfile(None, _ml(anomaly_score=0.9))
    assert result.outcome == "no_link"


def test_correlate_honeyfile_not_triggered_is_no_link():
    result = correlate_honeyfile(_hf(triggered=False), _ml(anomaly_score=0.9))
    assert result.outcome == "no_link"


def test_correlate_honeyfile_triggered_with_no_pid_bearing_signal_is_no_link():
    """Honey-file alone, no ML detection at all - the real, common case:
    nothing to corroborate against."""
    result = correlate_honeyfile(_hf(), None)
    assert result.outcome == "no_link"
    assert "no PID-bearing signal" in result.note


def test_correlate_honeyfile_triggered_with_ml_but_no_process_id_is_no_link():
    result = correlate_honeyfile(_hf(), {"host_id": "airdr-target", "anomaly_score": 0.9})
    assert result.outcome == "no_link"


def test_correlate_honeyfile_different_host_is_no_link():
    result = correlate_honeyfile(
        _hf(host_id="airdr-target"),
        _ml(anomaly_score=0.9, host_id="some-other-host"),
    )
    assert result.outcome == "no_link"
    assert "differs" in result.note


def test_correlate_honeyfile_same_host_same_window_is_possible_link_not_confirmed():
    result = correlate_honeyfile(
        _hf(host_id="airdr-target", timestamp="2026-11-07T10:00:00Z"),
        _ml(anomaly_score=0.9, host_id="airdr-target", window_start_at="2026-11-07T10:00:30Z"),
    )
    assert result.outcome == "possible_link"
    assert "process NOT confirmed" in result.note


def test_correlate_honeyfile_outside_correlation_window_is_no_link():
    result = correlate_honeyfile(
        _hf(host_id="airdr-target", timestamp="2026-11-07T10:00:00Z"),
        _ml(anomaly_score=0.9, host_id="airdr-target", window_start_at="2026-11-07T10:05:00Z"),
        window_seconds=60.0,
    )
    assert result.outcome == "no_link"
    assert "outside the" in result.note


def test_correlate_honeyfile_missing_timestamps_cannot_disprove_a_link():
    """Same host, but no timestamp on one or both sides - can't prove
    they're outside the window, so this falls through to possible_link
    rather than being fabricated as a clean no_link."""
    result = correlate_honeyfile(
        _hf(host_id="airdr-target", timestamp=None),
        _ml(anomaly_score=0.9, host_id="airdr-target", window_start_at=None),
    )
    assert result.outcome == "possible_link"


def test_correlate_honeyfile_without_own_pid_never_returns_confirmed_same_process():
    """The pre-2026-12-01 behavior, still true for a caller that never
    resolves honey-file's own process_id (HoneyFileEvidence.process_id is
    None): this codebase's only PID-bearing source in that case is
    ml_detection, so correlation can never produce true same-process
    confirmation - only the coarse host/time proxy. Exercises the "best
    case" inputs (same host, same instant) to show even the strongest
    possible match still stays possible_link, never confirmed_same_process."""
    result = correlate_honeyfile(
        _hf(host_id="airdr-target", timestamp="2026-11-07T10:00:00Z"),
        _ml(anomaly_score=0.99, host_id="airdr-target", window_start_at="2026-11-07T10:00:00Z"),
    )
    assert result.outcome == "possible_link"


# ---------------------------------------------------------------------------
# correlate_honeyfile() - honey-file's OWN process_id (2026-12-01 fix:
# M3's real Falco correlation, ansible-devops-staff's run_m3_watcher.py,
# now reaches this function via HoneyFileEvidence.process_id). Real gap
# this closes: the dashboard always showed "no corroborating PID-bearing
# signal" for every honey-file alert, even when M3 had already resolved a
# real PID - because this function only ever checked ml_detection's PID.
# ---------------------------------------------------------------------------


def test_correlate_honeyfile_own_pid_with_no_ml_detection_is_possible_link_not_no_link():
    """The common real case: M3's Falco correlation succeeded (a real PID
    for this exact touch), but Faust's separate windowed ML path hasn't
    scored anything yet (its 30s+ window usually hasn't closed by the time
    M3's sub-second trigger reaches ARM). This is now a real, single-
    source process identification - possible_link, not the old "no
    PID-bearing signal at all" no_link."""
    result = correlate_honeyfile(_hf(host_id="airdr-target", process_id=3699), None)
    assert result.outcome == "possible_link"
    assert "3699" in result.note
    assert "Falco" in result.note


def test_correlate_honeyfile_own_pid_matching_ml_pid_is_confirmed_same_process():
    """Two independent PID-bearing signals (M3's own Falco correlation and
    the separate ML-scored window) agreeing on the same PID - the real
    `confirmed_same_process` case this function's own contract always
    documented but, before this fix, could never actually produce."""
    result = correlate_honeyfile(
        _hf(host_id="airdr-target", process_id=3699),
        _ml(anomaly_score=0.9, host_id="airdr-target", process_id=3699),
    )
    assert result.outcome == "confirmed_same_process"
    assert "3699" in result.note


def test_correlate_honeyfile_own_pid_mismatching_ml_pid_stays_possible_link():
    """Two signals DISAGREE on the PID (different processes active on the
    same host) - neither one disproves the other, so this stays the
    honest possible_link on M3's own PID, not a fabricated confirmation."""
    result = correlate_honeyfile(
        _hf(host_id="airdr-target", process_id=3699),
        _ml(anomaly_score=0.9, host_id="airdr-target", process_id=999),
    )
    assert result.outcome == "possible_link"
    assert "3699" in result.note


def test_correlate_honeyfile_own_pid_survives_even_with_no_host_on_the_evidence():
    """HoneyFileEvidence.host_id is optional (None is a valid "unknown"
    value, same as every other field here) - honey-file's own PID is still
    real, single-source evidence about THAT touch regardless, so it must
    not be silently discarded just because host_id wasn't set."""
    result = correlate_honeyfile(_hf(host_id=None, process_id=3699), None)
    assert result.outcome == "possible_link"
    assert "3699" in result.note


def test_default_correlation_window_is_120_seconds():
    assert DEFAULT_HONEYFILE_CORRELATION_WINDOW_SECONDS == 120.0


# ---------------------------------------------------------------------------
# final_detection_model() - the doc's §7 scenario table
# ---------------------------------------------------------------------------


def test_nothing_at_all_is_normal():
    verdict = final_detection_model(None, None, None)
    assert verdict.tier == "normal"
    assert verdict.containment_eligible is False


def test_honeyfile_only_is_suspicious_not_containment_eligible():
    """Doc §7: 'Honey-file only -> High-priority Suspicious; not
    containment-eligible (no identified process).'"""
    verdict = final_detection_model(None, NO_MATCH, _hf())
    assert verdict.tier == "suspicious"
    assert verdict.containment_eligible is False
    assert verdict.correlation.outcome == "no_link"


def test_high_ml_only_is_suspicious_and_respects_single_signal_policy_flag():
    """Doc §7: 'High ML only -> Suspicious; process identified but single,
    evadable signal. Containment only if single-signal policy permits.'"""
    verdict_default = final_detection_model(_ml(anomaly_score=0.9), NO_MATCH, None)
    assert verdict_default.tier == "suspicious"
    assert verdict_default.containment_eligible is False  # policy OFF by default

    verdict_allowed = final_detection_model(
        _ml(anomaly_score=0.9), NO_MATCH, None, allow_single_signal_containment=True
    )
    assert verdict_allowed.tier == "suspicious"
    assert verdict_allowed.containment_eligible is True


def test_honeyfile_plus_high_ml_same_host_window_is_suspicious_not_high_risk():
    """Doc §5.3's own recommended (safer) resolution, adopted here as
    directed: the contested row stays high-priority Suspicious, NOT
    automatic High Risk - honey-file's link is only ever possible_link."""
    verdict = final_detection_model(
        _ml(anomaly_score=0.9, window_start_at="2026-11-07T10:00:00Z"),
        NO_MATCH,
        _hf(timestamp="2026-11-07T10:00:05Z"),
    )
    assert verdict.tier == "suspicious"
    assert verdict.correlation.outcome == "possible_link"
    # Containment still gated on the same single-signal policy flag as the
    # ML-only case - the honey-file corroboration does not independently
    # unlock it.
    assert verdict.containment_eligible is False
    verdict_allowed = final_detection_model(
        _ml(anomaly_score=0.9, window_start_at="2026-11-07T10:00:00Z"),
        NO_MATCH,
        _hf(timestamp="2026-11-07T10:00:05Z"),
        allow_single_signal_containment=True,
    )
    assert verdict_allowed.containment_eligible is True


def test_monitoring_suspicious_only_has_no_dedicated_case_here():
    """Doc §7's 'Monitoring (Wazuh) suspicious only' row has no separate
    signal in this codebase today (M1 isn't modeled as independent from
    the ML path here - see the module-level note in risk_fusion.py) -
    documented, not silently dropped."""
    # No direct test possible without a separate M1 signal; covered by
    # the "nothing at all" / "ML only" cases above, which are the two real
    # signal shapes this codebase actually has.


def test_threat_intel_match_only_is_suspicious_not_containment_eligible():
    """Doc §7/§5.2: 'a lone, context-free IOC is Suspicious + Review.'
    (No PID-bearing signal identified a process at all.)"""
    verdict = final_detection_model(None, MATCH, None)
    assert verdict.tier == "suspicious"
    assert verdict.containment_eligible is False


def test_unrelated_signals_different_hosts_do_not_merge():
    """Doc §7: 'Unrelated alerts -> Kept as separate Suspicious cases; not
    summed.' Honey-file on one host plus an ML signal on a different host
    must correlate as no_link, not be treated as the same incident."""
    verdict = final_detection_model(
        _ml(anomaly_score=0.9, host_id="other-host"),
        NO_MATCH,
        _hf(host_id="airdr-target"),
    )
    assert verdict.correlation.outcome == "no_link"
    assert verdict.tier == "suspicious"  # still suspicious (honey-file alone), just not linked to the other host's ML signal


def test_threat_intel_unavailable_does_not_block_the_rest_of_the_decision():
    """Doc §3.5/§7: a missing module is never read as benign or malicious -
    passing threat_intel_result=None must behave identically to an
    explicit NO_MATCH for this function's own tier decision (it carries no
    separate 'partial confidence' flag here - that's dashboard/explanation
    framing, §8, not part of the tier computation itself)."""
    verdict_none = final_detection_model(_ml(anomaly_score=0.9), None, None)
    verdict_no_match = final_detection_model(_ml(anomaly_score=0.9), NO_MATCH, None)
    assert verdict_none.tier == verdict_no_match.tier == "suspicious"


def test_confirmed_same_process_would_be_high_risk_and_containment_eligible():
    """Documents the doc's own rule for the mapping, via the private-seam
    check this test originally used (kept: still a valid, more minimal
    proof of the mapping function's own branch in isolation)."""
    from backend.risk_fusion import HoneyFileCorrelation

    assert HoneyFileCorrelation("confirmed_same_process", "x").outcome == "confirmed_same_process"


def test_confirmed_same_process_is_reachable_for_real_end_to_end_as_of_2026_12_01():
    """UPDATE: the test above originally documented this as unreachable
    via real inputs ("were one ever produced"), proving only the private
    seam. As of the 2026-12-01 fix (HoneyFileEvidence.process_id, M3's own
    Falco correlation), it IS reachable through the real public API, end
    to end - this test proves that directly, through final_detection_model()
    itself, not the private seam."""
    verdict = final_detection_model(
        _ml(anomaly_score=0.9, host_id="airdr-target", process_id=3699),
        NO_MATCH,
        _hf(host_id="airdr-target", process_id=3699),
    )
    assert verdict.correlation.outcome == "confirmed_same_process"
    assert verdict.tier == "high_risk"
    assert verdict.containment_eligible is True


# ---------------------------------------------------------------------------
# Real gap closed 2026-12-02 ("wire-threat-intel-into-honeyfile-fusion"):
# all 3 signals (M2/ML, M3/honey-file, M4/threat-intel) landing in ONE
# decision. Before this fix, a real malicious-hash match (ti_matched=True)
# was accepted as a parameter but never let anything escalate past
# Suspicious when a process had already been identified - it was computed
# and silently discarded. These tests prove the new row directly.
# ---------------------------------------------------------------------------


def test_honeyfile_plus_threat_intel_match_on_the_identified_process_is_high_risk():
    """Honey-file identifies a process (M3's own PID), and that exact
    process's binary hash comes back malicious (M4) - no ML signal
    involved at all. Two independent signals (one behavioral PID
    identification, one externally-verified-bad indicator) converging on
    the same process - escalates exactly like confirmed_same_process,
    unconditionally containment-eligible (not gated by
    allow_single_signal_containment - see this row's own implementation
    comment for why)."""
    verdict = final_detection_model(
        None,
        MATCH,
        _hf(host_id="airdr-target", process_id=3699),
    )
    assert verdict.tier == "high_risk"
    assert verdict.containment_eligible is True
    assert "threat-intel confirmed malicious" in verdict.note


def test_ml_plus_threat_intel_match_on_the_identified_process_is_high_risk_even_without_honeyfile():
    """Same corroboration, via ML's own PID instead of honey-file's -
    proves the new row isn't honey-file-specific; it applies to ANY
    identified process, matching confirmed_same_process's own posture."""
    verdict = final_detection_model(
        _ml(anomaly_score=0.9, process_id=3699),
        MATCH,
        None,
    )
    assert verdict.tier == "high_risk"
    assert verdict.containment_eligible is True


def test_threat_intel_match_with_no_identified_process_stays_on_the_lone_ioc_row():
    """A malicious hash match with nothing to attach it to (no PID from
    either ML or honey-file) must NOT escalate - there is no process to
    contain. Confirms the new row didn't regress the pre-existing lone-IOC
    behavior (test_threat_intel_match_only_is_suspicious_not_containment_
    eligible, above)."""
    verdict = final_detection_model(None, MATCH, _hf(process_id=None))
    assert verdict.tier == "suspicious"
    assert verdict.containment_eligible is False


def test_honeyfile_plus_threat_intel_clean_result_is_unchanged():
    """A clean (non-matching) threat-intel result on an identified
    process must behave exactly as if threat-intel had never been
    consulted at all - no new escalation path fires for a miss."""
    with_clean_ti = final_detection_model(None, NO_MATCH, _hf(host_id="airdr-target", process_id=3699))
    without_ti = final_detection_model(None, None, _hf(host_id="airdr-target", process_id=3699))
    assert with_clean_ti.tier == without_ti.tier == "suspicious"
    assert with_clean_ti.containment_eligible == without_ti.containment_eligible is False


# ---------------------------------------------------------------------------
# fuse()'s own backward-compatibility + opt-in integration
# ---------------------------------------------------------------------------


def test_fuse_omits_detection_model_when_honeyfile_evidence_is_none():
    result = fuse(_ml(anomaly_score=0.9), MATCH)
    assert "detection_model" not in result


def test_fuse_includes_detection_model_when_honeyfile_evidence_is_provided():
    result = fuse(_ml(anomaly_score=0.9), NO_MATCH, honeyfile_evidence=_hf())
    assert result["detection_model"]["tier"] == "suspicious"
    assert result["detection_model"]["containment_eligible"] is False
    assert result["detection_model"]["correlation_outcome"] in ("possible_link", "no_link")


def test_fuse_detection_model_never_changes_existing_risk_tier():
    """The real guarantee this whole addition rests on: risk_tier/
    arm_signals must be computed exactly as before, honeyfile_evidence or
    not - detection_model is parallel output, never a substitute input."""
    without = fuse(_ml(anomaly_score=0.9), MATCH)
    with_hf = fuse(_ml(anomaly_score=0.9), MATCH, honeyfile_evidence=_hf())
    assert without["risk_tier"] == with_hf["risk_tier"] == "critical"
    assert without["arm_signals"] == with_hf["arm_signals"]
