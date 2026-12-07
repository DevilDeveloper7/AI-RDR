"""
Risk Fusion Engine tests (task 4.4; planning/risk-fusion-spec.md).

Covers the full corroboration table (all 4 rows + the below-threshold/
no-signal case), the honey-file display-only guarantee, and - the important
integration check - round-tripping each computed risk_tier through
backend/arm.py's REAL, imported select_playbook() (not a fake, not a guess)
to prove medium/high/critical actually route to PB-02/PB-03/PB-01. Also
covers the TriggerSender gating (low never calls it; medium/high/critical
do).
"""

from pipeline.training.model import DEFAULT_THRESHOLD

from backend.arm import select_playbook
from backend.risk_fusion import (
    ARM_NOTIFIABLE_TIERS,
    InProcessTriggerSender,
    ThreatIntelResult,
    _arm_payload,
    fuse,
    send_trigger_if_needed,
)
from backend.tests.fakes import FakeTriggerSender


def _ml(anomaly_score=None, host_id="airdr-target", process_id=42):
    detection = {"host_id": host_id, "process_id": process_id}
    if anomaly_score is not None:
        detection["anomaly_score"] = anomaly_score
    return detection


NO_MATCH = ThreatIntelResult(matched=False, source="fake")
MATCH = ThreatIntelResult(matched=True, indicator="1.2.3.4", source="fake")


# ---------------------------------------------------------------------------
# Corroboration table - the spec's exact 4 rows, plus the no-signal-at-all
# case (belongs to row 1: below-threshold/absent ML + no match -> low).
# ---------------------------------------------------------------------------


def test_below_threshold_no_match_is_low():
    fused = fuse(_ml(anomaly_score=0.10), NO_MATCH)
    assert fused["risk_tier"] == "low"
    assert fused["arm_signals"] == []


def test_no_ml_signal_at_all_no_match_is_low():
    # ml_detection carries no anomaly_score key at all - "no ML signal
    # available", not merely a low score.
    fused = fuse(_ml(anomaly_score=None), NO_MATCH)
    assert fused["risk_tier"] == "low"
    assert fused["arm_signals"] == []


def test_above_threshold_no_match_is_medium():
    fused = fuse(_ml(anomaly_score=DEFAULT_THRESHOLD + 0.05), NO_MATCH)
    assert fused["risk_tier"] == "medium"
    assert fused["arm_signals"] == ["ml_anomaly"]


def test_at_exact_threshold_counts_as_above():
    fused = fuse(_ml(anomaly_score=DEFAULT_THRESHOLD), NO_MATCH)
    assert fused["risk_tier"] == "medium"


def test_any_ml_with_match_is_high():
    fused = fuse(_ml(anomaly_score=0.10), MATCH)
    assert fused["risk_tier"] == "high"
    assert fused["arm_signals"] == ["threat_intel"]


def test_no_ml_signal_with_match_is_high():
    fused = fuse(_ml(anomaly_score=None), MATCH)
    assert fused["risk_tier"] == "high"
    assert fused["arm_signals"] == ["threat_intel"]


def test_above_threshold_and_match_is_critical():
    fused = fuse(_ml(anomaly_score=DEFAULT_THRESHOLD + 0.2), MATCH)
    assert fused["risk_tier"] == "critical"
    assert fused["arm_signals"] == ["ml_anomaly", "threat_intel"]


def test_threat_intel_result_none_behaves_like_no_match():
    fused = fuse(_ml(anomaly_score=0.10), None)
    assert fused["risk_tier"] == "low"


# ---------------------------------------------------------------------------
# Honey-file display-only guarantee
# ---------------------------------------------------------------------------


def test_honey_file_triggered_never_escalates_risk_tier():
    fused = fuse(_ml(anomaly_score=0.05), NO_MATCH, honey_file_triggered=True)
    assert fused["risk_tier"] == "low"
    # It DOES still show up in the dashboard signals, for display only.
    honeyfile_slot = fused["dashboard_signals"][0]
    assert honeyfile_slot["label"] == "Honey-File"
    assert honeyfile_slot["v"] == 1.0
    # But it must never appear in the ARM-facing flat signals list - that's
    # ARM's own PB-04 bypass's job, not fuse()'s.
    assert "honeyfile" not in fused["arm_signals"]


def test_honey_file_not_triggered_shows_zero_in_dashboard():
    fused = fuse(_ml(anomaly_score=0.05), NO_MATCH, honey_file_triggered=False)
    assert fused["dashboard_signals"][0]["v"] == 0.0


# ---------------------------------------------------------------------------
# Output shape sanity
# ---------------------------------------------------------------------------


def test_output_has_both_arm_and_dashboard_shapes_distinctly_named():
    fused = fuse(_ml(anomaly_score=DEFAULT_THRESHOLD + 0.1), MATCH, honey_file_triggered=True)

    # ARM payload fields
    assert fused["host"] == "airdr-target"
    assert fused["entity"] == "airdr-target:42"
    assert isinstance(fused["arm_signals"], list)

    # Dashboard fields - a DIFFERENT shape under a DIFFERENT key.
    assert len(fused["dashboard_signals"]) == 3
    labels = [s["label"] for s in fused["dashboard_signals"]]
    assert labels == ["Honey-File", "ML Anomaly", "Threat-Intel"]
    for slot in fused["dashboard_signals"]:
        assert 0.0 <= slot["v"] <= 1.0
        assert isinstance(slot["note"], str) and slot["note"]

    assert isinstance(fused["fusion_line"], str) and fused["fusion_line"]
    assert "critical" in fused["fusion_line"]


def test_fusion_line_reflects_no_signals():
    fused = fuse(_ml(anomaly_score=None), NO_MATCH)
    assert "no ML anomaly signal" in fused["fusion_line"]
    assert "no threat-intel match" in fused["fusion_line"]


def test_detection_id_passes_through_from_ml_detection():
    """Real gap found live (2026-11-15): the dashboard's live event
    stream (raw detections, with their score) and its alerts list
    (ARM ActionRecords, with their severity) had no shared field an
    operator could join on - no way to find which specific detection a
    given alert's severity actually came from. detection_id is stamped
    onto the detection dict by pipeline.py (process_batch()) and must
    flow through fuse() unchanged onto the flat ARM-payload shape, the
    same way host_id/process_id already do."""
    detection = _ml(anomaly_score=DEFAULT_THRESHOLD + 0.1)
    detection["detection_id"] = "abc123"
    fused = fuse(detection, NO_MATCH)
    assert fused["detection_id"] == "abc123"


def test_detection_id_is_none_when_ml_detection_is_none():
    """Same None-on-absence convention as host_id/process_id above (e.g.
    a honey-file-only trigger with no ML detection behind it at all)."""
    fused = fuse(None, MATCH, honey_file_triggered=True)
    assert fused["detection_id"] is None


# ---------------------------------------------------------------------------
# _arm_payload()'s ml_detection pass-through (task "human-feedback training
# loop", 2026-10-15) - fuse() itself never sets this key (it's attached by
# process_batch()'s own trigger-loop, after fuse() returns - see that
# module's wiring-site comment); _arm_payload() just forwards it when
# present, same optional-field convention process_id/indicator already use.
# ---------------------------------------------------------------------------


def test_arm_payload_forwards_ml_detection_when_present():
    fused = fuse(_ml(anomaly_score=DEFAULT_THRESHOLD + 0.1), MATCH)
    fused["ml_detection"] = {"anomaly_score": 0.91, "file_mod_rate": 12.0}

    payload = _arm_payload(fused)

    assert payload["ml_detection"] == {"anomaly_score": 0.91, "file_mod_rate": 12.0}


def test_arm_payload_omits_ml_detection_when_absent():
    """Honey-file-sourced triggers (arm-trigger.py's own flat payload)
    never go through fuse() with an ml_detection at all - the key must be
    cleanly absent, not present-as-None, matching indicator's own
    omit-rather-than-null convention just above it in _arm_payload()."""
    fused = fuse(_ml(anomaly_score=DEFAULT_THRESHOLD + 0.1), MATCH)
    assert "ml_detection" not in fused

    payload = _arm_payload(fused)

    assert "ml_detection" not in payload


# _arm_payload()'s detection_id pass-through (real gap found live,
# 2026-11-15): fuse() itself DOES set this key (unlike ml_detection above -
# see fuse()'s own "ARM trigger-payload fields" docstring), but a field
# fuse() returns is NOT automatically forwarded by this whitelist function -
# confirmed live, exactly this way: a real GonnaCry trigger's stored
# ActionRecord had ml_detection.detection_id populated (travels as part of
# the sub-object above) but the flat trigger.detection_id was None, because
# _arm_payload() didn't know to copy it. This is why that gap needs its own
# explicit test, not just "fuse() returns the right value" (test_risk_
# fusion.py's own test_detection_id_passes_through_from_ml_detection) -
# fuse() returning it correctly is necessary but not sufficient; it still
# has to survive this whitelist to ever reach ARM.


def test_arm_payload_forwards_detection_id_when_present():
    detection = _ml(anomaly_score=DEFAULT_THRESHOLD + 0.1)
    detection["detection_id"] = "abc123"
    fused = fuse(detection, MATCH)

    payload = _arm_payload(fused)

    assert payload["detection_id"] == "abc123"


def test_arm_payload_omits_detection_id_when_absent():
    """Same omit-rather-than-null convention as indicator/ml_detection
    above - a honey-file-only trigger with no ml_detection at all."""
    fused = fuse(None, MATCH, honey_file_triggered=True)
    assert fused["detection_id"] is None

    payload = _arm_payload(fused)

    assert "detection_id" not in payload


def test_fusion_line_reflects_corroborated_match():
    fused = fuse(_ml(anomaly_score=DEFAULT_THRESHOLD + 0.1), MATCH)
    assert "1.2.3.4" in fused["fusion_line"]


# ---------------------------------------------------------------------------
# The important integration check: round-trip each risk_tier through arm.py's
# REAL select_playbook(), not a re-guess of its behavior.
# ---------------------------------------------------------------------------


def _arm_trigger_payload(fused):
    return {
        "host": fused["host"],
        "entity": fused["entity"],
        "risk_tier": fused["risk_tier"],
        "signals": fused["arm_signals"],
    }


def test_medium_routes_to_pb02_via_real_select_playbook():
    fused = fuse(_ml(anomaly_score=DEFAULT_THRESHOLD + 0.05), NO_MATCH)
    playbook = select_playbook(_arm_trigger_payload(fused))
    assert playbook is not None
    assert playbook.id == "PB-02"


def test_high_routes_to_pb03_via_real_select_playbook():
    fused = fuse(_ml(anomaly_score=0.05), MATCH)
    playbook = select_playbook(_arm_trigger_payload(fused))
    assert playbook is not None
    assert playbook.id == "PB-03"


def test_critical_routes_to_pb01_via_real_select_playbook():
    fused = fuse(_ml(anomaly_score=DEFAULT_THRESHOLD + 0.2), MATCH)
    playbook = select_playbook(_arm_trigger_payload(fused))
    assert playbook is not None
    assert playbook.id == "PB-01"


def test_low_routes_to_no_playbook_via_real_select_playbook():
    fused = fuse(_ml(anomaly_score=0.05), NO_MATCH)
    playbook = select_playbook(_arm_trigger_payload(fused))
    assert playbook is None


# ---------------------------------------------------------------------------
# TriggerSender gating: low never calls it, medium/high/critical do.
# ---------------------------------------------------------------------------


def test_low_now_also_triggers_sender():
    """Real gap found live, 2026-11-15: "low" used to be excluded from
    ARM_NOTIFIABLE_TIERS entirely, so it never reached the sender at all -
    not even to be logged. Every alert an operator ever saw was therefore
    medium-or-above by construction, making "medium" look like a safe
    floor. "low" now reaches the sender too (arm.py's handle_trigger()
    creates a real, "logged"-status ActionRecord for it, never a playbook
    execution - see that function's own updated behavior)."""
    sender = FakeTriggerSender()
    fused = fuse(_ml(anomaly_score=0.05), NO_MATCH)
    result = send_trigger_if_needed(fused, sender)
    assert result is not None
    assert sender.sent == [fused]


def test_medium_high_critical_all_trigger_sender():
    sender = FakeTriggerSender()
    cases = [
        fuse(_ml(anomaly_score=DEFAULT_THRESHOLD + 0.05), NO_MATCH),  # medium
        fuse(_ml(anomaly_score=0.05), MATCH),  # high
        fuse(_ml(anomaly_score=DEFAULT_THRESHOLD + 0.2), MATCH),  # critical
    ]
    for fused in cases:
        assert fused["risk_tier"] in ARM_NOTIFIABLE_TIERS
        result = send_trigger_if_needed(fused, sender)
        assert result is not None

    assert len(sender.sent) == 3
    assert [f["risk_tier"] for f in sender.sent] == ["medium", "high", "critical"]


# ---------------------------------------------------------------------------
# InProcessTriggerSender (task ml-event-driven-ingest) - the event-driven ML
# ingest path's own TriggerSender, calling ARM's handle_trigger() directly
# instead of HttpTriggerSender's real HTTP round trip.
# ---------------------------------------------------------------------------


class _FakeArm:
    """Duck-typed ARM stand-in - InProcessTriggerSender never imports or
    isinstance-checks backend.arm.ARM (see its own docstring), so a plain
    object with a handle_trigger() method is a faithful enough double for
    this test, same as every other Fake* in this test suite just records
    the call it received."""

    def __init__(self) -> None:
        self.calls = []

    def handle_trigger(self, trigger):
        self.calls.append(trigger)
        return {"status": "pending_approval", "action_id": "fake-action-1"}


def test_in_process_trigger_sender_calls_handle_trigger_with_exact_arm_payload():
    arm = _FakeArm()
    sender = InProcessTriggerSender(arm)
    fused = fuse(_ml(anomaly_score=DEFAULT_THRESHOLD + 0.2), MATCH)

    result = sender.send(fused)

    assert len(arm.calls) == 1
    # Byte-for-byte the same payload HttpTriggerSender would have POSTed -
    # the one place arm_signals maps onto "signals", reused here directly -
    # PLUS the "source": "event_driven_push" tag this sender adds on top
    # (task ml-event-driven-ingest's cross-path dedup fix, 2026-10-15 -
    # see InProcessTriggerSender's own docstring: ARM's TriggerDedupeStore
    # depends on this exact string).
    assert arm.calls[0] == {**_arm_payload(fused), "source": "event_driven_push"}
    assert result == {"status": "pending_approval", "action_id": "fake-action-1"}


def test_in_process_trigger_sender_honors_send_trigger_if_needed_gating():
    """"low" now reaches the ARM sender too (see
    test_low_now_also_triggers_sender's own docstring) - what used to be
    gated out entirely here now reaches arm.handle_trigger() exactly like
    every other tier."""
    arm = _FakeArm()
    sender = InProcessTriggerSender(arm)

    low = fuse(_ml(anomaly_score=0.05), NO_MATCH)
    result = send_trigger_if_needed(low, sender)
    assert result is not None
    assert len(arm.calls) == 1

    critical = fuse(_ml(anomaly_score=DEFAULT_THRESHOLD + 0.2), MATCH)
    result = send_trigger_if_needed(critical, sender)
    assert result is not None
    assert len(arm.calls) == 2
