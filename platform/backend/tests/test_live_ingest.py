"""
Tests for backend/live_ingest.py (task ml-event-driven-ingest; planning/
ml-event-driven-architecture-spec.md Option A) - no live infra, no real
Wazuh/OpenSearch; FakeEventWriter/FakeThreatIntelClient/FakeTriggerSender
throughout, same convention as backend/tests/test_irdp.py. The one real
dependency is models/registry/v4/ (ml_scoring.score_events() scores
against the actual trained ensemble, same as test_ml_scoring.py) - every
assertion about `triggers_sent`/`risk_tier` therefore uses a forced
threat-intel match (same pattern as test_irdp.py's
test_run_once_wires_fuse_and_sends_real_triggers) rather than depending on
the real model's exact anomaly_score for a tiny synthetic window.
"""

from __future__ import annotations

from backend.live_ingest import LiveWindowBuffer, ingest_raw_alert, raw_alert_to_raw_event
from backend.risk_fusion import ThreatIntelResult
from backend.tests.fakes import FakeEventWriter, FakeThreatIntelClient, FakeTriggerSender


class _FakeClock:
    """A controllable `time.monotonic`-shaped callable, injected via
    `LiveWindowBuffer(clock=...)` - never monkeypatches the real stdlib
    `time` module (see `LiveWindowBuffer.__init__`'s own docstring for the
    real hang that approach caused: globally patching `time.monotonic`
    also defeats joblib's internal worker-pool timeout logic, which the
    real RF/XGBoost ensemble's `predict_proba` depends on)."""

    def __init__(self, start: float = 1000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def _alert(
    *,
    rule_id: str = "100100",
    syscall: str = "1",
    file_name: str = "/srv/finance/Q4_Budget.xlsx",
    ts: str = "2026-10-15T09:00:00.000+0000",
    agent_name: str = "airdr-target",
    agent_ip: str = "10.20.0.64",
    pid: str = "4321",
    alert_id: str = "alert-1",
    srcip: str = None,
) -> dict:
    """Shaped like the real active-response envelope's `parameters.alert`
    field (confirmed against the real arm-trigger.py script -
    ansible-devops-staff's setup_airdr_arm_active_response.yml): fields at
    the TOP level, not wrapped in an OpenSearch `_source`/`_id` hit
    envelope - see raw_alert_to_raw_event()'s own docstring."""
    data = {
        "audit": {
            "syscall": syscall,
            "key": "airdr_honeyfile_access",
            "pid": pid,
            "exe": "/usr/bin/python3",
            "file": {"name": file_name},
        }
    }
    if srcip:
        data["srcip"] = srcip
    return {
        "id": alert_id,
        "timestamp": ts,
        "agent": {"id": "001", "name": agent_name, "ip": agent_ip},
        "rule": {"id": rule_id},
        "data": data,
    }


# ---------------------------------------------------------------------------
# raw_alert_to_raw_event
# ---------------------------------------------------------------------------


def test_raw_alert_to_raw_event_reuses_hit_to_raw_event_classification():
    raw = raw_alert_to_raw_event(_alert(syscall="1"))
    assert raw is not None
    assert raw.host_id == "airdr-target"
    assert raw.honey_file_triggered is True
    assert raw.auditd_syscall == "write"  # numeric syscall "1" -> write
    assert raw.process_id == 4321
    assert raw.file_path == "/srv/finance/Q4_Budget.xlsx"


def test_raw_alert_to_raw_event_rejects_missing_timestamp():
    alert = _alert()
    alert["timestamp"] = None
    assert raw_alert_to_raw_event(alert) is None


# ---------------------------------------------------------------------------
# LiveWindowBuffer - window lifecycle + debounce
# ---------------------------------------------------------------------------


def test_first_event_for_a_new_entity_always_scores_immediately():
    buffer = LiveWindowBuffer()
    raw = raw_alert_to_raw_event(_alert())
    assert buffer.ingest(raw) == [raw]


def test_second_event_within_debounce_window_is_buffered_not_scored():
    clock = _FakeClock()
    buffer = LiveWindowBuffer(clock=clock)

    raw1 = raw_alert_to_raw_event(_alert(ts="2026-10-15T09:00:00.000+0000"))
    assert buffer.ingest(raw1) == [raw1]

    clock.advance(0.3)  # well within DEBOUNCE_SECONDS (1.0)
    raw2 = raw_alert_to_raw_event(_alert(ts="2026-10-15T09:00:01.000+0000"))
    assert buffer.ingest(raw2) is None  # debounced - but still buffered


def test_debounce_expiring_scores_the_whole_accumulated_window():
    clock = _FakeClock()
    buffer = LiveWindowBuffer(clock=clock)

    raw1 = raw_alert_to_raw_event(_alert(ts="2026-10-15T09:00:00.000+0000"))
    buffer.ingest(raw1)

    clock.advance(0.3)
    raw2 = raw_alert_to_raw_event(_alert(ts="2026-10-15T09:00:01.000+0000"))
    assert buffer.ingest(raw2) is None  # buffered only

    clock.advance(2.0)  # past DEBOUNCE_SECONDS
    raw3 = raw_alert_to_raw_event(_alert(ts="2026-10-15T09:00:02.000+0000"))
    snapshot = buffer.ingest(raw3)
    assert snapshot == [raw1, raw2, raw3]  # the still-open window, incrementally grown


def test_window_rollover_drops_stale_events_instead_of_rescoring_them():
    """The real bug this design guards against (module docstring's "Window
    lifecycle" section): once an event lands WINDOW_SEC+ after the window
    started, the OLD buffer must be dropped, not kept around to be
    re-scored forever by every future debounce tick."""
    buffer = LiveWindowBuffer(window_sec=30)
    raw1 = raw_alert_to_raw_event(_alert(ts="2026-10-15T09:00:00.000+0000"))
    buffer.ingest(raw1)

    raw2 = raw_alert_to_raw_event(_alert(ts="2026-10-15T09:00:35.000+0000"))  # 35s later
    snapshot = buffer.ingest(raw2)
    assert snapshot == [raw2]  # raw1's closed window is gone, not re-included


def test_rollover_always_scores_immediately_even_if_debounce_just_fired():
    """A rollover is a meaningfully new window, not a continuation - it
    must score right away (one real event's worth of signal) rather than
    waiting out the debounce interval again."""
    buffer = LiveWindowBuffer(window_sec=30, debounce_seconds=60.0)
    raw1 = raw_alert_to_raw_event(_alert(ts="2026-10-15T09:00:00.000+0000"))
    buffer.ingest(raw1)  # scores immediately, sets last_scored_monotonic

    raw2 = raw_alert_to_raw_event(_alert(ts="2026-10-15T09:00:31.000+0000"))  # new window
    snapshot = buffer.ingest(raw2)
    assert snapshot == [raw2]  # not None, despite the 60s debounce never having elapsed


def test_different_entities_get_independent_buffers():
    buffer = LiveWindowBuffer()
    raw_a = raw_alert_to_raw_event(_alert(pid="1001"))
    raw_b = raw_alert_to_raw_event(_alert(pid="1002"))
    assert buffer.ingest(raw_a) == [raw_a]
    assert buffer.ingest(raw_b) == [raw_b]  # not folded into raw_a's window


# ---------------------------------------------------------------------------
# ingest_raw_alert - the full receive-one-alert path
# ---------------------------------------------------------------------------


def test_ingest_raw_alert_rejects_malformed_alert():
    writer = FakeEventWriter()
    buffer = LiveWindowBuffer()
    alert = _alert()
    alert["timestamp"] = None
    result = ingest_raw_alert(alert, buffer, writer)
    assert result["status"] == "rejected"
    assert writer.raw_wazuh_logs == []


def test_ingest_raw_alert_scores_and_writes_every_archival_doc_shape():
    writer = FakeEventWriter()
    buffer = LiveWindowBuffer()

    result = ingest_raw_alert(_alert(), buffer, writer)

    assert result["status"] == "scored"
    assert result["host_id"] == "airdr-target"
    assert result["process_id"] == 4321
    assert result["window_size"] == 1
    assert result["ml_detections_written"] == 1
    assert len(writer.raw_wazuh_logs) == 1  # kind="wazuh_alert"
    assert len(writer.fs_events) == 1  # honeyfile rule is also fs-relevant
    assert len(writer.normalized_events) == 1
    assert len(writer.ml_detections) == 1
    assert writer.ml_detections[0]["host_id"] == "airdr-target"
    assert writer.ml_detections[0]["model_version"] == "v4"


def test_ingest_raw_alert_second_debounced_event_buffers_without_rescoring():
    writer = FakeEventWriter()
    clock = _FakeClock()
    buffer = LiveWindowBuffer(clock=clock)

    ingest_raw_alert(_alert(ts="2026-10-15T09:00:00.000+0000"), buffer, writer)
    assert len(writer.ml_detections) == 1

    clock.advance(0.3)
    result = ingest_raw_alert(_alert(ts="2026-10-15T09:00:01.000+0000"), buffer, writer)
    assert result["status"] == "buffered"
    assert result["host_id"] == "airdr-target"
    assert len(writer.ml_detections) == 1  # unchanged - no scoring ran this call


def test_ingest_raw_alert_wires_fuse_and_sends_a_real_trigger_in_process():
    """Deterministic trigger-wiring proof (same pattern as test_irdp.py's
    test_run_once_wires_fuse_and_sends_real_triggers): a forced
    threat-intel match puts risk_tier into ARM_NOTIFIABLE_TIERS regardless
    of the real v4 model's exact anomaly_score for this tiny window."""
    writer = FakeEventWriter()
    buffer = LiveWindowBuffer()
    threat_intel = FakeThreatIntelClient(ThreatIntelResult(matched=True, indicator="known-bad", source="fake"))
    trigger_sender = FakeTriggerSender()

    alert = _alert(srcip="10.0.0.9")
    result = ingest_raw_alert(
        alert,
        buffer,
        writer,
        trigger_sender=trigger_sender,
        threat_intel_client=threat_intel,
    )

    assert result["status"] == "scored"
    assert result["triggers_sent"] == 1
    assert len(trigger_sender.sent) == 1
    assert trigger_sender.sent[0]["risk_tier"] in {"high", "critical"}
    assert threat_intel.calls == [{"ip": "10.0.0.9"}]


# ---------------------------------------------------------------------------
# PathPredict/M2 on the fast path (task "PathPredict/M2 on the fast path",
# 2026-10-15) - closes the real asymmetry: until this task, this push path
# ran ML scoring + Risk Fusion + the ARM trigger, but PathPredict's forecast
# and M2's secondary opinion only ever ran via IRDP's own (now safety-net)
# poll. Same fixture pattern as test_irdp.py's own
# test_run_once_pathpredict_wiring_multi_poll_continuity_and_never_backs_up/
# test_run_once_m2_client_result_is_attached_to_the_detection_document -
# forced threat-intel match, same FakeHostController directory-seeding.
# ---------------------------------------------------------------------------


def test_ingest_raw_alert_backward_compat_pathpredict_and_m2_omitted():
    """Every test above (written before this task) must see identical
    behavior - no PathPredict/M2 call, no exception, the new result keys
    simply absent (process_batch()'s own all-or-nothing/independent
    optionality, unchanged)."""
    writer = FakeEventWriter()
    buffer = LiveWindowBuffer()
    result = ingest_raw_alert(_alert(), buffer, writer)
    assert result["status"] == "scored"
    assert result["pathpredict_predictions_written"] == 0
    assert result["m2_scores_attached"] == 0


def test_ingest_raw_alert_wires_pathpredict_on_the_fast_path():
    from backend.pathpredict import InMemoryIncidentTrackerStore, InMemoryPathPredictWriter
    from backend.tests.fakes import FakeHostController

    writer = FakeEventWriter()
    buffer = LiveWindowBuffer()
    threat_intel = FakeThreatIntelClient(ThreatIntelResult(matched=True, indicator="known-bad", source="fake"))
    trigger_sender = FakeTriggerSender()

    controller = FakeHostController()
    controller.directories[("airdr-target", "/srv/finance")] = ["Q4_Budget.xlsx", "Other_File.xlsx"]
    tracker_store = InMemoryIncidentTrackerStore()
    pp_writer = InMemoryPathPredictWriter()

    alert = _alert(srcip="10.0.0.9")  # file_path defaults to /srv/finance/Q4_Budget.xlsx
    result = ingest_raw_alert(
        alert,
        buffer,
        writer,
        trigger_sender=trigger_sender,
        threat_intel_client=threat_intel,
        pathpredict_writer=pp_writer,
        incident_tracker_store=tracker_store,
        host_controller=controller,
    )

    assert result["status"] == "scored"
    assert result["triggers_sent"] == 1  # the ARM trigger still fires too - additive, not a replacement
    assert result["pathpredict_predictions_written"] == 1
    key = "airdr-target:4321"
    assert tracker_store.get(key) is not None
    assert pp_writer.written[key]["host_id"] == "airdr-target"
    assert controller.calls  # list_directory() was really called, not skipped
    assert not any(name == "backup_file" for name, _ in controller.calls)  # display-only, per spec


def test_ingest_raw_alert_wires_m2_on_the_fast_path():
    from backend.m2_client import M2Result
    from backend.tests.fakes import FakeM2Client

    writer = FakeEventWriter()
    buffer = LiveWindowBuffer()
    alerting_result = M2Result(
        prediction="ransomware",
        ransomware_probability=0.91,
        threshold=0.5,
        alert=True,
        model_name="m2-test",
        feature_version="test-1.0",
        explanation=["high entropy"],
    )
    m2_client = FakeM2Client(alerting_result)

    result = ingest_raw_alert(_alert(), buffer, writer, m2_client=m2_client)

    assert result["status"] == "scored"
    assert result["m2_scores_attached"] == 1
    assert len(m2_client.calls) == 1
    assert len(writer.ml_detections) == 1
    # fuse()/risk_tier must never read the m2 field - the load-bearing
    # safety boundary process_batch()'s own docstring states explicitly;
    # not re-derived here, just confirmed the field itself landed on the
    # SAME ml-detections document process_batch() already wrote.
    assert writer.ml_detections[0]["m2"]["prediction"] == "ransomware"
    assert writer.ml_detections[0]["m2"]["ransomware_probability"] == 0.91
