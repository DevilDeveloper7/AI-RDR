"""
Core ARM orchestration tests: approval gating, idempotency, rate limiting,
allow-list, and undo. Uses FakeHostController exclusively - no live SSH/
Proxmox access.
"""

import json
from datetime import datetime, timedelta, timezone

import pytest

from backend.arm import (
    ARM,
    FAST_FREEZE_CORROBORATION_WINDOW_SECONDS,
    TRIGGER_STALE_THRESHOLD_SECONDS,
    TokenBucket,
    effective_risk_tier,
)
from backend.detections import InMemoryDetectionStore
from backend.risk_fusion import ThreatIntelResult
from backend.tests.fakes import FakeEventWriter, FakeThreatIntelClient


def _iso(dt: datetime) -> str:
    return dt.isoformat().replace("+00:00", "Z")


def test_effective_risk_tier_treats_honeyfile_triggered_flag_as_critical():
    assert effective_risk_tier({"honeyfile_triggered": True}) == "critical"


def test_effective_risk_tier_treats_honeyfile_signal_as_critical():
    assert effective_risk_tier({"signals": ["honeyfile"]}) == "critical"


def test_effective_risk_tier_ignores_a_real_risk_tier_on_a_honeyfile_trigger():
    # Should never happen in practice (the real Wazuh hook never sends
    # one), but if it ever did, honeyfile's real Critical classification
    # (Table 6.4.1a) still wins - never trust a stray literal value here.
    assert effective_risk_tier({"signals": ["honeyfile"], "risk_tier": "low"}) == "critical"


def test_effective_risk_tier_passes_through_the_literal_value_otherwise():
    assert effective_risk_tier({"risk_tier": "high"}) == "high"
    assert effective_risk_tier({}) is None


def test_pb01_critical_is_gated_not_executed(arm, controller):
    """The one hard invariant task "automated process containment"
    (2026-11-16) must never break: PB-01's own record stays exactly as
    gated as before that task - zero results, pending_approval - even
    though the SAME trigger now also fires the separate fast-contain
    record below (see test_critical_trigger_also_fires_fast_containment
    for that record's own assertions)."""
    trigger = {"host": "airdr-target", "entity": "e1", "risk_tier": "critical", "process_id": 1}
    result = arm.handle_trigger(trigger)

    assert result["status"] == "pending_approval"
    assert result["playbook_id"] == "PB-01"
    record = arm.store.get(result["action_id"])
    assert record["status"] == "pending_approval"
    assert record["results"] == []
    # Nothing from PB-01's OWN sequence (isolate_host/lock_directory/
    # snapshot_target/block_ip_hash/notify_and_open_case) ran - the only
    # calls on the controller are the fast-contain path's own
    # freeze_process (task "automated process containment").
    assert {name for name, _ in controller.calls} <= {"freeze_process", "terminate_process"}


def test_pb03_high_is_gated_not_executed(arm, controller):
    trigger = {"host": "airdr-target", "entity": "e2", "risk_tier": "high", "indicator": "1.2.3.4"}
    result = arm.handle_trigger(trigger)
    assert result["status"] == "pending_approval"
    assert result["playbook_id"] == "PB-03"
    assert controller.calls == []


def test_pb04_honeyfile_is_gated_not_executed(arm, controller):
    trigger = {"host": "airdr-target", "entity": "e3", "signals": ["honeyfile"]}
    result = arm.handle_trigger(trigger)
    assert result["status"] == "pending_approval"
    assert result["playbook_id"] == "PB-04"
    assert controller.calls == []


def test_pb02_medium_auto_executes(arm, controller):
    trigger = {"host": "airdr-target", "entity": "e4", "risk_tier": "medium", "process_id": 42}
    result = arm.handle_trigger(trigger)

    assert result["status"] == "executed"
    assert result["playbook_id"] == "PB-02"
    assert len(result["results"]) == 3
    assert controller.calls == [
        ("snapshot", ("airdr-target",)),
        ("update_policy", ("airdr-target", "throttle_process:42")),
    ]
    record = arm.store.get(result["action_id"])
    assert record["status"] == "executed"


def test_low_tier_is_logged_only_no_playbook(arm, controller):
    """Real gap found live, 2026-11-15: "low" tier used to return before
    ever reaching the ActionStore at all, so it was invisible on the
    dashboard no matter what - every alert an operator ever saw was
    medium-or-above by construction, making "medium" look like a safe
    floor rather than the already-elevated signal it's meant to be. "low"
    still gets no playbook and is never auto-executed (controller.calls
    stays empty), but it now produces a real, visible ActionRecord with
    status "logged", so the dashboard can actually show the full
    low/medium/high/critical spectrum."""
    trigger = {"host": "airdr-target", "entity": "e5", "risk_tier": "low"}
    result = arm.handle_trigger(trigger)
    assert result["status"] == "logged"
    assert controller.calls == []

    stored = arm.store.all()
    assert len(stored) == 1
    assert stored[0]["status"] == "logged"
    assert stored[0]["trigger"]["risk_tier"] == "low"
    assert stored[0]["playbook_id"] == "LOG-ONLY"


def test_handle_trigger_writes_ml_detection_to_the_event_writer(tmp_path, controller):
    """Real gap found live 2026-11-19: GET /api/detections and the Live
    Event Stream's own "ML" rows (anomaly score, model prediction) are fed
    exclusively by backend/irdp/pipeline.py's own direct
    writer.write_ml_detection() call - IRDP's poll path, which the
    Falco/Kafka/Faust redesign stopped (Track 5). Every other trigger
    source (the Faust bridge included) only ever reached handle_trigger(),
    which never wrote to that feed - a real, scored detection still
    reached the action list fine, but vanished from the score feed
    entirely. Centralized here instead of duplicated into every trigger
    source."""
    writer = FakeEventWriter()
    arm = ARM(
        controller=controller,
        audit_log_path=tmp_path / "audit_log.jsonl",
        allow_list_path=tmp_path / "critical_assets.yml",
        trigger_dedupe_db_path=tmp_path / "trigger_dedupe.sqlite3",
        event_writer=writer,
    )
    trigger = {
        "host": "airdr-target",
        "entity": "airdr-target:123",
        "risk_tier": "low",
        "ml_detection": {"anomaly_score": 0.03, "model_version": "v5", "process_id": 123},
    }
    result = arm.handle_trigger(trigger)

    assert result["status"] == "logged"
    assert len(writer.ml_detections) == 1
    written = writer.ml_detections[0]
    assert written["anomaly_score"] == 0.03
    # Stamped here (mirrors pipeline.py's own "stamped here, once, at
    # write time" convention) - not left for the caller to supply.
    assert written["detection_id"]
    assert written["@timestamp"]

    # The SAME detection_id reaches the stored ActionRecord, so the
    # dashboard's Live Event Stream can cross-link its FUSE/RESP rows back
    # to this ML row.
    stored = arm.store.get(result["action_id"])
    assert stored["trigger"]["ml_detection"]["detection_id"] == written["detection_id"]


def test_handle_trigger_without_event_writer_still_works(arm, controller):
    """event_writer=None (every pre-existing ARM() call/test, and the
    shared `arm` fixture itself) must stay a real, fully-supported mode -
    the new write is additive, never required for ordinary trigger
    handling to keep working."""
    trigger = {"host": "airdr-target", "entity": "e6", "risk_tier": "low", "ml_detection": {"anomaly_score": 0.1}}
    result = arm.handle_trigger(trigger)
    assert result["status"] == "logged"


def test_handle_trigger_skips_event_writer_when_trigger_has_no_ml_detection(tmp_path, controller):
    """A honey-file-only trigger with no ml_detection key is a real,
    expected case (not every trigger has a score to publish) - must be
    skipped silently, never a null/empty write."""
    writer = FakeEventWriter()
    arm = ARM(
        controller=controller,
        audit_log_path=tmp_path / "audit_log.jsonl",
        allow_list_path=tmp_path / "critical_assets.yml",
        trigger_dedupe_db_path=tmp_path / "trigger_dedupe.sqlite3",
        event_writer=writer,
    )
    trigger = {"host": "airdr-target", "entity": "e7", "honeyfile_triggered": True}
    arm.handle_trigger(trigger)
    assert writer.ml_detections == []


def test_allow_listed_host_forces_approval_even_for_pb02(tmp_path, controller):
    allow_list_path = tmp_path / "critical_assets.yml"
    allow_list_path.write_text("hosts:\n  - airdr-target\n")
    arm = ARM(
        controller=controller,
        audit_log_path=tmp_path / "audit.jsonl",
        allow_list_path=allow_list_path,
        trigger_dedupe_db_path=tmp_path / "trigger_dedupe.sqlite3",
    )

    trigger = {"host": "airdr-target", "entity": "e6", "risk_tier": "medium", "process_id": 1}
    result = arm.handle_trigger(trigger)

    assert result["status"] == "pending_approval"
    assert controller.calls == []


def test_approve_executes_a_pending_action(arm, controller):
    trigger = {"host": "airdr-target", "entity": "e7", "risk_tier": "critical", "process_id": 7}
    triggered = arm.handle_trigger(trigger)
    action_id = triggered["action_id"]
    # Only the fast-contain path's own freeze_process ran so far (task
    # "automated process containment") - PB-01's OWN sequence
    # (isolate_host etc.) is still pending until approve() below.
    calls_before_approve = len(controller.calls)
    assert {name for name, _ in controller.calls} <= {"freeze_process", "terminate_process"}

    approved = arm.approve(action_id)

    assert approved["status"] == "executed"
    assert len(approved["results"]) > 0
    assert len(controller.calls) > calls_before_approve  # PB-01's own steps actually ran now
    assert arm.store.get(action_id)["status"] == "executed"


def test_deny_prevents_execution(arm, controller):
    trigger = {"host": "airdr-target", "entity": "e8", "risk_tier": "critical", "process_id": 8}
    triggered = arm.handle_trigger(trigger)
    action_id = triggered["action_id"]
    # The fast-contain path's own freeze_process already ran at this point
    # (task "automated process containment") - that's a SEPARATE record,
    # untouched by deny() below. What this test actually guards is PB-01's
    # OWN steps never running - captured as a call-count baseline, not an
    # empty-list assertion, now that something legitimately already ran.
    calls_after_trigger = len(controller.calls)

    denied = arm.deny(action_id)

    assert denied["status"] == "denied"
    assert len(controller.calls) == calls_after_trigger  # nothing new ran
    assert arm.store.get(action_id)["status"] == "denied"

    # Approving an already-denied action must fail cleanly, not execute anyway.
    approve_after_deny = arm.approve(action_id)
    assert approve_after_deny["status"] == "error"
    assert len(controller.calls) == calls_after_trigger


# ---------------------------------------------------------------------------
# Human-feedback training loop (task "human-feedback training loop",
# 2026-10-15; planning/human-feedback-training-loop-spec.md) - the one
# field (`human_decision`) that distinguishes a human's explicit approve/
# deny from PB-02's own auto-execute path, and the denial_reason
# distinction the spec exists to capture: "the detection was wrong"
# (false_positive, a real negative training label) vs. "the detection was
# real, I disagree with this playbook" (wrong_playbook, never a
# detection-correctness signal).
# ---------------------------------------------------------------------------


def test_approve_sets_human_decision_approved(arm, controller):
    trigger = {"host": "airdr-target", "entity": "e-fb1", "risk_tier": "critical", "process_id": 101}
    action_id = arm.handle_trigger(trigger)["action_id"]

    arm.approve(action_id)

    assert arm.store.get(action_id)["human_decision"] == "approved"


def test_deny_sets_human_decision_denied_and_defaults_reason_to_other(arm, controller):
    """Omitting denial_reason must never be silently guessed as
    false_positive - it must default to "other", the honest "we don't
    actually know why" value (see DENIAL_REASON_* constants)."""
    trigger = {"host": "airdr-target", "entity": "e-fb2", "risk_tier": "critical", "process_id": 102}
    action_id = arm.handle_trigger(trigger)["action_id"]

    result = arm.deny(action_id)

    assert result["denial_reason"] == "other"
    record = arm.store.get(action_id)
    assert record["human_decision"] == "denied"
    assert record["denial_reason"] == "other"


def test_deny_accepts_explicit_false_positive_reason(arm, controller):
    from backend.arm import DENIAL_REASON_FALSE_POSITIVE

    trigger = {"host": "airdr-target", "entity": "e-fb3", "risk_tier": "critical", "process_id": 103}
    action_id = arm.handle_trigger(trigger)["action_id"]

    result = arm.deny(action_id, denial_reason=DENIAL_REASON_FALSE_POSITIVE)

    assert result["denial_reason"] == "false_positive"
    assert arm.store.get(action_id)["denial_reason"] == "false_positive"


def test_deny_accepts_explicit_wrong_playbook_reason_distinct_from_false_positive(arm, controller):
    """The exact distinction the user asked for: denying because the
    DETECTION was real but the RESPONSE is wrong must never collapse into
    the same bucket as "the detection itself misfired"."""
    from backend.arm import DENIAL_REASON_WRONG_PLAYBOOK

    trigger = {"host": "airdr-target", "entity": "e-fb4", "risk_tier": "critical", "process_id": 104}
    action_id = arm.handle_trigger(trigger)["action_id"]

    result = arm.deny(action_id, denial_reason=DENIAL_REASON_WRONG_PLAYBOOK)

    assert result["denial_reason"] == "wrong_playbook"
    assert result["denial_reason"] != "false_positive"


def test_deny_accepts_arbitrary_free_text_reason_as_audit_trail():
    """denial_reason is deliberately not a validated enum - an analyst's
    own free-text note is still real audit value even though only the
    exact "false_positive" literal is ever trusted as a training signal
    (see pipeline/features/live_airdr_human_feedback.py)."""
    import tempfile
    from pathlib import Path

    from backend.arm import ARM
    from backend.tests.fakes import FakeHostController

    with tempfile.TemporaryDirectory() as d:
        arm = ARM(
            controller=FakeHostController(),
            audit_log_path=Path(d) / "audit.jsonl",
            allow_list_path=Path(d) / "critical_assets.yml",
            trigger_dedupe_db_path=Path(d) / "trigger_dedupe.sqlite3",
        )
        trigger = {"host": "airdr-target", "entity": "e-fb5", "risk_tier": "critical", "process_id": 105}
        action_id = arm.handle_trigger(trigger)["action_id"]

        result = arm.deny(action_id, denial_reason="analyst was already handling this manually")

        assert result["denial_reason"] == "analyst was already handling this manually"


def test_auto_executed_pb02_never_sets_human_decision(arm, controller):
    """PB-02's auto-execute path has no human in the loop at all - the
    absence of human_decision (never "approved", never anything) is what
    correctly excludes these records from the training export (see
    pipeline/features/live_airdr_human_feedback.py's own filter)."""
    trigger = {"host": "airdr-target", "entity": "e-fb6", "risk_tier": "medium", "process_id": 106}
    result = arm.handle_trigger(trigger)

    assert result["status"] == "executed"  # PB-02 auto-executed, no approval step
    record = arm.store.get(result["action_id"])
    assert "human_decision" not in record


def test_idempotency_same_trigger_twice_dedupes(arm, controller):
    trigger = {
        "host": "airdr-target",
        "entity": "e9",
        "risk_tier": "critical",
        "process_id": 9, "signals": ["ml_anomaly", "threat_intel"],
        "trigger_timestamp": "2026-09-28T00:00:00+00:00",
    }
    first = arm.handle_trigger(trigger)
    second = arm.handle_trigger(dict(trigger))  # identical payload, fired again

    assert first["status"] == "pending_approval"
    assert second["status"] == "deduped"
    assert second["action_id"] == first["action_id"]
    # One pending PB-01 record (not two) plus the one fast-contain record
    # the first trigger also created (task "automated process
    # containment") - the redelivered second trigger dedupes against
    # BOTH by the same (entity, host, trigger_timestamp) key, so this
    # must stay exactly 2, never grow on a retry.
    assert len(arm.store.all()) == 2
    statuses = {a["playbook_id"]: a["status"] for a in arm.store.all()}
    assert statuses == {"PB-01": "pending_approval", "PB-FAST-CONTAIN": "executed"}


def test_rate_limit_rejects_burst_for_same_entity(tmp_path, controller):
    arm = ARM(
        controller=controller,
        rate_limiter=TokenBucket(capacity=1, period=60.0),
        audit_log_path=tmp_path / "audit.jsonl",
        allow_list_path=tmp_path / "critical_assets.yml",
        trigger_dedupe_db_path=tmp_path / "trigger_dedupe.sqlite3",
    )
    base = {"host": "airdr-target", "entity": "flapping-entity", "risk_tier": "critical", "process_id": 1, "signals": ["ml_anomaly", "threat_intel"]}

    first = arm.handle_trigger({**base, "trigger_timestamp": "t1"})
    second = arm.handle_trigger({**base, "trigger_timestamp": "t2"})  # different action_id - not a dedupe case
    third = arm.handle_trigger({**base, "trigger_timestamp": "t3"})

    assert first["status"] == "pending_approval"
    assert second["status"] == "rate_limited"
    assert third["status"] == "rate_limited"
    # Only the first trigger actually got a stored record - its own PB-01
    # one, plus the one fast-contain record it also creates (task
    # "automated process containment"); the rate-limited second/third
    # triggers never reach either code path.
    assert len(arm.store.all()) == 2


# ---------------------------------------------------------------------------
# Cross-path dedup (task ml-event-driven-ingest's disclosed gap, 2026-10-15 -
# see TriggerDedupeStore's own docstring in backend/arm.py). A push-sourced
# trigger ("source": "event_driven_push", InProcessTriggerSender's own tag)
# that already created an action for (entity, playbook_id) must make a LATER,
# NOT-push-sourced trigger (IRDP's poll, via HttpTriggerSender) for the same
# pair dedupe against it - even past the point the ordinary TokenBucket
# would have refilled and allowed a genuine duplicate through.
# ---------------------------------------------------------------------------


def test_poll_after_push_within_window_dedupes_cross_path(tmp_path, controller):
    arm = ARM(
        controller=controller,
        rate_limiter=TokenBucket(capacity=2, period=60.0),  # 2nd call must not be rate-limited either
        audit_log_path=tmp_path / "audit.jsonl",
        allow_list_path=tmp_path / "critical_assets.yml",
        trigger_dedupe_db_path=tmp_path / "trigger_dedupe.sqlite3",
    )
    base = {"host": "airdr-target", "entity": "ml-entity-1", "risk_tier": "medium", "process_id": 1}

    push = arm.handle_trigger({**base, "source": "event_driven_push"})
    assert push["status"] == "executed"  # PB-02 auto-executes

    # The token bucket has already refilled (period=0.01s) by the time this
    # fires - without the cross-path check, this would create a SECOND,
    # genuinely duplicate PB-02 execution instead of deduping.
    poll = arm.handle_trigger({**base, "trigger_timestamp": "a-different-timestamp"})
    assert poll["status"] == "deduped"
    assert poll["action_id"] == push["action_id"]
    assert len(arm.store.all()) == 1  # still exactly one real action record
    assert len(controller.calls) == 2  # snapshot + update_policy, from the ONE real execution only


def test_push_repeating_its_own_trigger_is_not_cross_path_deduped(tmp_path, controller):
    """The asymmetry is load-bearing: a push-sourced trigger must NEVER
    dedupe against another push-sourced trigger via this mechanism (that's
    the existing TokenBucket's job, already covered by
    test_rate_limit_rejects_burst_for_same_entity) - only a NON-push-sourced
    trigger finding a recent push-sourced one should ever match."""
    arm = ARM(
        controller=controller,
        rate_limiter=TokenBucket(capacity=1, period=60.0),
        audit_log_path=tmp_path / "audit.jsonl",
        allow_list_path=tmp_path / "critical_assets.yml",
        trigger_dedupe_db_path=tmp_path / "trigger_dedupe.sqlite3",
    )
    base = {"host": "airdr-target", "entity": "ml-entity-2", "risk_tier": "medium", "process_id": 2}

    first = arm.handle_trigger({**base, "source": "event_driven_push", "trigger_timestamp": "t1"})
    second = arm.handle_trigger({**base, "source": "event_driven_push", "trigger_timestamp": "t2"})

    assert first["status"] == "executed"
    assert second["status"] == "rate_limited"  # NOT "deduped" - the ordinary token bucket caught it


def test_cross_path_dedup_never_applies_to_honeyfile_triggers(tmp_path, controller):
    """Scoped away from the honey-file path on purpose - it already has its
    own working dedup via Wazuh's real redelivery timestamp
    (arm-trigger.py), proven live before this task; this mechanism must
    never interfere with it."""
    arm = ARM(
        controller=controller,
        rate_limiter=TokenBucket(capacity=2, period=60.0),  # 2nd call must not be rate-limited either
        audit_log_path=tmp_path / "audit.jsonl",
        allow_list_path=tmp_path / "critical_assets.yml",
        trigger_dedupe_db_path=tmp_path / "trigger_dedupe.sqlite3",
    )
    base = {
        "host": "airdr-target",
        "entity": "honeyfile-entity",
        "honeyfile_triggered": True,
        "signals": ["honeyfile"],
    }

    first = arm.handle_trigger({**base, "source": "event_driven_push", "trigger_timestamp": "t1"})
    second = arm.handle_trigger({**base, "trigger_timestamp": "t2"})

    assert first["status"] == "pending_approval"  # PB-04, always gated
    assert second["status"] == "pending_approval"  # a genuinely new record, NOT deduped
    assert second["action_id"] != first["action_id"]
    assert len(arm.store.all()) == 2


def test_cross_path_dedup_expires_after_window(tmp_path, controller):
    from backend.arm import TriggerDedupeStore

    clock = {"t": 1000.0}
    dedupe_store = TriggerDedupeStore(
        db_path=tmp_path / "trigger_dedupe.sqlite3",
        window_seconds=60.0,
        clock=lambda: clock["t"],
    )
    arm = ARM(
        controller=controller,
        rate_limiter=TokenBucket(capacity=2, period=60.0),  # 2nd call must not be rate-limited either
        audit_log_path=tmp_path / "audit.jsonl",
        allow_list_path=tmp_path / "critical_assets.yml",
        trigger_dedupe_store=dedupe_store,
    )
    base = {"host": "airdr-target", "entity": "ml-entity-3", "risk_tier": "medium", "process_id": 3}

    push = arm.handle_trigger({**base, "source": "event_driven_push", "trigger_timestamp": "t1"})
    assert push["status"] == "executed"

    clock["t"] += 61.0  # past window_seconds
    poll = arm.handle_trigger({**base, "trigger_timestamp": "t2"})
    assert poll["status"] == "executed"  # a genuinely new incident, not deduped
    assert poll["action_id"] != push["action_id"]


def test_rate_limit_is_per_entity(arm, controller):
    t1 = arm.handle_trigger(
        {"host": "airdr-target", "entity": "entA", "risk_tier": "critical", "trigger_timestamp": "t1"}
    )
    t2 = arm.handle_trigger(
        {"host": "airdr-target", "entity": "entB", "risk_tier": "critical", "trigger_timestamp": "t1"}
    )
    assert t1["status"] == "pending_approval"
    assert t2["status"] == "pending_approval"  # different entity - own bucket


def test_undo_reverses_reversible_actions_and_reports_terminate_process_honestly(arm, controller):
    trigger = {
        "host": "airdr-target",
        "entity": "e10",
        "risk_tier": "critical",
        "process_id": 10,
        "target_paths": ["/data/x"],
        "source_ip": "9.9.9.9",
    }
    triggered = arm.handle_trigger(trigger)
    action_id = triggered["action_id"]
    arm.approve(action_id)  # now executed: isolate, terminate, lock, snapshot, block, notify

    calls_before_undo = len(controller.calls)
    result = arm.undo(action_id)

    assert result["status"] == "undone"
    by_action = {r["action"]: r for r in result["undo_results"]}

    assert by_action["isolate_host"]["status"] == "reversed"
    assert by_action["lock_directory"]["status"] == "reversed"
    assert by_action["snapshot_target"]["status"] == "reversed"
    assert by_action["block_ip_hash"]["status"] == "reversed"

    # The hard requirement: terminate_process must say "not reversible", not
    # silently no-op or fake success.
    assert by_action["terminate_process"]["status"] == "not_reversible"
    assert by_action["notify_and_open_case"]["status"] == "not_reversible"

    # The reverse operations actually got called on the controller.
    reverse_call_names = {name for name, _ in controller.calls[calls_before_undo:]}
    assert reverse_call_names == {"release_host", "unlock_directory", "remove_snapshot", "unblock_ip_hash"}
    assert arm.store.get(action_id)["status"] == "undone"


def test_undo_on_pending_action_is_an_error(arm, controller):
    trigger = {"host": "airdr-target", "entity": "e11", "risk_tier": "critical", "process_id": 11}
    triggered = arm.handle_trigger(trigger)
    result = arm.undo(triggered["action_id"])
    assert result["status"] == "error"


def test_undo_unknown_action_id(arm):
    result = arm.undo("does-not-exist")
    assert result["status"] == "not_found"


# ---------------------------------------------------------------------------
# EventBus wiring (task B0.3; planning/dashboard-implementation-task-
# breakdown.md) - real trigger/approve/deny/undo sequences, confirming the
# right event fires at the right moment with the right action_id, not just
# "doesn't crash" with an event_bus wired in.
# ---------------------------------------------------------------------------


def _arm_with_event_bus(tmp_path, controller):
    from backend.events import EventBus

    bus = EventBus()
    arm = ARM(
        controller=controller,
        audit_log_path=tmp_path / "audit_log.jsonl",
        allow_list_path=tmp_path / "critical_assets.yml",
        trigger_dedupe_db_path=tmp_path / "trigger_dedupe.sqlite3",
        event_bus=bus,
    )
    return arm, bus


def _drain(q):
    events = []
    while not q.empty():
        events.append(q.get_nowait())
    return events


def test_handle_trigger_publishes_action_created_for_a_pending_action(tmp_path, controller):
    arm, bus = _arm_with_event_bus(tmp_path, controller)
    q = bus.subscribe()

    result = arm.handle_trigger(
        {"host": "airdr-target", "entity": "eb1", "risk_tier": "critical", "process_id": 1, "signals": ["ml_anomaly", "threat_intel"]}
    )

    # Two events now, not one (task "automated process containment",
    # 2026-11-16): the main PB-01 record's own "action_created", plus a
    # second one for the SEPARATE fast-contain record this same trigger
    # also creates - order-independent, since both are published
    # synchronously before handle_trigger() returns either way.
    all_action_ids = {a["action_id"] for a in arm.store.all()}
    assert len(all_action_ids) == 2
    assert result["action_id"] in all_action_ids
    published = _drain(q)
    assert {e["action_id"] for e in published} == all_action_ids
    assert all(e["type"] == "action_created" for e in published)


def test_handle_trigger_publishes_exactly_one_event_for_an_auto_executed_action(tmp_path, controller):
    """PB-02's auto-execute path calls _execute() internally (its own
    store.put()) - this must NOT fire a second event; one "action_created"
    already covers the terminal (executed) state, since both store.put()
    calls happen synchronously before handle_trigger() returns (see
    arm.py's own comment at the publish call site)."""
    arm, bus = _arm_with_event_bus(tmp_path, controller)
    q = bus.subscribe()

    result = arm.handle_trigger(
        {"host": "airdr-target", "entity": "eb2", "risk_tier": "medium", "process_id": 2}
    )

    assert result["status"] == "executed"
    assert _drain(q) == [{"type": "action_created", "action_id": result["action_id"]}]


def test_approve_publishes_action_updated(tmp_path, controller):
    arm, bus = _arm_with_event_bus(tmp_path, controller)
    triggered = arm.handle_trigger(
        {"host": "airdr-target", "entity": "eb3", "risk_tier": "critical", "process_id": 3}
    )
    action_id = triggered["action_id"]

    q = bus.subscribe()  # subscribe AFTER the trigger - only care about approve()'s own event
    arm.approve(action_id)

    assert _drain(q) == [{"type": "action_updated", "action_id": action_id}]


def test_deny_publishes_action_updated(tmp_path, controller):
    arm, bus = _arm_with_event_bus(tmp_path, controller)
    triggered = arm.handle_trigger(
        {"host": "airdr-target", "entity": "eb4", "risk_tier": "critical", "process_id": 4}
    )
    action_id = triggered["action_id"]

    q = bus.subscribe()
    arm.deny(action_id)

    assert _drain(q) == [{"type": "action_updated", "action_id": action_id}]


def test_undo_publishes_action_updated(tmp_path, controller):
    arm, bus = _arm_with_event_bus(tmp_path, controller)
    triggered = arm.handle_trigger(
        {"host": "airdr-target", "entity": "eb5", "risk_tier": "critical", "process_id": 5}
    )
    action_id = triggered["action_id"]
    arm.approve(action_id)

    q = bus.subscribe()
    arm.undo(action_id)

    assert _drain(q) == [{"type": "action_updated", "action_id": action_id}]


def test_no_event_bus_is_a_safe_no_op(arm, controller):
    """Every existing test before this task constructs ARM with no
    event_bus= at all - this is the explicit confirmation that None
    really is a fully supported mode, not just "happens not to crash."""
    result = arm.handle_trigger(
        {"host": "airdr-target", "entity": "eb6", "risk_tier": "critical", "process_id": 6}
    )
    arm.approve(result["action_id"])  # must not raise with no event_bus wired


def test_uncorroborated_honeyfile_trigger_never_isolates(arm, controller):
    """Task "wire-honeyfile-into-fusion" (2026-11-11) - the actual fix for
    task-breakdown.md's "Remaining pipeline gaps" item 11. The `arm`
    fixture has no detection_store, so there is never a PID-bearing signal
    to correlate a honey-file access against - `containment_eligible` is
    always False on this path, by design. A bare honey-file trigger must
    still open a case (PB-04 is still selected, nothing is silently
    dropped) but must NOT isolate the host."""
    result = arm.handle_trigger(
        {"host": "airdr-target", "entity": "wire-hf-1", "signals": ["honeyfile"]}
    )

    assert result["status"] == "pending_approval"  # PB-04 is not the PB-02 auto-execute gate
    assert result["playbook_id"] == "PB-04"

    approved = arm.approve(result["action_id"])
    actions_taken = [r["action"] for r in approved["results"]]
    assert "isolate_host" not in actions_taken
    assert "notify_and_open_case" in actions_taken
    assert controller.calls == []  # isolate() never called on the fake controller


def test_honeyfile_trigger_with_pid_correlation_isolates_when_policy_allows(tmp_path, controller):
    """The companion case: a honey-file access that DOES correlate (same
    host, within the correlation window) with a recent PID-bearing ML
    detection - routed through `risk_fusion.final_detection_model()`
    exactly as the uncorroborated case above is. Per that function's own
    §5.3 "recommended (safer)" reading, a mere `possible_link` (never
    `confirmed_same_process` - honey-file carries no PID of its own) only
    becomes containment-eligible when `allow_single_signal_containment`
    is explicitly turned on - the Final Detection Architecture doc's own
    open §10.2 policy question, deliberately NOT flipped on by default by
    this task. This test proves the escalation wiring itself works end to
    end once that sign-off flag is set; it is not today's default live
    behavior (see the uncorroborated test above and arm.py's own
    ARM.__init__ docstring for why that default stays off)."""
    detection_store = InMemoryDetectionStore()
    detection_store.add(
        {
            "host_id": "airdr-target",
            "process_id": 4242,
            "anomaly_score": 0.91,
            "window_start_at": "2026-11-11T07:00:00Z",
            "@timestamp": "2026-11-11T07:00:05Z",
        }
    )
    arm = ARM(
        controller=controller,
        audit_log_path=tmp_path / "audit_log.jsonl",
        allow_list_path=tmp_path / "critical_assets.yml",
        trigger_dedupe_db_path=tmp_path / "trigger_dedupe.sqlite3",
        detection_store=detection_store,
        allow_single_signal_containment=True,
    )

    result = arm.handle_trigger(
        {
            "host": "airdr-target",
            "entity": "wire-hf-2",
            "signals": ["honeyfile"],
            "trigger_timestamp": "2026-11-11T07:00:10Z",  # 10s after the ML window - inside the 120s correlation window
        }
    )

    assert result["status"] == "pending_approval"
    assert result["playbook_id"] == "PB-04"

    approved = arm.approve(result["action_id"])
    actions_taken = [r["action"] for r in approved["results"]]
    assert "isolate_host" in actions_taken
    assert controller.calls == [("isolate", ("airdr-target",))]
    record = arm.store.get(result["action_id"])
    assert record["trigger"]["detection_model"]["containment_eligible"] is True
    assert record["trigger"]["detection_model"]["correlation"]["outcome"] == "possible_link"


def test_honeyfile_trigger_asks_threat_intel_about_the_resolved_pid_and_escalates(tmp_path, controller):
    """Task "wire-threat-intel-into-honeyfile-fusion" (2026-12-02) - the
    real gap this closes: _honeyfile_detection_model() used to hardcode
    threat_intel_result=None, so M4 was never asked on this path at all.
    With a threat_intel_client configured and M3's own resolved PID on
    the trigger, ARM must (a) hash that exact process via the controller
    (never the honeyfile decoy's own content), (b) look that hash up, and
    (c) let a real match escalate the stored detection_model - no
    allow_single_signal_containment flag needed, since a verified-bad
    external indicator isn't the single-evadable-behavioral-signal case
    that flag gates (see risk_fusion.final_detection_model()'s own new
    decision-table row)."""
    controller.process_hashes[("airdr-target", 3699)] = "a" * 64
    threat_intel_client = FakeThreatIntelClient(
        ThreatIntelResult(matched=True, indicator="a" * 64, source="fake")
    )
    arm = ARM(
        controller=controller,
        audit_log_path=tmp_path / "audit_log.jsonl",
        allow_list_path=tmp_path / "critical_assets.yml",
        trigger_dedupe_db_path=tmp_path / "trigger_dedupe.sqlite3",
        threat_intel_client=threat_intel_client,
    )

    result = arm.handle_trigger(
        {
            "host": "airdr-target",
            "entity": "wire-ti-1",
            "signals": ["honeyfile"],
            "process_id": 3699,
        }
    )

    assert threat_intel_client.calls == [{"hash": "a" * 64}]
    assert ("hash_process_binary", ("airdr-target", 3699)) in controller.calls

    assert result["status"] == "pending_approval"
    approved = arm.approve(result["action_id"])
    actions_taken = [r["action"] for r in approved["results"]]
    assert "isolate_host" in actions_taken

    record = arm.store.get(result["action_id"])
    detection_model = record["trigger"]["detection_model"]
    assert detection_model["tier"] == "high_risk"
    assert detection_model["containment_eligible"] is True
    assert detection_model["threat_intel"] == {"matched": True, "indicator": "a" * 64, "source": "fake"}


def test_honeyfile_trigger_with_no_threat_intel_client_is_unchanged(arm, controller):
    """Backward compatibility: no threat_intel_client configured (today's
    default everywhere this isn't explicitly wired) must produce byte-
    for-byte the same detection_model as before this task - no
    `threat_intel` key at all, same as every pre-existing test in this
    file that never set one."""
    result = arm.handle_trigger(
        {
            "host": "airdr-target",
            "entity": "wire-ti-2",
            "signals": ["honeyfile"],
            "process_id": 3699,
        }
    )

    record = arm.store.get(result["action_id"])
    assert "threat_intel" not in record["trigger"]["detection_model"]
    assert ("hash_process_binary", ("airdr-target", 3699)) not in controller.calls


# ---------------------------------------------------------------------------
# Automated process containment (task "automated process containment",
# 2026-11-16) - the fast, pre-approval freeze-or-kill path for PB-01/PB-03
# triggers carrying a process_id. See arm.py's own module docstring for the
# full design: a SEPARATE ActionRecord from the main PB-01/PB-03 one,
# status="executed" from creation (never gated), reusing the existing
# undo() mechanism unmodified as the "release" action. The hard invariant
# every test below either exercises directly or leans on: the main
# PB-01/PB-03 record's own gating is completely untouched by any of this.
# ---------------------------------------------------------------------------


def _fast_contain_record(arm, main_action_id):
    """Every test below triggers exactly one (main, fast-contain) record
    pair - this finds the fast-contain one given the main record's own
    action_id, without hardcoding compute_action_id()'s hash."""
    main = arm.store.get(main_action_id)
    return next(
        a
        for a in arm.store.all()
        if a["action_id"] != main_action_id
        and a["entity"] == main["entity"]
        and a["host"] == main["host"]
    )


def test_critical_trigger_fires_fast_containment_freeze_succeeds(arm, controller):
    trigger = {"host": "airdr-target", "entity": "fc1", "risk_tier": "critical", "process_id": 50, "signals": ["ml_anomaly", "threat_intel"]}
    result = arm.handle_trigger(trigger)

    fast = _fast_contain_record(arm, result["action_id"])
    assert fast["playbook_id"] == "PB-FAST-CONTAIN"
    assert fast["status"] == "executed"
    assert len(fast["results"]) == 1  # freeze alone - no kill fallback needed
    freeze = fast["results"][0]
    assert freeze["action"] == "freeze_process"
    assert freeze["status"] == "success"
    assert freeze["reversible"] is True
    assert freeze["target"] == {"host": "airdr-target", "pid": 50}
    assert controller.calls == [("freeze_process", ("airdr-target", 50))]

    # The main PB-01 record is completely untouched by any of this.
    main = arm.store.get(result["action_id"])
    assert main["status"] == "pending_approval"
    assert main["results"] == []


def test_high_tier_pb03_also_fires_fast_containment(arm, controller):
    """Scope check: PB-03 (high) gets the same treatment as PB-01
    (critical), not just critical."""
    trigger = {"host": "airdr-target", "entity": "fc2", "risk_tier": "high", "process_id": 51, "signals": ["ml_anomaly", "threat_intel"]}
    result = arm.handle_trigger(trigger)

    assert result["playbook_id"] == "PB-03"
    fast = _fast_contain_record(arm, result["action_id"])
    assert fast["status"] == "executed"
    assert fast["results"][0]["action"] == "freeze_process"


def test_fast_containment_falls_back_to_terminate_when_freeze_unsuccessful(arm, controller):
    controller.freeze_succeeds = False  # process already gone, or didn't stop
    trigger = {"host": "airdr-target", "entity": "fc3", "risk_tier": "critical", "process_id": 52, "signals": ["ml_anomaly", "threat_intel"]}
    result = arm.handle_trigger(trigger)

    fast = _fast_contain_record(arm, result["action_id"])
    assert len(fast["results"]) == 2
    freeze, kill = fast["results"]
    assert freeze["action"] == "freeze_process"
    assert freeze["status"] == "failed"
    assert kill["action"] == "terminate_process"
    assert kill["status"] == "success"
    assert kill["reversible"] is False
    assert controller.calls == [
        ("freeze_process", ("airdr-target", 52)),
        ("terminate_process", ("airdr-target", 52)),
    ]


def test_undo_releases_a_successfully_frozen_process(arm, controller):
    """The actual "release" action the user asked for: undo() on the
    fast-contain record, unmodified, calls unfreeze_process via the
    standard REVERSAL_HANDLERS dispatch."""
    trigger = {"host": "airdr-target", "entity": "fc4", "risk_tier": "critical", "process_id": 53, "signals": ["ml_anomaly", "threat_intel"]}
    result = arm.handle_trigger(trigger)
    fast = _fast_contain_record(arm, result["action_id"])

    undo_result = arm.undo(fast["action_id"])

    assert undo_result["status"] == "undone"
    assert undo_result["undo_results"] == [{"action": "freeze_process", "status": "reversed"}]
    assert ("unfreeze_process", ("airdr-target", 53)) in controller.calls
    assert arm.store.get(fast["action_id"])["status"] == "undone"


def test_undo_reports_a_terminated_fallback_honestly_as_not_reversible(arm, controller):
    controller.freeze_succeeds = False
    trigger = {"host": "airdr-target", "entity": "fc5", "risk_tier": "critical", "process_id": 54, "signals": ["ml_anomaly", "threat_intel"]}
    result = arm.handle_trigger(trigger)
    fast = _fast_contain_record(arm, result["action_id"])

    undo_result = arm.undo(fast["action_id"])

    assert undo_result["status"] == "undone"
    by_action = {r["action"]: r["status"] for r in undo_result["undo_results"]}
    # The failed freeze attempt is skipped (never succeeded, nothing to
    # reverse); the kill that actually ran is honestly non-reversible -
    # same discipline as the main PB-01 record's own terminate_process step.
    assert by_action["freeze_process"] == "skipped"
    assert by_action["terminate_process"] == "not_reversible"


def test_medium_tier_pb02_never_gets_fast_containment(arm, controller):
    """Scope check: PB-02 already auto-executes its own (different)
    steps - fast-contain must never ALSO fire for it."""
    trigger = {"host": "airdr-target", "entity": "fc6", "risk_tier": "medium", "process_id": 55}
    result = arm.handle_trigger(trigger)

    assert result["playbook_id"] == "PB-02"
    assert len(arm.store.all()) == 1  # no separate fast-contain record
    assert all(name != "freeze_process" for name, _ in controller.calls)


def test_honeyfile_with_pid_now_also_gets_fast_containment(arm, controller):
    """Policy reversed 2026-11-29 (explicitly confirmed with the user,
    `_FAST_CONTAIN_PLAYBOOK_IDS`'s own comment has the full story): a real
    confirmed-malicious honeyfile trigger carrying a genuine process_id was
    observed live sitting in PB-04/pending_approval, never auto-contained.
    PB-04's own main record still stays pending_approval exactly as
    before (isolate_host/notify_and_open_case still require approval) -
    only the SEPARATE, additive fast-contain record is new here, same
    treatment PB-01/PB-03 already had."""
    trigger = {"host": "airdr-target", "entity": "fc7", "signals": ["honeyfile"], "process_id": 56}
    result = arm.handle_trigger(trigger)

    assert result["playbook_id"] == "PB-04"
    assert result["status"] == "pending_approval"  # main record untouched

    fast = _fast_contain_record(arm, result["action_id"])
    assert fast["playbook_id"] == "PB-FAST-CONTAIN"
    assert fast["status"] == "executed"
    assert fast["results"][0]["action"] == "freeze_process"
    assert controller.calls == [("freeze_process", ("airdr-target", 56))]


def test_honeyfile_without_pid_still_never_gets_fast_containment(arm, controller):
    """The gate's own `pid is not None` check still applies to PB-04 -
    a bare, uncorrelated honey-file touch (no process_id at all) gets no
    automatic action of any kind, fast-contain included. Companion to
    test_uncorroborated_honeyfile_trigger_never_isolates above, which
    already covers this for the main record's own isolate_host step."""
    trigger = {"host": "airdr-target", "entity": "fc7b", "signals": ["honeyfile"]}
    result = arm.handle_trigger(trigger)

    assert result["playbook_id"] == "PB-04"
    assert len(arm.store.all()) == 1
    assert controller.calls == []


def test_critical_trigger_without_process_id_never_gets_fast_containment(arm, controller):
    """No PID means nothing to freeze/kill - matches PB-01's own
    build_steps() skipping terminate_process in the same case."""
    trigger = {"host": "airdr-target", "entity": "fc8", "risk_tier": "critical"}
    result = arm.handle_trigger(trigger)

    assert result["playbook_id"] == "PB-01"
    assert len(arm.store.all()) == 1
    assert controller.calls == []


def test_allow_listed_host_suppresses_fast_containment_too(tmp_path, controller):
    """The allow-list protection the main record's own auto_execute
    decision already gets must cover the fast-contain path identically -
    a critical asset gets no automatic action of any kind."""
    allow_list_path = tmp_path / "critical_assets.yml"
    allow_list_path.write_text("hosts:\n  - airdr-target\n")
    arm = ARM(
        controller=controller,
        audit_log_path=tmp_path / "audit.jsonl",
        allow_list_path=allow_list_path,
        trigger_dedupe_db_path=tmp_path / "trigger_dedupe.sqlite3",
    )

    trigger = {"host": "airdr-target", "entity": "fc9", "risk_tier": "critical", "process_id": 57}
    result = arm.handle_trigger(trigger)

    assert result["status"] == "pending_approval"
    assert len(arm.store.all()) == 1  # no separate fast-contain record
    assert controller.calls == []


def test_fast_containment_action_id_is_independently_addressable(arm, controller):
    """The two records (main PB-01, fast-contain) must have distinct,
    independently-lookup-able action_ids - not one record with two
    result lists."""
    trigger = {"host": "airdr-target", "entity": "fc10", "risk_tier": "critical", "process_id": 58, "signals": ["ml_anomaly", "threat_intel"]}
    result = arm.handle_trigger(trigger)
    fast = _fast_contain_record(arm, result["action_id"])

    assert fast["action_id"] != result["action_id"]
    assert arm.store.get(result["action_id"])["playbook_id"] == "PB-01"
    assert arm.store.get(fast["action_id"])["playbook_id"] == "PB-FAST-CONTAIN"


def test_redelivered_trigger_does_not_refire_fast_containment(arm, controller):
    """Same (entity, host, trigger_timestamp) triple twice must not
    freeze/kill the same process a second time - the fast-contain path's
    own dedup check (arm.py's _fast_contain_process(), separate from the
    main record's dedup since it's a different action_id namespace)."""
    trigger = {
        "host": "airdr-target",
        "entity": "fc11",
        "risk_tier": "critical",
        "process_id": 59, "signals": ["ml_anomaly", "threat_intel"],
        "trigger_timestamp": "2026-11-16T00:00:00+00:00",
    }
    arm.handle_trigger(trigger)
    arm.handle_trigger(dict(trigger))  # identical payload, redelivered

    assert controller.calls == [("freeze_process", ("airdr-target", 59))]  # exactly once
    assert len(arm.store.all()) == 2  # still just the one pair, not two pairs


# ---------------------------------------------------------------------------
# Task "fast-path freeze" (2026-12-02) - ARM.handle_fast_freeze_signal()/
# _reconcile_fast_freeze()/_confirm_fast_freeze()/sweep_expired_fast_
# freezes(). See arm.py's own _FAST_FREEZE_PLAYBOOK_ID module comment for
# the full design: a SECOND, EARLIER fast path than
# _fast_contain_process() above, reacting to a raw signal with no risk_tier
# of its own, freezing-only (never killing) until a real, slower trigger
# either confirms it (escalating to terminate_process) or the deadline
# sweep releases it.
#
# PROTOTYPE, disabled by default in production (2026-12-02, same session
# this was built and first tested live - see docs/security/airdr-falco-
# kafka-faust-implementation-status-2026-11-19.md's §3d for the real-test
# write-up that led to disabling it). `FAST_FREEZE_ENABLED` module-scoped
# autouse fixture below forces it on for every test in THIS file, so the
# mechanism itself stays fully tested regardless of the production
# default - test_fast_freeze_signal_is_a_no_op_when_disabled further down
# is the one test that explicitly overrides this back to off.
# ---------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _fast_freeze_enabled_for_tests(monkeypatch):
    monkeypatch.setenv("FAST_FREEZE_ENABLED", "1")


def _arm_with_clock(tmp_path, controller, clock_box):
    """Same clock-injection shape test_cross_path_dedup_expires_after_window
    above already uses, just for ARM's own `clock` param instead of
    TriggerDedupeStore's."""
    return ARM(
        controller=controller,
        audit_log_path=tmp_path / "audit.jsonl",
        allow_list_path=tmp_path / "critical_assets.yml",
        trigger_dedupe_db_path=tmp_path / "trigger_dedupe.sqlite3",
        clock=lambda: clock_box["t"],
    )


def test_fast_freeze_signal_is_a_no_op_when_disabled(arm, controller, monkeypatch):
    """The production default (this file's own autouse fixture above
    forces it ON for every OTHER test) - a disabled call must never
    freeze, never store a record, and be indistinguishable from this
    endpoint not existing at all."""
    monkeypatch.setenv("FAST_FREEZE_ENABLED", "0")

    result = arm.handle_fast_freeze_signal(
        {"host": "airdr-target", "entity": "ff0", "process_id": 69, "trigger_timestamp": "t0"}
    )

    assert result == {"status": "disabled"}
    assert controller.calls == []
    assert arm.store.all() == []


def test_local_fast_freeze_report_is_a_no_op_when_local_flag_is_off(arm, controller):
    """LOCAL_FAST_FREEZE_ENABLED is a SEPARATE gate from FAST_FREEZE_ENABLED
    (forced on for every test in this file by the autouse fixture above) -
    a local-origin report (local_freeze_verified present) must stay
    disabled on its own flag regardless of the OTHER one's state, proving
    the two paths can never be silently cross-enabled."""
    result = arm.handle_fast_freeze_signal(
        {
            "host": "airdr-target",
            "entity": "lff0",
            "process_id": 80,
            "trigger_timestamp": "t0",
            "local_freeze_verified": True,
        }
    )

    assert result == {"status": "disabled"}
    assert controller.calls == []
    assert arm.store.all() == []


def test_local_fast_freeze_report_records_a_verified_freeze_without_a_remote_call(
    arm, controller, monkeypatch
):
    """The whole point of the local-origin path: no remote freeze_process()
    call at all - the watcher on the target host already did the SIGSTOP
    itself, zero network hop, before this report ever arrives."""
    monkeypatch.setenv("LOCAL_FAST_FREEZE_ENABLED", "1")

    result = arm.handle_fast_freeze_signal(
        {
            "host": "airdr-target",
            "entity": "lff1",
            "process_id": 81,
            "trigger_timestamp": "t0",
            "local_freeze_verified": True,
            "trigger_reason": "ransom_note_spray",
        }
    )

    assert result["status"] == "frozen_pending_corroboration"
    assert controller.calls == []
    record = arm.store.get(result["action_id"])
    assert record["playbook_id"] == "PB-FAST-FREEZE"
    assert record["pending_corroboration"] is True
    assert record["results"] == [
        {
            "action": "freeze_process",
            "target": {"host": "airdr-target", "pid": 81},
            "status": "success",
            "timestamp": record["results"][0]["timestamp"],
            "reversible": True,
            "detail": {"freeze_verified": True, "origin": "local_watcher", "error": None},
        }
    ]


def test_local_fast_freeze_report_records_a_failed_verification_honestly(
    arm, controller, monkeypatch
):
    """Same 'no single weak signal reaches a destructive tier' discipline
    as the remote path: a local freeze that failed to verify (process
    already gone, SIGSTOP didn't take) is still recorded honestly, never
    auto-escalated, and still never calls the remote controller."""
    monkeypatch.setenv("LOCAL_FAST_FREEZE_ENABLED", "1")

    result = arm.handle_fast_freeze_signal(
        {
            "host": "airdr-target",
            "entity": "lff2",
            "process_id": 82,
            "trigger_timestamp": "t0",
            "local_freeze_verified": False,
            "local_freeze_error": "process exited before SIGSTOP could be confirmed",
        }
    )

    assert controller.calls == []
    record = arm.store.get(result["action_id"])
    assert record["results"][0]["status"] == "failed"
    assert record["results"][0]["detail"]["error"] == "process exited before SIGSTOP could be confirmed"
    assert record["pending_corroboration"] is True


def test_local_fast_freeze_report_can_still_be_released_over_the_remote_path(
    arm, controller, monkeypatch
):
    """The release half never needed local speed - undo()'s ordinary
    REVERSAL_HANDLERS dispatch (SSH unfreeze_process) must work completely
    unmodified on a locally-originated record, proving the result shape
    this path builds by hand is fully compatible with the existing
    reversal machinery, not just superficially similar."""
    monkeypatch.setenv("LOCAL_FAST_FREEZE_ENABLED", "1")

    result = arm.handle_fast_freeze_signal(
        {
            "host": "airdr-target",
            "entity": "lff3",
            "process_id": 83,
            "trigger_timestamp": "t0",
            "local_freeze_verified": True,
        }
    )

    undo_result = arm.undo(result["action_id"])

    assert ("unfreeze_process", ("airdr-target", 83)) in controller.calls
    assert undo_result["undo_results"] == [{"action": "freeze_process", "status": "reversed"}]


def test_fast_freeze_signal_freezes_immediately(arm, controller):
    result = arm.handle_fast_freeze_signal(
        {"host": "airdr-target", "entity": "ff1", "process_id": 70, "trigger_timestamp": "t0"}
    )

    assert result["status"] == "frozen_pending_corroboration"
    assert controller.calls == [("freeze_process", ("airdr-target", 70))]
    record = arm.store.get(result["action_id"])
    assert record["playbook_id"] == "PB-FAST-FREEZE"
    assert record["status"] == "executed"
    assert record["pending_corroboration"] is True
    assert record["corroboration_status"] == "pending"
    assert record["results"] == [
        {
            "action": "freeze_process",
            "target": {"host": "airdr-target", "pid": 70},
            "status": "success",
            "timestamp": record["results"][0]["timestamp"],
            "reversible": True,
            "detail": {"freeze_verified": True},
        }
    ]


def test_fast_freeze_signal_corroboration_deadline_is_a_real_iso_timestamp(arm, controller):
    """Task "dashboard visibility" (2026-12-02) - the dashboard renders
    this directly as a live countdown (dashboard/src/components/Badges.tsx's
    own ResponseStateBadge), same ISO-8601 convention every other
    ActionRecord timestamp field already uses - never a bare epoch float."""
    import datetime as dt

    result = arm.handle_fast_freeze_signal(
        {"host": "airdr-target", "entity": "ff1b", "process_id": 70, "trigger_timestamp": "t0"}
    )
    record = arm.store.get(result["action_id"])

    deadline = dt.datetime.fromisoformat(record["corroboration_deadline"])
    created = dt.datetime.fromisoformat(record["created_at"])
    assert (deadline - created).total_seconds() == pytest.approx(FAST_FREEZE_CORROBORATION_WINDOW_SECONDS, abs=5)


def test_fast_freeze_signal_never_escalates_to_terminate_on_a_failed_freeze(arm, controller):
    """Unlike _fast_contain_process(), this path has no corroborating
    evidence yet to justify a non-reversible action on - a failed freeze
    is reported honestly, not auto-escalated."""
    controller.freeze_succeeds = False
    result = arm.handle_fast_freeze_signal(
        {"host": "airdr-target", "entity": "ff2", "process_id": 71, "trigger_timestamp": "t0"}
    )

    assert controller.calls == [("freeze_process", ("airdr-target", 71))]  # no terminate_process call
    record = arm.store.get(result["action_id"])
    assert record["results"][0]["status"] == "failed"
    assert record["pending_corroboration"] is True


def test_fast_freeze_signal_rejects_a_trigger_missing_process_id(arm, controller):
    result = arm.handle_fast_freeze_signal({"host": "airdr-target", "entity": "ff3"})
    assert result["status"] == "rejected"
    assert controller.calls == []


def test_fast_freeze_signal_suppressed_for_an_allow_listed_host(tmp_path, controller):
    allow_list_path = tmp_path / "critical_assets.yml"
    allow_list_path.write_text("hosts: ['airdr-target']\n")
    arm = ARM(
        controller=controller,
        audit_log_path=tmp_path / "audit.jsonl",
        allow_list_path=allow_list_path,
        trigger_dedupe_db_path=tmp_path / "trigger_dedupe.sqlite3",
    )

    result = arm.handle_fast_freeze_signal(
        {"host": "airdr-target", "entity": "ff4", "process_id": 72, "trigger_timestamp": "t0"}
    )

    assert result["status"] == "suppressed"
    assert controller.calls == []  # no freeze attempted at all


def test_fast_freeze_redelivered_signal_is_deduped(arm, controller):
    trigger = {"host": "airdr-target", "entity": "ff5", "process_id": 73, "trigger_timestamp": "t0"}
    arm.handle_fast_freeze_signal(trigger)
    second = arm.handle_fast_freeze_signal(dict(trigger))

    assert second["status"] == "deduped"
    assert controller.calls == [("freeze_process", ("airdr-target", 73))]  # exactly once


def test_fast_freeze_confirmed_by_a_later_high_tier_trigger_for_the_same_entity(arm, controller):
    """A high/critical/honeyfile trigger for the SAME entity independently
    also fires the pre-existing _fast_contain_process() (PB-03/PB-01/PB-04
    are all in _FAST_CONTAIN_PLAYBOOK_IDS) - both mechanisms are correct on
    their own and this test doesn't try to suppress that overlap, only
    asserts on the fast-freeze record's OWN results/state. A second
    freeze_process attempt on an already-terminated pid is a harmless
    no-op on a real host (confirmed live in the 2026-12-02 trace: a
    terminate attempt on an already-gone pid degrades to an honestly
    reported "No such process" failure, never a crash)."""
    arm.handle_fast_freeze_signal(
        {"host": "airdr-target", "entity": "ff6", "process_id": 74, "trigger_timestamp": "fast-t0"}
    )

    result = arm.handle_trigger(
        {"host": "airdr-target", "entity": "ff6", "risk_tier": "high", "process_id": 74}
    )

    assert result["playbook_id"] == "PB-03"  # the ordinary, still-gated record is unaffected
    fast = next(r for r in arm.store.all() if r["playbook_id"] == "PB-FAST-FREEZE")
    assert fast["pending_corroboration"] is False
    assert fast["corroboration_status"] == "confirmed"
    assert [r["action"] for r in fast["results"]] == ["freeze_process", "terminate_process"]
    assert ("terminate_process", ("airdr-target", 74)) in controller.calls


def test_fast_freeze_confirmed_by_a_critical_trigger(arm, controller):
    arm.handle_fast_freeze_signal(
        {"host": "airdr-target", "entity": "ff7", "process_id": 75, "trigger_timestamp": "fast-t0"}
    )
    arm.handle_trigger({"host": "airdr-target", "entity": "ff7", "risk_tier": "critical", "process_id": 75})

    fast = next(r for r in arm.store.all() if r["playbook_id"] == "PB-FAST-FREEZE")
    assert fast["corroboration_status"] == "confirmed"


def test_fast_freeze_confirmed_by_a_honeyfile_trigger(arm, controller):
    """effective_risk_tier() always resolves a honey-file trigger to
    "high" or "critical" (never lower - see that function's own
    docstring), so it must corroborate too, the same as an ordinary
    high/critical risk_tier trigger."""
    arm.handle_fast_freeze_signal(
        {"host": "airdr-target", "entity": "ff13", "process_id": 81, "trigger_timestamp": "fast-t0"}
    )
    arm.handle_trigger({"host": "airdr-target", "entity": "ff13", "signals": ["honeyfile"], "process_id": 81})

    fast = next(r for r in arm.store.all() if r["playbook_id"] == "PB-FAST-FREEZE")
    assert fast["corroboration_status"] == "confirmed"


def test_fast_freeze_not_confirmed_by_a_medium_tier_trigger(arm, controller):
    """A weaker signal must never, on its own, escalate a reversible
    freeze into a kill - see _reconcile_fast_freeze()'s own docstring."""
    arm.handle_fast_freeze_signal(
        {"host": "airdr-target", "entity": "ff8", "process_id": 76, "trigger_timestamp": "fast-t0"}
    )
    arm.handle_trigger({"host": "airdr-target", "entity": "ff8", "risk_tier": "medium", "process_id": 76})

    fast = next(r for r in arm.store.all() if r["playbook_id"] == "PB-FAST-FREEZE")
    assert fast["pending_corroboration"] is True
    assert fast["corroboration_status"] == "pending"
    assert [r["action"] for r in fast["results"]] == ["freeze_process"]  # no terminate_process


def test_fast_freeze_unrelated_entity_trigger_does_not_confirm_it(arm, controller):
    arm.handle_fast_freeze_signal(
        {"host": "airdr-target", "entity": "ff9", "process_id": 77, "trigger_timestamp": "fast-t0"}
    )
    arm.handle_trigger({"host": "airdr-target", "entity": "some-other-entity", "risk_tier": "critical", "process_id": 999})

    fast = next(r for r in arm.store.all() if r["playbook_id"] == "PB-FAST-FREEZE")
    assert fast["pending_corroboration"] is True


def test_sweep_releases_a_fast_freeze_past_deadline_with_no_corroboration(tmp_path, controller):
    clock_box = {"t": 1000.0}
    arm = _arm_with_clock(tmp_path, controller, clock_box)
    arm.handle_fast_freeze_signal(
        {"host": "airdr-target", "entity": "ff10", "process_id": 78, "trigger_timestamp": "t0"}
    )

    clock_box["t"] += FAST_FREEZE_CORROBORATION_WINDOW_SECONDS + 1.0
    swept = arm.sweep_expired_fast_freezes()

    fast = next(r for r in arm.store.all() if r["playbook_id"] == "PB-FAST-FREEZE")
    assert swept["cleared"] == [fast["action_id"]]
    assert fast["pending_corroboration"] is False
    assert fast["corroboration_status"] == "cleared_no_corroboration"
    assert fast["status"] == "undone"
    assert ("unfreeze_process", ("airdr-target", 78)) in controller.calls


def test_sweep_does_not_release_before_the_deadline(tmp_path, controller):
    clock_box = {"t": 1000.0}
    arm = _arm_with_clock(tmp_path, controller, clock_box)
    arm.handle_fast_freeze_signal(
        {"host": "airdr-target", "entity": "ff11", "process_id": 79, "trigger_timestamp": "t0"}
    )

    clock_box["t"] += FAST_FREEZE_CORROBORATION_WINDOW_SECONDS - 1.0
    swept = arm.sweep_expired_fast_freezes()

    assert swept["cleared"] == []
    fast = next(r for r in arm.store.all() if r["playbook_id"] == "PB-FAST-FREEZE")
    assert fast["pending_corroboration"] is True
    assert ("unfreeze_process", ("airdr-target", 79)) not in controller.calls


def test_sweep_never_releases_an_already_confirmed_fast_freeze(tmp_path, controller):
    clock_box = {"t": 1000.0}
    arm = _arm_with_clock(tmp_path, controller, clock_box)
    arm.handle_fast_freeze_signal(
        {"host": "airdr-target", "entity": "ff12", "process_id": 80, "trigger_timestamp": "fast-t0"}
    )
    arm.handle_trigger({"host": "airdr-target", "entity": "ff12", "risk_tier": "critical", "process_id": 80})

    clock_box["t"] += FAST_FREEZE_CORROBORATION_WINDOW_SECONDS + 1.0
    swept = arm.sweep_expired_fast_freezes()

    assert swept["cleared"] == []  # already resolved - confirmed, not pending
    fast = next(r for r in arm.store.all() if r["playbook_id"] == "PB-FAST-FREEZE")
    assert fast["corroboration_status"] == "confirmed"
    assert ("unfreeze_process", ("airdr-target", 80)) not in controller.calls


# ---------------------------------------------------------------------------
# Stale-backlog-replay guard (TRIGGER_STALE_THRESHOLD_SECONDS) - real
# incident found live 2026-12-03: a faust-app restart replayed a huge
# backlog of long-expired entity_windows, each firing a real trigger_arm()
# call with today's created_at but an hours-old ml_detection.window_start_at.
# See that constant's own module-level comment in backend/arm.py for the
# full incident writeup.
# ---------------------------------------------------------------------------


def _ml_detection_at(window_start_at: str) -> dict:
    return {
        "model_version": "v5",
        "anomaly_score": 0.9,
        "process_id": 999,
        "window_start_at": window_start_at,
    }


def test_stale_trigger_is_dropped_before_touching_the_action_store(arm, controller):
    ancient = datetime.now(timezone.utc) - timedelta(seconds=TRIGGER_STALE_THRESHOLD_SECONDS + 60.0)
    trigger = {
        "host": "airdr-target",
        "entity": "stale-1",
        "risk_tier": "critical",
        "process_id": 999,
        "ml_detection": _ml_detection_at(_iso(ancient)),
    }

    result = arm.handle_trigger(trigger)

    assert result["status"] == "dropped_stale"
    assert result["age_seconds"] > TRIGGER_STALE_THRESHOLD_SECONDS
    assert arm.store.all() == []  # never reached the ActionStore - no dashboard noise
    assert controller.calls == []  # never reached playbook selection/fast-containment either


def test_fresh_trigger_within_threshold_is_handled_normally(arm, controller):
    recent = datetime.now(timezone.utc) - timedelta(seconds=5.0)
    trigger = {
        "host": "airdr-target",
        "entity": "fresh-1",
        "risk_tier": "critical",
        "process_id": 999,
        "ml_detection": _ml_detection_at(_iso(recent)),
    }

    result = arm.handle_trigger(trigger)

    assert result["status"] == "pending_approval"
    assert result["playbook_id"] == "PB-01"


def test_trigger_with_no_ml_detection_is_never_treated_as_stale(arm, controller):
    """Honey-file-only triggers (no ML-scored window at all) have no
    window_start_at to judge staleness by - _trigger_age_seconds() returns
    None for them, and handle_trigger() must treat that as "not stale",
    never as "infinitely stale". Confirms this guard doesn't regress the
    existing honey-file path."""
    trigger = {"host": "airdr-target", "entity": "hf-1", "signals": ["honeyfile"]}

    result = arm.handle_trigger(trigger)

    assert result["status"] == "pending_approval"
    assert result["playbook_id"] == "PB-04"


def test_trigger_with_unparseable_window_start_at_is_never_treated_as_stale(arm, controller):
    trigger = {
        "host": "airdr-target",
        "entity": "bad-ts-1",
        "risk_tier": "critical",
        "process_id": 999,
        "ml_detection": _ml_detection_at("not-a-timestamp"),
    }

    result = arm.handle_trigger(trigger)

    assert result["status"] == "pending_approval"


def test_stale_trigger_is_audited_as_a_distinct_event(arm, controller):
    ancient = datetime.now(timezone.utc) - timedelta(hours=8)
    trigger = {
        "host": "airdr-target",
        "entity": "stale-2",
        "risk_tier": "critical",
        "process_id": 999,
        "ml_detection": _ml_detection_at(_iso(ancient)),
    }

    arm.handle_trigger(trigger)

    lines = arm.audit.path.read_text().splitlines()
    events = [json.loads(line)["event"] for line in lines]
    assert "trigger_stale_dropped" in events


def test_stale_trigger_with_real_nanosecond_precision_timestamp_is_still_caught(arm, controller):
    """Real bug found live 2026-12-03, minutes after this guard's first
    deploy: every real Falco-sourced window_start_at carries a 9-digit
    nanosecond fraction (e.g. '2026-12-02T22:36:04.584111026Z'), which
    bare datetime.fromisoformat() rejects - _trigger_age_seconds() must
    pad/truncate to 6 digits the same way _parse_ts()/_parse_iso_ts()
    already do, or every real backlog-replay trigger silently sails
    through as "unparseable" (confirmed live: pending_approval kept
    growing after this guard's first deploy)."""
    trigger = {
        "host": "airdr-target",
        "entity": "stale-ns-1",
        "risk_tier": "high",
        "process_id": 999,
        "ml_detection": _ml_detection_at("2026-12-02T22:36:04.584111026Z"),
    }

    result = arm.handle_trigger(trigger)

    assert result["status"] == "dropped_stale"


# ---------------------------------------------------------------------------
# Fast-freeze case owns the decision (live finding 2026-12-03, LockBit runs
# 5/6): PB-FAST-CONTAIN must not run a second, vote-less SIGSTOP->kill -9 on a
# PID the local watcher already froze; watcher/Faust entity strings differ,
# so host+PID must also match a case.
# ---------------------------------------------------------------------------


def _local_case(arm, monkeypatch, *, entity="airdr-target:4951", pid=4951):
    monkeypatch.setenv("LOCAL_FAST_FREEZE_ENABLED", "1")
    return arm.handle_fast_freeze_signal(
        {"host": "airdr-target", "entity": entity, "process_id": pid,
         "trigger_timestamp": "trip-t0", "local_freeze_verified": True,
         "trigger_reason": "ransom_note_spray"}
    )


def test_critical_trigger_on_a_cased_pid_does_not_fire_fast_contain(arm, controller, monkeypatch):
    _local_case(arm, monkeypatch)
    # Same entity string as the watcher used: reconcile confirms the case;
    # PB-FAST-CONTAIN must then stand down instead of adding its own
    # SIGSTOP + kill -9.
    arm.handle_trigger(
        {"host": "airdr-target", "entity": "airdr-target:4951", "risk_tier": "critical",
         "process_id": 4951, "signals": ["threat_intel", "host_burst"], "source": "faust_stream"}
    )
    assert not any(r["playbook_id"] == "PB-FAST-CONTAIN" for r in arm.store.all())
    assert ("freeze_process", ("airdr-target", 4951)) not in controller.calls
    # exactly one kill, from the case's own confirmation - not two paths
    assert controller.calls.count(("terminate_process", ("airdr-target", 4951))) == 1
    case = next(r for r in arm.store.all() if r["playbook_id"] == "PB-FAST-FREEZE")
    assert case["corroboration_status"] == "confirmed"
    assert case["evidence"][0]["signals"] == ["threat_intel", "host_burst"]


def test_case_is_matched_by_host_and_pid_when_entity_strings_differ(arm, controller, monkeypatch):
    _local_case(arm, monkeypatch, entity="airdr-target:4951")
    arm.handle_trigger(
        {"host": "airdr-target", "entity": "falco-hostname:4951", "risk_tier": "high", "process_id": 4951}
    )
    case = next(r for r in arm.store.all() if r["playbook_id"] == "PB-FAST-FREEZE")
    assert case["corroboration_status"] == "confirmed"
    assert not any(r["playbook_id"] == "PB-FAST-CONTAIN" for r in arm.store.all())


def test_other_pid_on_same_host_still_gets_ordinary_fast_contain(arm, controller, monkeypatch):
    _local_case(arm, monkeypatch, pid=4951)
    arm.handle_trigger(
        {"host": "airdr-target", "entity": "airdr-target:5000", "risk_tier": "critical", "process_id": 5000, "signals": ["ml_anomaly", "threat_intel"]}
    )
    assert any(r["playbook_id"] == "PB-FAST-CONTAIN" for r in arm.store.all())
    case = next(r for r in arm.store.all() if r["playbook_id"] == "PB-FAST-FREEZE")
    assert case["pending_corroboration"] is True


def test_medium_trigger_on_cased_pid_is_evidence_only(arm, controller, monkeypatch):
    _local_case(arm, monkeypatch)
    arm.handle_trigger({"host": "airdr-target", "entity": "airdr-target:4951", "risk_tier": "medium", "process_id": 4951})
    case = next(r for r in arm.store.all() if r["playbook_id"] == "PB-FAST-FREEZE")
    assert case["pending_corroboration"] is True
    # PB-02's own reversible steps (snapshot etc.) still run; nothing kills
    # or re-freezes the cased PID.
    assert not any(c[0] in ("terminate_process", "freeze_process") for c in controller.calls)


# ---------------------------------------------------------------------------
# Experiment V3 (2026-12-03): PB-FAST-CONTAIN needs a quorum of independent
# malicious groups; host_burst never counts. Shapes are the real run 7 ones.
# ---------------------------------------------------------------------------


def test_ml_plus_host_burst_alone_withholds_fast_containment(arm, controller):
    # Run 7: postfix cleanup (pid 4258) scored 0.659 -> PB-03 high with
    # [ml_anomaly, host_burst] -> was killed. Now: record for a human only.
    trigger = {"host": "airdr-target", "entity": "airdr-target:4258", "risk_tier": "high",
               "signals": ["ml_anomaly", "host_burst"], "process_id": 4258}
    result = arm.handle_trigger(trigger)
    assert result["status"] == "pending_approval"
    assert controller.calls == []
    assert not [r for r in arm.store.all() if r["playbook_id"] == "PB-FAST-CONTAIN"]
    main = arm.store.get(result["action_id"])
    assert main["fast_containment"] == {"withheld": True, "reason": "no_quorum", "groups": ["ml"]}


def test_threat_intel_alone_withholds_fast_containment(arm, controller):
    # Run 7: the payload's parent `sh` (4221) and the sshd that staged the
    # file (4182) were killed on a hash match alone.
    trigger = {"host": "airdr-target", "entity": "airdr-target:4221", "risk_tier": "high",
               "signals": ["threat_intel"], "process_id": 4221}
    arm.handle_trigger(trigger)
    assert controller.calls == []


def test_ml_plus_threat_intel_still_fast_contains(arm, controller):
    trigger = {"host": "airdr-target", "entity": "airdr-target:7", "risk_tier": "critical",
               "signals": ["ml_anomaly", "threat_intel", "host_burst"], "process_id": 7}
    arm.handle_trigger(trigger)
    assert controller.calls and controller.calls[0][0] == "freeze_process"


def test_fast_contain_quorum_rule():
    from backend.arm import fast_contain_quorum
    assert fast_contain_quorum({"signals": ["ml_anomaly", "host_burst"]}) == (False, ["ml"])
    assert fast_contain_quorum({"signals": ["network_signal", "host_burst"]}) == (False, ["network"])
    assert fast_contain_quorum({"signals": ["ml_anomaly", "zero_day_anomaly"]}) == (False, ["ml"])
    assert fast_contain_quorum({"signals": ["ml_anomaly", "network_signal"]}) == (True, ["ml", "network"])
    assert fast_contain_quorum({"signals": ["threat_intel", "network_signal"]}) == (True, ["network", "ti"])
    assert fast_contain_quorum({"signals": ["honeyfile"]}) == (True, ["decoy"])


# ---------------------------------------------------------------------------
# Dashboard link (2026-12-04): an ML/TI alert shows the containment case that
# acted on its process. Run 11 shape: watcher freeze -> PB-FAST-FREEZE case,
# then PB-01 (ML + TI) confirms it and the case kills the PID.
# ---------------------------------------------------------------------------


def test_alert_links_to_the_fast_freeze_case_that_killed_its_process(arm, controller, monkeypatch):
    from backend.arm import related_containment

    _local_case(arm, monkeypatch, entity="airdr-target:4011", pid=4011)
    result = arm.handle_trigger(
        {"host": "airdr-target", "entity": "airdr-target:4011", "risk_tier": "critical",
         "process_id": 4011, "signals": ["ml_anomaly", "threat_intel", "host_burst"], "source": "faust_stream"}
    )
    alert = arm.store.get(result["action_id"])
    assert alert["status"] == "pending_approval" and alert["results"] == []

    linked = related_containment(alert, arm.store.all())
    assert len(linked) == 1
    assert linked[0]["playbook_id"] == "PB-FAST-FREEZE"
    assert linked[0]["state"] == "terminated"
    assert linked[0]["corroboration_status"] == "confirmed"
    assert [r["action"] for r in linked[0]["results"]] == ["freeze_process", "terminate_process"]


def test_alert_links_to_a_still_frozen_case(arm, controller, monkeypatch):
    from backend.arm import related_containment

    _local_case(arm, monkeypatch, entity="airdr-target:4011", pid=4011)
    result = arm.handle_trigger({"host": "airdr-target", "entity": "airdr-target:4011", "risk_tier": "medium", "process_id": 4011})
    linked = related_containment(arm.store.get(result["action_id"]), arm.store.all())
    assert [c["state"] for c in linked] == ["frozen"]


def test_alert_on_another_pid_or_host_has_no_linked_containment(arm, controller, monkeypatch):
    from backend.arm import related_containment

    _local_case(arm, monkeypatch, entity="airdr-target:4011", pid=4011)
    other_pid = arm.handle_trigger({"host": "airdr-target", "entity": "airdr-target:4010", "risk_tier": "medium", "process_id": 4010})
    other_host = arm.handle_trigger({"host": "other-host", "entity": "other-host:4011", "risk_tier": "medium", "process_id": 4011})
    for res in (other_pid, other_host):
        assert related_containment(arm.store.get(res["action_id"]), arm.store.all()) == []


def test_containment_far_apart_in_time_is_not_linked(arm, controller, monkeypatch):
    # PID reuse: a case from hours earlier on the same PID is a different process.
    from backend.arm import related_containment

    _local_case(arm, monkeypatch, entity="airdr-target:4011", pid=4011)
    case = next(r for r in arm.store.all() if r["playbook_id"] == "PB-FAST-FREEZE")
    case["created_at"] = "2026-12-03T08:00:00+00:00"
    arm.store.put(case)
    alert = {"playbook_id": "PB-01", "host": "airdr-target", "created_at": "2026-12-03T12:01:20+00:00",
             "trigger": {"process_id": 4011}}
    assert related_containment(alert, arm.store.all()) == []


def test_containment_records_themselves_have_no_linked_containment(arm, controller, monkeypatch):
    from backend.arm import related_containment

    _local_case(arm, monkeypatch, entity="airdr-target:4011", pid=4011)
    case = next(r for r in arm.store.all() if r["playbook_id"] == "PB-FAST-FREEZE")
    assert related_containment(case, arm.store.all()) == []


def test_decision_without_an_actor_is_recorded_as_system(arm, controller):
    """Direct calls (ARM acting on its own, e.g. the fast-freeze sweep's
    undo) carry no user, so the record says "system", never blank."""
    action_id = arm.handle_trigger(
        {"host": "airdr-target", "entity": "e-who", "risk_tier": "critical", "process_id": 103}
    )["action_id"]

    arm.approve(action_id)
    arm.undo(action_id)

    record = arm.store.get(action_id)
    assert record["approved_by"] == "system"
    assert record["undone_by"] == "system"
