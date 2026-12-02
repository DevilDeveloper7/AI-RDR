"""
Core ARM orchestration tests: approval gating, idempotency, rate limiting,
allow-list, and undo. Uses FakeHostController exclusively - no live SSH/
Proxmox access.
"""

from backend.arm import ARM, TokenBucket, effective_risk_tier
from backend.detections import InMemoryDetectionStore
from backend.risk_fusion import ThreatIntelResult
from backend.tests.fakes import FakeEventWriter, FakeThreatIntelClient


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
        "process_id": 9,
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
    base = {"host": "airdr-target", "entity": "flapping-entity", "risk_tier": "critical", "process_id": 1}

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
        {"host": "airdr-target", "entity": "eb1", "risk_tier": "critical", "process_id": 1}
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
    trigger = {"host": "airdr-target", "entity": "fc1", "risk_tier": "critical", "process_id": 50}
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
    trigger = {"host": "airdr-target", "entity": "fc2", "risk_tier": "high", "process_id": 51}
    result = arm.handle_trigger(trigger)

    assert result["playbook_id"] == "PB-03"
    fast = _fast_contain_record(arm, result["action_id"])
    assert fast["status"] == "executed"
    assert fast["results"][0]["action"] == "freeze_process"


def test_fast_containment_falls_back_to_terminate_when_freeze_unsuccessful(arm, controller):
    controller.freeze_succeeds = False  # process already gone, or didn't stop
    trigger = {"host": "airdr-target", "entity": "fc3", "risk_tier": "critical", "process_id": 52}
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
    trigger = {"host": "airdr-target", "entity": "fc4", "risk_tier": "critical", "process_id": 53}
    result = arm.handle_trigger(trigger)
    fast = _fast_contain_record(arm, result["action_id"])

    undo_result = arm.undo(fast["action_id"])

    assert undo_result["status"] == "undone"
    assert undo_result["undo_results"] == [{"action": "freeze_process", "status": "reversed"}]
    assert ("unfreeze_process", ("airdr-target", 53)) in controller.calls
    assert arm.store.get(fast["action_id"])["status"] == "undone"


def test_undo_reports_a_terminated_fallback_honestly_as_not_reversible(arm, controller):
    controller.freeze_succeeds = False
    trigger = {"host": "airdr-target", "entity": "fc5", "risk_tier": "critical", "process_id": 54}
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
    trigger = {"host": "airdr-target", "entity": "fc10", "risk_tier": "critical", "process_id": 58}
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
        "process_id": 59,
        "trigger_timestamp": "2026-11-16T00:00:00+00:00",
    }
    arm.handle_trigger(trigger)
    arm.handle_trigger(dict(trigger))  # identical payload, redelivered

    assert controller.calls == [("freeze_process", ("airdr-target", 59))]  # exactly once
    assert len(arm.store.all()) == 2  # still just the one pair, not two pairs
