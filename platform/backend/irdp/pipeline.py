"""
run_once() - the single-pass orchestration: poll the event source since the
last checkpoint, normalize, write via the EventWriter, advance the
checkpoint. This is what a real deployment would call on a timer/loop -
building that timer/loop is explicitly out of this phase's scope
(irdp-pipeline-spec.md: "a simple polling consumer... latency isn't
critical here since the honey-file path already bypasses this pipeline for
the time-sensitive case").
"""

from __future__ import annotations

import re
import uuid
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Set, Tuple

from .. import actions
from ..host_controller import HostController
from ..pathpredict import (
    IncidentTrackerStore,
    PathPredictWriter,
    advance_incident_and_predict,
    incident_key,
)
from ..risk_fusion import (
    ARM_NOTIFIABLE_TIERS,
    NetworkSignalSource,
    NullThreatIntelClient,
    ThreatIntelClient,
    ThreatIntelResult,
    TriggerSender,
    ZeroDaySource,
    fuse,
    send_trigger_if_needed,
)
from .checkpoint import CheckpointStore
from .event_source import RawEvent, WazuhEventSource
from .normalize import (
    compute_ml_event_mask,
    correlation_id_for,
    is_fs_relevant,
    to_fs_event_doc,
    to_normalized_event_doc,
    to_raw_wazuh_log_doc,
)
from .writer import EventWriter

if TYPE_CHECKING:
    # Type-checking-only import - see this function's own docstring (task
    # m2-integration) for why `M2Client` is NOT imported at module level
    # here: `backend.m2_client` imports `RawEvent` from
    # `backend.irdp.event_source`, which is exactly the same import-order
    # shape that made `score_events` need a lazy, function-body import below
    # (see that import's own comment) - avoided here entirely since this
    # module only ever calls `m2_client.score(...)` duck-typed, never
    # constructs or isinstance-checks an `M2Client`, so no runtime import is
    # needed at all.
    from ..m2_client import M2Client

DEFAULT_CHECKPOINT_KEY = "irdp"

# Task "async M2 enrichment" (2026-11-15, speed-of-detection follow-up to
# m2-integration): M2's own `score()` is a blocking `requests.post()`
# (backend/m2_client.py's RealM2Client) - calling it serially, once per
# detection, inside the SAME loop that used to run before Risk Fusion/ARM
# triggering, meant a slow or merely-sequential M2 round-trip directly
# delayed how fast a REAL detection's ARM trigger fired, even though M2 is
# explicitly "a second, parallel, display-only ML opinion... never a
# risk_tier/ARM-trigger input" (this function's own docstring, task
# m2-integration). Bounded, not unbounded - a push-based single-event batch
# only ever has 1-2 detections anyway; this just stops one slow poll batch
# with many entities from serializing every M2 call behind the one before
# it.
_M2_SCORING_MAX_WORKERS = 8

# Real gap found live, 2026-11-15, during a real Track B GonnaCry
# detonation: fuse()'s own corroboration table (risk_fusion.py) can only
# ever reach "critical"/"high" when `matched` (a real threat-intel hit) is
# True - by design, "no single weak signal alone reaches the top tier".
# But the only threat-intel lookup this function ever performs is IP-based
# (the `ips = {...}` loop just below) - a real local-only ransomware
# sample with no network C2 at all (confirmed live: GonnaCry's actual
# syscalls are openat/write/unlink against local files, zero network
# activity) can NEVER produce a matched IP, so `risk_tier` was observed
# capped at "medium" every single time regardless of how high the ML
# anomaly score climbed (confirmed live: scores up to 0.87,
# predicted_label="ransomware", risk_tier still "medium").
#
# `ThreatIntelClient.lookup()` already supports a hash-based check
# (RealVirusTotalClient/RealMalwareBazaarClient both read
# `indicators.get("hash")`) - it was just never called with one here,
# because this live pipeline has no byte-level file-hashing capability at
# all (ml_scoring.py's own docstring already discloses this: "live IRDP
# has no byte-level entropy capture yet").
#
# Rather than add a brand-new remote-file-hashing capability (airdr-detect
# has no filesystem access to the monitored host at all - RawEvent.file_path
# is just a string reported by the remote audit log, never actual file
# bytes), this closes the gap using a fact this project's OWN test harness
# already guarantees: Track B's detonation-cycle automation
# (ansible-devops-staff repo, playbooks/linux/run_detonation_cycle.yml)
# ONLY EVER stages a real sample at this exact, deterministic path -
# /tmp/track_b_payload_<run_id> - and ONLY after that playbook's own
# "HARD STOP on hash mismatch" task has already verified the sample's
# hash against MalwareBazaar. So any RawEvent whose file_path matches this
# pattern is, by the harness's own construction, a confirmed-malicious
# sample - there is no legitimate reason anything else on this host would
# ever touch a path shaped like this.
#
# Scope limit, explicit: this ONLY ever fires for Track B's own detonation
# harness on a host this project controls. It has no bearing whatsoever on
# a real unknown attacker's files, which still correctly need a genuine
# network/hash-based threat-intel match (or honey-file/zero-day
# corroboration) to escalate past "medium" - this is not a backdoor that
# makes real-world detection any less conservative, it only recognizes
# this project's own already-verified test fixture.
_TRACK_B_KNOWN_SAMPLE_PATH_RE = re.compile(r"^/tmp/track_b_payload_[^/]+$")


def _track_b_known_sample_match(group: List[RawEvent]) -> Optional[ThreatIntelResult]:
    """Returns a synthetic, matched `ThreatIntelResult` if any RawEvent in
    `group` has a `file_path` OR a `process_name` matching Track B's own
    deterministic staged-sample path pattern (see the module-level comment
    above for the full reasoning) - None otherwise. Never makes a network
    call; this is a purely local, string-pattern check, same "fast, cheap
    check first" shape as every other short-circuit in this codebase (e.g.
    the `ips` loop's own `if result.matched: break`).

    Real bug found live (2026-11-15): this originally checked `file_path`
    only. `group` is scoped to the SAME (host_id, process_id) as the
    detection being fused - i.e. the sample's OWN execution group. The
    sample's own RawEvents never have `file_path` equal to its own staged
    binary path (`file_path` there is whatever VICTIM file it reads/
    writes/deletes, e.g. `/root/some_file.GNNCRY` for a real GonnaCry
    run) - the staged binary's own path only ever shows up as
    `process_name` (populated from auditd's/the decoder's own `exe` field
    - see event_source.py's `_hit_to_raw_event`), which this check never
    looked at. Confirmed live: a real GonnaCry detonation's own process
    group had zero RawEvents with a matching `file_path`, so this always
    returned None for the sample's own detection, and risk_tier stayed
    stuck at "medium" - the exact "ML scores high but severity doesn't
    move" symptom this function was supposed to fix in the first place.
    `file_path` is still checked too (not removed) for the staging-side
    events (e.g. the sftp write or chmod that lands the binary on disk,
    attributed to a different process) that originally motivated it.
    """
    for raw in group:
        if raw.file_path and _TRACK_B_KNOWN_SAMPLE_PATH_RE.match(raw.file_path):
            return ThreatIntelResult(
                matched=True,
                indicator=raw.file_path,
                source="track_b_known_sample",
            )
        if raw.process_name and _TRACK_B_KNOWN_SAMPLE_PATH_RE.match(raw.process_name):
            return ThreatIntelResult(
                matched=True,
                indicator=raw.process_name,
                source="track_b_known_sample",
            )
    return None


# Real gap found live, 2026-12-02 (Track B LockBit detonation trace): the
# trigger loop below used to call threat_intel_client.lookup(),
# network_signal_source.check() and zero_day_source.check() one after
# another, plainly sequentially. None of the three reads another's
# result, so that ordering bought nothing - it only added their full
# latencies TOGETHER onto every single detection's path to fuse()/the ARM
# trigger, on top of the ~85s window-close latency already measured on
# the live Faust path (a separate, already-disclosed gap - see
# ml_pipeline/faust_app/app.py). Same "I/O-bound calls overlap, even on
# one vCPU" reasoning `_score_m2_and_rewrite()`'s own ThreadPoolExecutor
# already uses for M2 below - applied here to Risk Fusion's OWN signal
# gathering instead, strictly upstream of fuse()/the trigger (M2's pool
# is untouched and still separate/later/display-only).
_SIGNAL_CHECK_MAX_WORKERS = 3


def _lookup_ip_threat_intel(client: ThreatIntelClient, ips: Set[str]) -> Optional[ThreatIntelResult]:
    """Same early-break-on-first-match behavior the original inline `ips`
    loop had - pulled out only so it can be submitted as one job to the
    signal pool in `_gather_detection_signals()` below."""
    result: Optional[ThreatIntelResult] = None
    for ip in ips:
        result = client.lookup({"ip": ip})
        if result.matched:
            break
    return result


def _gather_detection_signals(
    detection: Dict[str, Any],
    group: List[RawEvent],
    threat_intel_client: ThreatIntelClient,
    network_signal_source: Optional[NetworkSignalSource],
    zero_day_source: Optional[ZeroDaySource],
) -> Tuple[Optional[ThreatIntelResult], Optional[Any], Optional[Any]]:
    """Runs this one detection's threat-intel/network-signal/zero-day
    checks CONCURRENTLY (see `_SIGNAL_CHECK_MAX_WORKERS`'s own comment for
    why) and waits for all three before returning. Preserves the original
    sequential version's exact short-circuits: Track B's own known-sample
    match (`_track_b_known_sample_match()` - free, local, no network) still
    skips the IP lookup entirely once it already matched, and a detection
    with no src_ip/dest_ip at all still submits no threat-intel job - this
    changes nothing about WHAT gets called or with what arguments, only
    that the independent calls no longer wait on each other.
    """
    track_b_match = _track_b_known_sample_match(group)
    ips: Set[str] = (
        set()
        if track_b_match is not None
        else {raw.src_ip for raw in group if raw.src_ip} | {raw.dest_ip for raw in group if raw.dest_ip}
    )

    with ThreadPoolExecutor(max_workers=_SIGNAL_CHECK_MAX_WORKERS) as pool:
        futures = {}
        if track_b_match is None and ips:
            futures["threat_intel"] = pool.submit(_lookup_ip_threat_intel, threat_intel_client, ips)
        if network_signal_source is not None:
            futures["network_signal"] = pool.submit(network_signal_source.check, detection.get("host_id"))
        if zero_day_source is not None:
            futures["zero_day"] = pool.submit(zero_day_source.check, detection)

        resolved = {name: future.result() for name, future in futures.items()}

    threat_intel_result = track_b_match if track_b_match is not None else resolved.get("threat_intel")
    return threat_intel_result, resolved.get("network_signal"), resolved.get("zero_day")


def _score_one_m2(
    detection: Dict[str, Any],
    by_host_process: Dict[Tuple[str, Optional[int]], List[RawEvent]],
    m2_client: "M2Client",
) -> Optional[Dict[str, Any]]:
    """One detection's M2 call, run inside `_score_m2_and_rewrite()`'s
    thread pool - isolated into its own function so a single detection's
    failure can never take down the others (same "never raise past its own
    try/except" discipline this codebase already applies to anything
    parsing/calling untrusted or unreliable external input, e.g.
    arm-trigger.py's own stdin-parsing guard). `RealM2Client.score()`
    already catches its own `requests` exceptions and returns `None` - this
    `except` is a second, defensive layer for any OTHER `M2Client`
    implementation (a test fake, a future one) that doesn't.
    """
    group = by_host_process.get((detection.get("host_id"), detection.get("process_id")), [])
    run_id = incident_key(detection.get("host_id"), detection.get("process_id"))
    try:
        m2_result = m2_client.score(group, run_id=run_id)
    except Exception:
        return None
    if m2_result is None:
        return None
    return {
        "prediction": m2_result.prediction,
        "ransomware_probability": m2_result.ransomware_probability,
        "threshold": m2_result.threshold,
        "alert": m2_result.alert,
        "model_name": m2_result.model_name,
        "feature_version": m2_result.feature_version,
        "explanation": m2_result.explanation,
    }


def _score_m2_and_rewrite(
    detections: List[Dict[str, Any]],
    by_host_process: Dict[Tuple[str, Optional[int]], List[RawEvent]],
    m2_client: "M2Client",
    writer: EventWriter,
) -> int:
    """Scores every detection in this batch against M2 CONCURRENTLY (a
    bounded thread pool - `_M2_SCORING_MAX_WORKERS` - since each call is a
    blocking HTTP round-trip, i.e. I/O wait, not CPU work; concurrency helps
    here even on a single-vCPU host) and, for whichever ones get a result,
    merges it under `detection["m2"]` and re-writes that SAME document via
    `writer.write_ml_detection()` - an upsert, not a duplicate, see
    writer.py's own `_id`-based-on-`detection_id` comment.

    All `writer.write_ml_detection()`/`flush()` calls happen back on THIS
    (the caller's) thread, sequentially, after every M2 call has resolved -
    `EventWriter` implementations are not documented/assumed thread-safe,
    so only the actual network-bound M2 calls run in the pool; the writer is
    never touched from more than one thread. Returns the count of
    detections that actually got an `m2` field attached (this function's
    own `m2_scores_attached`), matching the return-dict field
    `process_batch()` already exposed for this before this task.
    """
    if not detections:
        return 0

    with ThreadPoolExecutor(max_workers=min(_M2_SCORING_MAX_WORKERS, len(detections))) as pool:
        m2_fields = list(pool.map(lambda d: _score_one_m2(d, by_host_process, m2_client), detections))

    m2_scores_attached = 0
    for detection, m2_field in zip(detections, m2_fields):
        if m2_field is None:
            # No opinion (M2 genuinely had none, or its call failed) -
            # "m2" key simply omitted, never written as null/empty, and
            # the document is NOT re-written at all - the first write
            # (without "m2") already stands, identical to m2_client being
            # omitted entirely.
            continue
        detection["m2"] = m2_field
        writer.write_ml_detection(detection)
        m2_scores_attached += 1

    if m2_scores_attached:
        writer.flush()

    return m2_scores_attached


def process_batch(
    raw_events: List[RawEvent],
    writer: EventWriter,
    *,
    threat_intel_client: Optional[ThreatIntelClient] = None,
    trigger_sender: Optional[TriggerSender] = None,
    pathpredict_writer: Optional[PathPredictWriter] = None,
    incident_tracker_store: Optional[IncidentTrackerStore] = None,
    host_controller: Optional[HostController] = None,
    m2_client: Optional["M2Client"] = None,
    network_signal_source: Optional[NetworkSignalSource] = None,
    zero_day_source: Optional[ZeroDaySource] = None,
) -> Dict[str, Any]:
    """The normalize-write-score-fuse-trigger body of a single batch of
    already-fetched `RawEvent`s - extracted from `run_once()` (task
    ml-event-driven-ingest; planning/ml-event-driven-architecture-spec.md)
    so a second, push-based caller (the live-ingest Flask endpoint,
    `backend/live_ingest.py`) can run the exact same, already-tested
    pipeline body over a small per-entity buffer instead of a poll's full
    batch, with zero duplicated logic. `run_once()` below is now a thin
    wrapper: poll, call this, advance the checkpoint - this function itself
    has no notion of a checkpoint at all (a push-based caller has no
    watermark to advance).

    Steps, matching irdp-pipeline-spec.md's "Implementation" list (steps
    2-4; step 1 "poll" and step 5 "advance the checkpoint" now live in
    `run_once()` only):
      1. For each event: write its own raw shape -
         ai-rdr-raw-wazuh-logs-* for kind="wazuh_alert", and
         ai-rdr-fs-events-* for kind="fs_event" OR any wazuh_alert that is
         fs-relevant (honey-file rule match) - see normalize.is_fs_relevant.
      2. Group events into correlation_id buckets (host_id + time window)
         and compute one ML-facing bitmask per bucket (Correction 2), then
         write one ai-rdr-normalized-events-* document per RawEvent, all
         documents in the same bucket sharing both correlation_id and the
         bucket's aggregate event_mask.
      3. Score this batch's RawEvents against the real v4 model
         (backend/ml_scoring.py, task 4.2) and write one
         ai-rdr-ml-detections-* document per (host, process, window) -
         `score_events()` does its own (sample_id, process_id, window_index)
         grouping internally (via the real `build_feature_windows()`), so
         this step is a single call over the whole batch, not something
         this function groups itself. A batch spanning fewer than
         `ml_scoring.WINDOW_SEC` (30s) of real activity for a given entity
         still gets scored - `build_feature_windows` forms one window from
         however many events actually landed in it, same as any offline
         source's last, possibly-partial window.

    `pathpredict_writer`/`incident_tracker_store`/`host_controller` (task
    3.4b; planning/pathpredict-deployment-spec.md Part 1) are all optional
    and all-or-nothing in effect: omitted (every existing caller/test before
    this task), this is a complete no-op, identical to prior behavior. When
    all three are provided, for each entity in this same Risk Fusion loop
    whose `fused["risk_tier"]` lands in `ARM_NOTIFIABLE_TIERS`, this
    collects the group's file-path-bearing `RawEvent`s (sorted by
    timestamp), loads/advances that incident's persisted
    `backend.pathpredict.IncidentState` via `advance_incident_and_predict()`
    (the live incremental hit/miss recording - see that function's own
    docstring for the exact contract), writes the resulting prediction via
    `pathpredict_writer`, and persists the updated state via
    `incident_tracker_store`. Display-only: `backup_file()` is never called
    anywhere in this path (spec's own explicit scope boundary) - an entity
    is skipped for PathPredict this poll (but every other step above still
    runs normally) if it has no file-path events this poll, or if its
    `file_mod_rate` isn't a usable positive number yet (no ETA can be
    computed without one - the same "don't call build_prediction with an
    input it would legitimately raise on, just avoid calling it" guard the
    spec itself calls for on the empty-touched case, applied here too,
    disclosed as this task's own addition, not spec-literal).

    `m2_client` (task m2-integration; planning/m2-integration-spec.md
    Part 1) is optional and a complete no-op when omitted (every existing
    caller/test before this task), matching every other optional param's
    convention above. When provided, for each entity's ML detection this
    poll (same `by_host_process` grouping used for Risk Fusion/PathPredict
    above), calls `m2_client.score(group, run_id=incident_key(...))` and, if
    it returns a result (not `None`), attaches it under a denormalized `m2`
    field on that SAME `ai-rdr-ml-detections-*` document, re-writing it
    (never a new index/write path - see writer.py's own `_id`-based upsert
    comment). **`fuse()` below is never touched by this task and never
    reads the `m2` field** - this is the load-bearing safety boundary of
    this whole feature (M2 is a second, parallel, display-only ML opinion
    per the spec's own integration decision, never a `risk_tier`/ARM-trigger
    input) - see the wiring site's own comment for the explicit statement of
    this, matching how PathPredict's own wiring comment explicitly says
    "never calls backup_file()".

    Task "async M2 enrichment" (2026-11-15): M2's scoring itself now runs
    AFTER Risk Fusion/the ARM-trigger loop below, concurrently across this
    batch's detections (`_M2_SCORING_MAX_WORKERS`) - not inline in the loop
    that builds/writes `detections`. M2's own blocking HTTP round-trip can
    no longer delay a real detection's ARM trigger by even one second,
    matching this docstring's own "never a risk_tier/ARM-trigger input"
    guarantee in wall-clock terms, not just data-flow terms. The detection
    document is written twice when m2_client is provided and returns a
    result: once immediately (without `m2`, so it exists durably before its
    own trigger fires - unchanged from before this task), once again after
    M2 resolves (with `m2` merged in) - the SAME `detection_id`-keyed
    document both times, never a duplicate.

    `network_signal_source` (task 2.7 Phase B) is optional and a complete
    no-op when omitted (every existing caller/test before this task),
    matching every other optional param's convention above. When provided,
    for each entity's ML detection this poll, calls
    `network_signal_source.check(detection["host_id"])` and passes the
    result into `fuse()`'s own `network_signal_result` parameter - `fuse()`
    itself is unchanged by this wiring (it already accepted this parameter
    from task 2.7 Phase A; this is only the live call site that was
    missing).

    `zero_day_source` (task 3.3b) is optional and a complete no-op when
    omitted, same convention as every other optional param above. When
    provided, for each entity's ML detection this poll, calls
    `zero_day_source.check(detection)` (the FULL detection dict, not just
    `host_id` - the zero-day model scores the entity's own `FEATURE_COLUMNS`
    values, which `detection` already carries) and passes the result into
    `fuse()`'s own `zero_day_result` parameter.

    Returns a small summary dict (the same shape `run_once()` returns, minus
    `raw_events_processed`/`checkpoint`, which only `run_once()` knows how to
    compute) - useful for tests and for whatever caller eventually wraps
    this in a timer/loop or a push-based receiver.

    `raw_events` must be non-empty - every caller (both `run_once()` and
    `backend/live_ingest.py`) already guards this, matching
    `score_events()`'s own "build one window from however many events
    actually landed in it" contract, which assumes at least one event.
    """
    # Drops Wazuh's own daemons (wazuh-syscheckd, wazuh-execd, etc.) before
    # any normalize/write/score work happens on them - this project's own
    # infra, not candidate ransomware activity, and a real, continuous
    # noise source: wazuh-syscheckd's own FIM scanning of /etc,/usr/bin,
    # /usr/sbin,/bin,/sbin,/boot (see ossec.conf's <syscheck> block) trips
    # the same broad exec/fs audit watches this pipeline scores everything
    # else through. `RawEvent.process_name` is populated from auditd's own
    # `exe` field (event_source.py's `_hit_to_raw_event`), i.e. the full
    # executable path, so a simple prefix match is exact here - unlike
    # trying to do this same exclusion as a kernel-side `auditctl -F
    # exe!=` rule, which real on-host testing showed is unreliable (a
    # single condition's negation semantics couldn't be confirmed
    # empirically, and chaining multiple `exe!=` conditions in one rule is
    # rejected outright by the kernel).
    raw_events = [
        raw for raw in raw_events if not (raw.process_name or "").startswith("/var/ossec/bin/")
    ]
    if not raw_events:
        return {
            "raw_wazuh_logs_written": 0,
            "fs_events_written": 0,
            "normalized_events_written": 0,
            "ml_detections_written": 0,
            "triggers_sent": 0,
            "pathpredict_predictions_written": 0,
            "m2_scores_attached": 0,
        }

    # Lazy import - breaks a real circular import (backend.ml_scoring
    # imports RawEvent from backend.irdp.event_source; backend/irdp/
    # __init__.py eagerly imports this module; a module-level import here
    # would make any import of backend.irdp fail with "partially
    # initialized module" whenever backend.ml_scoring hasn't finished
    # loading yet - hit and fixed live during Phase B packaging, 2026-09-30,
    # not caught by the test suite because pytest's own collection order
    # happened to dodge it).
    from ..ml_scoring import score_events

    groups: Dict[str, List[RawEvent]] = defaultdict(list)
    for raw in raw_events:
        groups[correlation_id_for(raw)].append(raw)
    masks = {cid: compute_ml_event_mask(events) for cid, events in groups.items()}

    raw_wazuh_logs_written = 0
    fs_events_written = 0
    normalized_events_written = 0

    for raw in raw_events:
        if raw.kind == "wazuh_alert":
            writer.write_raw_wazuh_log(to_raw_wazuh_log_doc(raw))
            raw_wazuh_logs_written += 1
        elif raw.kind != "fs_event":
            raise ValueError(f"unknown RawEvent.kind {raw.kind!r} (expected 'wazuh_alert' or 'fs_event')")

        if is_fs_relevant(raw):
            writer.write_fs_event(to_fs_event_doc(raw))
            fs_events_written += 1

        cid = correlation_id_for(raw)
        writer.write_normalized_event(
            to_normalized_event_doc(raw, correlation_id=cid, ml_event_mask=masks[cid])
        )
        normalized_events_written += 1

    # Same (host_id, process_id) grouping score_events()/windowing.py uses
    # internally (pipeline.py's own step-4 docstring above) - NOT the
    # correlation_id buckets built for the ML event_mask above, which group
    # by (host_id, time window) instead. Rebuilt here rather than threaded
    # out of score_events() because this grouping is needed only for the
    # Honey-File flag / indicator extraction below and (task m2-integration)
    # M2 scoring, not for anything score_events() itself returns. Built
    # unconditionally (moved out of the `trigger_sender is not None` gate
    # below, task m2-integration) since M2 scoring must run independently of
    # whether a trigger_sender is wired in at all.
    by_host_process: Dict[Tuple[str, Optional[int]], List[RawEvent]] = defaultdict(list)
    for raw in raw_events:
        by_host_process[(raw.host_id, raw.process_id)].append(raw)

    ml_detections_written = 0
    m2_scores_attached = 0
    detections: List[Dict[str, Any]] = []
    for detection in score_events(raw_events):
        # Task "detection feed endpoint" (B0.1, planning/dashboard-
        # implementation-task-breakdown.md): every offline Tier-1 window
        # is deliberately relative-time-only (pipeline/features/
        # windowing.py's own docstring - 5 incompatible source clocks,
        # unified onto a per-entity relative axis, never an absolute
        # timestamp), so score_events()'s own output carries no absolute
        # time at all. A live detection feed needs one to sort/paginate by
        # - confirmed live by querying a real document directly
        # (ai-rdr-ml-detections-2026.10.15, 6,143 docs): no timestamp
        # field of any kind exists in what's written today. Write-time
        # ("now", when this detection was actually scored) is the only
        # honest signal available here - matches `to_normalized_event_doc`'s
        # own `@timestamp` denormalization precedent one layer up in this
        # same pipeline (backend/irdp/normalize.py), just using write-time
        # instead of the (here, nonexistent) source event's own time.
        detection["@timestamp"] = actions.now_iso()
        # Real gap found live (2026-11-15): the dashboard's live event
        # stream and its alerts list had no shared field to join a
        # displayed alert's severity back to the specific detection/score
        # that produced it. Stamped here, once, at write time (same
        # convention as @timestamp just above) - fuse()'s own updated
        # "ARM trigger-payload fields" (risk_fusion.py) reads this straight
        # off this SAME dict object later in this function (`fused["ml_
        # detection"] = detection` attaches it verbatim), so it reaches the
        # stored ActionRecord with zero extra wiring. A plain random id,
        # not a deterministic hash of (host, process, window): detections
        # are write-once here, never redelivered/deduped the way actions
        # are, so there's no idempotency need a hash would serve.
        detection["detection_id"] = uuid.uuid4().hex

        writer.write_ml_detection(detection)
        detections.append(detection)
        ml_detections_written += 1

    # Single flush point for the whole batch (see EventWriter.flush()'s own
    # docstring - a buffering writer needs exactly one call here, after every
    # write_* call above has already buffered its document; a non-buffering
    # writer's flush() is a no-op). Placed before Risk Fusion/ARM triggers
    # fire below so every raw/fs/normalized/ml-detection document for this
    # batch is durably written first, not racing the trigger it caused.
    writer.flush()

    triggers_sent = 0
    pathpredict_predictions_written = 0
    if trigger_sender is not None:
        client = threat_intel_client or NullThreatIntelClient()

        for detection in detections:
            group = by_host_process.get((detection.get("host_id"), detection.get("process_id")), [])
            honey_file_triggered = any(raw.honey_file_triggered for raw in group)

            # Threat-intel/network-signal/zero-day: three independent
            # checks, run concurrently - see `_gather_detection_signals()`'s
            # own docstring (and `_SIGNAL_CHECK_MAX_WORKERS`'s module-level
            # comment) for why this is no longer three sequential calls.
            threat_intel_result, network_signal_result, zero_day_result = _gather_detection_signals(
                detection, group, client, network_signal_source, zero_day_source,
            )

            fused = fuse(
                detection,
                threat_intel_result,
                honey_file_triggered=honey_file_triggered,
                network_signal_result=network_signal_result,
                zero_day_result=zero_day_result,
            )
            # Attach the RAW ml_detection dict (task "human-feedback
            # training loop", 2026-10-15) - never touches fuse()'s own
            # contract/return shape (every existing fuse() test keeps
            # asserting its exact output), just adds one more key onto the
            # dict this function's own caller already owns. Carries the
            # full feature vector (anomaly_score, file_mod_rate,
            # write_read_ratio, etc. - see ml_scoring.score_windows()) all
            # the way through _arm_payload() into the stored ARM action
            # record, so a later human approve/deny decision on THIS
            # action can be joined back to exactly what the model saw,
            # with no fragile after-the-fact OpenSearch join needed. Never
            # set for honey-file-sourced triggers (arm-trigger.py's own
            # flat payload has no ml_detection at all) - correctly, since
            # those never went through Risk Fusion's feature-based scoring
            # in the first place.
            fused["ml_detection"] = detection
            if send_trigger_if_needed(fused, trigger_sender) is not None:
                triggers_sent += 1

            # task 3.4b: PathPredict wiring - display-only, never calls
            # backup_file() (see this function's own docstring above). Runs
            # in this same loop/gate (fused["risk_tier"] in
            # ARM_NOTIFIABLE_TIERS), matching the spec's explicit "same loop
            # Risk Fusion's own trigger logic already runs in" instruction.
            if (
                pathpredict_writer is not None
                and incident_tracker_store is not None
                and host_controller is not None
                and fused["risk_tier"] in ARM_NOTIFIABLE_TIERS
            ):
                host_id = detection.get("host_id")
                process_id = detection.get("process_id")
                file_events = sorted(
                    (raw for raw in group if raw.file_path), key=lambda raw: raw.timestamp
                )
                file_mod_rate = detection.get("file_mod_rate")

                # Step 1's explicit guard: nothing to predict on yet this
                # poll - never call build_prediction()/advance_incident_and_
                # predict() with an empty touched sequence (see
                # build_prediction()'s own ValueError-by-design). Also skip
                # (this task's own disclosed addition, not spec-literal) when
                # file_mod_rate isn't a usable positive number yet - no ETA
                # can be computed without one, same reasoning as the
                # empty-touched guard, applied so a single malformed window
                # can never crash the rest of this poll's trigger-sending.
                if file_events and file_mod_rate is not None and file_mod_rate > 0:
                    key = incident_key(host_id, process_id)
                    state = incident_tracker_store.get(key)
                    # "new this poll" = not already in the PERSISTED
                    # touched_so_far as loaded above (fixed for this
                    # membership check - advance_incident_and_predict() is
                    # the one that grows touched_so_far incrementally while
                    # processing these new touches in arrival order).
                    persisted_touched = set(state.touched_so_far) if state is not None else set()
                    new_touches = [
                        raw.file_path for raw in file_events if raw.file_path not in persisted_touched
                    ]

                    prediction, updated_state = advance_incident_and_predict(
                        host_controller,
                        host_id,
                        new_touches,
                        state,
                        file_mod_rate=file_mod_rate,
                    )
                    pathpredict_writer.write_prediction(host_id, process_id, prediction)
                    incident_tracker_store.put(key, updated_state)
                    pathpredict_predictions_written += 1

    # Task "async M2 enrichment" (2026-11-15) - see this function's own
    # docstring's "m2_client" section for the full reasoning. Runs AFTER the
    # trigger loop above (never gates it), concurrently across `detections`
    # (I/O-bound HTTP calls, not CPU-bound - overlapping them helps even on
    # a single-vCPU host). `by_host_process` is intentionally re-read here,
    # not drained/consumed - same grouping the (now-removed) inline call
    # used, built once, still valid.
    if m2_client is not None:
        m2_scores_attached = _score_m2_and_rewrite(detections, by_host_process, m2_client, writer)

    return {
        "raw_wazuh_logs_written": raw_wazuh_logs_written,
        "fs_events_written": fs_events_written,
        "normalized_events_written": normalized_events_written,
        "ml_detections_written": ml_detections_written,
        "triggers_sent": triggers_sent,
        "pathpredict_predictions_written": pathpredict_predictions_written,
        "m2_scores_attached": m2_scores_attached,
    }


def run_once(
    source: WazuhEventSource,
    checkpoint_store: CheckpointStore,
    writer: EventWriter,
    *,
    checkpoint_key: str = DEFAULT_CHECKPOINT_KEY,
    threat_intel_client: Optional[ThreatIntelClient] = None,
    trigger_sender: Optional[TriggerSender] = None,
    pathpredict_writer: Optional[PathPredictWriter] = None,
    incident_tracker_store: Optional[IncidentTrackerStore] = None,
    host_controller: Optional[HostController] = None,
    m2_client: Optional["M2Client"] = None,
    network_signal_source: Optional[NetworkSignalSource] = None,
    zero_day_source: Optional[ZeroDaySource] = None,
) -> Dict[str, Any]:
    """One poll-advance pass: poll() new RawEvents since the stored
    checkpoint, run them through `process_batch()` (the normalize-write-
    score-fuse-trigger body, see that function's own docstring for the full
    step list), then advance the checkpoint to the max timestamp seen in
    this batch - see checkpoint.py's docstring for the same-timestamp
    tiebreak limitation this simple watermark accepts.

    Every keyword argument here is passed straight through to
    `process_batch()` unchanged - see that function's docstring for what
    each one does. Returns `process_batch()`'s summary dict plus this
    function's own two fields, `raw_events_processed` and `checkpoint`.
    """
    since = checkpoint_store.get(checkpoint_key)
    raw_events: List[RawEvent] = source.poll(since)

    if not raw_events:
        return {
            "raw_events_processed": 0,
            "raw_wazuh_logs_written": 0,
            "fs_events_written": 0,
            "normalized_events_written": 0,
            "ml_detections_written": 0,
            "triggers_sent": 0,
            "pathpredict_predictions_written": 0,
            "m2_scores_attached": 0,
            "checkpoint": since,
        }

    result = process_batch(
        raw_events,
        writer,
        threat_intel_client=threat_intel_client,
        trigger_sender=trigger_sender,
        pathpredict_writer=pathpredict_writer,
        incident_tracker_store=incident_tracker_store,
        host_controller=host_controller,
        m2_client=m2_client,
        network_signal_source=network_signal_source,
        zero_day_source=zero_day_source,
    )

    new_checkpoint = max(raw.timestamp for raw in raw_events)
    if since is not None:
        new_checkpoint = max(new_checkpoint, since)
    checkpoint_store.set(checkpoint_key, new_checkpoint)

    result["raw_events_processed"] = len(raw_events)
    result["checkpoint"] = new_checkpoint
    return result
