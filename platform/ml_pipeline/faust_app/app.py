"""
Faust App + both agents (Tracks 3+4). See ml_pipeline/faust_app/__init__.py
for the module-level overview, the co-partitioning constraint, and the
RocksDB/clean-shutdown deployment note.
"""

from __future__ import annotations

import asyncio
import logging
import ipaddress
import os
import re
import time
from collections import defaultdict
from datetime import datetime, timezone
from functools import lru_cache
from typing import Any, Dict, List, Optional, Tuple

import aiohttp
import faust

from backend.irdp.event_source import RawEvent
from backend.ml_scoring import score_events
from backend.risk_fusion import BurstCorroborationResult, ThreatIntelClient, ThreatIntelResult, fuse, threat_intel_summary
from ml_pipeline.faust_app.faust_window_close_patch import apply_patch as _apply_faust_window_close_patch
from pipeline.features.event_categories import FILE_ACCESS, FILE_DELETE, FILE_MODIFY
from ml_pipeline.faust_app.records import (
    Detection,
    Entity,
    FalcoEvent,
    MlScore,
    ThreatIntel,
    WindowRange,
)
from ml_pipeline.worker.worker import build_threat_intel_client

logger = logging.getLogger(__name__)

# Must run before `entity_windows` (below) ever processes a real window -
# see faust_window_close_patch.py's own docstring for the real bug this
# fixes (a Table-wide last_closed_window scalar silently suppressing
# on_window_close/score_window for quieter partitions). Applied at import
# time, not inside a function, so it's in effect before the Faust worker's
# own background table-cleanup timer ever starts.
_apply_faust_window_close_patch()

# ---------------------------------------------------------------------------
# App + topics
# ---------------------------------------------------------------------------

KAFKA_BOOTSTRAP = os.environ.get("KAFKA_BOOTSTRAP", "localhost:9092")
# Which Falco field identifies the process. "proc.pid" (host PID namespace)
# on a real host. The Docker Compose lab watches a container, where
# containment runs inside the container's own PID namespace, so it sets
# this to "proc.vpid" (Falco adds it via append_output).
FALCO_PID_FIELD = os.environ.get("AIRDR_FALCO_PID_FIELD", "proc.pid")

# Kafka tuning section of the redesign plan doc's own "Consumer side -
# Faust/aiokafka" subsection - every value below is one of those named
# App() kwargs, not invented here.
app = faust.App(
    "airdr-faust",
    broker=f"kafka://{KAFKA_BOOTSTRAP}",
    broker_max_poll_records=500,
    stream_buffer_maxsize=4096,
    # Real incident, 2026-11-30: a research spike's Falco config change
    # (since reverted) flooded falco-events with an unrelated volume
    # spike. Faust's own watchdog ("Flight Recorder") flagged commit()
    # as hung mid-backlog-catch-up and crash-looped the container 38
    # times before it was noticed - the same underlying fragility as
    # the 2026-11-24 incident documented below (a slow synchronous call
    # blowing the session timeout and triggering a rebalance), just via
    # a different trigger this time: committing offsets for a large
    # backlog can itself take long enough to blow a 10s session timeout.
    # That earlier fix only moved the one slow call off the event loop;
    # it never widened the timeout itself, which is the real fix for
    # this whole failure *class* (anything that makes a poll/commit
    # cycle slow, not just the one call already fixed). Raised from
    # 10.0/3.0/2.0 with the Kafka-recommended ~1:3 heartbeat:session
    # ratio preserved - detection latency here is dominated by the 30s
    # window + 15s expiry, not this timeout, so the extra headroom costs
    # nothing in practice.
    broker_session_timeout=30.0,
    broker_heartbeat_interval=10.0,
    broker_commit_interval=5.0,
    producer_linger_ms=0,
    producer_acks=1,
    # Real bug found live 2026-11-18 (a real LockBit detonation): a
    # single noisy entity's window - stuck re-accumulating for several
    # minutes while the ingest agent crash-looped on the nanosecond-
    # timestamp bug above - grew past aiokafka's own default 1MB
    # max_request_size by the time it finally tried to publish, crashing
    # ProducerBuffer in an infinite retry loop (the oversized message is
    # the SAME one every restart recovers from the changelog, so a
    # container restart alone never clears it). Raised generously - this
    # is a security-event stream at ~11-100 ev/s ambient, not a
    # high-throughput pipeline where a larger max_request_size has a
    # real cost - and paired with a hard cap on events-per-window in
    # score_window() below so no single entity can grow unbounded again
    # regardless of this limit.
    producer_max_request_size=10_485_760,  # 10 MiB
    # Explicit, predictable path (default is id+hostname-derived, awkward
    # to target with a fixed volume mount) - entity_windows' RocksDB state
    # lives here. See module docstring's own clean-shutdown note: this is
    # exactly what needs to survive a container restart intact.
    datadir="/app/faust-data",
)

falco_topic = app.topic("falco-events", value_type=FalcoEvent)
detections_topic = app.topic("detections", value_type=Detection)

# Tumbling window size/expiry - redesign plan doc's Track 3 code sketch
# (`.tumbling(30, expires=60)`) and Kafka-tuning section's WINDOW_SEC
# agreement with backend/ml_scoring.py's own WINDOW_SEC. WINDOW_SIZE_SECONDS
# is the one coupled to ml_scoring.py's WINDOW_SEC (both 30) - expiry is a
# Faust-only cleanup-timing knob, free to tune independently.
#
# expires lowered 60 -> 15 (2026-11-19, live measurement): real detection
# latency observed at 1:30-2:00 end to end, matching exactly 30s window +
# 60s expiry + cleanup-poll slop, not a throughput issue (confirmed via
# `kafka-consumer-groups.sh --describe`: consumer lag was 0-1 across every
# partition at the time). Faster alerting is worth more than the lost
# tolerance for a very late-arriving event here - trade-off, not a bug fix.
#
# expires lowered again 15 -> 5 (2026-11-19, same session, latency
# investigation in docs/security/airdr-falco-kafka-faust-implementation-
# status-2026-11-19.md S7): real Falco->Kafka->Faust transport latency is
# sub-second (same consumer-lag evidence as above), so 15s was still
# almost entirely unused safety margin. 5s keeps a real margin over that
# sub-second transport latency while cutting worst-case end-to-end
# latency to ~35s (30s window + 5s expiry). WINDOW_SIZE_SECONDS itself is
# the next lever but is coupled to ml_scoring.py's own WINDOW_SEC/the v5
# model's trained feature window - NOT touched here, needs a model
# validation pass first (see that same doc section).
# 2026-11-29: temporarily lowered 30 -> 10 for one bounded live
# diagnostic test (see backend/ml_scoring.py's own WINDOW_SEC docstring
# for the full train/serve-skew disclosure this accepted for that one
# labeled run). That test is done and its result is documented
# (docs/security/airdr-current-architecture-*.docx) - reverted back to
# the model's actual trained window now that the comparison is in hand.
WINDOW_SIZE_SECONDS = 30
WINDOW_EXPIRES_SECONDS = 5

# Real bug found live 2026-11-18 (a real LockBit detonation): a single
# noisy entity's window - stuck re-accumulating for several minutes
# while the ingest agent crash-looped on the nanosecond-timestamp bug
# elsewhere in this file - grew large enough that its own Detection
# eventually exceeded the producer's max_request_size (raised above as
# the immediate unblock, but a ceiling alone just delays the same
# failure for an even noisier entity). This caps growth structurally:
# once a window already has this many events, `ingest()` below stops
# appending more for that key rather than letting it grow unbounded -
# score_window() still sees a real, if truncated, sample of the
# window's activity, which is what the ML model needs to flag it as
# anomalous in the first place. Generous relative to every real window
# observed this session (ambient activity is almost always n_events=1,
# even a deliberate burst test used only 4-50).
MAX_EVENTS_PER_WINDOW = 1000

# Faust-level ambient-process exclusion (2026-12-03, "investigate the
# Faust backlog" finding - a direct follow-up to the 2026-11-18 incident
# MAX_EVENTS_PER_WINDOW above fixes). Falco's own airdr_known_infra_proc
# rule-level macro (playbooks/ubuntu/deploy_falco_ransomware_rules_update.yml
# in infra/ansible-devops-staff) excludes a short list (wazuh-*/zeek/
# postgres/xtables-*) at the CAPTURE layer, for a different reason (reduce
# Falco's own ambient alert noise) - it does not include systemd, which is
# not noisy at the capture layer but IS the single highest-volume
# entity_windows key confirmed live: systemd (PID 4535 on airdr-target)
# never exits, so its (hostname, pid) key in this Table never ages out
# and gets a brand-new 30-second window scored by the real RF/XGBoost
# ensemble forever, for activity that is never going to be ransomware.
# Confirmed live (2026-12-03): with the Faust consumer group stuck
# behind a 627K+ message backlog on the entity-repartition topic (zero
# commits in 35+ minutes, CPU pegged near 100%), this is the filter that
# actually reduces PER-WINDOW SCORING VOLUME - MAX_EVENTS_PER_WINDOW only
# caps how big any one window gets, not how many windows get created and
# scored in the first place. Deliberately a short, evidence-driven list
# (not a guess at every long-lived daemon that might exist) - add
# another name here only on the same kind of live confirmation.
FAUST_LEVEL_AMBIENT_PROCESS_NAMES = frozenset({"systemd"})


# ---------------------------------------------------------------------------
# Falco rule vocabulary (Contract A: "rule" is one of exactly these 3
# strings) -> the auditd-syscall vocabulary backend/irdp/normalize.py's
# `_infer_tier1_event_type()` already understands, so score_window() can
# feed real RawEvents into the SAME classifier/windowing path the live-poll
# path already uses rather than inventing a parallel one.
# ---------------------------------------------------------------------------

RULE_SUSPICIOUS_DELETE = "AIRDR Suspicious file delete after a write open in the same process"
RULE_WRITE_OPEN = "AIRDR Any file write-open outside known-infra (broad, no path scoping)"
RULE_PROCESS_EXEC = "AIRDR Any new process execution outside known-infra (broad, no path scoping)"
# Added 2026-11-24 ("add real IOC extraction so M4 actually gets used"
# follow-on) - ansible-devops-staff's setup_airdr_falco_honeyfile_watch.yml
# deploys the matching Falco rule, scoped to /srv/finance/*, /srv/records/*
# (the same decoy paths setup_airdr_target.yml seeds). Carries forward the
# pre-redesign Wazuh rule 100100/100103 behavior (level 12, MITRE T1486) -
# see score_window()'s own docstring for how this rule's match gets routed
# to ARM's existing honeyfile special-case (select_playbook()/
# effective_risk_tier() in backend/arm.py), not reinvented here.
RULE_HONEYFILE_ACCESS = "AIRDR Honeyfile access"
# Added 2026-12-03 (ansible-devops-staff deploy_falco_ransomware_rules_update.yml):
# pure rename()/renameat()/renameat2() visibility. Its paths are in
# output_fields["evt.arg.oldpath"/"evt.arg.newpath"] - fd.name is empty for
# renames (Falco fills fd.* from an fd, a rename has none).
RULE_RENAME = "AIRDR Any file rename outside known-infra (broad, no path scoping)"

# RawEvent.auditd_syscall only understands read/write/rename/delete
# (backend/irdp/normalize.py's own _AUDITD_SYSCALL_TO_TIER1_EVENT_TYPE) -
# falls back to "write" for any rule string this map doesn't recognize
# (defensive, never crashes on an unexpected/future rule; disclosed, not
# silent - see _falco_event_to_raw_event()'s own docstring).
_RULE_TO_AUDITD_SYSCALL = {
    RULE_SUSPICIOUS_DELETE: "delete",
    RULE_WRITE_OPEN: "write",
    # The honeyfile rule itself matches open/unlink/rename in one
    # condition (no 1:1 syscall split in its own output_fields) - "write"
    # is the same safe fallback _RULE_TO_AUDITD_SYSCALL.get() already uses
    # for any unrecognized rule, listed explicitly here instead of relying
    # on that fallback so this mapping is visible at a glance rather than
    # implicit.
    RULE_HONEYFILE_ACCESS: "write",
    # Live finding 2026-12-03: before this entry the rename rule fell back
    # to "write" with file_path=None, so rename_rate was 0 and v5 scored a
    # real (frozen) LockBit 0.47-0.49 benign; mapped correctly the same
    # events score 0.71 (tests/test_faust_rename_mapping.py).
    RULE_RENAME: "rename",
}

_unknown_rules_logged: set = set()


def _parse_falco_time(ts: str) -> float:
    """Parses Contract A's `time` field (RFC3339, nanosecond-precision
    fractional seconds, e.g. "17:19:17.415869298Z") into epoch seconds.

    **Real bug found and fixed here** (confirmed directly against the
    installed faust-streaming==0.15.4 source,
    faust/tables/wrappers.py's `WindowWrapper.get_timestamp()`): that
    method's own string-timestamp path calls `faust.utils.iso8601.parse()`,
    whose hand-rolled regex parser passes the fractional-second digit
    string straight into `datetime(..., microsecond=...)` with NO
    truncation - for Falco's real 9-digit nanosecond fractions this raises
    `ValueError: microsecond must be in 0..999999, not 415869298` on every
    single event. This is exactly the kind of "library's own leniency can't
    be trusted, parse it yourself" bug this codebase's `_parse_ts` idiom
    already exists to fix elsewhere (see backend/ml_scoring.py's and
    ml_pipeline/aggregator/window_buffer.py's own `_parse_ts` docstrings) -
    same fix shape, applied here: truncate to microsecond (6-digit)
    precision before ever handing the string to a parser, rather than
    trusting either parser's leniency.

    This is why `score_window()`'s window is built with
    `.relative_to(_relative_falco_time)` instead of the redesign plan
    doc's own literal `.relative_to_field(FalcoEvent.time)` sketch - a
    plain field-descriptor hookup would route every event through the
    broken `iso8601.parse()` path above. Python's own
    `datetime.fromisoformat()` (used below) does not have this bug - it
    already truncates a >6-digit fractional-second string cleanly - so
    reusing it here (rather than yet another hand-rolled parser) is both
    correct and consistent with every other `_parse_ts` in this codebase.
    """
    s = ts.replace("Z", "+00:00")
    dot = s.find(".")
    if dot != -1:
        # Find where the fractional digits end (next '+'/'-' for the
        # offset, which RFC3339 always carries here since we just replaced
        # a bare "Z" above).
        end = dot + 1
        while end < len(s) and s[end].isdigit():
            end += 1
        # Real bug found live 2026-11-18 (a real LockBit detonation,
        # not a synthetic test): `[:6]` alone only TRUNCATES - it never
        # pads. A 5-digit fraction (e.g. ".40046", confirmed from this
        # exact sample's own traffic) is already <=6 chars, so slicing
        # left it untouched at 5 digits - still invalid for
        # datetime.fromisoformat() on Python 3.10, which accepts only
        # exactly 0, 3, or 6 fractional digits, not "anything up to 6".
        # Crashed the `ingest` agent repeatedly on the same message
        # (OneForOneSupervisor kept restarting it, redelivering the same
        # poison event), which is why a real sample's own traffic can
        # stall one Kafka partition's lag indefinitely while every other
        # partition keeps processing normally. Zero-pad before slicing so
        # every fractional-digit count (1-9) normalizes to exactly 6.
        frac = (s[dot + 1 : end] + "000000")[:6]
        s = s[: dot + 1] + frac + s[end:]
    return datetime.fromisoformat(s).timestamp()


def _relative_falco_time(event: Optional[Any] = None) -> float:
    """Callable form of `.relative_to_field(FalcoEvent.time)` - see
    `_parse_falco_time()`'s own docstring for why the literal field-based
    call isn't used. Mirrors `Table._relative_field()`'s own
    `field.getattr(event.value)` shape (faust/tables/base.py) exactly,
    just parsing the result through `_parse_falco_time()` instead of
    handing the raw string to faust's own broken `iso8601.parse()`."""
    if event is None:
        raise RuntimeError("Operation outside of stream iteration")
    return _parse_falco_time(event.value.time)


def _entity_key(event: FalcoEvent) -> Tuple[str, int]:
    """The ONE key function every co-partitioned stream/table in this app
    must use (see module docstring's "Co-partitioning constraint") -
    `(hostname, output_fields["proc.pid"])` per Contract A. `-1` is a
    defensive sentinel for the (not expected in practice - Contract A's own
    example always carries `proc.pid`) case where a Falco event is missing
    it entirely, so a malformed event still gets a stable, non-None key
    instead of crashing the whole consumer."""
    pid = event.output_fields.get(FALCO_PID_FIELD)
    return (event.hostname, int(pid) if pid is not None else -1)


def _entity_key_str(event: FalcoEvent) -> str:
    """`group_by()`'s own repartition channel needs a Kafka-message-key
    that's actually byte-serializable - confirmed live, passing
    `_entity_key`'s raw tuple straight through crashed every single
    event with `TypeError: a bytes-like object is required, not
    'tuple'` (faust/streams.py's `repartition()` -> `event.forward(...,
    key=new_key)` -> aiokafka's own key serializer). An in-process
    Python dict/Table key has no such constraint, so `_entity_key`
    itself stays a tuple for `entity_windows`'s own keying below -
    this wraps it only for the one call site that needs a string."""
    host, pid = _entity_key(event)
    return f"{host}:{pid}"


# ---------------------------------------------------------------------------
# Table (Track 3's windowing state) - built from the group_by-repartitioned
# stream below, keyed by `_entity_key` - see `ingest()`.
# ---------------------------------------------------------------------------

entity_windows = (
    app.Table(
        "entity-windows",
        default=list,
        on_window_close=lambda key, events: score_window(key, events),
    )
    .tumbling(WINDOW_SIZE_SECONDS, expires=WINDOW_EXPIRES_SECONDS)
    .relative_to(_relative_falco_time)
)


# ---------------------------------------------------------------------------
# Falco rule -> RawEvent mapping (reuses backend.irdp.event_source.RawEvent
# and backend.irdp.normalize's own syscall/mitre-technique classification
# hooks - never reimplements that classification).
# ---------------------------------------------------------------------------


def _falco_event_to_raw_event(event: FalcoEvent) -> RawEvent:
    """Maps one Contract-A `FalcoEvent` onto a `RawEvent`
    (backend/irdp/event_source.py) - the shape
    `backend.ml_scoring.score_events()` (and, underneath it,
    `backend.irdp.normalize._infer_tier1_event_type()`) already knows how
    to consume. Two real mapping decisions, both judgment calls (no SDD/
    contract pins these - disclosed here, not silently assumed):

      - `RULE_SUSPICIOUS_DELETE`/`RULE_WRITE_OPEN` -> `kind="fs_event"`
        with `auditd_syscall="delete"`/`"write"` respectively - these are
        genuinely file-system events, and `_infer_tier1_event_type()`
        already has a real delete/write mapping for exactly this via its
        `_AUDITD_SYSCALL_TO_TIER1_EVENT_TYPE` table.
      - `RULE_PROCESS_EXEC` -> `kind="wazuh_alert"` with
        `mitre_technique="T1059"` (not a `fs_event`/syscall at all - a
        process execution doesn't fit auditd's read/write/rename/delete
        vocabulary) - reuses `_infer_tier1_event_type()`'s own existing
        `mitre_technique.upper().startswith("T1059")` -> `"process_spawn"`
        hook rather than inventing a new classification path for this one
        rule.
      - `RULE_HONEYFILE_ACCESS` -> `kind="fs_event"` like the two above,
        PLUS `honey_file_triggered=True` - `RawEvent`'s own real,
        first-class field for exactly this (backend/irdp/event_source.py),
        already checked first in `_infer_tier1_event_type()`'s own gate
        and already read by `score_window()`'s `fuse()` call below. This
        is the ONE bit `score_window()` itself reads back out (see its own
        docstring) to stamp the trigger payload for ARM's existing
        honeyfile special-case - everything else about this event is
        otherwise handled exactly like `RULE_WRITE_OPEN`.

    Any OTHER rule string (not expected per Contract A's "exactly 3 (now
    4) strings" - defensive only) falls back to `kind="fs_event"`/
    `auditd_syscall="write"` rather than raising, consistent with this
    pipeline's existing degraded-mode discipline (never crash a whole
    window over one unrecognized record).
    """
    output_fields = event.output_fields or {}
    pid = output_fields.get(FALCO_PID_FIELD)
    process_id = int(pid) if pid is not None else None
    process_name = output_fields.get("proc.pname")

    if event.rule == RULE_PROCESS_EXEC:
        return RawEvent(
            kind="wazuh_alert",
            timestamp=event.time,
            host_id=event.hostname,
            process_id=process_id,
            process_name=process_name,
            mitre_technique="T1059",
            raw_message=event.output,
        )

    syscall = _RULE_TO_AUDITD_SYSCALL.get(event.rule)
    if syscall is None:
        # Still the safe "write" fallback, but no longer silent: a new rule
        # that nobody mapped is exactly how the rename rule went unseen.
        syscall = "write"
        if event.rule not in _unknown_rules_logged:
            _unknown_rules_logged.add(event.rule)
            logger.warning("Unmapped Falco rule %r - scored as auditd_syscall='write'", event.rule)
    file_path = output_fields.get("fd.name")
    if syscall == "rename":
        # The renamed-TO path carries the new (e.g. random ransomware)
        # extension that new_extension_rate/unique_extensions_touched read.
        file_path = output_fields.get("evt.arg.newpath") or file_path
    elif not file_path and event.rule == RULE_HONEYFILE_ACCESS:
        file_path = output_fields.get("evt.arg.newpath") or output_fields.get("evt.arg.oldpath")
    return RawEvent(
        kind="fs_event",
        timestamp=event.time,
        host_id=event.hostname,
        process_id=process_id,
        process_name=process_name,
        file_path=file_path,
        auditd_syscall=syscall,
        honey_file_triggered=(event.rule == RULE_HONEYFILE_ACCESS),
    )


@lru_cache(maxsize=1)
def _threat_intel_client() -> ThreatIntelClient:
    """Built once per process, same `lru_cache(maxsize=1)` convention
    `backend/ml_scoring.py`'s own `_load_models()` uses for its one
    process-lifetime singleton. Reuses `ml_pipeline.worker.worker`'s own
    `build_threat_intel_client()` directly (same env-var-driven
    VIRUSTOTAL_API_KEY/THREAT_INTEL_OPENSEARCH_* wiring that function
    already implements and already has its own tests -
    ml_pipeline/tests/test_worker_threat_intel.py) rather than duplicating
    that construction logic a second time in this module."""
    return build_threat_intel_client()


def _build_trigger_payload(fused: Dict[str, Any]) -> Dict[str, Any]:
    """Deliberately duplicates `backend.risk_fusion._arm_payload()`'s exact
    field whitelist, field-for-field, rather than importing that
    leading-underscore symbol across a module boundary - same "duplicate a
    small private helper instead of reaching for a non-exported symbol"
    convention `backend/ml_scoring.py`'s and `ml_pipeline/aggregator/
    window_buffer.py`'s own `_parse_ts` docstrings already establish for
    this codebase. Task instructions require this Faust path's
    `trigger_payload` to match `_arm_payload()`'s real output exactly (the
    same shape `ml_pipeline.worker.worker`'s `HttpTriggerSender` already
    POSTs today) - so this tracks that function field-for-field, not a
    reinterpretation of it; any future change to `_arm_payload()` should be
    mirrored here too.

    `source` is tagged `"faust_stream"` - a new, disclosed tag (the redesign
    plan doc doesn't pin a value), distinguishing this push path from
    `HttpTriggerSender`'s own `"irdp_poll"` tag and
    `InProcessTriggerSender`'s `"event_driven_push"` tag for dashboard/audit
    visibility. `ARM.handle_trigger()`'s dedupe logic treats any value other
    than `"event_driven_push"` identically (confirmed by reading
    `backend/arm.py` directly), so this choice has no behavioral effect on
    ARM's dedupe/rate-limiting - it's purely an audit-trail improvement.
    """
    payload: Dict[str, Any] = {
        "host": fused["host"],
        "entity": fused["entity"],
        "risk_tier": fused["risk_tier"],
        "signals": list(fused.get("arm_signals") or []),
    }
    if fused.get("process_id") is not None:
        payload["process_id"] = fused["process_id"]
    # process_name (2026-12-01 fix - real gap found live: dashboard honeyfile
    # alerts showed "Not captured" for every honeyfile touch, even ones with
    # a resolved PID). `fuse()` itself never extracts process_name from
    # ml_detection (only host_id/process_id/detection_id/anomaly_score - see
    # backend/risk_fusion.py's fuse()), so it's not on `fused` directly; this
    # callsite's own `ml_detection` dict (score_events()'s real output) is
    # the one place it actually lives. Mirrors ansible-devops-staff's
    # run_m3_watcher.py post_to_arm() fix - the honeyfile_triggered path from
    # M3 has no ml_detection at all, so ProcessActivityCell (dashboard/src/
    # components/Badges.tsx) now falls back to this exact top-level field
    # when ml_detection.process_name is absent. Added here too (not just
    # M3) so this path never silently regresses to the same gap if a future
    # change ever stops attaching the full ml_detection object.
    ml_detection = fused.get("ml_detection") or {}
    if ml_detection.get("process_name"):
        payload["process_name"] = ml_detection["process_name"]
    if fused.get("detection_id") is not None:
        payload["detection_id"] = fused["detection_id"]
    if fused.get("indicator"):
        payload["indicator"] = fused["indicator"]
    if fused.get("ml_detection") is not None:
        payload["ml_detection"] = fused["ml_detection"]
    if fused.get("threat_intel"):
        payload["threat_intel"] = fused["threat_intel"]
    # Added 2026-11-24 ("add real IOC extraction so M4 actually gets used"
    # follow-on) - NOT one of _arm_payload()'s own fields (fuse()'s own
    # `honey_file_triggered` kwarg only ever populates the dashboard's
    # display-only Honey-File signal slot, by that function's own
    # explicit docstring contract - it never reaches _arm_payload()'s
    # output either, in ANY existing caller, including the IRDP path).
    # ARM's select_playbook()/effective_risk_tier() (backend/arm.py) check
    # this exact top-level key, bypassing risk_tier entirely when set -
    # the same thing the pre-redesign Wazuh active-response hook achieved
    # via a separate, parallel POST straight to ARM
    # (setup_airdr_arm_active_response.yml), now done inline here instead
    # of a second out-of-band path. score_window() below sets
    # fused["honeyfile_triggered"] itself (not a fuse() output field) -
    # see that function's own docstring.
    if fused.get("honeyfile_triggered"):
        payload["honeyfile_triggered"] = True
    payload["source"] = "faust_stream"
    return payload


def _iso_millis(ts: float) -> str:
    """Millisecond-precision RFC3339 "Z" string, matching Contract B's own
    `window.start`/`window.end` example format exactly
    (`"2026-11-18T17:19:00.000Z"`)."""
    dt = datetime.fromtimestamp(ts, tz=timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


# ---------------------------------------------------------------------------
# Real IOC extraction (2026-11-24) - closes the gap score_window()'s own
# docstring used to disclose: Contract A's output_fields carries no
# dedicated ip/hash/domain field for any of the 3 Falco rules, so every
# ThreatIntelClient (M4 included, once wired in) was getting called with
# an empty indicators dict and could never produce a real verdict.
#
# No new Falco rule/eBPF capability needed - the data was already flowing
# through the pipeline unused: proc.cmdline/fd.name/proc.exe are free text
# that malware's own command lines routinely embed a real IOC in (a
# dropper's C2 IP/URL, a downloaded payload's hash passed as an argument,
# etc.) - the same thing a SOC analyst does by eyeballing a command line.
# This is pattern-matching over free text, not a guaranteed-structured
# field, so it's a best-effort enrichment, not a new source of truth -
# disclosed here and in score_window()'s own docstring below, same
# "honest about what this can and can't see" discipline that function's
# docstring already established for the lookup({}) call it replaces.
# ---------------------------------------------------------------------------

_IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b")
_SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
_MD5_RE = re.compile(r"\b[a-fA-F0-9]{32}\b")
# Domain from a URL only (bare hostnames in free text are too noisy/
# ambiguous to extract reliably without a URL scheme anchoring them).
_URL_DOMAIN_RE = re.compile(r"\bhttps?://([a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?(?:\.[a-zA-Z0-9-]+)+)")

# Fields to scan, in this exact order - same priority-by-likelihood
# reasoning as the ip->hash->domain extraction priority below (the
# fields most likely to carry a real IOC checked first), not that it
# changes correctness (every field is scanned regardless).
_INDICATOR_SOURCE_FIELDS = ("proc.cmdline", "fd.name", "proc.exe")


def _is_public_ip(ip_str: str) -> bool:
    """This homelab's own LAN (10.20.0.0/24) and every container's
    internal Docker network constantly appear in real cmdlines/paths
    (ARM's own trigger URL, Kafka's broker address, etc.) - none of those
    are real indicators, and sending them to a threat-intel provider on
    every single window would be pure noise (and, for a provider with
    rate limits like M4's own abuse.ch backing, wasted quota). Filters to
    globally-routable addresses only - the same judgment call a real
    analyst applies before ever looking an IP up."""
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified)


def _extract_indicators(events: List[FalcoEvent]) -> Dict[str, str]:
    """Scans this window's events for a real ip/hash/domain, checked in
    that exact priority order (matches `M4ThreatIntelClient.lookup()`'s
    own documented ip->hash->domain priority in `backend/risk_fusion.py`,
    so the first match found here is also the one that priority order
    would actually use). Stops at the first event/field that yields a
    match - a window with a real indicator almost always carries it on
    every event in that window anyway (same cmdline/file repeated across
    the burst), so scanning further adds cost without changing the
    result in practice. Returns `{}` if nothing matches, which every real
    `ThreatIntelClient` already short-circuits to `matched=False` with no
    network call (same disclosed "honest about nothing to check" case
    `score_window()`'s own docstring already covers for its previous
    `lookup({})` call)."""
    for event in events:
        output_fields = event.output_fields or {}
        text = " ".join(str(output_fields.get(f) or "") for f in _INDICATOR_SOURCE_FIELDS)
        if not text.strip():
            continue

        ip_match = _IPV4_RE.search(text)
        if ip_match and _is_public_ip(ip_match.group(0)):
            return {"ip": ip_match.group(0)}

        sha256_match = _SHA256_RE.search(text)
        if sha256_match:
            return {"hash": sha256_match.group(0)}

        md5_match = _MD5_RE.search(text)
        if md5_match:
            return {"hash": md5_match.group(0)}

        domain_match = _URL_DOMAIN_RE.search(text)
        if domain_match:
            host = domain_match.group(1)
            # A URL can embed a bare IP literal (http://1.2.3.4/x) - the
            # regex itself can't tell those apart from a real hostname
            # (both are dot-separated labels), so re-check here rather
            # than widen the regex into something unreadable. Already
            # covered by the ip branch above (including the private-IP
            # filter), so just skip it here rather than double-report.
            try:
                ipaddress.ip_address(host)
                continue
            except ValueError:
                pass
            return {"domain": host}

    return {}


# ---------------------------------------------------------------------------
# Host-level burst corroboration (task "investigate the ML burst-detection
# gap", 2026-11-24). Real, confirmed gap found live via the Atomic Red Team
# T1486 test: ml_scoring.py/pipeline/features/windowing.py score strictly
# per (host_id, process_id) - zero cross-process awareness anywhere in that
# path - so a per-process encryptor spreading its own file activity across
# many short-lived processes (the ART test's own shape, and -
# architecturally - DarkRadiation, a real bash-script-driven Linux
# ransomware family per that same investigation) never has any single
# window's own features cross the model's threshold, even though the HOST,
# taken as a whole, is being hit hard. See backend.risk_fusion.
# BurstCorroborationResult's own module-level comment for the full design
# and why this is a NEW additive corroboration signal, not a change to the
# model/features/per-process windowing itself (which stays byte-for-byte
# unchanged - this project's own real, proven LockBit detection is exactly
# matched to that per-process design and is not touched here).
# ---------------------------------------------------------------------------

#: Mirrors backend.ml_scoring's own _FILE_BEHAVIOR_MASK/
#: _has_file_behavior_signal() exactly - duplicated, not imported across
#: the module boundary, same "duplicate a small private helper instead of
#: reaching for a non-exported symbol" convention this file's own
#: _build_trigger_payload() docstring already establishes for
#: backend.risk_fusion._arm_payload(). Unlike that one, THIS helper is
#: safety-critical (added in ml_scoring.py after a real production false
#: positive, see that module's own docstring) - if ml_scoring.py's version
#: ever changes, this copy needs the same update, same as the 3 still-
#: dormant _parse_ts copies this project's own docs already flag as
#: needing an audit pass.
_FILE_BEHAVIOR_MASK = FILE_ACCESS | FILE_MODIFY | FILE_DELETE


def _has_file_behavior_signal(row: Dict[str, Any]) -> bool:
    event_mask = row.get("event_mask") or 0
    if event_mask & _FILE_BEHAVIOR_MASK:
        return True
    if (row.get("file_mod_rate") or 0) > 0:
        return True
    if (row.get("rename_rate") or 0) > 0:
        return True
    if (row.get("unique_extensions_touched") or 0) > 0:
        return True
    return False


#: Calibrated against a real re-run of the Atomic Red Team T1486 test
#: (2026-11-24): the first measurement (60.0s) was WRONG and confirmed
#: live to miss a real burst - 3 real gpg write-open PIDs on the same
#: host, each independently qualifying via _has_file_behavior_signal(),
#: closed their windows 62.2s apart even though the real underlying Falco
#: events were ~12s apart in wall-clock time. Root cause: WINDOW_SIZE_
#: SECONDS(30) + WINDOW_EXPIRES_SECONDS(5) is only the NOMINAL latency -
#: faust's own `table_cleanup_interval` (default 30.0s, confirmed from
#: faust/types/settings/settings.py) is a periodic sweep, not an exact-
#: time timer, so two entities whose windows expire seconds apart can
#: still land in different cleanup ticks, stacking up to another full
#: cleanup_interval of spread on top of the nominal ~35s latency - and
#: this spread was observed to EXCEED the 60s window that was supposed to
#: cover it (confirmed: the first qualifying entity aged out of the
#: tracker ~2s before the third one arrived, see this fix's own MR for
#: the live record dump). 180.0s gives real margin over that measured
#: worst case while staying short enough that genuinely-unrelated host
#: activity hours apart still never links. 3 distinct processes (not 2)
#: picked deliberately conservative - two unrelated legitimate
#: processes touching files around the same time is unremarkable; three or
#: more, each independently showing a real file-behavior signal
#: (_has_file_behavior_signal() above - the SAME safety-gated heuristic
#: ml_scoring.py already trusts, not a new/looser threshold), is a real
#: clustering signal worth corroborating with.
_HOST_BURST_WINDOW_SECONDS = 180.0
_HOST_BURST_MIN_DISTINCT_ENTITIES = 3

#: Real bug found live, 2026-11-29 (capstone evaluation day): every real
#: auto-executed containment attempt that day targeted the WRONG process
#: (containerd-shim, sshd, a one-shot SFTP staging connection - see
#: docs/security/airdr-current-architecture-*.docx §7.7) - never the real
#: LockBit payload. Root cause traced here: `_has_file_behavior_signal()`
#: above is a "zero vs. non-zero" gate, deliberately loose because its
#: OTHER use (ml_scoring.py's post-model override, preventing a
#: "ransomware" verdict with literally no file evidence) needs exactly
#: that looseness. Reusing it here for a different purpose - deciding
#: which entities count toward "is this host under a real multi-process
#: burst" - was the actual bug: a single incidental touch (confirmed
#: live: sshd's own one-event `/proc/self/oom_score_adj` write-open)
#: already satisfies it, so on any normal host, `_HOST_BURST_MIN_DISTINCT_
#: ENTITIES` (3) gets reached almost immediately from routine noise alone
#: - at which point burst corroboration stops meaning "this host shows a
#: real multi-process burst" and starts meaning "something else touched
#: a file recently", escalating whatever unrelated entity happens to
#: independently cross the ML threshold (itself miscalibrated - see the
#: same architecture doc's §7.9) instead of ever requiring a link to the
#: real attack. `_counts_toward_host_burst()` below requires genuine
#: multi-event activity (not a rate, which the real data showed can read
#: deceptively high for a single event in a short window) before an
#: entity counts toward the tally at all - 3 is a disclosed, conservative
#: floor: it excludes a one-off touch like sshd's, while still including
#: every entity in this file's own `test_host_burst_corroboration.py`
#: burst fixtures (4 events each) and every one of today's real
#: threat_intel-confirmed LockBit windows past its very first (n_events=1)
#: window - not yet fit against a wider population of real benign/
#: malicious traffic, same tunable-judgment-call caveat as
#: DEFAULT_THRESHOLD/confidence_level_for()'s own bands.
_HOST_BURST_ENTITY_MIN_EVENTS = 3


def _counts_toward_host_burst(result: Dict[str, Any]) -> bool:
    """Stricter than `_has_file_behavior_signal()` - see
    `_HOST_BURST_ENTITY_MIN_EVENTS`'s own comment for why a looser,
    any-nonzero-signal gate (correct for that function's other use) was
    the real bug here."""
    return (result.get("n_events") or 0) >= _HOST_BURST_ENTITY_MIN_EVENTS

#: Plain in-process state, NOT a Faust Table: this worker runs as a single
#: process (confirmed throughout this session - one ml_pipeline-faust-app-1
#: container, no horizontal scaling), and this is a short (60s) rolling
#: window of recent activity - losing it on a restart is an acceptable
#: degraded-mode, same as every other ephemeral-only state already in this
#: pipeline (e.g. HoneyfileWatcher's own cooldown state, ansible-devops-
#: staff's files/airdr/m3_honeyfile/m3_checkpoint3.py). Keyed by host_id ->
#: {process_id: last_activity_monotonic_time}.
_host_file_activity: Dict[str, Dict[Any, float]] = defaultdict(dict)


def _record_and_count_host_burst(host_id: str, process_id: Optional[int], now: Optional[float] = None) -> int:
    """Records this window's file-activity timestamp for (host_id,
    process_id), prunes entries older than _HOST_BURST_WINDOW_SECONDS, and
    returns the number of DISTINCT entities (by process_id) with a
    recorded file-activity window on this host within that same window -
    including this one. `now` is injectable for tests; defaults to the
    real monotonic clock (immune to wall-clock adjustments, appropriate
    for a pure elapsed-time window like this one)."""
    now = time.monotonic() if now is None else now
    per_host = _host_file_activity[host_id]
    key = process_id if process_id is not None else "unknown"
    per_host[key] = now
    stale = [k for k, t in per_host.items() if now - t > _HOST_BURST_WINDOW_SECONDS]
    for k in stale:
        del per_host[k]
    return len(per_host)


# ---------------------------------------------------------------------------
# Fast-path freeze (task "fast-path freeze", 2026-12-02) - see
# backend/arm.py's own _FAST_FREEZE_PLAYBOOK_ID module comment for the ARM
# side of this. `score_window()` below only ever runs once `entity_windows`'
# 30s tumbling window CLOSES - the real 2026-12-02 LockBit detonation trace
# measured that at ~86s after the payload actually started, by which point
# a short-lived encryptor process (that trace's own real sample ran 1.8s
# total) is long gone. This reacts to the SAME raw Falco events `ingest()`
# below already sees, in real time, with no window-close wait at all - a
# narrow, cheap, purely local check that costs nothing extra per event and
# fires within low single-digit seconds of a real burst actually starting.
#
# Deliberately narrower than "N writes in T seconds" alone: a legitimate,
# I/O-heavy process (a backup job, log rotation, a build) can write a lot
# very fast too, but rarely also deletes/renames what it JUST wrote within
# the same couple of seconds the way an encrypt-then-replace-the-original
# ransomware loop does. Requiring BOTH RULE_WRITE_OPEN and RULE_SUSPICIOUS_
# DELETE activity, clustered together, keeps this a high-precision trigger
# for FREEZING (reversible) rather than a trigger for anything destructive -
# ARM's own handle_fast_freeze_signal() never kills on this alone either;
# see that function's own docstring.
# ---------------------------------------------------------------------------

#: Judgment call, no real incident data to tune this precisely (same
#: disclosed-guess category as _HOST_BURST_WINDOW_SECONDS/DEFAULT_THRESHOLD
#: above) - 2 real seconds is generous margin over the granularity Falco
#: events actually arrive at (sub-second, per the 2026-11-19 latency
#: investigation this module's own WINDOW_EXPIRES_SECONDS comment cites),
#: while still requiring genuinely-clustered, not merely same-window,
#: activity. _FAST_BURST_MIN_WRITE_EVENTS/_FAST_BURST_MIN_DELETE_EVENTS are
#: deliberately low - the real 2026-12-02 trace's own sample produced
#: thousands of write/delete-shaped events in 1.8s total, so these
#: thresholds are easy for genuine ransomware to cross almost immediately
#: while still requiring more than one single event of each kind.
_FAST_BURST_WINDOW_SECONDS = 2.0
_FAST_BURST_MIN_WRITE_EVENTS = 5
_FAST_BURST_MIN_DELETE_EVENTS = 2

#: Plain in-process state, same "ephemeral, acceptable to lose on restart"
#: reasoning _host_file_activity above already states - (host, pid) ->
#: [(monotonic_time, rule), ...] within the last _FAST_BURST_WINDOW_SECONDS.
_fast_burst_activity: Dict[Tuple[str, int], List[Tuple[float, str]]] = defaultdict(list)

#: entity key str ("host:pid") -> monotonic fire time, so one real burst
#: doesn't re-POST /api/arm/fast_freeze on every subsequent qualifying
#: event for the same already-frozen process. ARM's own dedupe
#: (compute_action_id keyed on trigger_timestamp) already protects the
#: backend from a literal duplicate action, but this avoids even sending
#: the redundant HTTP call. Cooldown deliberately matches backend/arm.py's
#: own FAST_FREEZE_CORROBORATION_WINDOW_SECONDS (duplicated, not imported
#: across the module boundary - importing backend.arm here would pull its
#: SSH-based HostController/paramiko dependency into this container for no
#: reason, same "duplicate a small constant instead of reaching across an
#: unrelated module boundary" convention _FILE_BEHAVIOR_MASK's own comment
#: above already establishes): a given pid is never re-fired while its
#: ARM-side record would still be open anyway.
_fast_fired_entities: Dict[str, float] = {}
_FAST_FIRE_COOLDOWN_SECONDS = 240.0

# Disabled 2026-12-02, same session this was built and first tested live
# against a real detonation (run_id=1796242153) - see backend/arm.py's own
# _fast_freeze_enabled() module-level comment and docs/security/airdr-
# falco-kafka-faust-implementation-status-2026-11-19.md's §3d for the
# full real-test write-up (every fire landed 37-95s after the payload had
# already finished, none overlapping the real payload). PROTOTYPE - read
# once, here, not re-checked per event (unlike ARM's own per-call check):
# this process would need restarting to pick up a changed value anyway
# (Faust agents are started once at worker startup), so there is no
# correctness reason to re-read it on every single Falco event.
FAST_FREEZE_ENABLED = os.environ.get("FAST_FREEZE_ENABLED", "0") == "1"


def _record_fast_burst_event(host: str, pid: int, rule: str, now: Optional[float] = None) -> Tuple[int, int]:
    """Records this event into (host, pid)'s short real-time activity
    window, prunes anything older than _FAST_BURST_WINDOW_SECONDS (deleting
    the key entirely once it empties, so this dict stays bounded to
    currently-active pids rather than growing for every pid ever seen), and
    returns (write_count, delete_count) within that window right now,
    including this event."""
    now = time.monotonic() if now is None else now
    key = (host, pid)
    activity = _fast_burst_activity[key]
    activity.append((now, rule))
    cutoff = now - _FAST_BURST_WINDOW_SECONDS
    activity[:] = [(t, r) for (t, r) in activity if t >= cutoff]
    if not activity:
        del _fast_burst_activity[key]
        return 0, 0
    writes = sum(1 for _, r in activity if r == RULE_WRITE_OPEN)
    deletes = sum(1 for _, r in activity if r == RULE_SUSPICIOUS_DELETE)
    return writes, deletes


def _is_fast_ransomware_burst(write_count: int, delete_count: int) -> bool:
    """The narrow raw signature itself - see this section's own module-
    level comment for why BOTH thresholds, not either alone."""
    return write_count >= _FAST_BURST_MIN_WRITE_EVENTS and delete_count >= _FAST_BURST_MIN_DELETE_EVENTS


def _should_fast_fire(entity: str, cooldown_seconds: float = _FAST_FIRE_COOLDOWN_SECONDS, now: Optional[float] = None) -> bool:
    """Returns True (and records the fire) only if `entity` hasn't already
    been fast-fired within `cooldown_seconds`. Prunes stale entries on
    every call - same no-separate-cleanup-timer shape
    `_record_and_count_host_burst()` above already uses."""
    now = time.monotonic() if now is None else now
    stale = [k for k, t in _fast_fired_entities.items() if now - t > cooldown_seconds]
    for k in stale:
        del _fast_fired_entities[k]
    if entity in _fast_fired_entities:
        return False
    _fast_fired_entities[entity] = now
    return True


def fast_freeze_endpoint() -> str:
    """Same `ARM_TRIGGER_URL`-base-plus-fixed-suffix shape
    `arm_trigger_endpoint()` below already uses, just a different real
    route (`/api/arm/fast_freeze`, backend/app.py) - never a second,
    differently-named env var for the same ARM host."""
    base_url = os.environ.get("ARM_TRIGGER_URL", "http://10.20.0.63:5000")
    return f"{base_url.rstrip('/')}/api/arm/fast_freeze"


async def post_fast_freeze(
    session: aiohttp.ClientSession,
    host: str,
    pid: int,
    entity: str,
    endpoint: str,
    process_name: Optional[str] = None,
) -> None:
    """The actual HTTP call for one fast-freeze signal - split out from
    `ingest()`'s own body for the same direct-unit-testability reason
    `post_detection()` below already is.

    `process_name` (task "fast-path freeze" follow-up, 2026-12-02; real
    gap found live on the first post-deploy real detonation: a cleared
    fast-freeze ActionRecord carried only a bare `process_id` - no name,
    no exe path - so identifying which of several frozen-and-released
    entities, if any, was the real payload required cross-referencing a
    separate detection feed by hand after the fact. Conditional on
    presence (same convention `backend.risk_fusion._arm_payload()` already
    uses for `indicator`/`detection_id`) - `ingest()`'s own caller reads
    this straight off `proc.pname`, the SAME Falco field `_falco_event_to_
    raw_event()` already uses for every other process_name, so it's never
    missing in practice, just optional here for callers (tests) that don't
    care."""
    payload: Dict[str, Any] = {
        "host": host,
        "entity": entity,
        "process_id": pid,
        "signal": "raw_fast_burst",
        "trigger_timestamp": _iso_millis(time.time()),
    }
    if process_name:
        payload["process_name"] = process_name
    async with session.post(endpoint, json=payload) as resp:
        resp.raise_for_status()


async def score_window(key: Tuple[Tuple[str, int], Tuple[float, float]], events: List[FalcoEvent]) -> None:
    """`on_window_close` callback for `entity_windows` (Track 3's core
    logic).

    **Correction, 2026-11-24 (root/ai-rdr-backend#2):** earlier revisions of
    this docstring claimed this had to stay a plain synchronous function
    because "Faust's own contract for this callback... cannot `await`
    anything." That was wrong - confirmed directly against the installed
    faust-streaming source: `WindowCloseCallback` is typed
    `Callable[[Any, Any], Union[None, Awaitable[None]]]`
    (`faust/types/tables.py`), and `Collection.on_window_close()` always
    does `await maybe_async(self._on_window_close(key, value))`
    (`faust/tables/base.py`) - `maybe_async()` awaits the result if it's
    awaitable, otherwise passes it through unchanged. Verified live against
    the real (unmodified) `Collection.on_window_close()` method with both a
    sync and an async callback before relying on this. `trigger_arm()`
    below stays a separate agent regardless - decoupling via
    `detections_topic` is still the right shape for the ARM HTTP POST,
    which happens AFTER this callback's own work is done - but THIS
    function itself can be, and now is, `async def`, specifically so the
    threat-intel lookup below can run off the event loop instead of
    blocking it.

    **Real incident this fixes:** `threat_intel_client.lookup()` used to run
    synchronously, directly on Faust's single asyncio event loop, inside
    this (previously sync) callback. When M4 (the configured threat-intel
    provider) was unreachable - confirmed live, zero internet egress to
    abuse.ch from this homelab - every indicator-bearing window's lookup
    blocked the ENTIRE event loop for its own full multi-retry timeout
    budget (tens of seconds). With `broker_session_timeout=10.0` (the value
    at the time - since raised to 30.0 below, 2026-11-30, after a second,
    different trigger hit this same underlying fragility: see that
    change's own comment), that was enough to miss Kafka heartbeats and
    trigger a consumer-group rebalance mid-processing, which silently
    abandoned whatever `_del_old_keys()` hadn't yet reached in that cleanup
    pass - confirmed live during a real Kafka-backlog catch-up: 19 of 20
    simultaneously-closed windows were silently lost with no error
    anywhere. Running the lookup in a thread executor (below) means a
    slow/unreachable threat-intel provider can now only ever slow down
    scoring, never stall the event loop (and therefore never the Kafka
    heartbeat) again - whether or not M4 itself is also fixed/reachable.
    This fixed the one specific slow call; it did not widen the timeout
    itself, which is why the same failure shape recurred via a different
    trigger later - see the 2026-11-30 comment on `broker_session_timeout`
    above for the fix to the failure *class*.

    Rebuilds `events` (this entity's whole accumulated 30s window) into
    `RawEvent`s (`_falco_event_to_raw_event()`) and scores them via the
    real, unmodified `backend.ml_scoring.score_events()` - the same
    adapter the live-poll path already uses, never reimplemented here.
    Enriches each resulting window via `backend.risk_fusion.fuse()`, then
    publishes one `Detection` per scored window to `detections_topic` via
    `send_soon()` (Faust's own non-blocking escape hatch for exactly this
    situation - a sync callback that still needs to produce a Kafka
    message).

    Threat-intel indicators: Contract A's own `output_fields` carries no
    *dedicated* `ip`/`hash`/`domain` field for any of the 3 Falco rules
    (confirmed against the contract's own example -
    `proc.exe`/`proc.pid`/`proc.cmdline`/`proc.pname`/`fd.name`) - but
    real malware cmdlines/file paths routinely embed one anyway (a
    dropper's C2 IP/URL, a payload's hash passed as an argument). As of
    2026-11-24 (task "add real IOC extraction so M4 actually gets used"),
    `_extract_indicators()` above pattern-matches those free-text fields
    before this calls `lookup()`, instead of always calling `lookup({})`.
    Every real `ThreatIntelClient` in `backend/risk_fusion.py` already
    short-circuits an empty/irrelevant `indicators` dict to
    `matched=False` with no network call (confirmed by reading each one
    directly), so a window with nothing extractable still produces the
    same disclosed, honest "nothing to check" result as before - this
    only adds real lookups, never removes the safe fallback.

    Honeyfile routing (added 2026-11-24, same day as the IOC-extraction
    change above but a separate task/MR): when any event in this window
    is a `RULE_HONEYFILE_ACCESS` match, the resulting trigger_payload gets
    `honeyfile_triggered: true` stamped on it (via `fused["honeyfile_
    triggered"]`, read back out by `_build_trigger_payload()`). This
    reuses ARM's own EXISTING honeyfile special-case in
    `backend/arm.py`'s `select_playbook()` (always routes to PB-04,
    regardless of risk_tier) and `effective_risk_tier()` (critical, or
    high if not containment-eligible) - neither of those changed here;
    this function just started feeding them the signal the pre-redesign
    Wazuh active-response hook used to supply out of band.

    Host burst corroboration (added 2026-11-24, task "investigate the ML
    burst-detection gap"; entity-counting gate tightened 2026-11-29, see
    `_HOST_BURST_ENTITY_MIN_EVENTS`'s own comment): for each scored result
    with genuine multi-event file activity (`_counts_toward_host_burst()`
    above), records this window's close against `_host_file_activity` and, if
    `_HOST_BURST_MIN_DISTINCT_ENTITIES` or more DISTINCT process_ids on
    this same host have each shown real file activity within the last
    `_HOST_BURST_WINDOW_SECONDS`, passes a matching `BurstCorroborationResult`
    into `fuse()` - a new, additive corroboration signal for the case this
    per-process windowing structurally cannot see on its own: one host hit
    by many short-lived per-file processes instead of one long-lived
    process (the Atomic Red Team T1486 test's own shape, and -
    architecturally - DarkRadiation, a real Linux ransomware family). See
    `backend.risk_fusion.BurstCorroborationResult`'s own module-level
    comment for the full escalation rule and the real false-positive risk
    it's deliberately designed around (never escalates a `low` tier alone,
    same principle as the existing network-signal corroboration).

    **Real bug this fixes, 2026-11-24 (root/ai-rdr-backend#2 follow-on):**
    this never actually fired in production (or in the real deployed
    container at all) since the day it was added - every call computed a
    DIFFERENT `hostname` per process, so `_host_file_activity` effectively
    got a brand-new, single-entry bucket per process_id and the distinct-
    entity count could never exceed 1. Root cause: `key` below was
    unpacked as a flat `(hostname, proc_pid)` pair, which is what this
    callback gets when `entity_windows` is a plain (non-windowed) Table -
    but `entity_windows` is `.tumbling(...)`-windowed, and faust-streaming's
    real `on_window_close` contract for a WINDOWED table hands this
    callback `(real_key, window_range)` - confirmed live via temporary
    `logger.warning()` tracing against the real deployed container during
    an Atomic Red Team T1486 re-run: `key` was observed as e.g.
    `(('airdr-target', 33004), (1795543710.0, 1795543739.9))`, so the old
    `hostname, proc_pid = key` line bound `hostname` to the INNER
    `(host, pid)` tuple itself (unique per process) and `proc_pid` to the
    window-range tuple. Every unit test in
    ml_pipeline/tests/test_faust_app.py and
    ml_pipeline/tests/test_host_burst_corroboration.py called this
    function directly with the oversimplified flat shape, so none of them
    could ever have caught this - they now construct the real nested key
    shape instead. This did NOT corrupt any stored detection/ActionRecord:
    the `host`/`process_id`/`entity` fields ARM and ActionStore actually
    see come from `result["host_id"]`/`result["process_id"]`
    (`backend.ml_scoring.score_events()`'s own output), never from this
    function's `hostname`/`proc_pid` locals - only
    `_record_and_count_host_burst()`, this function's own `Entity(...)`
    construction, and the `detections_topic.send_soon()` message key
    below were affected.
    """
    if not events:
        return

    # `events` can arrive as plain `dict`s instead of `FalcoEvent`s,
    # confirmed live: `entity_windows`'s own Table declares no
    # `value_type`, so a window recovered from its changelog after a
    # worker restart (every restart logs "Fetch offset N is out of
    # range ... resetting offset") hands this callback raw deserialized
    # dicts, not reconstructed `FalcoEvent` records - crashing on the
    # very first `.output_fields`/`.time` attribute access below and
    # taking down the whole Table service, not just one event.
    # Normalized once here (both `_falco_event_to_raw_event()` and the
    # `window_start` computation below access these as attributes), same
    # degraded-mode discipline as `_falco_event_to_raw_event()`'s own
    # unrecognized-rule fallback: normalize rather than raise.
    events = [FalcoEvent(**e) if isinstance(e, dict) else e for e in events]

    # See this function's own docstring, "Real bug this fixes" - `key` is
    # `(real_key, window_range)` for a `.tumbling()`-windowed Table like
    # `entity_windows`, NOT a flat `(hostname, proc_pid)` pair.
    (hostname, proc_pid), _window_range = key
    raw_events = [_falco_event_to_raw_event(event) for event in events]
    results = score_events(raw_events)
    if not results:
        return

    window_start = min(_parse_falco_time(event.time) for event in events)
    window_end = window_start + WINDOW_SIZE_SECONDS
    window = WindowRange(start=_iso_millis(window_start), end=_iso_millis(window_end))

    # Same "any event in the group" convention backend/irdp/pipeline.py's
    # own run_once() already uses for this exact computation (`any(raw.
    # honey_file_triggered for raw in group)`) - a window that contains
    # even one honeyfile touch flags the whole window's resulting
    # detection(s), not just a sub-event within it, since score_events()
    # scores the window as a unit and there's no per-event trigger_payload
    # to attach this to individually anyway.
    honeyfile_triggered = any(e.rule == RULE_HONEYFILE_ACCESS for e in events)

    threat_intel_client = _threat_intel_client()
    # Off the event loop (see this function's own docstring, "Real
    # incident this fixes") - threat_intel_client.lookup() is a plain
    # synchronous method on every real ThreatIntelClient in
    # backend/risk_fusion.py (uses `requests`, not `aiohttp`); running it
    # directly here would block Faust's single event loop for however
    # long that call takes, including a full multi-retry timeout when the
    # provider is slow or unreachable.
    ti_result: ThreatIntelResult = await asyncio.get_running_loop().run_in_executor(
        None, threat_intel_client.lookup, _extract_indicators(events)
    )

    for result in results:
        burst_result: Optional[BurstCorroborationResult] = None
        if _counts_toward_host_burst(result):
            concurrent_count = _record_and_count_host_burst(hostname, result.get("process_id"))
            if concurrent_count >= _HOST_BURST_MIN_DISTINCT_ENTITIES:
                burst_result = BurstCorroborationResult(
                    matched=True, concurrent_count=concurrent_count, source="faust_host_window_burst",
                )

        fused = fuse(
            ml_detection=result,
            threat_intel_result=ti_result,
            honey_file_triggered=honeyfile_triggered,
            burst_corroboration_result=burst_result,
        )
        # Same convention backend/irdp/pipeline.py's own run_once() already
        # follows (see that module's own comment at this exact call site):
        # attach the raw ml_detection dict so a later human approve/deny
        # decision can be joined back to the exact feature vector the
        # model scored, with no fragile after-the-fact lookup.
        fused["ml_detection"] = result
        # fuse()'s own `honey_file_triggered` kwarg only reaches its
        # return dict's display-only `dashboard_signals` "Honey-File"
        # slot (see that function's own docstring) - this is a SEPARATE
        # key `_build_trigger_payload()` reads to drive ARM's actual
        # honeyfile routing, same "stamp one more key onto the dict this
        # function's own caller already owns" pattern `ml_detection`
        # above already establishes.
        if honeyfile_triggered:
            fused["honeyfile_triggered"] = True
        # 2026-12-04: where a threat-intel match came from (provider,
        # verdict, abuse.ch fields), for the dashboard's Threat
        # Intelligence page. Only on a match; see threat_intel_summary().
        ti_summary = threat_intel_summary(ti_result)
        if ti_summary is not None:
            fused["threat_intel"] = ti_summary

        detection = Detection(
            entity=Entity(hostname=hostname, proc_pid=proc_pid),
            window=window,
            ml_score=MlScore(
                anomaly_score=result["anomaly_score"],
                model_version=result["model_version"],
            ),
            threat_intel=ThreatIntel(
                matched=ti_result.matched,
                indicator=ti_result.indicator,
                source=ti_result.source,
            ),
            risk_tier=fused["risk_tier"],
            signals=list(fused.get("arm_signals") or []),
            trigger_payload=_build_trigger_payload(fused),
        )
        # Same constraint as `group_by()`'s own repartition key
        # (`_entity_key_str()`'s docstring): a Kafka message key must be
        # byte-serializable - sending `key` (the raw, possibly nested
        # tuple `on_window_close` hands this callback - see this
        # function's own docstring, "Real bug this fixes") straight
        # through crashed `[^---ProducerBuffer]` (the `send_soon()` buffer
        # this non-blocking sync callback relies on) with
        # `TypeError: a bytes-like object is required, not 'tuple'`, hence
        # the string encoding here instead - now built from the correctly
        # unpacked `hostname`/`proc_pid` above, not from `key` directly.
        detections_topic.send_soon(key=f"{hostname}:{proc_pid}", value=detection)


@app.agent(falco_topic)
async def ingest(stream: faust.StreamT) -> None:
    """Track 3's ingest agent - repartitions `falco-events` by
    `_entity_key` (co-partitioning constraint - see module docstring) and
    accumulates each entity's events into `entity_windows`.

    Events from `FAUST_LEVEL_AMBIENT_PROCESS_NAMES` (see that constant's
    own comment) are skipped before any of that work, not filtered out
    downstream - the 2026-12-03 Faust-backlog investigation found this is
    where the actual consumer-loop cost needs to be avoided, not just the
    resulting entity_windows growth.

    `entity_windows[key] += [event]`, NOT `entity_windows[key].append(event)`
    (the redesign plan doc's own code sketch) - **real bug found and fixed
    here**, confirmed directly against the installed faust-streaming==0.15.4
    source: `Table[key]` returns a `WindowSet`
    (faust/tables/wrappers.py), which has no `.append()` method and no
    `__getattr__` fallback onto its underlying list value - calling
    `.append()` on it raises `AttributeError` on every single event. The
    correct, Faust-native idiom (confirmed in the same file) is `+=`:
    `WindowSet.__iadd__` calls `self.apply(operator.add, other)`, and
    `Table._apply_window_op()` (faust/tables/base.py) does
    `set_(key, op(get_(key), value))` - i.e. `current_list + [event]`,
    written back into the current window - exactly the accumulate-don't-
    drop semantics this app needs.

    `stream.group_by(_entity_key_str, name="entity")` - the explicit
    `name=` is required, not optional, whenever `group_by` is given a
    callable key extractor rather than a model field: confirmed live,
    the real worker crash-looped on every start with
    `TypeError("group_by with callback must set name=topic_suffix")`
    (faust/streams.py) the moment this agent actually ran against a
    live broker for the first time - and once that was fixed, a second,
    separate bug surfaced: passing `_entity_key` itself (a tuple)
    crashed every event with `TypeError: a bytes-like object is
    required, not 'tuple'` - `_entity_key_str()` (string-serializable)
    fixes that; see its own docstring.
    Faust needs a stable name to create the internal repartition topic
    it uses to actually shuffle events by key.

    Task "fast-path freeze" (2026-12-02): also runs every event through
    `_record_fast_burst_event()`/`_is_fast_ransomware_burst()` (see that
    section's own module-level comment) and, the moment a real burst
    trips, POSTs straight to ARM's `/api/arm/fast_freeze` - no window-close
    wait. One `aiohttp.ClientSession` for the agent's whole lifetime, same
    reuse convention `trigger_arm()` below already establishes. Awaited
    inline (not fire-and-forget): the ONE entity actually bursting pays a
    little extra per-event latency on this one call, a disclosed, deliberate
    trade - same "a failed/slow... send surfacing as an error is more
    visible than a silently-dropped one" reasoning `post_detection()`'s own
    docstring already states, and still astronomically faster than waiting
    for the window to close at all.
    """
    endpoint = fast_freeze_endpoint()
    async with aiohttp.ClientSession() as session:
        async for event in stream.group_by(_entity_key_str, name="entity"):
            # FAUST_LEVEL_AMBIENT_PROCESS_NAMES guard (see that constant's
            # own comment) - skipped before any Table read/write or
            # fast-freeze tracking, not just before entity_windows
            # accumulation, since the whole point is to cut this entity's
            # per-event processing cost out of the consumer loop entirely.
            if event.output_fields.get("proc.pname") in FAUST_LEVEL_AMBIENT_PROCESS_NAMES:
                continue
            key = _entity_key(event)
            # MAX_EVENTS_PER_WINDOW guard (see that constant's own comment) -
            # `.value()` is a plain read of the WindowSet's current
            # accumulated list, confirmed safe/side-effect-free against the
            # installed faust-streaming's own WindowSet implementation -
            # distinct from `+=`, which is the only operation that actually
            # writes back into the window.
            if len(entity_windows[key].value()) < MAX_EVENTS_PER_WINDOW:
                entity_windows[key] += [event]

            host, pid = key
            if FAST_FREEZE_ENABLED and pid != -1 and event.rule in (RULE_WRITE_OPEN, RULE_SUSPICIOUS_DELETE):
                writes, deletes = _record_fast_burst_event(host, pid, event.rule)
                if _is_fast_ransomware_burst(writes, deletes):
                    entity_str = _entity_key_str(event)
                    if _should_fast_fire(entity_str):
                        process_name = event.output_fields.get("proc.pname")
                        await post_fast_freeze(session, host, pid, entity_str, endpoint, process_name=process_name)


async def post_detection(session: aiohttp.ClientSession, detection: Detection, endpoint: str) -> None:
    """The actual HTTP call `trigger_arm()` makes for one `Detection` -
    split out from the agent body so it's directly unit-testable with a
    hand-rolled fake session (ml_pipeline/tests/test_faust_app.py), with no
    live Faust runtime/broker needed, matching this task's Track 4
    acceptance test ("this test should NOT depend on Track 3's scoring
    logic at all").

    `async with session.post(...) as resp: resp.raise_for_status()` rather
    than the redesign plan doc's own bare `await session.post(...)` sketch -
    a disclosed addition, not a deviation in shape: this codebase's own
    `HttpTriggerSender.send()` (backend/risk_fusion.py) already calls
    `resp.raise_for_status()` on its own (synchronous) POST, with the
    explicit reasoning "a failed/slow... send surfacing as an error is more
    visible than a silently-dropped... send" - the same reasoning applies
    here, so this mirrors that convention instead of swallowing a failed
    POST silently.
    """
    async with session.post(endpoint, json=detection.trigger_payload) as resp:
        resp.raise_for_status()


def arm_trigger_endpoint() -> str:
    """Builds the real `/api/arm/trigger` endpoint the exact same way
    `ml_pipeline.worker.worker.build_trigger_sender()` ->
    `backend.risk_fusion.HttpTriggerSender.__init__`/`.send()` already do:
    `ARM_TRIGGER_URL` env var (same name, same default) as a BASE url, with
    `/api/arm/trigger` appended at call time - never a second,
    differently-named env var for what is the exact same real endpoint."""
    base_url = os.environ.get("ARM_TRIGGER_URL", "http://10.20.0.63:5000")
    return f"{base_url.rstrip('/')}/api/arm/trigger"


@app.agent(detections_topic)
async def trigger_arm(stream: faust.StreamT) -> None:
    """Track 4's bridge agent - genuinely `async def` (unlike
    `score_window()`, which cannot `await` anything) because this is the
    one place in this app that actually makes the blocking-from-Faust's-
    perspective HTTP call to ARM. One `aiohttp.ClientSession` for the
    agent's whole lifetime (connection reuse across every detection,
    mirroring `HttpTriggerSender`'s own one-`requests.Session`-per-instance
    convention), not one per message."""
    endpoint = arm_trigger_endpoint()
    async with aiohttp.ClientSession() as session:
        async for detection in stream:
            await post_detection(session, detection, endpoint)


if __name__ == "__main__":
    app.main()
