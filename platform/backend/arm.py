"""
ARM orchestrator (SDD S6.4.1; task-breakdown.md S4.5; planning/arm-playbooks-
spec.md).

Owns, in order, for every incoming trigger:
  1. playbook selection (select_playbook, per Tables 6.4.1a/6.4.1c)
  2. action_id generation + idempotency dedupe
  3. rate limiting (token bucket per entity)
  4. the critical-asset allow-list check
  5. the approval gate (this section's docstring below)
  6. audit logging of every step above

**The approval gate is a HARD requirement, not a configurable default**
(arm-playbooks-spec.md S3): PB-01, PB-03, and PB-04 must always produce a
`pending_approval` record and never execute automatically, regardless of what
Table 6.4.1a's default tiering says ("Automatic" for High/Critical) - this
project's own standing recommendation (task-breakdown.md S4.5) is to start
more conservative than the SDD defaults until real false-positive numbers
(S3.5) justify loosening it. PB-02 alone (backup + throttle, both reversible/
low-blast-radius) auto-executes, matching the SDD's Medium-tier "Automatic +
analyst review".

`ARM.handle_trigger()` below implements this as a literal
`playbook.id == "PB-02"` check - NOT a field read off `Playbook` or any
constructor/config flag - specifically so it cannot be silently loosened by
changing a config value elsewhere. Loosening this requires editing this
function (and, per the spec, justifying it with real evaluation numbers
first). Do not "fix" this for testing convenience: the test suite
(backend/tests/test_arm.py) exercises the gate directly, including
approve/deny of the resulting pending_approval records.

**Automated process containment (task "automated process containment",
2026-11-16; extended to PB-04 2026-11-29 - see `_FAST_CONTAIN_PLAYBOOK_IDS`'s
own comment for why) is additive, NOT a loosening of the gate above.** For
a critical/high/honey-file trigger (PB-01/PB-03/PB-04) that carries a
`process_id`, `handle_trigger()` now ALSO fires `_fast_contain_process()` -
a narrow, immediate, auto-executed attempt to freeze (fall back to
terminate if freeze fails) just that one process. This does not touch
PB-01/PB-03/PB-04's own record at all: that record is created exactly as
it always was, still `pending_approval`, still covering isolate_host/
lock_directory/snapshot_target/block_ip_hash/notify_and_open_case, still
requiring a human `approve()` before any of THOSE steps run. The fast-path
result lives in a
SEPARATE ActionRecord (its own `action_id`, `playbook_id` =
`_FAST_CONTAIN_PLAYBOOK_ID`, never looked up in `playbooks.PLAYBOOKS` since
it's never passed to `_execute()`) with `status="executed"` from the
moment it's created - specifically so the existing `undo()` below (already
gated on `status == "executed"`) works on it completely unmodified as the
"release the frozen process" action, with zero changes to the approve/
deny/undo state machine. Gated behind the SAME `allow_listed` check the
main record uses (an allow-listed critical asset gets neither an
auto-executed PB-02 NOR an auto-fired freeze/kill - the protection is
uniform), and shares the main record's already-passed rate-limit/dedup
admission for this trigger rather than consuming a second token.
"""

from __future__ import annotations

import fnmatch
import hashlib
import json
import os
import re
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Tuple

import requests
import yaml

from . import actions, aicm, playbooks
from .detections import DetectionStore
from .events import EventBus

if TYPE_CHECKING:
    # NOT a top-level import: backend.irdp's own __init__ pulls in
    # pathpredict.py, which imports DEFAULT_ALLOW_LIST_PATH/load_allow_list
    # straight back from this module - a real circular import, found live
    # the moment this was tried as an ordinary import. EventWriter is only
    # ever used here as a type hint (this module never instantiates one,
    # only stores/calls whatever create_app() hands it), and this file
    # already has `from __future__ import annotations` at its own top, so
    # deferring the import to type-checking time only is correct, not a
    # workaround - the annotation is never evaluated at runtime either way.
    from .irdp.writer import EventWriter
from .host_controller import HostController
from .risk_fusion import (
    DEFAULT_HONEYFILE_CORRELATION_WINDOW_SECONDS,
    HoneyFileEvidence,
    ThreatIntelClient,
    final_detection_model,
)

DEFAULT_ALLOW_LIST_PATH = Path(__file__).resolve().parent / "critical_assets.yml"
DEFAULT_AUDIT_LOG_PATH = Path(__file__).resolve().parent / "audit_log.jsonl"

# The one playbook allowed to auto-execute. A literal module-level constant,
# not something callers can override via ARM(...) kwargs - see module
# docstring.
_AUTO_EXECUTE_PLAYBOOK_ID = "PB-02"

# Sentinel playbook id/name for a "low" tier trigger (select_playbook()
# returns None for it - see that function's own docstring). Never looked
# up in playbooks.PLAYBOOKS: handle_trigger()'s is_log_only flag forces
# auto_execute False whenever this id is used, so _execute() never runs
# for it. Exists only so compute_action_id() still gets a stable id for
# its idempotency key, and so the dashboard has something to display.
_LOG_ONLY_PLAYBOOK_ID = "LOG-ONLY"
_LOG_ONLY_PLAYBOOK_NAME = "Passive Monitoring (Log Only)"

# Task "automated process containment" (2026-11-16) - see module docstring's
# own section on this. Never looked up in playbooks.PLAYBOOKS (the fast-path
# record this id is stamped on is never passed to _execute() - its results
# are built directly in _fast_contain_process()), same convention
# _LOG_ONLY_PLAYBOOK_ID above already establishes for a sentinel id that
# exists only for compute_action_id()'s idempotency key and dashboard
# display.
_FAST_CONTAIN_PLAYBOOK_ID = "PB-FAST-CONTAIN"
_FAST_CONTAIN_PLAYBOOK_NAME = "Automated Process Containment (Freeze/Kill)"

# Task "fast-path freeze" (2026-12-02) - a SECOND, EARLIER fast path, in
# front of _fast_contain_process() above, not a replacement for it.
# _fast_contain_process() already freezes-or-kills in ~0ms, but only once
# handle_trigger() has a FULL fused trigger (risk_tier/honeyfile/threat-
# intel) to select a playbook from - and today that fused trigger only ever
# exists after score_window()'s 30s Faust window closes, which the real
# 2026-12-02 LockBit detonation trace measured at ~86s after the payload
# actually started (ml_pipeline/faust_app/app.py's own WINDOW_SIZE_SECONDS/
# WINDOW_EXPIRES_SECONDS latency), by which point a short-lived encryptor
# process is long dead and whatever's left to contain is unrelated host
# noise (the same already-documented "wrong process" bug - see that
# module's _HOST_BURST_MIN_DISTINCT_ENTITIES comment).
#
# This path instead reacts to a narrow RAW signal straight off Falco - no
# ML scoring, no window-close wait (see ml_pipeline/faust_app/app.py's own
# `_is_fast_ransomware_burst()`/`ingest()` for the Falco-side half) - and
# ONLY EVER freezes (never kills) on that raw signal alone, exactly
# matching this project's own standing "no single weak signal reaches a
# destructive tier" discipline (compare the 2026-11-11 "honeyfile alone
# never auto-isolates" decision `allow_single_signal_containment` encodes).
# The record it creates starts `pending_corroboration=True` and must then
# be resolved one of two ways, both automatic:
#   - CONFIRMED: a real, slower trigger for the SAME entity later arrives
#     through the ordinary handle_trigger() path and corroborates (tier
#     high/critical, or honeyfile) - see _reconcile_fast_freeze()/
#     _confirm_fast_freeze() below. Only then does this path escalate to
#     terminate_process(), i.e. the SAME freeze-then-kill shape
#     _fast_contain_process() already uses, just split across the time it
#     actually takes corroboration to arrive instead of happening
#     synchronously in one call.
#   - CLEARED: nothing corroborates before FAST_FREEZE_CORROBORATION_
#     WINDOW_SECONDS elapses - sweep_expired_fast_freezes() calls undo()
#     (completely unmodified - same REVERSAL_HANDLERS dispatch
#     _fast_contain_process()'s own records already reuse) to release the
#     process automatically, so a false-positive burst self-heals instead
#     of leaving a legitimate process frozen indefinitely.
# status="executed" from creation, same reason _fast_contain_process()'s
# own docstring already gives: it's what lets the existing undo() work on
# this record completely unmodified. `pending_corroboration`/
# `corroboration_deadline`/`corroboration_status` are additional fields on
# top of that, not a new status value - the status machine itself
# (pending_approval/executed/denied/undone) is untouched by this task.
_FAST_FREEZE_PLAYBOOK_ID = "PB-FAST-FREEZE"
_FAST_FREEZE_PLAYBOOK_NAME = "Raw-Signal Fast Freeze (Pending Corroboration)"

# Disabled 2026-12-02, same session this was built and first tested live:
# a real detonation (run_id=1796242153) showed every one of the 14 fast-
# freeze fires landing 37-95s AFTER the payload itself had already
# finished running - none during its real 3.3s execution window - and
# the one that DID get corroborated (PID 10849, Falco proc.pname
# "systemd") turned out to be the same "wrong process" noise the slow ML
# path already mis-fires on (see docs/security/airdr-falco-kafka-faust-
# implementation-status-2026-11-19.md's own §3d for the full write-up),
# not the real payload. PROTOTYPE - do not re-enable without first
# resolving that §3d's own open questions (burst-window-vs-Kafka-
# backpressure timing; whether this payload shape even produces a
# RULE_SUSPICIOUS_DELETE event at all). Read fresh on every call (not
# cached at import time) purely so a test can monkeypatch os.environ
# without reimporting this module - a real operator still needs a normal
# service restart (airdr-flask.service's own EnvironmentFile=) to change
# this live, same as any other env var in this codebase.
def _fast_freeze_enabled() -> bool:
    return os.environ.get("FAST_FREEZE_ENABLED", "0") == "1"


# Phase 2 of the "local agent instead of Faust/Kafka" redesign (docs/
# security/airdr-falco-kafka-faust-implementation-status-2026-11-19.md
# §3f/§3g): ansible-devops-staff's run_fast_local_watcher.py, running ON
# airdr-target itself, now performs the SIGSTOP locally (zero network
# hop - the entire reason that watcher exists) and reports the already-
# completed result here, instead of asking ARM to freeze remotely over
# SSH. Deliberately a SEPARATE env var from FAST_FREEZE_ENABLED above,
# not a reuse of it: that flag ALSO gates ml_pipeline/faust_app/app.py's
# own Kafka-side burst-only heuristic, already proven live (§3d) to
# never catch a real payload (37-95s too late, every real fire was
# noise) - turning this new, local-origin path on must never silently
# re-enable that already-disproven one too. Same "read fresh, not
# cached at import time" reasoning as _fast_freeze_enabled() above.
def _record_pid(record: Dict[str, Any]) -> Optional[int]:
    pid = (record.get("trigger") or {}).get("process_id")
    try:
        return int(pid) if pid is not None else None
    except (TypeError, ValueError):
        return None


# How far apart an alert and a containment record on the same host + PID may
# be and still count as the same process (guards against PID reuse). Run 11:
# the PB-01 alert came 70 s after the PB-FAST-FREEZE case; the case deadline
# plus max hold is well under this.
_RELATED_CONTAINMENT_WINDOW_SECONDS = 30 * 60


def _parse_iso(value: Any) -> Optional[datetime]:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _containment_state(record: Dict[str, Any]) -> str:
    """One word for what actually happened to the process: frozen,
    terminated, released or failed."""
    if record.get("status") == "undone":
        return "released"
    succeeded = {r.get("action") for r in record.get("results") or [] if r.get("status") == "success"}
    if "terminate_process" in succeeded:
        return "terminated"
    if "freeze_process" in succeeded:
        return "frozen"
    return "failed"


def related_containment(record: Dict[str, Any], records: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """The PB-FAST-FREEZE / PB-FAST-CONTAIN records that acted on the same
    process as `record` (same host + PID, close in time), summarised for the
    dashboard.

    An ML or threat-intel alert (PB-01/PB-03) and the containment of its
    process are separate records: the watcher's freeze opens its own case,
    and that case - not the alert - freezes and later kills the PID. Without
    this link the alert says "nothing has run" while the process is already
    frozen or dead (seen live in run 11, PID 4011)."""
    if record.get("playbook_id") in (_FAST_FREEZE_PLAYBOOK_ID, _FAST_CONTAIN_PLAYBOOK_ID):
        return []
    pid = _record_pid(record)
    if pid is None:
        return []
    host = record.get("host")
    created = _parse_iso(record.get("created_at"))
    related: List[Dict[str, Any]] = []
    for other in records:
        if other.get("playbook_id") not in (_FAST_FREEZE_PLAYBOOK_ID, _FAST_CONTAIN_PLAYBOOK_ID):
            continue
        if other.get("host") != host or _record_pid(other) != pid:
            continue
        other_created = _parse_iso(other.get("created_at"))
        if created and other_created and abs((other_created - created).total_seconds()) > _RELATED_CONTAINMENT_WINDOW_SECONDS:
            continue
        related.append(
            {
                "action_id": other.get("action_id"),
                "playbook_id": other.get("playbook_id"),
                "playbook_name": other.get("playbook_name"),
                "state": _containment_state(other),
                "status": other.get("status"),
                "corroboration_status": other.get("corroboration_status"),
                "created_at": other.get("created_at"),
                "confirmed_at": other.get("confirmed_at"),
                "results": [
                    {
                        "action": r.get("action"),
                        "status": r.get("status"),
                        "timestamp": r.get("timestamp"),
                        "origin": (r.get("detail") or {}).get("origin"),
                    }
                    for r in other.get("results") or []
                ],
            }
        )
    related.sort(key=lambda r: r.get("created_at") or "")
    return related


def _local_fast_freeze_enabled() -> bool:
    return os.environ.get("LOCAL_FAST_FREEZE_ENABLED", "0") == "1"

# Judgment call, no real incident data to tune this precisely (same
# disclosed-guess category as DEFAULT_TRIGGER_DEDUPE_WINDOW_SECONDS/
# PathPredict's DEFAULT_DECAY) - picked with real margin over the
# 2026-12-02 LockBit trace's own measured worst case (first ML detection
# at T+86s, the escalation that actually fired at T+131s), so a real
# corroborating detection almost never arrives after this window already
# gave up and released the process.
FAST_FREEZE_CORROBORATION_WINDOW_SECONDS = 240.0

# A corroborating trigger must independently reach at least "high" on its
# own merits (or be a honeyfile trigger - handled separately below via
# effective_risk_tier()) - "medium"/"low"/log-only is not treated as
# confirmation, same "no single weak signal" principle FAST_FREEZE_
# PLAYBOOK_ID's own comment above states. This mirrors _FAST_CONTAIN_
# PLAYBOOK_IDS's own tier scope (PB-01/PB-03), just read off the SLOWER
# trigger that arrives later to confirm the fast path's own earlier guess.
_FAST_FREEZE_CORROBORATING_TIERS = frozenset({"high", "critical"})

# Which playbooks get the fast-contain treatment - critical (PB-01), high
# (PB-03), and honey-file (PB-04), per the module docstring.
#
# PB-04 added 2026-11-29: a real confirmed-malicious trigger (threat_intel
# hash match + a genuine process_id from Faust's own ml scoring on the SAME
# window) was observed live sitting in PB-04/pending_approval, never
# auto-contained, purely because `select_playbook()` routes any
# honeyfile-flagged window to PB-04 ahead of the critical/high tier it
# would otherwise have gotten. PB-04 was excluded here up to that point by
# a deliberate, incident-driven policy (the 2026-11-11 "honeyfile alone
# never auto-isolates" decision, `allow_single_signal_containment` staying
# off) - explicitly re-confirmed with the user before this change, since it
# reverses that policy specifically for the fast-contain path (NOT for
# PB-04's own isolate_host/notify_and_open_case steps below, which still
# require human approval exactly as before - this only adds the same
# narrow freeze-or-kill fast path PB-01/PB-03 already had). The gate below
# already requires a real `process_id` before firing at all, so a bare,
# uncorrelated honey-file touch (`detection_model.note` says "no
# corroborating PID-bearing signal") still gets no automatic action of any
# kind, fast-contain included - this only changes the case where a PID
# genuinely is present.
_FAST_CONTAIN_PLAYBOOK_IDS = frozenset({"PB-01", "PB-03", "PB-04"})

# Experiment V3 (2026-12-03, F19 in docs/security/airdr-fast-freeze-
# signal-limit-*.md): PB-FAST-CONTAIN (SSH SIGSTOP -> kill -9) used to
# fire on ANY PB-01/03/04 trigger. In LockBit run 7 it killed postfix
# `cleanup` twice on ml_anomaly + host_burst - and host_burst is on for
# ~24% of windows on airdr-target (F17), so that is effectively ML alone.
# The automatic kill now needs the quorum plan's rule (§3.4): two or more
# INDEPENDENT malicious groups, at least one of them ML or threat intel.
# host_burst is a host-wide context signal, not a vote about this
# process, so it never counts. Anything short of that still gets its
# PB-01/03/04 record for a human (pending_approval), just no auto-kill.
# A process the fast local watcher already froze is unaffected: its
# PB-FAST-FREEZE case decides (see handle_trigger).
_CONTAIN_VOTE_GROUPS = {
    "ml_anomaly": "ml",
    "zero_day_anomaly": "ml",
    "threat_intel": "ti",
    "network_signal": "network",
    "honeyfile": "decoy",
}


def fast_contain_quorum(trigger: Dict[str, Any]) -> Tuple[bool, List[str]]:
    """(allowed, independent malicious groups) for an automatic kill."""
    groups = {_CONTAIN_VOTE_GROUPS[s] for s in (trigger.get("signals") or []) if s in _CONTAIN_VOTE_GROUPS}
    if trigger.get("honeyfile_triggered"):
        groups.add("decoy")
    # A decoy touch with a real pid keeps its own fast-contain path - an
    # explicit operator decision of 2026-11-29 (see _FAST_CONTAIN_PLAYBOOK_IDS
    # and test_honeyfile_with_pid_now_also_gets_fast_containment); this
    # experiment only targets kills whose sole votes are ML (+ host_burst)
    # or threat intel alone.
    if "decoy" in groups:
        return True, sorted(groups)
    return (len(groups) >= 2 and bool(groups & {"ml", "ti"})), sorted(groups)

# Denial-reason vocabulary (task "human-feedback training loop", 2026-10-15;
# planning/human-feedback-training-loop-spec.md). ONLY "false_positive" is a
# trusted signal that the underlying ML detection itself was wrong - the
# distinction the user explicitly asked for: a denial can mean either "this
# detection was wrong" (a real negative training label) or "the detection
# was real, I just disagree with THIS playbook's response" (not a detection-
# correctness signal at all, and must never be treated as one). `deny()`
# accepts any string (an analyst's own free-text note is still valuable
# audit trail) - only this exact literal is ever trusted by the training
# export below (pipeline/features/live_airdr_human_feedback.py), matching
# this codebase's "never fabricate/guess a label" discipline elsewhere
# (compare ActionStore's own never-raise-vs-trust-the-contract reasoning).
DENIAL_REASON_FALSE_POSITIVE = "false_positive"
DENIAL_REASON_WRONG_PLAYBOOK = "wrong_playbook"
# Added 2026-10-29 (dashboard's own DENIAL_REASONS list) - the detection
# AND the playbook were both correct; this was our own authorized
# activity tripping a real detection (e.g. an administrator's own
# honey-file create/edit/delete - see backend/honeyfiles.py's module
# docstring on why that's expected to raise a genuine alert). Same
# "never trusted as a training signal" status as WRONG_PLAYBOOK/OTHER
# below - only FALSE_POSITIVE above is.
DENIAL_REASON_CONFIRMED_AUTHORIZED_ACTIVITY = "confirmed_authorized_activity"
DENIAL_REASON_OTHER = "other"


def compute_action_id(playbook_id: str, entity: str, host: str, trigger_timestamp: str) -> str:
    """action_id = sha256(playbook_id + entity + host + trigger_timestamp)[:16]
    (arm-playbooks-spec.md's idempotency design). `trigger_timestamp` is
    expected to come from the *trigger payload* (the originating detection
    event's timestamp), not be freshly generated on every call - that's what
    lets a redelivered/retried trigger (e.g. Wazuh re-sending the same alert)
    naturally dedupe to the same action_id. If a caller omits
    trigger_timestamp, ARM falls back to "now", which means retries without an
    explicit timestamp will NOT dedupe - documented, not silently wrong."""
    raw = f"{playbook_id}{entity}{host}{trigger_timestamp}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:16]


def _epoch_to_iso(epoch_seconds: float) -> str:
    """Task "fast-path freeze" (2026-12-02) - `corroboration_deadline` is
    stored/returned as a plain ISO-8601 string, same convention every other
    timestamp field on an ActionRecord already uses (created_at/
    executed_at/etc., all `actions.now_iso()`-shaped) and what the
    dashboard already expects (dashboard/src/lib/types.ts has no concept of
    a bare epoch float anywhere). `self._clock()` itself stays epoch-float
    (same injectable-clock convention TriggerDedupeStore's own `clock`
    param already uses, and what `time.time()` actually returns) - this is
    purely a display-and-wire-format conversion at the two points that
    need it (`ARM.handle_fast_freeze_signal()`/`ARM.sweep_expired_fast_
    freezes()`), not a change to how time is measured internally. Correct
    for a TEST's injected, non-real-wall-clock epoch float too (e.g.
    `1000.0`) - `datetime.fromtimestamp()` only needs a valid float, never
    a real "now", and the resulting ISO string still compares correctly
    against another one built the same way, which is all
    `sweep_expired_fast_freezes()` needs from it."""
    return datetime.fromtimestamp(epoch_seconds, tz=timezone.utc).isoformat()


def _iso_to_epoch(iso_timestamp: str) -> float:
    return datetime.fromisoformat(iso_timestamp).timestamp()


# ---------------------------------------------------------------------------
# Idempotency / action-record store. Pluggable so a real audit-index-backed
# store (task 4.1's ai-rdr-response-audit-* OpenSearch mappings) can replace
# this later without changing ARM's orchestration logic - InMemoryActionStore
# is not hardcoded as the only option, just the default while those mappings
# don't exist yet.
# ---------------------------------------------------------------------------


class ActionStore:
    """Abstract store for action records, keyed by action_id.

    **Never-raise contract (load-bearing, not advisory - same wording as
    `CaseStore`/`ThreatIntelCache`'s own docstrings; added here 2026-10-15,
    retrofitted into `OpenSearchActionStore` below rather than built in
    from the start - disclosed in `planning/testing-validation-report.md`
    §6.3 as a known inconsistency until this fix, and already caused one
    real incident this session: a stale credential's 401 propagated
    through `raise_for_status()` as an uncaught 500 on the entire
    `/api/arm/trigger` call, not a graceful degraded-mode response)**:
    `get()` and `all()` must never raise for an ordinary backend failure -
    connection error, timeout, a non-2xx/404 response, or an unparseable
    body. `get()` must return `None` and `all()` must return `[]` in those
    cases, identical to "nothing found"; `put()` must silently no-op.

    This does trade away a guarantee: a transient GET failure during
    `ARM.handle_trigger()`'s own action_id dedup check is now
    indistinguishable from "no existing action", so a genuinely transient
    OpenSearch blip could in principle let a duplicate action through
    during that one request. Accepted deliberately - the alternative
    (every transient OpenSearch hiccup 500s the entire trigger-handling
    path, as it did live) is strictly worse, and this is the same
    disclosed tradeoff `CaseStore`'s own docstring already makes for
    exactly this reason."""

    def get(self, action_id: str) -> Optional[Dict[str, Any]]:
        raise NotImplementedError

    def put(self, record: Dict[str, Any]) -> None:
        raise NotImplementedError

    def all(self) -> List[Dict[str, Any]]:
        raise NotImplementedError


class InMemoryActionStore(ActionStore):
    """Default store: a process-local dict, guarded by a lock. Fine at ARM's
    current single-process scale (task-breakdown.md S4.5's own note that no
    Redis/broker is needed here). Swap for an OpenSearch-backed ActionStore
    once task 4.1 lands, by implementing the same get/put/all interface."""

    def __init__(self) -> None:
        self._records: Dict[str, Dict[str, Any]] = {}
        self._lock = threading.Lock()

    def get(self, action_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            return self._records.get(action_id)

    def put(self, record: Dict[str, Any]) -> None:
        with self._lock:
            self._records[record["action_id"]] = record

    def all(self) -> List[Dict[str, Any]]:
        with self._lock:
            return list(self._records.values())


class OpenSearchActionStore(ActionStore):
    """Persistent `ActionStore` backed by a dedicated OpenSearch index on
    `airdr-siem`'s indexer.

    **Why this exists**: `InMemoryActionStore` silently loses every pending-
    approval record and action history entry on a process restart - found
    live on 2026-09-29 when an unrelated IRDP deployment restarted
    `airdr-flask` and wiped 3 queued records with no error or trace (see
    `planning/arm-deployment-progress.md`'s "Known limitation" section).
    This is the fix that section pointed at.

    **Deliberately NOT `ai-rdr-response-audit-*`, despite that index looking
    like the obvious target** - that index is the SDD's *immutable,
    append-only* per-event log (one row per playbook_selected/approved/
    executed/undone event), which is already exactly what `AuditLog` above
    produces (its own docstring already calls out swapping its local-JSONL
    writes for a real `ai-rdr-response-audit-*` writer as a separate, later
    step - not done here, a smaller follow-up on its own). What this class
    needs is the opposite shape: one *mutable* record per `action_id`,
    read back and overwritten in place as its status changes
    (pending_approval -> executed -> undone) - a current-state store, not a
    log. Reusing the audit-log index for this would mean either duplicating
    documents per state change (breaking the "one row per action_id"
    get/put semantics `InMemoryActionStore` already has) or writing update-
    in-place documents into an index the SDD explicitly calls immutable.
    Uses its own index (`ai-rdr-arm-action-state` by default) instead - a
    deliberate, disclosed addition beyond the SDD's literal 7 indices, same
    category of judgment call `backend/irdp/normalize.py` already made for
    `ai-rdr-normalized-events-*`'s denormalized convenience fields.

    One document per `action_id` (used as `_id`, so `put()` on an existing
    action_id is an overwrite/update - matching `InMemoryActionStore`'s own
    dict-keyed-by-action_id semantics exactly).

    **Never-raise, matching `ActionStore`'s own contract above** (real fix,
    2026-10-15 - this class originally raised via bare `raise_for_status()`
    calls, predating that contract; already caused one real incident this
    session - a stale `irdp-writer`-adjacent credential's 401 propagated as
    an uncaught 500 on `/api/arm/trigger` instead of degrading. Mirrors
    `OpenSearchCaseStore`'s exact pattern: no `raise_for_status()`, explicit
    `Timeout`/`RequestException` handling, explicit non-2xx/404 handling,
    explicit unparseable-body handling."""

    def __init__(
        self,
        host: str,
        username: str,
        password: str,
        port: int = 9200,
        index: str = "ai-rdr-arm-action-state",
        verify_ssl: bool = False,
        timeout: float = 10.0,
    ) -> None:
        self.host = host
        self.username = username
        self.password = password
        self.port = port
        self.index = index
        self.verify_ssl = verify_ssl
        self.timeout = timeout
        # Real perf fix (backend-wide latency audit, 2026-10-15): every
        # Real*/OpenSearch* class in this codebase previously called bare
        # `requests.get/post/put()`, opening a brand-new TCP+TLS connection
        # on every single call - a real, avoidable cost on EVERY OpenSearch
        # round trip (this store alone is hit at least twice per trigger:
        # the action_id dedup GET, then the record PUT). One `Session` per
        # store instance (itself long-lived - constructed once at
        # `create_app()` time, never per-request) gives real HTTP
        # keep-alive/connection pooling instead - `requests.Session` is
        # documented thread-safe for concurrent use from multiple threads,
        # which matters since `backend/app.py` runs multi-threaded (Flask's
        # own `run()` default - see that module's own comment).
        self._session = requests.Session()
        self._session.auth = (username, password)
        self._session.verify = verify_ssl

    def _url(self, path: str) -> str:
        return f"https://{self.host}:{self.port}/{path}"

    def get(self, action_id: str) -> Optional[Dict[str, Any]]:
        try:
            resp = self._session.get(
                self._url(f"{self.index}/_doc/{action_id}"),
                timeout=self.timeout,
            )
        except requests.exceptions.Timeout:
            return None  # degraded mode - treat exactly like a miss
        except requests.exceptions.RequestException:
            return None

        if resp.status_code == 404:
            return None
        if resp.status_code >= 400:
            # Any other non-2xx response (401/403/500, etc.) - a backend
            # failure, not a crash. No raise_for_status() here (that's
            # exactly the bug being fixed - see class docstring).
            return None

        try:
            return resp.json()["_source"]
        except (ValueError, KeyError, TypeError):
            # 2xx but an unparseable/unexpected body shape - still a
            # failure, not a crash.
            return None

    def put(self, record: Dict[str, Any]) -> None:
        try:
            resp = self._session.put(
                self._url(f"{self.index}/_doc/{record['action_id']}"),
                timeout=self.timeout,
                json=record,
            )
        except requests.exceptions.Timeout:
            return  # silently no-op - never-raise contract (see ActionStore)
        except requests.exceptions.RequestException:
            return

        if resp.status_code >= 400:
            return

    def all(self) -> List[Dict[str, Any]]:
        # Real bug found live, 2026-11-16: this query had no `sort` at all.
        # OpenSearch returns an UNSORTED match_all in shard/internal order,
        # not insertion or chronological order - harmless while the real
        # document count stayed under this method's own `size: 10000` cap,
        # but once this project's own low-severity surfacing pushed the
        # true count past that (confirmed live: 13,002 real documents, this
        # call silently returning only 10,000 of them) which 10,000 came
        # back became arbitrary - genuinely recent records could be
        # entirely absent from the result while much older ones were
        # included, with /api/actions' own already-correct Python-side
        # "sort by created_at desc" (app.py's list_actions()) then merely
        # re-sorting that already-wrong subset. A real, pending high-
        # severity alert sat invisible on the live dashboard because of
        # this - confirmed by re-querying with an explicit sort added.
        # `created_at` is a plain ISO-8601 string (actions.now_iso()'s own
        # format sorts correctly lexicographically, same assumption the
        # since/until string-range filters in app.py's list_actions()
        # already rely on) - confirmed sortable live, no mapping change
        # needed.
        try:
            resp = self._session.post(
                self._url(f"{self.index}/_search"),
                timeout=self.timeout,
                json={
                    "size": 10000,
                    "query": {"match_all": {}},
                    "sort": [{"created_at": {"order": "desc", "unmapped_type": "date", "missing": "_last"}}],
                },
            )
        except requests.exceptions.Timeout:
            return []
        except requests.exceptions.RequestException:
            return []

        if resp.status_code >= 400:
            return []

        try:
            return [hit["_source"] for hit in resp.json()["hits"]["hits"]]
        except (ValueError, KeyError, TypeError):
            return []


class TokenBucket:
    """Simple in-memory token bucket, keyed by an arbitrary string (ARM uses
    the trigger's `entity`, i.e. host+process per arm-playbooks-spec.md).
    Refill model is intentionally simple (full refill every `period` seconds,
    not gradual leak) - enough to enforce "at most `capacity` playbook
    invocations per entity per `period` seconds" without needing Redis at
    ARM's single-process scale."""

    def __init__(self, capacity: int = 1, period: float = 60.0):
        self.capacity = capacity
        self.period = period
        self._state: Dict[str, tuple] = {}
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        with self._lock:
            tokens, last = self._state.get(key, (self.capacity, now))
            if now - last >= self.period:
                tokens = self.capacity
                last = now
            if tokens <= 0:
                self._state[key] = (tokens, last)
                return False
            tokens -= 1
            self._state[key] = (tokens, last)
            return True


TRIGGER_STALE_THRESHOLD_SECONDS = 600.0
"""Disclosed judgment call (real incident found live 2026-12-03): a
`faust-app` restart forces Faust to recover its `entity_windows` table from
its own changelog topic (`airdr-faust-entity-windows-changelog`), and once
that changelog has accumulated a large backlog of already-expired windows
(e.g. left over from the systemd-ambient-activity explosion, before that
exclusion fix landed - see `FAUST_LEVEL_AMBIENT_PROCESS_NAMES`'s own
comment), recovery replays that entire backlog into the table. Faust then
closes every one of those long-expired windows for real, and each closed
window still fires a genuine `trigger_arm()` call - with `created_at` set
to right now, but the window's own `ml_detection.window_start_at` sometimes
hours old. Found live: a single restart flooded `ai-rdr-arm-action-state`
with 42,000+ backlog-replay triggers in ~12 minutes (757 of them sitting in
`pending_approval`), burying genuinely new alerts under hours-old noise on
the dashboard - which is exactly what a human operator (or this project's
own demo) would see as "the dashboard is showing stale alerts". 600s (10
minutes) comfortably covers this project's real end-to-end latency (Falco
capture -> Faust's own 30s tumbling window -> scoring -> this call, normally
well under a minute even under load) while reliably catching backlog
replay, which the live incident showed running hours behind wall-clock."""


def _trigger_age_seconds(trigger: Dict[str, Any]) -> Optional[float]:
    """How many wall-clock seconds old this trigger's own evidence is -
    read from `trigger["ml_detection"]["window_start_at"]`, the same field
    `correlate_honeyfile()` (backend/risk_fusion.py) already treats as "the
    real event time" for honey-file correlation, reused here for the same
    reason: `trigger.get("trigger_timestamp")` is useless for this (see
    `handle_trigger()`'s own line just below - it's always "now", never the
    original detection's own time, for every real caller today).

    Returns `None` - never a false "not stale" via some sentinel like 0 -
    when `ml_detection`/`window_start_at` is missing or unparseable (e.g. a
    honey-file-only trigger with no ML-scored window at all): staleness
    must be actively DISPROVEN by a real, parseable timestamp, never
    assumed from an absent one, so an absent/bad timestamp always falls
    through to "treat as not stale" at the call site below.

    Same "Z"/offset-colon/fractional-second-count defensiveness as
    `_parse_iso_ts()` (backend/risk_fusion.py) and `_parse_ts()`
    (backend/ml_scoring.py) - `window_start_at` is produced by the exact
    same Falco-sourced code path those two already have to handle
    (real Falco timestamps carry nanosecond-precision, 9-digit fractional
    seconds, which bare `datetime.fromisoformat()` rejects - the SAME
    pad-or-truncate-to-6-digits fix those two already needed, duplicated
    locally rather than importing either of those modules' own private
    helpers across the boundary). Missing this step is not hypothetical:
    found live 2026-12-03, minutes after this guard's own first deploy -
    every real backlog-replay trigger's `window_start_at` carries this
    same 9-digit fraction, so without this normalization every one of
    them raised `ValueError` here, was silently treated as "not stale",
    and sailed straight through the guard this function exists to be."""
    ml_detection = trigger.get("ml_detection") or {}
    window_start_at = ml_detection.get("window_start_at")
    if not window_start_at:
        return None
    try:
        normalized = window_start_at.replace("Z", "+00:00")
        normalized = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", normalized)
        normalized = re.sub(r"\.(\d+)", lambda m: "." + (m.group(1) + "000000")[:6], normalized)
        parsed = datetime.fromisoformat(normalized)
    except (ValueError, TypeError, AttributeError):
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return (datetime.now(timezone.utc) - parsed).total_seconds()


DEFAULT_TRIGGER_DEDUPE_DB_PATH = Path(__file__).resolve().parent / "arm_trigger_dedupe.sqlite3"

DEFAULT_TRIGGER_DEDUPE_WINDOW_SECONDS = 120.0
"""Disclosed judgment call, no real incident data to tune this precisely
(same category of guess as DEFAULT_THRESHOLD/confidence_level_for's bands/
PathPredict's DEFAULT_DECAY) - picked to comfortably cover IRDP's normal
10s poll cadence and the backlog-catchup batches actually observed live
(tens of seconds, not minutes) during the 2026-10-15 event-driven-ingest
rehearsal, without being so long that a genuinely NEW signal for the same
entity (e.g. a later, separate escalation) risks being silently swallowed."""


class TriggerDedupeStore:
    """Closes a real gap found live 2026-10-15 (planning/ml-event-driven-
    architecture-spec.md's "Implementation + live validation" section):
    IRDP's poll and the event-driven push path (`backend/live_ingest.py`)
    can independently (re)discover the SAME real ML-anomaly incident and
    each build a trigger with its OWN freshly-generated `trigger_timestamp`
    (neither has ever set one explicitly - see `compute_action_id()`'s own
    docstring: "if a caller omits trigger_timestamp... retries will NOT
    dedupe - documented, not silently wrong"). Only ARM's existing
    per-entity `TokenBucket` protected against this in practice, and only
    because its 60s window happened to be wider than every real lag
    observed - an accident of timing, not a guarantee.

    This store does NOT try to make the two paths' windowing computations
    agree on a shared timestamp (push and poll build their `(sample_id,
    process_id)`-relative `t_seconds` from different, not-reliably-
    comparable batches - see `ml_scoring.build_windowing_frame()`'s own
    docstring on why `t_seconds` is relative to "this row's OWN group's
    earliest timestamp" rather than any shared absolute clock). Instead it
    records, explicitly, "a push-sourced action already exists for this
    (entity, playbook_id) as of this real wall-clock moment" - `ARM.
    handle_trigger()` consults it ONLY when the INCOMING trigger is NOT
    itself push-sourced (see that method's own comment for why this
    asymmetry matters: it must never intercept the event-driven push
    path's OWN repeated debounce-tick triggers, which the existing
    `TokenBucket` already handles correctly and
    `test_rate_limit_rejects_burst_for_same_entity` already locks in) -
    this is specifically "has the FASTER path already handled what the
    SLOWER, catch-up path is now re-discovering," not a general
    same-entity rate limit (ARM already has one of those).

    SQLite, not OpenSearch, deliberately: ARM only ever runs as one
    process on one host (no horizontal scaling in this project, same
    assumption `TokenBucket`'s own docstring already makes about not
    needing Redis) - a local file gives the restart-survival
    `InMemoryActionStore` was replaced for (see `OpenSearchActionStore`'s
    own docstring on that real 2026-09-29 incident) with zero added
    network latency per trigger and zero new OpenSearch credential/index to
    provision, unlike a third option considered (querying `ActionStore.
    all()` on every trigger) which would add a real round trip to the one
    code path this whole feature exists to make faster.

    Never raises (same never-raise discipline as `ThreatIntelCache`): a
    dedup-ledger failure of any kind must degrade to "treat this as a new,
    undeduped trigger" - losing this protection for one trigger is far
    better than letting an auxiliary concern crash the primary ARM flow.
    """

    def __init__(
        self,
        db_path: Optional[Path] = None,
        window_seconds: float = DEFAULT_TRIGGER_DEDUPE_WINDOW_SECONDS,
        clock: Any = time.time,
    ) -> None:
        import sqlite3

        self.window_seconds = window_seconds
        # Injectable, defaulting to the real `time.time` - NOT something a
        # test should reach by monkeypatching the shared stdlib `time`
        # module (see backend/live_ingest.py's LiveWindowBuffer docstring
        # for the real hang that approach caused elsewhere in this same
        # codebase).
        self._clock = clock
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(db_path or DEFAULT_TRIGGER_DEDUPE_DB_PATH), check_same_thread=False)
        # WAL mode + a real busy_timeout (backend-wide latency audit,
        # 2026-10-15, done while evaluating gunicorn - unlike `threaded=
        # True`'s in-process threads, gunicorn's worker MODEL is multiple
        # separate OS processes, each opening its OWN connection to this
        # SAME file. SQLite's default rollback-journal mode serializes
        # writers and can raise "database is locked" under real
        # cross-process write contention; WAL mode lets readers and the
        # one active writer proceed concurrently, and busy_timeout makes a
        # genuinely-contended write retry (up to 5s) instead of failing
        # immediately - this store's own `find_recent_push_trigger()`/
        # `record_push_trigger()` already treat any failure as a miss/
        # no-op, so this is pure robustness, not a behavior change.
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA busy_timeout=5000")
        self._conn.execute(
            "CREATE TABLE IF NOT EXISTS trigger_dedupe ("
            "entity TEXT NOT NULL, playbook_id TEXT NOT NULL, "
            "action_id TEXT NOT NULL, created_epoch REAL NOT NULL, "
            "PRIMARY KEY (entity, playbook_id))"
        )
        self._conn.commit()

    def find_recent_push_trigger(self, entity: str, playbook_id: str) -> Optional[str]:
        """Returns the `action_id` of a still-live (not yet expired)
        push-sourced trigger recorded for (entity, playbook_id), or `None`
        on a miss - including an expired entry or any backend failure,
        which must both behave exactly like a miss."""
        try:
            with self._lock:
                row = self._conn.execute(
                    "SELECT action_id, created_epoch FROM trigger_dedupe WHERE entity = ? AND playbook_id = ?",
                    (entity, playbook_id),
                ).fetchone()
        except Exception:
            return None
        if row is None:
            return None
        action_id, created_epoch = row
        if self._clock() - created_epoch >= self.window_seconds:
            return None  # expired - treat exactly like a miss
        return action_id

    def record_push_trigger(self, entity: str, playbook_id: str, action_id: str) -> None:
        """Records that a push-sourced trigger just created `action_id` for
        (entity, playbook_id), to be found by `find_recent_push_trigger()`
        until `window_seconds` elapse. Silently no-ops on any backend
        failure - a lost dedup-ledger write is low-stakes (worst case, the
        existing `TokenBucket` still catches a same-window repeat; see this
        class's own docstring), never allowed to propagate."""
        try:
            with self._lock:
                self._conn.execute(
                    "INSERT OR REPLACE INTO trigger_dedupe (entity, playbook_id, action_id, created_epoch) "
                    "VALUES (?, ?, ?, ?)",
                    (entity, playbook_id, action_id, self._clock()),
                )
                self._conn.commit()
        except Exception:
            pass


def load_allow_list(path: Path) -> Dict[str, List[str]]:
    """Static allow-list of host/path patterns that can never be auto-executed
    against, regardless of tier (arm-playbooks-spec.md's allow-list design).
    Missing file -> empty allow-list (nothing extra gated), so a fresh
    checkout without a customized critical_assets.yml still behaves
    sensibly."""
    if not path.exists():
        return {"hosts": [], "paths": []}
    with open(path) as f:
        data = yaml.safe_load(f) or {}
    return {"hosts": list(data.get("hosts") or []), "paths": list(data.get("paths") or [])}


def host_is_allow_listed(host: str, allow_list: Dict[str, List[str]]) -> bool:
    return any(fnmatch.fnmatch(host, pattern) for pattern in allow_list.get("hosts", []))


class ResponseAuditWriter:
    """Abstract writer for one real `ai-rdr-response-audit-*` document per
    audit event - the real OpenSearch backing `AuditLog`'s own docstring has
    pointed at ("task 4.1's ai-rdr-response-audit-* OpenSearch mappings")
    since this module was first written. Plain NotImplementedError methods,
    not an `abc.ABC` - matching this file's own `ActionStore`'s existing
    convention, not AICM's (a different module, different established
    style)."""

    def write(self, doc: Dict[str, Any]) -> None:
        raise NotImplementedError


# Maps AuditLog's own free-form `event` values (the only vocabulary this
# module has ever used - see every `self.audit.write({"event": ..., ...})`
# call site above) onto the SDD's `action_status` field. Judgment call, same
# disclosed-guess discipline as every other field the SDD leaves untyped
# (see setup_airdr_index_mappings.yml's own "judgment call" comments for
# action_id/action_type/target_entity/executed_by/rollback_status - none of
# these 5 are typed OR given a value vocabulary in the SDD either).
#: `executed_by`/`*_by` value for anything ARM does without an analyst.
ACTOR_SYSTEM = "system"

_EVENT_ACTION_STATUS = {
    "trigger_logged_only": "logged_only",
    "trigger_deduped": "deduped",
    "trigger_rate_limited": "rate_limited",
    "playbook_selected": "pending_approval",
    "playbook_executed": "executed",
    "action_approved": "approved",
    "action_denied": "denied",
    "action_undone": "undone",
}


def _rollback_status_from_undo_results(undo_results: Optional[List[Dict[str, Any]]]) -> Optional[str]:
    """Collapses `undo()`'s own per-step `undo_results` list (each step
    independently reversed/not_reversible/unknown/failed/skipped - see
    `ARM.undo()`) into one `rollback_status` value for this single audit
    row, since the SDD's data dictionary gives this field no structure
    beyond a bare `keyword`. "reversed" only when every step that was
    actually attempted succeeded; "partial" when the results are mixed;
    "failed" only when every step failed - an honest rollup, not hiding a
    partial rollback behind an optimistic single word."""
    if not undo_results:
        return None
    statuses = {r.get("status") for r in undo_results}
    if statuses <= {"reversed", "not_reversible"}:
        return "reversed"
    if statuses == {"failed"}:
        return "failed"
    return "partial"


def _event_to_response_audit_doc(event: Dict[str, Any]) -> Dict[str, Any]:
    """Translates one of `AuditLog.write()`'s own free-form event dicts (see
    every call site above - `{"event": ..., "action_id": ..., ...}`, shape
    varies per event type) into the SDD's named `ai-rdr-response-audit-*`
    schema (setup_airdr_index_mappings.yml: action_id/action_type/
    action_status/target_entity/executed_by/rollback_status/playbook_id).

    `executed_by` is the event's `actor`: the signed-in user for an
    analyst's approve/deny/undo (the JWT `sub` the HTTP route passes in),
    `"system"` for everything ARM does on its own (triggers, automatic
    playbooks, fast-freeze sweeps) and for events that carry no actor.

    `target_entity` falls back through `entity` -> `host` -> the nested
    `trigger` payload's own `entity`/`host` (the `trigger_logged_only`/
    `trigger_deduped`/`trigger_rate_limited` events carry these one level
    deeper than the others - see their own call sites)."""
    event_type = event.get("event", "unknown")
    trigger = event.get("trigger") or {}
    target_entity = event.get("entity") or event.get("host") or trigger.get("entity") or trigger.get("host")
    return {
        "action_id": event.get("action_id"),
        "action_type": event_type,
        "action_status": _EVENT_ACTION_STATUS.get(event_type, event_type),
        "playbook_id": event.get("playbook_id"),
        "target_entity": target_entity,
        "executed_by": event.get("actor") or ACTOR_SYSTEM,
        "rollback_status": _rollback_status_from_undo_results(event.get("undo_results")),
    }


class OpenSearchResponseAuditWriter(ResponseAuditWriter):
    """Real implementation, backed by the SDD's own named, *immutable,
    append-only* index (`ai-rdr-response-audit-*` - deliberately NOT a
    single concrete index: unlike `OpenSearchActionStore`/
    `OpenSearchCaseStore`, which each need one fixed name for a get/put-by-
    id call, this writer never reads anything back - one real audit event
    becomes one new document with an OpenSearch-assigned id, matching
    `backend/irdp/writer.py`'s `OpenSearchEventWriter` exactly (also
    append-only, also daily-rotating, same `{prefix}-{YYYY.MM.DD}` index
    naming - the correct precedent here, not the keyed stores).

    Never-raise discipline (see `ResponseAuditWriter`'s own implied
    contract via `AuditLog.write()`'s callers, none of which expect or
    handle an exception from an audit write): a lost audit row is a real,
    disclosed cost - same tier as `IncidentTrackerStore`'s own "what's the
    worst case" reasoning - but must never be allowed to break the actual
    ARM operation (`handle_trigger`/`approve`/`deny`/`undo`) it's auditing
    in the first place. No `raise_for_status()`, explicit `Timeout`/
    `RequestException`/non-2xx handling - the same discipline this
    project's own `OpenSearchThreatIntelCache` had to be retrofitted with
    after shipping without it (task 4.3b); built in here from the start."""

    def __init__(
        self,
        host: str,
        username: str,
        password: str,
        port: int = 9200,
        index_prefix: str = "ai-rdr-response-audit",
        verify_ssl: bool = False,
        timeout: float = 10.0,
    ) -> None:
        self.host = host
        self.username = username
        self.password = password
        self.port = port
        self.index_prefix = index_prefix
        self.verify_ssl = verify_ssl
        self.timeout = timeout
        # Real perf fix - see OpenSearchActionStore.__init__'s own comment
        # for the full reasoning (this class is the OTHER write that fires
        # on every single ARM audit event - connection reuse matters here
        # at least as much).
        self._session = requests.Session()
        self._session.auth = (username, password)
        self._session.verify = verify_ssl

    def _index_name(self) -> str:
        import datetime

        today = datetime.datetime.now(datetime.timezone.utc).strftime("%Y.%m.%d")
        return f"{self.index_prefix}-{today}"

    def write(self, doc: Dict[str, Any]) -> None:
        try:
            self._session.post(
                f"https://{self.host}:{self.port}/{self._index_name()}/_doc",
                timeout=self.timeout,
                json=doc,
            )
        except requests.exceptions.Timeout:
            return
        except requests.exceptions.RequestException:
            return
        # Any status code (2xx or not) ends here - never-raise, and there's
        # no caller-visible return value to report a non-2xx through either
        # (see class docstring: a lost audit row is disclosed, not fatal).


class AuditLog:
    """Append-only JSON-lines audit log - the explicit local-file interim
    arm-playbooks-spec.md calls for. Always writes the local file (every
    test and every current caller depends on this remaining true); when a
    real `response_audit_writer` is given (task 4.1 Phase B, Ansible
    credential `setup_airdr_aicm_opensearch.yml`'s sibling), ALSO translates
    and writes a real `ai-rdr-response-audit-*` document per event, via
    `_event_to_response_audit_doc()`. Dual-write, not a swap - local-file
    tests/dev stay exactly as they were; only a caller that actually passes
    a real writer (i.e. production, once deployed) gets the real index
    write too. Callers only ever depend on `.write(event_dict)`."""

    def __init__(self, path: Path, response_audit_writer: Optional[ResponseAuditWriter] = None):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self.response_audit_writer = response_audit_writer

    def write(self, event: Dict[str, Any]) -> None:
        record = {"logged_at": actions.now_iso(), **event}
        with self._lock:
            with open(self.path, "a") as f:
                f.write(json.dumps(record, default=str) + "\n")
        if self.response_audit_writer is not None:
            self.response_audit_writer.write(_event_to_response_audit_doc(record))


def select_playbook(trigger: Dict[str, Any]) -> Optional[playbooks.Playbook]:
    """Select a playbook purely from the trigger payload, per Tables 6.4.1a
    (tier -> mode) and 6.4.1c (trigger -> playbook):

    - A honey-file signal always routes to PB-04, regardless of risk_tier -
      Table 6.4.1c gives PB-04 its own trigger ("any honey-file access"),
      distinct from PB-01's "critical risk / confirmed encryption" even
      though both sit at the Critical tier in Table 6.4.1a.
    - Otherwise, risk_tier maps directly: critical -> PB-01, high -> PB-03,
      medium -> PB-02.
    - Low tier has no playbook of its own - Table 6.4.1a's Low-tier action is
      "increase monitoring; log; enrich case" (already just passive logging),
      so `None` is returned and the caller logs the trigger without invoking
      any playbook, rather than inventing a stub PB-00.
    """
    signals = trigger.get("signals") or []
    if trigger.get("honeyfile_triggered") or "honeyfile" in signals:
        return playbooks.PB_04

    tier = (trigger.get("risk_tier") or "").strip().lower()
    if tier == "critical":
        return playbooks.PB_01
    if tier == "high":
        return playbooks.PB_03
    if tier == "medium":
        return playbooks.PB_02
    return None


def effective_risk_tier(trigger: Dict[str, Any]) -> Optional[str]:
    """The real severity tier a trigger belongs to - NOT always the
    literal `trigger.risk_tier` field. Real gap found live 2026-10-29:
    Table 6.4.1a classifies every honey-file access at the Critical tier
    (select_playbook()'s own docstring above cites this exactly), but the
    Wazuh active-response hook (ansible-devops-staff's setup_airdr_arm_
    active_response.yml) never sends `risk_tier` for a honeyfile-sourced
    trigger - it doesn't need to, since select_playbook() bypasses tier-
    checking for that signal entirely. The field being simply absent made
    every honeyfile ActionRecord (historical and future) show a blank "-"
    severity on the dashboard, get excluded from the Critical Alerts KPI,
    and never match a Severity=Critical filter.

    Centralizing the rule here - rather than duplicating "honeyfile ==
    critical" in app.py's filter/KPI-count/serialization separately -
    means it applies uniformly and retroactively with no backfill of
    already-stored records: every honeyfile ActionRecord already carries
    `signals`/`honeyfile_triggered`, this just reads that correctly.

    Task "wire-honeyfile-into-fusion" (2026-11-11): a honey-file trigger's
    tier is no longer unconditionally "critical". When `ARM.handle_trigger()`
    has computed a Final Detection Model verdict for this trigger (stamped
    under `trigger["detection_model"]` - see `_pb04_steps()`'s matching
    docstring in playbooks.py for the full reasoning), the tier instead
    follows `containment_eligible`: "critical" when a PID-bearing signal
    corroborated the honey-file access (or always, if that policy flag is
    on), "high" otherwise - still visibly urgent, just not the tier PB-04's
    automatic isolate_host step requires. `detection_model` being entirely
    absent (direct caller bypassing `handle_trigger()`, or a historical
    pre-this-task ActionRecord) keeps the old flat-critical reading,
    unchanged - same fallback contract as before this task."""
    signals = trigger.get("signals") or []
    if trigger.get("honeyfile_triggered") or "honeyfile" in signals:
        detection_model = trigger.get("detection_model")
        if detection_model is None:
            return "critical"
        return "critical" if detection_model.get("containment_eligible") else "high"
    return trigger.get("risk_tier")


class ARM:
    def __init__(
        self,
        controller: HostController,
        action_store: Optional[ActionStore] = None,
        rate_limiter: Optional[TokenBucket] = None,
        allow_list_path: Optional[Path] = None,
        audit_log_path: Optional[Path] = None,
        response_audit_writer: Optional[ResponseAuditWriter] = None,
        trigger_dedupe_store: Optional[TriggerDedupeStore] = None,
        trigger_dedupe_db_path: Optional[Path] = None,
        event_bus: Optional[EventBus] = None,
        detection_store: Optional[DetectionStore] = None,
        event_writer: Optional[EventWriter] = None,
        threat_intel_client: Optional[ThreatIntelClient] = None,
        allow_single_signal_containment: bool = False,
        honeyfile_correlation_window_seconds: float = DEFAULT_HONEYFILE_CORRELATION_WINDOW_SECONDS,
        clock: Any = time.time,
    ):
        self.controller = controller
        self.store = action_store or InMemoryActionStore()
        self.rate_limiter = rate_limiter or TokenBucket(capacity=1, period=60.0)
        self.allow_list = load_allow_list(Path(allow_list_path or DEFAULT_ALLOW_LIST_PATH))
        self.audit = AuditLog(Path(audit_log_path or DEFAULT_AUDIT_LOG_PATH), response_audit_writer)
        self.trigger_dedupe = trigger_dedupe_store or TriggerDedupeStore(
            Path(trigger_dedupe_db_path or DEFAULT_TRIGGER_DEDUPE_DB_PATH)
        )
        # Task B0.3 (SSE event stream) - None is a real, supported mode
        # (every existing caller/test before this task), not just a
        # placeholder: ARM must work with no dashboard listening at all.
        # See backend/events.py's own module docstring for the full
        # design.
        self.event_bus = event_bus
        # Task "wire-honeyfile-into-fusion" (2026-11-11) - None is a real,
        # supported mode too (every existing caller/test before this task):
        # with no detection_store, honey-file triggers fall back to
        # _pb04_steps()'s/effective_risk_tier()'s own documented
        # detection_model-absent behavior (unconditional isolate/critical,
        # unchanged from before this task) rather than failing to construct
        # ARM at all. `allow_single_signal_containment` is the Final
        # Detection Architecture doc's own open §10.2 policy question
        # ("whether single-signal containment is ever permitted") -
        # defaulted off here for the exact same reason
        # `final_detection_model()` itself defaults it off: this is the
        # team/supervisor sign-off switch, not something this task flips.
        self.detection_store = detection_store
        # Real gap found live 2026-11-19: GET /api/detections and the Live
        # Event Stream's own "ML" rows (anomaly score, model prediction)
        # are fed exclusively by backend/irdp/pipeline.py's own direct
        # writer.write_ml_detection() call - IRDP's poll path, now stopped
        # (Track 5 of the Falco/Kafka/Faust redesign). Every OTHER trigger
        # source (the Faust bridge included) only ever called this
        # function, which never wrote to that feed at all - so a real,
        # scored detection reached ARM/the dashboard's action list fine,
        # but vanished entirely from the score/ML feed the moment IRDP
        # stopped running. Centralized here (not duplicated into every
        # trigger source) so ANY current or future trigger source gets
        # this feed for free - see handle_trigger()'s own write below.
        self.event_writer = event_writer
        # None is a real, supported mode (every existing caller/test before
        # this task): with no threat_intel_client, the honeyfile path's own
        # detection_model simply carries no threat-intel signal, same as
        # today - see _honeyfile_detection_model()'s own docstring.
        self.threat_intel_client = threat_intel_client
        self.allow_single_signal_containment = allow_single_signal_containment
        self.honeyfile_correlation_window_seconds = honeyfile_correlation_window_seconds
        # Task "fast-path freeze" (2026-12-02) - injectable, defaulting to
        # the real `time.time`, same reasoning TriggerDedupeStore's own
        # `clock` param already gives: a test driving
        # sweep_expired_fast_freezes()'s deadline logic needs to move time
        # forward deterministically, never by actually sleeping for
        # FAST_FREEZE_CORROBORATION_WINDOW_SECONDS.
        self._clock = clock

    def _honeyfile_threat_intel_result(self, host: str, process_id: Optional[int]):
        """Task "wire-threat-intel-into-honeyfile-fusion" (2026-12-02) -
        the real gap `_honeyfile_detection_model()` used to hardcode None
        for: no threat-intel lookup ever ran on the honey-file path. Hashes
        the live process M3's own Falco correlation already resolved a PID
        for (never the honeyfile decoy's own content - fixed bait text,
        no malware signature) and checks it against the same
        threat-intel backend M2's `fuse()` path already uses.

        Never raises - no threat_intel_client configured, no process_id to
        check, a process that's already exited (hash_process_binary()'s
        own None), or a lookup failure all degrade to None here, same
        never-raise contract as the ml_detection lookup just above this
        method's own caller."""
        if self.threat_intel_client is None or process_id is None:
            return None
        try:
            file_hash = self.controller.hash_process_binary(host, process_id)
            if not file_hash:
                return None
            return self.threat_intel_client.lookup({"hash": file_hash})
        except Exception:
            return None

    def _honeyfile_detection_model(self, trigger: Dict[str, Any], host: str, trigger_timestamp: str) -> Dict[str, Any]:
        """Task "wire-honeyfile-into-fusion" (2026-11-11) - the actual
        wiring gap item 11 named: find the most recent PID-bearing ML
        detection for this host (via `self.detection_store`, the same
        read-only `ai-rdr-ml-detections-*` feed the Alerts/Dashboard
        screens already read - B0.1) and run it plus this honey-file
        access through `risk_fusion.final_detection_model()`. Never raises
        - a detection_store failure degrades to "no ML detection available"
        (same never-raise contract as `DetectionStore.list()` itself),
        never a crash on the honey-file path.

        Real gap closed 2026-12-02 ("wire-threat-intel-into-honeyfile-
        fusion"): the threat-intel leg below used to be hardcoded None -
        M4 was simply never asked on this path, even though
        final_detection_model() has always accepted a real
        ThreatIntelResult here. See _honeyfile_threat_intel_result()'s own
        docstring for how the real lookup is sourced.

        Returns the verdict as a plain dict (dataclasses.asdict-shaped
        subset: `tier`/`containment_eligible`/`note`, plus the nested
        correlation's own outcome/note) - a plain dict, not the
        `DetectionModelVerdict` dataclass itself, so it round-trips
        through `trigger`/the stored ActionRecord/JSON (audit log, API
        responses) the same way every other trigger field already does."""
        ml_detection = None
        if self.detection_store is not None:
            try:
                recent = self.detection_store.list(limit=1, host_id=host)
            except Exception:
                recent = []
            if recent:
                ml_detection = recent[0]

        threat_intel_result = self._honeyfile_threat_intel_result(host, trigger.get("process_id"))

        evidence = HoneyFileEvidence(
            triggered=True,
            host_id=host,
            timestamp=trigger_timestamp,
            file_path=trigger.get("file_path"),
            # Real gap fixed 2026-12-01: this was omitted entirely, so
            # correlate_honeyfile() always fell through to its ml_detection-
            # only path and reported "no corroborating PID-bearing signal"
            # on the dashboard even when M3's own Falco correlation (M3's
            # run_m3_watcher.py, ansible-devops-staff) HAD already resolved
            # a real PID into this exact trigger's top-level process_id
            # field (the same field that fixed the dashboard's "Not
            # captured" display - see that fix's own commit). See
            # HoneyFileEvidence/correlate_honeyfile()'s own docstrings in
            # risk_fusion.py for the full history.
            process_id=trigger.get("process_id"),
        )
        verdict = final_detection_model(
            ml_detection,
            threat_intel_result,
            evidence,
            allow_single_signal_containment=self.allow_single_signal_containment,
            correlation_window_seconds=self.honeyfile_correlation_window_seconds,
        )
        result = {
            "tier": verdict.tier,
            "containment_eligible": verdict.containment_eligible,
            "note": verdict.note,
            "correlation": {"outcome": verdict.correlation.outcome, "note": verdict.correlation.note},
        }
        if threat_intel_result is not None:
            result["threat_intel"] = {
                "matched": threat_intel_result.matched,
                "indicator": threat_intel_result.indicator,
                "source": threat_intel_result.source,
            }
        return result

    def handle_trigger(self, trigger: Dict[str, Any]) -> Dict[str, Any]:
        host = trigger.get("host")
        entity = trigger.get("entity") or host
        if not host or not entity:
            return {"status": "rejected", "reason": "trigger missing required 'host' (and/or 'entity')"}

        # Stale-backlog-replay guard (see TRIGGER_STALE_THRESHOLD_SECONDS'
        # own comment for the real incident this closes) - deliberately the
        # very first thing after the host/entity check, before fast-freeze
        # reconciliation/dedup/the ActionStore: a trigger whose own evidence
        # is hours old should never reconcile an open fast-freeze, consume a
        # dedup/rate-limit slot, or produce a dashboard-visible record -
        # none of that is "wrong" for this trigger specifically, it's just
        # not a live detection. Still audited (so this is traceable, not a
        # silent drop) via a dedicated event, distinct from every other
        # audit event this function writes below.
        age_seconds = _trigger_age_seconds(trigger)
        if age_seconds is not None and age_seconds > TRIGGER_STALE_THRESHOLD_SECONDS:
            self.audit.write(
                {
                    "event": "trigger_stale_dropped",
                    "entity": entity,
                    "host": host,
                    "age_seconds": age_seconds,
                }
            )
            return {
                "status": "dropped_stale",
                "reason": (
                    f"trigger evidence is {age_seconds:.0f}s old (> "
                    f"{TRIGGER_STALE_THRESHOLD_SECONDS:.0f}s threshold) - a backlog replay, not a "
                    "live detection"
                ),
                "age_seconds": age_seconds,
            }

        # trigger_timestamp is part of the idempotency key on purpose - see
        # compute_action_id()'s docstring. Computed before honey-file
        # correlation below (task "wire-honeyfile-into-fusion") since the
        # correlation itself needs the trigger's own real timestamp, not
        # "now".
        trigger_timestamp = trigger.get("trigger_timestamp") or actions.now_iso()

        signals = trigger.get("signals") or []
        is_honeyfile_for_fusion = bool(trigger.get("honeyfile_triggered") or "honeyfile" in signals)
        if is_honeyfile_for_fusion and "detection_model" not in trigger:
            # A shallow copy, not a mutation of the caller's own dict -
            # every downstream read (select_playbook/effective_risk_tier/
            # build_steps/the stored ActionRecord) sees the enriched
            # version; the caller's original trigger payload is untouched.
            trigger = {**trigger, "detection_model": self._honeyfile_detection_model(trigger, host, trigger_timestamp)}

        # Task "fast-path freeze" (2026-12-02) - see _FAST_FREEZE_PLAYBOOK_ID's
        # own module-level comment for the full design. Deliberately BEFORE
        # the dedup/rate-limit checks just below: whether THIS trigger's own
        # dashboard record gets deduped/rate-limited is a separate, noise-
        # control concern from whether it's real new evidence that should
        # resolve an already-open fast-freeze - a redelivered/rate-limited
        # trigger still carries a real (if repeated) signal worth checking
        # against. Idempotent either way (confirming an already-confirmed,
        # or already-cleared, record is a safe no-op - see
        # _reconcile_fast_freeze()'s own docstring), so running it on every
        # call, dedup outcome notwithstanding, is never wrong.
        self._reconcile_fast_freeze(trigger, entity, host)

        # Real gap found live (2026-11-15): a "low" tier trigger (no
        # playbook) used to return here immediately, before ever reaching
        # the dedup/rate-limit checks or the ActionStore - so it was
        # invisible on the dashboard no matter what called this function
        # with whatever risk_tier. Low tier still gets no playbook and is
        # never auto-executed (Table 6.4.1a's own stated action for it is
        # "increase monitoring; log; enrich case" - passive, not a
        # remediation), but it now produces a real, visible, "logged"-
        # status ActionRecord, routed through the exact same dedup/rate-
        # limiting every other tier already gets below - see
        # send_trigger_if_needed()'s own updated docstring (risk_fusion.py)
        # for why this couldn't just be done by widening
        # ARM_NOTIFIABLE_TIERS instead. effective_playbook_id/_name are a
        # stable sentinel (never looked up in playbooks.PLAYBOOKS, since
        # is_log_only forces auto_execute False below - _execute() is
        # never called for this id) used only for compute_action_id()'s
        # own idempotency key and for display.
        playbook = select_playbook(trigger)
        is_log_only = playbook is None
        effective_playbook_id = playbook.id if playbook is not None else _LOG_ONLY_PLAYBOOK_ID
        effective_playbook_name = playbook.name if playbook is not None else _LOG_ONLY_PLAYBOOK_NAME

        action_id = compute_action_id(effective_playbook_id, entity, host, trigger_timestamp)

        existing = self.store.get(action_id)
        if existing is not None:
            # Dedupe before consuming a rate-limit token: a redelivered/
            # retried trigger is the "same" event, not a new invocation.
            self.audit.write(
                {
                    "event": "trigger_deduped",
                    "action_id": action_id,
                    "playbook_id": existing.get("playbook_id"),
                    "entity": existing.get("entity"),
                    "host": existing.get("host"),
                }
            )
            return {"status": "deduped", "action_id": action_id, "existing_status": existing["status"]}

        # Cross-path dedup (task ml-event-driven-ingest's disclosed gap,
        # 2026-10-15 - see TriggerDedupeStore's own docstring for the full
        # reasoning). Deliberately asymmetric: only checked when the
        # INCOMING trigger is NOT itself push-sourced, so this can only
        # ever catch "a slower path (IRDP's poll) is re-discovering what
        # the event-driven push path already handled" - never the push
        # path's own repeated debounce-tick triggers for the same still-
        # open window, which the existing TokenBucket below already
        # handles correctly (and which
        # test_rate_limit_rejects_burst_for_same_entity already locks in -
        # that test never sets "source", so it can never match here).
        # Scoped away from honey-file triggers too: that path already has
        # its own working dedup via Wazuh's own redelivery timestamp
        # (arm-trigger.py sets trigger_timestamp from the real alert), and
        # was proven live before this task - not to be touched by it.
        signals = trigger.get("signals") or []
        is_honeyfile = bool(trigger.get("honeyfile_triggered") or "honeyfile" in signals)
        is_push_sourced = trigger.get("source") == "event_driven_push"
        if not is_honeyfile and not is_push_sourced:
            recent_action_id = self.trigger_dedupe.find_recent_push_trigger(entity, effective_playbook_id)
            if recent_action_id is not None:
                recent_record = self.store.get(recent_action_id)
                self.audit.write(
                    {
                        "event": "trigger_deduped_cross_path",
                        "action_id": recent_action_id,
                        "entity": entity,
                        "playbook_id": effective_playbook_id,
                    }
                )
                return {
                    "status": "deduped",
                    "action_id": recent_action_id,
                    "existing_status": recent_record["status"] if recent_record else "unknown",
                }

        if not self.rate_limiter.allow(entity):
            self.audit.write(
                {"event": "trigger_rate_limited", "entity": entity, "playbook_id": effective_playbook_id}
            )
            return {"status": "rate_limited", "reason": f"rate limit exceeded for entity {entity!r}"}

        # Write every scored ML detection this trigger carries to the same
        # ai-rdr-ml-detections-* feed backend/irdp/pipeline.py's own
        # write_ml_detection() call used to keep populated (see
        # self.event_writer's own docstring in __init__ for the full gap
        # this closes). A honey-file-only trigger with no "ml_detection"
        # key is a real, expected case (not every trigger has a score to
        # publish) - skipped, not a null write. Stamped onto `trigger`
        # itself (mirrors pipeline.py's own "stamped here, once, at write
        # time" convention exactly) so the SAME detection_id reaches the
        # stored ActionRecord below, letting the dashboard's Live Event
        # Stream cross-link its FUSE/RESP rows back to this ML row.
        ml_detection = trigger.get("ml_detection")
        if self.event_writer is not None and ml_detection is not None:
            doc = dict(ml_detection)
            doc.setdefault("detection_id", uuid.uuid4().hex)
            doc.setdefault("@timestamp", actions.now_iso())
            try:
                self.event_writer.write_ml_detection(doc)
                self.event_writer.flush()
            except Exception:
                # Never-raise contract, same reasoning ActionStore's own
                # docstring already states for this class of failure: a
                # transient OpenSearch hiccup degrades this one feed, not
                # the whole trigger-handling path (the action record/ARM
                # response below is unaffected either way).
                self.audit.write({"event": "ml_detection_write_failed", "entity": entity, "host": host})
            else:
                trigger = {**trigger, "ml_detection": doc}

        # Allow-list is checked before the approval-gate decision below, not
        # instead of it (arm-playbooks-spec.md): an allow-listed host forces
        # pending_approval even for PB-02, which would otherwise auto-execute.
        allow_listed = host_is_allow_listed(host, self.allow_list)

        record: Dict[str, Any] = {
            "action_id": action_id,
            "playbook_id": effective_playbook_id,
            "playbook_name": effective_playbook_name,
            "entity": entity,
            "host": host,
            "trigger": trigger,
            "trigger_timestamp": trigger_timestamp,
            "created_at": actions.now_iso(),
            "status": "logged" if is_log_only else "pending_approval",
            "results": [],
            "allow_listed": allow_listed,
        }

        auto_execute = (not is_log_only) and (effective_playbook_id == _AUTO_EXECUTE_PLAYBOOK_ID) and not allow_listed

        self.store.put(record)
        # Task B0.3 - one "action_created" event here, covering BOTH the
        # pending_approval case and the already-auto-executed terminal
        # case below in a single publish: _execute()'s own internal
        # store.put() (a few lines down, for the auto_execute branch)
        # deliberately does NOT publish a second event - by the time any
        # SSE subscriber's refetch reaches this record, handle_trigger()
        # has already returned and the record's final state (whichever
        # it is) is already persisted, so a second event here would only
        # ever be redundant, never necessary.
        if self.event_bus is not None:
            self.event_bus.publish({"type": "action_created", "action_id": action_id})
        self.audit.write(
            {
                "event": "trigger_logged_only" if is_log_only else "playbook_selected",
                "action_id": action_id,
                "playbook_id": effective_playbook_id,
                "auto_execute": auto_execute,
                "allow_listed": allow_listed,
            }
        )

        if is_push_sourced and not is_honeyfile:
            # Recorded AFTER store.put() - only a genuinely NEW action
            # (one that passed every dedup/rate-limit check above) should
            # ever be findable by a later cross-path lookup.
            self.trigger_dedupe.record_push_trigger(entity, effective_playbook_id, action_id)

        # Task "automated process containment" (2026-11-16, extended to
        # PB-04 2026-11-29) - see module docstring's own section on this.
        # Independent of auto_execute below (PB-01/PB-03/PB-04 never
        # auto_execute - that's the whole point of this being a SEPARATE
        # record, not a loosening of that gate).
        # Gated on the SAME allow_listed check the main record's own
        # auto_execute decision uses just above, so a critical asset gets
        # no automatic action of any kind, fast-path included.
        pid = trigger.get("process_id")
        if effective_playbook_id in _FAST_CONTAIN_PLAYBOOK_IDS and pid is not None and not allow_listed:
            open_cases = self._fast_freeze_cases_for(host, int(pid))
            if open_cases:
                # Live finding 2026-12-03 (LockBit runs 5/6, watcher armed):
                # the process was already cgroup-frozen + BPF write-denied on
                # the host; this path then sent its own SSH SIGSTOP, saw no
                # "T" state (a cgroup-frozen task never shows T), reported
                # the freeze as failed and fell through to kill -9 - a
                # second, vote-less kill path racing the fast-freeze case,
                # and one that would equally kill a BENIGN process the
                # watcher froze. The case owns the decision now
                # (_reconcile_fast_freeze above already ran on this same
                # trigger); this trigger is recorded on it as evidence.
                self._record_fast_freeze_evidence(open_cases, trigger, effective_playbook_id)
            else:
                allowed, groups = fast_contain_quorum(trigger)
                if allowed:
                    self._fast_contain_process(trigger, host, entity, trigger_timestamp, int(pid))
                else:
                    record["fast_containment"] = {"withheld": True, "reason": "no_quorum", "groups": groups}
                    self.store.put(record)
                    self.audit.write(
                        {
                            "event": "fast_containment_withheld_no_quorum",
                            "action_id": action_id,
                            "playbook_id": effective_playbook_id,
                            "entity": entity,
                            "host": host,
                            "signals": trigger.get("signals") or [],
                            "groups": groups,
                        }
                    )

        if auto_execute:
            self._execute(record)
            return {
                "status": "executed",
                "action_id": action_id,
                "playbook_id": effective_playbook_id,
                "results": record["results"],
            }

        return {"status": record["status"], "action_id": action_id, "playbook_id": effective_playbook_id}

    def _fast_contain_process(
        self, trigger: Dict[str, Any], host: str, entity: str, trigger_timestamp: str, pid: int
    ) -> None:
        """The automated freeze-or-kill fast path (module docstring's own
        section on this task) - a SEPARATE ActionRecord from PB-01/PB-03's
        own pending_approval one. Keyed by its own compute_action_id() call
        (same (entity, host, trigger_timestamp) triple as the main record,
        different playbook_id) so a redelivered trigger naturally dedupes
        here too, exactly like the main record's own dedup just above in
        handle_trigger() - checked explicitly rather than relying on that
        earlier check, since this is a different action_id namespace.

        Tries freeze_process() first; only escalates to terminate_process()
        if freeze did not report status="success" (verified-stopped) -
        never both unconditionally. status="executed" from the moment this
        record is created (never "pending_approval") - this is what lets
        the existing undo() (gated on status=="executed") work on it
        unmodified as the "release" action once a human reviews the case.
        """
        action_id = compute_action_id(_FAST_CONTAIN_PLAYBOOK_ID, entity, host, trigger_timestamp)
        if self.store.get(action_id) is not None:
            return  # already handled this exact trigger - redelivery, not a new incident

        freeze_result = actions.freeze_process(self.controller, host, pid)
        results = [freeze_result]
        if freeze_result["status"] != "success":
            results.append(actions.terminate_process(self.controller, host, pid))

        record: Dict[str, Any] = {
            "action_id": action_id,
            "playbook_id": _FAST_CONTAIN_PLAYBOOK_ID,
            "playbook_name": _FAST_CONTAIN_PLAYBOOK_NAME,
            "entity": entity,
            "host": host,
            "trigger": trigger,
            "trigger_timestamp": trigger_timestamp,
            "created_at": actions.now_iso(),
            "executed_at": actions.now_iso(),
            "status": "executed",
            "results": results,
            "allow_listed": False,
        }
        self.store.put(record)
        if self.event_bus is not None:
            self.event_bus.publish({"type": "action_created", "action_id": action_id})
        self.audit.write(
            {
                "event": "fast_containment_executed",
                "action_id": action_id,
                "results": results,
                "playbook_id": _FAST_CONTAIN_PLAYBOOK_ID,
                "entity": entity,
                "host": host,
            }
        )

    def handle_fast_freeze_signal(self, trigger: Dict[str, Any]) -> Dict[str, Any]:
        """Entry point for the raw, pre-corroboration fast path - see
        `_FAST_FREEZE_PLAYBOOK_ID`'s own module-level comment for the full
        design. Called from `POST /api/arm/fast_freeze` (backend/app.py),
        with two real callers today, distinguished by whether `trigger`
        carries `local_freeze_verified`:
        - `ml_pipeline/faust_app/app.py`'s `ingest()` agent (no
          `local_freeze_verified` key at all) - the original Kafka-side
          design, gated on `_fast_freeze_enabled()`. This call REMOTELY
          freezes via `actions.freeze_process()` below.
        - `ansible-devops-staff`'s `run_fast_local_watcher.py`, running ON
          the target host itself (`local_freeze_verified` is a real bool) -
          phase 2 of the "local agent" redesign (§3f/§3g of the
          implementation-status doc). That watcher already performed the
          SIGSTOP locally (zero network hop) before this call; this path
          skips `actions.freeze_process()` entirely and simply records
          the already-completed result, gated on the SEPARATE
          `_local_fast_freeze_enabled()` (see that function's own
          docstring for why it is not the same flag).
        Neither path is routed through `handle_trigger()`/`select_playbook()`
        at all, deliberately: this signal has no `risk_tier` of its own and
        must never be force-fit into that tier lattice.

        Unlike `_fast_contain_process()`, this NEVER escalates to
        `terminate_process()` on a failed freeze - there is no slower,
        corroborating signal yet to justify a non-reversible action on
        (see the module comment's own "no single weak signal reaches a
        destructive tier" reasoning). A freeze that fails to verify is
        still recorded, honestly, as a failed/pending result; if a real
        corroborating trigger later arrives for this same entity, the
        ORDINARY `_fast_contain_process()` path (already wired into
        `handle_trigger()`) takes over and may terminate then, on real
        corroborated evidence.

        Dedup/allow-list follow the exact same shape `_fast_contain_process()`
        already establishes: its own `compute_action_id()` namespace (this
        playbook_id, not PB-FAST-CONTAIN's), redelivery-safe, and a
        critical asset gets no automatic freeze at all - shared by both
        origins above, since (entity, host, trigger_timestamp) already
        disambiguates them.

        PROTOTYPE, disabled by default (2026-12-02) - see
        `_fast_freeze_enabled()`'s/`_local_fast_freeze_enabled()`'s own
        module-level comments for why. A disabled call is a pure no-op:
        never freezes, never stores a record, never writes an audit event -
        indistinguishable from this endpoint not existing at all, which is
        deliberate (each caller is ALSO gated the same way on its own side,
        so this is defense in depth for an unauthenticated, service-to-
        service endpoint, not the only thing standing between a raw signal
        and a real freeze)."""
        local_freeze_verified = trigger.get("local_freeze_verified")
        if local_freeze_verified is not None:
            if not _local_fast_freeze_enabled():
                return {"status": "disabled"}
        elif not _fast_freeze_enabled():
            return {"status": "disabled"}

        host = trigger.get("host")
        entity = trigger.get("entity") or host
        pid = trigger.get("process_id")
        if not host or not entity or pid is None:
            return {
                "status": "rejected",
                "reason": "fast-freeze trigger requires 'host' (and/or 'entity') and 'process_id'",
            }
        pid = int(pid)

        trigger_timestamp = trigger.get("trigger_timestamp") or actions.now_iso()
        action_id = compute_action_id(_FAST_FREEZE_PLAYBOOK_ID, entity, host, trigger_timestamp)

        existing = self.store.get(action_id)
        if existing is not None:
            return {"status": "deduped", "action_id": action_id, "existing_status": existing["status"]}

        if host_is_allow_listed(host, self.allow_list):
            self.audit.write(
                {
                    "event": "fast_freeze_suppressed_allow_listed",
                    "action_id": action_id,
                    "entity": entity,
                    "host": host,
                }
            )
            return {"status": "suppressed", "reason": "allow_listed", "action_id": action_id}

        if local_freeze_verified is not None:
            # Already performed, locally, by the caller - build the SAME
            # result shape actions.freeze_process() returns (action/
            # target/status/reversible/detail) purely so undo()'s
            # REVERSAL_HANDLERS dispatch (keyed on result["action"]) and
            # _reverse_freeze_process() (reads result["target"]["host"]/
            # ["pid"]) work completely unmodified - release still goes
            # over SSH via the ordinary remote path, since latency never
            # mattered for THAT half.
            freeze_result: Dict[str, Any] = {
                "action": "freeze_process",
                "target": {"host": host, "pid": pid},
                "status": "success" if local_freeze_verified else "failed",
                "timestamp": actions.now_iso(),
                "reversible": True,
                "detail": {
                    "freeze_verified": bool(local_freeze_verified),
                    "origin": "local_watcher",
                    "error": trigger.get("local_freeze_error"),
                },
            }
        else:
            freeze_result = actions.freeze_process(self.controller, host, pid)
        now = self._clock()
        record: Dict[str, Any] = {
            "action_id": action_id,
            "playbook_id": _FAST_FREEZE_PLAYBOOK_ID,
            "playbook_name": _FAST_FREEZE_PLAYBOOK_NAME,
            "entity": entity,
            "host": host,
            "trigger": trigger,
            "trigger_timestamp": trigger_timestamp,
            "created_at": actions.now_iso(),
            "executed_at": actions.now_iso(),
            "status": "executed",
            "results": [freeze_result],
            "allow_listed": False,
            "pending_corroboration": True,
            "corroboration_status": "pending",
            "corroboration_deadline": _epoch_to_iso(now + FAST_FREEZE_CORROBORATION_WINDOW_SECONDS),
        }
        self.store.put(record)
        if self.event_bus is not None:
            self.event_bus.publish({"type": "action_created", "action_id": action_id})
        self.audit.write(
            {
                "event": "fast_freeze_pending_corroboration",
                "action_id": action_id,
                "results": record["results"],
                "playbook_id": _FAST_FREEZE_PLAYBOOK_ID,
                "entity": entity,
                "host": host,
            }
        )
        return {
            "status": "frozen_pending_corroboration",
            "action_id": action_id,
            "results": record["results"],
        }

    def _reconcile_fast_freeze(self, trigger: Dict[str, Any], entity: str, host: str) -> None:
        """Checks every still-open (`pending_corroboration=True`) fast-freeze
        record for `entity` against THIS incoming, slower trigger - the
        other half of `handle_fast_freeze_signal()`'s design (see that
        method's own docstring and `_FAST_FREEZE_PLAYBOOK_ID`'s module-level
        comment).

        Corroboration bar, deliberately the SAME tier scope
        `_FAST_CONTAIN_PLAYBOOK_IDS` already uses for PB-01/PB-03 (high/
        critical), plus honeyfile (handled via `effective_risk_tier()`,
        which already folds a honeyfile trigger's real containment-
        eligibility into "critical"/"high" - see that function's own
        docstring): a "medium"/"low"/log-only trigger for the same entity
        is real information but not, on its own, enough to justify
        escalating a reversible freeze into a non-reversible kill - it
        simply changes nothing here, leaving the record open for either a
        STRONGER signal to still confirm it, or the deadline sweep
        (`sweep_expired_fast_freezes()`) to eventually release it.

        A no-op (not an error) when there is no open record for this
        entity at all - the overwhelmingly common case, since this runs on
        EVERY trigger, fast-freeze-originated or not."""
        tier = effective_risk_tier(trigger)
        if tier not in _FAST_FREEZE_CORROBORATING_TIERS:
            return
        pid = trigger.get("process_id")
        for record in self.store.all():
            if (
                record.get("playbook_id") == _FAST_FREEZE_PLAYBOOK_ID
                and record.get("host") == host
                and record.get("pending_corroboration")
                and (
                    record.get("entity") == entity
                    # Same host + same PID also matches (2026-12-03): the
                    # watcher, Faust and M3 each build their own entity
                    # string, and an exact-string-only match let a
                    # corroborating signal miss the case it belongs to.
                    or (pid is not None and _record_pid(record) == int(pid))
                )
            ):
                self._confirm_fast_freeze(record, trigger, tier)

    def _fast_freeze_cases_for(self, host: str, pid: int) -> List[Dict[str, Any]]:
        """Every fast-freeze case (open OR already confirmed) for this exact
        host + PID. Confirmed cases count too: the process was already
        killed by the case, a second kill path adds nothing. Released/undone
        cases do not - the process is running normally again."""
        return [
            r
            for r in self.store.all()
            if r.get("playbook_id") == _FAST_FREEZE_PLAYBOOK_ID
            and r.get("host") == host
            and _record_pid(r) == pid
            and r.get("status") == "executed"
        ]

    def _record_fast_freeze_evidence(
        self, cases: List[Dict[str, Any]], trigger: Dict[str, Any], playbook_id: str
    ) -> None:
        """Appends a slower trigger to each case it concerns as evidence
        (first step towards the per-PID quorum: these become its votes)."""
        vote = {
            "at": actions.now_iso(),
            "playbook_id": playbook_id,
            "risk_tier": trigger.get("risk_tier"),
            "signals": trigger.get("signals"),
            "detection_id": trigger.get("detection_id"),
            "source": trigger.get("source"),
            "ml_score": (trigger.get("ml_detection") or {}).get("anomaly_score"),
            "ml_label": (trigger.get("ml_detection") or {}).get("predicted_label"),
        }
        for case in cases:
            fresh = self.store.get(case["action_id"])
            if fresh is None:
                continue
            fresh["evidence"] = [*fresh.get("evidence", []), vote]
            self.store.put(fresh)
            if self.event_bus is not None:
                self.event_bus.publish({"type": "action_updated", "action_id": fresh["action_id"]})
            self.audit.write(
                {
                    "event": "fast_containment_deferred_to_fast_freeze_case",
                    "action_id": fresh["action_id"],
                    "playbook_id": playbook_id,
                    "entity": fresh.get("entity"),
                    "host": fresh.get("host"),
                    "evidence": vote,
                }
            )

    def _confirm_fast_freeze(self, record: Dict[str, Any], trigger: Dict[str, Any], corroborating_tier: str) -> None:
        """Escalates one open fast-freeze record to `terminate_process()` -
        called only from `_reconcile_fast_freeze()` above, once a real,
        corroborating trigger has actually arrived. Re-fetches `record` by
        its own `action_id` before mutating (defensive against acting on a
        stale `all()` snapshot if anything else touched it in between -
        same care `undo()`/`approve()` already take by reading fresh from
        `self.store` rather than trusting a caller-held reference)."""
        action_id = record["action_id"]
        fresh = self.store.get(action_id)
        if fresh is None or not fresh.get("pending_corroboration"):
            return  # already resolved (confirmed or cleared) since the caller's own snapshot

        pid = fresh["trigger"].get("process_id")
        terminate_result = actions.terminate_process(self.controller, fresh["host"], int(pid))
        fresh["results"] = [*fresh["results"], terminate_result]
        fresh["pending_corroboration"] = False
        fresh["corroboration_status"] = "confirmed"
        fresh["confirmed_at"] = actions.now_iso()
        fresh["corroborated_by"] = {
            "entity": trigger.get("entity"),
            "risk_tier": corroborating_tier,
            "detection_id": trigger.get("detection_id"),
        }
        self.store.put(fresh)
        if self.event_bus is not None:
            self.event_bus.publish({"type": "action_updated", "action_id": action_id})
        self.audit.write(
            {
                "event": "fast_freeze_confirmed",
                "action_id": action_id,
                "results": fresh["results"],
                "playbook_id": _FAST_FREEZE_PLAYBOOK_ID,
                "entity": fresh["entity"],
                "host": fresh["host"],
            }
        )

    def sweep_expired_fast_freezes(self) -> Dict[str, Any]:
        """Releases every fast-freeze record whose `corroboration_deadline`
        has passed with nothing ever confirming it - the automatic
        "release" half of `_FAST_FREEZE_PLAYBOOK_ID`'s own design, so a
        false-positive raw burst self-heals instead of leaving a legitimate
        process frozen indefinitely.

        No dedicated scheduler lives in this process (same reasoning this
        project already applies elsewhere - e.g. `airdr-zeek-shipper.service`,
        a systemd-timer-triggered oneshot, not a long-lived loop): intended
        to be called periodically by an external timer hitting
        `POST /api/arm/sweep_fast_freezes` (backend/app.py), the same
        "timer calls a stateless endpoint" shape this project's own
        ansible-devops-staff playbooks already use elsewhere. Safe to call
        as often as that timer likes, and safe for more than one caller to
        hit concurrently (gunicorn's multi-process worker model): `undo()`
        below already re-reads `status` before acting, so a record this
        call already released is simply skipped by a second, racing call,
        never double-released or erroring.

        Reuses `undo()` completely unmodified for the actual release - same
        REVERSAL_HANDLERS dispatch `_fast_contain_process()`'s own records
        already rely on - then stamps the fast-freeze-specific bookkeeping
        (`pending_corroboration`/`corroboration_status`) on top, since
        `undo()` itself only knows about the status machine it already
        owns (pending_approval/executed/.../undone), not this task's
        additional fields."""
        now = self._clock()
        cleared: List[str] = []
        for record in self.store.all():
            deadline = record.get("corroboration_deadline")
            if (
                record.get("playbook_id") != _FAST_FREEZE_PLAYBOOK_ID
                or not record.get("pending_corroboration")
                or deadline is None
                or now < _iso_to_epoch(deadline)
            ):
                continue

            action_id = record["action_id"]
            self.undo(action_id)

            fresh = self.store.get(action_id)
            if fresh is None:
                continue
            fresh["pending_corroboration"] = False
            fresh["corroboration_status"] = "cleared_no_corroboration"
            fresh["cleared_at"] = actions.now_iso()
            self.store.put(fresh)
            self.audit.write(
                {
                    "event": "fast_freeze_cleared_no_corroboration",
                    "action_id": action_id,
                    "entity": fresh["entity"],
                    "host": fresh["host"],
                }
            )
            cleared.append(action_id)
        return {"cleared": cleared}

    def _execute(self, record: Dict[str, Any]) -> None:
        playbook = playbooks.PLAYBOOKS[record["playbook_id"]]
        steps = playbook.build_steps(record["trigger"])
        results = [step.run(self.controller) for step in steps]
        record["results"] = results
        record["status"] = "executed"
        record["executed_at"] = actions.now_iso()
        self.store.put(record)
        self.audit.write(
            {
                "event": "playbook_executed",
                "action_id": record["action_id"],
                "results": results,
                "playbook_id": record["playbook_id"],
                "entity": record["entity"],
                "host": record["host"],
            }
        )
        self._update_case(results)

    def _update_case(self, results: List[Dict[str, Any]]) -> None:
        """The shared post-execution AICM hook (task 4.6; SDD pseudocode's
        trailing `AICM.update_case(case, actions_taken)` line) - called once,
        from `_execute()` alone, so both the auto-execute path
        (`handle_trigger()` -> `_execute()`) and the approval path
        (`approve()` -> `_execute()`) go through this exact same call, never
        duplicated logic. `case_id` comes from whichever step's result was
        `notify_and_open_case`'s own result dict - every one of PB-01
        through PB-04 includes that step (Table 6.4.1c; confirmed directly
        against backend/playbooks.py's 4 `_pbXX_steps()` functions), so this
        is always present for a real playbook run. A result list that
        somehow lacks it (future playbook, hand-built test trigger with no
        notify step) is a no-op here, not an error - this hook is additive,
        never load-bearing for ARM's own orchestration."""
        case_id = next(
            (r["detail"]["case_id"] for r in results if r.get("action") == "notify_and_open_case"),
            None,
        )
        if case_id is None:
            return
        aicm.update_case(case_id, results)

    def approve(self, action_id: str, actor: Optional[str] = None) -> Dict[str, Any]:
        """`actor` is the signed-in user who made the decision (the JWT
        `sub`, passed by the HTTP route); None means ARM itself, recorded as
        "system". Same for `deny()` and `undo()`."""
        record = self.store.get(action_id)
        if record is None:
            return {"status": "not_found", "action_id": action_id}
        if record["status"] != "pending_approval":
            return {
                "status": "error",
                "action_id": action_id,
                "reason": f"action is '{record['status']}', not pending_approval",
            }
        # human_decision (task "human-feedback training loop", 2026-10-15):
        # the ONE field that distinguishes "a human explicitly confirmed
        # this" from PB-02's own auto-execute path, which never sets it at
        # all - re-deriving this after the fact from "status==executed"
        # alone is impossible (both paths end there), so it's recorded
        # explicitly, here, before persisting - see
        # pipeline/features/live_airdr_human_feedback.py's own docstring
        # for why this exact distinction is what makes the eventual
        # training export trustworthy instead of guessed.
        record["human_decision"] = "approved"
        record["approved_by"] = actor or ACTOR_SYSTEM
        self._execute(record)
        self.audit.write(
            {
                "event": "action_approved",
                "action_id": action_id,
                "playbook_id": record["playbook_id"],
                "entity": record["entity"],
                "host": record["host"],
                "actor": record["approved_by"],
            }
        )
        if self.event_bus is not None:
            self.event_bus.publish({"type": "action_updated", "action_id": action_id})
        return {"status": "executed", "action_id": action_id, "results": record["results"]}

    def deny(self, action_id: str, denial_reason: Optional[str] = None, actor: Optional[str] = None) -> Dict[str, Any]:
        """`denial_reason` is free-form (an analyst's own note is still
        useful audit trail even when it isn't one of the 3 named
        constants) - defaults to `DENIAL_REASON_OTHER` when omitted, never
        guessed as `DENIAL_REASON_FALSE_POSITIVE` from silence. See this
        module's own `DENIAL_REASON_*` constants for the real distinction
        this exists to capture."""
        record = self.store.get(action_id)
        if record is None:
            return {"status": "not_found", "action_id": action_id}
        if record["status"] != "pending_approval":
            return {
                "status": "error",
                "action_id": action_id,
                "reason": f"action is '{record['status']}', not pending_approval",
            }
        record["status"] = "denied"
        record["denied_at"] = actions.now_iso()
        record["human_decision"] = "denied"
        record["denial_reason"] = denial_reason or DENIAL_REASON_OTHER
        record["denied_by"] = actor or ACTOR_SYSTEM
        self.store.put(record)
        self.audit.write(
            {
                "event": "action_denied",
                "action_id": action_id,
                "playbook_id": record["playbook_id"],
                "entity": record["entity"],
                "host": record["host"],
                "denial_reason": record["denial_reason"],
                "actor": record["denied_by"],
            }
        )
        if self.event_bus is not None:
            self.event_bus.publish({"type": "action_updated", "action_id": action_id})
        return {"status": "denied", "action_id": action_id, "denial_reason": record["denial_reason"]}

    def undo(self, action_id: str, actor: Optional[str] = None) -> Dict[str, Any]:
        record = self.store.get(action_id)
        if record is None:
            return {"status": "not_found", "action_id": action_id}
        if record["status"] != "executed":
            return {
                "status": "error",
                "action_id": action_id,
                "reason": f"action is '{record['status']}', nothing executed to undo",
            }

        undo_results: List[Dict[str, Any]] = []
        for result in record["results"]:
            name = result["action"]
            if result["status"] != "success":
                undo_results.append(
                    {"action": name, "status": "skipped", "reason": "original action did not succeed"}
                )
                continue
            if name in actions.NON_REVERSIBLE_ACTIONS:
                # Honest "not reversible" response, per arm-playbooks-spec.md -
                # never fake a reverse for terminate_process/notify_and_open_case.
                undo_results.append(
                    {
                        "action": name,
                        "status": "not_reversible",
                        "reason": "SDD Table 6.4.1b marks this action non-reversible",
                    }
                )
                continue
            handler = actions.REVERSAL_HANDLERS.get(name)
            if handler is None:
                undo_results.append(
                    {"action": name, "status": "unknown", "reason": "no reversal handler registered"}
                )
                continue
            try:
                handler(self.controller, result)
                undo_results.append({"action": name, "status": "reversed"})
            except Exception as exc:  # noqa: BLE001
                undo_results.append({"action": name, "status": "failed", "reason": str(exc)})

        record["status"] = "undone"
        record["undone_at"] = actions.now_iso()
        record["undo_results"] = undo_results
        record["undone_by"] = actor or ACTOR_SYSTEM
        self.store.put(record)
        self.audit.write(
            {
                "event": "action_undone",
                "action_id": action_id,
                "undo_results": undo_results,
                "playbook_id": record["playbook_id"],
                "entity": record["entity"],
                "host": record["host"],
                "actor": record["undone_by"],
            }
        )
        if self.event_bus is not None:
            self.event_bus.publish({"type": "action_updated", "action_id": action_id})
        return {"status": "undone", "action_id": action_id, "undo_results": undo_results}

    def list_actions(self) -> List[Dict[str, Any]]:
        return self.store.all()
