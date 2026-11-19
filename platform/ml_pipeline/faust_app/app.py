"""
Faust App + both agents (Tracks 3+4). See ml_pipeline/faust_app/__init__.py
for the module-level overview, the co-partitioning constraint, and the
RocksDB/clean-shutdown deployment note.
"""

from __future__ import annotations

import os
from datetime import datetime, timezone
from functools import lru_cache
from typing import Any, Dict, List, Optional, Tuple

import aiohttp
import faust

from backend.irdp.event_source import RawEvent
from backend.ml_scoring import score_events
from backend.risk_fusion import ThreatIntelClient, ThreatIntelResult, fuse
from ml_pipeline.faust_app.records import (
    Detection,
    Entity,
    FalcoEvent,
    MlScore,
    ThreatIntel,
    WindowRange,
)
from ml_pipeline.worker.worker import build_threat_intel_client

# ---------------------------------------------------------------------------
# App + topics
# ---------------------------------------------------------------------------

KAFKA_BOOTSTRAP = os.environ.get("KAFKA_BOOTSTRAP", "localhost:9092")

# Kafka tuning section of the redesign plan doc's own "Consumer side -
# Faust/aiokafka" subsection - every value below is one of those named
# App() kwargs, not invented here.
app = faust.App(
    "airdr-faust",
    broker=f"kafka://{KAFKA_BOOTSTRAP}",
    broker_max_poll_records=500,
    stream_buffer_maxsize=4096,
    broker_commit_interval=2.0,
    broker_session_timeout=10.0,
    broker_heartbeat_interval=3.0,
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

# RawEvent.auditd_syscall only understands read/write/rename/delete
# (backend/irdp/normalize.py's own _AUDITD_SYSCALL_TO_TIER1_EVENT_TYPE) -
# falls back to "write" for any rule string this map doesn't recognize
# (defensive, never crashes on an unexpected/future rule; disclosed, not
# silent - see _falco_event_to_raw_event()'s own docstring).
_RULE_TO_AUDITD_SYSCALL = {
    RULE_SUSPICIOUS_DELETE: "delete",
    RULE_WRITE_OPEN: "write",
}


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
    pid = event.output_fields.get("proc.pid")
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

    Any OTHER rule string (not expected per Contract A's "exactly 3
    strings" - defensive only) falls back to `kind="fs_event"`/
    `auditd_syscall="write"` rather than raising, consistent with this
    pipeline's existing degraded-mode discipline (never crash a whole
    window over one unrecognized record).
    """
    output_fields = event.output_fields or {}
    pid = output_fields.get("proc.pid")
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

    syscall = _RULE_TO_AUDITD_SYSCALL.get(event.rule, "write")
    return RawEvent(
        kind="fs_event",
        timestamp=event.time,
        host_id=event.hostname,
        process_id=process_id,
        process_name=process_name,
        file_path=output_fields.get("fd.name"),
        auditd_syscall=syscall,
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
    if fused.get("detection_id") is not None:
        payload["detection_id"] = fused["detection_id"]
    if fused.get("indicator"):
        payload["indicator"] = fused["indicator"]
    if fused.get("ml_detection") is not None:
        payload["ml_detection"] = fused["ml_detection"]
    payload["source"] = "faust_stream"
    return payload


def _iso_millis(ts: float) -> str:
    """Millisecond-precision RFC3339 "Z" string, matching Contract B's own
    `window.start`/`window.end` example format exactly
    (`"2026-11-18T17:19:00.000Z"`)."""
    dt = datetime.fromtimestamp(ts, tz=timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


def score_window(key: Tuple[str, int], events: List[FalcoEvent]) -> None:
    """`on_window_close` callback for `entity_windows` (Track 3's core
    logic) - **plain synchronous function, never `async def`** (Faust's own
    contract for this callback - it cannot `await` anything, which is
    exactly why `trigger_arm()` below is a separate, genuinely-async agent
    rather than this function POSTing to ARM directly).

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
    `ip`/`hash` field for any of the 3 Falco rules (confirmed against the
    contract's own example - `proc.exe`/`proc.pid`/`proc.cmdline`/
    `proc.pname`/`fd.name`, none of which is a real IOC) - so this calls
    `lookup({})` (an empty indicators dict). Every real `ThreatIntelClient`
    in `backend/risk_fusion.py` already short-circuits an empty/irrelevant
    `indicators` dict to `matched=False` with no network call (confirmed by
    reading each one directly), so this is a disclosed, honest "nothing to
    check yet" call, not a fabricated lookup - a later track that adds a
    real IOC source (e.g. a file hash from `fd.name`) would change this
    call site, not `_threat_intel_client()`'s own wiring.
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

    hostname, proc_pid = key
    raw_events = [_falco_event_to_raw_event(event) for event in events]
    results = score_events(raw_events)
    if not results:
        return

    window_start = min(_parse_falco_time(event.time) for event in events)
    window_end = window_start + WINDOW_SIZE_SECONDS
    window = WindowRange(start=_iso_millis(window_start), end=_iso_millis(window_end))

    threat_intel_client = _threat_intel_client()
    ti_result: ThreatIntelResult = threat_intel_client.lookup({})

    for result in results:
        fused = fuse(ml_detection=result, threat_intel_result=ti_result)
        # Same convention backend/irdp/pipeline.py's own run_once() already
        # follows (see that module's own comment at this exact call site):
        # attach the raw ml_detection dict so a later human approve/deny
        # decision can be joined back to the exact feature vector the
        # model scored, with no fragile after-the-fact lookup.
        fused["ml_detection"] = result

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
        # byte-serializable, and `key` here is the raw `(hostname,
        # proc_pid)` tuple `on_window_close` hands this callback -
        # confirmed live, sending it straight through crashed
        # `[^---ProducerBuffer]` (the `send_soon()` buffer this
        # non-blocking sync callback relies on) with the identical
        # `TypeError: a bytes-like object is required, not 'tuple'`.
        detections_topic.send_soon(key=f"{hostname}:{proc_pid}", value=detection)


@app.agent(falco_topic)
async def ingest(stream: faust.StreamT) -> None:
    """Track 3's ingest agent - repartitions `falco-events` by
    `_entity_key` (co-partitioning constraint - see module docstring) and
    accumulates each entity's events into `entity_windows`.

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
    """
    async for event in stream.group_by(_entity_key_str, name="entity"):
        key = _entity_key(event)
        # MAX_EVENTS_PER_WINDOW guard (see that constant's own comment) -
        # `.value()` is a plain read of the WindowSet's current
        # accumulated list, confirmed safe/side-effect-free against the
        # installed faust-streaming's own WindowSet implementation -
        # distinct from `+=`, which is the only operation that actually
        # writes back into the window.
        if len(entity_windows[key].value()) < MAX_EVENTS_PER_WINDOW:
            entity_windows[key] += [event]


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
