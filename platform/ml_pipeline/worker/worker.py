"""
ML scoring worker for the event-driven ML scoring redesign.

Consumes `scoring-jobs` via `XREADGROUP` (a Redis Streams consumer group
gives automatic load-balancing across however many of this same image are
running - see ml_pipeline/docker-compose.yml's own `--scale` note; no
Swarm/`deploy.replicas` needed). For each job, runs the EXACT SAME
`backend.irdp.pipeline.process_batch()` body `backend.live_ingest.
ingest_raw_alert()` already calls in-process today - same normalize/write/
score/fuse/trigger/PathPredict/M2 pipeline, just running out-of-process in
a horizontally-scaled pool instead of inline in airdr-detect's own Flask
request thread.

Deliberately reuses `backend.app`'s own `_default_*()` factories (event
writer, PathPredict writer/tracker, M2 client, host controller) - same
env-var-driven idiom, same "None/no-op when a credential isn't configured"
convention - rather than reimplementing that wiring here. Two genuinely
new pieces: `HttpTriggerSender(ARM_TRIGGER_URL)` (confirmed by reading
`backend/arm.py` directly, `TriggerDedupeStore`'s dedupe check already
treats any trigger not tagged `event_driven_push` identically - this
worker's triggers get the same slower-path dedupe protection IRDP's own
poll already gets, zero new ARM-side code) and `build_threat_intel_client()`
(mirrors run_irdp.py's own `_build_threat_intel_client()` - threat intel
is NOT display-only like M2/PathPredict, `fuse()` reads it and it can
change `risk_tier`, so this worker must build a real one too, not
silently default to `NullThreatIntelClient`).

A job this worker fails to process is acked and dropped, never retried -
same documented "best-effort, no-retry" tradeoff `backend/live_ingest.py`'s
own module docstring already accepts for the push path (IRDP's poll
remains the durable, slower reconciliation safety net regardless of which
fast path a given event took).
"""

from __future__ import annotations

import json
import logging
import os
import socket
import time
from dataclasses import fields as dataclass_fields
from typing import Any, Dict, List

import redis

from backend.app import (
    _default_controller,
    _default_event_writer,
    _default_incident_tracker_store,
    _default_m2_client,
    _default_pathpredict_writer,
)
from backend.irdp.event_source import RawEvent
from backend.irdp.pipeline import process_batch
from backend.risk_fusion import (
    CachedThreatIntelClient,
    HttpTriggerSender,
    M4ThreatIntelClient,
    NullThreatIntelClient,
    OpenSearchThreatIntelCache,
    RealVirusTotalClient,
)

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("ml_pipeline.worker")

SCORING_JOBS_STREAM = "scoring-jobs"

_RAW_EVENT_FIELD_NAMES = {f.name for f in dataclass_fields(RawEvent)}


def _job_to_events(job: Dict[str, Any]) -> List[RawEvent]:
    # Filter to RawEvent's own declared fields rather than passing the
    # decoded dict straight through - forward-compatible with an aggregator
    # that's a newer/older version of this same code (e.g. mid-rollout)
    # adding or removing a field, same defensive idiom as Ansible's
    # `strict` parsing elsewhere in this project.
    return [RawEvent(**{k: v for k, v in e.items() if k in _RAW_EVENT_FIELD_NAMES}) for e in job["events"]]


def build_trigger_sender() -> HttpTriggerSender:
    base_url = os.environ.get("ARM_TRIGGER_URL", "http://10.20.0.63:5000")
    verify_ssl = os.environ.get("ARM_TRIGGER_VERIFY_SSL", "false").strip().lower() in ("1", "true", "yes")
    timeout = float(os.environ.get("ARM_TRIGGER_TIMEOUT", "10.0"))
    return HttpTriggerSender(base_url, timeout=timeout, verify_ssl=verify_ssl)


def build_threat_intel_client():
    # Real gap found live 2026-11-18: this worker used to omit
    # threat_intel_client entirely, silently defaulting to
    # NullThreatIntelClient (process_batch()'s own fallback) - unlike
    # run_irdp.py's current poll path, which builds a real
    # CachedThreatIntelClient(RealVirusTotalClient, OpenSearchThreatIntelCache)
    # from threat_intel.env. Threat intel is NOT display-only like M2/
    # PathPredict - fuse() actually reads it and it can change risk_tier -
    # so silently dropping it while repointing run_irdp.py's own poll path
    # through this same worker would be a real behavior regression, not a
    # cosmetic one.
    #
    # Reads plain process environment variables, NOT a threat_intel.env
    # file - a real mistake caught before deploy: unlike run_irdp.py
    # (which runs directly on the host and reads its own env FILE),
    # credentials reach this container via docker-compose's `.env` ->
    # `environment:` interpolation (ml_pipeline/docker-compose.yml), i.e.
    # already plain env vars by the time this process sees them - the
    # SAME convention build_trigger_sender()/every other setting in this
    # module already follows. Same shared Infisical /threat-intel-
    # credentials path airdr-detect's own threat_intel.env already comes
    # from - one credential, reused, not duplicated.
    #
    # M4 preferred over VirusTotal when configured (task "integrate M4
    # threat-intel enrichment", 2026-11-21) - no VIRUSTOTAL_API_KEY is
    # actually configured anywhere in this project as of this task, so
    # this is additive, not a real fallback decision yet. M4 is not
    # wrapped in CachedThreatIntelClient/OpenSearchThreatIntelCache - it
    # already has its own SQLite cache (m4_threat_intel/cache.py), so a
    # second cache layer here would just be extra OpenSearch writes for
    # no benefit.
    m4_url = os.environ.get("M4_THREAT_INTEL_URL")
    if m4_url:
        return M4ThreatIntelClient(base_url=m4_url)

    vt_key = os.environ.get("VIRUSTOTAL_API_KEY")
    if not vt_key:
        logger.warning("VIRUSTOTAL_API_KEY not set - falling back to NullThreatIntelClient")
        return NullThreatIntelClient()

    real_client = RealVirusTotalClient(api_key=vt_key)
    cache = OpenSearchThreatIntelCache(
        host=os.environ["THREAT_INTEL_OPENSEARCH_HOST"],
        username=os.environ["THREAT_INTEL_OPENSEARCH_USER"],
        password=os.environ["THREAT_INTEL_OPENSEARCH_PASSWORD"],
        port=int(os.environ.get("THREAT_INTEL_OPENSEARCH_PORT", "9200")),
    )
    return CachedThreatIntelClient(real_client, cache)


def run_forever() -> None:
    consumer_group = os.environ.get("WORKER_CONSUMER_GROUP", "ml-workers")
    consumer_name = os.environ.get("WORKER_CONSUMER_NAME") or f"{socket.gethostname()}-{os.getpid()}"
    block_ms = int(os.environ.get("WORKER_BLOCK_MS", "5000"))

    r = redis.from_url(os.environ.get("REDIS_URL", "redis://redis:6379/0"))

    try:
        r.xgroup_create(SCORING_JOBS_STREAM, consumer_group, id="0", mkstream=True)
    except redis.ResponseError as exc:
        if "BUSYGROUP" not in str(exc):
            raise

    writer = _default_event_writer()
    if writer is None:
        raise RuntimeError(
            "No IRDP_OPENSEARCH_* credential configured - this worker has "
            "nothing to write scored detections to. Set the same "
            "IRDP_OPENSEARCH_HOST/USER/PASSWORD env vars airdr-detect itself "
            "uses (backend.app._default_event_writer() reads them)."
        )
    trigger_sender = build_trigger_sender()
    threat_intel_client = build_threat_intel_client()
    pathpredict_writer = _default_pathpredict_writer()
    incident_tracker_store = _default_incident_tracker_store()
    m2_client = _default_m2_client()
    # Own SSHHostController instance, deliberately NOT shared with ARM's -
    # this worker has no in-process ARM instance to share one with, unlike
    # backend/app.py's live push path (see that module's own comment on
    # reusing `arm.controller`). A second SSH connection cache is an
    # accepted cost; correctness never depends on which HostController
    # instance PathPredict's own lookups go through.
    host_controller = _default_controller()

    logger.info(
        "worker %s consuming %s as group %s (block_ms=%d)",
        consumer_name, SCORING_JOBS_STREAM, consumer_group, block_ms,
    )

    while True:
        try:
            resp = r.xreadgroup(
                consumer_group, consumer_name, {SCORING_JOBS_STREAM: ">"}, count=1, block=block_ms
            )
        except redis.ConnectionError:
            logger.exception("redis connection error, retrying in 1s")
            time.sleep(1.0)
            continue

        if not resp:
            continue

        for _stream, messages in resp:
            for message_id, fields in messages:
                try:
                    job = json.loads(fields[b"job"])
                    events = _job_to_events(job)
                    result = process_batch(
                        events,
                        writer,
                        trigger_sender=trigger_sender,
                        threat_intel_client=threat_intel_client,
                        pathpredict_writer=pathpredict_writer,
                        incident_tracker_store=incident_tracker_store,
                        host_controller=host_controller,
                        m2_client=m2_client,
                    )
                    logger.info(
                        "scored job host=%s process=%s reason=%s events=%d result=%s",
                        job.get("host_id"), job.get("process_id"), job.get("reason"), len(events), result,
                    )
                except Exception:  # noqa: BLE001 - one bad job must never wedge this consumer
                    logger.exception("failed to process job %s - dropping (see module docstring)", message_id)
                finally:
                    r.xack(SCORING_JOBS_STREAM, consumer_group, message_id)


if __name__ == "__main__":
    run_forever()
