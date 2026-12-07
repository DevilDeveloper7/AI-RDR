"""
Event-driven, horizontally-scaled ML scoring for AI-RDR.

Context (2026-11-16/17 investigation): `backend.ml_scoring.score_events()`
runs synchronously inside whatever Flask process calls it (today: either
airdr-detect's own `/api/ingest/raw-alert` route - `backend/live_ingest.py`
- or IRDP's poll). That couples the real-time, CPU-bound RF/XGBoost
ensemble inference to airdr-detect's only 2 cores, which it shares with the
dashboard API itself (confirmed live: a day of detonation testing pinned
that process at ~77% CPU / load 14-15 - see
docs/security/airdr-track-b-sample-testing-2026-11-16.md in
ansible-devops-staff).

This package splits that single process into two horizontally-scalable
halves, both reusing this repo's existing, already-tested pipeline code
directly rather than reimplementing it:

  aggregator/  One process. Exposes the EXACT SAME `/api/ingest/raw-alert`
               wire contract `backend/app.py` already does - repointing
               either real caller (the Wazuh active-response hook, or a
               future push-based IRDP) here is the only change needed.
               Buffers events per (host_id, process_id) and decides WHEN a
               window is ready to score (window_buffer.py) - deliberately
               NOT `backend.live_ingest.LiveWindowBuffer`'s own fixed-30s-
               wall-clock-reset trigger; see window_buffer.py's own
               docstring for why that trigger is the likely root cause of
               this project's own inconsistent-escalation findings.

  worker/      N replicas (`docker compose up --scale ml-worker=N`, no
               Swarm needed). Each one is a horizontally-scaled stand-in
               for the CPU-bound half of what `backend/live_ingest.py`'s
               `ingest_raw_alert()` already does in-process today: pop a
               window off the `scoring-jobs` Redis Stream and run it
               through the real, unmodified
               `backend.irdp.pipeline.process_batch()` - same normalize/
               write/score/fuse/trigger/PathPredict/M2 pipeline, just
               running out-of-process in a scaled pool instead of inline
               in airdr-detect's Flask request thread.

ARM itself (`backend/arm.py`, airdr-detect) needs ZERO changes: a worker's
`HttpTriggerSender` is just a third caller of the exact same
`POST /api/arm/trigger` contract IRDP's own poll path already uses, and
`TriggerDedupeStore.handle_trigger()`'s dedupe check already covers any
caller not tagged `source="event_driven_push"` - confirmed by reading
`backend/arm.py` directly, not assumed.

Runs on its own VM (`airdr-ml`, provisioned via infra/opentofu-homelab),
split off airdr-detect precisely so this CPU-bound work stops competing
with the dashboard API for the same 2 cores.
"""
