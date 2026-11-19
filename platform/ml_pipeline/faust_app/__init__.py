"""
Faust streaming app for the Falco -> Falcosidekick -> Kafka -> Faust
redesign (docs/security/airdr-falco-kafka-faust-redesign-plan-2026-11-18.md
in ansible-devops-staff, Tracks 3+4). Sits alongside `ml_pipeline.aggregator`
and `ml_pipeline.worker` - conceptually replacing both for the Falco source
only (auditd/Wazuh stand-down is a separate track; neither existing package
is deleted or modified here).

Two Faust agents, one app:

  `ingest`      (Track 3) - consumes `falco-events` (Contract A - Falco's
                own JSON passthrough via Falcosidekick), repartitions by
                `(hostname, output_fields["proc.pid"])`, and accumulates
                each entity's events into a 30s tumbling `Table`. On window
                close, `score_window()` rebuilds the entity's event list as
                `RawEvent`s and calls the SAME real pipeline the live-poll
                path already uses - `backend.ml_scoring.score_events()`
                (which itself calls `pipeline.features.windowing.
                build_feature_windows()` and `pipeline.training.model.
                ensemble_proba()` against the real v5 model, never
                reimplemented here) - then enriches via
                `backend.risk_fusion.fuse()` and publishes one `Detection`
                (Contract B) per scored window to the `detections` topic.

  `trigger_arm` (Track 4) - consumes `detections` and POSTs each
                `Detection.trigger_payload` to ARM's existing
                `POST /api/arm/trigger` (`backend/app.py`) - the exact same
                endpoint and payload shape `ml_pipeline.worker.worker`'s
                `HttpTriggerSender` already produces today via
                `backend.risk_fusion._arm_payload()`. No changes anywhere in
                `backend/arm.py`/`backend/app.py`/the dashboard.

**Co-partitioning constraint** (see the redesign plan doc's own callout):
the one `Table` built here (`entity_windows`) is built from `ingest`'s own
`stream.group_by(_entity_key_str)`-repartitioned stream, then keyed into
the table with `_entity_key` (a tuple) - NOT the same object, confirmed
live this has to be this way: passing `_entity_key`'s own tuple straight
into `group_by()` crashes every event (Kafka message keys must be
byte-serializable; a raw tuple isn't). `_entity_key_str()` is a
same-identity string wrapper around it (`f"{host}:{pid}"`), used only for
the repartition channel's own Kafka key.

Caveat worth flagging for future scale-out (currently N/A - this app
runs a single instance, so every partition lands on the same process
regardless): Faust's own docs warn that a repartition key and a table's
own changelog key hashing to *different* partition numbers for the same
logical entity silently produces incomplete data on some workers, not an
error, once there's more than one consumer instance. `_entity_key_str`'s
string encoding and whatever Faust's own Table changelog serializer uses
for the tuple key are different byte representations of the same
identity, so they are not guaranteed to hash to the same partition. Any
future second Table on this stream (e.g. a dedupe/debounce table) MUST
reuse `_entity_key` for its own keying to stay logically consistent, and
if this app is ever scaled beyond one instance, re-verify partition
alignment between the repartition topic and the table's changelog
before trusting multi-worker correctness.

**Deployment note (RocksDB / clean shutdown)** - not this package's job to
act on (the systemd unit/playbook lives in ansible-devops-staff, a
different, parallel track), but flagged here per the redesign plan doc's
Kafka-tuning section: Faust's windowing `Table` (`entity_windows`) persists
to RocksDB, and flushing is volume-based, not time-based - at this
project's real ambient Falco rate (~11 ev/s), a low-traffic entity's window
state may not hit disk until the table closes. Whoever writes the systemd
unit for this app needs a generous `TimeoutStopSec` (30s+) so a routine
restart/redeploy gives the worker's SIGTERM handler time to flush before
SIGKILL, instead of leaving systemd's own (short) default in place.
"""
