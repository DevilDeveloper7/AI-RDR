"""
`faust.Record` schemas for the two Kafka message contracts this app talks,
frozen in docs/security/airdr-falco-kafka-faust-redesign-plan-2026-11-18.md
(ansible-devops-staff) as "Contract A" (`falco-events`, produced by
Falcosidekick) and "Contract B" (`detections`, produced by this app's own
`score_window()`, consumed by its own `trigger_arm` agent).

`FalcoEvent.output_fields` is a plain `Mapping[str, Any]`, NOT a nested
`faust.Record` with one declared field per Falco key - Contract A's own
example keys (`proc.exe`, `proc.pid`, `proc.cmdline`, `proc.pname`,
`fd.name`) contain literal dots, which are not valid Python
identifiers/attribute names, so a strict nested Record cannot declare them
as fields at all. A plain mapping also matches what Falcosidekick actually
forwards: Falco's own rule output can carry different `output_fields` keys
per rule (confirmed in Contract A's own wording - these are raw Falco field
names, not a fixed custom schema this project controls), so an open mapping
is the honest shape, not an invented fixed one.
"""

from __future__ import annotations

from typing import Any, List, Mapping, Optional

import faust


class FalcoEvent(faust.Record, serializer="json"):
    """One message on the `falco-events` topic - Contract A, Falco's own
    JSON output forwarded close to verbatim by Falcosidekick."""

    output: str
    priority: str
    rule: str
    time: str  # RFC3339 with nanosecond-precision fractional seconds - see
    # app.py's `_parse_falco_time()` docstring for why this is NOT windowed
    # via faust's own `relative_to_field()` directly.
    hostname: str
    output_fields: Mapping[str, Any]


class Entity(faust.Record, serializer="json"):
    """Contract B's `entity` sub-object."""

    hostname: str
    proc_pid: int


class WindowRange(faust.Record, serializer="json"):
    """Contract B's `window` sub-object. Named `WindowRange`, not `Window`,
    to avoid any confusion with faust's own `Window`/`WindowT` types."""

    start: str
    end: str


class MlScore(faust.Record, serializer="json"):
    """Contract B's `ml_score` sub-object - field names match
    `backend.ml_scoring.score_events()`'s own result dict keys
    (`anomaly_score`, `model_version`) exactly, so `score_window()` can
    build this directly from that dict with no renaming."""

    anomaly_score: float
    model_version: str


class ThreatIntel(faust.Record, serializer="json"):
    """Contract B's `threat_intel` sub-object - field names match
    `backend.risk_fusion.ThreatIntelResult`'s own attributes
    (`matched`, `indicator`, `source`)."""

    matched: bool
    indicator: Optional[str] = None
    source: Optional[str] = None


class Detection(faust.Record, serializer="json"):
    """One message on the `detections` topic - Contract B.

    `trigger_payload` is a plain `Mapping[str, Any]`, same "open mapping,
    not an invented strict schema" reasoning as `FalcoEvent.output_fields`
    above: its real shape is whatever `backend.risk_fusion._arm_payload()`
    produces (task instructions: this must match that function's output
    field-for-field, not a reinterpretation of it), which itself
    conditionally includes keys (`process_id`, `detection_id`, `indicator`,
    `ml_detection`) and `ml_detection` is itself a full
    `ml_scoring.score_events()` result dict - modeling that as a fixed
    Record would mean re-declaring (and risking drift from) a shape this
    app doesn't own in the first place.
    """

    entity: Entity
    window: WindowRange
    ml_score: MlScore
    threat_intel: ThreatIntel
    risk_tier: str
    signals: List[str]
    trigger_payload: Mapping[str, Any]
