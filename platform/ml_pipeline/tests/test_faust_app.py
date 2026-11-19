"""
Tests for ml_pipeline/faust_app/app.py (Tracks 3+4) - no live Kafka broker,
no live ARM endpoint; hand-rolled fakes, same house style
ml_pipeline/tests/test_aggregator_app.py already uses (not a different
testing library's idioms).

Two required acceptance tests (redesign plan doc's own Track 3/Track 4
acceptance tests):

  - test_score_window_produces_one_detection_with_real_score: a burst of
    `falco-events`-shaped `FalcoEvent`s for one fake entity, all inside one
    30s window, produces exactly one `detections` message, with a REAL
    (not placeholder) score from the real v5 model - proven by
    cross-checking against `backend.ml_scoring.score_events()` called
    directly on the equivalent RawEvents, not just type-checking the
    field.

  - test_post_detection_sends_exact_trigger_payload_to_arm_endpoint: a
    hand-constructed `Detection` reliably triggers the HTTP POST with the
    correct payload shape - does NOT call `score_window()`/
    `backend.ml_scoring`/`backend.risk_fusion` at all, per the plan doc's
    own "these two are independently testable" framing.
"""

from __future__ import annotations

import asyncio
from typing import Any, Dict, List, Optional, Tuple

import pytest

from backend import ml_scoring
from backend.risk_fusion import ThreatIntelResult
from ml_pipeline.faust_app import app as faust_app
from ml_pipeline.faust_app.records import Detection, Entity, FalcoEvent, MlScore, ThreatIntel, WindowRange


# ---------------------------------------------------------------------------
# Track 3: score_window()
# ---------------------------------------------------------------------------


def _write_open_event(ts: str, *, hostname: str, pid: int, fd_name: str, cmdline: str) -> FalcoEvent:
    return FalcoEvent(
        output=f"{ts}: Notice AIRDR ransomware-pattern write ...",
        priority="Critical",
        rule=faust_app.RULE_WRITE_OPEN,
        time=ts,
        hostname=hostname,
        output_fields={
            "proc.exe": "/usr/bin/bash",
            "proc.pid": pid,
            "proc.cmdline": cmdline,
            "proc.pname": "bash",
            "fd.name": fd_name,
        },
    )


@pytest.fixture(autouse=True)
def _no_real_threat_intel_env(monkeypatch: pytest.MonkeyPatch) -> None:
    # Same clean-env convention ml_pipeline/tests/test_worker_threat_intel.py
    # already uses - force NullThreatIntelClient (no network calls, no real
    # credentials needed) regardless of what's set in the ambient shell.
    for key in (
        "VIRUSTOTAL_API_KEY",
        "THREAT_INTEL_OPENSEARCH_HOST",
        "THREAT_INTEL_OPENSEARCH_USER",
        "THREAT_INTEL_OPENSEARCH_PASSWORD",
        "THREAT_INTEL_OPENSEARCH_PORT",
    ):
        monkeypatch.delenv(key, raising=False)
    faust_app._threat_intel_client.cache_clear()
    yield
    faust_app._threat_intel_client.cache_clear()


def test_score_window_produces_one_detection_with_real_score(monkeypatch: pytest.MonkeyPatch) -> None:
    sent: List[Dict[str, Any]] = []
    monkeypatch.setattr(
        faust_app.detections_topic,
        "send_soon",
        lambda **kwargs: sent.append(kwargs),
    )

    host = "airdr-target"
    pid = 7814
    # A burst of events for one entity, all inside one 30s window - varied
    # extensions/paths, same shape test_ml_scoring.py's own "busy" fixtures
    # use to get a real, non-trivial feature vector out of
    # build_feature_windows() (not every feature at 0/null).
    events = [
        _write_open_event(
            "2026-11-18T17:19:00.100000000Z",
            hostname=host, pid=pid, fd_name="/root/a.docx", cmdline="encrypt --a",
        ),
        _write_open_event(
            "2026-11-18T17:19:05.200000000Z",
            hostname=host, pid=pid, fd_name="/root/b.xlsx", cmdline="encrypt --b",
        ),
        _write_open_event(
            "2026-11-18T17:19:10.300000000Z",
            hostname=host, pid=pid, fd_name="/root/c.pdf", cmdline="encrypt --c",
        ),
        _write_open_event(
            "2026-11-18T17:19:15.400000000Z",
            hostname=host, pid=pid, fd_name="/root/x.GNNCRY", cmdline="encrypt --d",
        ),
    ]

    faust_app.score_window((host, pid), events)

    assert len(sent) == 1
    kwargs = sent[0]
    # A Kafka message key must be byte-serializable - confirmed live,
    # the raw (host, pid) tuple this test used to assert crashed
    # send_soon()'s own buffer with
    # "TypeError: a bytes-like object is required, not 'tuple'".
    # score_window() now sends the same string encoding
    # _entity_key_str() uses for group_by()'s repartition key.
    assert kwargs["key"] == f"{host}:{pid}"
    detection = kwargs["value"]
    assert isinstance(detection, Detection)

    # Real (not placeholder) score: cross-checked against score_events()
    # called directly on the SAME events, converted the same way
    # score_window() itself converts them - proves this is the real v5
    # ensemble's own output, not a hardcoded/placeholder value.
    raw_events = [faust_app._falco_event_to_raw_event(e) for e in events]
    expected = ml_scoring.score_events(raw_events)
    assert len(expected) == 1
    assert detection.ml_score.anomaly_score == pytest.approx(expected[0]["anomaly_score"])
    assert detection.ml_score.model_version == ml_scoring.MODEL_VERSION
    assert isinstance(detection.ml_score.anomaly_score, float)

    assert detection.entity.hostname == host
    assert detection.entity.proc_pid == pid
    assert detection.window.start == "2026-11-18T17:19:00.100Z"
    assert detection.window.end == "2026-11-18T17:19:30.100Z"

    # trigger_payload matches backend.risk_fusion._arm_payload()'s own
    # field whitelist - cross-checked against the REAL function, not just
    # this module's own duplicate of it.
    from backend.risk_fusion import _arm_payload, fuse

    fused = fuse(ml_detection=expected[0], threat_intel_result=ThreatIntelResult(matched=False, source="none configured"))
    fused["ml_detection"] = expected[0]
    real_payload = _arm_payload(fused)
    real_payload["source"] = "faust_stream"
    assert detection.trigger_payload == real_payload


def test_score_window_noop_on_empty_events(monkeypatch: pytest.MonkeyPatch) -> None:
    sent: List[Dict[str, Any]] = []
    monkeypatch.setattr(faust_app.detections_topic, "send_soon", lambda **kwargs: sent.append(kwargs))
    faust_app.score_window(("airdr-target", 1), [])
    assert sent == []


# ---------------------------------------------------------------------------
# Track 4: post_detection() / trigger_arm bridge - independent of Track 3
# ---------------------------------------------------------------------------


class _FakeResponse:
    def __init__(self, status: int = 200) -> None:
        self.status = status

    async def __aenter__(self) -> "_FakeResponse":
        return self

    async def __aexit__(self, *exc: Any) -> bool:
        return False

    def raise_for_status(self) -> None:
        if self.status >= 400:
            raise RuntimeError(f"HTTP {self.status}")


class _FakeSession:
    """Hand-rolled fake for `aiohttp.ClientSession` - records every
    `.post()` call's (url, json) exactly as made, same "just record the
    call" convention `backend/tests/fakes.py`'s `FakeTriggerSender` already
    uses for `TriggerSender.send()`."""

    def __init__(self, status: int = 200) -> None:
        self.calls: List[Tuple[str, Optional[Dict[str, Any]]]] = []
        self._status = status

    def post(self, url: str, json: Optional[Dict[str, Any]] = None) -> _FakeResponse:
        self.calls.append((url, json))
        return _FakeResponse(self._status)


def _hand_built_detection() -> Detection:
    # Hand-constructed directly - no call into score_window()/ml_scoring/
    # risk_fusion anywhere in this test, per the plan doc's own "these two
    # are independently testable" framing.
    trigger_payload = {
        "host": "airdr-target",
        "entity": "airdr-target:7814",
        "risk_tier": "critical",
        "signals": ["ml_anomaly", "threat_intel"],
        "process_id": 7814,
        "indicator": "deadbeefcafe",
        "source": "faust_stream",
    }
    return Detection(
        entity=Entity(hostname="airdr-target", proc_pid=7814),
        window=WindowRange(start="2026-11-18T17:19:00.000Z", end="2026-11-18T17:19:30.000Z"),
        ml_score=MlScore(anomaly_score=0.87, model_version="v5"),
        threat_intel=ThreatIntel(matched=True, indicator="deadbeefcafe", source="virustotal"),
        risk_tier="critical",
        signals=["ml_anomaly", "threat_intel"],
        trigger_payload=trigger_payload,
    )


def test_post_detection_sends_exact_trigger_payload_to_arm_endpoint() -> None:
    detection = _hand_built_detection()
    session = _FakeSession()
    endpoint = "http://10.20.0.63:5000/api/arm/trigger"

    asyncio.run(faust_app.post_detection(session, detection, endpoint))

    assert session.calls == [(endpoint, detection.trigger_payload)]


def test_post_detection_raises_on_http_error_status() -> None:
    detection = _hand_built_detection()
    session = _FakeSession(status=500)
    endpoint = "http://10.20.0.63:5000/api/arm/trigger"

    with pytest.raises(RuntimeError):
        asyncio.run(faust_app.post_detection(session, detection, endpoint))


def test_arm_trigger_endpoint_matches_worker_convention(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("ARM_TRIGGER_URL", raising=False)
    assert faust_app.arm_trigger_endpoint() == "http://10.20.0.63:5000/api/arm/trigger"

    monkeypatch.setenv("ARM_TRIGGER_URL", "http://10.20.0.66:9000/")
    assert faust_app.arm_trigger_endpoint() == "http://10.20.0.66:9000/api/arm/trigger"
