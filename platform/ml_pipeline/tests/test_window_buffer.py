"""
Tests for ml_pipeline/aggregator/window_buffer.py - no live infra, no Redis,
no real model. Same `_FakeClock` pattern as backend/tests/test_live_ingest.py
(see that module's own docstring for why a test must never monkeypatch the
real stdlib `time` module directly).
"""

from __future__ import annotations

from backend.irdp.event_source import RawEvent
from ml_pipeline.aggregator.window_buffer import AccumulatingWindowBuffer


class _FakeClock:
    def __init__(self, start: float = 1000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def _event(*, host_id: str = "airdr-target", process_id: int = 4321, ts: str) -> RawEvent:
    return RawEvent(kind="wazuh_alert", timestamp=ts, host_id=host_id, process_id=process_id)


def _buffer(**kwargs) -> tuple[AccumulatingWindowBuffer, _FakeClock]:
    clock = _FakeClock()
    buf = AccumulatingWindowBuffer(clock=clock, **kwargs)
    return buf, clock


def test_first_event_for_new_entity_scores_immediately() -> None:
    buf, _ = _buffer()
    snapshot, reason = buf.ingest(_event(ts="2026-11-17T09:00:00.000Z"))
    assert reason == "debounce"
    assert snapshot == [_event(ts="2026-11-17T09:00:00.000Z")]


def test_second_event_within_debounce_window_is_buffered_not_scored() -> None:
    buf, clock = _buffer(debounce_seconds=1.0)
    buf.ingest(_event(ts="2026-11-17T09:00:00.000Z"))
    clock.advance(0.5)
    snapshot, reason = buf.ingest(_event(ts="2026-11-17T09:00:00.500Z"))
    assert reason == "buffered"
    assert snapshot is None


def test_window_accumulates_across_debounce_ticks_instead_of_resetting() -> None:
    """The core fix this buffer exists for: a session spanning longer than
    any single fixed window must never lose its earlier events, unlike
    `backend.live_ingest.LiveWindowBuffer`'s own window-start-relative
    rollover."""
    buf, clock = _buffer(debounce_seconds=1.0, idle_close_seconds=9999, max_window_seconds=9999)
    buf.ingest(_event(ts="2026-11-17T09:00:00Z"))
    clock.advance(2.0)
    snapshot, reason = buf.ingest(_event(ts="2026-11-17T09:00:35Z"))  # 35s later - past a 30s fixed window
    assert reason == "debounce"
    assert len(snapshot) == 2  # BOTH events present, nothing dropped


def test_idle_close_returns_full_accumulated_window_and_resets_entity() -> None:
    buf, clock = _buffer(idle_close_seconds=20.0, debounce_seconds=0.0)
    buf.ingest(_event(ts="2026-11-17T09:00:00Z"))
    clock.advance(5.0)
    buf.ingest(_event(ts="2026-11-17T09:00:05Z"))
    clock.advance(25.0)  # idle past idle_close_seconds
    snapshot, reason = buf.ingest(_event(ts="2026-11-17T09:00:30Z"))
    assert reason == "idle_close"
    assert len(snapshot) == 3

    # Entity was reset - the NEXT event starts a brand-new window.
    snapshot2, reason2 = buf.ingest(_event(ts="2026-11-17T09:01:00Z"))
    assert reason2 == "debounce"
    assert len(snapshot2) == 1


def test_max_events_close_fires_at_the_configured_count() -> None:
    buf, _ = _buffer(max_events=3, debounce_seconds=0.0, idle_close_seconds=9999)
    buf.ingest(_event(ts="2026-11-17T09:00:00Z"))
    buf.ingest(_event(ts="2026-11-17T09:00:01Z"))
    snapshot, reason = buf.ingest(_event(ts="2026-11-17T09:00:02Z"))
    assert reason == "max_events_close"
    assert len(snapshot) == 3


def test_max_age_close_fires_once_window_span_exceeds_the_ceiling() -> None:
    buf, _ = _buffer(max_window_seconds=60.0, debounce_seconds=0.0, idle_close_seconds=9999)
    buf.ingest(_event(ts="2026-11-17T09:00:00Z"))
    snapshot, reason = buf.ingest(_event(ts="2026-11-17T09:01:05Z"))  # 65s of event-timestamp span
    assert reason == "max_age_close"
    assert len(snapshot) == 2


def test_different_entities_do_not_share_a_window() -> None:
    buf, _ = _buffer()
    buf.ingest(_event(host_id="airdr-target", process_id=1, ts="2026-11-17T09:00:00Z"))
    snapshot, reason = buf.ingest(_event(host_id="airdr-target", process_id=2, ts="2026-11-17T09:00:00Z"))
    assert reason == "debounce"
    assert len(snapshot) == 1


def test_flush_idle_closes_a_quiet_entity_with_no_new_event() -> None:
    buf, clock = _buffer(idle_close_seconds=20.0, debounce_seconds=0.0)
    buf.ingest(_event(ts="2026-11-17T09:00:00Z"))
    buf.ingest(_event(ts="2026-11-17T09:00:05Z"))

    assert buf.flush_idle() == []  # not idle yet

    clock.advance(21.0)
    closed = buf.flush_idle()
    assert len(closed) == 1
    events, reason = closed[0]
    assert reason == "idle_close"
    assert len(events) == 2

    # Already closed - a second sweep finds nothing left for this entity.
    assert buf.flush_idle() == []
