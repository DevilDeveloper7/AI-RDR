"""
Tests for ml_pipeline/aggregator/app.py - no live Redis (a hand-rolled fake,
same convention backend/tests/fakes.py already uses), no real model.
"""

from __future__ import annotations

from ml_pipeline.aggregator.app import create_app
from ml_pipeline.aggregator.window_buffer import AccumulatingWindowBuffer


class _FakeRedis:
    def __init__(self) -> None:
        self.added = []

    def ping(self) -> bool:
        return True

    def xadd(self, stream: str, fields: dict) -> None:
        self.added.append((stream, fields))


def _client():
    fake_redis = _FakeRedis()
    app = create_app(redis_client=fake_redis, buffer=AccumulatingWindowBuffer(), start_sweep_thread=False)
    return app.test_client(), fake_redis


def test_healthz_ok() -> None:
    client, _ = _client()
    resp = client.get("/healthz")
    assert resp.status_code == 200
    assert resp.get_json() == {"status": "ok"}


def test_raw_event_route_accepts_a_rawevent_shaped_body() -> None:
    client, fake_redis = _client()
    resp = client.post(
        "/api/ingest/raw-event",
        json={"kind": "fs_event", "timestamp": "2026-11-18T08:20:00.000Z", "host_id": "airdr-target", "process_id": 4321},
    )
    assert resp.status_code == 200
    body = resp.get_json()
    assert body["status"] == "queued"
    assert body["host_id"] == "airdr-target"
    assert body["process_id"] == 4321
    assert len(fake_redis.added) == 1


def test_raw_event_route_rejects_missing_timestamp_or_host_id() -> None:
    client, fake_redis = _client()
    resp = client.post("/api/ingest/raw-event", json={"kind": "fs_event", "host_id": "airdr-target"})
    assert resp.status_code == 400
    assert resp.get_json()["status"] == "rejected"
    assert fake_redis.added == []


def test_raw_event_route_ignores_unknown_fields_forward_compat() -> None:
    client, _ = _client()
    resp = client.post(
        "/api/ingest/raw-event",
        json={
            "kind": "fs_event",
            "timestamp": "2026-11-18T08:20:00.000Z",
            "host_id": "airdr-target",
            "some_future_field_this_version_does_not_know_about": "x",
        },
    )
    assert resp.status_code == 200


def test_raw_alert_route_still_works_unchanged() -> None:
    client, fake_redis = _client()
    resp = client.post(
        "/api/ingest/raw-alert",
        json={
            "timestamp": "2026-11-18T08:20:00.000+0000",
            "agent": {"id": "001", "name": "airdr-target", "ip": "10.20.0.64"},
            "rule": {"id": "100100"},
            "data": {"audit": {"syscall": "1", "pid": "4321"}},
        },
    )
    assert resp.status_code == 200
    assert resp.get_json()["status"] == "queued"
    assert len(fake_redis.added) == 1


def test_raw_alert_route_rejects_alert_with_no_usable_timestamp() -> None:
    client, _ = _client()
    resp = client.post("/api/ingest/raw-alert", json={"agent": {"id": "001"}})
    assert resp.status_code == 400
    assert resp.get_json()["status"] == "rejected"


def test_raw_events_batch_route_ingests_all_events_in_one_call() -> None:
    client, fake_redis = _client()
    resp = client.post(
        "/api/ingest/raw-events-batch",
        json={
            "events": [
                {"kind": "fs_event", "timestamp": "2026-11-18T08:20:00.000Z", "host_id": "airdr-target", "process_id": 1},
                {"kind": "fs_event", "timestamp": "2026-11-18T08:20:00.100Z", "host_id": "airdr-target", "process_id": 1},
                {"kind": "fs_event", "timestamp": "2026-11-18T08:20:00.000Z", "host_id": "airdr-target", "process_id": 2},
            ]
        },
    )
    assert resp.status_code == 200
    body = resp.get_json()
    assert body["status"] == "ok"
    assert body["total"] == 3
    assert body["accepted"] == 3
    assert body["rejected"] == 0


def test_raw_events_batch_route_counts_malformed_events_as_rejected_without_failing_the_whole_batch() -> None:
    client, _ = _client()
    resp = client.post(
        "/api/ingest/raw-events-batch",
        json={
            "events": [
                {"kind": "fs_event", "timestamp": "2026-11-18T08:20:00.000Z", "host_id": "airdr-target", "process_id": 1},
                {"kind": "fs_event", "host_id": "airdr-target"},  # missing timestamp
                "not even a dict",
            ]
        },
    )
    assert resp.status_code == 200
    body = resp.get_json()
    assert body["total"] == 3
    assert body["accepted"] == 1
    assert body["rejected"] == 2


def test_raw_events_batch_route_rejects_empty_or_missing_events_list() -> None:
    client, _ = _client()
    resp = client.post("/api/ingest/raw-events-batch", json={"events": []})
    assert resp.status_code == 400
    assert resp.get_json()["status"] == "rejected"

    resp = client.post("/api/ingest/raw-events-batch", json={})
    assert resp.status_code == 400


def test_raw_events_batch_route_closes_a_window_mid_batch_when_max_events_is_reached() -> None:
    # Same entity, batch size exceeds max_events - confirms the
    # per-item server-side loop closes and emits a window partway
    # through the batch, then keeps accumulating the rest into a new
    # one, not just the single-event path.
    client, fake_redis = _client()
    buffer = AccumulatingWindowBuffer(max_events=3)
    from ml_pipeline.aggregator.app import create_app
    app = create_app(redis_client=fake_redis, buffer=buffer, start_sweep_thread=False)
    client = app.test_client()
    events = [
        {"kind": "fs_event", "timestamp": f"2026-11-18T08:20:00.{i:03d}Z", "host_id": "airdr-target", "process_id": 1}
        for i in range(5)
    ]
    resp = client.post("/api/ingest/raw-events-batch", json={"events": events})
    assert resp.status_code == 200
    body = resp.get_json()
    assert body["accepted"] == 5
    assert body["queued"] >= 1
    assert len(fake_redis.added) == body["queued"]
