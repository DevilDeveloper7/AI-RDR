"""
OpenSearchEventWriter bulk-write tests (backend/irdp/writer.py) - the fix
for a real measured regression found during the 2026-10-15 demo rehearsal:
one requests.post() per document (up to 3-4 documents per raw event) made
a single run_once() poll take 30+ seconds even on a quiet host, far
exceeding the poll interval itself.

No live OpenSearch access - every `requests` call is mocked, same
precedent as backend/tests/test_action_store.py.
"""

import json

from unittest.mock import MagicMock, patch

import pytest
import requests

from backend.irdp.writer import EventWriter, OpenSearchBulkWriteError, OpenSearchEventWriter
from backend.tests.fakes import FakeEventWriter


@pytest.fixture
def writer() -> OpenSearchEventWriter:
    return OpenSearchEventWriter(host="airdr-siem.example", username="irdp-writer", password="secret")


def _fake_bulk_response(status_code=200, errors=False, items=None):
    resp = MagicMock()
    resp.status_code = status_code
    resp.raise_for_status.side_effect = requests.HTTPError() if status_code >= 400 else None
    resp.json.return_value = {"errors": errors, "items": items or []}
    return resp


def test_write_methods_buffer_without_any_network_call(writer):
    with patch("requests.Session.post") as mock_post:
        writer.write_raw_wazuh_log({"a": 1})
        writer.write_fs_event({"b": 2})
        writer.write_normalized_event({"c": 3})
        writer.write_ml_detection({"d": 4})
        mock_post.assert_not_called()
    assert len(writer._buffer) == 4


def test_flush_sends_exactly_one_bulk_request_for_the_whole_batch(writer):
    writer.write_raw_wazuh_log({"a": 1})
    writer.write_fs_event({"b": 2})
    writer.write_normalized_event({"c": 3})
    writer.write_ml_detection({"d": 4})

    # Real perf fix (backend-wide latency audit, 2026-10-15): one long-
    # lived `requests.Session` (connection reuse) instead of bare
    # `requests.post()` - patch the Session class method; auth/verify are
    # set once on the session in __init__, checked separately below.
    assert writer._session.auth == ("irdp-writer", "secret")
    with patch("requests.Session.post", return_value=_fake_bulk_response()) as mock_post:
        writer.flush()

    mock_post.assert_called_once()
    url = mock_post.call_args[0][0]
    assert url.endswith("/_bulk")
    kwargs = mock_post.call_args[1]
    assert kwargs["headers"]["Content-Type"] == "application/x-ndjson"

    lines = kwargs["data"].strip().split("\n")
    assert len(lines) == 8  # 4 docs -> 4 action lines + 4 source lines

    action0 = json.loads(lines[0])
    assert "ai-rdr-raw-wazuh-logs-" in action0["index"]["_index"]
    assert json.loads(lines[1]) == {"a": 1}

    action2 = json.loads(lines[2])
    assert "ai-rdr-fs-events-" in action2["index"]["_index"]
    action4 = json.loads(lines[4])
    assert "ai-rdr-normalized-events-" in action4["index"]["_index"]
    action6 = json.loads(lines[6])
    assert "ai-rdr-ml-detections-" in action6["index"]["_index"]


def test_flush_with_nothing_buffered_sends_no_request(writer):
    with patch("requests.Session.post") as mock_post:
        writer.flush()
    mock_post.assert_not_called()


def test_flush_clears_the_buffer_on_success(writer):
    writer.write_raw_wazuh_log({"a": 1})
    with patch("requests.Session.post", return_value=_fake_bulk_response()):
        writer.flush()
    assert writer._buffer == []

    # a second flush with nothing newly buffered sends no request
    with patch("requests.Session.post") as mock_post:
        writer.flush()
    mock_post.assert_not_called()


def test_flush_raises_on_http_error(writer):
    writer.write_raw_wazuh_log({"a": 1})
    with patch("requests.Session.post", return_value=_fake_bulk_response(500)):
        with pytest.raises(requests.HTTPError):
            writer.flush()


def test_flush_raises_on_partial_item_failure_even_with_http_200(writer):
    """The one failure mode raise_for_status() can never catch: OpenSearch's
    _bulk endpoint returns 200 for the request as a whole even when
    individual items inside it failed - errors:true + a real per-item
    status is the only signal."""
    writer.write_raw_wazuh_log({"a": 1})
    writer.write_fs_event({"b": 2})
    bad_response = _fake_bulk_response(
        200,
        errors=True,
        items=[
            {"index": {"status": 201}},
            {"index": {"status": 409, "error": {"type": "version_conflict"}}},
        ],
    )
    with patch("requests.Session.post", return_value=bad_response):
        with pytest.raises(OpenSearchBulkWriteError):
            writer.flush()


def test_fake_event_writer_flush_is_a_harmless_noop():
    """FakeEventWriter never overrides flush() - the ABC's default no-op
    must be safe to call unconditionally, matching how pipeline.run_once()
    now calls writer.flush() for every writer, fake or real."""
    fake = FakeEventWriter()
    fake.write_raw_wazuh_log({"a": 1})
    fake.flush()  # must not raise, must not clear anything
    assert fake.raw_wazuh_logs == [{"a": 1}]


def test_event_writer_abc_requires_the_four_write_methods_but_not_flush():
    with pytest.raises(TypeError):
        EventWriter()  # abstract - can't instantiate directly
