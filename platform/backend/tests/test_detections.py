"""
DetectionStore tests (backend/detections.py) - task "detection feed
endpoint" (B0.1, planning/dashboard-implementation-task-breakdown.md).

InMemoryDetectionStore is this module's own test double (no separate
Fake* class - matches InMemoryActionStore's own "I am the default AND
the test fixture" convention). OpenSearchDetectionStore's HTTP-request-
building/never-raise logic is tested with every `requests` call mocked,
matching test_action_store.py's exact precedent - no live OpenSearch
access needed or exercised here.
"""

from unittest.mock import MagicMock, patch

import pytest
import requests

from backend.detections import InMemoryDetectionStore, OpenSearchDetectionStore


# ---------------------------------------------------------------------------
# InMemoryDetectionStore
# ---------------------------------------------------------------------------


def _det(timestamp, **extra):
    return {"@timestamp": timestamp, "host_id": "airdr-target", **extra}


def test_in_memory_list_returns_most_recent_first():
    store = InMemoryDetectionStore()
    store.add(_det("2026-10-15T10:00:00+00:00", anomaly_score=0.1))
    store.add(_det("2026-10-15T10:00:05+00:00", anomaly_score=0.5))
    store.add(_det("2026-10-15T10:00:02+00:00", anomaly_score=0.3))

    result = store.list()

    assert [d["anomaly_score"] for d in result] == [0.5, 0.3, 0.1]


def test_in_memory_list_respects_limit():
    store = InMemoryDetectionStore()
    for i in range(10):
        store.add(_det(f"2026-10-15T10:00:{i:02d}+00:00"))

    result = store.list(limit=3)

    assert len(result) == 3
    # Most recent 3 (i=9,8,7)
    assert [d["@timestamp"] for d in result] == [
        "2026-10-15T10:00:09+00:00",
        "2026-10-15T10:00:08+00:00",
        "2026-10-15T10:00:07+00:00",
    ]


def test_in_memory_list_before_cursor_excludes_that_timestamp_and_later():
    store = InMemoryDetectionStore()
    store.add(_det("2026-10-15T10:00:00+00:00", tag="oldest"))
    store.add(_det("2026-10-15T10:00:05+00:00", tag="middle"))
    store.add(_det("2026-10-15T10:00:10+00:00", tag="newest"))

    result = store.list(before="2026-10-15T10:00:05+00:00")

    # "before" is an exclusive, strictly-earlier-than boundary - the cursor
    # timestamp itself is never repeated on the next page.
    assert [d["tag"] for d in result] == ["oldest"]


def test_in_memory_list_ignores_detections_with_no_timestamp():
    store = InMemoryDetectionStore()
    store.add({"host_id": "airdr-target"})  # no "@timestamp" at all - pre-this-task data shape
    store.add(_det("2026-10-15T10:00:00+00:00", tag="has_timestamp"))

    result = store.list()

    assert len(result) == 1
    assert result[0]["tag"] == "has_timestamp"


def test_in_memory_list_on_empty_store_returns_empty_list():
    assert InMemoryDetectionStore().list() == []


# ---------------------------------------------------------------------------
# OpenSearchDetectionStore
# ---------------------------------------------------------------------------


@pytest.fixture
def store() -> OpenSearchDetectionStore:
    return OpenSearchDetectionStore(
        host="airdr-siem.example",
        username="ml-detections-reader",
        password="secret",
    )


def _fake_response(status_code=200, json_body=None):
    resp = MagicMock()
    resp.status_code = status_code
    resp.json.return_value = json_body or {}
    return resp


def test_list_sends_match_all_and_sort_desc_when_no_cursor(store):
    search_result = {"hits": {"hits": []}}
    with patch("requests.Session.post", return_value=_fake_response(200, search_result)) as mock_post:
        store.list(limit=25)

    mock_post.assert_called_once()
    url = mock_post.call_args[0][0]
    _, kwargs = mock_post.call_args
    assert "ai-rdr-ml-detections-*" in url
    assert "_search" in url
    body = kwargs["json"]
    assert body["size"] == 25
    assert body["query"] == {"match_all": {}}
    # unmapped_type + missing="_last" are both load-bearing, not
    # decoration - real bug found live (2026-10-15): every pre-existing
    # ai-rdr-ml-detections-* document (6,143 of them) has no "@timestamp"
    # at all, and OpenSearch hard-fails a sort on a field unmapped in ANY
    # matched index without unmapped_type - confirmed directly against
    # the real indexer, not assumed from documentation.
    assert body["sort"] == [
        {"@timestamp": {"order": "desc", "unmapped_type": "date", "missing": "_last"}}
    ]


def test_list_sends_range_lt_filter_when_cursor_given(store):
    search_result = {"hits": {"hits": []}}
    with patch("requests.Session.post", return_value=_fake_response(200, search_result)) as mock_post:
        store.list(before="2026-10-15T10:00:00+00:00")

    _, kwargs = mock_post.call_args
    assert kwargs["json"]["query"] == {
        "range": {"@timestamp": {"lt": "2026-10-15T10:00:00+00:00"}}
    }


def test_list_returns_every_hit_source(store):
    search_result = {
        "hits": {
            "hits": [
                {"_source": {"host_id": "airdr-target", "anomaly_score": 0.9}},
                {"_source": {"host_id": "airdr-siem", "anomaly_score": 0.1}},
            ]
        }
    }
    with patch("requests.Session.post", return_value=_fake_response(200, search_result)):
        result = store.list()

    assert result == [
        {"host_id": "airdr-target", "anomaly_score": 0.9},
        {"host_id": "airdr-siem", "anomaly_score": 0.1},
    ]


def test_list_never_raises_on_timeout(store):
    with patch("requests.Session.post", side_effect=requests.exceptions.Timeout()):
        assert store.list() == []


def test_list_never_raises_on_connection_error(store):
    with patch("requests.Session.post", side_effect=requests.exceptions.ConnectionError()):
        assert store.list() == []


def test_list_never_raises_on_non_2xx_response(store):
    # No raise_for_status() - a 401/403/500 degrades to an empty feed,
    # same never-raise discipline as every other OpenSearch-backed store's
    # get/all method in this codebase.
    with patch("requests.Session.post", return_value=_fake_response(500)):
        assert store.list() == []


def test_list_never_raises_on_unparseable_body(store):
    resp = MagicMock()
    resp.status_code = 200
    resp.json.side_effect = ValueError("not json")
    with patch("requests.Session.post", return_value=resp):
        assert store.list() == []


def test_list_never_raises_on_unexpected_body_shape(store):
    # 2xx, valid JSON, but missing the hits.hits shape this method expects.
    with patch("requests.Session.post", return_value=_fake_response(200, {"unexpected": "shape"})):
        assert store.list() == []


# ---------------------------------------------------------------------------
# host_id filter (task B0.2)
# ---------------------------------------------------------------------------


def test_list_sends_term_filter_on_host_id_keyword_subfield_when_given(store):
    """host_id.keyword, not bare host_id - confirmed live against the real
    index's dynamic mapping (text + keyword sub-field); a term query
    against the analyzed field would silently return nothing for values
    the standard analyzer ever splits on."""
    search_result = {"hits": {"hits": []}}
    with patch("requests.Session.post", return_value=_fake_response(200, search_result)) as mock_post:
        store.list(host_id="airdr-target")

    _, kwargs = mock_post.call_args
    assert kwargs["json"]["query"] == {"term": {"host_id.keyword": "airdr-target"}}


def test_list_combines_before_cursor_and_host_id_into_one_bool_query(store):
    search_result = {"hits": {"hits": []}}
    with patch("requests.Session.post", return_value=_fake_response(200, search_result)) as mock_post:
        store.list(before="2026-10-15T10:00:00+00:00", host_id="airdr-target")

    _, kwargs = mock_post.call_args
    assert kwargs["json"]["query"] == {
        "bool": {
            "filter": [
                {"range": {"@timestamp": {"lt": "2026-10-15T10:00:00+00:00"}}},
                {"term": {"host_id.keyword": "airdr-target"}},
            ]
        }
    }


def test_list_returns_matching_hits_with_host_id_filter(store):
    search_result = {
        "hits": {
            "hits": [
                {"_source": {"host_id": "airdr-target", "anomaly_score": 0.9}},
            ]
        }
    }
    with patch("requests.Session.post", return_value=_fake_response(200, search_result)):
        result = store.list(host_id="airdr-target")

    assert result == [{"host_id": "airdr-target", "anomaly_score": 0.9}]
