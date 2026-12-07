"""
OpenSearchActionStore tests (backend/arm.py) - the fix for the in-memory
ActionStore silently losing pending-approval records on a restart, found
live 2026-09-29 (see planning/arm-deployment-progress.md's "Known
limitation" section), plus the 2026-10-15 never-raise retrofit (this class
originally raised via bare raise_for_status() calls; a stale credential's
401 propagated as an uncaught 500 on /api/arm/trigger instead of degrading
- see ActionStore's own docstring for the full contract and tradeoff).

No live OpenSearch access - every `requests` call is mocked. This tests
the store's own get/put/all HTTP-request-building logic, not a live
indexer, matching this project's existing precedent (RealWazuhEventSource
in backend/irdp/event_source.py is likewise never exercised against a real
indexer in this repo's own test suite - only in live deployment).
"""

from unittest.mock import MagicMock, patch

import pytest
import requests

from backend.arm import OpenSearchActionStore


@pytest.fixture
def store() -> OpenSearchActionStore:
    return OpenSearchActionStore(
        host="airdr-siem.example",
        username="irdp-writer",
        password="secret",
        index="ai-rdr-arm-action-state",
    )


def _fake_response(status_code=200, json_body=None):
    resp = MagicMock()
    resp.status_code = status_code
    resp.json.return_value = json_body or {}
    resp.raise_for_status.side_effect = (
        requests.HTTPError() if status_code >= 400 else None
    )
    return resp


def test_put_sends_document_to_correct_id_and_index(store):
    # Real perf fix (backend-wide latency audit, 2026-10-15): this store now
    # makes requests through one long-lived `requests.Session` (connection
    # reuse) instead of bare module-level `requests.put/get/post()` calls -
    # patch the Session class method, and check auth/verify on the session
    # itself (set once in __init__) rather than per-call kwargs.
    assert store._session.auth == ("irdp-writer", "secret")
    record = {"action_id": "abc123", "status": "pending_approval", "playbook_id": "PB-01"}
    with patch("requests.Session.put", return_value=_fake_response()) as mock_put:
        store.put(record)

    mock_put.assert_called_once()
    _, kwargs = mock_put.call_args
    url = mock_put.call_args[0][0]
    assert "ai-rdr-arm-action-state" in url
    assert "abc123" in url
    assert kwargs["json"] == record


def test_get_returns_source_when_found(store):
    doc = {"_source": {"action_id": "abc123", "status": "executed"}}
    with patch("requests.Session.get", return_value=_fake_response(200, doc)):
        result = store.get("abc123")
    assert result == {"action_id": "abc123", "status": "executed"}


def test_get_returns_none_on_404_not_error(store):
    with patch("requests.Session.get", return_value=_fake_response(404)):
        result = store.get("does-not-exist")
    assert result is None


def test_all_returns_every_hit_source(store):
    search_result = {
        "hits": {
            "hits": [
                {"_source": {"action_id": "a1", "status": "pending_approval"}},
                {"_source": {"action_id": "a2", "status": "executed"}},
            ]
        }
    }
    with patch("requests.Session.post", return_value=_fake_response(200, search_result)):
        result = store.all()
    assert result == [
        {"action_id": "a1", "status": "pending_approval"},
        {"action_id": "a2", "status": "executed"},
    ]


def test_all_requests_a_sort_by_created_at_desc(store):
    # Real bug found live, 2026-11-16: this query had no `sort` at all, so
    # once the real document count exceeded this method's own `size: 10000`
    # cap (confirmed live: 13,002 real documents), which 10,000 came back
    # was arbitrary - genuinely recent records (including a real, pending
    # high-severity alert) could be entirely absent from the result while
    # much older ones were included. Asserts the actual request body, not
    # just the returned shape - that's exactly the gap that let the
    # original bug ship unnoticed.
    search_result = {"hits": {"hits": []}}
    with patch("requests.Session.post", return_value=_fake_response(200, search_result)) as mock_post:
        store.all()
    _, kwargs = mock_post.call_args
    assert kwargs["json"]["sort"] == [
        {"created_at": {"order": "desc", "unmapped_type": "date", "missing": "_last"}}
    ]


def test_put_never_raises_on_http_error(store):
    # Never-raise fix, 2026-10-15 - this used to raise via a bare
    # raise_for_status() call (see ActionStore's own docstring for the
    # real incident that motivated fixing it).
    with patch("requests.Session.put", return_value=_fake_response(500)):
        store.put({"action_id": "x"})  # must not raise, no caller-visible return value


def test_put_never_raises_on_timeout(store):
    with patch("requests.Session.put", side_effect=requests.exceptions.Timeout):
        store.put({"action_id": "x"})  # must not raise


def test_put_never_raises_on_connection_error(store):
    with patch("requests.Session.put", side_effect=requests.exceptions.ConnectionError):
        store.put({"action_id": "x"})  # must not raise


def test_get_returns_none_on_non_2xx_response_not_error(store):
    with patch("requests.Session.get", return_value=_fake_response(500)):
        result = store.get("abc123")
    assert result is None


def test_get_returns_none_on_timeout(store):
    with patch("requests.Session.get", side_effect=requests.exceptions.Timeout):
        result = store.get("abc123")
    assert result is None


def test_get_returns_none_on_connection_error(store):
    with patch("requests.Session.get", side_effect=requests.exceptions.ConnectionError):
        result = store.get("abc123")
    assert result is None


def test_all_returns_empty_list_on_non_2xx_response_not_error(store):
    with patch("requests.Session.post", return_value=_fake_response(500)):
        result = store.all()
    assert result == []


def test_all_returns_empty_list_on_connection_error(store):
    with patch("requests.Session.post", side_effect=requests.exceptions.ConnectionError):
        result = store.all()
    assert result == []


def test_default_index_is_not_the_response_audit_glob(store):
    # Deliberately NOT ai-rdr-response-audit-* - see the class docstring for
    # why (that index is AuditLog's append-only log, a different shape).
    assert store.index == "ai-rdr-arm-action-state"
    assert not store.index.startswith("ai-rdr-response-audit")
