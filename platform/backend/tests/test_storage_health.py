"""
Storage-health monitoring tests (SDD §9.3, real gap found during the
capacity/load test, 2026-10-22 - planning/capacity-load-test-spec.md).

No live OpenSearch access - every `requests` call is mocked, matching
backend/tests/test_threat_intel.py's own established pattern.
"""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import requests

from backend.storage_health import (
    CRITICAL_PCT,
    TARGET_BYTES,
    WARN_PCT,
    NullStorageHealthReader,
    OpenSearchStorageHealthReader,
)


def _indices_response(status_code=200, sizes=None):
    resp = MagicMock()
    resp.status_code = status_code
    resp.json.return_value = [{"store.size": str(s)} for s in (sizes or [])]
    return resp


def test_null_reader_always_returns_unknown_not_a_fabricated_percentage():
    result = NullStorageHealthReader().get_storage_health()
    assert result["status"] == "unknown"
    assert result["used_bytes"] is None
    assert result["percent_used"] is None
    assert result["target_bytes"] == TARGET_BYTES


def test_low_usage_reports_ok():
    sizes = [1_000_000, 2_000_000]
    with patch("requests.Session.get", return_value=_indices_response(sizes=sizes)) as mock_get:
        reader = OpenSearchStorageHealthReader(host="opensearch.example", username="u", password="p")
        result = reader.get_storage_health()

    assert result["used_bytes"] == sum(sizes)
    assert result["percent_used"] == sum(sizes) / TARGET_BYTES
    assert result["status"] == "ok"
    mock_get.assert_called_once()
    called_url = mock_get.call_args.args[0]
    assert called_url == "https://opensearch.example:9200/_cat/indices/ai-rdr-*"
    assert mock_get.call_args.kwargs["params"] == {"bytes": "b", "format": "json", "h": "store.size"}


def test_usage_at_exactly_the_warn_threshold_reports_warning():
    used = int(TARGET_BYTES * WARN_PCT)
    with patch("requests.Session.get", return_value=_indices_response(sizes=[used])):
        reader = OpenSearchStorageHealthReader(host="opensearch.example", username="u", password="p")
        result = reader.get_storage_health()

    assert result["status"] == "warning"


def test_usage_at_exactly_the_critical_threshold_reports_critical():
    used = int(TARGET_BYTES * CRITICAL_PCT)
    with patch("requests.Session.get", return_value=_indices_response(sizes=[used])):
        reader = OpenSearchStorageHealthReader(host="opensearch.example", username="u", password="p")
        result = reader.get_storage_health()

    assert result["status"] == "critical"


def test_just_below_warn_threshold_reports_ok():
    used = int(TARGET_BYTES * WARN_PCT) - 1
    with patch("requests.Session.get", return_value=_indices_response(sizes=[used])):
        reader = OpenSearchStorageHealthReader(host="opensearch.example", username="u", password="p")
        result = reader.get_storage_health()

    assert result["status"] == "ok"


def test_timeout_does_not_raise_and_reports_unknown():
    with patch("requests.Session.get", side_effect=requests.exceptions.Timeout()):
        reader = OpenSearchStorageHealthReader(host="opensearch.example", username="u", password="p")
        result = reader.get_storage_health()

    assert result["status"] == "unknown"


def test_connection_error_does_not_raise_and_reports_unknown():
    with patch("requests.Session.get", side_effect=requests.exceptions.ConnectionError()):
        reader = OpenSearchStorageHealthReader(host="opensearch.example", username="u", password="p")
        result = reader.get_storage_health()

    assert result["status"] == "unknown"


def test_403_from_a_misconfigured_role_does_not_raise_and_reports_unknown():
    """Real scenario this project actually hit once (the role-permission
    bug found on first live run) - must degrade, not crash, if it ever
    regresses."""
    with patch("requests.Session.get", return_value=_indices_response(status_code=403)):
        reader = OpenSearchStorageHealthReader(host="opensearch.example", username="u", password="p")
        result = reader.get_storage_health()

    assert result["status"] == "unknown"


def test_unparseable_body_does_not_raise_and_reports_unknown():
    resp = _indices_response(sizes=[])
    resp.json.side_effect = ValueError("not json")
    with patch("requests.Session.get", return_value=resp):
        reader = OpenSearchStorageHealthReader(host="opensearch.example", username="u", password="p")
        result = reader.get_storage_health()

    assert result["status"] == "unknown"
