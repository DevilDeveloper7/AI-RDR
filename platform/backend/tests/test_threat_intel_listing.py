"""
Threat Intelligence listing tests (task B1.2 - the dashboard screen's real
backend support). No live OpenSearch access - `requests` is mocked,
matching test_storage_health.py's own established pattern.
"""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import requests

from backend.risk_fusion import (
    NullThreatIntelListingReader,
    OpenSearchThreatIntelListingReader,
    reputation_tier,
)


def _search_response(status_code=200, docs=None, total=None):
    docs = docs or []
    resp = MagicMock()
    resp.status_code = status_code
    resp.json.return_value = {
        "hits": {
            "total": {"value": total if total is not None else len(docs)},
            "hits": [{"_source": d} for d in docs],
        }
    }
    return resp


def test_reputation_tier_unknown_without_a_vendor_count():
    assert reputation_tier(None, False) == "unknown"
    assert reputation_tier(None, True) == "unknown"


def test_reputation_tier_clean_zero_detections_no_match():
    assert reputation_tier(0, False) == "clean"


def test_reputation_tier_suspicious_low_detections():
    assert reputation_tier(1, True) == "suspicious"
    assert reputation_tier(3, True) == "suspicious"


def test_reputation_tier_malicious_high_detections():
    assert reputation_tier(4, True) == "malicious"
    assert reputation_tier(50, True) == "malicious"


def test_null_reader_returns_empty_listing_not_fabricated_data():
    result = NullThreatIntelListingReader().list()
    assert result == {"items": [], "total": 0}


def test_lists_real_cached_documents_with_reputation_tier():
    docs = [
        {
            "ioc_type": "ip",
            "ioc_value": "1.2.3.4",
            "matched": True,
            "indicator": "1.2.3.4",
            "source": "virustotal",
            "xforce_score": 10,
            "malware_family": "Emotet",
            "threat_category": "trojan",
            "lookup_status": "ok",
            "cache_expiry": "2026-10-29T00:00:00+00:00",
        }
    ]
    with patch("requests.Session.get", return_value=_search_response(docs=docs)) as mock_get:
        reader = OpenSearchThreatIntelListingReader(host="opensearch.example", username="u", password="p")
        result = reader.list(limit=10, offset=0)

    assert result["total"] == 1
    assert result["items"][0]["ioc_value"] == "1.2.3.4"
    assert result["items"][0]["reputation_tier"] == "malicious"
    mock_get.assert_called_once()
    called_url = mock_get.call_args.args[0]
    assert called_url == "https://opensearch.example:9200/ai-rdr-threat-intel-cache/_search"
    assert mock_get.call_args.kwargs["json"]["from"] == 0
    assert mock_get.call_args.kwargs["json"]["size"] == 10


def test_404_index_not_created_yet_is_an_empty_listing_not_a_failure():
    with patch("requests.Session.get", return_value=_search_response(status_code=404)):
        reader = OpenSearchThreatIntelListingReader(host="opensearch.example", username="u", password="p")
        result = reader.list()
    assert result == {"items": [], "total": 0}


def test_403_misconfigured_role_does_not_raise_and_reports_empty():
    with patch("requests.Session.get", return_value=_search_response(status_code=403)):
        reader = OpenSearchThreatIntelListingReader(host="opensearch.example", username="u", password="p")
        result = reader.list()
    assert result == {"items": [], "total": 0}


def test_timeout_does_not_raise_and_reports_empty():
    with patch("requests.Session.get", side_effect=requests.exceptions.Timeout()):
        reader = OpenSearchThreatIntelListingReader(host="opensearch.example", username="u", password="p")
        result = reader.list()
    assert result == {"items": [], "total": 0}


def test_connection_error_does_not_raise_and_reports_empty():
    with patch("requests.Session.get", side_effect=requests.exceptions.ConnectionError()):
        reader = OpenSearchThreatIntelListingReader(host="opensearch.example", username="u", password="p")
        result = reader.list()
    assert result == {"items": [], "total": 0}


def test_unparseable_body_does_not_raise_and_reports_empty():
    resp = _search_response(docs=[])
    resp.json.side_effect = ValueError("not json")
    with patch("requests.Session.get", return_value=resp):
        reader = OpenSearchThreatIntelListingReader(host="opensearch.example", username="u", password="p")
        result = reader.list()
    assert result == {"items": [], "total": 0}
