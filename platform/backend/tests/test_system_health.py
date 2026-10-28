"""
System/integration health tests (task B1.4). No live OpenSearch/systemctl
access - `requests` is mocked (matching test_storage_health.py's own
established pattern) and `subprocess.run` is mocked for the local service
check.
"""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import requests

from backend.system_health import (
    LocalSystemHealthReader,
    NullSystemHealthReader,
    _systemctl_is_active,
)


def _cluster_health_response(status_code=200, status="green"):
    resp = MagicMock()
    resp.status_code = status_code
    resp.json.return_value = {"status": status}
    return resp


def test_null_reader_reports_unknown_except_this_process_itself():
    result = NullSystemHealthReader().get_system_health()
    assert result["opensearch"] == "unknown"
    assert result["airdr_m2_service"] == "unknown"
    assert result["airdr_flask_service"] == "active"
    assert result["virustotal_api_key_configured"] is False
    assert result["pathpredict_wired"] is False


def test_reader_without_opensearch_credentials_reports_unknown():
    reader = LocalSystemHealthReader()
    assert reader._opensearch_status() == "unknown"


def test_green_cluster_reports_its_real_status():
    with patch("requests.Session.get", return_value=_cluster_health_response(status="green")):
        reader = LocalSystemHealthReader(opensearch_host="opensearch.example", opensearch_username="u", opensearch_password="p")
        assert reader._opensearch_status() == "green"


def test_connection_error_does_not_raise_and_reports_unreachable():
    with patch("requests.Session.get", side_effect=requests.exceptions.ConnectionError()):
        reader = LocalSystemHealthReader(opensearch_host="opensearch.example", opensearch_username="u", opensearch_password="p")
        assert reader._opensearch_status() == "unreachable"


def test_403_does_not_raise_and_reports_unreachable():
    with patch("requests.Session.get", return_value=_cluster_health_response(status_code=403)):
        reader = LocalSystemHealthReader(opensearch_host="opensearch.example", opensearch_username="u", opensearch_password="p")
        assert reader._opensearch_status() == "unreachable"


def test_systemctl_is_active_reports_the_real_state():
    completed = MagicMock(stdout="active\n")
    with patch("subprocess.run", return_value=completed):
        assert _systemctl_is_active("airdr-m2.service") == "active"


def test_systemctl_missing_binary_does_not_raise_and_reports_unknown():
    with patch("subprocess.run", side_effect=FileNotFoundError()):
        assert _systemctl_is_active("airdr-m2.service") == "unknown"


def test_virustotal_key_and_pathpredict_presence_are_plain_env_checks(monkeypatch):
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "x")
    monkeypatch.setenv("PATHPREDICT_OPENSEARCH_HOST", "opensearch.example")
    with patch("subprocess.run", return_value=MagicMock(stdout="inactive\n")):
        reader = LocalSystemHealthReader()
        result = reader.get_system_health()
    assert result["virustotal_api_key_configured"] is True
    assert result["pathpredict_wired"] is True
    assert result["airdr_flask_service"] == "active"


def test_missing_virustotal_key_and_pathpredict_env_report_false(monkeypatch):
    monkeypatch.delenv("VIRUSTOTAL_API_KEY", raising=False)
    monkeypatch.delenv("PATHPREDICT_OPENSEARCH_HOST", raising=False)
    with patch("subprocess.run", return_value=MagicMock(stdout="inactive\n")):
        reader = LocalSystemHealthReader()
        result = reader.get_system_health()
    assert result["virustotal_api_key_configured"] is False
    assert result["pathpredict_wired"] is False
