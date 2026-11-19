"""
Tests for ml_pipeline/worker/worker.py's build_threat_intel_client() -
real gap found live 2026-11-18 (this worker used to omit threat intel
entirely; fixed to mirror run_irdp.py's own wiring, reading plain process
env vars, not a file - see that function's own docstring for why).
"""

from __future__ import annotations

import pytest

from backend.risk_fusion import CachedThreatIntelClient, NullThreatIntelClient
from ml_pipeline.worker.worker import build_threat_intel_client


@pytest.fixture(autouse=True)
def _clean_threat_intel_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for key in (
        "VIRUSTOTAL_API_KEY",
        "THREAT_INTEL_OPENSEARCH_HOST",
        "THREAT_INTEL_OPENSEARCH_USER",
        "THREAT_INTEL_OPENSEARCH_PASSWORD",
        "THREAT_INTEL_OPENSEARCH_PORT",
    ):
        monkeypatch.delenv(key, raising=False)


def test_falls_back_to_null_when_virustotal_api_key_unset() -> None:
    assert isinstance(build_threat_intel_client(), NullThreatIntelClient)


def test_builds_real_cached_client_when_fully_configured(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "fake-key")
    monkeypatch.setenv("THREAT_INTEL_OPENSEARCH_HOST", "10.20.0.62")
    monkeypatch.setenv("THREAT_INTEL_OPENSEARCH_USER", "threat-intel-reader")
    monkeypatch.setenv("THREAT_INTEL_OPENSEARCH_PASSWORD", "fake-pass")

    client = build_threat_intel_client()
    assert isinstance(client, CachedThreatIntelClient)
